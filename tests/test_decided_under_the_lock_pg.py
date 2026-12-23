"""The decisions of ``test_decided_under_the_lock`` against a second connection.

Another transaction holds the account's row with a change it has not committed;
the request is seen waiting for that lock, and must answer from the row as
committed. Two requests of one person that lock the same two accounts both
finish. Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job
runs it).
"""
import threading
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model, hashers
from django.db import connection
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth import staff_roles
from stapel_auth.models import StaffRoleAssignment, UserSession
from stapel_auth.sessions import services
from stapel_auth.tests.test_contact_lock_pg import _Thread
from stapel_auth.tests.test_decided_under_the_lock import (
    _becomes_staff,
    _enrols_totp,
    _proves_a_phone,
    _with_an_outdated_hash,
)
from stapel_auth.tests.test_inactive_accounts import (
    CODE,
    DOORS,
    EMAIL,
    PASSWORD,
    PHONE,
    STALE,
    STALE_REDIRECT,
    _assert_refused,
    _config,  # noqa: F401  (the fixture that switches the doors on)
    _erase,
    _events,
    _guest,
    _row,
)
from stapel_auth.tests.test_session_mint_lock_pg import _during

User = get_user_model()

pytestmark = [
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
    ),
    pytest.mark.django_db(transaction=True),
]


def _locked(pk, change):
    """*change*, holding the row as every writer of an account does."""
    User.objects.select_for_update().get(pk=pk)
    change(pk)


@pytest.mark.parametrize("change", [_proves_a_phone, _becomes_staff, _enrols_totp])
@pytest.mark.parametrize("name", ["email code", "oauth login", "oauth callback", "login grant", "magic link"])
def test_a_proof_waits_and_does_not_take_an_account_that_stopped_accepting_it(name, change):
    row = _row("own", active=True, password=PASSWORD, email=EMAIL)
    present = DOORS[name][0](APIClient(), row)
    resp, waited = _during(lambda: _locked(row.pk, change), present)
    assert waited
    _assert_refused(resp, STALE_REDIRECT if name in ("oauth callback", "magic link") else STALE)
    after = User.objects.get(pk=row.pk)
    assert (after.password, after.email, after.is_email_verified) == (row.password, EMAIL, False)
    assert after.is_phone_verified == (change is _proves_a_phone)
    assert after.is_staff == (change is _becomes_staff)
    assert User.objects.count() == 1 and not UserSession.objects.exists()
    assert not _events("user.account_claimed")


def test_an_upgraded_hash_waits_and_does_not_replace_a_new_password():
    with override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.PBKDF2PasswordHasher"]):
        row = _with_an_outdated_hash()
        new = hashers.make_password("Brand-new-pass-9!")
        resp, waited = _during(
            lambda: User.objects.filter(pk=row.pk).update(password=new),
            lambda: APIClient().post(
                reverse("password_login"), {"login": EMAIL, "password": PASSWORD}, format="json"
            ),
        )
    assert waited and resp.status_code == 401
    assert User.objects.get(pk=row.pk).password == new
    assert not UserSession.objects.exists()


def test_an_upgraded_hash_does_not_come_back_to_an_erased_account():
    with override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.PBKDF2PasswordHasher"]):
        row = _with_an_outdated_hash()
        resp, waited = _during(
            lambda: _erase(row.pk),
            lambda: APIClient().post(
                reverse("password_login"), {"login": EMAIL, "password": PASSWORD}, format="json"
            ),
        )
        assert waited and resp.status_code == 401
        assert not User.objects.get(pk=row.pk).has_usable_password()


@pytest.mark.parametrize("second", ["assign", "revoke"])
def test_two_staff_role_changes_at_once_leave_the_field_right(second):
    row = _row("staff", active=True, is_staff=True)
    with patch.object(staff_roles, "_registry_roles", lambda: {"ra": 1, "rb": 1}):
        if second == "revoke":
            staff_roles.assign_staff_role(User.objects.get(pk=row.pk), "rb")
        change = staff_roles.assign_staff_role if second == "assign" else staff_roles.revoke_staff_role
        mine = User.objects.get(pk=row.pk)
        _, waited = _during(
            lambda: change(User.objects.get(pk=row.pk), "rb"),
            lambda: staff_roles.assign_staff_role(mine, "ra"),
        )
    assert waited
    held = sorted(StaffRoleAssignment.objects.values_list("role_name", flat=True))
    assert held == (["ra", "rb"] if second == "assign" else ["ra"])
    assert User.objects.get(pk=row.pk).staff_roles == held


def test_two_requests_of_one_guest_both_finish():
    """One proves the e-mail of an account, the other the phone that account
    only typed: the first locks both rows, and so does the second."""
    _row("owner", active=True, password=PASSWORD, email=EMAIL, is_email_verified=True, phone=PHONE)
    client, _ = _guest()
    again = APIClient()
    again.cookies = client.cookies
    for kind, value in (("email", EMAIL), ("phone", PHONE)):
        assert client.post(reverse(f"{kind}_request"), {kind: value}, format="json").status_code == 200
    real, meet, seen = services.lock_user, threading.Barrier(2, timeout=3), set()

    def lock_user(user_id):
        stored = real(user_id)
        me = threading.get_ident()
        if me not in seen:  # each holds its first row while the other takes one
            seen.add(me)
            try:
                meet.wait()
            except threading.BrokenBarrierError:
                pass
        return stored

    def verify(caller, kind, value):
        return lambda: caller.post(reverse(f"{kind}_verify"), {kind: value, "code": CODE}, format="json")

    with patch.object(services, "lock_user", lock_user):
        threads = [_Thread(verify(client, "email", EMAIL)), _Thread(verify(again, "phone", PHONE))]
        for thread in threads:
            thread.start()
        answers = [thread.outcome() for thread in threads]
    assert not [resp for resp in answers if resp.status_code >= 500]
    assert 200 in {resp.status_code for resp in answers}
