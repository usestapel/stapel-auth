"""What is decided about an account is decided on the row as it is once locked.

``between`` runs another request's change right before this request takes the
user's row lock: after the row was read, before it is written.
"""
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model, hashers
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth import accounts, staff_roles
from stapel_auth.models import StaffRoleAssignment, UserSession
from stapel_auth.sessions import services
from stapel_auth.tests.test_inactive_accounts import (
    CODE,
    CONTACT,
    DOORS,
    EMAIL,
    OTHER_PASSWORD,
    PASSWORD,
    PHONE,
    STALE,
    STALE_REDIRECT,
    _assert_refused,
    _code,
    _config,  # noqa: F401  (the fixture that switches the doors on)
    _deactivate,
    _erase,
    _everything,
    _events,
    _guest,
    _repassword,
    _row,
)

User = get_user_model()
pytestmark = pytest.mark.django_db


@contextmanager
def between(change):
    real, pending = services.lock_user, [change]

    def lock_user(user_id):
        if pending:
            pending.pop()()
        return real(user_id)

    with patch.object(services, "lock_user", lock_user):
        yield
    assert not pending, "the request took no lock"


# ── a proof ──────────────────────────────────────────────────────────────────


def _proves_a_phone(pk):
    User.objects.filter(pk=pk).update(phone=PHONE, is_phone_verified=True)


def _becomes_staff(pk):
    User.objects.filter(pk=pk).update(is_staff=True)


def _enrols_totp(pk):
    from stapel_auth.models import TOTPDevice

    TOTPDevice.objects.create(user_id=pk, secret="A" * 32, is_active=True)


@pytest.mark.parametrize("change", [_proves_a_phone, _becomes_staff, _enrols_totp])
@pytest.mark.parametrize("name", ["email code", "oauth login", "oauth callback", "login grant", "magic link"])
def test_an_account_that_stopped_accepting_the_proof_is_not_handed_over(name, change):
    row = _row("own", active=True, password=PASSWORD, email=EMAIL)
    present = DOORS[name][0](APIClient(), row)
    with between(lambda: change(row.pk)):
        resp = present()
    _assert_refused(resp, STALE_REDIRECT if name in ("oauth callback", "magic link") else STALE)
    # On one connection the refusal rolls the change back too; the PostgreSQL
    # test (test_decided_under_the_lock_pg) has it in another transaction.
    after = User.objects.get(pk=row.pk)
    assert (after.password, after.email, after.is_email_verified) == (row.password, EMAIL, False)
    assert User.objects.count() == 1 and not UserSession.objects.exists()
    assert not _events("user.account_claimed") and not _events("user.contact_released")


def test_a_contact_proved_meanwhile_is_not_taken_off():
    """Written past the contact's lock, as a host's own admin would."""
    row = _row("own", active=True, password=PASSWORD, phone=PHONE)
    present = _code("phone")(APIClient(), None)
    with between(lambda: User.objects.filter(pk=row.pk).update(is_phone_verified=True)):
        assert present().status_code == 200
    row.refresh_from_db()
    assert row.phone == PHONE and not _events("user.contact_released")


def test_a_guest_is_locked_before_the_account_it_is_folded_into():
    """The order of a promotion, which locks the guest and then the row that
    loses the contact: two requests of one person do not wait for each other."""
    client, guest = _guest()
    owner = _row("owner", active=True, email=EMAIL, is_email_verified=True)
    present, real, order = _code("email")(client, None), services.lock_user, []

    def lock_user(user_id):
        order.append(str(user_id))
        return real(user_id)

    with patch.object(services, "lock_user", lock_user):
        assert present().data["status"] == "MERGED"
    assert list(dict.fromkeys(order)) == [str(guest.pk), str(owner.pk)]


# ── a password hash that is upgraded on use ──────────────────────────────────


@pytest.fixture
def pbkdf2():
    with override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.PBKDF2PasswordHasher"]):
        yield


def _with_an_outdated_hash():
    row = _row("own", active=True, password=PASSWORD, email=EMAIL, is_email_verified=True)
    old = hashers.PBKDF2PasswordHasher().encode(PASSWORD, "saltsaltsaltsaltsaltsa", 1000)
    User.objects.filter(pk=row.pk).update(password=old)
    return User.objects.get(pk=row.pk)


@contextmanager
def _once_the_outdated_hash_matched(change):
    real, pending = hashers.PBKDF2PasswordHasher.verify, [change]

    def verify(self, raw, encoded):
        matched = real(self, raw, encoded)
        if pending and "$1000$" in encoded:
            pending.pop()()
        return matched

    with patch.object(hashers.PBKDF2PasswordHasher, "verify", verify):
        yield
    assert not pending


def _login():
    return APIClient().post(reverse("password_login"), {"login": EMAIL, "password": PASSWORD}, format="json")


def _login_by_name():
    return APIClient().post(reverse("password_login"), {"login": "own", "password": PASSWORD}, format="json")


@pytest.mark.parametrize("change", [_repassword, _erase, _deactivate])
@pytest.mark.parametrize("login", [_login, _login_by_name])
def test_a_new_hash_is_not_written_over_a_change(pbkdf2, login, change):
    row, seen = _with_an_outdated_hash(), []

    def meanwhile():
        change(row.pk)
        seen.append(User.objects.filter(pk=row.pk).values().get())

    with _once_the_outdated_hash_matched(meanwhile):
        assert login().status_code == 401
    assert [User.objects.filter(pk=row.pk).values().get()] == seen


@pytest.mark.parametrize("change", [_repassword, _erase, _deactivate])
def test_the_check_of_the_old_password_writes_no_hash_over_a_change(pbkdf2, change):
    from stapel_auth.password.services import PasswordService
    from stapel_auth.sessions.guard import SessionIssuanceDenied

    row, seen = _with_an_outdated_hash(), []

    def meanwhile():
        change(row.pk)
        seen.append(User.objects.filter(pk=row.pk).values().get())

    with _once_the_outdated_hash_matched(meanwhile), pytest.raises(SessionIssuanceDenied):
        PasswordService.change_via_old(row, PASSWORD, "Another-pass-123!")
    assert [User.objects.filter(pk=row.pk).values().get()] == seen


@pytest.mark.parametrize("login", [_login, _login_by_name])
def test_an_outdated_hash_is_still_upgraded(pbkdf2, login):
    row = _with_an_outdated_hash()
    assert login().status_code == 200
    after = User.objects.get(pk=row.pk)
    assert after.password != row.password and "$1000$" not in after.password
    assert hashers.check_password(PASSWORD, after.password)


def test_two_sign_ins_that_upgrade_one_hash_both_succeed(pbkdf2):
    _with_an_outdated_hash()
    answers = []
    with _once_the_outdated_hash_matched(lambda: answers.append(_login().status_code)):
        answers.append(_login().status_code)
    assert answers == [200, 200]


# ── staff roles ──────────────────────────────────────────────────────────────


@pytest.fixture
def staff():
    with patch.object(staff_roles, "_registry_roles", lambda: {"ra": 1, "rb": 1}):
        yield _row("staff", active=True, is_staff=True)


def test_two_roles_changed_at_once_are_both_on_the_account(staff):
    def other():
        StaffRoleAssignment.objects.create(user_id=staff.pk, role_name="rb")

    real, pending = accounts.lock_row, [other]

    def lock_row(user):
        # The last lock before the field is written.
        if pending and StaffRoleAssignment.objects.filter(user=staff).exists():
            pending.pop()()
        return real(user)

    with patch.object(accounts, "lock_row", lock_row):
        staff_roles.assign_staff_role(User.objects.get(pk=staff.pk), "ra")
    assert not pending
    assert User.objects.get(pk=staff.pk).staff_roles == ["ra", "rb"]


def test_no_role_goes_to_an_account_that_stopped_being_staff(staff):
    stale = User.objects.get(pk=staff.pk)
    User.objects.filter(pk=staff.pk).update(is_staff=False)
    with pytest.raises(staff_roles.StaffRoleTargetNotStaffError):
        staff_roles.assign_staff_role(stale, "ra")
    assert not StaffRoleAssignment.objects.exists() and not _events("staff.role.assigned")


# ── an account stored with an empty password ─────────────────────────────────


@pytest.mark.parametrize("kind", ["email", "phone"])
def test_an_account_with_an_empty_stored_password_goes_on(kind):
    other = "phone" if kind == "email" else "email"
    client = APIClient()
    assert _code(other)(client, None)().status_code == 200
    User.objects.update(password="")
    body = {kind: CONTACT[kind], "for_current_account": True}
    client.post(reverse(f"{kind}_request"), body, format="json")
    resp = client.post(reverse(f"{kind}_verify"), {**body, "code": CODE}, format="json")
    assert resp.status_code == 200, resp.content
    row = User.objects.get()
    assert getattr(row, kind) == CONTACT[kind]
    assert row.password.startswith("!") and not row.has_usable_password()


@pytest.mark.parametrize("door", ["email code", "magic link", "oauth login"])
def test_a_proof_opens_an_account_with_an_empty_stored_password(door):
    row = _row("own", active=True, email=EMAIL)
    User.objects.filter(pk=row.pk).update(password="")
    present = DOORS[door][0](APIClient(), User.objects.get(pk=row.pk))
    resp = present()
    assert resp.status_code in (200, 302) and "error=" not in resp.headers.get("Location", "")
    assert UserSession.objects.filter(user=row, is_revoked=False).count() == 1


# ── deactivate and reactivate ────────────────────────────────────────────────


def test_an_erased_account_is_not_reactivated():
    from stapel_auth.activation import reactivate_user

    row = _row("own", password=PASSWORD, email="own@example.com")
    stale = User.objects.get(pk=row.pk)
    _erase(row.pk)
    before = _everything()
    assert reactivate_user(stale) is False
    assert reactivate_user(User.objects.get(pk=row.pk)) is False
    assert _everything() == before and not _events("user.reactivated")


def test_a_stale_copy_of_the_account_decides_nothing():
    from stapel_auth.activation import deactivate_user, reactivate_user

    row = _row("own", active=True, password=PASSWORD)
    stale = User.objects.get(pk=row.pk)
    _repassword(row.pk)
    assert deactivate_user(stale) is True
    assert deactivate_user(User.objects.get(pk=row.pk)) is False
    assert len(_events("user.deactivated")) == 1
    assert User.objects.get(pk=row.pk).check_password(OTHER_PASSWORD)
    stale = User.objects.get(pk=row.pk)
    assert reactivate_user(User.objects.get(pk=row.pk)) is True
    assert reactivate_user(stale) is False
    assert len(_events("user.reactivated")) == 1
