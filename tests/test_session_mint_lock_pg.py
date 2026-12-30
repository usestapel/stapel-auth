"""A session is not created behind the back of whatever ends the sessions.

Another connection ends the user's sessions and does not commit; a sign-in
that passed its first check starts, is seen waiting for a lock, and must be
refused once the other side commits. And the reverse: whoever ends the
sessions waits for a session being created, and ends it too. Deterministic,
no repeats.

A renewal and a logout of one session, in every order: nothing of the session
is accepted once both have answered, and its end is announced once.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
"""
import threading
import time
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.db import connection, transaction
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from stapel_auth import accounts
from stapel_auth.models import UserSession
from stapel_auth.sessions.services import SessionService, lock_user
from stapel_auth.tests.test_contact_lock_pg import WAIT, _Thread
from stapel_auth.tests.test_logout_names_a_session import (
    Signed,
    logout,
    refresh,
    revocations,
    usable,
)

User = get_user_model()

pytestmark = [
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
    ),
    pytest.mark.django_db(transaction=True),
]

EMAIL, PASSWORD = "person@example.com", "Owner-pass-123!"
AUTH = {
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_LEGACY_TOKEN_LOGIN": True,
    "AUTH_QR_LOGIN": True,
}


@pytest.fixture(autouse=True)
def _config():
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield


@pytest.fixture
def owner():
    client = APIClient()
    resp = client.post(reverse("password_register"), {"email": EMAIL, "password": PASSWORD})
    assert resp.status_code == 200, resp.content
    client.user = User.objects.get(pk=resp.data["user"]["id"])
    return client


def _waiting() -> bool:
    with connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM pg_locks WHERE NOT granted")
        return bool(cursor.fetchone()[0])


def _during(first, second):
    """*second*'s result, having shown that it waited while *first*, on
    another connection, had written and not committed."""
    held, release = threading.Event(), threading.Event()

    def hold():
        with transaction.atomic():
            first()
            held.set()
            assert release.wait(WAIT * 2)

    holder, waiter = _Thread(hold), _Thread(second)
    holder.start()
    try:
        assert held.wait(WAIT), holder.error
        waiter.start()
        deadline = time.monotonic() + WAIT
        while waiter.is_alive() and not _waiting() and time.monotonic() < deadline:
            time.sleep(0.02)
        waited = waiter.is_alive() and _waiting()
    finally:
        release.set()
        holder.outcome()
    return waiter.outcome(), waited


def _live(user):
    return UserSession.objects.filter(user=user, is_revoked=False).count()


def sign_out_everywhere(user):
    SessionService.revoke_all(user)


def handover(user):
    accounts.claim_by_proof(User.objects.get(pk=user.pk), "is_email_verified")


def password_change(user):
    fresh = User.objects.get(pk=user.pk)
    fresh.set_password("Another-pass-123!")
    fresh.save(update_fields=["password"])
    SessionService.revoke_all(fresh)


def scan(owner):
    key = owner.post(
        reverse("qr_generate"), {"type": "session_share", "allow_unauthenticated_scanner": True}, format="json"
    ).data["key"]

    def check(resp):
        assert resp.status_code == 404 and not resp.cookies

    return lambda: APIClient().get(reverse("qr_scan", kwargs={"key": key})), check


def poll(owner):
    device = APIClient()
    key = device.post(reverse("qr_generate"), {"type": "login_request"}, format="json").data["key"]
    assert owner.post(reverse("qr_confirm", kwargs={"key": key})).status_code == 200

    def check(resp):
        assert resp.data["status"] == "expired" and not resp.data.get("access_token")
        assert "stapel_jwt" not in resp.cookies

    return lambda: device.get(reverse("qr_status", kwargs={"key": key})), check


def _refused(resp):
    assert resp.status_code == 401 and "stapel_jwt" not in resp.cookies


def password_login(owner):
    body = {"login": EMAIL, "password": PASSWORD}
    return lambda: APIClient().post(reverse("password_login"), body), _refused


def token_login(owner):
    body = {"username": EMAIL, "password": PASSWORD}
    return lambda: APIClient().post(reverse("token_obtain_pair"), body), _refused


@pytest.mark.parametrize("sign_in,end", [
    (scan, sign_out_everywhere), (scan, handover),
    (poll, sign_out_everywhere), (poll, handover),
    (password_login, handover), (password_login, password_change),
    (token_login, handover), (token_login, password_change),
], ids=lambda v: v.__name__)
def test_no_session_is_left_by_a_sign_in_that_overlaps_the_end(owner, sign_in, end):
    call, check = sign_in(owner)
    resp, waited = _during(lambda: end(owner.user), call)
    assert _live(owner.user) == 0
    check(resp)
    assert waited, "the sign-in did not wait"


def test_ending_the_sessions_waits_for_one_being_created(owner):
    def create():
        lock_user(owner.user.pk)
        SessionService.create(
            owner.user, "jti-new", timezone.now() + timedelta(days=1), authenticated_at=None
        )

    _, waited = _during(create, lambda: SessionService.revoke_all(owner.user))
    assert _live(owner.user) == 0
    assert waited, "the end did not wait"


def assert_nothing_accepted(session, *answers):
    session.assert_over()
    assert not usable(session.access)
    assert refresh(session.refresh).status_code == 401
    for answer in answers:
        if answer.status_code == 200:
            assert not usable(answer.data["access"])
            assert refresh(answer.data["refresh"]).status_code == 401


def test_a_logout_during_a_renewal_waits_and_ends_what_it_issued():
    session = Signed()
    answers = []
    ended, waited = _during(
        lambda: answers.append(refresh(session.refresh)), lambda: logout(body=session.refresh)
    )
    assert waited
    assert ended.status_code == answers[0].status_code == 200
    assert_nothing_accepted(session, *answers)


def test_a_renewal_during_a_logout_waits_and_is_refused():
    """The logout has written the row and not blacklisted anything yet."""
    session = Signed()

    def row_only():
        with patch("stapel_auth.sessions.services.revoke_session_tokens", return_value=True):
            SessionService.revoke_session(session.user.sessions.get())

    renewed, waited = _during(row_only, lambda: refresh(session.refresh))
    assert waited
    assert renewed.status_code == 401
    assert logout(body=session.refresh).status_code == 200
    assert_nothing_accepted(session)


def test_a_renewal_that_commits_after_the_logout_found_the_session():
    session = Signed()
    found, go_on = threading.Event(), threading.Event()

    def before_the_write(execute, sql, params, many, context):
        if sql.startswith('UPDATE "user_sessions"') and not found.is_set():
            found.set()
            assert go_on.wait(WAIT)
        return execute(sql, params, many, context)

    def run():
        with connection.execute_wrapper(before_the_write):
            return logout(body=session.refresh)

    leaving = _Thread(run)
    leaving.start()
    try:
        assert found.wait(WAIT), leaving.error
        renewed = refresh(session.refresh)
        assert renewed.status_code == 200
    finally:
        go_on.set()
    assert leaving.outcome().status_code == 200
    assert_nothing_accepted(session, renewed)


def _two_at_once(write, first, second):
    """*first* and *second* on their own connections, each held right before
    *write* until the other is there too."""
    both = threading.Barrier(2, timeout=WAIT)
    held = threading.local()

    def before_the_write(execute, sql, params, many, context):
        if write(sql) and not getattr(held, "once", False):
            held.once = True
            both.wait()
        return execute(sql, params, many, context)

    def run(target):
        def inner():
            with connection.execute_wrapper(before_the_write):
                return target()
        return _Thread(inner)

    threads = [run(first), run(second)]
    for thread in threads:
        thread.start()
    return [thread.outcome() for thread in threads]


@pytest.mark.parametrize("other", ["a logout", "every session", "this device"])
def test_ending_a_session_twice_at_once_announces_it_once(other):
    session = Signed()
    row = session.user.sessions.get()
    second = {
        "a logout": lambda: logout(body=session.refresh),
        "every session": lambda: SessionService.revoke_all(session.user),
        "this device": lambda: SessionService.revoke_session(row),
    }[other]
    _two_at_once(
        lambda sql: sql.startswith('UPDATE "user_sessions"'),
        lambda: logout(body=session.refresh), second,
    )
    assert len(revocations(session.pk)) == 1
    assert_nothing_accepted(session)
