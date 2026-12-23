"""A session is not created behind the back of whatever ends the sessions.

Another connection ends the user's sessions and does not commit; a sign-in
that passed its first check starts, is seen waiting for a lock, and must be
refused once the other side commits. And the reverse: whoever ends the
sessions waits for a session being created, and ends it too. Deterministic,
no repeats.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
"""
import threading
import time
from datetime import timedelta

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
