"""Every writer of a contact waits for that contact's lock, and then acts on
what the lock's holder wrote. One mailbox on a server that folds case by locale.

Another connection takes the advisory lock and writes, uncommitted, the row
that makes the difference; the writer starts, is seen waiting in ``pg_locks``,
and must answer from that row once it is committed. Without the lock it does
not wait and answers from what was there before: deterministic, no repeats.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
"""
import threading
import time
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection, transaction
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from stapel_auth import accounts
from stapel_auth.models import AuthenticatorChangeRequest, Organization, OrgMembership

User = get_user_model()

pytestmark = [
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
    ),
    pytest.mark.django_db(transaction=True),
]

VALUE = {"phone": "+13125550100", "email": "contested@example.com"}
OLD = {"phone": "+13125550199", "email": "old@example.com"}
PASSWORD = "Owner-pass-123!"
WAIT = 30
AUTH = {
    "AUTH_DELAYED_CONTACT_CHANGE": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_OAUTH_LOGIN": True,
    "AUTH_OAUTH_REGISTRATION": True,
    "AUTH_SSO_REGISTRATION": True,
    "AUTH_MAGIC_LINK_LOGIN": True,
    "AUTH_ADMIN_API": True,
    "OAUTH_PROVIDERS": {"test": {"client_id": "test-client-id", "client_secret": "s"}},
}


@pytest.fixture(autouse=True)
def _world():
    from stapel_auth.oauth_providers import OAuthUserData

    said = OAuthUserData(
        id="oid-1", email=VALUE["email"], username="x", avatar=None, email_verified=True
    )
    ok = {"success": True}
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH), \
         patch("stapel_auth.otp.services.PhoneVerificationService.verify_code", return_value=ok), \
         patch("stapel_auth.otp.services.EmailVerificationService.verify_code", return_value=ok), \
         patch("stapel_auth.oauth.services.OAuthService.get_user_data", return_value=said), \
         patch("stapel_auth.tasks.request_notification", return_value=True):
        yield


def _as(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _owner(**extra):
    return User.objects.create_user(
        username="owner", **{**OLD, "is_email_verified": True, "is_phone_verified": True, **extra}
    )


def _verified_holder(kind):
    """What the lock's holder writes: the contact now belongs to somebody."""
    User.objects.create_user(username="holder", **{kind: VALUE[kind], f"is_{kind}_verified": True})


def _holder_id():
    return str(User.objects.get(username="holder").pk)


# Each writer: prepare(kind) returns the call to make and the check of its
# answer, given that the contact went to "holder" while the call waited.


def _verify(kind, client=None, **extra):
    return (client or APIClient()).post(reverse(f"{kind}_verify"), {kind: VALUE[kind], "code": "123456", **extra})


def _signs_in_to_the_holder(resp):
    assert resp.status_code == 200, resp.content
    assert (resp.data["status"], resp.data["user"]["id"]) == ("LOGGED_IN", _holder_id())


def _refused(resp):
    assert resp.status_code == 409 and b"_taken" in resp.content, resp.content


def otp_verify(kind):
    return lambda: _verify(kind), _signs_in_to_the_holder


def signed_in_verify(kind):
    fields = {kind: None, f"is_{kind}_verified": False}
    client = _as(_owner(**fields))
    return lambda: _verify(kind, client, for_current_account=True), _refused


def guest_verify(kind):
    client = _as(User.create_anonymous_user())

    def check(resp):
        assert resp.status_code == 200, resp.content
        assert (resp.data["status"], resp.data["user"]["id"]) == ("MERGED", _holder_id())

    return lambda: _verify(kind, client), check


def password_registration(kind):
    body = {kind: VALUE[kind], "username": "typed", "password": PASSWORD}
    return lambda: APIClient().post(reverse("password_register"), body), _refused


def admin_create(kind):
    client = _as(User.objects.create_user(username="staff", is_staff=True))
    body = {kind: VALUE[kind], "username": "made"}
    return lambda: client.post(reverse("admin-users"), body, format="json"), _refused


def oauth_login(kind):
    body = {"provider": "test", "access_token": "tok"}
    return lambda: APIClient().post(reverse("oauth_login"), body), _signs_in_to_the_holder


def oauth_callback(kind):
    from stapel_auth import flow_binding
    from stapel_auth.oauth_providers import PROVIDER_REGISTRY, TestProvider

    PROVIDER_REGISTRY.setdefault("test", TestProvider())
    client = APIClient()
    nonce, digest = flow_binding.new_binding()
    client.cookies["stapel_flow_oauth"] = nonce
    cache.set("oauth_state:st", {
        "provider": "test", "binding": digest, "redirect_uri": "http://testserver/cb",
        "redirect_after": "", "user_id": None,
    }, 600)
    url = reverse("oauth_callback", kwargs={"provider": "test"})
    return lambda: client.get(url, {"code": "valid-code", "state": "st"}), _signs_in_to_the_holder


def login_grant(kind):
    from stapel_auth.login_grant.services import LoginGrantService

    token = LoginGrantService.issue(email=VALUE["email"], create_if_missing=True)

    def check(result):
        user, created = result
        assert (str(user.pk), created) == (_holder_id(), False)

    return lambda: LoginGrantService.exchange(token), check


def instant_change(kind):
    from stapel_auth.otp.services import AuthenticatorChangeService as Service

    user, service = _owner(), Service()
    token = service.verify_old_otp(user, kind, "123456")["change_token"]
    marker = service._unproven_marker(token, VALUE[kind])
    AuthenticatorChangeRequest.objects.update(new_value=marker)

    def check(result):
        assert result == {"error": "not_available"}
        assert AuthenticatorChangeRequest.objects.get().status == "failed"

    return lambda: service.verify_new_and_apply(user, kind, VALUE[kind], "123456", token), check


def delayed_request(kind):
    from stapel_auth.otp.services import AuthenticatorChangeService

    user = _owner()

    def check(result):
        assert result == {"error": "not_available"}
        assert not AuthenticatorChangeRequest.objects.exists()

    service = AuthenticatorChangeService()
    return lambda: service.initiate_delayed(user, kind, VALUE[kind], code="123456"), check


def delayed_apply(kind):
    from stapel_auth.tasks import execute_pending_changes

    now = timezone.now()
    AuthenticatorChangeRequest.objects.create(
        user=_owner(), change_type=kind, old_value=OLD[kind], new_value=VALUE[kind],
        new_value_proved_at=now, scheduled_at=now - timedelta(minutes=1), notification_day_13_sent=True,
    )

    def check(applied):
        assert applied == 0
        assert AuthenticatorChangeRequest.objects.get().status == "failed"

    return execute_pending_changes, check


def sso_login(kind):
    from stapel_auth.sso_service import SSOUserService

    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    attrs = {"email": VALUE["email"], "first_name": "", "last_name": "", "subject_id": "s-1"}

    def check(result):
        user, created = result
        assert (str(user.pk), created) == (_holder_id(), False)
        assert OrgMembership.objects.get(org=org).user_id == user.pk

    return lambda: SSOUserService.get_or_create_user(org, attrs), check


BOTH = (
    otp_verify, signed_in_verify, guest_verify, password_registration, admin_create,
    instant_change, delayed_request, delayed_apply,
)
EMAIL_ONLY = (oauth_login, oauth_callback, login_grant, sso_login)
WRITERS = [(w, k) for w in BOTH for k in ("phone", "email")] + [(w, "email") for w in EMAIL_ONLY]


class _Thread(threading.Thread):
    def __init__(self, call):
        super().__init__(daemon=True)
        self.call, self.result, self.error = call, None, None

    def run(self):
        try:
            self.result = self.call()
        except BaseException as exc:  # noqa: BLE001 - re-raised by outcome()
            self.error = exc
        finally:
            connection.close()

    def outcome(self):
        self.join(WAIT)
        assert not self.is_alive(), "still running"
        if self.error is not None:
            raise self.error
        return self.result


def _someone_waits_for(key):
    """A connection waits for the advisory lock *key* (its two halves)."""
    unsigned = key % 2**64
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted"
            " AND classid::bigint = %s AND objid::bigint = %s",
            [unsigned >> 32, unsigned & 0xFFFFFFFF],
        )
        return bool(cursor.fetchone()[0])


def _behind_the_lock(kind, call, meanwhile):
    """*call*'s result, having shown that it waited for the lock of *kind*'s
    contact while another connection held it and wrote *meanwhile*."""
    key = accounts.contact_lock_key(kind, VALUE[kind])
    held, release = threading.Event(), threading.Event()

    def hold():
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
            meanwhile()
            held.set()
            assert release.wait(WAIT * 2)

    holder, writer = _Thread(hold), _Thread(call)
    holder.start()
    try:
        assert held.wait(WAIT), holder.error
        writer.start()
        deadline = time.monotonic() + WAIT
        while writer.is_alive() and not _someone_waits_for(key) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert writer.is_alive() and _someone_waits_for(key), "the writer did not wait for the lock"
        writer.join(0.3)
        assert writer.is_alive(), "the writer went on without the lock"
    finally:
        release.set()
        holder.outcome()
    return writer.outcome()


@pytest.mark.parametrize("writer,kind", WRITERS, ids=lambda v: getattr(v, "__name__", v))
def test_a_writer_waits_and_acts_on_what_the_holder_wrote(writer, kind):
    call, check = writer(kind)
    check(_behind_the_lock(kind, call, lambda: _verified_holder(kind)))
    [holder] = User.objects.filter(**{kind: VALUE[kind]})
    assert holder.username == "holder"


def test_a_magic_link_waits_and_is_refused_once_the_mailbox_moved():
    from stapel_auth.magic_link.services import MagicLinkService

    user = User.objects.create_user(username="linked", email=VALUE["email"])
    token = MagicLinkService.create(user)
    resp = _behind_the_lock(
        "email",
        lambda: APIClient().get(reverse("magic_verify"), {"token": token}),
        lambda: User.objects.filter(pk=user.pk).update(email=None),
    )
    assert "invalid_link" in resp["Location"]
    user.refresh_from_db()
    assert not user.is_email_verified


def test_provisioning_waits_and_never_displaces_the_holder():
    from stapel_auth.functions import provision_user

    payload = {
        "username": "acme/ann", "password": PASSWORD, "email": VALUE["email"], "first_login_policies": [],
    }
    result = _behind_the_lock("email", lambda: provision_user(payload), lambda: _verified_holder("email"))
    issued = User.objects.get(pk=result["user_id"])
    assert not issued.is_email_verified
    assert accounts.account_for_proof("email", VALUE["email"]).username == "holder"


# ── the order of the locks ───────────────────────────────────────────────────


def _transactions(queries):
    """The statements of each transaction, split at BEGIN."""
    parts = [[]]
    for captured in queries:
        if captured["sql"].startswith("BEGIN"):
            parts.append([])
        parts[-1].append(captured["sql"])
    return parts


def _lock_order(statements):
    """``contact`` / ``user`` / ``rows`` in the order a transaction first takes
    them: the contact's advisory lock, the row of a user, and a session or
    change-request row."""
    users = f'"{User._meta.db_table}"'
    rows = ('"user_sessions"', '"authenticator_change_requests"')
    order = []
    for sql in statements:
        kind = None
        if "pg_advisory_xact_lock" in sql:
            kind = "contact"
        elif sql.startswith(f"UPDATE {users}") or (f"FROM {users}" in sql and "FOR NO KEY UPDATE" in sql):
            kind = "user"
        elif any(sql.startswith(f"UPDATE {t}") or (f"FROM {t}" in sql and "FOR UPDATE" in sql) for t in rows):
            kind = "rows"
        if kind and kind not in order:
            order.append(kind)
    return order


def handover(kind):
    """The proof of an e-mail that takes over a password registration."""
    APIClient().post(reverse("password_register"), {"email": VALUE["email"], "password": PASSWORD})

    def check(resp):
        assert resp.data["status"] == "LOGGED_IN"

    return lambda: _verify("email"), check


@pytest.mark.parametrize("writer,kind", [*WRITERS, (handover, "email")], ids=lambda v: getattr(v, "__name__", v))
def test_every_path_takes_the_contact_then_the_user_then_the_users_rows(writer, kind):
    """Two paths that take two of these locks in opposite orders can wait for
    each other for ever; with one order they cannot."""
    from django.test.utils import CaptureQueriesContext

    call, _ = writer(kind)
    with CaptureQueriesContext(connection) as captured:
        call()
    orders = [_lock_order(t) for t in _transactions(captured.captured_queries)]
    assert any("contact" in order for order in orders)
    for order in orders:
        assert order == [k for k in ("contact", "user", "rows") if k in order], orders
    if writer in (handover, delayed_apply):
        assert ["contact", "user", "rows"] in orders


# ── one mailbox ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stored,typed", [
    ("victim@example.com", "vıctim@example.com"),
    ("admins@example.com", "adminſ@example.com"),
])
def test_a_look_alike_address_is_not_an_ascii_accounts_mailbox(stored, typed):
    with connection.cursor() as cursor:
        cursor.execute("SELECT upper(%s) = upper(%s)", [stored, typed])
        assert cursor.fetchone()[0], "this server's locale does not fold the two: the test shows nothing"
    account = User.objects.create_user(username="ascii", email=stored, is_email_verified=True)
    assert not accounts.users_by_email(typed).exists()
    resp = APIClient().post(reverse("email_verify"), {"email": typed, "code": "123456"})
    assert resp.status_code in (200, 400), resp.content
    if resp.status_code == 200:
        assert resp.data["user"]["id"] != str(account.pk)


def test_an_address_matches_itself_in_any_case():
    user = User.objects.create_user(username="jd", email="John.Doe@Example.com", is_email_verified=True)
    other = User.objects.create_user(username="ae", email="Äpfel@example.com")
    assert accounts.users_by_email("john.doe@example.com").get() == user
    assert accounts.users_by_email("äpfel@example.com").get() == other


@pytest.mark.parametrize("kind", ["phone", "email"])
def test_an_earlier_token_waits_for_a_change_and_does_not_undo_it(kind):
    """The stored value is read under the row's lock, not before it."""
    user = _owner()
    stale = User.objects.get(pk=user.pk)
    setattr(stale, kind, {"phone": "+13125550177", "email": "older@example.com"}[kind])
    errors = []

    def write():
        try:
            with transaction.atomic():
                stale.save(update_fields=[kind])
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            connection.close()

    with transaction.atomic():
        User.objects.filter(pk=user.pk).update(**{kind: VALUE[kind]})
        thread = threading.Thread(target=write)
        thread.start()
        deadline = time.monotonic() + WAIT
        waiting = 0
        while not waiting and time.monotonic() < deadline:
            with connection.cursor() as cursor:
                cursor.execute("SELECT count(*) FROM pg_locks WHERE NOT granted")
                waiting = cursor.fetchone()[0]
        assert waiting
    thread.join(WAIT)
    assert not thread.is_alive() and errors == []
    user.refresh_from_db()
    assert getattr(user, kind) == VALUE[kind]
