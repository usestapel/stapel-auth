"""A proof of a contact an inactive account holds.

An inactive account is not signed in to, changed or brought back by a proof.
A guest row that never proved the contact gives it up to the person who does;
every other inactive account keeps it, and the proof is refused before
anything is written. ``DOORS`` takes both rules through every route that
accepts a proof or hands out a session for one.
"""
import json
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import pytest
from django.apps import apps
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient
from rest_framework.views import APIView
from stapel_core.django.outbox.models import OutboxEvent
from stapel_core.gdpr.identity import anonymize_identity

from stapel_auth import accounts
from stapel_auth.models import (
    AuthAuditLog,
    Organization,
    ReleasedLogin,
    SSOConfig,
    UserMerge,
    UserSession,
    UserSignup,
)
from stapel_auth.otp.services import merge_anonymous_into

User = get_user_model()

EMAIL, PHONE = "test-oauth@example.com", "+13125550100"  # what the test OAuth provider answers
CONTACT = {"email": EMAIL, "phone": PHONE}
CODE, PASSWORD = "0000", "Owner-pass-123!"
AUTH = {
    "AUTH_ANONYMOUS": True,
    "AUTH_ANONYMOUS_REGISTRATION": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_PASSWORD_RESET": True,
    "AUTH_OAUTH_LOGIN": True,
    "AUTH_OAUTH_REGISTRATION": True,
    "AUTH_SSO_LOGIN": True,
    "AUTH_SSO_REGISTRATION": True,
    "AUTH_MAGIC_LINK": True,
    "AUTH_LOGIN_GRANT": True,
    "AUTH_QR_LOGIN": True,
    "USE_MOCK_SMS_OTP": True,
    "USE_MOCK_EMAIL_OTP": True,
    "MOCK_OTP_CODE": CODE,
    "OTP_RESEND_COOLDOWN": 0,
    "OTP_RATE_LIMIT_PER_HOUR": 0,
    "OAUTH_PROVIDERS": {"test": {"client_id": "c", "client_secret": "s"}},
}
KINDS = pytest.mark.parametrize("kind", ["email", "phone"])
#: What a settings screen sends; without it a signed-in account is refused.
SETTINGS = {"for_current_account": True}
CALLERS = pytest.mark.parametrize("caller", ["signed out", "guest"])

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    from stapel_auth.oauth_providers import PROVIDER_REGISTRY, TestProvider

    cache.clear()
    PROVIDER_REGISTRY.setdefault("test", TestProvider())
    with override_settings(URL_PREFIX="", FRONTEND_URL="https://app.example", DEBUG=True, STAPEL_AUTH=AUTH):
        yield
    cache.clear()


def _row(name="inactive", active=False, password=None, **fields):
    user = User(username=name, **fields)
    user.set_password(password)
    user.save()
    if not active:
        User.objects.filter(pk=user.pk).update(is_active=False)
        user.refresh_from_db()
    return user


def _caller(caller):
    client = APIClient()
    if caller == "guest":
        assert client.post(reverse("anonymous"), {}, format="json").status_code in (200, 201)
    return client


def _everything():
    """Every row of every table, but for what stapel-core writes when it
    authenticates the caller of any request: its Django session, and
    ``updated_at`` and ``last_login`` of its own (active) row."""
    return {
        (model._meta.label, row["pk"]): row
        for model in apps.get_models()
        if model._meta.managed and not model._meta.proxy and model._meta.label != "sessions.Session"
        for row in (
            {
                name: value for name, value in values.items()
                if not (model is User and values["is_active"] and name in ("updated_at", "last_login"))
            }
            for values in model._base_manager.values("pk", *[f.attname for f in model._meta.concrete_fields])
        )
    }


def _changes(before, after):
    return {
        (label, column or ("row added" if key not in before else "row removed"))
        for key in before.keys() | after.keys() if before.get(key) != after.get(key)
        for label in [key[0]]
        for column in (
            [c for c in after[key] if after[key][c] != before[key][c]] if key in before and key in after else [None]
        )
    }


def _events(name):
    return [json.loads(row.event_json)["payload"] for row in OutboxEvent.objects.filter(topic=name)]


# ── the doors: each prepares, and answers the step that presents the proof ───


def _code(kind, **extra):
    def door(client, holder):
        body = {kind: CONTACT[kind], **extra}
        assert client.post(reverse(f"{kind}_request"), body, format="json").status_code == 200
        return lambda: client.post(reverse(f"{kind}_verify"), {**body, "code": CODE}, format="json")
    return door


def _reset(kind):
    def door(client, holder):
        body = {kind: CONTACT[kind]}
        client.post(reverse(f"password_reset_{kind}_request"), body, format="json")
        return lambda: client.post(
            reverse(f"password_reset_{kind}_verify"),
            {**body, "code": CODE, "new_password": "Another-pass-123!"}, format="json",
        )
    return door


def _oauth_login(client, holder):
    from stapel_auth.oauth_providers import OAuthUserData

    data = OAuthUserData(
        id="test-oauth-user-1", email=EMAIL, username="p", avatar=None, email_verified=True
    )

    def fire():
        with patch("stapel_auth.oauth.services.OAuthService.get_user_data", return_value=data):
            return client.post(
                reverse("oauth_login"), {"provider": "test", "access_token": "t"}, format="json"
            )
    return fire


def _oauth_callback(client, holder):
    started = client.get(reverse("oauth_authorize", kwargs={"provider": "test"}), {"redirect_after": "/in"})
    state = parse_qs(urlparse(started["Location"]).query)["state"][0]
    return lambda: client.get(
        reverse("oauth_callback", kwargs={"provider": "test"}), {"code": "valid-code", "state": state}
    )


def _sso(client, holder):
    from stapel_auth.sso_service import SAMLService

    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    SSOConfig.objects.create(
        org=org, protocol=SSOConfig.PROTOCOL_SAML, is_active=True, saml_entity_id="https://idp.example",
        saml_sso_url="https://idp.example/sso", saml_x509_cert="x",
    )
    attrs = {"email": EMAIL, "first_name": "New", "last_name": "Name", "subject_id": "s-1"}

    def fire():
        with patch.object(SAMLService, "parse_response", return_value=attrs):
            return client.post(reverse("sso_saml_acs", kwargs={"slug": "org"}), {"SAMLResponse": "x"})
    return fire


def _grant(client, holder):
    from stapel_auth.login_grant.services import issue_login_grant

    token = issue_login_grant(email=EMAIL, create_if_missing=True)
    return lambda: client.post(reverse("grant_exchange"), {"grant_token": token}, format="json")


def _magic(client, holder):
    from stapel_auth.magic_link.services import MagicLinkService

    token = MagicLinkService.create(holder)
    return lambda: client.get(reverse("magic_verify"), {"token": token})


def _qr(client, holder):
    """A key the account's own live session created before it was switched off."""
    User.objects.filter(pk=holder.pk).update(is_active=True)
    owner = APIClient()
    signed_in = owner.post(
        reverse("password_login"), {"login": holder.username, "password": PASSWORD}, format="json"
    )
    assert signed_in.status_code == 200, signed_in.content
    made = owner.post(
        reverse("qr_generate"),
        {"type": "session_share", "allow_unauthenticated_scanner": True}, format="json",
    )
    assert made.status_code in (200, 201), made.content
    User.objects.filter(pk=holder.pk).update(is_active=False)
    return lambda: client.get(reverse("qr_scan", kwargs={"key": made.data["key"]}))


JSON = ("json", 401, "error.401.account_disabled")
REDIRECT = ("redirect", 302, "error=account_disabled")
#: door -> (kind of contact, how it refuses). A grant and a link answer as a
#: spent one does: their holder is told nothing about the account.
DOORS = {
    "email code": (_code("email"), "email", JSON),
    "phone code": (_code("phone"), "phone", JSON),
    "password reset by email": (_reset("email"), "email", JSON),
    "password reset by phone": (_reset("phone"), "phone", JSON),
    "oauth login": (_oauth_login, "email", JSON),
    "oauth callback": (_oauth_callback, "email", REDIRECT),
    "sso": (_sso, "email", REDIRECT),
    "login grant": (_grant, "email", ("json", 400, "error.400.grant_invalid")),
    "magic link": (_magic, "email", ("redirect", 302, "error=invalid_link")),
    "qr": (_qr, "email", REDIRECT),
}
#: Doors that look only for accounts that proved the contact.
PROVED_ONLY = {"password reset by email", "password reset by phone"}

REFUSING = {
    "registered, unverified": {"is_anonymous": False, "verified": False},
    "registered, verified": {"is_anonymous": False, "verified": True},
    "guest, verified": {"is_anonymous": True, "verified": True},
}


#: Doors that end in a session record the refusal: one ``login_denied`` audit
#: row on the inactive account. The others answered before one was asked for.
AUDITED = {
    "email code": "otp_email",
    "phone code": "otp_phone",
    "password reset by email": "password_reset",
    "password reset by phone": "password_reset",
    "oauth login": "oauth_login",
    "oauth callback": "oauth_callback",
    "qr": "qr_session_share",
}

#: Doors that keep a ``LoginAttempt`` for every proof they took. Its type is
#: ``success`` (the code was right); only ``failed`` ones are ever counted.
ATTEMPTED = {"email code", "phone code", "oauth login", "oauth callback"}


def _refuse_without_a_trace(name, holder, present, expected):
    """The answer, and that nothing but the named records came of it."""
    before = _everything()
    with patch("stapel_core.notifications.request_notification") as notify:
        resp = present()
    after = _everything()
    _assert_refused(resp, expected)
    denied = {
        key: row for key, row in after.items()
        if key not in before and key[0] == "authentication.AuthAuditLog"
        and row["event_type"] == "login_denied"
    }
    assert [(row["user_id"], row["metadata"]) for row in denied.values()] == [
        (holder.pk, {"reason": "error.401.account_disabled", "path": path})
        for path in [AUDITED.get(name)] if path
    ]
    attempts = {
        key: row for key, row in after.items()
        if key not in before and key[0] == "authentication.LoginAttempt"
    }
    identifier = str(holder.pk) if name.startswith("oauth") else CONTACT[DOORS[name][1]]
    assert [(row["identifier"], row["attempt_type"]) for row in attempts.values()] == (
        [(identifier, "success")] if name in ATTEMPTED else []
    )
    known = denied.keys() | attempts.keys()
    assert _changes(before, {key: row for key, row in after.items() if key not in known}) == set()
    assert not notify.called


def _assert_refused(resp, expected):
    form, status, text = expected
    assert resp.status_code == status, getattr(resp, "content", resp)
    assert text in (resp["Location"] if form == "redirect" else resp.content.decode())


@CALLERS
@pytest.mark.parametrize("shape", REFUSING)
@pytest.mark.parametrize("name", DOORS)
def test_a_refusal_writes_nothing(name, shape, caller):
    prepare, kind, expected = DOORS[name]
    fields = REFUSING[shape]
    if name in PROVED_ONLY and not fields["verified"]:
        pytest.skip("the door does not look at an unproved contact")
    if name == "qr" and caller == "guest":
        pytest.skip("a scanner with another session is a conflict, not a sign-in")
    holder = _row(
        password=PASSWORD, is_anonymous=fields["is_anonymous"],
        **{kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: fields["verified"]},
    )
    client = _caller(caller)
    present = prepare(client, holder)
    if name == "magic link" and caller == "guest":
        expected = ("redirect", 302, "error=account_conflict")  # the link is another account's
    _refuse_without_a_trace(name, holder, present, expected)


@pytest.mark.parametrize("name", ["oauth login", "oauth callback", "sso"])
@CALLERS
def test_a_provider_identity_of_an_inactive_account_is_refused_without_a_write(name, caller):
    holder = _row(email="else@example.com", is_email_verified=True, oauth_provider="test", oauth_id="test-oauth-user-1")
    client = _caller(caller)
    prepare, _, expected = DOORS[name]
    present = prepare(client, holder)
    if name == "sso":
        from stapel_auth.models import OrgMembership

        OrgMembership.objects.create(user=holder, org=Organization.objects.get(), sso_subject_id="s-1")
    _refuse_without_a_trace(name, holder, present, expected)


@KINDS
def test_a_refused_code_is_spent(kind):
    _row(**{kind: CONTACT[kind]})
    client = APIClient()
    present = _code(kind)(client, None)
    _assert_refused(present(), JSON)
    again = present()
    assert again.status_code == 400, again.content


@KINDS
def test_a_signed_in_account_cannot_take_the_contact_of_a_refusing_row(kind):
    holder = _row(**{kind: CONTACT[kind]})
    other = "phone" if kind == "email" else "email"
    client = APIClient()
    _code(other)(client, None)()
    before = _everything()
    resp = client.post(reverse(f"{kind}_request"), {kind: CONTACT[kind]}, format="json")
    assert resp.status_code == 409
    assert _changes(before, _everything()) == set()
    holder.refresh_from_db()
    assert getattr(holder, kind) == CONTACT[kind]


@KINDS
@pytest.mark.parametrize("shape", REFUSING)
def test_a_contact_change_does_not_take_the_contact_of_a_refusing_row(kind, shape):
    from stapel_auth.otp.services import AuthenticatorChangeService

    fields = REFUSING[shape]
    _row(**{
        kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: fields["verified"],
        "is_anonymous": fields["is_anonymous"],
    })
    user = _row("asking", active=True)
    before = _everything()
    with accounts.contact_transaction((kind, CONTACT[kind])):
        assert not AuthenticatorChangeService.apply_if_available(user, kind, CONTACT[kind])
    assert _changes(before, _everything()) == set()


def test_the_two_writers_refuse_an_inactive_row():
    from stapel_auth.sessions.guard import SessionIssuanceDenied

    holder = _row(email=EMAIL)
    guest = _row("guest", active=True, is_anonymous=True)
    before = _everything()
    with pytest.raises(SessionIssuanceDenied):
        accounts.claim_by_proof(holder, "is_email_verified")
    with pytest.raises(SessionIssuanceDenied):
        merge_anonymous_into(guest.pk, holder, "is_email_verified")
    assert _changes(before, _everything()) == set()


@pytest.mark.parametrize("shape", REFUSING)
def test_a_magic_link_request_answers_alike_whoever_holds_the_address(shape):
    """An address of a refusing account, with an active one behind it that a
    link would otherwise reach, an address that gets a link, and an unknown
    one; and the same again once the hourly cap is spent."""
    fields = REFUSING[shape]
    _row(email=EMAIL, is_email_verified=fields["verified"], is_anonymous=fields["is_anonymous"])
    _row("behind", active=True, email=EMAIL)
    _row("reached", active=True, email="reached@example.com")
    sent, answers = {}, {}
    with override_settings(STAPEL_AUTH={**AUTH, "MAGIC_LINK_RATE_LIMIT_PER_HOUR": 1}):
        for address in (EMAIL, "reached@example.com", "nobody@example.com"):
            with patch("stapel_core.notifications.request_notification") as notify:
                answers[address] = [
                    (resp.status_code, resp.content, dict(resp.headers), resp.cookies.output())
                    for resp in (
                        APIClient().post(reverse("magic_request"), {"email": address}, format="json")
                        for _ in range(2)
                    )
                ]
            sent[address] = notify.call_count
    assert sent == {EMAIL: 0, "reached@example.com": 1, "nobody@example.com": 0}
    assert [status for status, *_ in answers[EMAIL]] == [200, 429]
    assert answers[EMAIL] == answers["reached@example.com"] == answers["nobody@example.com"]


@KINDS
def test_a_due_change_is_not_applied_to_an_account_that_became_inactive(kind):
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.models import AuthenticatorChangeRequest
    from stapel_auth.tasks import execute_pending_changes

    now = timezone.now()
    row = _row(**{kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: True})
    new = "+13125550199" if kind == "phone" else "new@example.com"
    other = _row("beside", active=True, **{kind: new})
    request = AuthenticatorChangeRequest.objects.create(
        user=row, change_type=kind, old_value=CONTACT[kind], new_value=new,
        scheduled_at=now - timedelta(minutes=1), new_value_proved_at=now, notification_day_13_sent=True,
    )
    before = User.objects.filter(pk=row.pk).values().get()
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_DELAYED_CONTACT_CHANGE": True}), \
         patch("stapel_core.notifications.request_notification") as notify:
        assert execute_pending_changes() == 0
        assert accounts.contact_reserved(kind, new) is False
        assert execute_pending_changes() == 0
    request.refresh_from_db()
    assert (request.status, request.completed_at) == ("failed", None)
    assert User.objects.filter(pk=row.pk).values().get() == before
    other.refresh_from_db()
    assert getattr(other, kind) == new
    [record] = AuthAuditLog.objects.all()
    assert (record.event_type, record.user_id) == ("contact_change_rejected", row.pk)
    assert record.metadata == {"contact": kind, "reason": "account_inactive"}
    assert not notify.called and not _events("user.contact_released")


# ── an inactive guest row that never proved the contact ──────────────────────

#: What a new contact gets at each door, by caller.
RELEASING = {
    "email code": "email", "phone code": "phone", "oauth login": "email",
    "oauth callback": "email", "sso": "email", "login grant": "email",
}


def _inactive_guest(kind="email", **fields):
    return _row("anon_1", is_anonymous=True, auth_type="anonymous", **{kind: CONTACT[kind]}, **fields)


def _assert_released(row, kind):
    row.refresh_from_db()
    assert not row.is_active and row.is_anonymous
    assert getattr(row, kind) is None and not getattr(row, accounts.VERIFIED_FLAGS[kind])
    assert _events("user.contact_released") == [{"user_id": str(row.pk), "kind": kind}]
    [record] = AuthAuditLog.objects.filter(event_type="contact_released")
    assert (record.user_id, record.metadata["contact"]) == (row.pk, kind)
    assert not UserSignup.objects.filter(user=row).exists()
    for name in ("user.account_claimed", "user.reactivated", "user.signed_up"):
        assert str(row.pk) not in [event["user_id"] for event in _events(name)]


@CALLERS
@pytest.mark.parametrize("name", RELEASING)
def test_the_contact_is_released_and_the_person_gets_an_account(name, caller):
    kind = RELEASING[name]
    row = _inactive_guest(kind)
    client = _caller(caller)
    guest = User.objects.filter(is_active=True, is_anonymous=True).first()
    present = DOORS[name][0](client, row)
    row.refresh_from_db()
    assert getattr(row, kind) == CONTACT[kind], "asking for a code releases nothing"
    resp = present()
    assert resp.status_code in (200, 302), resp.content
    owner = User.objects.get(**{kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: True})
    assert owner.is_active and not owner.is_anonymous and owner.pk != row.pk
    if guest is not None and name != "login grant":  # a grant does not look at the caller
        assert owner.pk == guest.pk
    assert not UserMerge.objects.exists() and not _events("user.merged")
    _assert_released(row, kind)


@KINDS
def test_a_wrong_code_releases_nothing(kind):
    row = _inactive_guest(kind)
    client = APIClient()
    client.post(reverse(f"{kind}_request"), {kind: CONTACT[kind]}, format="json")
    resp = client.post(reverse(f"{kind}_verify"), {kind: CONTACT[kind], "code": "9999"}, format="json")
    assert resp.status_code == 400
    row.refresh_from_db()
    assert getattr(row, kind) == CONTACT[kind] and not _events("user.contact_released")


@KINDS
def test_with_registration_closed_nothing_is_released(kind):
    row = _inactive_guest(kind)
    with override_settings(STAPEL_AUTH={**AUTH, f"AUTH_{kind.upper()}_REGISTRATION": False}):
        resp = _code(kind)(APIClient(), row)()
    assert resp.status_code >= 400
    row.refresh_from_db()
    assert getattr(row, kind) == CONTACT[kind] and User.objects.count() == 1


def test_a_password_on_the_row_goes_on_naming_it_like_any_other_release():
    row = _row("anon_1", is_anonymous=True, email=EMAIL, password=PASSWORD)
    _code("email")(APIClient(), row)()
    _assert_released(row, "email")
    assert ReleasedLogin.objects.filter(user=row, kind="email").count() == 1


@pytest.mark.parametrize("name", [*RELEASING, "magic link"])
@pytest.mark.parametrize("verified", [False, True])
@pytest.mark.parametrize("older", ["inactive", "active"])
def test_the_row_does_not_shadow_an_active_account(name, verified, older):
    kind = RELEASING.get(name, "email")
    fields = {kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: verified}
    if older == "inactive":
        row, account = _inactive_guest(kind), _row("active", active=True, **fields)
    else:
        account, row = _row("active", active=True, **fields), _inactive_guest(kind)
    resp = DOORS[name][0](APIClient(), account)()
    assert resp.status_code in (200, 302), resp.content
    assert User.objects.count() == 2
    account.refresh_from_db()
    assert getattr(account, kind) == CONTACT[kind] and getattr(account, accounts.VERIFIED_FLAGS[kind])
    _assert_released(row, kind)
    if resp.status_code == 200:
        assert resp.data["user"]["id"] == str(account.pk)


def test_a_signed_in_account_can_add_the_contact():
    row = _inactive_guest("phone")
    client = APIClient()
    _code("email")(client, None)()
    resp = _code("phone", **SETTINGS)(client, None)()
    assert (resp.status_code, resp.data["status"]) == (200, "MODIFIED")
    _assert_released(row, "phone")


# ── what an erasure left ─────────────────────────────────────────────────────


@CALLERS
@pytest.mark.parametrize("verified", [False, True])
@pytest.mark.parametrize("guest", [False, True])
def test_no_proof_reaches_or_changes_an_erased_row(guest, verified, caller):
    row = _row(active=True, email=EMAIL, is_email_verified=verified, is_anonymous=guest)
    anonymize_identity(row)
    row.refresh_from_db()
    assert row.is_email_verified is verified and accounts.is_erased(row)
    assert accounts.holder_for_proof("email", row.email) is None
    stored = User.objects.filter(pk=row.pk).values().get()
    client = _caller(caller)
    client.post(reverse("email_request"), {"email": row.email}, format="json")
    client.post(reverse("email_verify"), {"email": row.email, "code": CODE}, format="json")
    assert User.objects.filter(pk=row.pk).values().get() == stored
    assert str(row.pk) not in [event["user_id"] for event in _events("user.contact_released")]
    assert not UserMerge.objects.exists()


def _look_alike(kind, client):
    """An account registered under a name that starts like an erased one's,
    whose contact it then proved; an operator switched it off."""
    made = client.post(
        reverse("password_register"),
        {"username": "deleted-me", kind: CONTACT[kind], "password": PASSWORD}, format="json",
    )
    assert made.status_code in (200, 201), made.content
    proved = _code(kind, **SETTINGS)(client, None)()
    assert proved.status_code == 200, proved.content
    row = User.objects.get(username="deleted-me")
    assert getattr(row, kind) == CONTACT[kind] and getattr(row, accounts.VERIFIED_FLAGS[kind])
    User.objects.filter(pk=row.pk).update(is_active=False)
    row.refresh_from_db()
    return row


@KINDS
@CALLERS
def test_a_name_like_an_erased_one_does_not_open_the_contact(kind, caller):
    row = _look_alike(kind, APIClient())
    assert not accounts.is_erased(row)
    assert accounts.contact_taken(kind, CONTACT[kind])
    client = _caller(caller)
    people = User.objects.count()
    _refuse_without_a_trace(f"{kind} code", row, _code(kind)(client, row), JSON)
    assert User.objects.count() == people

    other = "phone" if kind == "email" else "email"
    member = APIClient()
    assert _code(other)(member, None)().status_code == 200
    asked = member.post(reverse(f"{kind}_request"), {kind: CONTACT[kind], **SETTINGS}, format="json")
    assert asked.status_code == 409 and f"{kind}_taken" in asked.content.decode()


@KINDS
def test_the_audit_counts_the_look_alike_with_the_inactive_holders(kind):
    from io import StringIO

    from django.core.management import call_command

    row = _look_alike(kind, APIClient())
    gone = _row("gone", active=True, email="gone@example.com", is_email_verified=True)
    anonymize_identity(gone)
    out = StringIO()
    call_command("auth_contact_change_audit", "--json", stdout=out)
    report = json.loads(out.getvalue())
    listed = {name: json.dumps(value) for name, value in report.items()}
    assert str(row.pk) in listed[f"refused_{kind}_inactive"]
    assert str(row.pk) not in listed["erased_accounts"]
    assert str(gone.pk) in listed["erased_accounts"]


@pytest.mark.parametrize("fields", [
    {"username": "someone", "email": "x@deleted.invalid"},
    {"username": "deleted-me", "email": "x@deleted.invalid"},
    {"username": "deleted-me", "email": EMAIL},
    {"username": "deleted-me"},
    {"username": "deleted-me", "email": "deleted-me@deleted.invalid", "phone": PHONE},
])
def test_only_the_whole_shape_is_an_erased_row(fields):
    row = _row(fields["username"], **{k: v for k, v in fields.items() if k != "username"})
    assert not accounts.is_erased(row)


# ── an account deactivated while a proof is applied ──────────────────────────


@pytest.mark.parametrize("writer", ["claim", "merge", "merge without a flag"])
@pytest.mark.parametrize("change", ["deactivated", "removed"])
def test_an_account_that_changed_after_it_was_read_is_refused(writer, change):
    from stapel_auth.otp.services import merge_anonymous_into
    from stapel_auth.sessions.guard import SessionIssuanceDenied

    guest = _row("anon_2", active=True, is_anonymous=True)
    user = User.objects.get(pk=_row("reader", active=True, email=EMAIL).pk)
    rows = User.objects.filter(pk=user.pk)
    rows.update(is_active=False) if change == "deactivated" else rows.delete()
    before = _everything()
    with pytest.raises(SessionIssuanceDenied):
        if writer == "claim":
            accounts.claim_by_proof(user, "is_email_verified")
        else:
            merge_anonymous_into(guest.pk, user, "is_email_verified" if writer == "merge" else None)
    assert _changes(before, _everything()) == set()


def test_a_proof_writes_only_what_it_decides():
    user = User.objects.get(pk=_row("reader", active=True, email=EMAIL, password=PASSWORD).pk)
    User.objects.filter(pk=user.pk).update(first_name="Later")
    assert accounts.claim_by_proof(user, "is_email_verified")
    user = User.objects.get(pk=user.pk)
    assert user.first_name == "Later" and user.is_email_verified and not user.has_usable_password()


# ── ... and while the caller's own account is written ────────────────────────


INITIAL = APIView.initial


def _post(client, url, body, before, form=False):
    """Answer *url*, with *before* run once the caller is authenticated."""

    def authenticated(view, request, *args, **kwargs):
        INITIAL(view, request, *args, **kwargs)
        before()

    how = {} if form else {"format": "json"}
    with patch.object(APIView, "initial", authenticated):
        return client.post(url, body, **how)


def _member(kind):
    """A signed-in account that proved a contact of the other kind."""
    other = "phone" if kind == "email" else "email"
    client = APIClient()
    assert _code(other)(client, None)().status_code == 200
    return client, User.objects.get(**{other: CONTACT[other]})


def _guest():
    client = _caller("guest")
    return client, User.objects.get(is_anonymous=True)


def _by_code(kind, caller):
    def door():
        client, row = _member(kind) if caller == "member" else _guest()
        if caller == "holder":
            User.objects.filter(pk=row.pk).update(**{kind: CONTACT[kind]})
        body = {kind: CONTACT[kind], **(SETTINGS if caller == "member" else {})}
        assert client.post(reverse(f"{kind}_request"), body, format="json").status_code == 200
        url, body = reverse(f"{kind}_verify"), {**body, "code": CODE}
        return row, lambda before: _post(client, url, body, before)
    return door


def _instant_change(kind):
    def door():
        client = APIClient()
        assert _code(kind)(client, None)().status_code == 200
        row = User.objects.get(**{kind: CONTACT[kind]})
        client.post(reverse(f"{kind}_instant_request_old"), {}, format="json")
        token = client.post(
            reverse(f"{kind}_instant_verify_old"), {"code": CODE}, format="json"
        ).data["change_token"]
        new = "+13125550188" if kind == "phone" else "new@example.com"
        body = {kind: new, "change_token": token}
        assert client.post(
            reverse(f"{kind}_instant_request_new"), body, format="json"
        ).status_code == 200
        url = reverse(f"{kind}_instant_verify_new")
        return row, lambda before: _post(client, url, {**body, "code": CODE}, before)
    return door


def _guest_register(fields):
    def door():
        client, row = _guest()
        body = {**fields, "password": PASSWORD}
        return row, lambda before: _post(client, reverse("password_register"), body, before)
    return door


def _guest_oauth():
    from stapel_auth.oauth_providers import OAuthUserData

    client, row = _guest()
    data = OAuthUserData(id="fresh-1", email=EMAIL, username="p", avatar=None, email_verified=True)

    def present(before):
        with patch("stapel_auth.oauth.services.OAuthService.get_user_data", return_value=data):
            return _post(client, reverse("oauth_login"), {"provider": "test", "access_token": "t"}, before)
    return row, present


def _guest_sso():
    from stapel_auth.sso_service import SAMLService

    client, row = _guest()
    _sso(client, None)
    attrs = {"email": EMAIL, "first_name": "New", "last_name": "Name", "subject_id": "s-1"}

    def present(before):
        with patch.object(SAMLService, "parse_response", return_value=attrs):
            return _post(
                client, reverse("sso_saml_acs", kwargs={"slug": "org"}), {"SAMLResponse": "x"},
                before, form=True,
            )
    return row, present


OWN_ROW = {
    "account adds a phone": (_by_code("phone", "member"), JSON),
    "account adds an e-mail": (_by_code("email", "member"), JSON),
    "instant phone change": (_instant_change("phone"), JSON),
    "instant e-mail change": (_instant_change("email"), JSON),
    "guest proves a phone": (_by_code("phone", "guest"), JSON),
    "guest proves an e-mail": (_by_code("email", "guest"), JSON),
    "guest proves its own phone": (_by_code("phone", "holder"), JSON),
    "guest proves its own e-mail": (_by_code("email", "holder"), JSON),
    "guest registers with an e-mail": (_guest_register({"email": EMAIL}), JSON),
    "guest registers with a username": (_guest_register({"username": "chosen"}), JSON),
    "guest oauth login": (_guest_oauth, JSON),
    "guest sso": (_guest_sso, REDIRECT),
}


def _deactivate(pk):
    from stapel_auth.activation import deactivate_user

    assert deactivate_user(User.objects.get(pk=pk))


def _erase(pk):
    anonymize_identity(User.objects.get(pk=pk))


@pytest.mark.parametrize("change", [_deactivate, _erase])
@pytest.mark.parametrize("name", OWN_ROW)
def test_a_change_to_the_callers_account_meanwhile_is_not_written_back(name, change):
    door, expected = OWN_ROW[name]
    row, present = door()
    seen = []

    def meanwhile():
        change(row.pk)
        seen.append((
            User.objects.filter(pk=row.pk).values().get(),
            set(UserSession.objects.values_list("pk", flat=True)),
        ))

    resp = present(meanwhile)
    [(stored, sessions)] = seen
    _assert_refused(resp, expected)
    assert User.objects.filter(pk=row.pk).values().get() == stored
    assert stored["is_active"] is False
    assert set(UserSession.objects.values_list("pk", flat=True)) == sessions
    assert not _events("user.reactivated")


@pytest.mark.parametrize("name", OWN_ROW)
def test_the_same_door_serves_an_active_account(name):
    row, present = OWN_ROW[name][0]()
    resp = present(lambda: None)
    assert resp.status_code in (200, 201, 302), resp.content
    assert "error=" not in resp.headers.get("Location", "")
    row.refresh_from_db()
    assert row.is_active and User.objects.count() == 1


@KINDS
@pytest.mark.parametrize("change", [_deactivate, _erase])
def test_a_release_does_not_write_back_the_row_that_loses_the_contact(kind, change):
    row = _row("claims", active=True, password=PASSWORD, **{kind: CONTACT[kind]})
    if kind == "email":  # a second way in, or the proof would take the account over
        User.objects.filter(pk=row.pk).update(oauth_provider="test", oauth_id="other")
    present = _code(kind)(APIClient(), None)
    real, seen = accounts._keeps_against_proof, []

    def judged(user, of_kind):
        answer = real(user, of_kind)
        if user.pk == row.pk and not answer and not seen:
            change(row.pk)
            seen.append(User.objects.filter(pk=row.pk).values().get())
        return answer

    with patch.object(accounts, "_keeps_against_proof", judged):
        resp = present()
    assert resp.status_code == 200, resp.content
    [stored] = seen
    after = User.objects.filter(pk=row.pk).values().get()
    changed = {name for name in after if after[name] != stored[name]}
    assert after["is_active"] is False and not _events("user.reactivated")
    if change is _erase:
        assert not changed and not ReleasedLogin.objects.exists()
    else:
        assert after[kind] is None and changed == {kind, "updated_at"}


STALE = ("json", 401, "error.401.invalid_credentials")
STALE_REDIRECT = ("redirect", 302, "error=invalid_link")
OTHER_PASSWORD = "Second-pass-456!"


@pytest.mark.parametrize("name", OWN_ROW)
def test_a_password_changed_meanwhile_stays_changed(name):
    door, expected = OWN_ROW[name]
    row, present = door()
    seen = []

    def meanwhile():
        user = User.objects.get(pk=row.pk)
        user.set_password(OTHER_PASSWORD)
        user.save(update_fields=["password"])
        seen.append(User.objects.filter(pk=row.pk).values().get())

    resp = present(meanwhile)
    _assert_refused(resp, STALE_REDIRECT if expected is REDIRECT else STALE)
    assert [User.objects.filter(pk=row.pk).values().get()] == seen
    assert User.objects.get(pk=row.pk).check_password(OTHER_PASSWORD)


@pytest.mark.parametrize("name", OWN_ROW)
def test_other_columns_changed_meanwhile_stay_changed(name):
    row, present = OWN_ROW[name][0]()
    User.objects.filter(pk=row.pk).update(bio="before")
    resp = present(lambda: User.objects.filter(pk=row.pk).update(onboarding_completed=True, bio="after"))
    assert resp.status_code in (200, 201, 302), resp.content
    assert "error=" not in resp.headers.get("Location", "")
    row.refresh_from_db()
    assert (row.onboarding_completed, row.bio) == (True, "after")


@pytest.mark.parametrize("name", OWN_ROW)
def test_a_demotion_meanwhile_stays(name):
    row, present = OWN_ROW[name][0]()
    User.objects.filter(pk=row.pk).update(is_staff=True, bio="before")
    # The codes of these doors are mocked, which staff does not get.
    with patch.object(accounts, "has_elevated_rights", return_value=False):
        resp = present(lambda: User.objects.filter(pk=row.pk).update(is_staff=False, bio="after"))
    assert resp.status_code in (200, 201, 302), resp.content
    assert "error=" not in resp.headers.get("Location", "")
    row.refresh_from_db()
    assert (row.is_staff, row.bio) == (False, "after")


@pytest.mark.parametrize("caller", ["member", "guest"])
def test_an_account_handed_over_meanwhile_is_not_taken_back(caller):
    """A row with an unproved e-mail and a password adds a phone while the
    owner of that e-mail proves it."""
    if caller == "member":
        client, settings_screen = APIClient(), SETTINGS
        made = client.post(
            reverse("password_register"), {"email": EMAIL, "password": PASSWORD}, format="json"
        )
        assert made.status_code in (200, 201), made.content
        row = User.objects.get()
    else:
        (client, row), settings_screen = _guest(), {}
        row.email = EMAIL
        row.set_password(PASSWORD)
        row.save()
    body = {"phone": PHONE, **settings_screen}
    assert client.post(reverse("phone_request"), body, format="json").status_code == 200
    owner, seen = _code("email")(APIClient(), None), []

    def meanwhile():
        with patch.object(APIView, "initial", INITIAL):
            proved = owner()
        assert (proved.status_code, proved.data["user"]["id"]) == (200, str(row.pk))
        seen.append(User.objects.filter(pk=row.pk).values().get())

    resp = _post(client, reverse("phone_verify"), {**body, "code": CODE}, meanwhile)
    _assert_refused(resp, STALE)
    [stored] = seen
    assert stored["is_email_verified"] and stored["phone"] is None
    assert User.objects.filter(pk=row.pk).values().get() == stored
    assert not User.objects.get(pk=row.pk).has_usable_password()


# ── a password written while the account changes ─────────────────────────────


def _reset_door(kind):
    def door():
        row = _row(
            "own", active=True, password=PASSWORD,
            **{kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: True},
        )
        fire = _reset(kind)(APIClient(), None)
        from stapel_auth.sessions import guard

        real = guard.account_disabled_error

        def present(before):
            def judged(user):
                answer = real(user)
                if user.pk == row.pk and pending:
                    pending.pop()()
                return answer

            pending = [before]
            with patch.object(guard, "account_disabled_error", judged):
                return fire()
        return row, present
    return door


def _change_door(route, body, prepare=lambda client: None):
    def door():
        client = APIClient()
        assert _code("email")(client, None)().status_code == 200
        row = User.objects.get()
        signed = User.objects.get(pk=row.pk)
        signed.set_password(PASSWORD)
        signed.save(update_fields=["password"])
        prepare(client)
        return row, lambda before: _post(client, reverse(route), body, before)
    return door


def _forced_door():
    from stapel_auth.password.services import FirstLoginPolicyService as Policy

    row = _row("own", active=True, password=PASSWORD, password_change_required=True)
    token = Policy.create_challenge(row, Policy.REQUIRES_PASSWORD_CHANGE)
    real = Policy.resolve_challenge

    def present(before):
        def resolved(*args):
            user = real(*args)
            before()
            return user

        with patch.object(Policy, "resolve_challenge", resolved):
            return APIClient().post(
                reverse("password_forced_change"),
                {"challenge_token": token, "new_password": "Another-pass-123!"}, format="json",
            )
    return row, present


PASSWORD_DOORS = {
    "reset by e-mail": _reset_door("email"),
    "reset by phone": _reset_door("phone"),
    "change with the old one": _change_door(
        "password_change", {"old_password": PASSWORD, "new_password": "Another-pass-123!"}
    ),
    "change by code": _change_door(
        "password_change_otp_verify",
        {"method": "email", "code": CODE, "new_password": "Another-pass-123!"},
        lambda client: client.post(
            reverse("password_change_otp_request"), {"method": "email"}, format="json"
        ),
    ),
    "forced change": _forced_door,
}


def _repassword(pk):
    user = User.objects.get(pk=pk)
    user.set_password(OTHER_PASSWORD)
    user.save(update_fields=["password"])


@pytest.mark.parametrize("change", [_deactivate, _erase, _repassword])
@pytest.mark.parametrize("name", PASSWORD_DOORS)
def test_a_password_is_not_written_to_an_account_that_changed_meanwhile(name, change):
    row, present = PASSWORD_DOORS[name]()
    seen = []

    def meanwhile():
        change(row.pk)
        seen.append(User.objects.filter(pk=row.pk).values().get())

    _assert_refused(present(meanwhile), STALE if change is _repassword else JSON)
    assert [User.objects.filter(pk=row.pk).values().get()] == seen


@pytest.mark.parametrize("name", PASSWORD_DOORS)
def test_the_same_password_door_serves_an_unchanged_account(name):
    row, present = PASSWORD_DOORS[name]()
    resp = present(lambda: None)
    assert resp.status_code == 200, resp.content
    assert User.objects.get(pk=row.pk).check_password("Another-pass-123!")


def test_a_finished_enrolment_does_not_hide_a_changed_password():
    from stapel_auth.password.services import FirstLoginPolicyService

    signing_in = _row("own", active=True, password=PASSWORD, mfa_enrollment_required=True)
    checked = signing_in.password
    _repassword(signing_in.pk)
    with patch("stapel_core.verification.strong_factors", return_value=["totp"]):
        assert FirstLoginPolicyService.required_intermediate(signing_in) is None
    assert signing_in.password == checked
    stored = User.objects.get(pk=signing_in.pk)
    assert not stored.mfa_enrollment_required and stored.check_password(OTHER_PASSWORD)


# ── an organisation's sign-in to an account that changes ─────────────────────


@pytest.mark.parametrize("change", [_deactivate, _erase])
@pytest.mark.parametrize("path", ["linked by address", "known identity", "lost the race"])
def test_an_organisation_writes_nothing_to_an_account_that_changed_meanwhile(path, change):
    from django.db import IntegrityError

    from stapel_auth.models import OrgMembership
    from stapel_auth.sessions import services
    from stapel_auth.sso_service import SSOUserService

    row = _row("own", active=True, email=EMAIL, is_email_verified=True)
    present = _sso(APIClient(), None)
    org = Organization.objects.get()
    patches = []
    if path != "linked by address":
        OrgMembership.objects.create(user=row, org=org, sso_subject_id="s-1")
    if path == "lost the race":
        manager, looked = type(OrgMembership.objects), []
        find = manager.get

        def get(rows, *args, **kwargs):
            if rows.model is OrgMembership and not looked:
                looked.append(True)
                raise OrgMembership.DoesNotExist
            return find(rows, *args, **kwargs)

        patches = [
            patch.object(SSOUserService, "_provision", side_effect=IntegrityError("taken")),
            patch.object(manager, "get", get),
        ]
    before = set(OrgMembership.objects.values_list("pk", flat=True))
    real, seen = services.lock_user, []

    def lock_user(user_id):
        if not seen:
            seen.append(True)
            change(row.pk)
        return real(user_id)

    with patch.object(services, "lock_user", lock_user):
        for each in patches:
            each.start()
        try:
            resp = present()
        finally:
            for each in patches:
                each.stop()
    _assert_refused(resp, REDIRECT)
    row.refresh_from_db()
    assert seen and (row.first_name, row.last_name) == ("", "")
    assert set(OrgMembership.objects.values_list("pk", flat=True)) == before
    assert not UserSession.objects.exists()


# ── a guest that changes while it is folded into an account ──────────────────


def _register(pk):
    User.objects.filter(pk=pk).update(is_anonymous=False)


@pytest.mark.parametrize("change", [_deactivate, _erase, _register])
@pytest.mark.parametrize("name", ["email code", "phone code", "oauth login"])
def test_a_guest_that_changed_meanwhile_is_not_folded_into_an_account(name, change):
    client, guest = _guest()
    kind = DOORS[name][1]
    holder = _row("holder", active=True, **{kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: True})
    before = User.objects.filter(pk=holder.pk).values().get()
    present, seen = DOORS[name][0](client, holder), []

    def authenticated(view, request, *args, **kwargs):
        INITIAL(view, request, *args, **kwargs)
        change(guest.pk)
        seen.append(User.objects.filter(pk=guest.pk).values().get())

    with patch.object(APIView, "initial", authenticated):
        resp = present()
    _assert_refused(resp, STALE if change is _register else JSON)
    assert [User.objects.filter(pk=guest.pk).values().get()] == seen
    assert User.objects.filter(pk=holder.pk).values().get() == before
    assert not UserMerge.objects.exists() and not _events("user.merged")


# ── the operator's way out ───────────────────────────────────────────────────


@pytest.mark.parametrize("act,status", [("clear", "REGISTERED"), ("reactivate", "LOGGED_IN")])
def test_an_operator_settles_a_refused_account_in_the_admin(act, status):
    row = _row(email=EMAIL)
    user_admin = admin.site._registry[User]
    operator = _row("operator", active=True, is_staff=True, is_superuser=True)

    from django.test import RequestFactory

    request = RequestFactory().get("/")
    request.user = operator
    form_class = user_admin.get_form(request, row)
    initial = form_class(instance=row).initial
    data = {k: v for k, v in initial.items() if v not in (None, False, [])}
    data |= {"email": ""} if act == "clear" else {"is_active": True}
    data |= {"created_at_0": "", "created_at_1": ""}
    form = form_class(data, instance=row)
    assert form.is_valid(), form.errors
    user_admin.save_model(request, form.save(commit=False), form, change=True)

    resp = _code("email")(APIClient(), None)()
    assert (resp.status_code, resp.data["status"]) == (200, status)
    assert (resp.data["user"]["id"] == str(row.pk)) is (act == "reactivate")
