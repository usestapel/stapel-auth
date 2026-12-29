"""What changes hands with an account when its contact is proved, and what
keeps an account where it is.

``accounts.HANDOVER`` classifies everything bound to a user; these tests hold
the table to the installed models and each entry to its effect.
"""
import json
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import jsonschema
import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.cache import cache
from django.core.management import call_command
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient
from stapel_core.django.outbox.models import OutboxEvent

from stapel_auth import accounts
from stapel_auth.models import (
    AuthAuditLog,
    AuthenticatorChangeRequest,
    LinkedOAuthAccount,
    Organization,
    OrgMembership,
    PasskeyCredential,
    ReleasedLogin,
    StaffRoleAssignment,
    TOTPDevice,
    UserSession,
    VerificationPreference,
)
from stapel_auth.sessions.services import SessionService

User = get_user_model()

CODE = "0000"
AUTH = {
    "AUTH_DELAYED_CONTACT_CHANGE": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_SSO_REGISTRATION": True,
    "AUTH_QR_LOGIN": True,
    "USE_MOCK_SMS_OTP": True,
    "USE_MOCK_EMAIL_OTP": True,
    "MOCK_OTP_CODE": CODE,
    "OTP_RESEND_COOLDOWN": 0,
    "OTP_RATE_LIMIT_PER_HOUR": 0,
}
EMAIL, PHONE = "person@example.com", "+13125550100"
OTHER = {"email": "second@example.com", "phone": "+13125550101"}
PASSWORD = "Owner-pass-123!"

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield


def _register(**body):
    client = APIClient()
    resp = client.post(reverse("password_register"), {"password": PASSWORD, **body})
    assert resp.status_code == 200, resp.content
    return client, User.objects.get(pk=resp.data["user"]["id"])


def _otp(kind, value, client=None, **extra):
    client = client or APIClient()
    client.post(reverse(f"{kind}_request"), {kind: value, **extra})
    resp = client.post(reverse(f"{kind}_verify"), {kind: value, "code": CODE, **extra})
    assert resp.status_code == 200, resp.content
    return resp


def _events(name):
    return [json.loads(row.event_json)["payload"] for row in OutboxEvent.objects.filter(topic=name)]


# ── the table ────────────────────────────────────────────────────────────────


def test_every_model_bound_to_a_user_is_classified():
    apps_in_table = accounts._HANDOVER_APPS
    seen = {
        label for label, _ in accounts._handover_relations(User)
        if label.split(".")[0] in apps_in_table
    }
    assert seen, "the walk found nothing"
    assert not seen - set(accounts.HANDOVER), "classify it in accounts.HANDOVER"
    assert set(accounts.HANDOVER.values()) == {"revoke", "inert", "blocks"}
    assert "stapel_auth_oauth_server.connection" in seen or not apps.is_installed("stapel_auth.oauth_server")


def test_the_table_names_only_models_that_exist():
    for label in accounts.HANDOVER:
        app, _ = label.split(".")
        if app in apps.app_configs:
            apps.get_model(label)


def test_a_model_missing_from_the_table_keeps_the_account_where_it_is(monkeypatch):
    _, user = _register(email=EMAIL)
    assert accounts.accepts_proof(user, "email")
    monkeypatch.delitem(accounts.HANDOVER, "authentication.usersession")
    assert accounts._handover_blockers(user) == ["authentication.usersession"]
    assert not accounts.accepts_proof(user, "email")


def test_a_secret_model_of_another_app_keeps_the_account_where_it_is(monkeypatch):
    from stapel_core.access import declaration

    _, user = _register(email=EMAIL)
    model = apps.get_model("admin.LogEntry")
    from django.contrib.contenttypes.models import ContentType

    model.objects.create(
        user=user, content_type=ContentType.objects.first(), object_id="1", object_repr="x", action_flag=1
    )
    assert accounts.accepts_proof(user, "email")
    monkeypatch.setattr(model, declaration.DECLARATION_ATTR, declaration.SECRET, raising=False)
    assert accounts._handover_blockers(user) == ["admin.logentry"]
    assert not accounts.accepts_proof(user, "email")


def _staff_role(user):
    StaffRoleAssignment.objects.create(user=user, role_name="support")


def _membership(user):
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    OrgMembership.objects.create(user=user, org=org, role="admin")


BLOCKERS = {
    "is_staff": lambda u: User.objects.filter(pk=u.pk).update(is_staff=True),
    "is_superuser": lambda u: User.objects.filter(pk=u.pk).update(is_superuser=True),
    "staff_roles": lambda u: User.objects.filter(pk=u.pk).update(staff_roles=["support"]),
    "group": lambda u: u.groups.add(Group.objects.create(name="g")),
    "permission": lambda u: u.user_permissions.add(Permission.objects.first()),
    "staff_role_assignment": _staff_role,
    "membership_without_a_subject": _membership,
}


@pytest.mark.parametrize("name", BLOCKERS)
@pytest.mark.parametrize("password", [True, False])
def test_an_account_with_a_blocker_is_never_handed_over(name, password):
    _, held = _register(email=EMAIL, username="held")
    if not password:
        held.set_unusable_password()
        held.save()
    BLOCKERS[name](held)

    # A contact of an account with elevated rights never answers to the mock code.
    client = APIClient()
    client.post(reverse("email_request"), {"email": EMAIL})
    mocked = client.post(reverse("email_verify"), {"email": EMAIL, "code": CODE})
    assert (mocked.status_code == 400) is (name not in ("group", "membership_without_a_subject"))
    if mocked.status_code == 400:
        with patch("stapel_auth.otp.services.EmailVerificationService.verify_code", return_value={"success": True}):
            resp = client.post(reverse("email_verify"), {"email": EMAIL, "code": "123456"})
    else:
        resp = mocked
    assert resp.data["status"] == "REGISTERED" and resp.data["user"]["id"] != str(held.pk)
    assert not resp.data["user"]["is_staff"] and not resp.data["user"]["is_superuser"]
    held.refresh_from_db()
    assert held.email is None and held.has_usable_password() is password
    if name != "membership_without_a_subject":
        assert held.username == "held"  # privileged: the admin signs in by it


@pytest.mark.parametrize("kind,value", [("email", EMAIL), ("phone", PHONE)])
def test_an_issued_login_account_only_loses_the_contact(kind, value):
    from stapel_auth.functions import provision_user

    result = provision_user({
        "username": "acme/ann", "password": PASSWORD, "email": EMAIL, "first_login_policies": [],
    })
    issued = User.objects.get(pk=result["user_id"])
    User.objects.filter(pk=issued.pk).update(phone=PHONE)

    resp = _otp(kind, value)
    assert resp.data["status"] == "REGISTERED" and resp.data["user"]["id"] != str(issued.pk)
    issued.refresh_from_db()
    assert getattr(issued, kind) is None and issued.username == "acme/ann"
    login = APIClient().post(reverse("password_login"), {"login": "acme/ann", "password": PASSWORD})
    assert login.data["user"]["id"] == str(issued.pk)


# ── what a handover removes ──────────────────────────────────────────────────


def test_a_handover_leaves_nothing_the_earlier_party_set(django_capture_on_commit_callbacks):
    client, user = _register(email=EMAIL, phone=PHONE)
    TOTPDevice.objects.create(user=user, secret="S" * 32, is_active=False)
    VerificationPreference.objects.create(user=user, scope="payout", enabled=False)
    ReleasedLogin.objects.create(user=user, kind="phone", digest="d" * 64)
    AuthenticatorChangeRequest.objects.create(
        user=user, change_type="email", old_value=EMAIL, new_value=OTHER["email"],
        scheduled_at=timezone.now() + timedelta(days=3), new_value_proved_at=timezone.now(),
    )
    earlier = set(UserSession.objects.filter(user=user).values_list("pk", flat=True))
    from stapel_core.verification.policy import get_user_policy

    assert get_user_policy(user)["disabled_scopes"] == ["payout"]

    with django_capture_on_commit_callbacks(execute=True):
        resp = _otp("email", EMAIL)
    assert resp.data["user"]["id"] == str(user.pk)
    user.refresh_from_db()
    assert user.phone is None and not user.has_usable_password()
    assert not UserSession.objects.filter(pk__in=earlier, is_revoked=False).exists()
    assert not TOTPDevice.objects.filter(user=user).exists()
    assert not VerificationPreference.objects.filter(user=user).exists()
    assert not ReleasedLogin.objects.exists()
    assert get_user_policy(user)["disabled_scopes"] == []
    assert AuthenticatorChangeRequest.objects.get().status == "cancelled"
    assert not PasskeyCredential.objects.filter(user=user).exists()
    assert not LinkedOAuthAccount.objects.filter(user=user).exists()
    assert client.get(reverse("me")).status_code == 401


@pytest.mark.skipif(not apps.is_installed("oauth2_provider"), reason="needs the oauth-server extra")
def test_a_handover_ends_third_party_tokens_with_and_without_a_connection():
    from oauth2_provider.models import get_access_token_model, get_application_model, get_refresh_token_model

    from stapel_auth.oauth_server.models import Connection

    _, user = _register(email=EMAIL)
    app = get_application_model().objects.create(name="c", client_type="public", authorization_grant_type="authorization-code")
    now = timezone.now()
    access = get_access_token_model().objects.create(
        user=user, application=app, token="t-1", expires=now + timedelta(hours=1), scope="read"
    )
    get_refresh_token_model().objects.create(user=user, application=app, token="r-1", access_token=access)
    connection = Connection.objects.create(
        user=user, client_id="c", redirect_uri="https://c.example/cb", status="active",
        consented_at=now, activated_at=now, last_used_at=now, absolute_expires_at=now + timedelta(days=1),
    )
    _otp("email", EMAIL)
    connection.refresh_from_db()
    assert connection.status == "ended"
    assert not get_access_token_model().objects.filter(user=user).exists()
    assert not get_refresh_token_model().objects.filter(user=user).exists()


# ── what other services and the account itself are told ──────────────────────


def _schema(name):
    return json.loads((Path(accounts.__file__).parent / "schemas" / "emits" / f"{name}.json").read_text())


def test_a_handover_is_announced_and_audited():
    _, user = _register(email=EMAIL)
    _otp("email", EMAIL)
    [event] = _events("user.account_claimed")
    jsonschema.validate(event, _schema("user.account_claimed"))
    assert (event["user_id"], event["kind"]) == (str(user.pk), "email")
    assert EMAIL not in json.dumps(event)
    assert AuthAuditLog.objects.get(event_type="account_claimed").user_id == user.pk
    # Signing in again is not a handover.
    _otp("email", EMAIL)
    assert len(_events("user.account_claimed")) == 1


@pytest.mark.parametrize("kind,other", [("phone", "email"), ("email", "phone")])
@pytest.mark.parametrize("has_other", ["proved", "unproven", None])
def test_a_release_is_announced_and_the_account_told(
    django_capture_on_commit_callbacks, kind, other, has_other,
):
    held = {kind: CONTACT[kind], **({other: CONTACT[other]} if has_other else {})}
    _, user = _register(username="earlier", **held)
    PasskeyCredential.objects.create(user=user, credential_id=b"c", public_key=b"k")
    User.objects.filter(pk=user.pk).update(**{f"is_{other}_verified": has_other == "proved"})
    with patch("stapel_core.notifications.request_notification", return_value=True) as notify, \
         django_capture_on_commit_callbacks(execute=True):
        _otp(kind, CONTACT[kind])
    [event] = _events("user.contact_released")
    jsonschema.validate(event, _schema("user.contact_released"))
    assert event == {"user_id": str(user.pk), "kind": kind}
    notices = [c.kwargs for c in notify.call_args_list if c.kwargs["notification_type"] == "auth_contact_released"]
    keys = [notice.pop("dedup_key") for notice in notices]
    assert all(key.startswith("auth_contact_released:") for key in keys)
    # The whole request: an account id would let the consumer add the
    # destination that was left out.
    assert notices == ([{
        "notification_type": "auth_contact_released", "source_service": "auth",
        "variables": {"change_type": kind}, other: CONTACT[other],
    }] if has_other == "proved" else [])


@pytest.mark.parametrize("kind,other", [("phone", "email"), ("email", "phone")])
@pytest.mark.parametrize("own,others,told", [
    ("proved", "proved", "own"),
    ("proved", "unproven", "own"),
    ("unproven", "proved", "other"),
    (None, "proved", "other"),
    ("unproven", "unproven", None),
    ("unproven", None, None),
    (None, None, None),
])
def test_a_rejected_change_is_told_to_a_contact_the_account_has_proved(kind, other, own, others, told):
    from stapel_auth.otp.services import AuthenticatorChangeService

    fields = {}
    for name, state in ((kind, own), (other, others)):
        if state:
            fields |= {name: CONTACT[name], f"is_{name}_verified": state == "proved"}
    user = User.objects.create(username="earlier", **fields)
    row = AuthenticatorChangeRequest.objects.create(
        user=user, change_type=kind, old_value=CONTACT[kind], new_value=OTHER[kind],
        scheduled_at=timezone.now(),
    )
    with patch("stapel_core.notifications.request_notification", return_value=True) as notify:
        AuthenticatorChangeService.notify_not_applied(row, "overdue")
    sent = [c.kwargs for c in notify.call_args_list]
    to = {"own": kind, "other": other}.get(told)
    assert [{k: n[k] for k in ("user_id", kind, other) if k in n} for n in sent] == (
        [{to: CONTACT[to]}] if to else []
    )


@pytest.mark.parametrize("event", ["user.account_claimed", "user.contact_released"])
def test_the_events_commit_with_the_change(event):
    """No event for a change that was rolled back."""
    from django.db import transaction

    _, user = _register(email=EMAIL)
    with pytest.raises(RuntimeError), transaction.atomic():
        if event == "user.account_claimed":
            accounts.claim_by_proof(user, "is_email_verified")
        else:
            User.objects.filter(pk=user.pk).update(is_staff=True)
            assert accounts.release_contact("email", EMAIL) == 1
        assert _events(event)
        raise RuntimeError
    assert not _events(event)


@pytest.mark.parametrize("kind,value", [("phone", PHONE), ("email", EMAIL)])
def test_the_prover_learns_the_contact_was_on_another_account(kind, value):
    _, earlier = _register(email=EMAIL, phone=PHONE)
    TOTPDevice.objects.create(user=earlier, secret="S" * 32, is_active=True)
    resp = _otp(kind, value)
    assert resp.data["status"] == "REGISTERED"
    assert resp.data["contact_released_from_another_account"] is True
    assert str(earlier.pk) not in resp.content.decode()
    # A fact about that event only.
    assert _otp(kind, value).data["contact_released_from_another_account"] is False


def test_the_flag_is_false_for_an_ordinary_registration():
    assert _otp("email", EMAIL).data["contact_released_from_another_account"] is False


def test_a_signed_in_owner_and_a_guest_get_the_flag_too():
    _register(phone=PHONE, username="earlier")
    client, _ = _register(username="second", email=OTHER["email"])
    assert _otp("phone", PHONE, client=client, for_current_account=True).data["contact_released_from_another_account"] is True

    _register(phone=OTHER["phone"], username="third")
    guest = APIClient()
    assert guest.post(reverse("anonymous"), {}).status_code in (200, 201)
    resp = _otp("phone", OTHER["phone"], client=guest)
    assert resp.data["status"] == "REGISTERED"
    assert resp.data["contact_released_from_another_account"] is True


def test_the_earlier_account_is_asked_to_confirm_again_until_it_has_a_contact():
    _, earlier = _register(phone=PHONE, username="earlier")
    _otp("phone", PHONE)

    client = APIClient()
    login = client.post(reverse("password_login"), {"login": "earlier", "password": PASSWORD})
    assert login.data["user"]["contacts_to_confirm"] == ["phone"]
    assert client.get(reverse("me")).json()["contacts_to_confirm"] == ["phone"]

    added = _otp("phone", OTHER["phone"], client=client, for_current_account=True)
    assert added.data["user"]["id"] == str(earlier.pk)
    assert added.data["user"]["contacts_to_confirm"] == []
    assert client.get(reverse("me")).json()["contacts_to_confirm"] == []


# ── the released sign-in name ────────────────────────────────────────────────


def _password_login(name, password=PASSWORD):
    return APIClient().post(reverse("password_login"), {"login": name, "password": password})


def _token_login(name, password=PASSWORD):
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_LEGACY_TOKEN_LOGIN": True}):
        return APIClient().post(reverse("token_obtain_pair"), {"username": name, "password": password})


def _who(resp):
    from stapel_core.django.jwt.provider import jwt_provider

    assert resp.status_code == 200, resp.content
    if "user" in resp.data:
        return resp.data["user"]["id"]
    return str(jwt_provider.handler.decode_token(resp.data["access"], verify=False)["user_id"])


def _released(kind):
    """An account that signed in by its contact and lost it, and the prover."""
    if kind == "phone":
        _, earlier = _register(phone=PHONE)
        assert earlier.username == PHONE
    else:
        _, earlier = _register(email=EMAIL, username="earlier")
        # A second way in: the proof does not hand the account over.
        PasskeyCredential.objects.create(user=earlier, credential_id=b"c", public_key=b"k")
    prover = _otp(kind, {"phone": PHONE, "email": EMAIL}[kind]).data["user"]["id"]
    earlier.refresh_from_db()
    assert prover != str(earlier.pk)
    return earlier, User.objects.get(pk=prover)


CONTACT = {"phone": PHONE, "email": EMAIL}


@pytest.mark.parametrize("kind", ["phone", "email"])
def test_no_projected_field_keeps_a_released_contact(kind):
    from stapel_auth.user_projection import PROJECTED_FIELDS, projection_payload

    earlier, _ = _released(kind)
    assert CONTACT[kind] not in json.dumps([str(getattr(earlier, f, "")) for f in PROJECTED_FIELDS])
    assert CONTACT[kind] not in json.dumps(projection_payload(earlier), default=str)
    [row] = ReleasedLogin.objects.all()
    assert (row.user_id, row.kind) == (earlier.pk, kind)
    assert CONTACT[kind] not in row.digest and len(row.digest) == 64


def test_a_token_minted_before_the_release_does_not_bring_the_contact_back():
    client, earlier = _register(email=EMAIL, username="earlier")
    PasskeyCredential.objects.create(user=earlier, credential_id=b"c", public_key=b"k")
    bearer = APIClient()
    bearer.credentials(HTTP_AUTHORIZATION=f"Bearer {client.cookies['stapel_jwt'].value}")
    assert bearer.get(reverse("me")).status_code == 200
    device, url = _login_request(client)
    _otp("email", EMAIL)

    # The sessions go on, without the contact their tokens still name.
    for holder in (client, bearer):
        resp = holder.get(reverse("me"))
        assert resp.status_code == 200 and resp.json()["email"] is None
    assert device.get(url).data["status"] == "expired"
    earlier.refresh_from_db()
    assert earlier.email is None and ReleasedLogin.objects.filter(user=earlier).exists()
    # Nor does it replace a contact proved since.
    User.objects.filter(pk=earlier.pk).update(email=OTHER["email"], is_email_verified=True)
    assert bearer.get(reverse("me")).json()["email"] == OTHER["email"]
    User.objects.filter(pk=earlier.pk).update(email=None, is_email_verified=False)
    # Proving it brings it back.
    User.objects.exclude(pk=earlier.pk).update(email=None, is_email_verified=False)
    assert _otp("email", EMAIL, client=client, for_current_account=True).data["user"]["email"] == EMAIL
    assert client.get(reverse("me")).json()["email"] == EMAIL


def test_a_username_equal_to_the_released_address_is_replaced():
    user = User.objects.create(username=EMAIL.upper(), email=EMAIL, is_staff=True)
    accounts.release_contact("email", EMAIL)
    user.refresh_from_db()
    assert user.email is None and user.username.startswith("user_")
    assert not ReleasedLogin.objects.exists()  # it had no password


@pytest.mark.parametrize("login", [_password_login, _token_login])
@pytest.mark.parametrize("kind", ["phone", "email"])
def test_the_old_name_and_password_open_the_old_account_only(kind, login):
    earlier, prover = _released(kind)
    assert _who(login(CONTACT[kind])) == str(earlier.pk)
    if kind == "email":
        assert _who(login(EMAIL.upper())) == str(earlier.pk)
        prover.set_password("Prover-pass-123!")
        prover.save()
        assert _who(login(EMAIL, "Prover-pass-123!")) == str(prover.pk)
        # One password for both: whoever holds the address now comes first.
        prover.set_password(PASSWORD)
        prover.save()
        assert _who(login(EMAIL)) == str(prover.pk)


@pytest.mark.parametrize("login", [_password_login, _token_login])
def test_a_wrong_password_answers_alike_whether_or_not_a_name_was_released(login):
    from django.contrib.auth import hashers

    def attempt():
        cache.clear()
        checked = []
        real = hashers.verify_password
        with patch.object(hashers, "verify_password", lambda *a, **k: checked.append(a[1]) or real(*a, **k)):
            resp = login(PHONE, "wrong-pass-1")
        return resp.status_code, resp.content, dict(resp.headers), len(checked)

    never = attempt()
    earlier, prover = _released("phone")
    User.objects.filter(pk=prover.pk).update(phone=None)
    assert ReleasedLogin.objects.exists()
    once = attempt()
    assert never[0] == 401 and never[3] >= 1
    assert once == never


def test_a_password_reset_reaches_the_current_holder_only():
    earlier, prover = _released("email")
    client = APIClient()
    assert client.post(reverse("password_reset_email_request"), {"email": EMAIL}).status_code == 200
    resp = client.post(
        reverse("password_reset_email_verify"),
        {"email": EMAIL, "code": CODE, "new_password": "Fresh-pass-123!"},
    )
    assert resp.status_code == 200, resp.content
    earlier.refresh_from_db()
    prover.refresh_from_db()
    assert earlier.check_password(PASSWORD) and prover.check_password("Fresh-pass-123!")

    # Nobody holds it now: the request answers as always and sends nothing.
    User.objects.filter(pk=prover.pk).update(email=None)
    with patch("stapel_auth.otp.services.EmailVerificationService.send_verification_code") as send:
        APIClient().post(reverse("password_reset_email_request"), {"email": EMAIL})
    assert not send.called
    with patch("stapel_auth.otp.services.EmailVerificationService.verify_code", return_value={"success": True}):
        resp = APIClient().post(
            reverse("password_reset_email_verify"),
            {"email": EMAIL, "code": CODE, "new_password": "Other-pass-123!"},
        )
    assert resp.status_code >= 400
    earlier.refresh_from_db()
    assert earlier.check_password(PASSWORD)


def test_a_released_name_ends_with_a_new_contact_of_that_kind():
    earlier, _ = _released("email")
    earlier.first_name = "Ann"
    earlier.phone = OTHER["phone"]
    earlier.save()
    assert ReleasedLogin.objects.count() == 1
    earlier.email = OTHER["email"]
    earlier.save()
    assert not ReleasedLogin.objects.exists()


def test_a_released_name_ends_with_a_new_username():
    earlier, _ = _released("email")
    earlier.username = "chosen"
    earlier.save(update_fields=["username"])
    assert not ReleasedLogin.objects.exists()
    assert _password_login(EMAIL).status_code == 401


def test_losing_the_second_contact_keeps_the_first_released_name():
    _, user = _register(phone=PHONE, email=EMAIL, username=PHONE)
    PasskeyCredential.objects.create(user=user, credential_id=b"c", public_key=b"k")
    _otp("email", EMAIL)
    _otp("phone", PHONE)
    assert set(ReleasedLogin.objects.values_list("kind", flat=True)) == {"email", "phone"}
    assert _who(_password_login(EMAIL)) == _who(_password_login(PHONE)) == str(user.pk)


def test_a_released_name_expires():
    from stapel_auth.tasks import cleanup_expired_requests

    _released("phone")
    cleanup_expired_requests()
    assert ReleasedLogin.objects.count() == 1
    ReleasedLogin.objects.update(created_at=timezone.now() - timedelta(days=181))
    assert _password_login(PHONE).status_code == 401  # before any purge ran
    cleanup_expired_requests()
    assert not ReleasedLogin.objects.exists()


def test_an_erasure_and_an_export_cover_the_released_name():
    from stapel_auth.erasure import erase_subject
    from stapel_auth.gdpr import AuthGDPRProvider

    earlier, _ = _released("phone")
    [exported] = AuthGDPRProvider().export(earlier.pk)["released_logins"]
    assert set(exported) == {"kind", "created_at"}
    assert erase_subject("account", earlier.pk)["released_logins"] == 1
    assert not ReleasedLogin.objects.exists()


# ── QR keys ──────────────────────────────────────────────────────────────────


def _share_key(client):
    resp = client.post(
        reverse("qr_generate"), {"type": "session_share", "allow_unauthenticated_scanner": True}, format="json"
    )
    assert resp.status_code == 201, resp.content
    return resp.data["key"]


def test_a_shared_session_is_not_handed_out_after_it_was_revoked():
    client, user = _register(email=EMAIL)
    live, dead = _share_key(client), _share_key(client)
    assert APIClient().get(reverse("qr_scan", kwargs={"key": live})).status_code == 302

    SessionService.revoke_all(user)
    sessions = UserSession.objects.count()
    scanner = APIClient()
    resp = scanner.get(reverse("qr_scan", kwargs={"key": dead}))
    assert resp.status_code == 404 and not resp.cookies
    assert UserSession.objects.count() == sessions
    assert scanner.get(reverse("qr_status", kwargs={"key": dead})).data["status"] == "expired"


def _login_request(approver):
    device = APIClient()
    key = device.post(reverse("qr_generate"), {"type": "login_request"}, format="json").data["key"]
    assert approver.post(reverse("qr_confirm", kwargs={"key": key})).status_code == 200
    return device, reverse("qr_status", kwargs={"key": key})


def test_a_confirmed_login_is_not_handed_out_after_the_approver_was_revoked():
    client, user = _register(email=EMAIL)
    device, url = _login_request(client)
    assert device.get(url).data["access_token"]

    device, url = _login_request(client)
    SessionService.revoke_all(user)
    sessions = UserSession.objects.count()
    resp = device.get(url)
    assert resp.data["status"] == "expired" and not resp.data.get("access_token")
    assert "access" not in json.dumps(dict(resp.cookies.items()), default=str)
    assert UserSession.objects.count() == sessions
    assert device.get(url).data["status"] == "expired"


def test_a_qr_key_that_records_no_session_is_refused():
    from stapel_auth.qr.services import QRAuthService

    _, user = _register(email=EMAIL)
    key = QRAuthService.generate(
        qr_type="session_share", owner_user_id=user.pk, allow_unauthenticated_scanner=True
    )
    assert APIClient().get(reverse("qr_scan", kwargs={"key": key})).status_code == 404


@pytest.mark.parametrize("change", ["password", "deactivated"])
def test_a_sign_in_whose_account_changed_after_the_check_is_refused(change):
    from stapel_auth.password.services import PasswordService

    _, user = _register(email=EMAIL)
    sessions = UserSession.objects.count()
    checked = PasswordService.login(EMAIL, PASSWORD)
    if change == "password":
        user.set_password("Another-pass-123!")
        user.save(update_fields=["password"])
    else:
        User.objects.filter(pk=user.pk).update(is_active=False)
    with patch.object(PasswordService, "login", return_value=checked):
        resp = _password_login(EMAIL)
    assert resp.status_code == 401 and not resp.cookies
    assert UserSession.objects.count() == sessions


# ── first-login challenges ───────────────────────────────────────────────────


@pytest.mark.parametrize("requires", ["password_change", "mfa_enroll"])
def test_a_first_login_challenge_ends_with_the_password_it_was_issued_under(requires):
    from stapel_auth.password.services import FirstLoginPolicyService as Policy

    _, user = _register(email=EMAIL)
    token = Policy.create_challenge(user, requires)
    assert Policy.resolve_challenge(token, requires) == user
    accounts.claim_by_proof(user, "is_email_verified")
    assert Policy.resolve_challenge(token, requires) is None


def test_a_challenge_without_the_digest_is_refused():
    from stapel_auth.password.services import FirstLoginPolicyService as Policy

    _, user = _register(email=EMAIL)
    cache.set(Policy._key("old"), {"user_id": str(user.pk), "requires": "password_change"}, 60)
    assert Policy.resolve_challenge("old", "password_change") is None


def test_an_enrolment_token_ends_with_the_password_it_was_issued_under():
    from stapel_auth.password.services import FirstLoginPolicyService as Policy

    _, user = _register(email=EMAIL)

    def enrol():
        client = APIClient()
        token = Policy.create_challenge(user, Policy.REQUIRES_MFA_ENROLL)
        assert client.post(reverse("mfa_enroll_exchange"), {"challenge_token": token}).status_code == 200
        return client

    assert enrol().post(reverse("totp_setup")).status_code == 200
    held = enrol()
    _otp("email", EMAIL)
    assert held.post(reverse("totp_setup")).status_code == 403
    assert not TOTPDevice.objects.filter(user=user, is_active=True).exists()


# ── SSO ──────────────────────────────────────────────────────────────────────


def _sso(org, guest=None, email=EMAIL, subject="s-1", **claims):
    from stapel_auth.sso_service import SSOUserService

    attrs = {"email": email, "first_name": "", "last_name": "", "subject_id": subject, **claims}
    return SSOUserService.get_or_create_user(org, attrs, request_user=guest)[0]


def _member_with_a_live_session(org, **claims):
    member = _sso(org, **claims)
    assert not member.is_email_verified or org.domain
    User.objects.filter(pk=member.pk).update(is_email_verified=False)
    SessionService.create(member, "jti-sso", timezone.now() + timedelta(days=1), authenticated_at=None)
    return member


@pytest.mark.parametrize("claims", [{}, {"email_verified": False}])
def test_an_organisation_without_a_domain_does_not_speak_for_a_mailbox(claims):
    org = Organization.objects.create(name="Org", slug="org", domain="")
    member = _member_with_a_live_session(org, **claims)

    resp = _otp("email", EMAIL)
    assert resp.data["status"] == "REGISTERED" and resp.data["user"]["id"] != str(member.pk)
    assert resp.data["contact_released_from_another_account"] is True
    member.refresh_from_db()
    assert member.email is None
    assert UserSession.objects.get(jti="jti-sso").is_revoked is False
    assert OrgMembership.objects.get(user=member).org_id == org.pk
    assert _events("user.contact_released") == [{"user_id": str(member.pk), "kind": "email"}]
    assert not _events("user.account_claimed")
    assert _sso(org, **claims).pk == member.pk


def test_a_member_whose_address_is_in_the_organisations_domain_keeps_one_account():
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    member = _member_with_a_live_session(org)
    resp = _otp("email", EMAIL)
    assert resp.data["status"] == "LOGGED_IN" and resp.data["user"]["id"] == str(member.pk)
    # The same person: nothing is taken from them and no one is told otherwise.
    assert UserSession.objects.get(jti="jti-sso").is_revoked is False
    assert not _events("user.account_claimed")


def test_a_member_added_before_the_first_sso_login_is_linked_not_doubled():
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    other = Organization.objects.create(name="Other", slug="other", domain="other.example")
    added = User.objects.create(username="added", email=EMAIL)
    OrgMembership.objects.create(user=added, org=org)
    assert _sso(org).pk == added.pk
    assert OrgMembership.objects.get(user=added).sso_subject_id == "s-1"

    elsewhere = User.objects.create(username="elsewhere", email=OTHER["email"])
    OrgMembership.objects.create(user=elsewhere, org=other)
    assert _sso(org, email=OTHER["email"], subject="s-2").pk != elsewhere.pk


def test_an_sso_address_outside_the_organisations_domain_is_not_the_members():
    org = Organization.objects.create(name="Org", slug="org", domain="elsewhere.com")
    member = _sso(org)
    resp = _otp("email", EMAIL)
    assert resp.data["user"]["id"] != str(member.pk)


@pytest.mark.parametrize("domain,claims,verified", [
    ("", {}, True),
    ("", {"email_verified": False}, False),
    ("example.com", {}, True),
    ("example.com", {"email_verified": False}, False),
    ("elsewhere.com", {}, False),
])
def test_an_idp_that_denies_the_address_is_believed(domain, claims, verified):
    org = Organization.objects.create(name="Org", slug="org", domain=domain)
    assert _sso(org, User.create_anonymous_user(), **claims).is_email_verified is verified


def test_an_address_the_idp_denies_claims_nothing():
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    _, holder = _register(email=EMAIL)
    with pytest.raises(ValueError):
        _sso(org, email_verified=False)
    holder.refresh_from_db()
    assert holder.email == EMAIL and not holder.is_email_verified
    fresh = _sso(org, email=OTHER["email"], subject="s-2", email_verified=False)
    assert not fresh.is_email_verified


def test_the_sso_redirect_says_the_address_was_on_another_account(rf):
    from stapel_auth.sso_service import SSOUserService

    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    _, holder = _register(phone=PHONE, email=EMAIL)
    TOTPDevice.objects.create(user=holder, secret="S" * 32, is_active=True)
    member = _sso(org)
    assert member.pk != holder.pk
    first = SSOUserService.issue_session_and_redirect(member, org, rf.get("/"))
    assert first["Location"].endswith("/?contact_released_from_another_account=true")
    again = SSOUserService.issue_session_and_redirect(_sso(org), org, rf.get("/"))
    assert again["Location"].endswith("/")


def test_a_proved_holder_is_linked_although_a_login_also_carries_the_address():
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    User.objects.create(username="acme/ann", email=EMAIL, auth_type="login")
    holder = User.objects.create(username="holder", email=EMAIL, is_email_verified=True)
    assert _sso(org).pk == holder.pk


@pytest.mark.parametrize("verified", [True, False])
def test_an_address_several_accounts_claim_alike_is_still_ambiguous(verified):
    from stapel_auth.sso_service import AmbiguousSSOEmail

    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    for name in ("a", "b"):
        User.objects.create(username=name, email=EMAIL, is_email_verified=verified)
    with pytest.raises(AmbiguousSSOEmail):
        _sso(org)


@pytest.mark.parametrize("held_by", ["verified", "unverified", "pending_change"])
def test_a_provisioned_login_does_not_store_an_address_in_use(held_by, caplog):
    from stapel_auth.functions import provision_user

    if held_by == "pending_change":
        user = User.objects.create(username="moving", email=OTHER["email"], is_email_verified=True)
        AuthenticatorChangeRequest.objects.create(
            user=user, change_type="email", old_value=user.email, new_value=EMAIL,
            scheduled_at=timezone.now() + timedelta(days=3), new_value_proved_at=timezone.now(),
        )
    else:
        User.objects.create(username="holder", email=EMAIL, is_email_verified=held_by == "verified")
    with caplog.at_level("INFO"):
        result = provision_user({
            "username": "acme/ann", "password": PASSWORD, "email": EMAIL.upper(), "first_login_policies": [],
        })
    assert set(result) == {"user_id"}
    assert User.objects.get(pk=result["user_id"]).email is None
    assert "in use" in caplog.text and EMAIL not in caplog.text.lower()


@pytest.mark.parametrize("claim,passed", [(False, False), ("false", False), (True, None), (None, None)])
def test_only_a_stated_no_is_read_from_the_idp(claim, passed):
    from stapel_auth.sso_service import OIDCService

    info = {"sub": "s", "email": EMAIL}
    if claim is not None:
        info["email_verified"] = claim

    class Answer:
        def __init__(self, body):
            self.json = lambda: body

        def raise_for_status(self):
            pass

    class Config:
        oidc_discovery_url = "https://idp.example/d"
        oidc_client_id = oidc_client_secret = "x"

    meta = {"token_endpoint": "https://idp.example/t", "userinfo_endpoint": "https://idp.example/u"}
    with patch.object(OIDCService, "_discover", return_value=meta), \
         patch("requests.post", return_value=Answer({"access_token": "a"})), \
         patch("requests.get", return_value=Answer(info)):
        assert OIDCService.exchange_code("org", Config, "c", {}).get("email_verified") is passed


def test_the_audit_counts_what_the_domain_rule_touches():
    blank = Organization.objects.create(name="Blank", slug="blank", domain="")
    acme = Organization.objects.create(name="Acme", slug="acme", domain="example.com")
    one = _sso(blank, email="a@outside.example", subject="a")
    two = _sso(acme, email="b@outside.example", subject="b")
    _sso(acme, email="c@example.com", subject="c")

    out = StringIO()
    call_command("auth_contact_change_audit", "--json", stdout=out)
    report = json.loads(out.getvalue())
    assert report["organizations_without_domain"] == {
        "count": 1, "organizations": [{"organization_id": str(blank.pk)}],
    }
    members = report["sso_members_unverified_outside_domain"]
    assert members["count"] == 2
    assert {m["user_id"] for m in members["members"]} == {str(one.pk), str(two.pk)}
    assert "outside.example" not in out.getvalue()


def _audit():
    out = StringIO()
    call_command("auth_contact_change_audit", "--json", stdout=out)
    plain = StringIO()
    call_command("auth_contact_change_audit", stdout=plain)
    report = json.loads(out.getvalue())
    assert dict(line.split(": ") for line in plain.getvalue().splitlines()) == {
        name: str(group["count"]) for name, group in report.items()
    }
    for text in (out.getvalue(), plain.getvalue()):
        assert "@" not in text and "+1312" not in text
    return {
        name: {row["user_id"] for row in next(v for k, v in group.items() if k != "count")}
        for name, group in report.items() if name != "organizations_without_domain"
    }


def _row(name, password=PASSWORD, **fields):
    user = User(username=name, **fields)
    user.set_password(password)
    user.save()
    return str(user.pk)


@pytest.mark.parametrize("kind", ["phone", "email"])
def test_the_audit_splits_shared_contacts_by_their_holder(kind):
    flag = f"is_{kind}_verified"
    _row("holder", **{kind: CONTACT[kind], flag: True})
    beside = _row("beside", **{kind: CONTACT[kind].upper()})
    pair = {_row(name, **{kind: OTHER[kind]}) for name in ("one", "two")}
    _row("alone", **{kind: "+13125550177" if kind == "phone" else "alone@example.com"})
    report = _audit()
    assert report[f"unverified_{kind}_held_by_verified"] == {beside}
    assert report[f"unverified_{kind}_held_by_unverified"] == pair


def test_the_audit_counts_who_would_lose_a_contact():
    password_only = _row("both", phone=PHONE, email=EMAIL)
    imported = _row("imported", password=None, phone=OTHER["phone"], email=OTHER["email"])
    with_totp = _row("strong", email="strong@example.com")
    TOTPDevice.objects.create(user_id=with_totp, secret="S" * 32, is_active=True)
    _row("proved", email="proved@example.com", is_email_verified=True)
    report = _audit()
    assert report["would_lose_phone"] == {password_only}
    assert report["would_lose_email"] == {with_totp}
    assert imported not in report["would_lose_phone"] | report["would_lose_email"]


def _rivals():
    """name -> pk of accounts around the rule, and those that change hands."""
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    rows = {
        "plain": _row("plain", email="plain@example.com"),
        "with phone": _row("with-phone", email="with-phone@example.com", phone="+13125550171"),
        "member": _row("member", email="member@example.com"),
        "outside": _row("outside", email="outside@other.example"),
        "no password": _row("no-password", password=None, email="no-password@example.com"),
        "proved": _row("proved", email="proved@example.com", is_email_verified=True),
        "proved phone": _row("p", email="p@example.com", phone="+13125550172", is_phone_verified=True),
        "phone only": _row("phone-only", phone="+13125550173"),
        "totp": _row("totp", email="totp@example.com"),
        "passkey": _row("passkey", email="passkey@example.com"),
        "staff": _row("staff", email="staff@example.com", is_staff=True),
        "issued": _row("issued", email="issued@example.com", auth_type="login"),
        "inactive": _row("inactive", email="inactive@example.com", is_active=False),
        "beside": _row("beside", email="shared@example.com"),
        "holder": _row("holder", email="Shared@example.com", is_email_verified=True),
    }
    for name in ("member", "outside"):
        OrgMembership.objects.create(user_id=rows[name], org=org)
    TOTPDevice.objects.create(user_id=rows["totp"], secret="S" * 32, is_active=True)
    PasskeyCredential.objects.create(user_id=rows["passkey"], credential_id=b"c", public_key=b"p", sign_count=0)
    return org, rows


def test_the_audit_counts_who_would_lose_credentials():
    _, rows = _rivals()
    assert _audit()["would_lose_credentials_at_first_proof"] == {
        rows[name] for name in ("plain", "with phone", "member")
    }


def test_the_count_of_lost_credentials_is_what_the_proofs_do():
    """The members by their organisation's SSO, everybody else by a code."""
    org, rows = _rivals()
    counted = _audit()["would_lose_credentials_at_first_proof"]
    before = dict(User.objects.values_list("pk", "password"))
    for number, email in enumerate(["member@example.com", "outside@other.example"]):
        _sso(org, email=email, subject=f"s-{number}")
    # The mock code does not open staff; that row's rule has its own test.
    emails = User.objects.filter(is_active=True, is_staff=False).exclude(email=None).values_list("email", flat=True)
    for email in sorted({email.lower() for email in emails}):
        cache.clear()  # one send limit per client
        _otp("email", email)
    for phone in ("+13125550171", "+13125550173"):
        _otp("phone", phone)
    lost = {
        str(pk) for pk, password in User.objects.values_list("pk", "password")
        if before.get(pk) and not before[pk].startswith("!") and password != before[pk]
    }
    assert lost == counted


def test_an_account_marked_as_the_module_docs_say_keeps_its_password():
    from django.db import transaction

    pk = _row("own", email=EMAIL)
    with transaction.atomic():
        user = User.objects.select_for_update().get(pk=pk)
        user.is_email_verified = True
        user.save(update_fields=["is_email_verified"])
    assert not _audit()["would_lose_credentials_at_first_proof"]
    assert "credentials_removed" not in _otp("email", EMAIL).data
    assert User.objects.get(pk=pk).check_password(PASSWORD)


def test_the_audit_counts_privileged_accounts():
    staff = _row("staff", email=EMAIL, is_staff=True)
    _row("proved-staff", email=OTHER["email"], is_email_verified=True, is_staff=True)
    _row("plain", email="plain@example.com")
    assert _audit()["privileged_with_unverified_contact"] == {staff}


def test_the_audit_counts_memberships_without_a_subject():
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    added = _row("added", email=EMAIL)
    proved = _row("proved", email=OTHER["email"], is_email_verified=True)
    signed_in = _row("signed-in", email="third@example.com")
    for user_id, subject in ((added, ""), (proved, ""), (signed_in, "s-3")):
        OrgMembership.objects.create(user_id=user_id, org=org, sso_subject_id=subject)
    assert _audit()["memberships_without_sso_subject"] == {added}


def test_the_audit_counts_issued_logins():
    issued = _row("acme/ann", email=EMAIL, auth_type="login")
    _row("acme/bob", phone=PHONE, auth_type="login")
    assert _audit()["issued_logins_with_unverified_email"] == {issued}


def test_the_audit_counts_sign_in_names_that_will_be_released():
    handed_over = _row("clean", email=EMAIL)
    by_phone = _row(PHONE, phone=PHONE)
    _row("named", phone=OTHER["phone"])
    staff = _row("staff", email=OTHER["email"], is_staff=True)
    no_password = _row("+13125550188", password=None, phone="+13125550188", is_staff=True)
    report = _audit()
    assert report["sign_in_names_to_release"] == {by_phone, staff}
    assert report["usernames_equal_to_unverified_contact"] == {by_phone, no_password}
    assert handed_over not in report["sign_in_names_to_release"]


# ── one mailbox ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("one,other,same", [
    ("John.Doe@Example.com", "john.doe@example.com", True),
    (" a@x.com ", "A@X.COM", True),
    ("vıctim@example.com", "victim@example.com", False),
    ("adminſ@example.com", "admins@example.com", False),
    ("\u212Aate@example.com", "kate@example.com", False),
    ("İris@example.com", "iris@example.com", False),
    ("vıctim@example.com", "vıctim@example.com", True),
    ("Äpfel@example.com", "äpfel@example.com", True),
])
def test_a_mailbox_is_compared_by_case_only(one, other, same):
    assert accounts.same_mailbox(one, other) is same
    assert accounts.same_mailbox(other, one) is same


def test_an_address_stored_in_mixed_case_signs_in():
    user = User.objects.create_user(
        username="jd", email="John.Doe@Example.com", password=PASSWORD, is_email_verified=True
    )
    for typed in ("john.doe@example.com", "JOHN.DOE@EXAMPLE.COM"):
        resp = APIClient().post(reverse("password_login"), {"login": typed, "password": PASSWORD})
        assert resp.data["user"]["id"] == str(user.pk)
        assert _otp("email", typed).data["user"]["id"] == str(user.pk)


# ── the delayed change waits for its warning ─────────────────────────────────


def _delayed(kind="phone", *, age, **extra):
    user = User.objects.create_user(
        username="owner", email=EMAIL, phone=PHONE, is_email_verified=True, is_phone_verified=True
    )
    now = timezone.now()
    row = AuthenticatorChangeRequest.objects.create(
        user=user, change_type=kind, old_value=getattr(user, kind), new_value=OTHER[kind],
        new_value_proved_at=now, scheduled_at=now + timedelta(days=14) - age, **extra,
    )
    AuthenticatorChangeRequest.objects.update(created_at=now - age)
    return user, row


@pytest.fixture
def notices():
    with patch("stapel_core.notifications.request_notification", return_value=True) as core, \
         patch("stapel_auth.tasks.request_notification", core):
        yield core


@pytest.mark.parametrize("kind", ["phone", "email"])
def test_a_change_nobody_was_warned_about_waits_a_day_after_the_warning(kind, notices):
    from stapel_auth.tasks import execute_pending_changes, send_change_notifications

    user, row = _delayed(kind, age=timedelta(days=16))
    assert execute_pending_changes() == 0
    before = timezone.now()
    assert send_change_notifications() == 3
    row.refresh_from_db()
    assert row.status == "pending" and row.scheduled_at >= before + timedelta(hours=24)
    urgent = [c.kwargs for c in notices.call_args_list if c.kwargs["notification_type"] == "auth_change_urgent"]
    assert urgent[0]["variables"]["scheduled_date"] == row.scheduled_at.strftime("%Y-%m-%d")
    assert execute_pending_changes() == 0

    AuthenticatorChangeRequest.objects.update(scheduled_at=timezone.now())
    assert execute_pending_changes() == 1


def test_a_warning_that_could_not_be_queued_is_not_a_warning(notices):
    from stapel_auth.tasks import execute_pending_changes, send_change_notifications

    _, row = _delayed(age=timedelta(days=15))
    notices.return_value = False
    assert send_change_notifications() == 0
    assert execute_pending_changes() == 0
    row.refresh_from_db()
    assert not row.notification_day_13_sent


def test_notices_in_time_leave_the_date_alone(notices):
    from stapel_auth.tasks import send_change_notifications

    _, row = _delayed(age=timedelta(days=7, hours=1))
    assert send_change_notifications() == 2
    date = row.scheduled_at
    row.refresh_from_db()
    assert row.scheduled_at == date
    reminder = [c.kwargs for c in notices.call_args_list if c.kwargs["notification_type"] == "auth_change_reminder"]
    assert reminder[0]["variables"]["days_remaining"] == "7"


@pytest.mark.parametrize("task", ["send_change_notifications", "execute_pending_changes"])
@pytest.mark.parametrize("axis", [True, False])
def test_a_proved_change_past_its_shelf_life_is_closed_by_either_task(task, axis, notices):
    from stapel_auth import tasks

    _, row = _delayed(age=timedelta(days=22))
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_DELAYED_CONTACT_CHANGE": axis}):
        getattr(tasks, task)()
    row.refresh_from_db()
    assert row.status == "expired"
    [notice] = [c.kwargs for c in notices.call_args_list]
    assert notice["notification_type"] == "auth_change_rejected"
    assert notice["variables"]["reason"] == "overdue"


def test_with_the_axis_off_a_proved_change_waits_and_nobody_is_warned(notices):
    from stapel_auth import tasks

    _, row = _delayed(age=timedelta(days=16))
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_DELAYED_CONTACT_CHANGE": False}):
        assert tasks.send_change_notifications() == 0
        assert tasks.execute_pending_changes() == 0
    row.refresh_from_db()
    assert row.status == "pending" and not notices.called


# ── names and the admin ──────────────────────────────────────────────────────


def test_a_registration_whose_default_name_is_taken_is_not_a_server_error():
    User.objects.create(username=PHONE)

    again = APIClient().post(reverse("password_register"), {"phone": PHONE, "password": PASSWORD})
    assert again.status_code == 409 and "error.409.username_taken" in again.content.decode()
    _, named = _register(phone=PHONE, username="named")
    assert named.phone == PHONE

    _, a = _register(email="ann@one.example")
    _, b = _register(email="ann@two.example")
    assert a.username == "ann" and b.username != "ann"


def test_an_admin_created_account_whose_default_name_is_taken_gets_a_free_one():
    User.objects.create(username="ann")
    admin = APIClient()
    admin.force_authenticate(User.objects.create(username="boss", is_staff=True))
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_ADMIN_API": True}):
        resp = admin.post(reverse("admin-users"), {"email": "ann@one.example"}, format="json")
    assert resp.status_code == 201, resp.content
    assert resp.data["username"].startswith("user_")


def test_the_proof_cannot_be_edited_in_the_django_admin(rf):
    from django.contrib import admin

    model_admin = admin.site._registry[AuthenticatorChangeRequest]
    request = rf.get("/")
    request.user = User.objects.create_superuser(username="root", password=PASSWORD)
    assert "new_value_proved_at" in model_admin.get_readonly_fields(request)
