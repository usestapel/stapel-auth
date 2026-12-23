"""A phone or e-mail becomes an account's verified one only by proof.

The delayed change asks for a code sent to the new value; what is applied is
checked again when it is applied; a contact that was only typed in neither
blocks nor receives the person who proves it.
"""
import json
import uuid
from datetime import timedelta
from io import StringIO
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient, APIRequestFactory, force_authenticate

from stapel_auth.models import (
    AuthenticatorChangeRequest,
    AuthenticatorChangeStatus,
    LinkedOAuthAccount,
    PasskeyCredential,
    TOTPDevice,
    UserSession,
)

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
    "AUTH_MAGIC_LINK_LOGIN": True,
    "USE_MOCK_SMS_OTP": True,
    "USE_MOCK_EMAIL_OTP": True,
    "MOCK_OTP_CODE": CODE,
    "OTP_RESEND_COOLDOWN": 0,
    "OTP_RATE_LIMIT_PER_HOUR": 0,
}

NEW = {"phone": "+13125550100", "email": "new@example.com"}
OLD = {"phone": "+13125550199", "email": "old@example.com"}
KINDS = pytest.mark.parametrize("kind", ["phone", "email"])
PASSWORD = "Owner-pass-123!"

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield


@pytest.fixture
def notices():
    with patch("stapel_core.notifications.request_notification", return_value=True) as core, \
         patch("stapel_auth.tasks.request_notification", core):
        yield core


def _sent(notices, kind):
    return [c.kwargs for c in notices.call_args_list if c.kwargs["notification_type"] == kind]


def _owner(**extra):
    fields = {
        "username": "owner", **OLD, "is_email_verified": True, "is_phone_verified": True,
        "password": PASSWORD, **extra,
    }
    return User.objects.create_user(**fields)


def _as(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _initiate(user, kind, value=None, code=CODE):
    client = _as(user)
    value = value or NEW[kind]
    sent = client.post(reverse(f"{kind}_delayed_request_new"), {kind: value})
    assert sent.status_code == 200, sent.content
    return client.post(reverse(f"{kind}_delayed_initiate"), {kind: value, "code": code})


def _pending(user, kind, *, proved=True, due=timedelta(minutes=1), **extra):
    now = timezone.now()
    extra.setdefault("notification_day_13_sent", True)
    row = AuthenticatorChangeRequest.objects.create(
        user=user, change_type=kind, old_value=getattr(user, kind) or "", new_value=NEW[kind],
        scheduled_at=now - due, new_value_proved_at=now if proved else None, **extra,
    )
    return row


def _run():
    from stapel_auth.tasks import execute_pending_changes

    return execute_pending_changes()


def _otp(kind, value, client=None, **extra):
    client = client or APIClient()
    client.post(reverse(f"{kind}_request"), {kind: value, **extra})
    return client.post(reverse(f"{kind}_verify"), {kind: value, "code": CODE, **extra})


# ── the delayed change ───────────────────────────────────────────────────────


@KINDS
def test_delayed_change_without_proof_never_verifies_the_new_value(kind):
    from stapel_auth.otp.views import AuthenticatorChangeViewSet

    user = _owner()
    request = APIRequestFactory().post("/", {kind: NEW[kind]}, format="json")
    force_authenticate(request, user)
    AuthenticatorChangeViewSet.as_view({"post": f"{kind}_delayed_initiate"})(request)

    AuthenticatorChangeRequest.objects.update(scheduled_at=timezone.now() - timedelta(minutes=1))
    _run()

    user.refresh_from_db()
    held = getattr(user, kind) == NEW[kind] and getattr(user, f"is_{kind}_verified")
    assert not held, f"the account holds a verified {kind} nobody proved"


@KINDS
@pytest.mark.parametrize("code,key", [
    (None, "error.400.new_value_proof_required"),
    ("", "error.400.new_value_proof_required"),
    ("9999", "error.400.invalid_code"),
])
def test_initiate_without_a_valid_code_writes_nothing(kind, code, key):
    client = _as(_owner())
    assert client.post(reverse(f"{kind}_delayed_request_new"), {kind: NEW[kind]}).status_code == 200
    body = {kind: NEW[kind]} if code is None else {kind: NEW[kind], "code": code}
    resp = client.post(reverse(f"{kind}_delayed_initiate"), body)
    assert resp.status_code == 400
    assert key in resp.content.decode()
    assert not AuthenticatorChangeRequest.objects.exists()


def test_a_body_that_is_not_an_object_is_a_400():
    for step in ("request_new", "initiate"):
        assert _as(_owner(username=step)).post(reverse(f"phone_delayed_{step}"), [], format="json").status_code == 400


@KINDS
def test_a_code_sent_to_another_value_is_no_proof(kind):
    client = _as(_owner())
    client.post(reverse(f"{kind}_delayed_request_new"), {kind: NEW[kind]})
    other = {"phone": "+13125550177", "email": "third@example.com"}[kind]
    resp = client.post(reverse(f"{kind}_delayed_initiate"), {kind: other, "code": CODE})
    assert resp.status_code == 400
    assert not AuthenticatorChangeRequest.objects.exists()


@KINDS
def test_a_proved_change_is_applied_after_the_delay_and_the_old_contact_is_told(kind, notices):
    from stapel_auth.tasks import send_change_notifications

    user = _owner()
    resp = _initiate(user, kind)
    assert resp.status_code == 201, resp.content
    row = AuthenticatorChangeRequest.objects.get()
    assert row.new_value_proved_at is not None

    assert _run() == 0  # the delay stands
    user.refresh_from_db()
    assert getattr(user, kind) == OLD[kind]

    AuthenticatorChangeRequest.objects.update(created_at=timezone.now() - timedelta(days=13))
    send_change_notifications()
    for notice in ("auth_change_requested", "auth_change_reminder", "auth_change_urgent"):
        assert _sent(notices, notice)[0][kind] == OLD[kind]

    AuthenticatorChangeRequest.objects.update(scheduled_at=timezone.now() - timedelta(minutes=1))
    assert _run() == 1
    user.refresh_from_db()
    row.refresh_from_db()
    assert getattr(user, kind) == NEW[kind] and getattr(user, f"is_{kind}_verified")
    assert row.status == AuthenticatorChangeStatus.COMPLETED
    assert OLD[kind] in [n[kind] for n in _sent(notices, "auth_change_completed")]


@KINDS
def test_a_value_taken_before_the_change_is_applied_fails_the_request(kind, notices):
    user = _owner()
    row = _pending(user, kind)
    User.objects.create_user(username="other", **{kind: NEW[kind], f"is_{kind}_verified": True})

    assert _run() == 0
    user.refresh_from_db()
    row.refresh_from_db()
    assert row.status == AuthenticatorChangeStatus.FAILED and row.completed_at is None
    assert getattr(user, kind) == OLD[kind]
    assert User.objects.filter(**{kind: NEW[kind]}).count() == 1
    [notice] = _sent(notices, "auth_change_rejected")
    assert notice[kind] == OLD[kind] and notice["variables"]["reason"] == "not_available"


@KINDS
def test_a_value_taken_during_the_instant_change_fails_the_request(kind, notices):
    user = _owner()
    client = _as(user)
    client.post(reverse(f"{kind}_instant_request_old"), {})
    token = client.post(reverse(f"{kind}_instant_verify_old"), {"code": CODE}).data["change_token"]
    body = {kind: NEW[kind], "change_token": token}
    assert client.post(reverse(f"{kind}_instant_request_new"), body).status_code == 200
    User.objects.create_user(username="other", **{kind: NEW[kind], f"is_{kind}_verified": True})

    resp = client.post(reverse(f"{kind}_instant_verify_new"), {**body, "code": CODE})
    assert resp.status_code == 409, resp.content
    user.refresh_from_db()
    assert getattr(user, kind) == OLD[kind]
    assert User.objects.filter(**{kind: NEW[kind]}).count() == 1
    assert AuthenticatorChangeRequest.objects.get().status == AuthenticatorChangeStatus.FAILED
    assert _sent(notices, "auth_change_rejected")


@KINDS
def test_an_instant_change_reserves_nothing_before_the_proof(kind):
    client = _as(_owner())
    client.post(reverse(f"{kind}_instant_request_old"), {})
    token = client.post(reverse(f"{kind}_instant_verify_old"), {"code": CODE}).data["change_token"]
    client.post(reverse(f"{kind}_instant_request_new"), {kind: NEW[kind], "change_token": token})

    resp = _otp(kind, NEW[kind])
    assert resp.status_code == 200 and resp.data["status"] == "REGISTERED"


# ── requests written before the proof existed ────────────────────────────────


@KINDS
def test_a_pending_request_without_proof_is_rejected_not_applied(kind, notices):
    user = _owner()
    row = _pending(user, kind, proved=False)
    assert _run() == 0
    user.refresh_from_db()
    row.refresh_from_db()
    assert getattr(user, kind) == OLD[kind]
    assert row.status == AuthenticatorChangeStatus.EXPIRED
    [notice] = _sent(notices, "auth_change_rejected")
    assert notice[kind] == OLD[kind] and notice["variables"]["reason"] == "unproven"


@KINDS
def test_a_pending_request_without_proof_does_not_stand_in_the_way(kind, notices):
    _pending(_owner(), kind, proved=False, due=-timedelta(days=10))
    resp = _otp(kind, NEW[kind])
    assert resp.status_code == 200 and resp.data["status"] == "REGISTERED"


@KINDS
def test_a_proof_replaces_another_accounts_request_without_one(kind, notices):
    stale = _pending(_owner(), kind, proved=False, due=-timedelta(days=10))
    second = User.objects.create_user(
        username="second", phone="+13125550188", email="second@example.com",
        is_email_verified=True, is_phone_verified=True,
    )
    assert _initiate(second, kind).status_code == 201
    stale.refresh_from_db()
    assert stale.status == AuthenticatorChangeStatus.EXPIRED


@KINDS
@pytest.mark.parametrize("overdue,applied", [(6, True), (8, False), (60, False)])
def test_a_long_overdue_request_is_rejected_on_the_first_tick(kind, overdue, applied, notices):
    """Whether or not cleanup_expired_requests ever ran."""
    user = _owner()
    row = _pending(user, kind, due=timedelta(days=overdue))
    AuthenticatorChangeRequest.objects.update(created_at=timezone.now() - timedelta(days=overdue + 14))
    assert _run() == int(applied)
    user.refresh_from_db()
    row.refresh_from_db()
    assert (getattr(user, kind) == NEW[kind]) is applied
    assert row.status == ("completed" if applied else "expired")
    if not applied:
        assert _sent(notices, "auth_change_rejected")[0]["variables"]["reason"] == "overdue"


def test_the_operator_command_lists_both_groups_and_changes_nothing():
    user = _owner()
    pending = _pending(user, "phone", proved=False)
    done = _pending(user, "email", proved=False, status="completed", completed_at=timezone.now())
    User.objects.filter(pk=user.pk).update(email=NEW["email"])
    proved_user = User.objects.create_user(username="proved", email="p@example.com", is_email_verified=True)
    AuthenticatorChangeRequest.objects.create(
        user=proved_user, change_type="email", old_value="a@example.com", new_value="p@example.com",
        scheduled_at=timezone.now(), new_value_proved_at=timezone.now(), status="completed",
    )

    out = StringIO()
    call_command("auth_contact_change_audit", stdout=out)
    counts = dict(line.split(": ") for line in out.getvalue().splitlines())
    assert {name: n for name, n in counts.items() if n != "0"} == {
        "pending_unproven": "1", "completed_unproven": "1",
    }

    out = StringIO()
    call_command("auth_contact_change_audit", "--json", stdout=out)
    report = json.loads(out.getvalue())
    assert [r["request_id"] for r in report["pending_unproven"]["requests"]] == [str(pending.pk)]
    [row] = report["completed_unproven"]["requests"]
    assert row["request_id"] == str(done.pk) and row["still_held"] is True
    for secret in (*NEW.values(), *OLD.values()):
        assert secret not in out.getvalue()
    user.refresh_from_db()
    assert user.email == NEW["email"] and user.is_email_verified


# ── the axis ─────────────────────────────────────────────────────────────────


def test_the_axis_is_off_by_default():
    from stapel_auth.conf import DEFAULTS

    assert DEFAULTS["AUTH_DELAYED_CONTACT_CHANGE"] is False


@KINDS
def test_with_the_axis_off_a_change_cannot_be_started_or_applied(kind, notices):
    user = _owner()
    row = _pending(user, kind)
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_DELAYED_CONTACT_CHANGE": False}):
        for step in ("request_new", "initiate"):
            resp = _as(user).post(reverse(f"{kind}_delayed_{step}"), {kind: NEW[kind], "code": CODE})
            assert resp.status_code == 403, step
            assert resp.json()["localizable_error"] == "error.403.delayed_change_disabled"
        assert _run() == 0
        # A change that will not be applied reserves nothing.
        assert _otp(kind, NEW[kind]).data["status"] == "REGISTERED"
    user.refresh_from_db()
    row.refresh_from_db()
    assert getattr(user, kind) == OLD[kind] and row.status == "pending"


@KINDS
def test_with_the_axis_off_an_earlier_request_is_shown_and_can_be_cancelled(kind, notices):
    user = _owner()
    row = _pending(user, kind)
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_DELAYED_CONTACT_CHANGE": False}):
        assert _run() == 0
        shown = _as(user).get(reverse(f"{kind}_delayed_status"))
        assert shown.status_code == 200 and shown.data["change_request_id"] == str(row.pk)
        gone = _as(user).post(reverse(f"{kind}_delayed_cancel"), {"change_request_id": str(row.pk)})
        assert gone.status_code == 200 and gone.data["status"] == "CANCELLED"
        assert _as(user).get(reverse(f"{kind}_delayed_status")).data["has_pending_change"] is False
    row.refresh_from_db()
    assert row.status == AuthenticatorChangeStatus.CANCELLED


@pytest.mark.parametrize("axis", [True, False])
def test_a_pending_totp_removal_is_applied_whatever_the_axis_says(axis, notices):
    """Neither the proof rule nor the overdue rule is about TOTP."""
    from stapel_auth.tasks import send_change_notifications

    def removal(name, due):
        user = User.objects.create_user(username=name, email=f"{name}@example.com", is_email_verified=True)
        TOTPDevice.objects.create(user=user, secret="S" * 32, is_active=True)
        row = AuthenticatorChangeRequest.objects.create(
            user=user, change_type="totp", old_value="", new_value=f"totp:{uuid.uuid4().hex}",
            scheduled_at=timezone.now() - due,
        )
        return user, row

    rows = [removal("due", timedelta(minutes=1)), removal("late", timedelta(days=60))]
    AuthenticatorChangeRequest.objects.update(created_at=timezone.now() - timedelta(days=2))
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_DELAYED_CONTACT_CHANGE": axis}):
        assert send_change_notifications() == 2
        assert _run() == 2
    for user, row in rows:
        row.refresh_from_db()
        assert row.status == AuthenticatorChangeStatus.COMPLETED
        assert not TOTPDevice.objects.filter(user=user).exists()
    assert not _sent(notices, "auth_change_rejected")


# ── a contact somebody only typed in ─────────────────────────────────────────

THEIRS = "earlier@example.com"


def _register(**body):
    client = APIClient()
    resp = client.post(reverse("password_register"), {"password": PASSWORD, **body})
    assert resp.status_code == 200, resp.content
    return client, resp.data["tokens"], User.objects.get(pk=resp.data["user"]["id"])


def _with_every_means(user):
    PasskeyCredential.objects.create(user=user, credential_id=b"cred-1", public_key=b"pk", sign_count=0)
    LinkedOAuthAccount.objects.create(user=user, provider="google", provider_user_id="g-1")
    User.objects.filter(pk=user.pk).update(oauth_provider="github", oauth_id="gh-1")


def test_the_person_who_proves_a_phone_gets_an_account_of_their_own():
    _, tokens, earlier = _register(phone=NEW["phone"], email=THEIRS)
    _with_every_means(earlier)

    resp = _otp("phone", NEW["phone"])
    assert resp.status_code == 200 and resp.data["status"] == "REGISTERED"
    prover = User.objects.get(phone=NEW["phone"])
    assert prover.pk != earlier.pk and prover.is_phone_verified
    assert (prover.email, prover.oauth_id) == (None, None) and not prover.has_usable_password()

    # Each means set before opens the earlier account or nothing: never the prover's.
    mine = str(prover.pk)
    by_password = APIClient().post(reverse("password_login"), {"login": THEIRS, "password": PASSWORD})
    assert by_password.data["user"]["id"] == str(earlier.pk) != mine
    by_phone = APIClient().post(reverse("password_login"), {"login": NEW["phone"], "password": PASSWORD})
    assert by_phone.status_code == 401
    by_refresh = APIClient().post(reverse("token_refresh"), {"refresh": tokens["refresh"]})
    if by_refresh.status_code == 200:
        import jwt

        claims = jwt.decode(by_refresh.json()["access"], options={"verify_signature": False})
        assert str(claims["user_id"]) == str(earlier.pk)
    assert UserSession.objects.filter(user=prover, is_revoked=False).count() == 1
    assert not PasskeyCredential.objects.filter(user=prover).exists()
    assert not TOTPDevice.objects.filter(user=prover).exists()
    assert not LinkedOAuthAccount.objects.filter(user=prover).exists()
    assert not User.objects.filter(oauth_provider="github", oauth_id="gh-1", pk=prover.pk).exists()
    by_email = _otp("email", THEIRS)
    assert by_email.data["user"]["id"] != mine


def test_a_totp_device_on_the_earlier_account_does_not_stop_the_prover():
    _, _, earlier = _register(phone=NEW["phone"], email=THEIRS)
    TOTPDevice.objects.create(user=earlier, secret="S" * 32, is_active=True)
    resp = _otp("phone", NEW["phone"])
    assert resp.data["status"] == "REGISTERED"
    assert TOTPDevice.objects.get().user_id == earlier.pk


def test_the_earlier_account_keeps_everything_but_the_phone():
    _, tokens, earlier = _register(phone=NEW["phone"], email=THEIRS)
    _otp("phone", NEW["phone"])
    earlier.refresh_from_db()
    assert (earlier.phone, earlier.email) == (None, THEIRS)
    assert earlier.check_password(PASSWORD)
    assert UserSession.objects.filter(user=earlier, is_revoked=False).exists()


def test_an_earlier_account_known_only_by_its_phone_still_opens_with_its_password():
    _, _, earlier = _register(phone=NEW["phone"])
    _otp("phone", NEW["phone"])
    resp = APIClient().post(reverse("password_login"), {"login": NEW["phone"], "password": PASSWORD})
    assert resp.data["user"]["id"] == str(earlier.pk)


def test_verifying_ones_own_phone_while_signed_in_keeps_the_account_whole():
    client, _, user = _register(phone=NEW["phone"], email=THEIRS)
    resp = _otp("phone", NEW["phone"], client=_as(user), for_current_account=True)
    assert resp.status_code == 200 and resp.data["status"] == "MODIFIED"
    assert User.objects.count() == 1
    user.refresh_from_db()
    assert (user.phone, user.email, user.is_phone_verified) == (NEW["phone"], THEIRS, True)
    assert user.check_password(PASSWORD)
    # From then on the phone signs in to this account.
    again = _otp("phone", NEW["phone"])
    assert again.data["status"] == "LOGGED_IN" and again.data["user"]["id"] == str(user.pk)


@KINDS
def test_a_signed_in_owner_can_add_a_contact_somebody_else_typed_in(kind):
    _, _, earlier = _register(**{kind: NEW[kind], "username": "earlier"})
    fields = {"phone": None, "is_phone_verified": False} if kind == "phone" else {"email": None, "is_email_verified": False}
    owner = _owner(**fields)
    resp = _otp(kind, NEW[kind], client=_as(owner), for_current_account=True)
    assert resp.status_code == 200, resp.content
    owner.refresh_from_db()
    earlier.refresh_from_db()
    assert getattr(owner, kind) == NEW[kind] and getattr(earlier, kind) is None


def test_the_person_who_proves_an_email_gets_the_password_account_clean():
    _, tokens, earlier = _register(email=NEW["email"], phone=OLD["phone"])
    AuthenticatorChangeRequest.objects.create(
        user=earlier, change_type="email", old_value=NEW["email"], new_value=THEIRS,
        new_value_proved_at=timezone.now(), scheduled_at=timezone.now() - timedelta(minutes=1),
    )
    resp = _otp("email", NEW["email"])
    assert resp.data["status"] == "LOGGED_IN" and resp.data["user"]["id"] == str(earlier.pk)

    earlier.refresh_from_db()
    login = APIClient().post(reverse("password_login"), {"login": NEW["email"], "password": PASSWORD})
    assert login.status_code == 401
    assert APIClient().post(reverse("token_refresh"), {"refresh": tokens["refresh"]}).status_code in (400, 401, 403)
    assert earlier.phone is None
    _run()
    earlier.refresh_from_db()
    assert earlier.email == NEW["email"]
    assert UserSession.objects.filter(user=earlier, is_revoked=False).count() == 1


@pytest.mark.parametrize("means", ["totp", "passkey", "oauth", "phone"])
def test_an_account_with_more_than_a_password_is_not_handed_over_by_email(means):
    _, _, earlier = _register(email=NEW["email"], phone=OLD["phone"])
    if means == "totp":
        TOTPDevice.objects.create(user=earlier, secret="S" * 32, is_active=True)
    elif means == "passkey":
        PasskeyCredential.objects.create(user=earlier, credential_id=b"c", public_key=b"pk", sign_count=0)
    elif means == "oauth":
        LinkedOAuthAccount.objects.create(user=earlier, provider="google", provider_user_id="g-1")
    else:
        User.objects.filter(pk=earlier.pk).update(is_phone_verified=True)

    resp = _otp("email", NEW["email"])
    assert resp.data["status"] == "REGISTERED" and resp.data["user"]["id"] != str(earlier.pk)
    earlier.refresh_from_db()
    assert earlier.email is None and earlier.phone == OLD["phone"]
    # The name and password that opened it still do.
    assert earlier.username == "new"
    login = APIClient().post(reverse("password_login"), {"login": NEW["email"], "password": PASSWORD})
    if means == "totp":
        assert login.data["status"] == "TOTP_REQUIRED"
    else:
        assert login.data["user"]["id"] == str(earlier.pk)


@KINDS
def test_an_imported_row_nobody_can_enter_is_adopted_with_its_data(kind):
    row = User.objects.create(username="imported", first_name="Ann", **OLD)
    resp = _otp(kind, OLD[kind])
    assert resp.data["status"] == "LOGGED_IN" and resp.data["user"]["id"] == str(row.pk)
    row.refresh_from_db()
    assert row.first_name == "Ann" and (row.phone, row.email) == (OLD["phone"], OLD["email"])


@KINDS
def test_password_registration_respects_a_proved_pending_change(kind):
    _pending(_owner(), kind, due=-timedelta(days=10))
    resp = APIClient().post(reverse("password_register"), {kind: NEW[kind], "password": PASSWORD})
    assert resp.status_code == 409 and f"error.409.{kind}_taken" in resp.content.decode()


def test_a_magic_link_proves_only_the_mailbox_it_was_sent_to():
    from stapel_auth.magic_link.services import MagicLinkService

    user = User.objects.create(username="linked", email="first@example.com")
    token = MagicLinkService.create(user)
    User.objects.filter(pk=user.pk).update(email="second@example.com")
    resp = APIClient().get(reverse("magic_verify"), {"token": token})
    assert "invalid_link" in resp["Location"]
    user.refresh_from_db()
    assert not user.is_email_verified


def test_a_login_grant_does_not_share_the_account_with_an_earlier_password():
    from stapel_auth.login_grant.services import LoginGrantService

    _, _, earlier = _register(email=NEW["email"])
    user, created = LoginGrantService.exchange(LoginGrantService.issue(email=NEW["email"]))
    assert (user.pk, created) == (earlier.pk, False)
    user.refresh_from_db()
    assert user.is_email_verified and not user.has_usable_password()


@pytest.mark.parametrize("domain,verified", [("example.com", True), ("elsewhere.com", False), ("", True)])
def test_a_domain_limits_which_sso_email_is_verified(domain, verified):
    from stapel_auth.models import Organization
    from stapel_auth.sso_service import SSOUserService

    org = Organization.objects.create(name="Org", slug="org", domain=domain, sso_enforced=False)
    attrs = {"email": NEW["email"], "first_name": "", "last_name": "", "subject_id": "s-1"}
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_SSO_REGISTRATION": True}):
        guest = User.create_anonymous_user()
        user, _ = SSOUserService.get_or_create_user(org, attrs, request_user=guest)
        assert user.is_email_verified is verified


# ── more than one row, and one code ──────────────────────────────────────────


def _two_phones():
    now = timezone.now()
    make = lambda name, flag, age: User.objects.create_user(  # noqa: E731
        username=name, phone=NEW["phone"], is_phone_verified=flag, password=PASSWORD,
        date_joined=now - timedelta(days=age),
    )
    return make("unproven", False, 30), make("older", True, 20), make("newer", True, 10)


def test_lookups_with_several_rows_take_the_verified_then_the_oldest():
    _, older, newer = _two_phones()
    assert _otp("phone", NEW["phone"]).data["user"]["id"] == str(older.pk)

    client = APIClient()
    assert client.post(reverse("password_reset_phone_request"), {"phone": NEW["phone"]}).status_code == 200
    resp = client.post(
        reverse("password_reset_phone_verify"),
        {"phone": NEW["phone"], "code": CODE, "new_password": "Another-pass-456!"},
    )
    assert resp.status_code == 200, resp.content
    older.refresh_from_db()
    newer.refresh_from_db()
    assert older.check_password("Another-pass-456!") and newer.check_password(PASSWORD)


def test_one_code_is_spent_once_even_when_two_checks_both_match():
    from stapel_core.verification.codes import CodeCheck, CodeOutcome

    from stapel_auth.otp.services import PhoneVerificationService

    service = PhoneVerificationService()
    service.send_verification_code(NEW["phone"])
    with patch.object(type(service.store), "check", return_value=CodeCheck(CodeOutcome.OK)):
        first, second = service.verify_code(NEW["phone"], CODE), service.verify_code(NEW["phone"], CODE)
        assert first == {"success": True} and second == {"error": "expired"}
        service.send_verification_code(NEW["phone"])
        assert service.verify_code(NEW["phone"], CODE) == {"success": True}


# ── admin API ────────────────────────────────────────────────────────────────


def _admin_create(**body):
    staff = User.objects.create_user(username=f"staff-{uuid.uuid4().hex[:6]}", is_staff=True)
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_ADMIN_API": True}):
        return _as(staff).post(reverse("admin-users"), {"username": uuid.uuid4().hex, **body}, format="json")


@KINDS
@pytest.mark.parametrize("mark_verified", [True, False])
def test_admin_create_refuses_a_contact_another_account_holds(kind, mark_verified):
    _owner()
    resp = _admin_create(**{kind: OLD[kind], "mark_verified": mark_verified})
    assert resp.status_code == 409 and f"error.409.{kind}_taken" in resp.content.decode()
    assert User.objects.filter(**{kind: OLD[kind]}).count() == 1


@KINDS
def test_admin_create_never_leaves_two_rows_with_one_contact(kind):
    _register(**{kind: NEW[kind], "username": "earlier"})
    assert _admin_create(**{kind: NEW[kind], "mark_verified": False}).status_code == 409
    resp = _admin_create(**{kind: NEW[kind]})
    assert resp.status_code == 201, resp.content
    [row] = User.objects.filter(**{kind: NEW[kind]})
    assert getattr(row, f"is_{kind}_verified")


# ── one normalisation ────────────────────────────────────────────────────────

FORMAT, INVALID = "error.400.invalid_phone_format", "error.400.invalid_phone"
NUMBERS = [
    ("+13125550100", "+13125550100"),
    ("+1 312 555 0100", "+13125550100"),
    ("+1 (312) 555-0100", "+13125550100"),
    ("  +13125550100 ", "+13125550100"),
    ("+13125550100 ext. 12", "+13125550100"),
    ("+1 312 KLL 0100", "+13125550100"),
    ("+١٣١٢٥٥٥٠١٠٠", "+13125550100"),
    ("0013125550100", FORMAT),
    ("13125550100", FORMAT),
    ("not-a-phone", FORMAT),
    ("+12345", INVALID),
]


@pytest.mark.parametrize("raw,expected", NUMBERS)
def test_the_three_serializers_normalise_alike(raw, expected):
    from stapel_auth.admin.serializers import AdminUserCreateRequestSerializer
    from stapel_auth.otp.serializers import PhoneAuthRequestSerializer
    from stapel_auth.password.serializers import PasswordRegisterSerializer
    from stapel_core.django.api.errors import StapelValidationError

    for serializer in (
        PhoneAuthRequestSerializer(data={"phone": raw}),
        PasswordRegisterSerializer(data={"phone": raw, "password": PASSWORD}),
        AdminUserCreateRequestSerializer(data={"phone": raw}),
    ):
        try:
            valid = serializer.is_valid()
        except StapelValidationError as exc:
            valid, errors = False, str(exc.detail)
        else:
            errors = str(serializer.errors)
        if expected.startswith("+"):
            assert valid, errors
            assert serializer.validated_data["phone"] == expected
        else:
            assert not valid and expected in errors, (type(serializer).__name__, errors)


def test_the_serializers_share_one_helper():
    from stapel_auth import phones
    from stapel_auth.admin import serializers as admin
    from stapel_auth.otp import serializers as otp
    from stapel_auth.password import serializers as password

    assert admin.normalize_phone is otp.normalize_phone is password.normalize_phone is phones.normalize_phone
