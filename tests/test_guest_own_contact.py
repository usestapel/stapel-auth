"""A guest account that already holds the contact being proved.

It is one account before and after: proved while signed in it is promoted,
proved while signed out it is handed over and promoted, and neither ever
merges it into itself.
"""
import json
from io import StringIO

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient
from stapel_core.django.outbox.models import OutboxEvent

from stapel_auth import accounts
from stapel_auth.models import (
    AuthenticatorChangeRequest,
    MergeSource,
    Organization,
    OrgMembership,
    SignupAttribution,
    UserMerge,
    UserSession,
)
from stapel_auth.otp.services import merge_anonymous_into

User = get_user_model()

CODE = "0000"
AUTH = {
    "AUTH_ANONYMOUS_REGISTRATION": True,
    "AUTH_ANONYMOUS": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_MAGIC_LINK": True,
    "USE_MOCK_SMS_OTP": True,
    "USE_MOCK_EMAIL_OTP": True,
    "MOCK_OTP_CODE": CODE,
    "OTP_RESEND_COOLDOWN": 0,
    "OTP_RATE_LIMIT_PER_HOUR": 0,
}
CLOSED = {**AUTH, "AUTH_PHONE_REGISTRATION": False, "AUTH_EMAIL_REGISTRATION": False}
CONTACT = {"email": "person@example.com", "phone": "+13125550100"}
KINDS = pytest.mark.parametrize("kind", ["email", "phone"])

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    cache.clear()
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield
    cache.clear()


def _guest(**fields):
    client = APIClient()
    resp = client.post(reverse("anonymous"), {}, format="json")
    assert resp.status_code in (200, 201), resp.content
    user = User.objects.get(pk=resp.data["user"]["id"])
    assert user.is_anonymous
    if fields:
        User.objects.filter(pk=user.pk).update(**fields)
    return client, user


def _prove(kind, client=None, **extra):
    client = client or APIClient()
    value = CONTACT[kind]
    body = {kind: value, **extra}
    assert client.post(reverse(f"{kind}_request"), body, format="json").status_code == 200
    return client, client.post(reverse(f"{kind}_verify"), {**body, "code": CODE}, format="json")


def _events(name):
    return [json.loads(row.event_json)["payload"] for row in OutboxEvent.objects.filter(topic=name)]


def _is_registered(user, kind):
    user.refresh_from_db()
    assert not user.is_anonymous and user.auth_type == kind
    assert getattr(user, kind) == CONTACT[kind] and getattr(user, accounts.VERIFIED_FLAGS[kind])
    assert not user.username.startswith("anon_")
    return True


# ── signed in ────────────────────────────────────────────────────────────────


@KINDS
@pytest.mark.parametrize("settings", [AUTH, CLOSED], ids=["open", "closed"])
@pytest.mark.parametrize("proved", [False, True])
def test_a_guest_confirming_the_contact_it_holds_is_promoted_on_its_row(kind, settings, proved):
    client, guest = _guest(**{kind: CONTACT[kind], accounts.VERIFIED_FLAGS[kind]: proved})
    SignupAttribution.objects.create(
        user=guest, click_id="c", click_id_type="gclid", captured_at=guest.date_joined
    )
    with override_settings(STAPEL_AUTH=settings):
        _, resp = _prove(kind, client)
    assert (resp.status_code, resp.data["status"]) == (200, "REGISTERED")
    assert resp.data["user"]["id"] == str(guest.pk)
    assert _is_registered(guest, kind)
    assert SignupAttribution.objects.filter(user=guest).exists()
    assert User.objects.count() == 1
    assert not UserMerge.objects.exists() and not _events("user.merged")
    assert [e["user_id"] for e in _events("user.signed_up")] == [str(guest.pk)]


@KINDS
def test_a_guest_without_the_contact_answers_to_the_registration_axis(kind):
    client, guest = _guest()
    with override_settings(STAPEL_AUTH=CLOSED):
        _, resp = _prove(kind, client)
    assert resp.status_code >= 400
    guest.refresh_from_db()
    assert guest.is_anonymous and not getattr(guest, kind)


def test_an_account_is_never_merged_into_itself():
    _, guest = _guest(email=CONTACT["email"])
    guest.refresh_from_db()
    for guest_id in (guest.pk, str(guest.pk)):
        with pytest.raises(ValueError):
            merge_anonymous_into(guest_id, guest, "is_email_verified", source=MergeSource.EMAIL_OTP)
    guest.refresh_from_db()
    assert guest.is_anonymous and not guest.is_email_verified
    assert UserSession.objects.filter(user=guest, is_revoked=False).exists()
    assert not UserMerge.objects.exists() and not _events("user.merged")


# ── signed out ───────────────────────────────────────────────────────────────


@KINDS
@pytest.mark.parametrize("settings", [AUTH, CLOSED], ids=["open", "closed"])
def test_a_guest_row_that_is_handed_over_becomes_a_registered_account(kind, settings):
    _, guest = _guest(**{kind: CONTACT[kind]})
    with override_settings(STAPEL_AUTH=settings):
        _, resp = _prove(kind)
    assert (resp.status_code, resp.data["status"]) == (200, "LOGGED_IN")
    assert resp.data["user"]["id"] == str(guest.pk) and not resp.data["user"]["is_anonymous"]
    assert _is_registered(guest, kind)
    assert User.objects.count() == 1
    assert len(_events("user.account_claimed")) == 1


def test_the_sign_up_is_announced_once_per_row():
    _, guest = _guest(email=CONTACT["email"])
    _prove("email")
    [event] = _events("user.signed_up")
    assert (event["user_id"], event["auth_type"], event["was_guest"]) == (str(guest.pk), "email", True)
    client, _ = _prove("email")
    _, added = _prove("phone", client, for_current_account=True)
    assert added.status_code == 200, added.content
    _prove("phone")
    assert len(_events("user.signed_up")) == 1


def test_a_registered_account_that_is_handed_over_is_not_a_sign_up():
    User.objects.create(username="earlier", email=CONTACT["email"], auth_type="email")
    _, resp = _prove("email")
    assert resp.data["status"] == "LOGGED_IN"
    assert _events("user.account_claimed") and not _events("user.signed_up")


def test_a_guest_whose_contact_was_proved_earlier_is_promoted_by_the_next_proof():
    _, guest = _guest(email=CONTACT["email"], is_email_verified=True)
    _prove("email")
    assert _is_registered(guest, "email")
    assert not _events("user.account_claimed") and len(_events("user.signed_up")) == 1


def test_the_account_stays_when_it_later_proves_a_phone_another_account_holds():
    _, guest = _guest(email=CONTACT["email"])
    holder = User.objects.create(
        username="holder", phone=CONTACT["phone"], is_phone_verified=True, auth_type="phone"
    )
    client, _ = _prove("email")
    body = {"phone": CONTACT["phone"], "for_current_account": True}
    assert client.post(reverse("phone_request"), body, format="json").status_code == 409
    # The number is free when the code is sent, and taken when it is entered.
    User.objects.filter(pk=holder.pk).update(phone=None)
    assert client.post(reverse("phone_request"), body, format="json").status_code == 200
    User.objects.filter(pk=holder.pk).update(phone=CONTACT["phone"])
    resp = client.post(reverse("phone_verify"), {**body, "code": CODE}, format="json")
    assert resp.status_code == 409, resp.content
    assert _is_registered(guest, "email")
    # Signed out it is the other account's sign-in, and this one stays too.
    _, resp = _prove("phone")
    assert (resp.data["status"], resp.data["user"]["id"]) == ("LOGGED_IN", str(holder.pk))
    assert _is_registered(guest, "email")
    assert not UserMerge.objects.exists() and not _events("user.merged")


def test_a_guest_folded_into_a_guest_row_registers_that_row():
    _, survivor = _guest(email=CONTACT["email"])
    client, guest = _guest()
    _, resp = _prove("email", client)
    assert (resp.data["status"], resp.data["user"]["id"]) == ("MERGED", str(survivor.pk))
    assert _is_registered(survivor, "email")
    assert not User.objects.filter(pk=guest.pk).exists()
    assert [e["user_id"] for e in _events("user.signed_up")] == [str(survivor.pk)]


# ── the other doors ──────────────────────────────────────────────────────────


def test_a_login_grant_registers_the_guest_row_it_signs_in_to():
    from stapel_auth.login_grant.services import LoginGrantService, issue_login_grant

    _, guest = _guest(email=CONTACT["email"])
    user, created = LoginGrantService.exchange(issue_login_grant(email=CONTACT["email"]))
    assert (user.pk, created) == (guest.pk, False)
    assert _is_registered(guest, "email")


def test_a_magic_link_registers_the_guest_row_it_signs_in_to():
    from stapel_auth.magic_link.services import MagicLinkService

    _, guest = _guest(email=CONTACT["email"])
    guest.refresh_from_db()
    token = MagicLinkService.create(guest)
    assert APIClient().get(reverse("magic_verify"), {"token": token}).status_code == 302
    assert _is_registered(guest, "email")


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_first_sso_login_keeps_the_guest_row_that_holds_the_address(signed_in):
    from stapel_auth.sso_service import SSOUserService

    _, guest = _guest(email=CONTACT["email"])
    guest.refresh_from_db()
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    user, _ = SSOUserService.get_or_create_user(
        org, {"email": CONTACT["email"], "subject_id": "s-1"}, request_user=guest if signed_in else None
    )
    assert user.pk == guest.pk
    assert _is_registered(guest, "email")
    assert not UserMerge.objects.exists()


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_verified_oauth_email_keeps_the_guest_row_that_holds_it(signed_in):
    from stapel_auth.oauth_providers import OAuthUserData
    from stapel_auth.otp.views import AuthViewSet

    _, guest = _guest(email=CONTACT["email"])
    guest.refresh_from_db()
    data = OAuthUserData(
        id="g-1", email=CONTACT["email"], username="p", avatar=None, email_verified=True
    )
    user, _ = AuthViewSet()._resolve_oauth_user("google", data, guest if signed_in else None)
    assert user.pk == guest.pk
    assert _is_registered(guest, "email")
    assert not UserMerge.objects.exists()


# ── the audit ────────────────────────────────────────────────────────────────


def _row(name, **fields):
    password = fields.pop("password", None)
    user = User(username=name, **fields)
    user.set_password(password)
    user.save()
    return str(user.pk)


def test_the_audit_counts_who_is_handed_over_and_which_guests_hold_a_contact():
    bare = _row("bare", email="a@example.com")
    with_password = _row("password", email="b@example.com", password="Owner-pass-123!")
    by_phone = _row("phone", phone="+13125550111")
    _row("phone-password", phone="+13125550112", password="Owner-pass-123!")
    _row("staff", email="c@example.com", is_staff=True)
    guest = _row("guest", email="d@example.com", is_anonymous=True)
    proved_guest = _row("proved", phone="+13125550113", is_phone_verified=True, is_anonymous=True)
    _row("bare-guest", is_anonymous=True)
    inactive = _row("inactive", email="e@example.com", is_anonymous=True, is_active=False)
    inactive_staff = _row("old-staff", email="f@example.com", is_staff=True, is_active=False)
    from stapel_core.gdpr.identity import anonymize_identity

    erased = User.objects.get(pk=_row("erased", email="g@example.com", is_anonymous=True))
    anonymize_identity(erased)
    erased_proved = User.objects.get(
        pk=_row("erased-2", email="h@example.com", is_email_verified=True, is_anonymous=True)
    )
    anonymize_identity(erased_proved)
    org = Organization.objects.create(name="Org", slug="org", domain="example.com")
    for row in (erased, erased_proved):
        OrgMembership.objects.create(user=row, org=org)
        AuthenticatorChangeRequest.objects.create(
            user=row, change_type="email", old_value="x", new_value=f"y{row.pk}@example.com",
            scheduled_at=timezone.now(),
        )
    closed = _row("closed", email="i@example.com", is_active=False)
    closed_proved = _row("closed-2", phone="+13125550114", is_phone_verified=True, is_active=False)
    closed_guest = _row(
        "closed-3", email="j@example.com", is_email_verified=True, is_anonymous=True, is_active=False
    )
    kept = User.objects.get(pk=bare)
    UserMerge.objects.create(merged_id=kept.pk, survivor_id=kept.pk, source=MergeSource.EMAIL_OTP)
    UserMerge.objects.create(merged_id=guest, survivor_id=kept.pk)

    out = StringIO()
    call_command("auth_contact_change_audit", "--json", stdout=out)
    report = json.loads(out.getvalue())

    def ids(name):
        return {row["user_id"] for row in report[name]["accounts"]}

    assert ids("would_be_handed_over_email") == {bare, with_password, guest}
    assert ids("would_be_handed_over_email_no_other_way_in") == {bare, guest}
    assert ids("would_be_handed_over_email_password_only") == {with_password}
    assert ids("would_be_handed_over_phone") == {by_phone}
    guests = {row["user_id"]: row["contacts"] for row in report["guests_holding_contact"]["accounts"]}
    unverified = {"email": "unverified"}
    assert guests == {
        guest: unverified, inactive: unverified, proved_guest: {"phone": "verified"},
        closed_guest: {"email": "verified"},
    }
    assert ids("guests_holding_contact_inactive") == {inactive, closed_guest}
    # Released and left; refused until an operator acts.
    assert ids("would_lose_email_inactive") == {inactive}
    assert inactive in ids("would_lose_email")
    assert ids("would_lose_phone_inactive") == set()
    assert ids("refused_email_inactive") == {inactive_staff, closed, closed_guest}
    assert ids("refused_phone_inactive") == {closed_proved}
    assert not {inactive_staff, closed} & ids("would_lose_email")
    gone = {str(erased.pk), str(erased_proved.pk)}
    assert ids("erased_accounts") == gone
    assert [name for name in report if name != "erased_accounts" and any(
        str(pk) in json.dumps(report[name]) for pk in gone
    )] == []
    [merge] = report["self_merged_ledger_rows"]["merges"]
    assert (merge["user_id"], merge["source"]) == (bare, MergeSource.EMAIL_OTP)
    assert "@" not in out.getvalue() and "+1312" not in out.getvalue()
