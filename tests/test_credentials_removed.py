"""A sign-in whose proof removed the credentials an account had says so.

The rule itself (which accounts change hands) is ``test_account_handover``'s;
here: at every door the answer names what was removed, the event and the audit
row are written, and an answer that removed nothing has no such field.
"""
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth.models import AuthAuditLog, Organization, OrgMembership, TOTPDevice, UserSession
from stapel_auth.tests.test_inactive_accounts import (
    CONTACT,
    DOORS,
    EMAIL,
    PASSWORD,
    PHONE,
    _caller,
    _code,
    _config,  # noqa: F401  (the fixture that switches the doors on)
    _events,
    _row,
)

User = get_user_model()
pytestmark = pytest.mark.django_db

EMAIL_DOORS = ["email code", "oauth login", "oauth callback", "sso", "login grant", "magic link"]


def _removed(resp):
    if resp.status_code == 302:
        [value] = parse_qs(urlparse(resp["Location"]).query).get("credentials_removed", [None])
        return value and value.split(",")
    assert resp.status_code == 200, resp.content
    return resp.json().get("credentials_removed")


def _is_domain_member(row):
    org, _ = Organization.objects.get_or_create(slug="org", defaults={"name": "Org", "domain": "example.com"})
    OrgMembership.objects.create(org=org, user=row)


@pytest.mark.parametrize("caller", ["signed out", "guest"])
@pytest.mark.parametrize("name", EMAIL_DOORS)
def test_every_door_names_what_it_removed(name, caller):
    if name == "magic link" and caller == "guest":
        pytest.skip("a browser with another session is a conflict, not a sign-in")
    if name in ("sso", "login grant") and caller == "guest":
        pytest.skip("the door does not read the guest")
    row = _row("own", active=True, password=PASSWORD, email=EMAIL)
    present = DOORS[name][0](_caller(caller), row)
    resp = present()
    assert _removed(resp) == ["password"]
    assert not User.objects.get(pk=row.pk).has_usable_password()
    [event] = _events("user.account_claimed")
    assert (event["user_id"], event["kind"]) == (str(row.pk), "email")
    assert AuthAuditLog.objects.filter(user=row, event_type="account_claimed").count() == 1


@pytest.mark.parametrize("fields", [{"is_email_verified": True, "password": PASSWORD}, {}])
@pytest.mark.parametrize("name", EMAIL_DOORS)
def test_an_answer_that_removed_nothing_has_no_such_field(name, fields):
    row = _row("own", active=True, email=EMAIL, **fields)
    resp = DOORS[name][0](APIClient(), row)()
    assert _removed(resp) is None
    assert "credentials_removed" not in (resp["Location"] if resp.status_code == 302 else resp.content.decode())


def test_the_second_sign_in_says_nothing():
    _row("own", active=True, password=PASSWORD, email=EMAIL)
    assert _removed(_code("email")(APIClient(), None)()) == ["password"]
    assert _removed(_code("email")(APIClient(), None)()) is None


def test_the_redirect_keeps_the_query_of_its_target():
    from stapel_auth.magic_link.services import MagicLinkService

    row = _row("own", active=True, password=PASSWORD, email=EMAIL)
    token = MagicLinkService.create(row, redirect_url="/in?a=1#part")
    resp = APIClient().get(reverse("magic_verify"), {"token": token})
    assert resp["Location"] == "/in?a=1&credentials_removed=password#part"


SECRET = "JBSWY3DPEHPK3PXP"
#: The two doors that ask an account's second factor only when told to.
STEP_UP = {"OAUTH_STEP_UP": True, "AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS": "step_up"}


# ── a second factor ──────────────────────────────────────────────────────────


def _signed_in(row):
    resp = APIClient().post(reverse("password_login"), {"login": "own", "password": PASSWORD}, format="json")
    assert resp.status_code == 200, resp.content
    return UserSession.objects.get(user=row)


def _account(**fields):
    """An account with a password, a live session and TOTP."""
    row = _row("own", active=True, password=PASSWORD, **fields)
    session = _signed_in(row)
    TOTPDevice.objects.create(user=row, secret=SECRET, is_active=True)
    return row, session


def _intact(row, session):
    after = User.objects.get(pk=row.pk)
    assert after.password == row.password
    assert TOTPDevice.objects.filter(user=row, is_active=True).exists()
    assert UserSession.objects.filter(pk=session.pk, is_revoked=False).exists()
    assert not _events("user.account_claimed")


@pytest.mark.parametrize("name", ["email code", "phone code", "oauth login", "login grant", "magic link"])
def test_nothing_is_removed_before_the_second_factor(name, settings):
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, **STEP_UP}

    kind = DOORS[name][1]
    row, session = _account(**{kind: CONTACT[kind], f"is_{kind}_verified": True})
    client = APIClient()
    resp = DOORS[name][0](client, row)()
    if name == "magic link":
        [challenge] = parse_qs(urlparse(resp["Location"]).query)["challenge_token"]
    else:
        assert resp.json()["status"] == "TOTP_REQUIRED"
        challenge = resp.json()["challenge_token"]
    assert UserSession.objects.count() == 1
    _intact(row, session)

    done = client.post(
        reverse("totp_challenge_verify"),
        {"challenge_token": challenge, "code": pyotp.TOTP(SECRET).now()}, format="json",
    )
    assert done.status_code == 200, done.content
    assert UserSession.objects.filter(user=row, is_revoked=False).count() == 2
    _intact(row, session)


@pytest.mark.parametrize("name", ["email code", "phone code", "oauth login", "login grant"])
def test_an_account_with_a_second_factor_never_changes_hands(name):
    """Its contact was never proved: the prover gets an account of their own,
    and this one keeps its credentials and sessions."""
    kind = DOORS[name][1]
    row, session = _account(**{kind: CONTACT[kind]})
    resp = DOORS[name][0](APIClient(), row)()
    assert _removed(resp) is None
    assert resp.json()["contact_released_from_another_account"] is True
    assert resp.json()["user"]["id"] != str(row.pk)
    _intact(row, session)


# ── a phone, on an account whose e-mail is proved ────────────────────────────


def test_a_phone_code_does_not_remove_the_password_of_an_account_with_a_proved_email():
    row = _row("own", active=True, password=PASSWORD, email=EMAIL, is_email_verified=True, phone=PHONE)
    session = _signed_in(row)
    resp = _code("phone")(APIClient(), None)()
    assert _removed(resp) is None and resp.json()["user"]["id"] != str(row.pk)
    after = User.objects.get(pk=row.pk)
    assert (after.password, after.email, after.is_email_verified, after.phone) == (row.password, EMAIL, True, None)
    assert UserSession.objects.filter(pk=session.pk, is_revoked=False).exists()
    login = APIClient().post(reverse("password_login"), {"login": EMAIL, "password": PASSWORD}, format="json")
    assert login.status_code == 200
