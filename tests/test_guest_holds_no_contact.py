"""No route of this package leaves a contact on a row that stays a guest.

A guest either becomes a registered account in the write that stores its
e-mail or phone, or the contact is not stored. ``WRITERS`` lists every
function of the package that writes a contact to an account;
:func:`test_every_contact_writer_is_listed` fails for a new one until it is
listed here with a case, or with the reason no guest reaches it.
"""
import ast
from pathlib import Path
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db.models import Q
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

import stapel_auth
from stapel_auth.models import Organization
from stapel_auth.oauth_providers import OAuthUserData

User = get_user_model()

EMAIL, PHONE = "person@example.com", "+13125550100"
CONTACT = {"email": EMAIL, "phone": PHONE}
CODE = "0000"
AUTH = {
    "AUTH_ANONYMOUS": True,
    "AUTH_ANONYMOUS_REGISTRATION": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_OAUTH_REGISTRATION": True,
    "AUTH_SSO_REGISTRATION": True,
    "AUTH_MAGIC_LINK": True,
    "AUTH_DELAYED_CONTACT_CHANGE": True,
    "USE_MOCK_SMS_OTP": True,
    "USE_MOCK_EMAIL_OTP": True,
    "MOCK_OTP_CODE": CODE,
    "OTP_RESEND_COOLDOWN": 0,
    "OTP_RATE_LIMIT_PER_HOUR": 0,
}

#: Writer -> the test below that takes a guest through it, or why none can.
WRITERS = {
    "otp/views.py::AuthViewSet.email_verify": "test_codes",
    "otp/views.py::AuthViewSet.phone_verify": "test_codes",
    "otp/views.py::AuthViewSet._resolve_oauth_user": "test_oauth",
    "password/views.py::PasswordViewSet.register": "test_password_registration",
    "sso_service.py::SSOUserService._provision": "test_sso",
    "login_grant/services.py::LoginGrantService._resolve": "test_login_grants",
    "otp/services.py::AuthenticatorChangeService._apply_change": "test_contact_change_routes",
    "admin/views.py::AdminUserViewSet.create_user": "test_accounts_created_by_an_operator",
    "functions.py::provision_user": "test_accounts_created_by_an_operator",
}
#: A pytest helper that sets attributes on the API client.
NOT_AN_ACCOUNT = {"testing.py::signed_in_client"}

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    cache.clear()
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield
    cache.clear()


def _guest():
    client = APIClient()
    resp = client.post(reverse("anonymous"), {}, format="json")
    assert resp.status_code in (200, 201), resp.content
    return client, User.objects.get(pk=resp.data["user"]["id"])


def _guests_with_a_contact():
    return User.objects.filter(is_anonymous=True).exclude(
        (Q(email__isnull=True) | Q(email="")) & (Q(phone__isnull=True) | Q(phone=""))
    )


def _writes_a_contact(node):
    if isinstance(node, ast.Assign):
        return any(
            isinstance(part, ast.Attribute)
            and part.attr in CONTACT
            and isinstance(part.ctx, ast.Store)
            for target in node.targets
            for part in ast.walk(target)
        )
    if isinstance(node, ast.Call):
        name = getattr(node.func, "id", getattr(node.func, "attr", ""))
        return name == "create_account" and any(
            word.arg is None or word.arg in CONTACT for word in node.keywords
        )
    return False


def test_every_contact_writer_is_listed():
    root = Path(stapel_auth.__file__).parent
    found = set()

    def walk(node, rel, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                walk(child, rel, f"{prefix}{child.name}.")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(_writes_a_contact(part) for part in ast.walk(child)):
                    found.add(f"{rel.as_posix()}::{prefix}{child.name}")
            else:
                walk(child, rel, prefix)

    for path in root.rglob("*.py"):
        rel = path.relative_to(root)
        if rel.parts[0] in {"tests", "migrations", "build"} or rel.parts[0].startswith("."):
            continue
        walk(ast.parse(path.read_text()), rel, "")
    assert found == set(WRITERS) | NOT_AN_ACCOUNT
    assert all(name in globals() for name in WRITERS.values())


@pytest.mark.parametrize("kind", ["email", "phone"])
def test_codes(kind):
    client, guest = _guest()
    body = {kind: CONTACT[kind]}
    assert client.post(reverse(f"{kind}_request"), body, format="json").status_code == 200
    assert not _guests_with_a_contact().exists()
    wrong = client.post(reverse(f"{kind}_verify"), {**body, "code": "9999"}, format="json")
    assert wrong.status_code == 400
    assert not _guests_with_a_contact().exists()
    assert client.post(reverse(f"{kind}_verify"), {**body, "code": CODE}, format="json").status_code == 200
    guest.refresh_from_db()
    assert getattr(guest, kind) == CONTACT[kind]
    assert not _guests_with_a_contact().exists()


def test_magic_link_request():
    client, _ = _guest()
    assert client.post(reverse("magic_request"), {"email": EMAIL}, format="json").status_code == 200
    assert not User.objects.filter(email=EMAIL).exists()


@pytest.mark.parametrize("body", [
    {"email": EMAIL}, {"phone": PHONE}, {"email": EMAIL, "phone": PHONE}, {"username": "person"},
], ids=lambda body: "+".join(body))
@pytest.mark.parametrize("signed_in", [True, False])
def test_password_registration(signed_in, body):
    client = _guest()[0] if signed_in else APIClient()
    resp = client.post(
        reverse("password_register"), {**body, "password": "Owner-pass-123!"}, format="json"
    )
    assert resp.status_code == 200, resp.content
    row = User.objects.get(pk=resp.data["user"]["id"])
    assert (row.email or "", row.phone or "") == (body.get("email", ""), body.get("phone", ""))
    assert not _guests_with_a_contact().exists()


@pytest.mark.parametrize("verified", [True, False])
def test_oauth(verified):
    client, guest = _guest()
    data = OAuthUserData(id="p-1", email=EMAIL, username="p", avatar=None, email_verified=verified)
    with patch("stapel_auth.oauth.services.OAuthService.get_user_data", return_value=data):
        resp = client.post(
            reverse("oauth_login"), {"provider": "google", "access_token": "t"}, format="json"
        )
    assert resp.status_code == 200, resp.content
    guest.refresh_from_db()
    assert not guest.is_anonymous and bool(guest.email) is verified
    assert not _guests_with_a_contact().exists()


@pytest.mark.parametrize("domain", ["example.com", "other.example", ""])
@pytest.mark.parametrize("asserted", [True, False, None])
def test_sso(domain, asserted):
    from stapel_auth.sso_service import SSOUserService

    _, guest = _guest()
    org = Organization.objects.create(name="Org", slug="org", domain=domain)
    user, _ = SSOUserService.get_or_create_user(
        org, {"email": EMAIL, "subject_id": "s-1", "email_verified": asserted}, request_user=guest
    )
    assert user.email == EMAIL
    assert not _guests_with_a_contact().exists()


@pytest.mark.parametrize("proved", [True, False])
def test_login_grants(proved):
    from stapel_auth.login_grant.services import LoginGrantService, issue_login_grant

    _guest()
    token = issue_login_grant(email=EMAIL, verified_email=proved, create_if_missing=True)
    user, created = LoginGrantService.exchange(token)
    assert created and (user.email, user.is_email_verified) == (EMAIL, proved)
    assert not _guests_with_a_contact().exists()


@pytest.mark.parametrize("kind", ["email", "phone"])
@pytest.mark.parametrize("step", [
    "instant_request_old", "instant_verify_old", "instant_request_new", "instant_verify_new",
    "delayed_request_new", "delayed_initiate",
])
def test_contact_change_routes(kind, step):
    client, _ = _guest()
    resp = client.post(
        reverse(f"{kind}_{step}"), {kind: CONTACT[kind], "code": CODE}, format="json"
    )
    assert resp.status_code == 403, resp.content
    assert not _guests_with_a_contact().exists()


def test_accounts_created_by_an_operator():
    from stapel_core.comm import call

    admin = APIClient()
    admin.force_authenticate(User.objects.create(username="op", is_staff=True, is_superuser=True))
    resp = admin.post(
        reverse("admin-users"), {"email": EMAIL, "phone": PHONE, "mark_verified": False}, format="json"
    )
    assert resp.status_code == 201, resp.content
    made = call("auth.provision_user", {
        "username": "org/person", "email": "second@example.com", "first_login_policies": [],
    })
    assert "error" not in made, made
    assert User.objects.filter(email__in=[EMAIL, "second@example.com"]).count() == 2
    assert not _guests_with_a_contact().exists()
