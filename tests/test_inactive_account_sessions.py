"""An inactive account holds no session and is handed no token.

- **Every mint path refuses it.** :data:`MINT_PATHS` names every function of
  this package that mints a token (or asks the session minter for one) with how
  it is exercised here. The scan of the source must find exactly these: a new
  mint path fails until it is registered, and a registered one is run. What
  the scan cannot see is listed at :func:`_scan`.
- **The sessions end with the flag**, whoever writes it, and stay ended after
  a reactivation.

The accounts of the first half are switched off with ``QuerySet.update()``,
which sends no signal, so nothing was revoked for them: it is the path itself
that refuses.
"""
import ast
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import transaction
from django.http import HttpResponse
from django.test import Client, RequestFactory
from django.urls import path as url_path
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.django.jwt.deactivation import is_user_deactivated
from stapel_core.django.jwt.provider import jwt_provider
from stapel_core.django.jwt.utils import jwt_cookie_names

from stapel_auth.activation import deactivate_user, reactivate_user, settle_deactivated
from stapel_auth.errors import ERR_401_ACCOUNT_DISABLED
from stapel_auth.models import AuthAuditLog, UserSession
from stapel_auth.sessions.guard import SessionIssuanceDenied, SessionPath
from stapel_auth.sessions.services import TokenService, inherit
from stapel_auth.sessions.views import _issue_session_tokens

User = get_user_model()

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PW = "initial-password-1"

pytestmark = pytest.mark.django_db

_site = admin.AdminSite(name="admin")


class _UserAdmin(admin.ModelAdmin):
    fields = ("is_active",)


_site.register(User, _UserAdmin)
#: Only for the admin test, which names this module as its URLconf.
urlpatterns = [url_path("admin/", _site.urls)]


@pytest.fixture(autouse=True)
def _surface(settings):
    cache.clear()
    settings.URL_PREFIX = ""
    settings.FRONTEND_URL = "https://app.example.com"
    settings.JWT_REFRESH_ALLOWED = True
    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "REFRESH_ROTATION_GRACE_SECONDS": 10,
        "AUTH_LOGIN_GRANT": True,
        "AUTH_PASSWORD_LOGIN": True,
        "AUTH_LEGACY_TOKEN_LOGIN": True,
    }


def _user(**kw):
    name = uuid.uuid4().hex[:12]
    fields = dict(
        email=f"{name}@example.com", username=name, password=_PW,
        is_email_verified=True, auth_type="email",
    )
    fields.update(kw)
    return User.objects.create_user(**fields)


def _switch_off(user):
    User.objects.filter(pk=user.pk).update(is_active=False)


def _sign_in(user):
    return _issue_session_tokens(user, None, path=SessionPath.PASSWORD)


def _refresh(token):
    return APIClient().post(reverse("token_refresh"), {"refresh": token}, format="json")


def _bearer(access):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
    return client


def _assert_no_token(response):
    body = response.content.decode()
    assert response.status_code != 200 or '"access' not in body or '"access_token":null' in body.replace(" ", ""), body
    for name in jwt_cookie_names()[:2]:
        assert not (response.cookies.get(name) and response.cookies[name].value), name


# =============================================================================
# Every mint path
# =============================================================================

#: Names that mint a token, alone or in a pair, or ask the session minter to.
MINTERS = {
    "_issue_session_tokens",
    "create_access_token",
    "create_delegated_token",
    "create_refresh_token",
    "create_tokens",
    "create_tokens_for_user",
    "create_tokens_from_data",
    "generate_access_token",
    "generate_delegated_token",
    "generate_refresh_token",
    "generate_token_pair",
    "get_refresh_token_for_user",
    "refresh_access_token",
    "save_bearer_token",
    "_save_bearer_token",
}


def _door(user, labels):
    """A door that mints through ``_issue_session_tokens``: every label it
    passes there is refused."""
    assert labels, "the door declares no SessionPath"
    _switch_off(user)
    user.refresh_from_db()
    for label in labels:
        lineage = {"authenticated_at": inherit(None)} if label in SessionPath.DERIVED else {}
        with pytest.raises(SessionIssuanceDenied) as refused:
            _issue_session_tokens(user, None, path=label, **lineage)
        assert refused.value.error_key == ERR_401_ACCOUNT_DISABLED


def _minter(user, labels):
    _door(user, SessionPath.ALL | {SessionPath.UNSPECIFIED})


def _primitive(user, labels):
    from stapel_auth.staff_roles import create_tokens_for_user

    _switch_off(user)
    user.refresh_from_db()
    for mint in (create_tokens_for_user, TokenService.create_tokens_for_user, TokenService.get_refresh_token_for_user):
        with pytest.raises(SessionIssuanceDenied):
            mint(user)


def _rotation(user, labels):
    _, token = _sign_in(user)
    _switch_off(user)
    refused = _refresh(token)
    assert refused.status_code == 401
    assert refused.data["localizable_error"] == ERR_401_ACCOUNT_DISABLED
    _assert_no_token(refused)


def _rotation_grace(user, labels):
    _, token = _sign_in(user)
    assert _refresh(token).status_code == 200
    _switch_off(user)
    refused = _refresh(token)  # the previous token, inside the grace window
    assert refused.status_code == 401
    assert refused.data["localizable_error"] == ERR_401_ACCOUNT_DISABLED


def _qr_confirm(user, labels):
    key = APIClient().post(reverse("qr_generate"), {"type": "login_request"}, format="json").data["key"]
    access, _ = _sign_in(user)
    _switch_off(user)
    refused = _bearer(access).post(reverse("qr_confirm", kwargs={"key": key}))
    assert refused.status_code == 401, refused.content


def _change_otp(user, labels):
    access, _ = _sign_in(user)
    _switch_off(user)
    refused = _bearer(access).post(
        reverse("password_change_otp_verify"),
        {"method": "email", "code": "0000", "new_password": "another-password-2"}, format="json",
    )
    assert refused.status_code == 401, refused.content


def _enrol_exchange(user, labels):
    from stapel_auth.password.services import FirstLoginPolicyService

    challenge = FirstLoginPolicyService.create_challenge(user, FirstLoginPolicyService.REQUIRES_MFA_ENROLL)
    _switch_off(user)
    refused = APIClient().post(reverse("mfa_enroll_exchange"), {"challenge_token": challenge}, format="json")
    assert refused.status_code == 400
    _assert_no_token(refused)


#: ``file::function`` -> how the path is run with an inactive account.
MINT_PATHS = {
    "login_grant/views.py::exchange": _door,
    "magic_link/views.py::verify": _door,
    "mfa/views.py::auth_complete": _door,
    "mfa/views.py::challenge_verify": _door,
    "mfa/views.py::confirm_setup": _door,
    "mfa/views.py::exchange": _enrol_exchange,
    "mfa/views.py::register_complete": _door,
    # The authorization server: test_the_authorization_server_mints_nothing.
    "oauth_server/validators.py::save_bearer_token": None,
    "oauth_server/views.py::_mint_delegated": None,
    "otp/views.py::_oauth_callback": _door,
    "otp/views.py::anonymous": _door,
    "otp/views.py::email_instant_verify_new": _door,
    "otp/views.py::email_verify": _door,
    "otp/views.py::oauth_login": _door,
    "otp/views.py::phone_instant_verify_new": _door,
    "otp/views.py::phone_verify": _door,
    "password/views.py::change_otp_verify": _change_otp,
    "password/views.py::forced_change": _door,
    "password/views.py::login": _door,
    "password/views.py::register": _door,
    "password/views.py::reset_email_verify": _door,
    "password/views.py::reset_phone_verify": _door,
    "qr/views.py::confirm": _qr_confirm,
    "qr/views.py::scan": _door,
    "sessions/services.py::create_tokens_for_user": _primitive,
    "sessions/services.py::get_refresh_token_for_user": _primitive,
    "sessions/views.py::_grace_pair_response": _rotation_grace,
    "sessions/views.py::_issue_session_tokens": _minter,
    "sessions/views.py::_refresh_token": _rotation,
    "sessions/views.py::post": _door,
    "sso_service.py::issue_session_and_redirect": _door,
    "staff_roles.py::create_tokens_for_user": _primitive,
}


def _scan():
    """``({file::function: {SessionPath labels}}, [aliased imports])``.

    Any use of a minter's name counts, called or handed on. Bounded by the
    names in :data:`MINTERS` and by this package's source; a mint inside
    stapel-core is not seen (``test_core_mints_nothing_from_its_refresh``).
    Nor are: a minter reached by a computed name (``getattr(provider, name)``),
    a token encoded directly (``jwt.encode``), and a second mint inside a
    function that is registered already.
    """
    found, aliased = {}, []
    for file in sorted(_REPO_ROOT.rglob("*.py")):
        rel = file.relative_to(_REPO_ROOT)
        if rel.parts[0] in {"tests", "build", ".venv", "docs", "migrations"}:
            continue
        tree = ast.parse(file.read_text(), filename=str(file))
        enclosing = {}
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.walk(fn):
                    enclosing[child] = fn.name  # innermost wins (walk is outer-first)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                aliased += [f"{rel}: {a.name} as {a.asname}" for a in node.names if a.name in MINTERS and a.asname]
            name = node.id if isinstance(node, ast.Name) else getattr(node, "attr", None)
            if name in MINTERS and isinstance(node, (ast.Name, ast.Attribute)):
                found.setdefault(f"{rel}::{enclosing.get(node, '<module>')}", set())
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_issue_session_tokens":
                labels = found.setdefault(f"{rel}::{enclosing.get(node, '<module>')}", set())
                for kw in node.keywords:
                    if kw.arg == "path" and isinstance(kw.value, ast.Attribute):
                        labels.add(getattr(SessionPath, kw.value.attr))
    return found, aliased


def test_every_mint_path_is_registered():
    found, aliased = _scan()
    assert len(found) >= 25, found
    assert aliased == [], "import a minter under its own name, so the scan sees its use"
    assert sorted(set(found) - set(MINT_PATHS)) == [], (
        "a new mint path: add it to MINT_PATHS with a function that runs it for an inactive account"
    )
    assert sorted(set(MINT_PATHS) - set(found)) == [], "registered paths that no longer exist"


@pytest.mark.parametrize("site", sorted(site for site, run in MINT_PATHS.items() if run))
def test_a_mint_path_refuses_an_inactive_account(site):
    user = _user()
    MINT_PATHS[site](user, _scan()[0][site])
    live = UserSession.objects.filter(user=user, is_revoked=False).count()
    assert live == (1 if MINT_PATHS[site] in (_qr_confirm, _change_otp) else 0)


# ── the doors over HTTP, from the credential to the answer ──


def _otp(kind):
    return patch(f"stapel_auth.otp.services.{kind}VerificationService.verify_code", return_value={"success": True})


def _http_email_otp(user):
    with _otp("Email"):
        return APIClient().post(reverse("email_verify"), {"email": user.email, "code": "0000"}, format="json")


def _http_phone_otp(user):
    with _otp("Phone"):
        return APIClient().post(reverse("phone_verify"), {"phone": user.phone, "code": "0000"}, format="json")


def _http_password(user):
    return APIClient().post(reverse("password_login"), {"login": user.username, "password": _PW}, format="json")


def _http_legacy(user):
    return APIClient().post(reverse("token_obtain_pair"), {"username": user.username, "password": _PW}, format="json")


def _http_magic_link(user):
    from stapel_auth.magic_link.services import MagicLinkService

    return APIClient().get(reverse("magic_verify"), {"token": MagicLinkService.create(user)})


def _http_login_grant(user):
    from stapel_auth.login_grant.services import LoginGrantService

    grant = LoginGrantService.issue(email=user.email)
    return APIClient().post(reverse("grant_exchange"), {"grant_token": grant}, format="json")


def _http_oauth(user):
    from stapel_auth.oauth_providers import OAuthUserData

    person = OAuthUserData(id=uuid.uuid4().hex, email=user.email, username="x", avatar="", email_verified=True)
    with patch("stapel_auth.oauth.services.OAuthService.get_user_data", return_value=person):
        return APIClient().post(reverse("oauth_login"), {"provider": "google", "access_token": "x"}, format="json")


def _http_qr_share(user):
    from stapel_auth.qr.dto import QRType
    from stapel_auth.qr.services import QRAuthService

    if user.is_active:
        _sign_in(user)
    key = QRAuthService.generate(
        qr_type=QRType.SESSION_SHARE, owner_user_id=user.pk, redirect_url="/", allow_unauthenticated_scanner=True,
        owner_session_id=UserSession.objects.filter(user=user).first().pk,
    )
    return APIClient().get(reverse("qr_scan", kwargs={"key": key}))


def _http_sso(user):
    from stapel_auth.models import Organization
    from stapel_auth.sso_service import SSOUserService

    org = Organization.objects.create(name="Acme", slug=uuid.uuid4().hex[:8], domain=f"{uuid.uuid4().hex[:8]}.example.com")
    return SSOUserService.issue_session_and_redirect(user, org, RequestFactory().post("/acs/"))


_HTTP_DOORS = [
    _http_email_otp, _http_phone_otp, _http_password, _http_legacy, _http_magic_link,
    _http_login_grant, _http_oauth, _http_qr_share, _http_sso,
]


@pytest.mark.parametrize("door", _HTTP_DOORS, ids=lambda door: door.__name__[6:])
def test_a_door_hands_an_inactive_account_nothing(door):
    phone = f"+1202555{uuid.uuid4().int % 10**4:04d}"
    user = _user(phone=phone, is_phone_verified=True)
    opened = door(user)
    assert opened.status_code in (200, 302), opened.content
    # The QR key is shared from a session the account has already.
    held = 2 if door is _http_qr_share else 1
    assert UserSession.objects.filter(user=user).count() == held, "the door works for an active account"

    _switch_off(user)
    user.refresh_from_db()
    _assert_no_token(door(user))
    assert UserSession.objects.filter(user=user).count() == held


def _erase_account(user):
    from stapel_core.gdpr.identity import anonymize_identity

    anonymize_identity(User.objects.get(pk=user.pk))


def _delete_account(user):
    User.objects.get(pk=user.pk).delete()


@pytest.mark.parametrize("end, key", [
    (_switch_off, ERR_401_ACCOUNT_DISABLED),
    (_erase_account, ERR_401_ACCOUNT_DISABLED),
    (_delete_account, "error.401.user_not_found"),
])
def test_no_door_vouches_for_a_token_of_an_ended_account(end, key):
    """The two endpoints and the host's helper that answer whether a token is
    good. The token has no session row, so nothing blacklists it: the account
    itself is checked."""
    from stapel_auth.models import ServiceAPIKey

    service = ServiceAPIKey.objects.create(name="svc", key=f"svc-{uuid.uuid4().hex}", is_active=True)
    user = _user()
    token = {"token": TokenService.create_tokens_for_user(user)["access"]}

    def ask():
        return (
            APIClient().post(reverse("verify_token"), token, format="json"),
            APIClient().post(reverse("oauth2_introspect"), token, format="json", HTTP_X_API_KEY=service.key),
        )

    verified, introspected = ask()
    assert verified.data["valid"] is True and introspected.data["active"] is True
    assert TokenService.verify_token(token["token"])["user_id"] == str(user.pk)
    end(user)
    assert TokenService.verify_token(token["token"]) is None
    verified, introspected = ask()
    assert (verified.status_code, verified.data["localizable_error"]) == (401, key)
    assert (introspected.status_code, introspected.data) == (200, {"active": False})


def test_a_guest_session_ends_with_the_account():
    guest = APIClient().post(reverse("anonymous"), {}, format="json").data
    user = User.objects.get(pk=guest["user"]["id"])
    _switch_off(user)
    assert _refresh(guest["tokens"]["refresh"]).status_code == 401
    again = _bearer(guest["tokens"]["access"]).get(reverse("me"))
    assert again.status_code == 401


def test_a_confirmed_qr_login_is_not_collected_after_the_deactivation():
    """The pair is minted when the scanner confirms and handed over when the
    other device asks: the account is read again there."""
    device = APIClient()
    key = device.post(reverse("qr_generate"), {"type": "login_request"}, format="json").data["key"]
    user = _user()
    access, _ = _sign_in(user)
    assert _bearer(access).post(reverse("qr_confirm", kwargs={"key": key})).status_code == 200
    from stapel_auth.qr.services import QRAuthService

    parked = QRAuthService.get(key)
    _switch_off(user)

    polled = device.get(reverse("qr_status", kwargs={"key": key}))
    assert polled.status_code == 200 and polled.data["status"] == "expired"
    _assert_no_token(polled)
    assert QRAuthService.get(key) is None
    assert jwt_provider.is_blacklisted(parked["access_token"])
    assert jwt_provider.is_blacklisted(parked["refresh_token"])
    assert UserSession.objects.filter(user=user).count() == 1  # the scanner's own
    assert AuthAuditLog.objects.filter(user=user, event_type="login_denied").count() == 1


def test_core_mints_nothing_from_its_refresh():
    """stapel-core's own mint-from-refresh: the provider call its refresh view
    and channels share, and the middleware's renewal of an expired cookie."""
    from django.contrib.sessions.backends.cache import SessionStore
    from stapel_core.django.jwt.middleware import JWTAuthMiddleware

    user = _user()
    _, token = _sign_in(user)
    assert jwt_provider.refresh_access_token(token)
    _switch_off(user)
    assert jwt_provider.refresh_access_token(token) is None

    request = RequestFactory().get("/auth/api/v1/me/")
    request.COOKIES = {jwt_cookie_names()[1]: token}
    request.session = SessionStore()
    JWTAuthMiddleware(lambda r: HttpResponse()).process_request(request)
    assert getattr(request, "_new_access_token", None) is None


# =============================================================================
# Refresh: the refusal, the revocation, the audit
# =============================================================================


@pytest.mark.parametrize("transport", ["body", "cookie"])
def test_refresh_of_an_inactive_account(transport, django_capture_on_commit_callbacks):
    user = _user()
    _, token = _sign_in(user)
    _sign_in(user)
    _switch_off(user)
    client = APIClient()
    with django_capture_on_commit_callbacks(execute=True), patch.object(
        jwt_provider, "create_tokens_from_data", side_effect=AssertionError("minted")
    ):
        if transport == "body":
            refused = client.post(reverse("token_refresh"), {"refresh": token}, format="json")
        else:
            client.cookies[jwt_cookie_names()[1]] = token
            refused = client.get(reverse("token_refresh"))
    assert refused.status_code == 401
    assert refused.data["localizable_error"] == ERR_401_ACCOUNT_DISABLED
    assert not UserSession.objects.filter(user=user, is_revoked=False).exists()
    assert jwt_provider.is_blacklisted(token)
    (row,) = AuthAuditLog.objects.filter(user=user, event_type="login_denied")
    assert row.metadata == {"reason": ERR_401_ACCOUNT_DISABLED, "path": "token_refresh"}


def test_a_token_without_a_session_row_stays_refused_after_a_reactivation(settings):
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "ALLOW_UNTRACKED_REFRESH": True}
    user = _user()
    token = TokenService.create_tokens_for_user(user)["refresh"]
    _switch_off(user)
    assert _refresh(token).status_code == 401
    User.objects.filter(pk=user.pk).update(is_active=True)
    assert _refresh(token).status_code == 401


def test_the_account_is_read_again_next_to_the_mint():
    """A deactivation between the first check and the mint."""
    from stapel_auth.sessions.views import CustomTokenRefreshView

    user = _user()
    _, token = _sign_in(user)
    _switch_off(user)
    with patch.object(CustomTokenRefreshView, "_refuse_inactive_account", return_value=None):
        refused = _refresh(token)
    assert refused.status_code == 401
    _assert_no_token(refused)


# =============================================================================
# The sessions end with the flag
# =============================================================================


def _by_service(user):
    deactivate_user(user, reason="abuse")


def _by_save(user):
    user.is_active = False
    user.save()


def _by_admin(user):
    staff = User.objects.create_superuser(username=uuid.uuid4().hex[:8], email=None, password=_PW)
    client = Client()
    client.force_login(staff, backend="django.contrib.auth.backends.ModelBackend")
    page = reverse(f"admin:{User._meta.app_label}_{User._meta.model_name}_change", args=[user.pk])
    # An unticked checkbox is an absent field.
    answered = client.post(page, {})
    assert answered.status_code == 302, answered.content[:500]


def _by_update(user):
    _switch_off(user)
    assert settle_deactivated([user.pk]) == {"accounts": 1, "sessions": 2}


@pytest.mark.parametrize("switch_off", [_by_service, _by_save, _by_admin, _by_update])
def test_deactivation_ends_every_session_for_good(switch_off, settings, django_capture_on_commit_callbacks):
    user = _user()
    access, token = _sign_in(user)
    other_access, other = _sign_in(user)
    bystander = _user()
    _, untouched = _sign_in(bystander)

    auth_urls = settings.ROOT_URLCONF
    if switch_off is _by_admin:
        settings.ROOT_URLCONF = __name__
    with django_capture_on_commit_callbacks(execute=True):
        switch_off(user)
    settings.ROOT_URLCONF = auth_urls

    user.refresh_from_db()
    assert user.is_active is False
    assert not UserSession.objects.filter(user=user, is_revoked=False).exists()
    assert is_user_deactivated(user.pk)
    for dead in (access, other_access):
        assert jwt_provider.validate_token(dead) is None
    refused = _refresh(token)
    assert refused.status_code == 401
    assert refused.data["localizable_error"] == ERR_401_ACCOUNT_DISABLED

    reactivate_user(user)
    assert _refresh(token).status_code == 401
    assert _refresh(other).status_code == 401
    _, fresh = _sign_in(user)
    assert _refresh(fresh).status_code == 200
    assert _refresh(untouched).status_code == 200


def test_the_revocation_commits_with_the_flag_or_not_at_all(django_capture_on_commit_callbacks):
    user = _user()
    access, _ = _sign_in(user)
    with django_capture_on_commit_callbacks(execute=True):
        with pytest.raises(RuntimeError), transaction.atomic():
            deactivate_user(user)
            assert not UserSession.objects.filter(user=user, is_revoked=False).exists()
            raise RuntimeError
    assert UserSession.objects.filter(user=user, is_revoked=False).count() == 1
    assert jwt_provider.validate_token(access)


def test_a_save_that_is_no_deactivation_ends_nothing():
    user = _user()
    _sign_in(user)
    user.first_name = "Renamed"
    user.save()
    assert UserSession.objects.filter(user=user, is_revoked=False).count() == 1


def test_settling_leaves_an_active_account_alone_and_can_be_repeated():
    active, inactive = _user(), _user()
    for user in (active, inactive):
        _sign_in(user)
    _switch_off(inactive)
    assert settle_deactivated(dry_run=True) == {"accounts": 1, "sessions": 1}
    assert UserSession.objects.filter(is_revoked=False).count() == 2
    assert settle_deactivated([active.pk]) == {"accounts": 0, "sessions": 0}
    assert settle_deactivated() == {"accounts": 1, "sessions": 1}
    assert settle_deactivated() == {"accounts": 0, "sessions": 0}
    assert UserSession.objects.filter(user=active, is_revoked=False).count() == 1
