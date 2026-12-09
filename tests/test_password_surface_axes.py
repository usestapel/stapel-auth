"""The password routes are four blocks, because they answer four questions.

0.55.0 mounted all eleven password routes under one gate,
``AUTH_PASSWORD_LOGIN or AUTH_PASSWORD_REGISTRATION``. A deployment that signs
users in by OTP or OAuth and keeps password login closed lost
``password/methods/``, ``password/change/`` and ``password/change/otp/*``: a
user who had set a password could no longer change it. ``forced-change`` went
with them, so a flagged account that arrived by OTP or magic link got a
challenge pointing at a 404.

The blocks now:

* ``password`` (``login``, ``register``) — the password doors, unchanged;
* ``password.manage`` (``methods``, ``change``, ``change/otp/*``) — every
  route needs an existing session; ``AUTH_PASSWORD_MANAGEMENT``, on by
  default;
* ``password.reset`` (``reset/*``) — public, and the two ``verify`` routes
  issue a session, so reset is a sign-in by OTP. Part of password
  authentication: mounted exactly while a password door is on, as in 0.55.0;
* ``password.forced_change`` — the resolver of the first-login challenge.
  Every sign-in door, not only the password ones, answers a flagged account
  with that challenge, so the resolver is always on.
"""
import contextlib
import importlib
import itertools
import sys
import types
import uuid
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import Resolver404, clear_url_caches, include, path, resolve
from rest_framework.test import APIClient

from stapel_auth import urls as auth_urls
from stapel_auth import urls_v1

MOUNT = "/auth/api/v1/"

LOGIN = ["password/login/", "password/register/"]
MANAGE = [
    "password/methods/",
    "password/change/",
    "password/change/otp/request/",
    "password/change/otp/verify/",
]
RESET = [
    "password/reset/email/request/",
    "password/reset/email/verify/",
    "password/reset/phone/request/",
    "password/reset/phone/verify/",
]
FORCED = ["password/forced-change/"]
ALL_PASSWORD = LOGIN + MANAGE + RESET + FORCED

#: Every first-factor door axis other than the password ones, all closed:
#: what is left is the password surface alone.
NO_OTHER_DOOR = {
    "AUTH_EMAIL_LOGIN": False,
    "AUTH_EMAIL_REGISTRATION": False,
}


def _build(config):
    with override_settings(STAPEL_AUTH=config):
        importlib.reload(urls_v1)
        importlib.reload(auth_urls)
        module = types.ModuleType(f"_password_axes_urls_{uuid.uuid4().hex}")
        module.urlpatterns = [path("auth/api/", include(auth_urls))]
    return module


def _resolves(urlconf, relative):
    try:
        resolve(f"{MOUNT}{relative}", urlconf=urlconf)
        return True
    except Resolver404:
        return False


def _mounted(config):
    urlconf = _build(config)
    return [p for p in ALL_PASSWORD if _resolves(urlconf, p)]


@pytest.fixture(autouse=True)
def _product_defaults_then_restore_full_surface():
    """Read the shipped defaults (the suite overlays open ones), restore after."""
    from stapel_auth.conf import DEFAULTS, auth_settings

    saved = dict(auth_settings.defaults)
    auth_settings.defaults.clear()
    auth_settings.defaults.update(DEFAULTS)
    yield
    auth_settings.defaults.clear()
    auth_settings.defaults.update(saved)
    importlib.reload(urls_v1)
    importlib.reload(auth_urls)
    clear_url_caches()


# ── D1: password management survives password login being off ─────────────


@pytest.mark.parametrize("route", MANAGE)
def test_password_management_survives_login_off(route):
    urlconf = _build({"AUTH_PASSWORD_LOGIN": False, "AUTH_PASSWORD_REGISTRATION": False})
    assert _resolves(urlconf, route)


@pytest.mark.parametrize("route", RESET)
def test_reset_stays_closed_with_password_off_and_no_axis(route):
    """Reset verify issues a session: it is not opened by the manage axis."""
    urlconf = _build({"AUTH_PASSWORD_LOGIN": False, "AUTH_PASSWORD_REGISTRATION": False})
    assert not _resolves(urlconf, route)


@pytest.mark.parametrize("config", [{}, dict(NO_OTHER_DOOR)])
def test_password_off_mounts_the_manage_block_and_the_challenge_resolver(config):
    """Nothing else: no password door, no reset."""
    assert _mounted(config) == MANAGE + FORCED


# ── The two axes and their inversions ───────────────────────────────────────


def test_management_axis_off_unmounts_exactly_the_manage_block():
    mounted = _mounted({"AUTH_PASSWORD_LOGIN": True, "AUTH_PASSWORD_MANAGEMENT": False})
    assert mounted == LOGIN + RESET + FORCED


@pytest.mark.parametrize("config", [
    {**NO_OTHER_DOOR, "AUTH_LEGACY_TOKEN_LOGIN": True},
    {**NO_OTHER_DOOR, "AUTH_PASSWORD_MANAGEMENT": True},
    {"AUTH_EMAIL_LOGIN": True, "AUTH_MAGIC_LINK_LOGIN": True, "AUTH_OAUTH_LOGIN": True},
])
def test_reset_is_never_mounted_without_a_password_door(config):
    """``/token/`` refuses unless AUTH_PASSWORD_LOGIN is on, so it is not a
    password door of its own."""
    urlconf = _build(config)
    assert [r for r in RESET if _resolves(urlconf, r)] == []


def test_an_unknown_reset_flag_opens_nothing():
    """Reset has no axis of its own: a stray key does not open it."""
    urlconf = _build({**NO_OTHER_DOOR, "AUTH_PASSWORD_RESET": True})
    assert [r for r in RESET if _resolves(urlconf, r)] == []
    assert not _resolves(urlconf, "password/login/")


def test_management_off_and_no_password_door_leave_only_the_challenge_resolver():
    assert _mounted({**NO_OTHER_DOOR, "AUTH_PASSWORD_MANAGEMENT": False}) == FORCED


# ── 0.55.0 parity wherever a password door is on ────────────────────────────

_PARITY_AXES = (
    "AUTH_PASSWORD_LOGIN", "AUTH_PASSWORD_REGISTRATION", "AUTH_LEGACY_TOKEN_LOGIN",
    "AUTH_EMAIL_LOGIN", "AUTH_EMAIL_REGISTRATION", "AUTH_ANONYMOUS",
)


@pytest.mark.parametrize("bits", [
    bits for bits in itertools.product((False, True), repeat=len(_PARITY_AXES))
    if bits[0] or bits[1]
])
def test_a_password_door_on_mounts_all_eleven_routes_as_in_0_55_0(bits):
    """0.55.0: one block, mounted while login or registration is on."""
    config = dict(zip(_PARITY_AXES, bits))
    assert _mounted(config) == ALL_PASSWORD


def test_the_routes_keep_their_0_55_0_order():
    """The URL map of a deployment with a password door is the 0.55.0 one."""
    names = [p.name for p in urls_v1.get_password_urls(enabled=True)]
    assert names == [
        "password_login", "password_methods", "password_change",
        "password_change_otp_request", "password_change_otp_verify",
        "password_reset_email_request", "password_reset_email_verify",
        "password_reset_phone_request", "password_reset_phone_verify",
        "password_register", "password_forced_change",
    ]


# ── Who gets the session ────────────────────────────────────────────────────


@contextlib.contextmanager
def _serving(config):
    """Serve requests from the URLconf a deployment with ``config`` builds,
    with the same configuration in force while the views run."""
    module = _build(config)
    sys.modules[module.__name__] = module
    try:
        with override_settings(STAPEL_AUTH=config, ROOT_URLCONF=module.__name__, URL_PREFIX=""):
            clear_url_caches()
            yield module
    finally:
        sys.modules.pop(module.__name__, None)
        clear_url_caches()


@pytest.mark.django_db
@pytest.mark.parametrize("route,action,method", [
    ("password/methods/", "methods", "get"),
    ("password/change/", "change_direct", "post"),
    ("password/change/otp/request/", "change_otp_request", "post"),
    ("password/change/otp/verify/", "change_otp_verify", "post"),
])
def test_every_manage_route_refuses_a_caller_without_a_session(route, action, method):
    """``change/otp/verify`` mints a fresh pair (and promotes a guest): only
    for a caller who already holds a session. Served under the shipped
    defaults, password login off."""
    from stapel_auth.password.views import PasswordViewSet

    assert action not in PasswordViewSet._public_actions
    with _serving({}) as module, patch(
        "stapel_auth.password.services.PasswordService.change_via_otp",
        side_effect=AssertionError("reached the service without a session"),
    ):
        assert _resolves(module, route)
        resp = getattr(APIClient(), method)(f"{MOUNT}{route}", {}, format="json")
    assert resp.status_code == 401
    assert "tokens" not in resp.data


@pytest.mark.django_db
def test_a_flagged_account_arriving_by_otp_finishes_with_password_login_off():
    """The dead end 0.55.0 left: the challenge pointed at a route that was not
    mounted. Served under the shipped defaults (email OTP on, password off)."""
    user = get_user_model().objects.create_user(
        email=f"flag-{uuid.uuid4().hex[:8]}@example.com",
        username=f"flag_{uuid.uuid4().hex[:8]}",
        password="initial-org-password-1",
        is_email_verified=True,
        auth_type="email",
        password_change_required=True,
    )
    cache.clear()
    with _serving({}) as module:
        assert not _resolves(module, "password/login/")
        client = APIClient()
        with patch(
            "stapel_auth.otp.services.EmailVerificationService.verify_code",
            return_value={"success": True},
        ):
            denied = client.post(
                f"{MOUNT}email/verify/", {"email": user.email, "code": "1234"}, format="json"
            )
        assert denied.status_code == 403
        assert denied.data["params"]["requires"] == "password_change"
        done = client.post(
            f"{MOUNT}password/forced-change/",
            {"challenge_token": denied.data["params"]["challenge_token"],
             "new_password": "my-very-own-password-7"},
            format="json",
        )
    assert done.status_code == 200, done.content
    assert done.data["status"] == "LOGGED_IN"


# ── forced-change is always on ──────────────────────────────────────────────


@pytest.mark.parametrize("config", [
    {},
    dict(NO_OTHER_DOOR),
    {**NO_OTHER_DOOR, "AUTH_MAGIC_LINK_LOGIN": True},
    {**NO_OTHER_DOOR, "AUTH_OAUTH_LOGIN": True, "AUTH_PASSWORD_MANAGEMENT": False},
])
def test_the_challenge_resolver_is_mounted_whatever_door_issued_it(config):
    assert _resolves(_build(config), "password/forced-change/")


def test_the_challenge_resolver_says_why_it_is_unconditional():
    from stapel_core.django import surface

    with override_settings(STAPEL_AUTH={}):
        importlib.reload(urls_v1)
    block = surface.SURFACE_REGISTRY["auth.password.forced_change"]
    assert block.flags == ()
    assert "challenge" in block.reason
    assert urls_v1.get_password_urls(enabled=False) == []


# ── Boot checks ─────────────────────────────────────────────────────────────


def _auth_findings():
    from stapel_core.django import surface

    return [f for f in surface.check_surface() if "auth." in f.msg]


@pytest.mark.parametrize("config", [
    {},
    dict(NO_OTHER_DOOR),
    {"AUTH_PASSWORD_LOGIN": True},
    {"AUTH_PASSWORD_REGISTRATION": True},
    {"AUTH_PASSWORD_MANAGEMENT": False},
])
def test_no_surface_finding_on_any_flag_driven_mount(config):
    with override_settings(STAPEL_AUTH=config):
        importlib.reload(urls_v1)
        importlib.reload(auth_urls)
        assert _auth_findings() == []


def test_forcing_reset_open_without_its_axis_is_a_boot_error():
    from stapel_core.django import surface

    with override_settings(STAPEL_AUTH={}):
        urls_v1.get_password_urls(enabled=True)
        block = surface.SURFACE_REGISTRY["auth.password.reset"]
        assert block.sensitive
        ids = [f.id for f in surface.check_surface()]
    assert surface.E001_SENSITIVE_BLOCK_MOUNTED_OFF in ids
