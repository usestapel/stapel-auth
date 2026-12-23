"""A door the configuration did not open is not mounted.

Until 0.55 ``include("stapel_auth.urls")`` mounted every route and left the
answer to each view: ``POST /anonymous/`` on a deployment with guests off was a
403 that confirmed the route, sat in Swagger, and was one permission mistake
from being a way in. Now the ``AUTH_*`` flags decide what exists.

Each test builds the URLconf under a configuration and resolves paths against
it; the suite's own mount (tests/conftest_urls.py) runs with the whole surface
on, so these tests are the ones that read the closed-by-default behaviour.
"""
import importlib
import importlib.util
import types

import pytest
from django.test import override_settings
from django.urls import Resolver404, include, path, resolve

from stapel_auth import urls as auth_urls
from stapel_auth import urls_v1

MOUNT = "/auth/api/v1/"

#: What a deployment that configured nothing gets: email OTP and the always-on
#: plumbing. Nothing that needs a provider, a device or an admin decision.
OPEN_BY_DEFAULT = [
    "email/request/", "email/verify/", "me/", "logout/", "verify/",
    "token/refresh/", "sessions/", "capabilities/", "security/status/",
    "verification/preferences/", "site/", "jwt/status/", "totp/setup/",
]
CLOSED_BY_DEFAULT = [
    "anonymous/",
    "phone/request/", "phone/verify/",
    "oauth/login/", "oauth/google/authorize/",
    "sso/lookup/", "sso/orgs/",
    "qr/generate/", "passkey/register/begin/",
    "magic/request/",
    "password/login/", "token/", "grant/exchange/",
    "service-keys", "admin-users/", "admin/audit/", "staff-roles/",
    "oauth2/introspect/", ".well-known/jwks.json", ".well-known/openid-configuration",
    "connections/", "connections/00000000-0000-4000-8000-000000000000/",
    "email/change/delayed/request-new/", "email/change/delayed/initiate/",
    "phone/change/delayed/request-new/", "phone/change/delayed/initiate/",
]


def _group(route):
    if route in ("admin-users/", "admin/audit/", "staff-roles/"):
        return "admin-api"
    if route.startswith(".well-known"):
        return "discovery"
    return route.split("/")[0]


def _urlconf_under(config):
    """The root URLconf as a deployment with this STAPEL_AUTH would build it."""
    with override_settings(STAPEL_AUTH=config):
        importlib.reload(urls_v1)
        importlib.reload(auth_urls)
        module = types.ModuleType("_surface_by_config_urls")
        module.urlpatterns = [path("auth/api/", include(auth_urls))]
    return module


@pytest.fixture(autouse=True)
def _product_defaults_then_restore_full_surface():
    """These tests read what a deployment gets by default: put the shipped
    defaults back for the test (the suite overlays open ones), restore after."""
    from stapel_auth.conf import DEFAULTS, auth_settings

    saved = dict(auth_settings.defaults)
    auth_settings.defaults.clear()
    auth_settings.defaults.update(DEFAULTS)
    yield
    auth_settings.defaults.clear()
    auth_settings.defaults.update(saved)
    importlib.reload(urls_v1)
    importlib.reload(auth_urls)


def _resolves(urlconf, relative):
    try:
        resolve(f"{MOUNT}{relative}", urlconf=urlconf)
        return True
    except Resolver404:
        return False


def test_a_deployment_that_configured_nothing_mounts_only_what_needs_nothing():
    urlconf = _urlconf_under({})
    assert [p for p in OPEN_BY_DEFAULT if not _resolves(urlconf, p)] == []
    assert [p for p in CLOSED_BY_DEFAULT if _resolves(urlconf, p)] == []


@pytest.mark.parametrize("flag,route", [
    ("AUTH_ANONYMOUS", "anonymous/"),
    ("AUTH_PHONE_LOGIN", "phone/request/"),
    ("AUTH_OAUTH_LOGIN", "oauth/login/"),
    ("AUTH_SSO_LOGIN", "sso/lookup/"),
    ("AUTH_QR_LOGIN", "qr/generate/"),
    ("AUTH_PASSKEY_LOGIN", "passkey/register/begin/"),
    ("AUTH_MAGIC_LINK_LOGIN", "magic/request/"),
    ("AUTH_PASSWORD_LOGIN", "password/login/"),
    ("AUTH_LOGIN_GRANT", "grant/exchange/"),
    ("AUTH_SERVICE_API_KEYS", "service-keys"),
    ("AUTH_ADMIN_API", "admin-users/"),
    ("AUTH_TOKEN_INTROSPECTION", "oauth2/introspect/"),
    ("AUTH_OPENID_DISCOVERY", ".well-known/jwks.json"),
    pytest.param(
        "AUTH_OAUTH_SERVER", "connections/",
        marks=pytest.mark.skipif(
            importlib.util.find_spec("oauth2_provider") is None,
            reason="the connections block mounts only with the server's apps installed",
        ),
    ),
])
def test_one_flag_opens_exactly_its_own_door(flag, route):
    urlconf = _urlconf_under({flag: True})
    assert _resolves(urlconf, route), f"{flag} on, {route} still not mounted"
    others = [r for r in CLOSED_BY_DEFAULT if r != route and _resolves(urlconf, r)]
    # A flag may open siblings that ride the same block (jwks + discovery, the
    # admin broker's three routes) — never an unrelated door.
    unrelated = [r for r in others if _group(r) != _group(route)]
    assert unrelated == []


def test_the_delayed_contact_change_needs_its_axis_and_the_channels_door():
    phone, email, totp = (f"{k}/change/delayed/initiate/" for k in ("phone", "email", "totp"))
    urlconf = _urlconf_under({"AUTH_DELAYED_CONTACT_CHANGE": True})
    assert _resolves(urlconf, email) and not _resolves(urlconf, phone)
    urlconf = _urlconf_under({"AUTH_DELAYED_CONTACT_CHANGE": True, "AUTH_PHONE_LOGIN": True})
    assert _resolves(urlconf, email) and _resolves(urlconf, phone)
    # The instant change and the TOTP recovery do not ride this axis.
    urlconf = _urlconf_under({"AUTH_PHONE_LOGIN": True})
    assert not _resolves(urlconf, email) and not _resolves(urlconf, phone)
    assert _resolves(urlconf, "phone/change/instant/request-old/") and _resolves(urlconf, totp)
    # A request made while the axis was on stays visible and can be cancelled.
    for kind in ("phone", "email"):
        assert _resolves(urlconf, f"{kind}/change/delayed/status/")
        assert _resolves(urlconf, f"{kind}/change/delayed/cancel/")


def test_email_off_unmounts_the_email_block():
    urlconf = _urlconf_under({"AUTH_EMAIL_LOGIN": False, "AUTH_EMAIL_REGISTRATION": False})
    assert not _resolves(urlconf, "email/request/")
    assert _resolves(urlconf, "token/refresh/")


def test_the_capabilities_page_is_always_there_and_public():
    """The frontend reads it before it can render any sign-in form."""
    assert _resolves(_urlconf_under({"AUTH_EMAIL_LOGIN": False, "AUTH_EMAIL_REGISTRATION": False}), "capabilities/")


def test_a_block_mounted_against_its_own_flags_is_a_boot_error():
    """Forcing a sensitive block on against its flag is not a quiet choice."""
    from stapel_core.django import surface

    with override_settings(STAPEL_AUTH={}):
        urls_v1.get_anonymous_urls(enabled=True)
        found = surface.check_surface()
    ids = [f.id for f in found]
    assert surface.E001_SENSITIVE_BLOCK_MOUNTED_OFF in ids


def test_the_registry_describes_the_full_surface_whatever_is_mounted():
    with override_settings(STAPEL_AUTH={}):
        importlib.reload(urls_v1)
        names = set(urls_v1.GATE_REGISTRY)
    assert {"anonymous", "sso", "service_keys", "admin_api", "introspect", "openid",
            "capabilities", "sessions"} <= names


def test_the_connections_block_needs_the_servers_apps():
    """AUTH_OAUTH_SERVER on without the server's apps (stapel_auth.E009):
    the connections block is not mounted, as the server itself is not."""
    from unittest.mock import patch

    from django.apps import apps

    real = apps.is_installed
    with patch.object(apps, "is_installed", lambda label: False if label == "stapel_auth.oauth_server" else real(label)):
        urlconf = _urlconf_under({"AUTH_OAUTH_SERVER": True})
    assert not _resolves(urlconf, "connections/")
