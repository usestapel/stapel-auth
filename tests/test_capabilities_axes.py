"""Every configuration axis is reflected in GET /capabilities/.

The frontend builds its screens from ``/capabilities/``, not from the
configuration: the configuration lives in one place and the client reacts to
it. An axis with no key in that answer leaves the client guessing whether a
route is there or how a door behaves — which is how
``AUTH_PASSWORD_MANAGEMENT`` first shipped in 0.55.1. This walks every axis
(``conf.DEFAULTS`` filtered by ``_capabilities.IS_AXIS``, the rule
``tests/test_contract.py`` pins to ``_EXPECTED_AXES``; that module is not
imported here because it skips itself off the emission Python) and requires
exactly one key that follows its axis.
"""
import re
from importlib.util import find_spec

import pytest
from django.test import override_settings

from stapel_auth import urls_v1
from stapel_auth._capabilities import IS_AXIS
from stapel_auth.conf import DEFAULTS

PLACEMENTS = ("main", "overflow", "bottom")

#: Axis -> (path into the answer, values to probe, prerequisite settings).
#: Booleans are probed False/True; enums with every value they take.
REPORTED = {
    "AUTH_PHONE_REGISTRATION": ("registration.phone", None, {}),
    "AUTH_EMAIL_REGISTRATION": ("registration.email", None, {}),
    "AUTH_OAUTH_REGISTRATION": ("registration.oauth", "providers", {}),
    "AUTH_SSO_REGISTRATION": ("registration.sso", None, {}),
    "AUTH_PASSWORD_REGISTRATION": ("registration.password", None, {}),
    "AUTH_ANONYMOUS": ("registration.anonymous", None, {}),
    "AUTH_PASSWORD_DEANONYMIZES": ("registration.password_deanonymizes", None, {}),
    "AUTH_REGISTRATION_CLOSED_BEHAVIOR": ("registration.closed_behavior", ("silent", "request", "verify"), {}),
    "AUTH_SIGNUP_ATTRIBUTION": ("registration.attribution", None, {}),
    "AUTH_PHONE_LOGIN": ("login.phone", None, {}),
    "AUTH_EMAIL_LOGIN": ("login.email", None, {}),
    "AUTH_OAUTH_LOGIN": ("login.oauth", "providers", {}),
    "AUTH_SSO_LOGIN": ("login.sso", None, {}),
    "AUTH_PASSWORD_LOGIN": ("login.password", None, {}),
    "AUTH_QR_LOGIN": ("login.qr", None, {}),
    "AUTH_PASSKEY_LOGIN": ("login.passkey", None, {}),
    "AUTH_MAGIC_LINK_LOGIN": ("login.magic_link", None, {}),
    "AUTH_LOGIN_GRANT": ("login.grant", None, {}),
    "AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS": ("login.grant_existing_accounts", ("login", "refuse", "step_up"), {}),
    # The route answers only while password login is on as well.
    "AUTH_LEGACY_TOKEN_LOGIN": ("login.legacy_token", None, {"AUTH_PASSWORD_LOGIN": True}),
    "AUTH_TOTP": ("mfa.totp", None, {}),
    "OAUTH_STEP_UP": ("step_up.oauth", None, {}),
    "PASSWORD_LOGIN_STEP_UP": ("step_up.password", None, {}),
    "OTP_LOGIN_STEP_UP": ("step_up.otp", None, {}),
    "AUTH_EMAIL_PLACEMENT": ("methods[email].placement", PLACEMENTS, {}),
    "AUTH_PHONE_PLACEMENT": ("methods[phone].placement", PLACEMENTS, {}),
    "AUTH_PASSWORD_PLACEMENT": ("methods[password].placement", PLACEMENTS, {}),
    "AUTH_MAGIC_LINK_PLACEMENT": ("methods[magic_link].placement", PLACEMENTS, {}),
    "AUTH_SSO_PLACEMENT": ("methods[sso].placement", PLACEMENTS, {}),
    "AUTH_OAUTH_PLACEMENT": ("methods[oauth].placement", PLACEMENTS, {}),
    "AUTH_QR_PLACEMENT": ("methods[qr].placement", PLACEMENTS, {}),
    "AUTH_PASSKEY_PLACEMENT": ("methods[passkey].placement", PLACEMENTS, {}),
    "AUTH_SERVICE_API_KEYS": ("admin.service_api_keys", None, {}),
    "AUTH_ADMIN_API": ("admin.api", None, {}),
    "AUTH_TOKEN_INTROSPECTION": ("openid.introspection", None, {}),
    "AUTH_OPENID_DISCOVERY": ("openid.discovery", None, {}),
    "AUTH_PASSWORD_MANAGEMENT": ("password.management", None, {}),
    "AUTH_OAUTH_SERVER": ("oauth_server.connections", None, {}),
    "AUTH_DELAYED_CONTACT_CHANGE": ("contact_change.delayed", None, {}),
}

#: Keys that report a block with no axis of its own: path -> the axes whose
#: blocks mount it.
DERIVED = {
    # Reset is part of password authentication: there while a password door is.
    "password.reset": ("AUTH_PASSWORD_LOGIN", "AUTH_PASSWORD_REGISTRATION"),
}

#: Answer key -> the gate tuple in urls_v1 it is read from, and the block that
#: tuple gates. The answer and the URLconf read one tuple, so they cannot drift.
SAME_TUPLE = {
    "login.grant": ("LOGIN_GRANT_FLAGS", "login_grant"),
    "login.legacy_token": ("LEGACY_TOKEN_FLAGS", "legacy_token"),
    "admin.api": ("ADMIN_API_FLAGS", "admin_api"),
    "admin.service_api_keys": ("SERVICE_API_KEYS_FLAGS", "service_keys"),
    "openid.discovery": ("OPENID_DISCOVERY_FLAGS", "openid"),
    "openid.introspection": ("TOKEN_INTROSPECTION_FLAGS", "introspect"),
    "password.management": ("PASSWORD_MANAGEMENT_FLAGS", "password.manage"),
    "password.reset": ("PASSWORD_RESET_FLAGS", "password.reset"),
    "oauth_server.connections": ("OAUTH_SERVER_FLAGS", "oauth_server_connections"),
    "contact_change.delayed": ("DELAYED_CONTACT_CHANGE_FLAGS", "contact_change.delayed_phone"),
}

_BOOL_AXES = [k for k, v in DEFAULTS.items() if IS_AXIS(k) and isinstance(v, bool)]
#: Every boolean axis off: the base each flip is measured against.
_ALL_OFF = {k: False for k in _BOOL_AXES}


def _answer(config):
    from stapel_auth.oauth.serializers import AuthCapabilitiesSerializer
    from stapel_auth.oauth.services import AuthCapabilitiesService

    with override_settings(STAPEL_AUTH=config):
        return AuthCapabilitiesSerializer(AuthCapabilitiesService.get_capabilities()).data


def _at(answer, dotted):
    node = answer
    for part in dotted.split("."):
        m = re.fullmatch(r"(\w+)\[(\w+)\]", part)
        if m:
            node = next(item for item in node[m.group(1)] if item["id"] == m.group(2))
        else:
            node = node[part]
    return node


def test_every_axis_has_exactly_one_key():
    axes = {k for k in DEFAULTS if IS_AXIS(k)}
    assert len(axes) == 39, sorted(axes)
    assert sorted(axes - set(REPORTED)) == [], "axes with no capabilities key"
    assert sorted(set(REPORTED) - axes) == [], "keys for axes that do not exist"
    paths = [p for p, _, _ in REPORTED.values()] + list(DERIVED)
    assert len(paths) == len(set(paths)), "two axes share a key"


@pytest.mark.parametrize("axis", sorted(REPORTED))
def test_the_key_follows_its_axis(axis):
    if axis == "AUTH_OAUTH_SERVER" and find_spec("oauth2_provider") is None:
        pytest.skip("the connections block mounts only with the server's apps installed")
    path, values, prereq = REPORTED[axis]
    base = {**_ALL_OFF, **prereq}
    if values == "providers":
        # A provider list: it moves only with a provider configured.
        assert _at(_answer({**base, axis: True}), path) == []
    elif values is None:
        assert _at(_answer({**base, axis: False}), path) is False
        assert _at(_answer({**base, axis: True}), path) is True
    else:
        for value in values:
            assert _at(_answer({**base, axis: value}), path) == value


@pytest.mark.parametrize("path,axes", sorted(DERIVED.items()))
def test_a_derived_key_follows_each_axis_that_mounts_it(path, axes):
    assert _at(_answer(dict(_ALL_OFF)), path) is False
    for axis in axes:
        assert _at(_answer({**_ALL_OFF, axis: True}), path) is True


@pytest.mark.parametrize("path", sorted(SAME_TUPLE))
def test_the_answer_reads_the_tuple_that_gates_the_block(path):
    tuple_name, block = SAME_TUPLE[path]
    flags = getattr(urls_v1, tuple_name)
    assert urls_v1.GATE_REGISTRY[block].flags == flags


def test_oauth_server_connections_are_off_without_the_servers_apps():
    """The gate on without the server's apps (stapel_auth.E009): the block is
    not mounted, and the answer says so."""
    from unittest.mock import patch

    from django.apps import apps

    real = apps.is_installed
    with patch.object(apps, "is_installed", lambda label: False if label == "stapel_auth.oauth_server" else real(label)):
        answer = _answer({**_ALL_OFF, "AUTH_OAUTH_SERVER": True})
    assert answer["oauth_server"]["connections"] is False


def test_legacy_token_is_off_while_password_login_is_off():
    """Mounted, the route still refuses without password login."""
    answer = _answer({**_ALL_OFF, "AUTH_LEGACY_TOKEN_LOGIN": True})
    assert answer["login"]["legacy_token"] is False


@pytest.mark.parametrize("config,expected", [
    ({}, {"management": True, "reset": False}),
    ({"AUTH_PASSWORD_LOGIN": True}, {"management": True, "reset": True}),
    ({"AUTH_PASSWORD_REGISTRATION": True}, {"management": True, "reset": True}),
    ({"AUTH_LEGACY_TOKEN_LOGIN": True}, {"management": True, "reset": False}),
    ({"AUTH_PASSWORD_MANAGEMENT": False}, {"management": False, "reset": False}),
])
def test_password_capabilities_report_what_is_mounted(config, expected):
    assert dict(_answer(config)["password"]) == expected


def test_the_answer_needs_no_session():
    from stapel_auth.admin.views import CapabilitiesView

    assert CapabilitiesView.authentication_classes == []
