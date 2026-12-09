"""Every axis that mounts client-visible routes is reported by GET /capabilities/.

The frontend builds its screens from ``/capabilities/``, not from the
configuration. An axis that mounts routes a client calls, with no key in that
answer, leaves the client guessing whether the route is there — which is how
``AUTH_PASSWORD_MANAGEMENT`` shipped in 0.55.1 at first. This walks every axis
of the contract that gates operations and requires a capabilities key, or a
reasoned exemption. The axes are read from ``docs/capabilities.json``, whose
set ``tests/test_contract.py`` pins to ``_EXPECTED_AXES``; that module is not
imported here because it skips itself off the emission Python.
"""
import json
import pathlib

import pytest
from django.test import override_settings

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs"

#: Axis -> dotted path into the /capabilities/ answer.
REPORTED = {
    "AUTH_ANONYMOUS": "registration.anonymous",
    "AUTH_TOTP": "mfa.totp",
    "AUTH_PHONE_REGISTRATION": "registration.phone",
    "AUTH_EMAIL_REGISTRATION": "registration.email",
    "AUTH_OAUTH_REGISTRATION": "registration.oauth",
    "AUTH_SSO_REGISTRATION": "registration.sso",
    "AUTH_PASSWORD_REGISTRATION": "registration.password",
    "AUTH_PHONE_LOGIN": "login.phone",
    "AUTH_EMAIL_LOGIN": "login.email",
    "AUTH_OAUTH_LOGIN": "login.oauth",
    "AUTH_SSO_LOGIN": "login.sso",
    "AUTH_PASSWORD_LOGIN": "login.password",
    "AUTH_QR_LOGIN": "login.qr",
    "AUTH_PASSKEY_LOGIN": "login.passkey",
    "AUTH_MAGIC_LINK_LOGIN": "login.magic_link",
    "AUTH_PASSWORD_MANAGEMENT": "password.management",
}

#: Keys that report a block with no axis of its own: dotted path -> the axes
#: whose blocks mount it.
DERIVED = {
    # Reset is part of password authentication: there while a password door is.
    "password.reset": ("AUTH_PASSWORD_LOGIN", "AUTH_PASSWORD_REGISTRATION"),
}

#: Axes that gate routes but have no key, and why.
NOT_REPORTED = {
    # The client arrives at grant/exchange/ holding a grant someone issued;
    # there is no screen that decides whether to offer it.
    "AUTH_LOGIN_GRANT": "entered through an issued link, never offered",
    # Deprecated alias of password/login/ for clients pinned to the old
    # response shape; login.password is what a client reads.
    "AUTH_LEGACY_TOKEN_LOGIN": "deprecated alias, login.password covers it",
    # Service-to-service surfaces: a browser client never calls them.
    "AUTH_TOKEN_INTROSPECTION": "called by neighbouring services, not clients",
    # Staff surfaces. /capabilities/ is public and unauthenticated
    # (authentication_classes = []): reporting them would tell an anonymous
    # caller whether an admin surface exists. Pending a staff-scoped answer.
    "AUTH_ADMIN_API": "staff surface, not reported to an anonymous caller",
    "AUTH_SERVICE_API_KEYS": "staff surface, not reported to an anonymous caller",
}

#: Every gating axis off: the base each flip is measured against.
_ALL_OFF = {
    "AUTH_ANONYMOUS": False, "AUTH_TOTP": False,
    "AUTH_PHONE_REGISTRATION": False, "AUTH_EMAIL_REGISTRATION": False,
    "AUTH_OAUTH_REGISTRATION": False, "AUTH_SSO_REGISTRATION": False,
    "AUTH_PASSWORD_REGISTRATION": False, "AUTH_PHONE_LOGIN": False,
    "AUTH_EMAIL_LOGIN": False, "AUTH_OAUTH_LOGIN": False, "AUTH_SSO_LOGIN": False,
    "AUTH_PASSWORD_LOGIN": False, "AUTH_QR_LOGIN": False, "AUTH_PASSKEY_LOGIN": False,
    "AUTH_MAGIC_LINK_LOGIN": False, "AUTH_PASSWORD_MANAGEMENT": False,
}


def _gating_axes():
    doc = json.loads((DOCS / "capabilities.json").read_text())
    return {
        a["key"] for a in doc["axes"]
        if a.get("gates", {}).get("operations")
    }


def _answer(config):
    from stapel_auth.oauth.serializers import AuthCapabilitiesSerializer
    from stapel_auth.oauth.services import AuthCapabilitiesService

    with override_settings(STAPEL_AUTH=config):
        return AuthCapabilitiesSerializer(AuthCapabilitiesService.get_capabilities()).data


def _at(answer, dotted):
    node = answer
    for part in dotted.split("."):
        node = node[part]
    return node


def test_every_gating_axis_is_reported_or_exempt():
    gating = _gating_axes()
    assert gating, "no gating axis read from capabilities.json"
    missing = sorted(gating - set(REPORTED) - set(NOT_REPORTED))
    assert missing == [], f"axes that mount routes but have no capabilities key: {missing}"
    stale = sorted((set(REPORTED) | set(NOT_REPORTED)) - gating)
    assert stale == [], f"listed here but gate nothing: {stale}"
    assert not set(REPORTED) & set(NOT_REPORTED)


@pytest.mark.parametrize("axis", sorted(REPORTED))
def test_the_reported_key_exists(axis):
    _at(_answer({}), REPORTED[axis])


@pytest.mark.parametrize("axis", sorted(
    a for a, p in REPORTED.items() if p not in ("registration.oauth", "login.oauth")
))
def test_the_reported_key_follows_its_axis(axis):
    """OAuth reports the configured provider list, so it moves only with a
    provider configured; the other keys move with the axis alone."""
    path = REPORTED[axis]
    assert _at(_answer(dict(_ALL_OFF)), path) is False
    assert _at(_answer({**_ALL_OFF, axis: True}), path) is True


@pytest.mark.parametrize("config,expected", [
    ({}, {"management": True, "reset": False}),
    ({"AUTH_PASSWORD_LOGIN": True}, {"management": True, "reset": True}),
    ({"AUTH_PASSWORD_REGISTRATION": True}, {"management": True, "reset": True}),
    ({"AUTH_PASSWORD_MANAGEMENT": False}, {"management": False, "reset": False}),
])
def test_password_capabilities_report_what_is_mounted(config, expected):
    assert dict(_answer(config)["password"]) == expected


@pytest.mark.parametrize("path,axes", sorted(DERIVED.items()))
def test_a_derived_key_follows_each_axis_that_mounts_it(path, axes):
    assert _at(_answer(dict(_ALL_OFF)), path) is False
    for axis in axes:
        assert _at(_answer({**_ALL_OFF, axis: True}), path) is True


def test_reset_is_reported_with_the_same_condition_that_mounts_it():
    from stapel_auth import urls_v1

    assert urls_v1.PASSWORD_RESET_FLAGS == DERIVED["password.reset"]
    assert urls_v1.GATE_REGISTRY["password.reset"].flags == DERIVED["password.reset"]


@pytest.mark.parametrize("axis", sorted(NOT_REPORTED))
def test_an_exempt_axis_leaks_nothing_to_the_public_answer(axis):
    """Flipping an exempt axis does not change the public answer."""
    assert _answer(dict(_ALL_OFF)) == _answer({**_ALL_OFF, axis: True})
