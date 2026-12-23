"""Authorization server: settings builder, boot checks, the gate and the extra.

The builder and gate tests run with or without django-oauth-toolkit; the boot
checks that read DOT's effective settings need it.
"""
from __future__ import annotations

import subprocess
import sys
import textwrap
from importlib.util import find_spec

import pytest

from stapel_auth.oauth_server.config import FIXED, build_oauth2_provider_settings
from stapel_auth.urls_v1 import ANY_SIGN_IN_FLAGS

HAS_DOT = find_spec("oauth2_provider") is not None
needs_dot = pytest.mark.skipif(not HAS_DOT, reason="needs the oauth-server extra")

CONFIG = {
    "ISSUER": "https://auth.example.com",
    "RESOURCES": ["https://mcp.example.com/mcp"],
    "CIMD_ALLOWED_HOSTS": ["clients.example.com"],
    # The default scope ("read") only reads: DEFAULT_SCOPES may stay None
    # (every scope) without stapel_auth.E029.
    "READ_ONLY_SCOPES": ["read"],
}


def test_builder_fixes_the_security_posture():
    hostile = {
        **CONFIG,
        # Keys that look like DOT settings are not configuration here.
        "PKCE_REQUIRED": False,
        "ROTATE_REFRESH_TOKEN": False,
        "REFRESH_TOKEN_GRACE_PERIOD_SECONDS": 60,
        "DCR_ENABLED": True,
        "OIDC_ENABLED": True,
    }
    built = build_oauth2_provider_settings(hostile)
    for key, value in FIXED.items():
        assert built[key] == value, key
    assert built["PKCE_REQUIRED"] is True
    assert built["COMPLIANT_BCP_RFC9700_PKCE_METHOD"] is True
    assert built["COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT"] is True
    assert built["COMPLIANT_BCP_RFC9700_PASSWORD_GRANT"] is True
    assert built["COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS"] is True
    assert built["COMPLIANT_BCP_RFC9700_TOKEN_STORAGE"] is True
    assert built["ROTATE_REFRESH_TOKEN"] is True
    assert built["REFRESH_TOKEN_REUSE_PROTECTION"] is True
    assert built["REFRESH_TOKEN_GRACE_PERIOD_SECONDS"] == 0
    assert built["DCR_ENABLED"] is False
    assert built["OIDC_ENABLED"] is False
    assert built["REQUEST_APPROVAL_PROMPT"] == "force"


def test_builder_maps_the_configurable_keys():
    built = build_oauth2_provider_settings(CONFIG)
    assert built["OIDC_ISS_ENDPOINT"] == "https://auth.example.com"
    assert built["CIMD_ENABLED"] is True
    assert built["CIMD_ALLOWED_HOSTS"] == ["clients.example.com"]
    assert built["ACCESS_TOKEN_EXPIRE_SECONDS"] == 3600
    assert built["REFRESH_TOKEN_EXPIRE_SECONDS"] == 30 * 24 * 3600
    assert built["SCOPES"] == {"read": "Read your data"}
    assert built["DEFAULT_SCOPES"] == ["__all__"]
    built = build_oauth2_provider_settings(
        {**CONFIG, "ACCESS_TOKEN_LIFETIME_SECONDS": 600, "REFRESH_TOKEN_IDLE_SECONDS": 86400, "CIMD_ENABLED": False}
    )
    assert built["ACCESS_TOKEN_EXPIRE_SECONDS"] == 600
    assert built["REFRESH_TOKEN_EXPIRE_SECONDS"] == 86400
    assert built["CIMD_ENABLED"] is False


@needs_dot
def test_every_built_key_is_a_dot_setting():
    """DOT ignores a misspelt key silently: every key must exist in DOT 3.4.1."""
    from oauth2_provider.settings import DEFAULTS

    unknown = sorted(set(build_oauth2_provider_settings(CONFIG)) - set(DEFAULTS))
    assert unknown == []


# --------------------------------------------------------------- boot checks


def _ids(messages):
    return sorted({m.id for m in messages})


def _configure(settings, config=None, provider=None):
    config = CONFIG if config is None else config
    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": config,
    }
    settings.OAUTH2_PROVIDER = build_oauth2_provider_settings(config) if provider is None else provider


def _run_check():
    from stapel_auth.oauth_server.checks import check_oauth_server

    return check_oauth_server()


def test_checks_silent_while_the_gate_is_off(settings):
    settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
    assert _run_check() == []


@needs_dot
def test_checks_clean_on_a_built_config(settings):
    _configure(settings)
    assert _run_check() == []


def _doors_off(settings):
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, **{flag: False for flag in ANY_SIGN_IN_FLAGS}}


def test_first_session_doors_are_the_sign_in_doors_minus_the_named_exceptions():
    """Every sign-in door is classified: it can issue a first, non-guest,
    first-party browser session on its own, or it is named as an exception
    with its reason. A new door fails here until someone decides."""
    from stapel_auth import urls_v1

    assert set(urls_v1.FIRST_SESSION_FLAGS) | set(urls_v1.NOT_A_FIRST_SESSION_FLAGS) == set(ANY_SIGN_IN_FLAGS)
    assert not set(urls_v1.FIRST_SESSION_FLAGS) & set(urls_v1.NOT_A_FIRST_SESSION_FLAGS)
    assert set(urls_v1.NOT_A_FIRST_SESSION_FLAGS) == {
        "AUTH_ANONYMOUS",  # a guest session
        "AUTH_QR_LOGIN",  # needs a device that is already signed in
        "AUTH_PASSKEY_LOGIN",  # a passkey is registered from a session
        "AUTH_LEGACY_TOKEN_LOGIN",  # a token another system minted
        "AUTH_LOGIN_GRANT",  # a grant a trusted issuer minted
    }


@needs_dot
def test_a_server_with_no_first_session_door_is_a_check_warning(settings):
    """The authorize view sends a signed-out user to LOGIN_URL. With no door
    that can issue a first, non-guest session, this library cannot serve
    that page; the host may serve its own sign-in there, so it is a Warning
    (an Error would stop ``migrate``)."""
    from django.core import checks

    _configure(settings)
    _doors_off(settings)
    found = _run_check()
    assert _ids(found) == ["stapel_auth.W017"]
    assert found[0].level == checks.WARNING
    assert "LOGIN_URL" in found[0].msg and "own sign-in" in found[0].hint


@needs_dot
@pytest.mark.parametrize("door", ["AUTH_ANONYMOUS", "AUTH_QR_LOGIN", "AUTH_PASSKEY_LOGIN", "AUTH_LEGACY_TOKEN_LOGIN", "AUTH_LOGIN_GRANT"])
def test_a_door_that_cannot_issue_a_first_session_does_not_serve_the_server(settings, door):
    _configure(settings)
    _doors_off(settings)
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, door: True}
    assert _ids(_run_check()) == ["stapel_auth.W017"]


@needs_dot
@pytest.mark.parametrize(
    "door",
    ["AUTH_EMAIL_LOGIN", "AUTH_EMAIL_REGISTRATION", "AUTH_PHONE_LOGIN", "AUTH_PHONE_REGISTRATION",
     "AUTH_PASSWORD_LOGIN", "AUTH_PASSWORD_REGISTRATION", "AUTH_OAUTH_LOGIN", "AUTH_OAUTH_REGISTRATION",
     "AUTH_SSO_LOGIN", "AUTH_SSO_REGISTRATION", "AUTH_MAGIC_LINK_LOGIN"],
)
def test_any_one_first_session_door_serves_the_server(settings, door):
    _configure(settings)
    _doors_off(settings)
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, door: True}
    assert _run_check() == []


try:
    from oauth2_provider.scopes import SettingsScopes
except ImportError:  # the extra is absent; the tests that use it skip
    SettingsScopes = object


class AnyScopes(SettingsScopes):
    """A scopes backend a host might slip in: grants whatever is asked."""


def _without(built, key):
    return {k: v for k, v in built.items() if k != key}


#: name -> (config overrides, OAUTH2_PROVIDER mutator, check id, text the message names)
DRIFT_CASES = {
    "fixed key flipped": ({}, lambda b: {**b, "PKCE_REQUIRED": False}, "stapel_auth.E010", "PKCE_REQUIRED"),
    "misspelt key": (
        {},
        lambda b: {**_without(b, "REFRESH_TOKEN_REUSE_PROTECTION"), "REFRESH_TOKEN_REUSE_PROTECTON": True},
        "stapel_auth.E010",
        "REFRESH_TOKEN_REUSE_PROTECTION",
    ),
    "unbuilt": ({}, lambda b: {}, "stapel_auth.E010", "COMPLIANT_BCP_RFC9700_PKCE_METHOD"),
    # Keys the builder did not emit at c35f8b8: each booted clean.
    **{
        f"extra {key}": ({}, (lambda key, value: lambda b: {**b, key: value})(key, value), "stapel_auth.E010", key)
        for key, value in {
            "SCOPES_BACKEND_CLASS": "stapel_auth.tests.test_oauth_server_config.AnyScopes",
            "OAUTH2_SERVER_CLASS": "oauthlib.oauth2.LegacyApplicationServer",
            "OAUTH2_BACKEND_CLASS": "oauth2_provider.oauth2_backends.JSONOAuthLibCore",
            "EXTRA_SERVER_KWARGS": {"token_expires_in": 10**9},
            "AUTHORIZATION_CODE_EXPIRE_SECONDS": 86400,
            "CIMD_MAX_CONCURRENT_FETCHES": 0,
            "CIMD_FETCH_TIMEOUT_SECONDS": 600,
            "CIMD_MAX_DOCUMENT_SIZE": 50_000_000,
            "CIMD_FAILURE_BACKOFF_SECONDS": 0,
            "OIDC_RP_INITIATED_REGISTRATION_ENABLED": True,
            "OIDC_RP_INITIATED_REGISTRATION_URL": "https://evil.example/register",
            "OIDC_RP_INITIATED_LOGOUT_ENABLED": True,
            "ALLOWED_SCHEMES": ["http", "https"],
            "ERROR_RESPONSE_WITH_SCOPES": True,
        }.items()
    },
    # Host patterns: exact hostnames only.
    "hosts wildcard": ({"CIMD_ALLOWED_HOSTS": ["*"]}, None, "stapel_auth.E016", "'*'"),
    "hosts suffix": ({"CIMD_ALLOWED_HOSTS": [".com"]}, None, "stapel_auth.E016", "'.com'"),
    "hosts subdomain pattern": ({"CIMD_ALLOWED_HOSTS": [".example.com"]}, None, "stapel_auth.E016", "'.example.com'"),
    "hosts bare TLD": ({"CIMD_ALLOWED_HOSTS": ["com"]}, None, "stapel_auth.E016", "'com'"),
    "hosts with port": ({"CIMD_ALLOWED_HOSTS": ["clients.example.com:8443"]}, None, "stapel_auth.E016", "8443"),
    # Lifetimes: access 60 s..24 h, refresh idle 1 h..90 d.
    "access 31 years": (
        {"ACCESS_TOKEN_LIFETIME_SECONDS": 31 * 365 * 86400}, None, "stapel_auth.E017", "ACCESS_TOKEN_LIFETIME_SECONDS",
    ),
    "access 59 s": ({"ACCESS_TOKEN_LIFETIME_SECONDS": 59}, None, "stapel_auth.E017", "ACCESS_TOKEN_LIFETIME_SECONDS"),
    "idle 0": ({"REFRESH_TOKEN_IDLE_SECONDS": 0}, None, "stapel_auth.E017", "REFRESH_TOKEN_IDLE_SECONDS"),
    "idle 91 d": ({"REFRESH_TOKEN_IDLE_SECONDS": 91 * 86400}, None, "stapel_auth.E017", "REFRESH_TOKEN_IDLE_SECONDS"),
}


@needs_dot
@pytest.mark.parametrize("case", list(DRIFT_CASES))
def test_settings_drift_check(settings, case):
    overrides, mutate, check_id, named = DRIFT_CASES[case]
    config = {**CONFIG, **overrides}
    built = build_oauth2_provider_settings(config)
    _configure(settings, config, provider=mutate(built) if mutate else built)
    messages = [m for m in _run_check() if m.id == check_id]
    assert messages, (case, _ids(_run_check()))
    assert any(named in m.msg for m in messages), [m.msg for m in messages]


@needs_dot
def test_builder_emits_the_complete_posture():
    built = build_oauth2_provider_settings(CONFIG)
    assert built["AUTHORIZATION_CODE_EXPIRE_SECONDS"] == 60
    assert built["SCOPES_BACKEND_CLASS"] == "oauth2_provider.scopes.SettingsScopes"
    assert built["OAUTH2_SERVER_CLASS"] == "oauthlib.oauth2.Server"
    assert built["OAUTH2_BACKEND_CLASS"] == "oauth2_provider.oauth2_backends.OAuthLibCore"
    assert built["EXTRA_SERVER_KWARGS"] == {}
    for key in (
        "CIMD_FETCH_TIMEOUT_SECONDS",
        "CIMD_MAX_DOCUMENT_SIZE",
        "CIMD_MAX_CONCURRENT_FETCHES",
        "CIMD_FAILURE_BACKOFF_SECONDS",
        "CIMD_METADATA_MIN_AGE_SECONDS",
        "CIMD_METADATA_MAX_AGE_SECONDS",
    ):
        assert isinstance(built[key], int) and built[key] > 0, key


@needs_dot
def test_test_only_reload_key_is_allowed(settings):
    """ALWAYS_RELOAD_OAUTHLIB_CORE is the one key outside the builder E010 accepts."""
    _configure(settings, provider={**build_oauth2_provider_settings(CONFIG), "ALWAYS_RELOAD_OAUTHLIB_CORE": True})
    assert _run_check() == []


# ------------------------------------------------------------ mount-time gate


@needs_dot
@pytest.mark.django_db
def test_forced_mount_refuses_unbuilt_settings(settings, client, django_user_model):
    """get_oauth_server_urls(enabled=True) verifies the posture when it builds
    the patterns: Django runs no system checks at WSGI/ASGI boot."""
    import sys

    from django.core.exceptions import ImproperlyConfigured

    from stapel_auth.urls import get_oauth_server_urls

    built = build_oauth2_provider_settings(CONFIG)

    # Gate off, OAUTH2_PROVIDER never built: stock DOT defaults would be served.
    settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
    settings.OAUTH2_PROVIDER = {}
    with pytest.raises(ImproperlyConfigured, match="AUTH_OAUTH_SERVER"):
        get_oauth_server_urls(enabled=True)

    # The same through a host URLconf at HTTP level: no plain-PKCE code is
    # ever issued, because the URLconf itself refuses to load.
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_unbuilt_urls"
    sys.modules.pop("stapel_auth.tests.oauth_server_unbuilt_urls", None)
    client.force_login(django_user_model.objects.create_user(username="mount-owner", password="x" * 20))
    with pytest.raises(ImproperlyConfigured):
        client.get("/.well-known/oauth-authorization-server")
    sys.modules.pop("stapel_auth.tests.oauth_server_unbuilt_urls", None)

    # Gate on, OAUTH2_PROVIDER unbuilt.
    _configure(settings, provider={})
    with pytest.raises(ImproperlyConfigured, match="stapel_auth.E010"):
        get_oauth_server_urls(enabled=True)

    # Gate on, one FIXED key drifted.
    _configure(settings, provider={**built, "PKCE_REQUIRED": False})
    with pytest.raises(ImproperlyConfigured, match="PKCE_REQUIRED"):
        get_oauth_server_urls(enabled=True)

    # Gate on, a config problem (issuer).
    bad = {**CONFIG, "ISSUER": "http://auth.example.com"}
    _configure(settings, bad)
    with pytest.raises(ImproperlyConfigured, match="stapel_auth.E011"):
        get_oauth_server_urls(enabled=True)

    # Gate on and built: it mounts.
    _configure(settings)
    assert get_oauth_server_urls(enabled=True)


# ------------------------------------------------------------ other new checks


@needs_dot
def test_resource_servers_must_be_configured_resources(settings):
    _configure(settings, {**CONFIG, "RESOURCE_SERVERS": {"rs": "https://elsewhere.example.com/api"}})
    assert _ids(_run_check()) == ["stapel_auth.E018"]
    _configure(settings, {**CONFIG, "RESOURCE_SERVERS": ["rs"]})
    assert _ids(_run_check()) == ["stapel_auth.E023"]
    _configure(settings, {**CONFIG, "RESOURCE_SERVERS": {"rs": CONFIG["RESOURCES"][0]}})
    assert _run_check() == []


@needs_dot
def test_debug_logger_is_a_warning(settings):
    import logging

    _configure(settings)
    logger = logging.getLogger("oauth2_provider")
    previous = logger.level
    logger.setLevel(logging.DEBUG)
    try:
        assert _ids(_run_check()) == ["stapel_auth.W016"]
    finally:
        logger.setLevel(previous)
    assert _run_check() == []


@needs_dot
def test_private_dot_names_still_exist():
    """We override or import private django-oauth-toolkit names; the extra pins
    DOT exactly, and this fails loudly when a bump removes one."""
    from importlib.metadata import requires, version

    from oauth2_provider import cimd, oauth2_backends
    from oauth2_provider.models import get_refresh_token_model
    from oauth2_provider.oauth2_validators import OAuth2Validator

    assert callable(oauth2_backends._add_iss_to_redirect)
    assert callable(OAuth2Validator._check_and_set_request_resource)
    assert callable(OAuth2Validator._save_bearer_token)
    assert callable(OAuth2Validator._load_application)
    assert callable(cimd.SafeMetadataFetcher._read_document)
    assert callable(cimd._validate_client_id_url)
    assert callable(cimd._resolve_and_validate)
    assert callable(get_refresh_token_model().revoke_family)
    assert version("django-oauth-toolkit") == "3.4.1"
    extra = [r for r in (requires("stapel-auth") or []) if r.startswith("django-oauth-toolkit")]
    assert extra and all("==3.4.1" in r for r in extra), extra


@needs_dot
@pytest.mark.parametrize(
    "issuer",
    [
        "http://auth.example.com",
        "https://auth.example.com/",
        "https://auth.example.com/tenant",
        "https://auth.example.com?x=1",
        "https://user@auth.example.com",
        "",
    ],
)
def test_issuer_must_be_an_https_origin(settings, issuer):
    _configure(settings, {**CONFIG, "ISSUER": issuer})
    assert "stapel_auth.E011" in _ids(_run_check())


@needs_dot
def test_issuer_path_only_when_asked(settings):
    _configure(settings, {**CONFIG, "ISSUER": "https://auth.example.com/tenant", "ISSUER_ALLOW_PATH": True})
    assert _run_check() == []


@needs_dot
def test_empty_cimd_allowlist_is_an_error(settings):
    _configure(settings, {**CONFIG, "CIMD_ALLOWED_HOSTS": []})
    assert _ids(_run_check()) == ["stapel_auth.E012"]
    _configure(settings, {**CONFIG, "CIMD_ALLOWED_HOSTS": [], "CIMD_ENABLED": False})
    assert _run_check() == []


@needs_dot
@pytest.mark.parametrize(
    "overrides",
    [
        {"RESOURCES": []},
        {"RESOURCES": ["http://mcp.example.com/mcp"]},
        {"RESOURCES": ["mcp.example.com"]},
        {"DEFAULT_RESOURCE": "https://other.example.com/"},
    ],
)
def test_resources_must_be_absolute_https(settings, overrides):
    _configure(settings, {**CONFIG, **overrides})
    assert "stapel_auth.E013" in _ids(_run_check())


@needs_dot
def test_introspection_scope_is_reserved(settings):
    _configure(settings, {**CONFIG, "SCOPES": {"read": "Read", "introspection": "Introspect"}, "DEFAULT_SCOPES": ["read"]})
    assert _ids(_run_check()) == ["stapel_auth.E014"]


@needs_dot
def test_principal_policy_must_import(settings):
    _configure(settings, {**CONFIG, "PRINCIPAL_POLICY": "stapel_auth.does_not_exist.policy"})
    assert _ids(_run_check()) == ["stapel_auth.E015"]


@needs_dot
def test_oauth_server_settings_are_a_closed_dict(settings):
    """A misspelt OAUTH_SERVER key would leave its default in force silently
    (CLIENT_ID_FROM_ASSERTION defaults to on)."""
    _configure(settings, {**CONFIG, "CLIENT_ID_FROM_ASSERTON": False})
    errors = _run_check()
    assert _ids(errors) == ["stapel_auth.E020"]
    assert "CLIENT_ID_FROM_ASSERTON" in errors[0].msg
    _configure(settings, {**CONFIG, "CLIENT_ID_FROM_ASSERTION": False})
    assert _run_check() == []


@pytest.mark.parametrize(
    "host",
    [
        "clients.example.com\n",
        "clients.example.com\r\n",
        "\nclients.example.com",
        "clients.example.com ",
        "clients.example.com.",
        "Clients.Example.com",
        "clients..example.com",
        "-clients.example.com",
        "clients.example.123",
        "",
    ],
)
def test_cimd_host_must_be_the_whole_value(host):
    from stapel_auth.oauth_server.config import host_problems

    assert host_problems({"CIMD_ALLOWED_HOSTS": [host]}), repr(host)


@pytest.mark.parametrize("host", ["clients.example.com", "xn--80ak6aa92e.example", "clients.xn--p1ai", "a-b.c-d.example"])
def test_cimd_host_accepts_exact_hostnames_punycode_included(host):
    """Punycode labels are ordinary LDH labels: an IDN host is allowlisted in
    its xn-- form."""
    from stapel_auth.oauth_server.config import host_problems

    assert host_problems({"CIMD_ALLOWED_HOSTS": [host]}) == []


@needs_dot
@pytest.mark.parametrize(
    "setting",
    [
        "OAUTH2_PROVIDER_APPLICATION_MODEL",
        "OAUTH2_PROVIDER_ACCESS_TOKEN_MODEL",
        "OAUTH2_PROVIDER_REFRESH_TOKEN_MODEL",
        "OAUTH2_PROVIDER_GRANT_MODEL",
        "OAUTH2_PROVIDER_ID_TOKEN_MODEL",
        "OAUTH2_PROVIDER_DEVICE_GRANT_MODEL",
    ],
)
def test_swapped_dot_model_is_an_error(settings, setting):
    """The posture assumes DOT's own models: hashed token columns, token
    families, the metadata-document columns. A swapped model is refused,
    at boot and at mount."""
    from django.core.exceptions import ImproperlyConfigured

    from stapel_auth.urls import get_oauth_server_urls

    _configure(settings)
    default = "oauth2_provider." + setting.removeprefix("OAUTH2_PROVIDER_").removesuffix("_MODEL").title().replace("_", "")
    default = {"oauth2_provider.IdToken": "oauth2_provider.IDToken"}.get(default, default)
    setattr(settings, setting, default)
    assert _run_check() == []

    setattr(settings, setting, "hostapp.CustomModel")
    errors = _run_check()
    assert _ids(errors) == ["stapel_auth.E022"]
    assert setting in errors[0].msg
    with pytest.raises(ImproperlyConfigured, match="stapel_auth.E022"):
        get_oauth_server_urls(enabled=True)


def test_missing_app_is_an_error(settings, monkeypatch):
    from stapel_auth.oauth_server import checks

    _configure(settings, provider={})
    monkeypatch.setattr(checks, "_installed", lambda: False)
    assert _ids(_run_check()) == ["stapel_auth.E009"]


# ------------------------------------------------------------------ types

#: name -> (key, a value of the wrong type)
WRONG_TYPES = {
    "bool as str False": ("CIMD_ENABLED", "False"),
    "bool as int": ("CIMD_ENABLED", 0),
    "assertion flag as str": ("CLIENT_ID_FROM_ASSERTION", "false"),
    "issuer path flag as str": ("ISSUER_ALLOW_PATH", "no"),
    "lifetime as bool": ("ACCESS_TOKEN_LIFETIME_SECONDS", True),
    "lifetime as str": ("ACCESS_TOKEN_LIFETIME_SECONDS", "3600"),
    "lifetime as float": ("REFRESH_TOKEN_IDLE_SECONDS", 86400.0),
    "hosts as one str": ("CIMD_ALLOWED_HOSTS", "clients.example.com"),
    "hosts holding an int": ("CIMD_ALLOWED_HOSTS", ["clients.example.com", 1]),
    "resources as one str": ("RESOURCES", "https://mcp.example.com/mcp"),
    "scopes as a list": ("SCOPES", ["read"]),
    "scope description not a str": ("SCOPES", {"read": 1}),
    "default scopes as one str": ("DEFAULT_SCOPES", "read"),
    "default resource not a str": ("DEFAULT_RESOURCE", 1),
    "resource servers as a list": ("RESOURCE_SERVERS", [("rs", "https://mcp.example.com/mcp")]),
    "issuer as bytes": ("ISSUER", b"https://auth.example.com"),
    "policy neither path nor callable": ("PRINCIPAL_POLICY", 1),
    "resource labels as a list": ("RESOURCE_LABELS", ["Example notes"]),
    "resource label not a str": ("RESOURCE_LABELS", {"https://mcp.example.com/mcp": 1}),
    "read-only scopes as one str": ("READ_ONLY_SCOPES", "read"),
    "verified names as a list": ("VERIFIED_CLIENT_NAMES", ["Example"]),
    "verified name not a str": ("VERIFIED_CLIENT_NAMES", {"client": 1}),
    "fresh login as str": ("CONSENT_FRESH_LOGIN_SECONDS", "900"),
    "fresh login as bool": ("CONSENT_FRESH_LOGIN_SECONDS", True),
    "approved-before exemption as str": ("CONSENT_APPROVED_BEFORE_EXEMPT", "false"),
    "authenticated-at hook as int": ("AUTHENTICATED_AT", 1),
    "consent context hook as int": ("CONSENT_CONTEXT", 1),
}


def test_defaults_have_the_enforced_types():
    from stapel_auth.oauth_server.config import CONFIG_DEFAULTS, type_problems

    assert type_problems(CONFIG_DEFAULTS) == []


@pytest.mark.parametrize("case", sorted(WRONG_TYPES))
def test_builder_never_raises_on_a_wrong_type(case):
    """The builder runs inside a settings module: a wrong type is the boot
    check's to report, never an exception at settings import."""
    key, value = WRONG_TYPES[case]
    built = build_oauth2_provider_settings({**CONFIG, key: value})
    assert isinstance(built, dict)


@needs_dot
@pytest.mark.parametrize("case", sorted(WRONG_TYPES))
def test_wrong_types_are_an_error(settings, case):
    """A truthy string is not True: every key has one type, and anything
    else is E023, at boot and at mount."""
    from django.core.exceptions import ImproperlyConfigured

    from stapel_auth.urls import get_oauth_server_urls

    key, value = WRONG_TYPES[case]
    _configure(settings, {**CONFIG, key: value})
    errors = [e for e in _run_check() if e.id == "stapel_auth.E023"]
    assert len(errors) == 1, _run_check()
    assert key in errors[0].msg
    with pytest.raises(ImproperlyConfigured, match="stapel_auth.E023"):
        get_oauth_server_urls(enabled=True)


@needs_dot
@pytest.mark.parametrize("value", [["ISSUER"], "https://auth.example.com", 1])
def test_non_dict_oauth_server_is_the_closed_dict_error(settings, value):
    _configure(settings, value)
    assert "stapel_auth.E020" in _ids(_run_check())


@needs_dot
@pytest.mark.parametrize(
    "setting,label",
    [
        ("OAUTH2_PROVIDER_APPLICATION_MODEL", "oauth2_provider.application"),
        ("OAUTH2_PROVIDER_ACCESS_TOKEN_MODEL", "oauth2_provider.accesstoken"),
        ("OAUTH2_PROVIDER_ID_TOKEN_MODEL", "oauth2_provider.idtoken"),
    ],
)
def test_lowercase_stock_model_label_is_not_a_swap(settings, setting, label):
    """Django resolves a model name case-insensitively: the stock model
    spelt in lower case is the stock model."""
    _configure(settings)
    setattr(settings, setting, label)
    assert _run_check() == []


@needs_dot
def test_gate_on_without_dot_installed_as_an_app_is_e009(tmp_path):
    """Gate on, oauth2_provider importable but not in INSTALLED_APPS: the
    factory refuses with E009 before importing a DOT model, and the check
    names E009 (not a RuntimeError from an early import)."""
    script = textwrap.dedent(
        """
        from django.conf import settings
        from stapel_auth._codegen_settings import settings_kwargs

        kwargs = settings_kwargs()
        kwargs["INSTALLED_APPS"] = [a for a in kwargs["INSTALLED_APPS"] if a != "oauth2_provider"]
        kwargs["STAPEL_AUTH"] = {
            **kwargs.get("STAPEL_AUTH", {}),
            "AUTH_OAUTH_SERVER": True,
            "OAUTH_SERVER": {"ISSUER": "https://auth.example.com", "RESOURCES": ["https://mcp.example.com/mcp"],
                             "CIMD_ALLOWED_HOSTS": ["clients.example.com"]},
        }
        settings.configure(**kwargs)
        import django
        django.setup()

        from django.core.exceptions import ImproperlyConfigured
        from stapel_auth.oauth_server.checks import check_oauth_server
        from stapel_auth.urls import get_oauth_server_urls

        assert [m.id for m in check_oauth_server()] == ["stapel_auth.E009"]
        try:
            get_oauth_server_urls()
        except ImproperlyConfigured as exc:
            assert "stapel_auth.E009" in str(exc), exc
        else:
            raise AssertionError("the factory mounted without oauth2_provider installed")
        print("E009-OK")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=120
    )
    assert "E009-OK" in result.stdout, result.stdout + result.stderr


# --------------------------------------------------------------- gate / extra


@needs_dot
def test_every_public_way_to_the_patterns_is_guarded(settings):
    """oauth_server.urls hands out patterns only through the posture check,
    whoever calls it: gate off, nothing is returned but a refusal."""
    from django.core.exceptions import ImproperlyConfigured

    from stapel_auth.oauth_server import urls as server_urls

    public = sorted(n for n in vars(server_urls) if not n.startswith("_") and callable(getattr(server_urls, n)))
    assert [n for n in public if "pattern" in n.lower()] == ["urlpatterns_for_mount"], public

    settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
    settings.OAUTH2_PROVIDER = {}
    with pytest.raises(ImproperlyConfigured, match="AUTH_OAUTH_SERVER is off"):
        server_urls.urlpatterns_for_mount()
    _configure(settings, provider={})
    with pytest.raises(ImproperlyConfigured, match="stapel_auth.E010"):
        server_urls.urlpatterns_for_mount()
    _configure(settings)
    assert server_urls.urlpatterns_for_mount()


@needs_dot
def test_stock_dot_urls_are_an_error(settings):
    """django-oauth-toolkit's own urls (or views) mounted beside the factory
    serve DOT's defaults: an Error while the server is on."""
    from django.core import checks

    _configure(settings)
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_stock_dot_urls"
    errors = [e for e in checks.run_checks(tags=["stapel_auth"]) if e.id == "stapel_auth.E021"]
    assert len(errors) == 1, errors
    assert "dot/authorize/" in errors[0].msg

    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_urls"
    assert [e for e in checks.run_checks(tags=["stapel_auth"]) if e.id == "stapel_auth.E021"] == []


@needs_dot
def test_hosted_dot_views_are_an_error(settings):
    """E021 judges a view by its class hierarchy and what a wrapper wraps,
    not by the module the callable was defined in: a host subclass, a
    wrapper and this package's views mounted without the factory are all
    reported."""
    from django.core import checks

    _configure(settings)
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_hosted_views_urls"
    errors = [e for e in checks.run_checks(tags=["stapel_auth"]) if e.id == "stapel_auth.E021"]
    assert len(errors) == 1, errors
    for route in (
        "/subclass/authorize/",
        "/closure/token/",
        "/decorated/token/",
        "/direct/token/",
        "/direct/introspect/",
    ):
        assert repr(route) in errors[0].msg, (route, errors[0].msg)


@needs_dot
def test_first_party_api_is_not_a_protocol_view(settings):
    """The connected-applications API lives in this package but is not an
    OAuth endpoint: ``stapel_auth.urls`` mounts it, so E021 must not report
    it (or a host subclass of it), while a stock DOT view and a protocol view
    of this package mounted beside it are still reported."""
    from django.core import checks

    from stapel_auth.oauth_server.checks import serves_oauth
    from stapel_auth.oauth_server.views import IntrospectionView

    _configure(settings)
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_first_party_urls"
    errors = [e for e in checks.run_checks(tags=["stapel_auth"]) if e.id == "stapel_auth.E021"]
    assert len(errors) == 1, errors
    assert "'/dot/token/'" in errors[0].msg, errors[0].msg
    assert "'/direct/introspect/'" in errors[0].msg, errors[0].msg
    assert "connections" not in errors[0].msg, errors[0].msg
    assert serves_oauth(IntrospectionView), "a protocol view must stay visible to E021"


@needs_dot
@pytest.mark.django_db
@pytest.mark.parametrize("state", ["gate off", "posture refused"])
def test_package_views_refuse_to_serve_outside_the_posture(settings, client, state):
    """Mounted directly, the package's views would run over DOT's defaults
    (stock validator, plaintext tokens): each refuses in dispatch unless the
    gate is on and the posture is the builder's."""
    from django.core.exceptions import ImproperlyConfigured

    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_hosted_views_urls"
    if state == "gate off":
        settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
        settings.OAUTH2_PROVIDER = {}
    else:
        _configure(settings, provider={**build_oauth2_provider_settings(CONFIG), "PKCE_REQUIRED": False})
    for route in ("/direct/token/", "/direct/introspect/"):
        with pytest.raises(ImproperlyConfigured, match="refuses to serve"):
            client.post(route, {"grant_type": "authorization_code", "code": "x"})

    _configure(settings)
    response = client.post("/direct/token/", {"grant_type": "authorization_code", "code": "x"})
    assert response.status_code in (400, 401), response.content


@needs_dot
def test_serving_verdict_is_cached_until_settings_change(settings, monkeypatch):
    """The dispatch guard does not recompute the posture per request."""
    from stapel_auth.oauth_server import checks as server_checks
    from stapel_auth.oauth_server import views

    _configure(settings)
    calls = []
    real = server_checks.mount_refusal
    monkeypatch.setattr(views, "mount_refusal", lambda: calls.append(1) or real())
    views.serving_refusal()
    views.serving_refusal()
    views.serving_refusal()
    assert calls == [1]
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
    assert views.serving_refusal()
    assert calls == [1, 1]


@needs_dot
def test_gate_off_host_using_dot_itself_gets_no_finding(settings, db):
    """A host that runs django-oauth-toolkit for its own purposes and never
    turns this server on: no check of this package says anything about it.
    (``db``: Django's model checks ask the backend whether it supports JSON
    fields, which on SQLite opens a connection.)"""
    from django.core import checks

    from stapel_auth import BEAT_SCHEDULE

    settings.CELERY_BEAT_SCHEDULE = BEAT_SCHEDULE  # else W019, which is not about the server
    settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_stock_dot_urls"
    findings = [
        m for m in checks.run_checks() if m.id.startswith("stapel_auth.") and m.id >= "stapel_auth.E009"
    ]
    assert findings == []


def test_gate_off_mounts_nothing(settings):
    from stapel_auth.urls import GATE_REGISTRY, get_oauth_server_urls

    settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
    assert get_oauth_server_urls() == []
    assert get_oauth_server_urls(enabled=False) == []
    entry = GATE_REGISTRY["oauth_server"]
    assert entry.flags == ("AUTH_OAUTH_SERVER",)


def test_full_urlconf_never_mounts_the_server():
    from django.urls import NoReverseMatch, reverse

    with pytest.raises(NoReverseMatch):
        reverse("oauth2_provider:authorize")


def test_without_the_extra_nothing_changes(tmp_path):
    """django-oauth-toolkit made unimportable: the package boots, the gate is
    declared, the factory mounts nothing while off, refuses loudly when forced,
    and the boot check names the missing extra."""
    script = textwrap.dedent(
        """
        import sys
        sys.modules["oauth2_provider"] = None  # an import now raises ImportError

        from django.conf import settings
        from stapel_auth._codegen_settings import settings_kwargs

        kwargs = settings_kwargs()
        assert "oauth2_provider" not in kwargs["INSTALLED_APPS"], kwargs["INSTALLED_APPS"]
        settings.configure(**kwargs)
        import django
        django.setup()

        import stapel_auth
        from stapel_auth.urls import GATE_REGISTRY, get_oauth_server_urls, urlpatterns
        assert urlpatterns
        assert get_oauth_server_urls() == []
        assert "oauth_server" in GATE_REGISTRY
        assert stapel_auth.get_oauth_server_urls is get_oauth_server_urls

        from django.core.exceptions import ImproperlyConfigured
        try:
            get_oauth_server_urls(enabled=True)
        except ImproperlyConfigured as exc:
            assert "oauth-server" in str(exc)
        else:
            raise AssertionError("forced mount without the extra must refuse")

        from django.core import checks
        assert not [m for m in checks.run_checks() if m.id.startswith("stapel_auth.E0") and m.id >= "stapel_auth.E009"]

        settings.STAPEL_AUTH = {"AUTH_OAUTH_SERVER": True}
        from stapel_auth.conf import auth_settings
        auth_settings.reload()
        from stapel_auth.oauth_server.checks import check_oauth_server
        assert [m.id for m in check_oauth_server()] == ["stapel_auth.E009"]

        assert sys.modules["oauth2_provider"] is None
        assert not [name for name in sys.modules if name.startswith("oauth2_provider.")]
        print("EXTRA-ABSENT-OK")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=120
    )
    assert "EXTRA-ABSENT-OK" in result.stdout, result.stdout + result.stderr


@needs_dot
def test_gate_off_with_dot_installed_imports_nothing(tmp_path):
    """django-oauth-toolkit installed but not used: booting, running the
    checks and resolving URLs imports no oauth2_provider module."""
    script = textwrap.dedent(
        """
        import sys
        from django.conf import settings
        from stapel_auth._codegen_settings import settings_kwargs

        kwargs = settings_kwargs()
        kwargs["INSTALLED_APPS"] = [a for a in kwargs["INSTALLED_APPS"] if a != "oauth2_provider"]
        settings.configure(**kwargs)
        import django
        django.setup()

        import stapel_auth  # noqa: F401
        from django.core import checks
        from django.test import Client
        from stapel_auth.urls import get_oauth_server_urls

        checks.run_checks()
        assert get_oauth_server_urls() == []
        for path in ("/authorize/", "/token/", "/introspect/", "/.well-known/oauth-authorization-server"):
            assert Client().get(path).status_code == 404, path
        loaded = sorted(m for m in sys.modules if m.split(".")[0] == "oauth2_provider")
        assert loaded == [], loaded
        print("GATE-OFF-OK")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=120
    )
    assert "GATE-OFF-OK" in result.stdout, result.stdout + result.stderr


@pytest.mark.parametrize("artifact", ["schema.json", "schema.v2.json"])
def test_the_connections_api_carries_its_own_tag_in_the_contract(artifact):
    """The three operations of the connections API are grouped under their
    own tag (the drift gate keeps the artifact equal to what is emitted)."""
    import json
    from pathlib import Path

    schema = json.loads((Path(__file__).resolve().parent.parent / "docs" / artifact).read_text())
    tags = {
        (path, method): operation["tags"]
        for path, methods in schema["paths"].items()
        if path.startswith("/auth/api/v1/connections/")
        for method, operation in methods.items()
    }
    assert tags == {
        ("/auth/api/v1/connections/", "get"): ["Connected applications"],
        ("/auth/api/v1/connections/{connection_id}/", "delete"): ["Connected applications"],
        ("/auth/api/v1/connections/activity/", "get"): ["Connected applications"],
    }
