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

HAS_DOT = find_spec("oauth2_provider") is not None
needs_dot = pytest.mark.skipif(not HAS_DOT, reason="needs the oauth-server extra")

CONFIG = {
    "ISSUER": "https://auth.example.com",
    "RESOURCES": ["https://mcp.example.com/mcp"],
    "CIMD_ALLOWED_HOSTS": ["clients.example.com"],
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


@needs_dot
def test_settings_drift_check(settings):
    built = build_oauth2_provider_settings(CONFIG)

    _configure(settings, provider={**built, "PKCE_REQUIRED": False})
    messages = _run_check()
    assert _ids(messages) == ["stapel_auth.E010"]
    assert "PKCE_REQUIRED" in messages[0].msg

    # A misspelt key: DOT keeps its default (False) and says nothing.
    misspelt = {k: v for k, v in built.items() if k != "REFRESH_TOKEN_REUSE_PROTECTION"}
    misspelt["REFRESH_TOKEN_REUSE_PROTECTON"] = True
    _configure(settings, provider=misspelt)
    messages = _run_check()
    assert _ids(messages) == ["stapel_auth.E010"]
    assert "REFRESH_TOKEN_REUSE_PROTECTION" in messages[0].msg

    # OAUTH2_PROVIDER not built at all.
    _configure(settings, provider={})
    assert "stapel_auth.E010" in _ids(_run_check())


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
    _configure(settings, {**CONFIG, "SCOPES": {"read": "Read", "introspection": "Introspect"}})
    assert _ids(_run_check()) == ["stapel_auth.E014"]


@needs_dot
def test_principal_policy_must_import(settings):
    _configure(settings, {**CONFIG, "PRINCIPAL_POLICY": "stapel_auth.does_not_exist.policy"})
    assert _ids(_run_check()) == ["stapel_auth.E015"]


def test_missing_app_is_an_error(settings, monkeypatch):
    from stapel_auth.oauth_server import checks

    _configure(settings, provider={})
    monkeypatch.setattr(checks, "_installed", lambda: False)
    assert _ids(_run_check()) == ["stapel_auth.E009"]


# --------------------------------------------------------------- gate / extra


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
