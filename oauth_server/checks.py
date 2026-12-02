"""Boot checks of the authorization server (run only while AUTH_OAUTH_SERVER is on).

- ``stapel_auth.E009`` — django-oauth-toolkit missing, or ``oauth2_provider``
  not in INSTALLED_APPS.
- ``stapel_auth.E010`` — the effective ``oauth2_settings`` differ from
  ``build_oauth2_provider_settings(STAPEL_AUTH["OAUTH_SERVER"])``. DOT ignores
  a misspelt key silently, so this is the only place such a typo surfaces.
- ``stapel_auth.E011`` — ISSUER is not an https origin (or has a path that
  was not asked for).
- ``stapel_auth.E012`` — CIMD on with an empty host allowlist.
- ``stapel_auth.E013`` — RESOURCES empty or malformed, DEFAULT_RESOURCE
  outside it.
- ``stapel_auth.E014`` — SCOPES empty or naming a reserved scope.
- ``stapel_auth.E015`` — PRINCIPAL_POLICY does not import.

This module imports django-oauth-toolkit only inside the check functions.
"""
from __future__ import annotations

from importlib.util import find_spec

from django.core import checks

from .config import (
    build_oauth2_provider_settings,
    issuer_problems,
    resolve_config,
    resource_problems,
    scope_problems,
)


def _gate_on() -> bool:
    from stapel_auth.conf import auth_settings

    return bool(auth_settings.AUTH_OAUTH_SERVER)


def _config() -> dict:
    from stapel_auth.conf import auth_settings

    return resolve_config(auth_settings.OAUTH_SERVER)


def _installed() -> bool:
    from django.conf import settings

    return find_spec("oauth2_provider") is not None and "oauth2_provider" in settings.INSTALLED_APPS


def _normalise(value):
    if isinstance(value, tuple):
        return list(value)
    return value


def settings_drift() -> list[str]:
    """``KEY: effective != expected`` for every builder key that drifted."""
    from oauth2_provider.settings import IMPORT_STRINGS, oauth2_settings, perform_import

    expected = build_oauth2_provider_settings(_config())
    drift = []
    for key, value in expected.items():
        want = perform_import(value, key) if key in IMPORT_STRINGS else value
        have = getattr(oauth2_settings, key)
        if _normalise(have) != _normalise(want):
            drift.append(f"{key}: effective {have!r} != built {want!r}")
    return drift


@checks.register("stapel_auth")
def check_oauth_server(app_configs=None, **kwargs):
    if not _gate_on():
        return []
    if not _installed():
        return [
            checks.Error(
                "AUTH_OAUTH_SERVER is on but django-oauth-toolkit is not installed or "
                "'oauth2_provider' is not in INSTALLED_APPS.",
                hint="pip install 'stapel-auth[oauth-server]' and add 'oauth2_provider' to INSTALLED_APPS.",
                id="stapel_auth.E009",
            )
        ]

    config = _config()
    errors = []

    drift = settings_drift()
    if drift:
        errors.append(
            checks.Error(
                "OAUTH2_PROVIDER differs from the stapel-auth builder: " + "; ".join(drift),
                hint=(
                    "Set OAUTH2_PROVIDER = build_oauth2_provider_settings(STAPEL_AUTH['OAUTH_SERVER']) "
                    "(stapel_auth.oauth_server.config) and change the server through "
                    "STAPEL_AUTH['OAUTH_SERVER'], never by editing OAUTH2_PROVIDER."
                ),
                id="stapel_auth.E010",
            )
        )

    for message in issuer_problems(config):
        errors.append(
            checks.Error(
                f"STAPEL_AUTH['OAUTH_SERVER']: {message}.",
                hint="ISSUER is an https origin such as https://auth.example.com.",
                id="stapel_auth.E011",
            )
        )

    if config["CIMD_ENABLED"] and not config["CIMD_ALLOWED_HOSTS"]:
        errors.append(
            checks.Error(
                "STAPEL_AUTH['OAUTH_SERVER']: CIMD_ENABLED with an empty CIMD_ALLOWED_HOSTS: "
                "no client could ever register.",
                hint="List the hosts whose client metadata documents may be fetched, or set CIMD_ENABLED=False.",
                id="stapel_auth.E012",
            )
        )

    for message in resource_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E013"))

    for message in scope_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E014"))

    policy = config["PRINCIPAL_POLICY"]
    if isinstance(policy, str) and policy:
        from django.utils.module_loading import import_string

        try:
            import_string(policy)
        except ImportError as exc:
            errors.append(
                checks.Error(
                    f"STAPEL_AUTH['OAUTH_SERVER']['PRINCIPAL_POLICY'] {policy!r} does not import: {exc}.",
                    id="stapel_auth.E015",
                )
            )
    return errors
