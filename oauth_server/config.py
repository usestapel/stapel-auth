"""``STAPEL_AUTH["OAUTH_SERVER"]`` and the ``OAUTH2_PROVIDER`` dict built from it.

A host's settings module writes::

    from stapel_auth.oauth_server.config import build_oauth2_provider_settings

    STAPEL_AUTH = {
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": {
            "ISSUER": "https://auth.example.com",
            "RESOURCES": ["https://mcp.example.com/mcp"],
            "CIMD_ALLOWED_HOSTS": ["clients.example.com"],
        },
    }
    OAUTH2_PROVIDER = build_oauth2_provider_settings(STAPEL_AUTH["OAUTH_SERVER"])

This module imports neither Django settings nor django-oauth-toolkit, so the
call above is safe inside a settings module.

Two halves:

- ``FIXED`` — security posture the builder always writes and a host cannot
  configure (PKCE S256 only, no implicit or password grant, RFC 9207 ``iss``,
  hashed token storage, refresh rotation with family revocation and no grace
  window, no DCR, no OIDC, consent on every authorization).
- ``CONFIG_DEFAULTS`` — the keys a host sets.

django-oauth-toolkit ignores a misspelt key silently, so ``stapel_auth.E010``
compares the effective ``oauth2_settings`` with this builder's output at boot.
"""
from __future__ import annotations

from urllib.parse import urlsplit

#: Keys of ``STAPEL_AUTH["OAUTH_SERVER"]`` and their defaults.
CONFIG_DEFAULTS: dict = {
    # The issuer identifier: an https origin. It is published in the RFC 8414
    # metadata, sent as RFC 9207 ``iss`` and used for every advertised
    # endpoint URL, so it never comes from the Host header.
    "ISSUER": "",
    # An issuer with a path is legal (RFC 8414 §3.1) but changes where the
    # metadata lives; it has to be asked for.
    "ISSUER_ALLOW_PATH": False,
    # RFC 8707 resource indicators a token may be bound to. Exact strings.
    "RESOURCES": [],
    # The resource a grant gets when the client names none. Default: the
    # first of RESOURCES.
    "DEFAULT_RESOURCE": None,
    # Client ID Metadata Documents (clients identified by an https URL).
    "CIMD_ENABLED": True,
    # Hosts whose documents may be fetched, Django ALLOWED_HOSTS syntax.
    # Empty with CIMD on is a boot error (stapel_auth.E012).
    "CIMD_ALLOWED_HOSTS": [],
    # Scope name -> description shown on the consent page.
    "SCOPES": {"read": "Read your data"},
    # Scopes granted when the client asks for none. None = all of SCOPES.
    "DEFAULT_SCOPES": None,
    "ACCESS_TOKEN_LIFETIME_SECONDS": 3600,
    # Idle lifetime: DOT counts it from the expiry of the access token the
    # refresh token belongs to, so every refresh moves it.
    "REFRESH_TOKEN_IDLE_SECONDS": 30 * 24 * 3600,
    # Dotted path to ``policy(user) -> reason | None``; a reason refuses the
    # user at the token endpoint. None = nobody is refused here.
    "PRINCIPAL_POLICY": None,
}

VALIDATOR_CLASS = "stapel_auth.oauth_server.validators.StapelOAuth2Validator"
METADATA_FETCHER = "stapel_auth.oauth_server.cimd.NormalisingMetadataFetcher"
CIMD_PERMISSION = "oauth2_provider.cimd.HostAllowlistCIMDPermission"

#: Scope names a host may not configure. A bearer token carrying
#: ``introspection`` may call DOT's introspection endpoint for ANY token
#: (``oauth2_provider/views/introspect.py``: ``required_scopes``), so a public
#: client must never be able to ask for it.
RESERVED_SCOPES = frozenset({"introspection"})

#: Builder-fixed ``OAUTH2_PROVIDER`` keys. Not configurable on purpose.
FIXED: dict = {
    "OAUTH2_VALIDATOR_CLASS": VALIDATOR_CLASS,
    # PKCE required; ``plain`` refused, so S256 is the only method.
    "PKCE_REQUIRED": True,
    "COMPLIANT_BCP_RFC9700_PKCE_METHOD": True,
    "COMPLIANT_BCP_RFC9700_PKCE_REQUIRED": True,
    # No implicit, no resource-owner password grant.
    "COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT": True,
    "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT": True,
    # Bearer tokens only in the Authorization header, never in the query.
    "COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT": True,
    # RFC 9207 ``iss`` in every authorization response.
    "COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS": True,
    # Access and refresh tokens stored as SHA-256 checksums, never plaintext.
    "COMPLIANT_BCP_RFC9700_TOKEN_STORAGE": True,
    # Refresh tokens rotate; replaying a superseded one revokes the family.
    # Hashed storage cannot answer a grace-window retry (oauth2_provider.E001).
    "ROTATE_REFRESH_TOKEN": True,
    "REFRESH_TOKEN_REUSE_PROTECTION": True,
    "COMPLIANT_BCP_RFC9700_REFRESH_TOKEN": True,
    "REFRESH_TOKEN_GRACE_PERIOD_SECONDS": 0,
    # Exact redirect matching; http only for loopback (the validator refuses
    # http on any other host). Loopback gets any port, localhost included.
    "ALLOW_URI_WILDCARDS": False,
    "COMPLIANT_BCP_RFC9700_REDIRECT_URI_MATCHING": True,
    "ALLOWED_REDIRECT_URI_SCHEMES": ["http", "https"],
    "ALLOW_LOCALHOST_LOOPBACK": True,
    # Registration only through metadata documents from allowlisted hosts.
    "DCR_ENABLED": False,
    "CIMD_METADATA_FETCHER": METADATA_FETCHER,
    "CIMD_REGISTRATION_PERMISSION_CLASSES": [CIMD_PERMISSION],
    "OIDC_ENABLED": False,
    # The default; the authorize view also ignores a client's approval_prompt.
    "REQUEST_APPROVAL_PROMPT": "force",
    # RFC 8414 advertisement, matching what the endpoints accept.
    "OAUTH2_RESPONSE_TYPES_SUPPORTED": ["code"],
    "OAUTH2_GRANT_TYPES_SUPPORTED": ["authorization_code", "refresh_token"],
    "OAUTH2_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED": [
        "none",
        "client_secret_basic",
        "client_secret_post",
    ],
}

#: Keys the builder derives from the host's config.
DERIVED_KEYS = (
    "OIDC_ISS_ENDPOINT",
    "CIMD_ENABLED",
    "CIMD_ALLOWED_HOSTS",
    "SCOPES",
    "DEFAULT_SCOPES",
    "ACCESS_TOKEN_EXPIRE_SECONDS",
    "REFRESH_TOKEN_EXPIRE_SECONDS",
)


def resolve_config(config: dict | None) -> dict:
    """``CONFIG_DEFAULTS`` overlaid with *config*; unknown keys are kept."""
    resolved = dict(CONFIG_DEFAULTS)
    resolved.update(config or {})
    return resolved


def default_resource(config: dict) -> str | None:
    resolved = resolve_config(config)
    if resolved["DEFAULT_RESOURCE"]:
        return resolved["DEFAULT_RESOURCE"]
    resources = list(resolved["RESOURCES"] or [])
    return resources[0] if resources else None


def build_oauth2_provider_settings(config: dict | None) -> dict:
    """The ``OAUTH2_PROVIDER`` dict for ``STAPEL_AUTH["OAUTH_SERVER"]``.

    Pure: validation is the boot checks' job (``stapel_auth.E011``–``E014``),
    so a bad value is reported by ``manage.py check`` instead of crashing the
    settings import.
    """
    resolved = resolve_config(config)
    scopes = dict(resolved["SCOPES"] or {})
    default_scopes = resolved["DEFAULT_SCOPES"]
    built = {
        **{key: (list(value) if isinstance(value, list) else value) for key, value in FIXED.items()},
        "OIDC_ISS_ENDPOINT": resolved["ISSUER"],
        "CIMD_ENABLED": bool(resolved["CIMD_ENABLED"]),
        "CIMD_ALLOWED_HOSTS": list(resolved["CIMD_ALLOWED_HOSTS"] or []),
        "SCOPES": scopes,
        "DEFAULT_SCOPES": ["__all__"] if default_scopes is None else list(default_scopes),
        "ACCESS_TOKEN_EXPIRE_SECONDS": int(resolved["ACCESS_TOKEN_LIFETIME_SECONDS"]),
        "REFRESH_TOKEN_EXPIRE_SECONDS": int(resolved["REFRESH_TOKEN_IDLE_SECONDS"]),
    }
    return built


def issuer_problems(config: dict) -> list[str]:
    """Why ISSUER is not an https origin (with no path unless allowed)."""
    resolved = resolve_config(config)
    issuer = resolved["ISSUER"]
    if not isinstance(issuer, str) or not issuer:
        return ["ISSUER is not set"]
    parts = urlsplit(issuer)
    problems = []
    if parts.scheme != "https":
        problems.append("ISSUER must use https")
    if not parts.hostname:
        problems.append("ISSUER has no host")
    if parts.username or parts.password:
        problems.append("ISSUER must not carry userinfo")
    if parts.query or parts.fragment or "?" in issuer or "#" in issuer:
        problems.append("ISSUER must not carry a query or a fragment")
    if parts.path not in ("",) and not resolved["ISSUER_ALLOW_PATH"]:
        problems.append(
            "ISSUER has a path (or a trailing slash); set ISSUER_ALLOW_PATH=True "
            "only if the metadata is really served under that path"
        )
    return problems


def resource_problems(config: dict) -> list[str]:
    resolved = resolve_config(config)
    resources = resolved["RESOURCES"]
    if not isinstance(resources, (list, tuple)) or not resources:
        return ["RESOURCES is empty: every token must be bound to a configured resource"]
    problems = []
    for resource in resources:
        parts = urlsplit(resource) if isinstance(resource, str) else None
        if (
            parts is None
            or parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.fragment
        ):
            problems.append(f"RESOURCES entry {resource!r} is not an absolute https URI")
    default = default_resource(resolved)
    if default not in resources:
        problems.append(f"DEFAULT_RESOURCE {default!r} is not one of RESOURCES")
    return problems


def scope_problems(config: dict) -> list[str]:
    resolved = resolve_config(config)
    scopes = resolved["SCOPES"]
    if not isinstance(scopes, dict) or not scopes:
        return ["SCOPES is empty"]
    problems = [
        f"scope {name!r} is reserved: a token carrying it may introspect any token"
        for name in sorted(RESERVED_SCOPES & set(scopes))
    ]
    default_scopes = resolved["DEFAULT_SCOPES"]
    if default_scopes is not None:
        unknown = sorted(set(default_scopes) - set(scopes))
        if unknown:
            problems.append(f"DEFAULT_SCOPES names scopes not in SCOPES: {unknown}")
    return problems
