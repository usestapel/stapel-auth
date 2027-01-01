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
  window, no stock DCR (listed-address registration has its own route),
  no OIDC, consent on every authorization).
- ``CONFIG_DEFAULTS`` — the keys a host sets.

django-oauth-toolkit ignores a misspelt key silently, so ``stapel_auth.E010``
compares the effective ``oauth2_settings`` with this builder's output at boot.
"""
from __future__ import annotations

import re
from collections import Counter
from urllib.parse import parse_qsl, urlsplit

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
    # Hosts whose documents may be fetched: exact hostnames only, no "*",
    # no ".suffix" pattern, no port (stapel_auth.E016). Empty with CIMD on is
    # a boot error (stapel_auth.E012).
    "CIMD_ALLOWED_HOSTS": [],
    # Scope name -> description shown on the consent page.
    "SCOPES": {"read": "Read your data"},
    # Scopes granted when the client asks for none. None = all of SCOPES.
    "DEFAULT_SCOPES": None,
    # Bounded to ACCESS_TOKEN_LIFETIME_BOUNDS (stapel_auth.E017).
    "ACCESS_TOKEN_LIFETIME_SECONDS": 3600,
    # Idle lifetime: DOT counts it from the expiry of the access token the
    # refresh token belongs to, so every refresh moves it. Bounded to
    # REFRESH_TOKEN_IDLE_BOUNDS (stapel_auth.E017).
    "REFRESH_TOKEN_IDLE_SECONDS": 30 * 24 * 3600,
    # Confidential client_id -> the resource URI (one of RESOURCES) it serves.
    # Only these clients may call the introspection endpoint, and they see a
    # token as active only when its audience holds their resource. Empty:
    # introspection answers 401 to everyone.
    "RESOURCE_SERVERS": {},
    # Dotted path to ``policy(user) -> reason | None``; a reason refuses the
    # user at the token endpoint, on top of the built-in floor (inactive and
    # deleted users are always refused). None = no host policy.
    "PRINCIPAL_POLICY": None,
    # Token and revocation endpoints: a request with no client_id whose
    # jwt-bearer client_assertion names (iss == sub) a PUBLIC client registered
    # from a metadata document is read as carrying that client_id. The
    # assertion is NOT verified and is never authentication; anything else
    # about the request is judged as for any public client.
    "CLIENT_ID_FROM_ASSERTION": True,
    # Consent page. Resource URI (one of RESOURCES) -> the name the page shows
    # for it; a resource without a label is shown by its host.
    "RESOURCE_LABELS": {},
    # Scopes that only read. The page says "read-only" when every granted
    # scope is listed here, and never otherwise.
    "READ_ONLY_SCOPES": [],
    # client_id of a manually registered client -> a name the operator
    # vouches for, shown as verified. Never applied to a metadata-document
    # client (its name comes from the client).
    "VERIFIED_CLIENT_NAMES": {},
    # Seconds: before the first consent to a client, the user's last
    # interactive sign-in must be at most this old, or the user signs in
    # again. None = never asked. Bounded to FRESH_LOGIN_BOUNDS (E017).
    "CONSENT_FRESH_LOGIN_SECONDS": 15 * 60,
    # A client the user still holds a live grant for (an unexpired access
    # token, a refresh token the refresh grant would accept) is exempt from
    # CONSENT_FRESH_LOGIN_SECONDS. False = every consent asks for a fresh
    # sign-in (whoever holds a stolen token also picks the client).
    "CONSENT_APPROVED_BEFORE_EXEMPT": True,
    # Dotted path to ``authenticated_at(request) -> datetime | None``, the time
    # of the request's last interactive sign-in. None = the built-in signal
    # (``UserSession.authenticated_at`` of the stapel-auth session the
    # request's first-party token belongs to; ``consent.authenticated_at``).
    "AUTHENTICATED_AT": None,
    # Dotted path to ``hook(request, context) -> dict | None``: extra template
    # context for the consent and error pages. Cannot replace the
    # security-relevant blocks.
    "CONSENT_CONTEXT": None,
    # Absolute lifetime of a connection, counted from the consent and never
    # moved: past it refresh, introspection and token exchange refuse and
    # the connection ends. Bounded to CONNECTION_ABSOLUTE_BOUNDS (E017).
    "CONNECTION_ABSOLUTE_SECONDS": 90 * 24 * 3600,
    # Live (pending or active) connections one user may hold; a consent at
    # the cap is refused with a page naming it. Bounds CONNECTION_CAP_BOUNDS.
    "CONNECTION_MAX_PER_USER": 20,
    # Token exchange: granted OAuth scope -> stapel-core delegated scope.
    # Unmapped scopes are dropped. Empty = the exchange endpoint answers 404.
    "DELEGATION_SCOPES": {},
    # Lifetime of a delegated token minted by the exchange (stapel-core
    # clamps it again to its own ceiling). Bounds DELEGATION_LIFETIME_BOUNDS.
    "DELEGATION_LIFETIME_SECONDS": 300,
    # Where a user lists and disconnects their connections (the page at the
    # cap links to it): an absolute path on this site or an absolute https
    # URL on the issuer's origin. None: the cap page tells the user to sign
    # out everywhere.
    "CONNECTIONS_URL": None,
    # The notification type requested (stapel_core.notifications) when a
    # connection becomes active, once per connection. None: no notification.
    # Needs CONNECTIONS_URL (E031): the message says where to disconnect.
    "CONNECTION_NOTIFICATION_TYPE": None,
    # Activity log: the bus topic the resource services publish stapel-core's
    # access records to (their STAPEL_DELEGATION["ACCESS_TOPIC"]). None:
    # nothing is consumed and nothing is written.
    "ACTIVITY_TOPIC": None,
    # Resource service name (the record's "service", the publisher's
    # SERVICE_NAME) -> the resources (of RESOURCES) whose delegated tokens it
    # serves. A record from a service not listed here, or for a token minted
    # for another resource, is dropped. Needed with ACTIVITY_TOPIC (E032).
    "ACTIVITY_SERVICES": {},
    # Activity rows one connection keeps at most; the first written go first.
    # Bounds ACTIVITY_ROWS_BOUNDS.
    "ACTIVITY_MAX_ROWS_PER_CONNECTION": 2000,
    # Distinct new activity rows one connection opens in one minute at most;
    # further distinct reads of that minute are counted in one overflow row.
    # Bounds ACTIVITY_NEW_ROWS_BOUNDS.
    "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": 20,
    # Days an ended connection, and any activity row, is kept before the
    # sweep deletes it. Bounds RETENTION_DAYS_BOUNDS.
    "RETENTION_DAYS": 30,
    # Exact redirect-address -> operator-vouched name mapping for the
    # listed-address client registration (:mod:`.registration`). Empty
    # (the default) turns the registration endpoint off: ``register_client/``
    # answers 404 for every method and ``registration_endpoint`` is absent
    # from the RFC 8414 document. Addresses are compared by exact string
    # equality, never normalised; stock django-oauth-toolkit DCR stays off
    # (``FIXED["DCR_ENABLED"] = False``) because it has no such list.
    "DCR_ALLOWED_REDIRECT_URIS": {},
}

VALIDATOR_CLASS = "stapel_auth.oauth_server.validators.StapelOAuth2Validator"
METADATA_FETCHER = "stapel_auth.oauth_server.cimd.NormalisingMetadataFetcher"
CIMD_PERMISSION = "oauth2_provider.cimd.HostAllowlistCIMDPermission"

#: Scope names a host may not configure. A bearer token carrying
#: ``introspection`` may call DOT's introspection endpoint for ANY token
#: (``oauth2_provider/views/introspect.py``: ``required_scopes``), so a public
#: client must never be able to ask for it.
RESERVED_SCOPES = frozenset({"introspection"})

#: Inclusive bounds in seconds (stapel_auth.E017).
ACCESS_TOKEN_LIFETIME_BOUNDS = (60, 24 * 3600)
REFRESH_TOKEN_IDLE_BOUNDS = (3600, 90 * 24 * 3600)
FRESH_LOGIN_BOUNDS = (60, 24 * 3600)
CONNECTION_ABSOLUTE_BOUNDS = (24 * 3600, 366 * 24 * 3600)
CONNECTION_CAP_BOUNDS = (1, 100)
DELEGATION_LIFETIME_BOUNDS = (30, 300)
ACTIVITY_ROWS_BOUNDS = (100, 100_000)
ACTIVITY_NEW_ROWS_BOUNDS = (1, 1000)
RETENTION_DAYS_BOUNDS = (7, 365)

#: The only grants the token endpoint serves, for every client.
SERVED_GRANT_TYPES = frozenset({"authorization_code", "refresh_token"})

#: OAUTH2_PROVIDER keys E010 accepts although the builder does not emit them.
#: ALWAYS_RELOAD_OAUTHLIB_CORE only rebuilds DOT's oauthlib server per request
#: (test isolation); it changes no behaviour.
UNBUILT_KEYS_ALLOWED = frozenset({"ALWAYS_RELOAD_OAUTHLIB_CORE"})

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
    # Stock django-oauth-toolkit DCR is off; the operator-scoped
    # listed-address registration (DCR_ALLOWED_REDIRECT_URIS) uses its own
    # route (views.ClientRegistrationView), not DOT's DCR views.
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
    # Pinned rather than left to DOT's defaults, so E010 sees any change.
    "AUTHORIZATION_CODE_EXPIRE_SECONDS": 60,
    "SCOPES_BACKEND_CLASS": "oauth2_provider.scopes.SettingsScopes",
    "OAUTH2_SERVER_CLASS": "oauthlib.oauth2.Server",
    "OAUTH2_BACKEND_CLASS": "oauth2_provider.oauth2_backends.OAuthLibCore",
    "EXTRA_SERVER_KWARGS": {},
    "ACCESS_TOKEN_GENERATOR": None,
    "REFRESH_TOKEN_GENERATOR": None,
    "ERROR_RESPONSE_WITH_SCOPES": False,
    "ALLOWED_SCHEMES": ["https"],
    # Metadata-document fetches run pre-auth: hard caps. The fetcher turns
    # the timeout into a wall-clock deadline on the whole fetch.
    "CIMD_FETCH_TIMEOUT_SECONDS": 5,
    "CIMD_MAX_DOCUMENT_SIZE": 16 * 1024,
    "CIMD_MAX_CONCURRENT_FETCHES": 10,
    "CIMD_FAILURE_BACKOFF_SECONDS": 60,
    "CIMD_METADATA_MIN_AGE_SECONDS": 300,
    "CIMD_METADATA_MAX_AGE_SECONDS": 86400,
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


def _copy(value):
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        return dict(value)
    return value


def _is_bool(value) -> bool:
    return isinstance(value, bool)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_str_sequence(value) -> bool:
    return isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value)


def _is_str_mapping(value) -> bool:
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def _is_hook(value) -> bool:
    return value is None or isinstance(value, str) or callable(value)


#: The one type each ``OAUTH_SERVER`` key accepts (stapel_auth.E023). A
#: truthy string is not ``True``: ``"False"`` would switch a feature on.
CONFIG_TYPES: dict = {
    "ISSUER": ("a str", lambda v: isinstance(v, str)),
    "ISSUER_ALLOW_PATH": ("a bool", _is_bool),
    "RESOURCES": ("a list or tuple of str", _is_str_sequence),
    "DEFAULT_RESOURCE": ("None or a str", lambda v: v is None or isinstance(v, str)),
    "CIMD_ENABLED": ("a bool", _is_bool),
    "CIMD_ALLOWED_HOSTS": ("a list or tuple of str", _is_str_sequence),
    "SCOPES": ("a dict of str to str", _is_str_mapping),
    "DEFAULT_SCOPES": ("None or a list or tuple of str", lambda v: v is None or _is_str_sequence(v)),
    "ACCESS_TOKEN_LIFETIME_SECONDS": ("an int (not a bool)", _is_int),
    "REFRESH_TOKEN_IDLE_SECONDS": ("an int (not a bool)", _is_int),
    "RESOURCE_SERVERS": ("a dict of str to str", _is_str_mapping),
    "PRINCIPAL_POLICY": ("None, a dotted path or a callable", _is_hook),
    "CLIENT_ID_FROM_ASSERTION": ("a bool", _is_bool),
    "RESOURCE_LABELS": ("a dict of str to str", _is_str_mapping),
    "READ_ONLY_SCOPES": ("a list or tuple of str", _is_str_sequence),
    "VERIFIED_CLIENT_NAMES": ("a dict of str to str", _is_str_mapping),
    "CONSENT_FRESH_LOGIN_SECONDS": ("None or an int (not a bool)", lambda v: v is None or _is_int(v)),
    "CONSENT_APPROVED_BEFORE_EXEMPT": ("a bool", _is_bool),
    "AUTHENTICATED_AT": ("None, a dotted path or a callable", _is_hook),
    "CONSENT_CONTEXT": ("None, a dotted path or a callable", _is_hook),
    "CONNECTION_ABSOLUTE_SECONDS": ("an int (not a bool)", _is_int),
    "CONNECTION_MAX_PER_USER": ("an int (not a bool)", _is_int),
    "DELEGATION_SCOPES": ("a dict of str to str", _is_str_mapping),
    "DELEGATION_LIFETIME_SECONDS": ("an int (not a bool)", _is_int),
    "CONNECTIONS_URL": ("None or a str", lambda v: v is None or isinstance(v, str)),
    "CONNECTION_NOTIFICATION_TYPE": ("None or a str", lambda v: v is None or isinstance(v, str)),
    "ACTIVITY_TOPIC": ("None or a str", lambda v: v is None or isinstance(v, str)),
    "ACTIVITY_SERVICES": ("a dict of str to a list or tuple of str", lambda v: isinstance(v, dict) and all(
        isinstance(k, str) and _is_str_sequence(r) for k, r in v.items()
    )),
    "ACTIVITY_MAX_ROWS_PER_CONNECTION": ("an int (not a bool)", _is_int),
    "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": ("an int (not a bool)", _is_int),
    "RETENTION_DAYS": ("an int (not a bool)", _is_int),
    "DCR_ALLOWED_REDIRECT_URIS": ("a dict of str to str", _is_str_mapping),
}

#: Keys holding a dotted path (or a callable) that must import (E015).
HOOK_KEYS = ("PRINCIPAL_POLICY", "AUTHENTICATED_AT", "CONSENT_CONTEXT")


def type_problems(config) -> list[str]:
    """Keys of ``OAUTH_SERVER`` holding a value of the wrong type."""
    if not isinstance(config, dict):
        return []
    problems = []
    for key, (expected, accepts) in CONFIG_TYPES.items():
        if key in config and not accepts(config[key]):
            problems.append(f"{key} must be {expected}, not {type(config[key]).__name__} {config[key]!r}")
    return problems


def resolve_config(config) -> dict:
    """``CONFIG_DEFAULTS`` overlaid with *config*; unknown keys are kept.

    A value of the wrong type (``stapel_auth.E023``) and a *config* that is
    not a dict (``stapel_auth.E020``) are replaced by the defaults here, so
    nothing that reads the configuration raises on them; the boot checks and
    the mount refusal report them.
    """
    resolved = dict(CONFIG_DEFAULTS)
    if isinstance(config, dict):
        resolved.update(config)
    for key, (_, accepts) in CONFIG_TYPES.items():
        if not accepts(resolved[key]):
            resolved[key] = CONFIG_DEFAULTS[key]
    return resolved


def default_resource(config: dict) -> str | None:
    resolved = resolve_config(config)
    if resolved["DEFAULT_RESOURCE"]:
        return resolved["DEFAULT_RESOURCE"]
    resources = list(resolved["RESOURCES"] or [])
    return resources[0] if resources else None


def build_oauth2_provider_settings(config: dict | None) -> dict:
    """The ``OAUTH2_PROVIDER`` dict for ``STAPEL_AUTH["OAUTH_SERVER"]``.

    Pure and never raises: validation is the boot checks' job
    (``stapel_auth.E011``–``E023``), so a bad value is reported by
    ``manage.py check`` and refused at mount instead of crashing the settings
    import. A value of the wrong type is built as that key's default.
    """
    resolved = resolve_config(config)
    scopes = dict(resolved["SCOPES"] or {})
    default_scopes = resolved["DEFAULT_SCOPES"]
    built = {
        **{key: _copy(value) for key, value in FIXED.items()},
        "OIDC_ISS_ENDPOINT": resolved["ISSUER"],
        "CIMD_ENABLED": bool(resolved["CIMD_ENABLED"]),
        "CIMD_ALLOWED_HOSTS": list(resolved["CIMD_ALLOWED_HOSTS"] or []),
        "SCOPES": scopes,
        "DEFAULT_SCOPES": ["__all__"] if default_scopes is None else list(default_scopes),
        "ACCESS_TOKEN_EXPIRE_SECONDS": int(resolved["ACCESS_TOKEN_LIFETIME_SECONDS"]),
        "REFRESH_TOKEN_EXPIRE_SECONDS": int(resolved["REFRESH_TOKEN_IDLE_SECONDS"]),
    }
    return built


def unknown_key_problems(config) -> list[str]:
    """Keys of ``OAUTH_SERVER`` this server does not read: a misspelt key
    would leave its default in force without a word."""
    if config is None:
        return []
    if not isinstance(config, dict):
        return ["OAUTH_SERVER must be a dict"]
    return [
        f"unknown OAUTH_SERVER key {key!r} (known: {', '.join(CONFIG_DEFAULTS)})"
        for key in sorted(set(config) - set(CONFIG_DEFAULTS), key=str)
    ]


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
    for resource in sorted(set(resolved["RESOURCE_LABELS"]) - set(resources)):
        problems.append(f"RESOURCE_LABELS names {resource!r}, which is not one of RESOURCES")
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
    unknown = sorted(set(resolved["READ_ONLY_SCOPES"]) - set(scopes))
    if unknown:
        problems.append(f"READ_ONLY_SCOPES names scopes not in SCOPES: {unknown}")
    return problems


#: One lowercase LDH hostname with at least two labels (punycode labels
#: included). Always applied with ``fullmatch``: ``$`` would accept a
#: trailing newline.
_HOSTNAME = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")


def host_problems(config: dict) -> list[str]:
    """CIMD_ALLOWED_HOSTS entries that are not one exact hostname.

    DOT reads the list with Django's ALLOWED_HOSTS matcher, where ``"*"``
    matches everything and ``".com"`` every host under a public suffix.
    """
    hosts = resolve_config(config)["CIMD_ALLOWED_HOSTS"]
    if not isinstance(hosts, (list, tuple)):
        return ["CIMD_ALLOWED_HOSTS must be a list of hostnames"]
    return [
        f"CIMD_ALLOWED_HOSTS entry {host!r} is not one exact hostname "
        "(no '*', no leading '.', no port, at least two labels)"
        for host in hosts
        if not isinstance(host, str) or not _HOSTNAME.fullmatch(host)
    ]


def lifetime_problems(config: dict) -> list[str]:
    resolved = resolve_config(config)
    problems = []
    for key, (low, high) in (
        ("ACCESS_TOKEN_LIFETIME_SECONDS", ACCESS_TOKEN_LIFETIME_BOUNDS),
        ("REFRESH_TOKEN_IDLE_SECONDS", REFRESH_TOKEN_IDLE_BOUNDS),
        ("CONNECTION_ABSOLUTE_SECONDS", CONNECTION_ABSOLUTE_BOUNDS),
        ("CONNECTION_MAX_PER_USER", CONNECTION_CAP_BOUNDS),
        ("DELEGATION_LIFETIME_SECONDS", DELEGATION_LIFETIME_BOUNDS),
        ("ACTIVITY_MAX_ROWS_PER_CONNECTION", ACTIVITY_ROWS_BOUNDS),
        ("ACTIVITY_MAX_NEW_ROWS_PER_MINUTE", ACTIVITY_NEW_ROWS_BOUNDS),
        ("RETENTION_DAYS", RETENTION_DAYS_BOUNDS),
    ):
        value = resolved[key]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            unit = {
                "CONNECTION_MAX_PER_USER": "",
                "ACTIVITY_MAX_ROWS_PER_CONNECTION": " rows",
                "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": " rows a minute",
                "RETENTION_DAYS": " days",
            }.get(key, " seconds")
            problems.append(f"{key}={value!r} is outside {low}..{high}{unit}")
    fresh = resolved["CONSENT_FRESH_LOGIN_SECONDS"]
    low, high = FRESH_LOGIN_BOUNDS
    if fresh is not None and not low <= fresh <= high:
        problems.append(f"CONSENT_FRESH_LOGIN_SECONDS={fresh!r} is outside {low}..{high} seconds (or None)")
    return problems


def resource_server_problems(config: dict) -> list[str]:
    resolved = resolve_config(config)
    servers = resolved["RESOURCE_SERVERS"]
    if not isinstance(servers, dict):
        return ["RESOURCE_SERVERS must map a confidential client_id to one of RESOURCES"]
    resources = resolved["RESOURCES"] if isinstance(resolved["RESOURCES"], (list, tuple)) else []
    return [
        f"RESOURCE_SERVERS[{client_id!r}] = {resource!r} is not one of RESOURCES"
        for client_id, resource in servers.items()
        if not isinstance(client_id, str) or not client_id or resource not in resources
    ]


def connections_url_problems(config: dict) -> list[str]:
    """``CONNECTIONS_URL`` that is neither an absolute path on this site nor
    an https URL on the ISSUER's origin (E030; the rule of ``LOGIN_URL``,
    E025). The cap page and the new-connection notification link to it: it
    must not be a script, another scheme, a scheme-relative ``//host`` or a
    site that is not this one."""
    from urllib.parse import urlsplit

    resolved = resolve_config(config)
    url = resolved["CONNECTIONS_URL"]
    if url is None or not isinstance(url, str):
        return []
    if not url or any(ord(char) < 0x21 or char == "\\" for char in url):
        return [f"CONNECTIONS_URL {url!r} is empty or holds a control character, a space or a backslash"]
    try:
        parts = urlsplit(url)
        if not parts.scheme and not parts.netloc:
            if url.startswith("/") and not url.startswith("//"):
                return []
            return [f"CONNECTIONS_URL {url!r} is not an absolute path"]
        issuer = urlsplit(resolved["ISSUER"] if isinstance(resolved["ISSUER"], str) else "")
        same = (parts.scheme, parts.hostname, parts.port or 443) == (
            issuer.scheme,
            issuer.hostname,
            issuer.port or 443,
        )
    except ValueError:
        return [f"CONNECTIONS_URL {url!r} is not a well-formed URL"]
    # Any "@" in the authority, empty userinfo included.
    if parts.scheme == "https" and same and "@" not in parts.netloc:
        return []
    return [f"CONNECTIONS_URL {url!r} is not an https URL on the ISSUER's origin"]


#: A notification type name (stapel-notifications registers types by name).
NOTIFICATION_TYPE_PATTERN = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def notification_problems(config: dict) -> list[str]:
    """``CONNECTION_NOTIFICATION_TYPE`` set to something that is not a type
    name, or set without ``CONNECTIONS_URL`` (E031): the message exists to
    say where to disconnect."""
    resolved = resolve_config(config)
    name = resolved["CONNECTION_NOTIFICATION_TYPE"]
    if name is None:
        return []
    if not isinstance(name, str) or not NOTIFICATION_TYPE_PATTERN.fullmatch(name):
        return [f"CONNECTION_NOTIFICATION_TYPE {name!r} is not a notification type name ([A-Za-z0-9_.:-]{{1,64}})"]
    if not resolved["CONNECTIONS_URL"]:
        return [
            "CONNECTION_NOTIFICATION_TYPE is set but CONNECTIONS_URL is not: "
            "the notification must say where to disconnect"
        ]
    return []


def manage_url(config: dict) -> str:
    """``CONNECTIONS_URL`` as an absolute URL on the ISSUER's origin ("" when
    unset): a message read outside the site needs the whole address."""
    from urllib.parse import urlsplit

    resolved = resolve_config(config)
    url = resolved["CONNECTIONS_URL"] or ""
    if not url or urlsplit(url).scheme:
        return url
    issuer = urlsplit(resolved["ISSUER"])
    return f"{issuer.scheme}://{issuer.netloc}{url}"


def default_scope_problems(config: dict) -> list[str]:
    """``DEFAULT_SCOPES: None`` (every scope for a client that asks for
    none) while a configured scope is not in READ_ONLY_SCOPES (E029): a
    client asking for nothing would silently be granted more than reading."""
    resolved = resolve_config(config)
    if resolved["DEFAULT_SCOPES"] is not None:
        return []
    scopes = resolved["SCOPES"] if isinstance(resolved["SCOPES"], dict) else {}
    beyond = sorted(set(scopes) - set(resolved["READ_ONLY_SCOPES"]))
    if not beyond:
        return []
    return [
        f"DEFAULT_SCOPES is None (every scope) while {beyond} are not in READ_ONLY_SCOPES: a client that "
        "asks for no scope would be granted them"
    ]


def connection_lifetime_problems(config: dict) -> list[str]:
    """The idle window must fit inside the absolute lifetime (E027)."""
    resolved = resolve_config(config)
    idle, absolute = resolved["REFRESH_TOKEN_IDLE_SECONDS"], resolved["CONNECTION_ABSOLUTE_SECONDS"]
    if idle > absolute:
        return [
            f"REFRESH_TOKEN_IDLE_SECONDS={idle} is longer than CONNECTION_ABSOLUTE_SECONDS={absolute}: "
            "the idle window would never be what ends a connection"
        ]
    return []


#: A stapel-core delegated scope name as this server writes it into a token.
_DELEGATED_SCOPE = re.compile(r"[A-Za-z0-9._:-]{1,64}")


def delegation_problems(config: dict) -> list[str]:
    """``DELEGATION_SCOPES`` that cannot be served (E026): a key that is not
    a configured scope, a value that is not one delegated scope name, or a
    mapping with no resource server to call the exchange."""
    resolved = resolve_config(config)
    mapping = resolved["DELEGATION_SCOPES"]
    if not mapping:
        return []
    problems = []
    scopes = resolved["SCOPES"] if isinstance(resolved["SCOPES"], dict) else {}
    for name in sorted(set(mapping) - set(scopes)):
        problems.append(f"DELEGATION_SCOPES names {name!r}, which is not one of SCOPES")
    for name, delegated in sorted(mapping.items()):
        if not _DELEGATED_SCOPE.fullmatch(delegated):
            problems.append(
                f"DELEGATION_SCOPES[{name!r}] = {delegated!r} is not one scope name ([A-Za-z0-9._:-], 1..64)"
            )
    if not resolved["RESOURCE_SERVERS"]:
        problems.append("DELEGATION_SCOPES is set while RESOURCE_SERVERS is empty: no client could exchange")
    return problems


def cimd_client_id_problem(client_id: str) -> str | None:
    """Why this server will not fetch *client_id*, before any DNS or socket.

    On top of DOT's own URL checks: the default https port only (an explicit
    other port would let any allowlisted host's other services be probed).
    """
    try:
        parts = urlsplit(client_id)
        port = parts.port
    except ValueError:
        return "client_id URL has an invalid port"
    if parts.scheme != "https":
        return "client_id URL must use https"
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return "client_id URL must not carry userinfo"
    if parts.fragment or "#" in client_id:
        return "client_id URL must not carry a fragment"
    if port is not None and port != 443:
        return "client_id URL must use the default https port"
    if ":" in parts.netloc.rsplit("]", 1)[-1] and port is None:
        return "client_id URL has an empty port"
    return None


#: A bus topic name, and a service name as stapel-core publishes it.
TOPIC_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,249}")
SERVICE_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def activity_problems(config: dict) -> list[str]:
    """The activity log cannot be served as configured (E032): a topic that
    is not one topic name, a topic with no service bound, a service name
    stapel-core would not publish, or a bound resource outside RESOURCES."""
    resolved = resolve_config(config)
    topic = resolved["ACTIVITY_TOPIC"]
    if topic is None:
        return []
    if not TOPIC_PATTERN.fullmatch(topic):
        return [f"ACTIVITY_TOPIC {topic!r} is not a topic name ([A-Za-z0-9._-]{{1,249}})"]
    services = resolved["ACTIVITY_SERVICES"]
    if not services:
        return ["ACTIVITY_TOPIC is set but ACTIVITY_SERVICES is empty: every access record would be dropped"]
    resources = resolved["RESOURCES"] if isinstance(resolved["RESOURCES"], (list, tuple)) else []
    problems = []
    for name, bound in sorted(services.items()):
        if not SERVICE_PATTERN.fullmatch(name):
            problems.append(f"ACTIVITY_SERVICES names {name!r}, which is not a service name ([A-Za-z0-9_.-]{{1,64}})")
        if not bound:
            problems.append(f"ACTIVITY_SERVICES[{name!r}] binds no resource")
        for resource in bound:
            if resource not in resources:
                problems.append(f"ACTIVITY_SERVICES[{name!r}] binds {resource!r}, which is not one of RESOURCES")
    return problems


#: A printable ASCII URL, at least one character, no space and no C0 control
#: (the toolkit's ``redirect_uris`` column stores addresses separated by
#: spaces, so a space inside an address would be unrecoverable).
_REGISTRATION_ADDRESS = re.compile(r"[\x21-\x7e]+")

#: Longest address that can be listed (characters): ``authorize/`` and the
#: ``redirect_uri`` columns take no longer one (``views.URI_MAX_LENGTH``).
_REGISTRATION_ADDRESS_LIMIT = 2048

#: Addresses one name may carry. A client is a row per SET of addresses that
#: is registered, so each further address doubles the rows strangers can have
#: created: ten make at most 1,023, twenty would make 616,665.
ADDRESSES_PER_NAME_LIMIT = 10

#: What an authorization response adds to the query of the return address.
_ANSWER_PARAMETERS = frozenset({"code", "state", "iss", "error", "error_description", "error_uri"})


def _registration_address_problem(address: str) -> str | None:
    """Why *address* may not be a DCR_ALLOWED_REDIRECT_URIS key (E036).

    Required shape of the address AS WRITTEN (no normalisation of the
    listed string happens at compare time): starts with
    ``https://<hostname>[:<port>]/`` and carries a non-empty path, where
    *hostname* passes :data:`_HOSTNAME`, the optional port is 1..65535,
    there is no userinfo and no fragment, and every code point is
    printable ASCII without a space, at most
    :data:`_REGISTRATION_ADDRESS_LIMIT` of them. The path holds nothing a
    browser would rewrite, and the query no parameter of the answer.
    Loopback, ``http`` and private
    schemes are refused on purpose: whichever program listens there
    receives the code, so no name can be vouched for -- such clients use
    CIMD or a hand-made registration instead.
    """
    if not address or not _REGISTRATION_ADDRESS.fullmatch(address):
        return "address is not printable ASCII without spaces"
    if len(address) > _REGISTRATION_ADDRESS_LIMIT:
        return f"address is longer than {_REGISTRATION_ADDRESS_LIMIT} characters"
    try:
        parts = urlsplit(address)
        port = parts.port
    except ValueError:
        return "invalid port"
    if parts.scheme != "https":
        return "scheme must be https (lowercase, as written)"
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return "address must not carry userinfo"
    if parts.fragment or "#" in address:
        return "address must not carry a fragment"
    if port is not None and not (1 <= port <= 65535):
        return "port must be in 1..65535"
    hostname = parts.hostname or ""
    if not _HOSTNAME.fullmatch(hostname):
        return "host must be a lowercase LDH hostname with at least two labels"
    # Path is REQUIRED: a bare host would let the operator read the
    # setting as a host list (which it is not) and a query-only URL has
    # nowhere for the authorize redirect to land.
    if not parts.path or not parts.path.startswith("/"):
        return "address must carry a path"
    # The written form must begin exactly with the lowercased authority
    # plus a slash: catches ``HTTPS://``, ``https://Vendor.example/cb``,
    # ``https://vendor.example:/cb`` (colon with empty port), and
    # ``https://vendor.example?x=1`` (path replaced with a query).
    expected = f"https://{hostname}"
    if port is not None:
        expected += f":{port}"
    expected += "/"
    if not address.startswith(expected):
        return "address as written must begin with https://<hostname>[:<port>]/"
    # A browser turns "\\" into "/" and resolves "." and ".." segments (also
    # written %2e) before it follows the redirect: the answer would arrive at
    # another page than the listed one.
    if "\\" in address or any(
        segment.lower().replace("%2e", ".") in (".", "..") for segment in parts.path.split("/")
    ):
        return "address must not hold a backslash, or a '.' or '..' segment in its path"
    taken = _ANSWER_PARAMETERS.intersection(key for key, _ in parse_qsl(parts.query, keep_blank_values=True))
    if taken:
        return f"query must not hold {min(taken)!r}, which the answer adds itself"
    return None


def _registration_name_problem(name) -> str | None:
    """Why *name* may not be a DCR_ALLOWED_REDIRECT_URIS value (E036):
    1..``NAME_LIMIT`` printable characters, not blank, not reduced to
    nothing by :func:`consent.display_name`."""
    # Local import on purpose: ``consent`` pulls in Django html utilities
    # and ``models``; keeping that out of this module's import chain lets
    # a host's settings module import the builder safely.
    from .consent import NAME_LIMIT, display_name

    if not isinstance(name, str):
        return "name must be a string"
    if not name or len(name) > NAME_LIMIT:
        return f"name must be between 1 and {NAME_LIMIT} characters"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in name):
        return "name holds a control character"
    if not name.strip():
        return "name is blank"
    if not display_name(name, limit=NAME_LIMIT):
        return "name would render as nothing on the consent page"
    return None


def listed_name_for_addresses(config: dict, addresses) -> str | None:
    """The one listed name shared by every address in *addresses*, or
    ``None`` when at least one is unlisted or the set carries two or more
    names. Used by the registration view, by the validator's admission
    rule (suspension when an address leaves the list) and by the consent
    page (the name shown for a DCR row).
    """
    resolved = resolve_config(config)
    entries = resolved["DCR_ALLOWED_REDIRECT_URIS"]
    if not isinstance(entries, dict) or not addresses:
        return None
    names: set[str] = set()
    for address in addresses:
        if not isinstance(address, str) or address not in entries:
            return None
        value = entries[address]
        if not isinstance(value, str):
            return None
        names.add(value)
    if len(names) != 1:
        return None
    return next(iter(names))


def dcr_problems(config: dict) -> list[str]:
    """DCR_ALLOWED_REDIRECT_URIS entries that cannot be served (E036).

    One message per key and per name that does not pass, and per name that
    carries more than :data:`ADDRESSES_PER_NAME_LIMIT` addresses. A non-dict value,
    or an entry whose key or value is not a string, is E023's business and
    is ignored here: this function must not crash on wrong-typed inputs.
    """
    resolved = resolve_config(config)
    entries = resolved["DCR_ALLOWED_REDIRECT_URIS"]
    if not isinstance(entries, dict):
        return []
    problems: list[str] = []
    for address, name in entries.items():
        if not isinstance(address, str) or not isinstance(name, str):
            continue  # E023
        reason = _registration_address_problem(address)
        if reason:
            problems.append(
                f"DCR_ALLOWED_REDIRECT_URIS address {address!r} is not an https URL "
                f"this server can use: {reason}"
            )
        reason = _registration_name_problem(name)
        if reason:
            problems.append(
                f"DCR_ALLOWED_REDIRECT_URIS entry {address!r} has an invalid name "
                f"{name!r}: {reason}"
            )
    for name, count in Counter(name for name in entries.values() if isinstance(name, str)).items():
        if count > ADDRESSES_PER_NAME_LIMIT:
            problems.append(
                f"DCR_ALLOWED_REDIRECT_URIS lists {count} addresses under the name {name!r}; at most "
                f"{ADDRESSES_PER_NAME_LIMIT} may share one (every set of them that is registered is a client row)"
            )
    return problems
