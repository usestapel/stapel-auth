"""Boot checks of the authorization server (run only while AUTH_OAUTH_SERVER is on).

- ``stapel_auth.E009`` — django-oauth-toolkit missing, or ``oauth2_provider``
  or ``stapel_auth.oauth_server`` (the redeemed-code table) not in
  INSTALLED_APPS.
- ``stapel_auth.E010`` — the effective ``oauth2_settings`` differ from
  ``build_oauth2_provider_settings(STAPEL_AUTH["OAUTH_SERVER"])``. DOT ignores
  a misspelt key silently, so this is the only place such a typo surfaces.
- ``stapel_auth.E011`` — ISSUER is not an https origin (or has a path that
  was not asked for).
- ``stapel_auth.E012`` — CIMD on with an empty host allowlist.
- ``stapel_auth.E013`` — RESOURCES empty or malformed, DEFAULT_RESOURCE or a
  RESOURCE_LABELS key outside it.
- ``stapel_auth.E014`` — SCOPES empty or naming a reserved scope;
  DEFAULT_SCOPES or READ_ONLY_SCOPES naming a scope outside SCOPES.
- ``stapel_auth.E015`` — PRINCIPAL_POLICY, AUTHENTICATED_AT or CONSENT_CONTEXT
  does not import.
- ``stapel_auth.E016`` — a CIMD_ALLOWED_HOSTS entry is not one exact hostname.
- ``stapel_auth.E017`` — an access or refresh lifetime, or the consent's
  fresh-login window, is outside its bounds.
- ``stapel_auth.E018`` — RESOURCE_SERVERS names a resource outside RESOURCES.
- ``stapel_auth.E020`` — ``STAPEL_AUTH["OAUTH_SERVER"]`` holds a key this
  server does not read (a misspelt key would leave its default in force).
- ``stapel_auth.E022`` — a django-oauth-toolkit model is swapped
  (``OAUTH2_PROVIDER_*_MODEL`` naming anything but the stock model; the
  model name is compared case-insensitively, as Django resolves it). The posture is verified against DOT's own
  models: hashed ``token_checksum`` columns, ``token_family`` with
  ``revoke_family``, ``resource``, ``registration_source``, and their
  ``revoke``/``is_valid``. A swapped model may store plaintext or skip
  family revocation through an override no check can see, so it is refused.
- ``stapel_auth.E023`` — an ``OAUTH_SERVER`` value has the wrong type
  (``config.CONFIG_TYPES``: a real bool, an int that is not a bool, a list
  or tuple of str, ...). A truthy string such as ``"False"`` is not False.
- ``stapel_auth.E024`` — stapel-core's ``EmailAuthBackend`` is in
  ``AUTHENTICATION_BACKENDS``: core's JWT middleware logs in whoever a bearer
  header names, on any path, with that backend; listed, the login becomes a
  session the next header-less request carries into the authorize view.
- ``stapel_auth.E019`` — the server is mounted under a path containing
  ``/api/``, where stapel-core's ``CsrfExemptAPIMiddleware`` strips the CSRF
  cookie the consent form needs.
- ``stapel_auth.E021`` — a view of django-oauth-toolkit (its
  ``oauth2_provider.urls``, any of its views, a subclass or a wrapper of one)
  or one of this package's protocol views (``views.ServedByPosture``) is
  mounted in the URLconf other than through ``get_oauth_server_urls()``: it
  serves DOT's defaults, not the posture verified here. The connected
  applications API (``api.py``) is not a protocol view: ``stapel_auth.urls``
  mounts it. A view is judged by its class hierarchy and, for a function,
  by what it wraps (``__wrapped__`` and closure cells); a wrapper that reaches
  the view any other way (a module global, an attribute lookup at call time)
  cannot be seen. Like every check
  here it runs only while the gate is on: a host that uses
  django-oauth-toolkit for its own purposes and never turns this server on
  gets no finding. It resolves the URLconf, as Django's own ``urls`` check
  and ``E019`` do, and cannot see URLconfs other than ``ROOT_URLCONF``
  (per-request ``request.urlconf``, other sites).
- ``stapel_auth.E025`` — ``LOGIN_URL`` is not on the issuer's origin (a path,
  or an https URL with the ISSUER's host and port): the signed-out user is
  sent there with ``next=<authorize URL>``.
- ``stapel_auth.E026`` — ``DELEGATION_SCOPES`` names a scope outside SCOPES,
  maps to something that is not one delegated scope name, is set while
  RESOURCE_SERVERS is empty, or the installed stapel-core cannot mint
  delegated tokens.
- ``stapel_auth.E027`` — ``REFRESH_TOKEN_IDLE_SECONDS`` is longer than
  ``CONNECTION_ABSOLUTE_SECONDS``.
- ``stapel_auth.E028`` — this service accepts delegated tokens
  (``STAPEL_DELEGATION["ACCEPT"]``): the authorization server never admits
  what its token exchange mints.
- ``stapel_auth.E029`` — ``DEFAULT_SCOPES`` is None (every scope for a
  client that asks for none) while a configured scope is outside
  ``READ_ONLY_SCOPES``.
- ``stapel_auth.E030`` — ``CONNECTIONS_URL`` is neither an absolute path
  nor an https URL on the issuer's origin.
- ``stapel_auth.E031`` — ``CONNECTION_NOTIFICATION_TYPE`` is not a type
  name, or is set without ``CONNECTIONS_URL``.
- ``stapel_auth.E032`` — the activity log cannot be served:
  ``ACTIVITY_TOPIC`` is not a topic name, or is set with no service in
  ``ACTIVITY_SERVICES``, or a service name or bound resource is invalid.
- ``stapel_auth.E036`` — a ``DCR_ALLOWED_REDIRECT_URIS`` key is not an
  absolute ``https`` URL on a listable host that can be served exactly as
  it is written (at most 2048 characters, no backslash and no ``.`` or
  ``..`` segment, no parameter of the answer in the query), a value is not
  a non-blank display name, or one name carries more than ten addresses.
  With the key empty the listed-address registration stays off (404);
  with one entry that fails this check, mounting is refused.
- ``stapel_auth.W016`` — the ``oauth2_provider`` logger is at DEBUG: DOT logs
  the success redirect, authorization code included, at that level.
- ``stapel_auth.W017`` — no door of this library can issue a first, non-guest
  session (``urls_v1.FIRST_SESSION_FLAGS``): unless the host serves its own
  sign-in at ``LOGIN_URL``, a signed-out user sent there cannot get the
  first-party session consent needs. A Warning: a host with its own sign-in
  is a valid deployment, and an Error would stop ``migrate``.

E009–E018, E020, E022–E024, E026–E032 and E036 are also verified when ``get_oauth_server_urls()`` builds the URL
patterns (:func:`mount_refusal`): Django runs no system checks at WSGI/ASGI
boot, so the factory refuses to mount a server whose posture is not the
builder's.

This module imports django-oauth-toolkit only inside the check functions.
"""
from __future__ import annotations

import logging
from importlib.util import find_spec

from django.core import checks

from .config import (
    HOOK_KEYS,
    UNBUILT_KEYS_ALLOWED,
    build_oauth2_provider_settings,
    connection_lifetime_problems,
    connections_url_problems,
    dcr_problems,
    notification_problems,
    activity_problems,
    default_scope_problems,
    delegation_problems,
    host_problems,
    issuer_problems,
    lifetime_problems,
    resolve_config,
    resource_problems,
    resource_server_problems,
    scope_problems,
    type_problems,
    unknown_key_problems,
)

#: Swappable django-oauth-toolkit models and their stock values (E022).
STOCK_MODELS = {
    "OAUTH2_PROVIDER_APPLICATION_MODEL": "oauth2_provider.Application",
    "OAUTH2_PROVIDER_ACCESS_TOKEN_MODEL": "oauth2_provider.AccessToken",
    "OAUTH2_PROVIDER_REFRESH_TOKEN_MODEL": "oauth2_provider.RefreshToken",
    "OAUTH2_PROVIDER_GRANT_MODEL": "oauth2_provider.Grant",
    "OAUTH2_PROVIDER_ID_TOKEN_MODEL": "oauth2_provider.IDToken",
    "OAUTH2_PROVIDER_DEVICE_GRANT_MODEL": "oauth2_provider.DeviceGrant",
}

#: The backend stapel-core's JWT middleware names in its ``login()`` call.
CORE_JWT_LOGIN_BACKEND = "stapel_core.django.jwt.session.EmailAuthBackend"

#: Loggers that log the authorization response (code included) at DEBUG.
CODE_LOGGERS = ("oauth2_provider",)


def _gate_on() -> bool:
    from stapel_auth.conf import auth_settings

    return bool(auth_settings.AUTH_OAUTH_SERVER)


def _config() -> dict:
    from stapel_auth.conf import auth_settings

    return resolve_config(auth_settings.OAUTH_SERVER)


def _installed() -> bool:
    from django.apps import apps

    return (
        find_spec("oauth2_provider") is not None
        and apps.is_installed("oauth2_provider")
        and apps.is_installed("stapel_auth.oauth_server")
    )


def _is_stock_model(value, stock: str) -> bool:
    """Whether *value* names *stock*: Django matches the app label exactly
    and the model name case-insensitively."""
    if not isinstance(value, str):
        return False
    app_label, _, model = value.partition(".")
    stock_app, _, stock_model = stock.partition(".")
    return app_label == stock_app and model.lower() == stock_model.lower()


def _normalise(value):
    if isinstance(value, tuple):
        return list(value)
    return value


def settings_drift() -> list[str]:
    """Every way the effective DOT settings differ from the builder's output.

    Two halves: a builder key whose effective value differs, and a key set in
    ``OAUTH2_PROVIDER`` that the builder does not emit (DOT honours it, the
    builder never decided it).
    """
    from django.conf import settings
    from oauth2_provider.settings import IMPORT_STRINGS, oauth2_settings, perform_import

    expected = build_oauth2_provider_settings(_config())
    drift = []
    for key, value in expected.items():
        want = perform_import(value, key) if key in IMPORT_STRINGS else value
        have = getattr(oauth2_settings, key)
        if _normalise(have) != _normalise(want):
            drift.append(f"{key}: effective {have!r} != built {want!r}")
    user = getattr(settings, "OAUTH2_PROVIDER", None)
    if user is None:
        user = {}
    if not isinstance(user, dict):
        drift.append(f"OAUTH2_PROVIDER is a {type(user).__name__}, not the builder's dict")
        return drift
    for key in sorted(set(user) - set(expected) - UNBUILT_KEYS_ALLOWED):
        drift.append(f"{key}: set in OAUTH2_PROVIDER, not by the builder")
    return drift


def posture_errors() -> list:
    """E009–E018, E020, E022–E024, E026–E032 and E036 for a server whose gate is on. Settings only: no URLconf."""
    if not _installed():
        return [
            checks.Error(
                "AUTH_OAUTH_SERVER is on but django-oauth-toolkit is not installed, or "
                "'oauth2_provider' or 'stapel_auth.oauth_server' is not in INSTALLED_APPS.",
                hint="pip install 'stapel-auth[oauth-server]' and add 'oauth2_provider' and "
                "'stapel_auth.oauth_server' to INSTALLED_APPS.",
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

    for key in HOOK_KEYS:
        path = config[key]
        if isinstance(path, str) and path:
            from django.utils.module_loading import import_string

            try:
                import_string(path)
            except ImportError as exc:
                errors.append(
                    checks.Error(
                        f"STAPEL_AUTH['OAUTH_SERVER']['{key}'] {path!r} does not import: {exc}.",
                        id="stapel_auth.E015",
                    )
                )

    for message in host_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E016"))
    for message in lifetime_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E017"))
    for message in resource_server_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E018"))
    delegation = delegation_problems(config)
    if config["DELEGATION_SCOPES"] and not _core_mints_delegated():
        delegation.append("the installed stapel-core cannot mint delegated tokens (needs stapel-core>=0.100.0)")
    for message in delegation:
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E026"))
    for message in default_scope_problems(config):
        errors.append(
            checks.Error(
                f"STAPEL_AUTH['OAUTH_SERVER']: {message}.",
                hint="List DEFAULT_SCOPES explicitly (the read-only ones), or mark every scope read-only.",
                id="stapel_auth.E029",
            )
        )
    for message in connections_url_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E030"))
    for message in notification_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E031"))
    for message in activity_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E032"))
    for message in dcr_problems(config):
        errors.append(
            checks.Error(
                f"STAPEL_AUTH['OAUTH_SERVER']: {message}.",
                hint=(
                    "DCR_ALLOWED_REDIRECT_URIS keys are absolute https URLs of at "
                    "most 2048 characters on a hostname with at least two labels "
                    "(no userinfo, fragment, backslash or '.' / '..' segment, no "
                    "parameter of the answer in the query); each value is a "
                    "non-blank display name, for at most ten addresses."
                ),
                id="stapel_auth.E036",
            )
        )
    for message in connection_lifetime_problems(config):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E027"))
    if _accepts_delegated():
        errors.append(
            checks.Error(
                "STAPEL_DELEGATION['ACCEPT'] is on in the authorization server's own service: it would "
                "admit the delegated tokens its token exchange mints.",
                hint="Accept delegated tokens only in the resource services, never in the one that mints them.",
                id="stapel_auth.E028",
            )
        )
    from django.conf import settings

    for setting, stock in STOCK_MODELS.items():
        value = getattr(settings, setting, stock)
        if not _is_stock_model(value, stock):
            errors.append(
                checks.Error(
                    f"{setting} = {value!r}: the authorization server is verified against "
                    f"django-oauth-toolkit's own {stock!r} (hashed token columns, token families, "
                    "metadata-document columns and the methods that maintain them).",
                    hint=f"Remove {setting}; the oauth-server extra does not support swapped models.",
                    id="stapel_auth.E022",
                )
            )

    if CORE_JWT_LOGIN_BACKEND in (getattr(settings, "AUTHENTICATION_BACKENDS", None) or ()):
        errors.append(
            checks.Error(
                f"AUTHENTICATION_BACKENDS lists {CORE_JWT_LOGIN_BACKEND!r}: stapel-core's JWT middleware "
                "logs in whoever a bearer header names with that backend, so on this origin any "
                "request with a first-party bearer token leaves a session that passes the "
                "authorization endpoint.",
                hint="Do not list that backend on the authorization server's origin.",
                id="stapel_auth.E024",
            )
        )

    from stapel_auth.conf import auth_settings

    for message in unknown_key_problems(auth_settings.OAUTH_SERVER):
        errors.append(checks.Error(f"STAPEL_AUTH['OAUTH_SERVER']: {message}.", id="stapel_auth.E020"))
    for message in type_problems(auth_settings.OAUTH_SERVER):
        errors.append(
            checks.Error(
                f"STAPEL_AUTH['OAUTH_SERVER']: {message}.",
                hint="Write True/False, not a string; a number of seconds as an int.",
                id="stapel_auth.E023",
            )
        )
    return errors


def _core_mints_delegated() -> bool:
    try:
        from stapel_core.django.jwt.provider import jwt_provider
    except ImportError:
        return False
    return callable(getattr(jwt_provider, "create_delegated_token", None))


def _accepts_delegated() -> bool:
    try:
        from stapel_core.django.jwt.delegation import delegation_accepted
    except ImportError:
        return False
    return bool(delegation_accepted())


def mount_refusal() -> list[str]:
    """Why ``get_oauth_server_urls()`` must not mount the server; empty = mount."""
    if not _gate_on():
        return [
            "AUTH_OAUTH_SERVER is off: forcing the factory on would serve django-oauth-toolkit's "
            "stock defaults (plain PKCE, any resource, plaintext tokens)"
        ]
    return [f"[{error.id}] {error.msg}" for error in posture_errors()]


def login_url_problem() -> str | None:
    """Why ``settings.LOGIN_URL`` is not on the issuer's origin; None = it is.

    A path (``/signin/``) is on the origin the request came to. An absolute
    URL must have exactly the ISSUER's scheme, host and port. A
    scheme-relative ``//host`` or a backslash path is another origin to a
    browser. Resolving a URL pattern name reads the URLconf, so this runs in
    the system check and per request, not at mount.
    """
    from urllib.parse import urlsplit

    from django.conf import settings
    from django.shortcuts import resolve_url
    from django.urls import NoReverseMatch

    try:
        url = str(resolve_url(settings.LOGIN_URL))
    except NoReverseMatch:
        return f"{settings.LOGIN_URL!r} does not resolve"
    if any(ord(char) < 0x21 or char == "\\" for char in url):
        return f"{url!r} holds a control character, a space or a backslash"
    parts = urlsplit(url)
    if not parts.scheme and not parts.netloc:
        if not url.startswith("/") or url.startswith("//"):
            return f"{url!r} is not an absolute path"
        return None
    issuer = urlsplit(_config()["ISSUER"])
    try:
        same = (parts.scheme, parts.hostname, parts.port or 443) == (
            issuer.scheme,
            issuer.hostname,
            issuer.port or 443,
        )
    except ValueError:
        same = False
    if parts.scheme != "https" or not same or parts.username or parts.password:
        return f"{url!r} is not on the ISSUER's origin"
    return None


def first_session_door_open() -> bool:
    """Whether a door that can issue a first, non-guest, first-party
    session on its own is on (``urls_v1.FIRST_SESSION_FLAGS``)."""
    from stapel_core.django.surface import flags_on

    from stapel_auth.conf import auth_settings
    from stapel_auth.urls_v1 import FIRST_SESSION_FLAGS

    return flags_on(auth_settings, FIRST_SESSION_FLAGS)


def mounted_under_api() -> str | None:
    """The authorize path when it contains ``/api/`` (stapel-core's
    ``CsrfExemptAPIMiddleware`` keys on ``'/api/' in request.path``)."""
    from django.core.exceptions import ImproperlyConfigured
    from django.urls import NoReverseMatch, reverse

    try:
        path = reverse("oauth2_provider:authorize")
    except (NoReverseMatch, ImproperlyConfigured):
        return None
    return path if "/api/" in path else None


@checks.register("stapel_auth")
def check_oauth_server(app_configs=None, **kwargs):
    if not _gate_on():
        return []
    errors = posture_errors()
    if errors and errors[0].id == "stapel_auth.E009":
        return errors

    api_path = mounted_under_api()
    if api_path:
        errors.append(
            checks.Error(
                f"The authorization server is mounted at {api_path!r}, under '/api/': stapel-core's "
                "CsrfExemptAPIMiddleware strips the CSRF cookie there and exempts some cookie "
                "requests from CSRF, so the consent form loses its protection.",
                hint="Mount get_oauth_server_urls() under a path without '/api/' (the origin root, for "
                "a path-less ISSUER).",
                id="stapel_auth.E019",
            )
        )

    login_problem = login_url_problem()
    if login_problem:
        errors.append(
            checks.Error(
                f"LOGIN_URL: {login_problem}. The authorize view sends a signed-out user there with "
                "next=<the authorize URL>; on another origin the sign-in cannot hand the session back "
                "to this one, and a next parameter would cross origins.",
                hint="Set LOGIN_URL to an https URL on the ISSUER's origin (such as "
                "'https://<issuer host>/signin/'), or to a path this URLconf serves.",
                id="stapel_auth.E025",
            )
        )

    if not first_session_door_open():
        errors.append(
            checks.Warning(
                "AUTH_OAUTH_SERVER is on but no door of stapel-auth can issue a first, non-guest "
                "session (stapel_auth.urls_v1.FIRST_SESSION_FLAGS: e-mail, phone, password, social "
                "login, SSO, magic link): the authorize view sends a signed-out user to LOGIN_URL, "
                "and consent needs a first-party session. Anonymous, QR, passkey, legacy-token and "
                "login-grant doors cannot start one on their own.",
                hint="Turn on one of FIRST_SESSION_FLAGS, or ignore this warning if the host serves "
                "its own sign-in at LOGIN_URL and issues the first-party session itself.",
                id="stapel_auth.W017",
            )
        )

    for name in CODE_LOGGERS:
        if logging.getLogger(name).getEffectiveLevel() <= logging.DEBUG:
            errors.append(
                checks.Warning(
                    f"The {name!r} logger is at DEBUG: django-oauth-toolkit logs the authorization "
                    "response URL, authorization code included, at that level.",
                    hint=f"Keep the {name!r} logger at INFO or above.",
                    id="stapel_auth.W016",
                )
            )
    return errors


#: Set on the view functions ``get_oauth_server_urls()`` mounts; E021 exempts
#: only those.
FACTORY_MARK = "stapel_auth_oauth_server_factory"

#: django-oauth-toolkit's code: every view defined there serves an OAuth
#: endpoint with DOT's defaults.
_DOT_MODULE = "oauth2_provider"

#: How many callables a wrapper chain is followed through.
_WRAPPER_DEPTH = 8


def _dot_code(obj) -> bool:
    module = getattr(obj, "__module__", "") or ""
    return module == _DOT_MODULE or module.startswith(_DOT_MODULE + ".")


#: The base every protocol view of this package derives from
#: (``views.ServedByPosture``), named so the check imports no view.
_POSTURE_BASE = ("stapel_auth.oauth_server.views", "ServedByPosture")


def _serving_class(cls) -> bool:
    """A class in a protocol view's MRO: DOT's own, or this package's
    ``ServedByPosture``. The package's first-party API (the connected
    applications, ``api.py``) has neither and rides in ``stapel_auth.urls``."""
    return _dot_code(cls) or (cls.__module__, cls.__qualname__) == _POSTURE_BASE


def serves_oauth(callback) -> bool:
    """Whether *callback* is, subclasses or wraps a protocol view of DOT or of
    this package. Follows ``view_class`` (its whole MRO), ``__wrapped__`` and
    the callables held in a function's closure cells."""
    pending, seen = [callback], set()
    while pending and len(seen) < _WRAPPER_DEPTH * 4:
        obj = pending.pop()
        if id(obj) in seen:
            continue
        seen.add(id(obj))
        view_class = getattr(obj, "view_class", None)
        classes = view_class.__mro__ if isinstance(view_class, type) else ()
        if isinstance(obj, type):
            classes += obj.__mro__
        if any(_serving_class(cls) for cls in classes):
            return True
        if view_class is None and not isinstance(obj, type) and _dot_code(obj):
            return True
        wrapped = getattr(obj, "__wrapped__", None)
        if wrapped is not None:
            pending.append(wrapped)
        for cell in getattr(obj, "__closure__", None) or ():
            try:
                content = cell.cell_contents
            except ValueError:  # an empty cell
                continue
            if callable(content):
                pending.append(content)
    return False


def stock_dot_routes() -> list[str]:
    """Routes in ROOT_URLCONF served by a DOT view (or a subclass or wrapper
    of one, or this package's protocol views) that ``get_oauth_server_urls()``
    did not mount."""
    from django.urls import URLPattern, URLResolver, get_resolver

    def walk(patterns, prefix):
        for entry in patterns:
            route = prefix + str(entry.pattern)
            if isinstance(entry, URLResolver):
                yield from walk(entry.url_patterns, route)
            elif isinstance(entry, URLPattern):
                if getattr(entry.callback, FACTORY_MARK, False):
                    continue
                if serves_oauth(entry.callback):
                    yield route

    return list(walk(get_resolver().url_patterns, "/"))


@checks.register("stapel_auth")
def check_stock_dot_urls(app_configs=None, **kwargs):
    if not _gate_on() or find_spec("oauth2_provider") is None:
        return []
    try:
        routes = stock_dot_routes()
    except Exception:  # noqa: BLE001 - Django's own urls check reports a broken URLconf
        return []
    if not routes:
        return []
    return [
        checks.Error(
            "OAuth views are mounted outside get_oauth_server_urls() at "
            + ", ".join(repr(route) for route in routes)
            + ": django-oauth-toolkit's views (or subclasses or wrappers of them) serve its "
            "defaults (plain PKCE, any resource, plaintext tokens), not the posture stapel-auth "
            "verifies.",
            hint="Remove include('oauth2_provider.urls') and any DOT or stapel_auth.oauth_server "
            "protocol view from the URLconf; mount stapel_auth.urls.get_oauth_server_urls() instead.",
            id="stapel_auth.E021",
        )
    ]
