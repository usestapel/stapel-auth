"""Single-module Django settings for stapel-auth's harnesses.

Single source of truth for the ``settings.configure(...)`` block shared by:

  - the pytest suite (``conftest.py``) — mounts auth on its *bare* urlconf
    (``stapel_auth.urls``), the historical test layout; and
  - the contract-emission harness (``_codegen.py`` / ``make contract``) — mounts
    auth on its *canonical* public API prefix (``stapel_auth.codegen_urls`` →
    ``auth/api/``) and enables drf-spectacular, so the emitted ``schema.json`` /
    ``flows.json`` paths are byte-identical to the monolith aggregate's auth slice
    (contract-pipeline.md §2).

Keeping one copy here means the harness and the tests can never drift in their
``INSTALLED_APPS`` / ``MIDDLEWARE`` / mock config — the exact hazard
contract-pipeline.md §3 calls out ("~30 lines that *reference* the already-existing
config, not a second copy of it").
"""
from __future__ import annotations

from importlib.util import find_spec

from stapel_core.testing import test_database


def _has_oauth_server_extra() -> bool:
    return find_spec("oauth2_provider") is not None


def settings_kwargs(
    *,
    root_urlconf: str = "stapel_auth.urls",
    contract: bool = False,
    surface_off: tuple = (),
) -> dict:
    """Return the ``settings.configure(**kwargs)`` for a single-module auth instance.

    ``root_urlconf`` selects the mount: bare (``stapel_auth.urls``) for the test
    suite, canonical-prefix (``stapel_auth.codegen_urls`` → ``auth/api/``) for
    contract emission.

    ``contract=True`` swaps in the *production* ``REST_FRAMEWORK`` (the canonical
    stapel-core config, inlined as plain dotted paths — importing it would trip the
    same chicken-and-egg as spectacular). This matters for byte-identity: the
    monolith emits with ``DEFAULT_SCHEMA_CLASS=PermissionAwareAutoSchema`` and the
    real permission/renderer classes, and DRF caches ``REST_FRAMEWORK`` on first
    access, so it must be right at ``configure()`` time — a post-hoc assignment is
    too late. The test suite keeps its permissive config (``contract=False``).

    ``SPECTACULAR_SETTINGS`` is deliberately *not* set. drf-spectacular builds its
    settings singleton at *import* time (``getattr(settings, 'SPECTACULAR_SETTINGS',
    {})`` at module load), before a ``configure()``-based harness can populate it,
    so a Django-level ``SPECTACULAR_SETTINGS`` is silently ignored and the emitter
    runs on drf **defaults**. That is exactly what the monolith aggregate emits with
    too — its ``SPECTACULAR_SETTINGS`` is ignored the same way (the committed
    ``schema.json`` has ``info.title=""``, no ``bearerAuth`` scheme, no
    ``x-stapel-*`` extensions). The one knob that still must be forced,
    ``SCHEMA_PATH_PREFIX``, is patched on the singleton directly by the harness
    (see ``_codegen._configure``).
    """
    if contract:
        # Mirror stapel_core.django.settings.REST_FRAMEWORK exactly (the config the
        # monolith emits under). Inlined, not imported, to dodge the import-time
        # settings read; kept in lockstep by test_contract.py's identity gate.
        rest_framework = {
            "DEFAULT_AUTHENTICATION_CLASSES": [
                "stapel_core.django.jwt.authentication.JWTCookieAuthentication",
            ],
            "DEFAULT_PERMISSION_CLASSES": [
                "stapel_core.django.api.permissions.IsServiceRequest",
                "stapel_core.django.api.permissions.IsSuperUser",
            ],
            "DEFAULT_RENDERER_CLASSES": [
                "rest_framework.renderers.JSONRenderer",
                "rest_framework.renderers.BrowsableAPIRenderer",
            ],
            "DEFAULT_SCHEMA_CLASS": "stapel_core.django.openapi.schemas.PermissionAwareAutoSchema",
            "EXCEPTION_HANDLER": "stapel_core.django.api.errors.stapel_exception_handler",
        }
    else:
        rest_framework = {
            "DEFAULT_AUTHENTICATION_CLASSES": [
                "stapel_core.django.jwt.authentication.JWTCookieAuthentication",
            ],
            # No IsServiceRequest / IsSuperUser in tests — endpoints handle their own auth
            "DEFAULT_PERMISSION_CLASSES": [],
            "EXCEPTION_HANDLER": "stapel_core.django.api.errors.stapel_exception_handler",
        }
    # SQLite in memory, or the server STAPEL_TEST_DATABASE_URL names.
    # Concurrency cannot be tested on :memory: — every connection gets its
    # own database, so two writers never meet. The SSO first-login race needs
    # the real interleaving and marks itself to skip without a server.
    database = test_database()
    kwargs = dict(
        SECRET_KEY="test-secret-key-32-chars-minimum!!",
        DEBUG=True,
        ALLOWED_HOSTS=["*"],
        INSTALLED_APPS=[
            "django.contrib.admin",
            "django.contrib.auth",
            "django.contrib.contenttypes",
            "django.contrib.sessions",
            "django.contrib.messages",
            "django.contrib.staticfiles",
            "rest_framework",
            "drf_spectacular",
            "stapel_core.django.apps.CommonDjangoConfig",
            "stapel_core.django.users",
            "stapel_core.django.outbox",
            "social_django",
            "stapel_auth",
            "stapel_gdpr",
            # The authorization server's tables, when the `oauth-server` extra
            # is installed. Without it the suite runs as before and the
            # server's tests skip at import.
            *(["oauth2_provider", "stapel_auth.oauth_server"] if _has_oauth_server_extra() else []),
        ],
        MIDDLEWARE=[
            "django.middleware.security.SecurityMiddleware",
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.middleware.common.CommonMiddleware",
            "stapel_core.django.jwt.middleware.CsrfExemptAPIMiddleware",
            "django.middleware.csrf.CsrfViewMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
            "stapel_core.django.jwt.middleware.JWTAuthMiddleware",
            "stapel_core.django.admin.redirect.AdminLoginRedirectMiddleware",
            "stapel_core.django.jwt.middleware.ServiceAPIKeyMiddleware",
            "django.contrib.messages.middleware.MessageMiddleware",
            "django.middleware.clickjacking.XFrameOptionsMiddleware",
        ],
        TEMPLATES=[
            {
                "BACKEND": "django.template.backends.django.DjangoTemplates",
                "DIRS": [],
                "APP_DIRS": True,
                "OPTIONS": {
                    "context_processors": [
                        "django.template.context_processors.debug",
                        "django.template.context_processors.request",
                        "django.contrib.auth.context_processors.auth",
                        "django.contrib.messages.context_processors.messages",
                        "social_django.context_processors.backends",
                        "social_django.context_processors.login_redirect",
                    ],
                },
            }
        ],
        AUTH_USER_MODEL="users.User",
        ROOT_URLCONF=root_urlconf,
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        USE_TZ=True,
        DATABASES={"default": database},
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            }
        },
        # In-memory bus — no Kafka/Redis broker needed
        STAPEL_BUS_BACKEND="stapel_core.bus.backends.memory.MemoryBus",
        # Sync Celery — tasks run inline, broker never contacted
        CELERY_TASK_ALWAYS_EAGER=True,
        CELERY_TASK_EAGER_PROPAGATES=True,
        CELERY_BROKER_URL="memory://localhost//",
        CELERY_RESULT_BACKEND="cache+memory://",
        # Mock OTP — tests use code '0000'
        USE_MOCK_SMS_OTP=True,
        USE_MOCK_EMAIL_OTP=True,
        MOCK_OTP_CODE="0000",
        # QR/magic-link redirects
        FRONTEND_URL="http://localhost:3000",
        BACKEND_URL="http://localhost:8000",
        WORKSPACES_SERVICE_URL="http://localhost:8003",
        # JWT — minimal config for tests
        JWT_SECRET_KEY="test-jwt-secret-key-for-testing-only",
        JWT_ALGORITHM="HS256",
        JWT_AUDIENCE="stapel",
        JWT_ISSUER="stapel-auth",
        JWT_AUTO_REFRESH_ENABLED=True,
        JWT_REFRESH_ALLOWED=True,
        JWT_CREATE_USERS_FROM_TOKEN=False,
        # Social auth backends (OAuth SSO tests)
        AUTHENTICATION_BACKENDS=[
            "social_core.backends.google.GoogleOAuth2",
            "social_core.backends.github.GithubOAuth2",
            "django.contrib.auth.backends.ModelBackend",
        ],
        SOCIAL_AUTH_GOOGLE_OAUTH2_KEY="",
        SOCIAL_AUTH_GOOGLE_OAUTH2_SECRET="",
        SOCIAL_AUTH_GITHUB_KEY="",
        SOCIAL_AUTH_GITHUB_SECRET="",
        # Twilio — empty values, SMS is mocked in tests
        TWILIO_ACCOUNT_SID="",
        TWILIO_AUTH_TOKEN="",
        TWILIO_PHONE_NUMBER="",
        TWILIO_VERIFY_SERVICE_SID="",
        REST_FRAMEWORK=rest_framework,
        # The contract and the suite describe the WHOLE surface: every door and
        # every admin block on. A deployment's own configuration decides what
        # it mounts (stapel_auth.urls consults the flags); the published
        # schema is what the frontend pairs are generated from, and it has to
        # name every operation any deployment may turn on.
        STAPEL_AUTH=_surface(contract, surface_off),
        # Service settings
        URL_PREFIX="auth/",
        SERVICE_NAME="Iron Auth Test",
        KAFKA_BOOTSTRAP_SERVERS="",
        # Skip migrations — create tables directly from models. On SQLite
        # only: `migrate --run-syncdb` builds every unmigrated app in one
        # pass, and SQLite tolerates the deferred foreign keys that produces.
        # A real server does not (users.User -> auth_group is emitted before
        # django.contrib.auth's own migrations have run), and a server is
        # exactly where the concurrency suite runs — so there the schema comes
        # from the migrations, the way a deployment gets it. That also means
        # the constraint under test is the one the migration creates.
        MIGRATION_MODULES=({
            "users": None,
            "authentication": None,
            "gdpr": None,
            "oauth2_provider": None,
            "stapel_auth_oauth_server": None,
        } if "sqlite" in database["ENGINE"] else {}),
    )
    return kwargs


#: Every axis that mounts a route, on. The suite and the contract emitter run
#: against this; tests of the closed-by-default behaviour build their own.
FULL_SURFACE = {
    "AUTH_ANONYMOUS": True,
    "AUTH_EMAIL_LOGIN": True,
    "AUTH_EMAIL_REGISTRATION": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_OAUTH_LOGIN": True,
    "AUTH_OAUTH_REGISTRATION": True,
    "AUTH_SSO_LOGIN": True,
    "AUTH_SSO_REGISTRATION": True,
    "AUTH_QR_LOGIN": True,
    "AUTH_PASSKEY_LOGIN": True,
    "AUTH_MAGIC_LINK_LOGIN": True,
    "AUTH_TOTP": True,
    "AUTH_LOGIN_GRANT": True,
    "AUTH_LEGACY_TOKEN_LOGIN": True,
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_PASSWORD_MANAGEMENT": True,
    "AUTH_SERVICE_API_KEYS": True,
    "AUTH_ADMIN_API": True,
    "AUTH_TOKEN_INTROSPECTION": True,
    "AUTH_OPENID_DISCOVERY": True,
    "AUTH_DELAYED_CONTACT_CHANGE": True,
}


#: Axes on in the contract emission only. The suite keeps them at their
#: product default (off) and its tests turn them on where they test them:
#: the authorization server's posture checks fire on every `check` once its
#: axis is on, and the suite runs checks with the server unconfigured.
CONTRACT_ONLY_SURFACE = {"AUTH_OAUTH_SERVER": True}


def _surface(contract: bool, surface_off) -> dict:
    """``STAPEL_AUTH`` of the instance: the whole surface (plus
    :data:`CONTRACT_ONLY_SURFACE` when emitting the contract), minus the axes
    named in *surface_off* (an emission with an axis off proves what that
    axis adds to the contract and nothing else)."""
    surface = {**FULL_SURFACE, **(CONTRACT_ONLY_SURFACE if contract else {})}
    for axis in surface_off:
        surface[axis] = False
    return surface


#: The axes whose PRODUCT default is closed but which the suite's tests (written
#: before the defaults flipped) read as open. Overlaid on the test process's
#: settings object only; the shipped defaults are ``stapel_auth.conf.DEFAULTS``.
SUITE_OPEN_DEFAULTS = {
    key: True for key in (
        "AUTH_ANONYMOUS", "AUTH_PHONE_LOGIN", "AUTH_PHONE_REGISTRATION",
        "AUTH_OAUTH_LOGIN", "AUTH_OAUTH_REGISTRATION", "AUTH_SSO_LOGIN",
        "AUTH_SSO_REGISTRATION", "AUTH_QR_LOGIN", "AUTH_PASSKEY_LOGIN",
        "AUTH_MAGIC_LINK_LOGIN", "AUTH_SERVICE_API_KEYS", "AUTH_ADMIN_API",
        "AUTH_TOKEN_INTROSPECTION", "AUTH_OPENID_DISCOVERY",
        "AUTH_DELAYED_CONTACT_CHANGE",
    )
}


# The multi-module common path prefix drf-spectacular auto-detects in the monolith
# aggregate. Forced on the drf-spectacular settings singleton by the harness so a
# single-module instance derives the same operationIds (see _codegen._configure and
# the SCHEMA_PATH_PREFIX note above). Uniform across all five pair-backends.
CODEGEN_SCHEMA_PATH_PREFIX = "/"


def enum_name_overrides() -> dict:
    """drf-spectacular ``ENUM_NAME_OVERRIDES`` for this module's contract.

    The password-OTP ``method`` set shares its field name with other enums, so
    drf-spectacular falls back to a collision name (``Method204Enum``) that
    changes with unrelated edits (stapel-schema-lint SCH004). Called after
    ``django.setup()``.
    """
    from stapel_auth.password.serializers import PASSWORD_OTP_METHODS

    return {"PasswordOtpMethodEnum": list(PASSWORD_OTP_METHODS)}
