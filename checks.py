"""System check for mock OTP providers left on in production (tag ``stapel_auth``).

E-level by design: ``USE_MOCK_SMS_OTP``/``USE_MOCK_EMAIL_OTP`` are meant for
local dev only (the shipped ``.env.local`` preset turns them on so a login
tab works without real SMS/email providers wired up — the code is written to
logs instead of actually sent). If either mock flag survives into a
``DEBUG=False`` boot, real users get a channel that looks enabled
(oauth/services.py.AuthCapabilities no longer gates ``enabled`` on the mock
flag — see the email_mock/phone_mock/methods[].mock transparency fields
instead) but whose OTP code never leaves the process: users can't complete
login/registration over that channel, and anyone with log access can
authenticate as anyone. This is exactly the "deployed as downloaded" class of
mistake ``stapel_core.django.prodguard`` exists to catch for secrets/DB
passwords — same failure shape, so it gets the same treatment here rather
than only being caught by the standalone ``deploy/check-env.sh`` text-file
gate (which does not run inside the app process/CI's ``manage.py check``).

The one sanctioned way to keep a mock channel on a real host
---------------------------------------------------------------
A stand can be run as production — public host, real TLS, real data — and not
yet be advertised, and on such a stand a mock channel is a decision. That
decision is the deployment posture's **stage**, not
``SILENCED_SYSTEM_CHECKS``::

    from stapel_core.django.presets import public_space

    _preset = public_space(stage="prototype")
    STAPEL_POSTURE = _preset["STAPEL_POSTURE"]

E001 and E004 then report as W011/W012 — same message, plus the sentence that
says the stage expects it and that flipping to ``stage="live"`` makes it an
error again. Silencing an id erases the finding and records no intent, which
is why it is no longer the documented escape for either check: it silences
the day the stand IS advertised just as thoroughly as the day before.

Since 0.38 the stage is also the DEFAULT (``conf.py:
STAGE_DERIVED_MOCK_KEYS``): under ``prototype`` an unset key resolves to
``True``, so a fleet cannot hold two answers to one deployment-wide question.
The third finding in this family, ``W013``, reports the opposite departure —
a service that pins a mock channel OFF while the stage says prototype.
"""
from __future__ import annotations

from django.core import checks
from stapel_core.django.hosts import LOCAL_HOSTS, looks_public
from stapel_core.django.presets import stage_finding

E001_MOCK_OTP_IN_PRODUCTION = "stapel_auth.E001"
W011_MOCK_OTP_IN_A_PROTOTYPE = "stapel_auth.W011"


@checks.register("stapel_auth")
def check_mock_otp_disabled_in_production(app_configs=None, **kwargs):
    """E001 — USE_MOCK_SMS_OTP/USE_MOCK_EMAIL_OTP must be off when DEBUG=False.

    W011 instead on a posture declaring ``stage="prototype"``: same finding,
    reported as the expected state of an unlaunched stand.
    """
    from django.conf import settings

    if getattr(settings, "DEBUG", False):
        return []

    from .conf import auth_settings

    errors = []
    if auth_settings.USE_MOCK_SMS_OTP:
        errors.append(checks.Error(
            "USE_MOCK_SMS_OTP is enabled with DEBUG=False. Phone OTP codes "
            "are being written to logs instead of sent via SMS — real users "
            "cannot complete phone login/registration, and anyone with log "
            "access can authenticate as anyone.",
            hint="Set STAPEL_AUTH['USE_MOCK_SMS_OTP'] = False (or unset the "
                 "USE_MOCK_SMS_OTP env var) and configure a real SMS "
                 "provider before deploying with DEBUG=False.",
            id=E001_MOCK_OTP_IN_PRODUCTION,
        ))
    if auth_settings.USE_MOCK_EMAIL_OTP:
        errors.append(checks.Error(
            "USE_MOCK_EMAIL_OTP is enabled with DEBUG=False. Email OTP "
            "codes are being written to logs instead of sent via email — "
            "real users cannot complete email login/registration, and "
            "anyone with log access can authenticate as anyone.",
            hint="Set STAPEL_AUTH['USE_MOCK_EMAIL_OTP'] = False (or unset "
                 "the USE_MOCK_EMAIL_OTP env var) and configure a real email "
                 "provider before deploying with DEBUG=False.",
            id=E001_MOCK_OTP_IN_PRODUCTION,
        ))
    return [stage_finding(e, warning_id=W011_MOCK_OTP_IN_A_PROTOTYPE) for e in errors]


W013_MOCK_OTP_REFUSED_IN_A_PROTOTYPE = "stapel_auth.W013"


@checks.register("stapel_auth")
def check_mock_otp_not_declined_in_a_prototype(app_configs=None, **kwargs):
    """W013 — a prototype that switches a mock channel OFF by hand.

    Third member of the W011/W012 family, and the one that reports the
    opposite departure. Since 0.38 the posture stage IS the default: under
    ``stage="prototype"`` an unset ``USE_MOCK_SMS_OTP``/``USE_MOCK_EMAIL_OTP``
    resolves to ``True``, so the fleet cannot disagree with itself about which
    services mock (``conf.py: STAGE_DERIVED_MOCK_KEYS``).

    A service may still pin one off — a prototype with a real SMS provider on
    the phone channel is a legitimate half-configured stand. It is allowed and
    it is reported, for the same reason the other two are: the departure has
    to be written down as a decision rather than inherited from whichever
    settings module someone forgot. The finding names the key, so the reader
    can tell "we wired a real provider" from "this block was copied from a
    service that had one".
    """
    from .conf import STAGE_DERIVED_MOCK_KEYS, auth_settings, prototype_stage_mock_default

    if not prototype_stage_mock_default():
        return []

    return [checks.Warning(
        f"STAPEL_AUTH['{key}'] is pinned False while the declared posture "
        f"stage is prototype, where this module's default is True. The "
        f"channel therefore issues a real code and needs a real provider "
        f"behind it; a service that merely inherited this line from another "
        f"one's settings will silently issue codes nobody receives.",
        hint=f"Drop '{key}' and let the posture decide, or keep it and make "
             f"sure this deployment really has a provider wired for that "
             f"channel.",
        id=W013_MOCK_OTP_REFUSED_IN_A_PROTOTYPE,
    ) for key in sorted(STAGE_DERIVED_MOCK_KEYS)
        if auth_settings.declares(key) and not getattr(auth_settings, key)]


__all__ = [
    "E001_MOCK_OTP_IN_PRODUCTION",
    "W011_MOCK_OTP_IN_A_PROTOTYPE",
    "W013_MOCK_OTP_REFUSED_IN_A_PROTOTYPE",
    "check_mock_otp_disabled_in_production",
    "check_mock_otp_not_declined_in_a_prototype",
]


E002_OTP_LENGTH_OVER_CAP = "stapel_auth.E002"


@checks.register("stapel_auth")
def check_otp_length_within_cap(app_configs=None, **kwargs):
    """E002 — STAPEL_AUTH["OTP_LENGTH"] must fit the storage/wire cap.

    The generated code length is a runtime setting, but the DB columns and
    serializer max_length are pinned to ``otp.constants.OTP_CODE_LENGTH``
    (8) — a longer setting would mint codes the wire silently truncates.
    MOCK_OTP_CODE is validated against the same cap.
    """
    from .conf import auth_settings
    from .otp.constants import OTP_CODE_LENGTH

    errors = []
    length = int(auth_settings.OTP_LENGTH)
    if not (1 <= length <= OTP_CODE_LENGTH):
        errors.append(checks.Error(
            f"STAPEL_AUTH['OTP_LENGTH'] = {length} is outside 1..{OTP_CODE_LENGTH} "
            f"(the storage/wire cap OTP_CODE_LENGTH).",
            hint="Pick a length within the cap; widening the cap is a "
                 "coordinated migration-carrying change in stapel-auth.",
            id=E002_OTP_LENGTH_OVER_CAP,
        ))
    mock = str(auth_settings.MOCK_OTP_CODE or "")
    if mock and len(mock) > OTP_CODE_LENGTH:
        errors.append(checks.Error(
            f"STAPEL_AUTH['MOCK_OTP_CODE'] is {len(mock)} chars — over the "
            f"{OTP_CODE_LENGTH}-char storage/wire cap; verification would "
            "always fail.",
            hint="Use a mock code within the cap (e.g. 4-8 digits).",
            id=E002_OTP_LENGTH_OVER_CAP,
        ))
    return errors


E003_FRONTEND_URL_NOT_SET = "stapel_auth.E003"


@checks.register("stapel_auth")
def check_frontend_url_set_in_production(app_configs=None, **kwargs):
    """E003 — FRONTEND_URL must be set when DEBUG=False.

    Same failure shape as E001, one layer up the stack: this used to be a
    plain ``warnings.warn`` in ``apps.py`` (easy to miss — Python warnings
    routinely never reach a container's visible log stream). Every redirect
    this pair issues off session (SSO callback, magic link, QR
    account-conflict, OTP-challenge continuation, security email/phone
    verification links) falls back to ``auth_settings.FRONTEND_URL or ""``
    with no further validation, so an unset value most often does NOT show
    up as an empty/broken link — a host settings module with its own
    legacy flat ``FRONTEND_URL`` Django setting (the resolution order this
    pair's ``AppSettings`` documents) commonly carries a dev-friendly
    default of its own (e.g. ``http://localhost:3000``) that then leaks
    into every environment sharing that base module, silently sending real
    users' auth redirects to a developer's laptop. A host is expected to
    keep any such default confined to its OWN dev-only settings layer (see
    ``stapel_auth``'s own ``USE_MOCK_*_OTP`` split between prod-safe
    ``base``/dev-friendly ``local`` for the established pattern) so this
    check can actually catch the unset case in prod/staging.
    """
    from django.conf import settings

    if getattr(settings, "DEBUG", False):
        return []

    from .conf import auth_settings

    if auth_settings.FRONTEND_URL:
        return []
    return [checks.Error(
        "FRONTEND_URL is not set with DEBUG=False. Every redirect this pair "
        "issues off session (SSO/magic-link/QR/OTP-challenge/security "
        "verification links) falls back to an empty base and silently "
        "breaks — or, worse, resolves to a host settings module's own "
        "leftover dev default (e.g. http://localhost:3000).",
        hint="Set STAPEL_AUTH['FRONTEND_URL'] (or the FRONTEND_URL env "
             "var) to the real public origin before deploying with "
             "DEBUG=False. Keep any dev-only fallback confined to your "
             "project's own dev settings layer, never the shared base "
             "module prod/staging inherit from.",
        id=E003_FRONTEND_URL_NOT_SET,
    )]


__all__ += [
    "E003_FRONTEND_URL_NOT_SET",
    "check_frontend_url_set_in_production",
]


E004_MOCK_OTP_ON_A_PUBLIC_HOST = "stapel_auth.E004"
W012_MOCK_OTP_ON_A_PROTOTYPE_HOST = "stapel_auth.W012"

# "Is this host reachable from outside?" is one question with one answer, and
# it belongs to whoever else has to ask it: stapel_core.django.hosts. Kept
# under this module's own name, which is what callers import.
_looks_public = looks_public


@checks.register("stapel_auth")
def check_mock_otp_not_on_a_public_host(app_configs=None, **kwargs):
    """E004 — mock OTP on a host that is not obviously local.

    E001 ties the same hazard to ``DEBUG=False``, which is exactly the case
    a real stand escapes: dev settings keep DEBUG on, so a publicly
    reachable deployment kept accepting a fixed code for ANY address —
    "sign in as anyone" — for as long as the value stayed in its env
    template (a client stand, found 2026-07-26, months after real email and
    SMS providers were wired).

    ``ALLOWED_HOSTS=['*']`` counts as public: a deployment that answers on
    any Host header is not somebody's laptop.

    A stand that deliberately runs on a pin code — a demo sandbox, or a
    production deployment nobody has been told about yet — says so in its
    posture: ``public_space(stage="prototype")``, and this comes back as
    W012, a warning naming the stage. The point is that the intent has to be
    written down somewhere, instead of being inherited from whatever DEBUG
    happens to be — and a stage says which day it stops being true, where a
    silenced id says nothing at all.
    """
    from django.conf import settings

    from .conf import auth_settings

    if not (auth_settings.USE_MOCK_SMS_OTP or auth_settings.USE_MOCK_EMAIL_OTP):
        return []

    hosts = list(getattr(settings, "ALLOWED_HOSTS", []) or [])
    public = [h for h in hosts if h == "*" or _looks_public(h)]
    if not public:
        return []

    enabled = [
        name for name, on in (
            ("USE_MOCK_SMS_OTP", auth_settings.USE_MOCK_SMS_OTP),
            ("USE_MOCK_EMAIL_OTP", auth_settings.USE_MOCK_EMAIL_OTP),
        ) if on
    ]
    finding = checks.Error(
        f"{' and '.join(enabled)} enabled while ALLOWED_HOSTS reaches a "
        f"non-local host ({', '.join(public[:3])}). A fixed OTP code is "
        "accepted for ANY address, so anyone who can reach this deployment "
        "can sign in as anyone.",
        hint="Turn mock OTP off for anything reachable beyond a developer "
             "machine (unset USE_MOCK_*_OTP / MOCK_OTP_CODE) and use the "
             "real email/SMS providers. Keep it to settings layers whose "
             "ALLOWED_HOSTS is local — DEBUG alone does not decide this. A "
             "production stand that is deliberately not launched yet "
             "declares stage=\"prototype\" on its posture instead.",
        id=E004_MOCK_OTP_ON_A_PUBLIC_HOST,
    )
    return [stage_finding(finding, warning_id=W012_MOCK_OTP_ON_A_PROTOTYPE_HOST)]


__all__ += [
    "E004_MOCK_OTP_ON_A_PUBLIC_HOST",
    "LOCAL_HOSTS",
    "W012_MOCK_OTP_ON_A_PROTOTYPE_HOST",
    "check_mock_otp_not_on_a_public_host",
]


W005_PROXY_TRUST_UNDECLARED = "stapel_auth.W005"
W006_APPENDING_PROXY_HEADER_TRUSTED = "stapel_auth.W006"

#: Settings whose presence means "this process is served through a proxy".
#: A deployment that already tells Django to believe the edge about the
#: scheme/host/port is, by its own statement, behind one.
_BEHIND_A_PROXY_SETTINGS = (
    "SECURE_PROXY_SSL_HEADER",
    "USE_X_FORWARDED_HOST",
    "USE_X_FORWARDED_PORT",
)

#: META keys of headers a proxy conventionally *appends* to rather than
#: overwrites (nginx ``$proxy_add_x_forwarded_for``, most cloud LBs). The
#: first element of an appended header is whatever the client sent.
_APPENDING_HEADERS = ("HTTP_X_FORWARDED_FOR",)


def _proxy_declarations(settings) -> list:
    """Which of _BEHIND_A_PROXY_SETTINGS this deployment has set."""
    declared = []
    for name in _BEHIND_A_PROXY_SETTINGS:
        if getattr(settings, name, None):
            declared.append(name)
    return declared


@checks.register("stapel_auth")
def check_proxy_trust_declared(app_configs=None, **kwargs):
    """W005 — behind a proxy with no declared client-IP header.

    Everything this module rate-limits, locks out or writes to an audit row
    is keyed by the caller's IP: the anonymous-mint budget
    (``ANONYMOUS_RATE_LIMIT_PER_HOUR``), the progressive OTP lockout, the
    ``LoginAttempt``/``AuthAuditLog``/``UserSession`` rows the security
    screen shows the user. That IP now comes from one place —
    ``stapel_core.security.client_ip`` — which trusts ``REMOTE_ADDR`` and
    nothing else until the deployment names a header.

    Behind a proxy with nothing named, ``REMOTE_ADDR`` is the proxy: every
    caller shares one budget, one lockout counter, and one address in the
    audit trail. That is the *safe* wrong answer (it over-restricts and
    never lies in the attacker's favour), but it is still wrong, and it is
    invisible — hence a check rather than silence. The unsafe wrong answer
    is what this pair used to do: read ``X-Forwarded-For`` by hand and
    believe its first element (audit F6).

    Only fires when the deployment has already declared, through a stock
    Django setting, that it sits behind a proxy — there is no reliable way
    to detect one otherwise, and guessing would make this noise.
    """
    from django.conf import settings

    declared = _proxy_declarations(settings)
    if not declared:
        return []

    from stapel_core.security import trusted_proxy_header

    if trusted_proxy_header():
        return []

    return [checks.Warning(
        f"This deployment declares it is behind a proxy ({', '.join(declared)}) "
        "but STAPEL_SECURITY['TRUSTED_PROXY_HEADER'] is unset, so every "
        "request's client IP resolves to the proxy's own address. Rate "
        "limits, lockouts and audit/session IPs are all keyed on that value: "
        "they now collapse onto a single shared bucket.",
        hint="Have the edge proxy OVERWRITE a client-IP header on every "
             "request (nginx: proxy_set_header X-Real-IP $remote_addr) and "
             "point STAPEL_SECURITY['TRUSTED_PROXY_HEADER'] at its META key "
             "(e.g. 'HTTP_X_REAL_IP'). Never point it at a header the edge "
             "only appends to — see stapel_auth.W006. If the proxy settings "
             "are inherited but this process is reached directly, silence "
             "this with SILENCED_SYSTEM_CHECKS.",
        id=W005_PROXY_TRUST_UNDECLARED,
    )]


@checks.register("stapel_auth")
def check_trusted_proxy_header_is_overwritten(app_configs=None, **kwargs):
    """W006 — the trusted client-IP header is one proxies usually append to.

    ``stapel_core.security.client_ip`` takes the FIRST element of the
    trusted header, which is correct only if the edge *replaces* the header
    on every request. The common nginx recipe
    ``proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`` appends
    instead, so the first element is the client's own text — and trusting it
    hands every attacker a fresh rate-limit budget, a clean lockout counter
    and a forged audit IP by rotating one header. That is the production
    defect this pair shipped as a hand-rolled read (audit F6); pointing the
    setting at ``X-Forwarded-For`` behind an appending proxy reintroduces it
    verbatim, one layer down.

    The library cannot see the proxy config, so this is a warning with a
    written-down escape: a deployment whose edge really does overwrite
    ``X-Forwarded-For`` silences it and thereby records that it checked.
    """
    from stapel_core.security import trusted_proxy_header

    header = trusted_proxy_header()
    if not header or str(header).upper() not in _APPENDING_HEADERS:
        return []

    return [checks.Warning(
        f"STAPEL_SECURITY['TRUSTED_PROXY_HEADER'] = {header!r}. The first "
        "element of this header is trusted as the client IP, but proxies "
        "conventionally APPEND to X-Forwarded-For (nginx "
        "$proxy_add_x_forwarded_for) rather than replace it — in which case "
        "that element is client-supplied and every IP-keyed rate limit, "
        "lockout and audit row is forgeable by rotating the header.",
        hint="Prefer a header the edge overwrites unconditionally (nginx: "
             "proxy_set_header X-Real-IP $remote_addr, then "
             "TRUSTED_PROXY_HEADER='HTTP_X_REAL_IP'). If your edge really "
             "does `proxy_set_header X-Forwarded-For $remote_addr` — "
             "overwrite, not append — and no other hop can prepend to it, "
             "record that by silencing stapel_auth.W006.",
        id=W006_APPENDING_PROXY_HEADER_TRUSTED,
    )]


__all__ += [
    "W005_PROXY_TRUST_UNDECLARED",
    "W006_APPENDING_PROXY_HEADER_TRUSTED",
    "check_proxy_trust_declared",
    "check_trusted_proxy_header_is_overwritten",
]


W007_OAUTH_AUDIENCES_NOT_DECLARED = "stapel_auth.W007"
E008_OAUTH_NOTHING_TO_PIN = "stapel_auth.E008"
W009_OAUTH_PROVIDER_CANNOT_VERIFY = "stapel_auth.W009"
W010_OAUTH_AUDIENCES_NOT_HONOURED = "stapel_auth.W010"

_TOKEN_BODY_DOC = (
    "`POST /oauth/login/` accepts an access token straight from the request "
    "body. A token is a bearer credential for the OAuth client it was minted "
    "for, so one minted for somebody else's app against a user's provider "
    "account would otherwise resolve to that user here."
)


def _configured_oauth_providers():
    """Registered providers this deployment has actually set up."""
    from stapel_core.oauth import get_all_providers

    from .conf import auth_settings

    configured = set(auth_settings.OAUTH_PROVIDERS or {})
    declared = set(auth_settings.OAUTH_ACCEPTED_AUDIENCES or {})
    return [p for p in get_all_providers() if p.id in configured or p.id in declared]


@checks.register("stapel_auth")
def check_oauth_audience_pinning(app_configs=None, **kwargs):
    """W007 / E008 / W009 / W010 — is the token-body login door pinned?

    Only fires while ``AUTH_OAUTH_LOGIN`` is on, because that flag is what
    mounts the door. The authorization-code flow is never at issue: its
    token comes from this deployment's own ``client_secret`` exchange.

    * **W009** — the provider has no way to prove which client minted a
      token (Zoom publishes no introspection endpoint at all; Apple,
      Twitter, Yandex, VK and Sber have no profile call either). The
      token-body endpoint refuses it. Redirect login still works.
    * **E008** — the provider CAN verify, but nothing is configured to
      compare against, so every token is refused. This is an outage, not a
      hardening: say what the audiences are.
    * **W007** — audiences were inherited from the provider's own
      ``client_id`` rather than declared. Correct for a single-client
      deployment; silently wrong the moment a second client exists, which
      for Google is any native app (it issues separate Web / iOS / Android
      client IDs, and a native token carries the native ``aud``).
    * **W010** — audiences are declared that this provider cannot check.
      GitHub's endpoint authenticates AS the app whose secret we hold, so it
      answers only "is this token mine"; extra client IDs would need their
      own secrets and are refused rather than silently honoured.
    """
    from .conf import auth_settings

    if not auth_settings.AUTH_OAUTH_LOGIN:
        return []

    from .oauth_providers import accepted_audiences, audiences_are_declared

    issues = []
    for provider in _configured_oauth_providers():
        pid = provider.id
        if not getattr(provider, "verifies_audience", False):
            issues.append(checks.Warning(
                f"OAuth provider {pid!r} cannot prove which client an access "
                f"token was minted for, so POST /oauth/login/ refuses it. "
                f"{_TOKEN_BODY_DOC} The authorization-code flow "
                f"(/oauth/{pid}/authorize/ -> /callback/) is unaffected and "
                f"remains the supported way to sign in with {pid}.",
                hint="Move this provider's sign-in to the redirect flow, or "
                     "drop it from OAUTH_PROVIDERS if unused. Silence with "
                     "SILENCED_SYSTEM_CHECKS once the frontend no longer "
                     "posts tokens for it.",
                id=W009_OAUTH_PROVIDER_CANNOT_VERIFY,
            ))
            continue

        audiences = accepted_audiences(pid)
        if not audiences:
            issues.append(checks.Error(
                f"OAuth provider {pid!r} has no accepted audiences and no "
                f"client_id to fall back on, so POST /oauth/login/ refuses "
                f"every token for it.",
                hint=f"Set STAPEL_AUTH['OAUTH_ACCEPTED_AUDIENCES']['{pid}'] "
                     f"to the OAuth client IDs your apps sign in with (a "
                     f"list — one per platform where the provider issues "
                     f"several), or give the provider a client_id in "
                     f"OAUTH_PROVIDERS.",
                id=E008_OAUTH_NOTHING_TO_PIN,
            ))
            continue

        if not audiences_are_declared(pid):
            issues.append(checks.Warning(
                f"OAuth provider {pid!r} accepts exactly one audience — its "
                f"own client_id — because OAUTH_ACCEPTED_AUDIENCES does not "
                f"name it. {_TOKEN_BODY_DOC} That is right for a "
                f"single-client deployment and wrong the moment a second "
                f"client exists: Google, for one, issues a SEPARATE client "
                f"ID per platform, so a native app's token carries a "
                f"different audience and would be refused.",
                hint=f"Declare it explicitly: "
                     f"STAPEL_AUTH['OAUTH_ACCEPTED_AUDIENCES'] = "
                     f"{{'{pid}': ['<web client id>', '<ios client id>', "
                     f"...]}}. List every client your own apps use, and "
                     f"nothing else.",
                id=W007_OAUTH_AUDIENCES_NOT_DECLARED,
            ))

        if getattr(provider, "verifies_only_own_client", False):
            config = (auth_settings.OAUTH_PROVIDERS or {}).get(pid)
            own = str(getattr(config, "client_id", "") or "")
            unhonoured = [a for a in audiences if a != own]
            if unhonoured:
                issues.append(checks.Warning(
                    f"OAuth provider {pid!r} can only verify tokens minted "
                    f"for its OWN client ({own!r}) — its check authenticates "
                    f"as that app. The other declared audiences "
                    f"({', '.join(repr(a) for a in unhonoured)}) cannot be "
                    f"checked without their own client secrets, so tokens "
                    f"carrying them are REFUSED, not accepted.",
                    hint="Remove the audiences this provider cannot verify, "
                         "or register those apps as separate providers with "
                         "their own credentials.",
                    id=W010_OAUTH_AUDIENCES_NOT_HONOURED,
                ))
    return issues


__all__ += [
    "E008_OAUTH_NOTHING_TO_PIN",
    "W007_OAUTH_AUDIENCES_NOT_DECLARED",
    "W009_OAUTH_PROVIDER_CANNOT_VERIFY",
    "W010_OAUTH_AUDIENCES_NOT_HONOURED",
    "check_oauth_audience_pinning",
]


W014_NO_TASK_RUNNER = "stapel_auth.W014"


@checks.register("stapel_auth")
def check_task_runner(app_configs=None, **kwargs):
    """W014 — celery is not installed, so nothing here runs in the background.

    Celery is an optional extra. Without it a sign-in still works: the login
    alert (new device / unfamiliar network) is evaluated inside the request
    instead of on a worker. What does NOT happen on its own is the delayed
    authenticator change — its notifications and the change itself are the
    three ``tasks.BEAT_SCHEDULE`` entries, which then have to be called by
    some other scheduler (they are plain functions).
    """
    from stapel_auth.tasks import CELERY_AVAILABLE

    if CELERY_AVAILABLE:
        return []
    return [checks.Warning(
        "celery is not installed: login alerts are evaluated synchronously "
        "inside the sign-in request, and the delayed authenticator-change "
        "tasks (stapel_auth.tasks.BEAT_SCHEDULE) run only if another "
        "scheduler calls them.",
        hint="pip install 'stapel-auth[celery]' and run a worker plus beat "
             "with BEAT_SCHEDULE merged in; or schedule the three functions "
             "named there yourself and silence stapel_auth.W014.",
        id=W014_NO_TASK_RUNNER,
    )]


__all__ += ["W014_NO_TASK_RUNNER", "check_task_runner"]


W015_REGISTRATION_WITHOUT_LOGIN = "stapel_auth.W015"


@checks.register("stapel_auth")
def check_registration_without_login(app_configs=None, **kwargs):
    """W015 — a channel registers new accounts while its login axis is off.

    A sign-in channel is open while its ``AUTH_<M>_LOGIN`` OR its
    ``AUTH_<M>_REGISTRATION`` is on (the URL gates and the per-request checks
    share that rule), and a new account additionally needs the registration
    axis. So "login off, registration on" is not "this channel is off": the
    door stays open, a stranger registers through it, and an existing account
    signs in through it too — while ``GET /capabilities/`` reports
    ``login.<m> = false`` next to ``registration.<m> = true``. Usually the
    login axis was switched off to remove the channel and the registration
    axis (default on) was left behind.
    """
    from stapel_auth.conf import auth_settings
    from stapel_auth.registration import REGISTRATION_METHODS

    issues = []
    for method in REGISTRATION_METHODS:
        login = getattr(auth_settings, f"AUTH_{method.upper()}_LOGIN", None)
        registration = getattr(auth_settings, f"AUTH_{method.upper()}_REGISTRATION", None)
        if login is False and registration:
            issues.append(checks.Warning(
                f"AUTH_{method.upper()}_LOGIN is off but "
                f"AUTH_{method.upper()}_REGISTRATION is on: the {method} channel "
                "stays open — new accounts register through it and existing "
                "ones still sign in through it — while capabilities report "
                f"login.{method}=false, registration.{method}=true.",
                hint=f"To remove the channel set AUTH_{method.upper()}_REGISTRATION "
                     "to False as well. If registration-only is intended, "
                     "silence stapel_auth.W015.",
                id=W015_REGISTRATION_WITHOUT_LOGIN,
            ))
    return issues


__all__ += ["W015_REGISTRATION_WITHOUT_LOGIN", "check_registration_without_login"]


E033_LOCKOUT_SETTINGS_INVALID = "stapel_auth.E033"


def _positive_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


@checks.register("stapel_auth")
def check_lockout_settings(app_configs=None, **kwargs):
    """E033 — ``LOCKOUT_THRESHOLDS`` / ``LOCKOUT_WINDOW`` must be well formed.

    Thresholds are ``(failures, lock_seconds)`` pairs of positive ints with
    strictly ascending failure counts; an empty sequence disables the
    lockout. The window is a positive int of seconds.
    """
    from stapel_auth.conf import auth_settings

    errors = []
    tiers = auth_settings.LOCKOUT_THRESHOLDS
    problem = None
    if not isinstance(tiers, (list, tuple)):
        problem = (
            f"is a {type(tiers).__name__}, not a list or tuple of "
            "(failures, lock_seconds) pairs"
        )
    else:
        previous = 0
        for tier in tiers:
            if (
                not isinstance(tier, (list, tuple))
                or len(tier) != 2
                or not all(_positive_int(v) for v in tier)
            ):
                problem = f"has {tier!r}, not a pair of positive ints"
                break
            if tier[0] <= previous:
                problem = (
                    f"failure counts must strictly ascend; {tier[0]} follows {previous}"
                )
                break
            previous = tier[0]
    if problem:
        errors.append(checks.Error(
            f"STAPEL_AUTH['LOCKOUT_THRESHOLDS'] {problem}.",
            hint="Example: ((5, 900), (10, 3600), (20, 86400)). Use () to "
                 "disable the cross-code lockout.",
            id=E033_LOCKOUT_SETTINGS_INVALID,
        ))
    window = auth_settings.LOCKOUT_WINDOW
    if not _positive_int(window):
        errors.append(checks.Error(
            f"STAPEL_AUTH['LOCKOUT_WINDOW'] = {window!r} is not a positive int "
            "of seconds.",
            hint="The default is 3600 (one hour).",
            id=E033_LOCKOUT_SETTINGS_INVALID,
        ))
    return errors


__all__ += ["E033_LOCKOUT_SETTINGS_INVALID", "check_lockout_settings"]


W018_PASSWORD_DOORS_WITHOUT_LOCKOUT = "stapel_auth.W018"


@checks.register("stapel_auth")
def check_password_doors_have_a_lockout(app_configs=None, **kwargs):
    """W018 — a password door is open while ``LOCKOUT_THRESHOLDS`` is empty.

    The lockout is the only throttle ``/password/login/`` and the legacy
    ``/token/`` have: no per-code budget, no send limit. With the tiers
    emptied, each of them is an unlimited password-guessing oracle.
    """
    from stapel_auth.conf import auth_settings

    if auth_settings.LOCKOUT_THRESHOLDS:
        return []
    doors = [
        key for key in ("AUTH_PASSWORD_LOGIN", "AUTH_LEGACY_TOKEN_LOGIN")
        if getattr(auth_settings, key, False)
    ]
    if not doors:
        return []
    return [checks.Warning(
        "STAPEL_AUTH['LOCKOUT_THRESHOLDS'] is empty while "
        f"{' and '.join(doors)} {'is' if len(doors) == 1 else 'are'} on: "
        "nothing limits password guessing on those doors.",
        hint="Restore lockout tiers (the default is ((5, 900), (10, 3600), "
             "(20, 86400))) or turn the password doors off. If another layer "
             "throttles them, silence stapel_auth.W018.",
        id=W018_PASSWORD_DOORS_WITHOUT_LOCKOUT,
    )]


__all__ += ["W018_PASSWORD_DOORS_WITHOUT_LOCKOUT", "check_password_doors_have_a_lockout"]


W019_REQUIRED_TASKS_NOT_SCHEDULED = "stapel_auth.W019"

#: The stock beat schedulers, which read the schedule from the settings.
_SETTINGS_SCHEDULERS = frozenset({
    "celery.beat:PersistentScheduler", "celery.beat.PersistentScheduler",
    "celery.beat:Scheduler", "celery.beat.Scheduler",
})


def _scheduled_task_names():
    """Task names in the settings schedule and in the celery app's own one, or
    ``None`` when the schedule is kept somewhere the settings do not show."""
    from django.apps import apps
    from django.conf import settings

    scheduler = getattr(settings, "CELERY_BEAT_SCHEDULER", None)
    if apps.is_installed("django_celery_beat") or (
        scheduler and str(scheduler) not in _SETTINGS_SCHEDULERS
    ):
        return None
    schedules = [getattr(settings, "CELERY_BEAT_SCHEDULE", None) or {}]
    try:
        # A host may merge BEAT_SCHEDULE into ``app.conf.beat_schedule``.
        from celery import current_app

        app_scheduler = current_app.conf.beat_scheduler
        if app_scheduler and str(app_scheduler) not in _SETTINGS_SCHEDULERS:
            return None
        schedules.append(current_app.conf.beat_schedule or {})
    except Exception:  # noqa: BLE001 - an app that cannot load its config is not this check's subject
        pass
    return {
        entry.get("task")
        for schedule in schedules
        for entry in schedule.values()
        if isinstance(entry, dict)
    }


@checks.register("stapel_auth")
def check_required_tasks_are_scheduled(app_configs=None, **kwargs):
    """W019 — a sign-in door is open and the periodic clean-up is not scheduled.

    Without ``cleanup_expired_requests`` a pending change request never ends,
    and without ``sweep_expired_sessions`` nobody is told that a session
    expired. Matched by task name, whatever key the host gave the entry.
    Silent when the schedule is not in the settings (django-celery-beat or
    another scheduler), and without celery (W014 speaks then).
    """
    from stapel_core.django.surface import flags_on

    from stapel_auth.conf import auth_settings
    from stapel_auth.tasks import BEAT_SCHEDULE, CELERY_AVAILABLE, REQUIRED_BEAT_ENTRIES
    from stapel_auth.urls_v1 import ANY_SIGN_IN_FLAGS

    if not CELERY_AVAILABLE or not flags_on(auth_settings, ANY_SIGN_IN_FLAGS):
        return []
    scheduled = _scheduled_task_names()
    if scheduled is None:
        return []
    missing = [
        key for key in REQUIRED_BEAT_ENTRIES
        if BEAT_SCHEDULE[key]["task"] not in scheduled
    ]
    if not missing:
        return []
    tasks = ", ".join(BEAT_SCHEDULE[key]["task"] for key in missing)
    return [checks.Warning(
        f"Not in the celery beat schedule: {tasks}. Expired sessions and "
        "abandoned change requests are not cleaned up.",
        hint="Add to CELERY_BEAT_SCHEDULE exactly: " + ", ".join(
            f"{key!r}: stapel_auth.BEAT_SCHEDULE[{key!r}]" for key in missing
        ) + ". If beat runs from another settings module, silence "
            "stapel_auth.W019 here.",
        id=W019_REQUIRED_TASKS_NOT_SCHEDULED,
    )]


__all__ += ["W019_REQUIRED_TASKS_NOT_SCHEDULED", "check_required_tasks_are_scheduled"]


W020_REFRESH_COOKIE_MISSES_CONTACT_PROOF = "stapel_auth.W020"

#: Route names of the contact request and verify routes.
_CONTACT_PROOF_ROUTES = ("email_request", "email_verify", "phone_request", "phone_verify")


def _cookie_path_covers(cookie_path: str, path: str) -> bool:
    """RFC 6265 path-match: whether a browser sends the cookie to *path*."""
    return path == cookie_path or path.startswith(cookie_path.rstrip("/") + "/")


@checks.register("stapel_auth")
def check_refresh_cookie_reaches_the_contact_proof_routes(app_configs=None, **kwargs):
    """W020 — ``JWT_REFRESH_COOKIE_PATH`` leaves out a contact proof route.

    Those routes read the refresh cookie to tell a lapsed session from a
    signed-out caller. Routes whose door is closed are not mounted and not
    looked at.
    """
    from django.urls import NoReverseMatch, reverse
    from stapel_core.django.jwt.utils import jwt_refresh_cookie_path

    cookie_path = jwt_refresh_cookie_path()
    if cookie_path == "/":
        return []
    missed = []
    for name in _CONTACT_PROOF_ROUTES:
        try:
            path = reverse(name)
        except NoReverseMatch:
            continue
        if not _cookie_path_covers(cookie_path, path):
            missed.append(path)
    if not missed:
        return []
    return [checks.Warning(
        "The refresh cookie is not sent to the contact proof routes; the "
        "default protection for a lapsed session does not apply there, "
        "clients must send for_current_account=true. "
        f"JWT_REFRESH_COOKIE_PATH is {cookie_path!r}, outside it: {', '.join(missed)}.",
        hint="Widen JWT_REFRESH_COOKIE_PATH to a common prefix of these "
             "routes, or, once every settings screen sends "
             "for_current_account=true, silence stapel_auth.W020. Routes under "
             "a URL namespace, or behind a proxy that rewrites the path prefix, "
             "are not seen by this check.",
        id=W020_REFRESH_COOKIE_MISSES_CONTACT_PROOF,
    )]


__all__ += [
    "W020_REFRESH_COOKIE_MISSES_CONTACT_PROOF",
    "check_refresh_cookie_reaches_the_contact_proof_routes",
]


E034_OWNER_WRITES_TOKEN_CLAIMS = "stapel_auth.E034"


@checks.register("stapel_auth")
def check_the_owner_does_not_mirror_accounts(app_configs=None, **kwargs):
    """E034 — the service that owns the accounts is set to mirror them.

    With the setting on, stapel-core writes the claims of every token to the
    user row, and ``accounts.keep_stored_identity`` stands aside. Silent in a
    service that installs ``stapel_auth.projection`` alone.
    """
    from django.apps import apps
    from stapel_core.gdpr.identity import mirrors_identities

    if not apps.is_installed("stapel_auth") or not mirrors_identities():
        return []
    return [checks.Error(
        "This service owns its accounts and must not create or update them "
        "from token claims; set JWT_CREATE_USERS_FROM_TOKEN to False.",
        hint="With True a token issued earlier writes its older contacts and "
             "staff flags over the stored account. True is for a service that "
             "keeps a copy of another service's accounts: such a service "
             "installs stapel_auth.projection, not stapel_auth.",
        id=E034_OWNER_WRITES_TOKEN_CLAIMS,
    )]


__all__ += ["E034_OWNER_WRITES_TOKEN_CLAIMS", "check_the_owner_does_not_mirror_accounts"]


E035_GDPR_CANNOT_ERASE_CONTACTS = "stapel_auth.E035"
W021_GDPR_VERSION_UNREADABLE = "stapel_auth.W021"

#: The first stapel-gdpr whose identity erasure saves the whole row.
_GDPR_ERASES_WHOLE_ROW = (0, 8, 1)


@checks.register("stapel_auth")
def check_gdpr_can_erase_contacts(app_configs=None, **kwargs):
    """E035 — an account closure would leave the e-mail and the phone behind.

    stapel-gdpr before 0.8.1 anonymizes the user with ``save(update_fields=...)``
    that names the contacts without their verified flags, and
    ``accounts.keep_stored_identity`` keeps the stored contact on such a save.
    The closure then stays ``deleting`` with an error in the log. An Error, not
    a Warning: every closure fails, and the cause is an installed version or a
    setting, which is fixed before the start without touching data. Silent with
    any other ``PRIMARY_IDENTITY_ERASURE``, whose way of saving is not known here.

    W021 instead when the installed version cannot be read (no package metadata,
    ``unknown``, a branch name): this check then cannot judge.
    """
    from django.apps import apps
    from stapel_core.conf import AppSettings

    if not apps.is_installed("stapel_auth") or not apps.is_installed("stapel_gdpr"):
        return []
    installed = _installed_version("stapel-gdpr")
    release = _release(installed)
    if release is not None and release >= _GDPR_ERASES_WHOLE_ROW:
        return []
    # Read as stapel-gdpr reads it, without importing that package.
    configured = AppSettings("STAPEL_GDPR", defaults={"PRIMARY_IDENTITY_ERASURE": "anonymize"})
    if (configured.PRIMARY_IDENTITY_ERASURE or "anonymize") != "anonymize":
        return []
    if release is None:
        return [checks.Warning(
            f"The version of the installed stapel-gdpr cannot be read ({installed!r}). "
            "Before 0.8.1 it cannot erase the e-mail and phone of an account beside "
            "this stapel-auth, and an account closure does not complete.",
            hint="Make sure that it is 0.8.1 or later, and install it as a package "
                 "with a version; or silence stapel_auth.W021.",
            id=W021_GDPR_VERSION_UNREADABLE,
        )]
    return [checks.Error(
        f"stapel-gdpr {installed} cannot erase the e-mail and phone of an "
        "account beside this stapel-auth: an account closure does not complete.",
        hint="Use stapel-gdpr>=0.8.1. Where that is not possible yet, set "
             'STAPEL_GDPR["PRIMARY_IDENTITY_ERASURE"] to '
             '"stapel_core.gdpr.identity.anonymize_identity", or to "delete" if '
             "nothing references the user row.",
        id=E035_GDPR_CANNOT_ERASE_CONTACTS,
    )]


def _installed_version(name: str) -> str | None:
    from importlib.metadata import version

    try:
        return version(name)
    except Exception:  # no metadata, or damaged metadata: KeyError, TypeError, ...
        return None


def _release(text) -> tuple | None:
    """``"0.8.1rc1"`` -> ``(0, 8, 1)``; None for what names no release, the
    ``0.0.0`` and ``0+unknown`` of a build without a tag included."""
    import re

    found = isinstance(text, str) and re.match(
        r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?=$|[.+-]|a\d|b\d|rc\d)", text.strip()
    )
    if not found:
        return None
    release = tuple(int(part or 0) for part in found.groups())
    return release if release[:2] != (0, 0) else None


__all__ += [
    "E035_GDPR_CANNOT_ERASE_CONTACTS", "W021_GDPR_VERSION_UNREADABLE", "check_gdpr_can_erase_contacts",
]


# The authorization server's checks (E009-E015) live with it; this import
# registers them. It does not import django-oauth-toolkit.
from stapel_auth.oauth_server import checks as _oauth_server_checks  # noqa: E402,F401
