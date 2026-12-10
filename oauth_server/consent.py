"""The consent step: what the page shows, how it is bound, how it is served.

No django-oauth-toolkit import; the authorize view (``views.py``) drives it.

- **Transaction** (:class:`~.models.AuthorizationTransaction`): the GET stores
  the validated request (redirect URI, state, PKCE challenge, scopes,
  resources) bound to the user and to a random value in the browser's
  session, for :data:`TRANSACTION_SECONDS`. The page carries only an opaque
  id and the CSRF token; the POST loads the row, checks the binding and the
  expiry and deletes it before acting (:func:`consume_transaction`), so an id
  answers once and posted parameters cannot change what is issued.
- **Display**: the verified identity (the client_id URL's host for a
  metadata-document client, an operator-vouched name for a registered one,
  the host the answer is sent to) is rendered from code
  (:func:`identity_block`, :func:`decision_block`) and must appear in the
  page exactly once; a host template that drops it is refused at render
  time (textual presence only: CSS of the host's own can still hide it). A
  client's self-declared name is cleaned (:func:`display_name`) and
  labelled as unverified.
- **Headers** (:func:`secure`): CSP with ``default-src 'none'``, a nonce'd
  inline stylesheet, ``form-action 'self'``, ``frame-ancestors 'none'``; and
  ``X-Frame-Options``, ``Referrer-Policy``, ``Cache-Control``,
  ``X-Content-Type-Options``. No client origin is ever named: the answer to
  the consent POST is a page (:func:`continue_page`), not a redirect, because
  Chromium applies ``form-action`` to every redirect that follows a form
  submission, the client callback's own onward redirects included.
- **Texts**: English literals in :data:`TEXTS` are the canon; catalogs
  ``translations/oauth_consent.<lang>.json`` (stapel-core's i18n catalogs,
  merged over INSTALLED_APPS, later wins) translate or override them.
- **Recent sign-in** (:func:`authenticated_at`): ``UserSession.authenticated_at``
  of the stapel-auth session the request's first-party token belongs to.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.http import HttpResponse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.html import escape, format_html, format_html_join
from django.utils.module_loading import import_string
from django.utils.safestring import SafeString, mark_safe

from .models import AuthorizationTransaction

#: A consent page answers for at most this long (seconds).
TRANSACTION_SECONDS = 600
#: Pending pages per user. At the cap a new page replaces the oldest one only
#: if that one is older than TRANSACTION_EVICT_AFTER_SECONDS; otherwise the
#: new request is refused, so a flood cannot push out the page the user is
#: reading.
TRANSACTIONS_PER_USER = 20
TRANSACTION_EVICT_AFTER_SECONDS = 30
#: The posted field holding the transaction id.
TRANSACTION_FIELD = "transaction"
#: The posted field naming the decision, and its two values.
ACTION_FIELD = "action"
ALLOW, DENY = "allow", "deny"
#: Session key of the browser's binding value.
SESSION_BINDING_KEY = "stapel_auth_oauth_consent_binding"
#: Query parameter carrying "a sign-in was asked for at T" across the login
#: round trip: signed, bound to the request's client, redirect URI and state,
#: :data:`LOGIN_MARK_SECONDS` at most.
LOGIN_MARK_PARAM = "stapel_login_after"
LOGIN_MARK_SALT = "stapel_auth.oauth_server.login_after"
LOGIN_MARK_SECONDS = 300
#: Longest self-declared client name shown, in characters.
NAME_LIMIT = 64
#: Stems of the words the page uses for "verified", per shipped catalog
#: language: a self-declared name containing one loses that word
#: (``tests/test_oauth_server_consent_hardening.py`` derives the words from
#: every shipped catalog).
VERIFIED_STEMS = {"en": ("verif",), "ru": ("провер", "подтвержд")}
_VERIFIED_WORD = re.compile(
    r"\w*(?:" + "|".join(re.escape(stem) for stems in VERIFIED_STEMS.values() for stem in stems) + r")\w*",
    re.IGNORECASE,
)
_EMPTY_BRACKETS = re.compile(r"[(\[{]\s*[)\]}]")
#: A URL scheme marker ("https://"): dropped with its scheme.
_SCHEME = re.compile(r"[^\W_][\w+.-]*://|://")
#: What browsers and IDNA read as a label separator: "." and the
#: ideographic full stops U+3002 and U+FF61. The NFKC step turns U+FF61
#: into U+3002 (and U+FF0E FULLWIDTH FULL STOP into "."), so only "." and
#: U+3002 reach the patterns; U+FF61 is listed for completeness.
_DOTS = ".\u3002\uff61"
#: A dot between a letter or digit and two or more letters: a host or a
#: "www." prefix. Replaced by :data:`_SAFE_DOT`. Version numbers ("2.0",
#: "1.2.3") stay.
_LINK_DOT = re.compile(rf"(?<=[^\W_])[{_DOTS}](?=[^\W\d_]{{2,}})")
#: A dotted-quad IPv4 address, each part decimal, octal ("0177") or hex
#: ("0x7f") as inet_aton reads them: its dots are replaced too. A four-part
#: version number with parts of up to three digits ("1.2.3.4") reads the
#: same and loses its dots with it.
_IPV4_PART = r"(?:0[xX][0-9a-fA-F]{1,2}|0[0-7]{1,3}|\d{1,3})"
_IPV4 = re.compile(rf"(?<![\d{_DOTS}]){_IPV4_PART}(?:[{_DOTS}]{_IPV4_PART}){{3}}(?!\d)")
#: Two or more backslashes (a UNC path: two backslashes, a host, a share):
#: collapsed to one.
_BACKSLASHES = re.compile(r"\\{2,}")
#: U+00B7 MIDDLE DOT: reads as a separator, no mail client links it, and
#: NFKC keeps it (U+2024 ONE DOT LEADER would normalise back to ".").
_SAFE_DOT = "\u00b7"
#: Template syntax: braces, and "%" opening a placeholder ("%(x)s", "%s", "{%").
_TEMPLATE = re.compile(r"[{}]|%(?=[\w(])")

CATALOG_DOMAIN = "oauth_consent"
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
CONSENT_TEMPLATE = "stapel_auth_oauth_server/consent.html"
ERROR_TEMPLATE = "stapel_auth_oauth_server/error.html"
CONTINUE_TEMPLATE = "stapel_auth_oauth_server/continue.html"
STYLESHEET = Path(__file__).resolve().parent / "consent.css"

#: The canonical English texts. A catalog may translate or override any key;
#: ``{name}`` slots are filled with escaped values.
TEXTS: dict[str, str] = {
    "page.title": "Allow access to your account",
    "page.lead": "An application is asking to access your account. Check who it is before you answer.",
    "identity.heading": "Who is asking",
    "identity.client_label": "Application address (verified)",
    "identity.registered_label": "Registered application (verified)",
    "identity.registered_unnamed": "An application registered with this service",
    "identity.unnamed_label": "Application",
    "identity.redirect_label": "Your answer is sent to",
    "identity.redirect_device": "an application on this device",
    "identity.redirect_elsewhere": "Your answer goes to a different site than the application's address.",
    "identity.name_label": "Name the application gives itself (provided by the application, not verified)",
    "grant.heading": "What it will get",
    "grant.account_label": "Your account",
    "grant.resource_label": "Access to",
    "grant.scopes_label": "Permissions",
    "grant.read_only": "Read-only: the application can read your data but cannot change or delete anything.",
    "grant.lifetime": "The access lasts while the application keeps using it and ends after {idle} without use.",
    "grant.revoke": "You can revoke this access at any time.",
    "decision.question": "Allow this application to access your account?",
    "decision.hint": "Allow only applications you trust. If you did not start this, choose Deny.",
    "decision.deny": "Deny",
    "decision.allow": "Allow",
    "decision.choose": "Choose Allow or Deny.",
    "error.title": "This request cannot be completed",
    "error.invalid_request": "The application sent a request this service cannot accept.",
    "error.expired": "This page has expired or has already been answered. Go back to the application and start again.",
    "error.refused": "This request was refused. Go back to the application and start again.",
    "error.principal": "This account cannot connect applications.",
    "error.busy": "Too many requests are waiting for your answer. Answer one of them, or try again in a moment.",
    "error.connection_cap": "This account already has the most connected applications it may have ({cap}). Disconnect one before connecting another.",
    "error.connection_cap_sign_out": "This account already has the most connected applications it may have ({cap}). To disconnect them, sign out on every device from your account's security settings, then connect again.",
    "error.connections_link": "Manage connected applications",
    "error.client_gone": "This application is no longer allowed to connect.",
    "error.resource": "The application asked for access this service does not provide.",
    "error.reauth": "To connect this application, sign in again.",
    "error.reauth_link": "Sign in again",
    "continue.title": "Returning to the application",
    "continue.link": "Continue to the application",
    "unit.day.one": "{n} day",
    "unit.day.other": "{n} days",
    "unit.hour.one": "{n} hour",
    "unit.hour.other": "{n} hours",
    "unit.minute.one": "{n} minute",
    "unit.minute.other": "{n} minutes",
}

#: A language tag a catalog file may be named after.
_LANGUAGE = re.compile(r"[a-z]{2,3}(?:-[a-z0-9]{1,8})*")


# ---------------------------------------------------------------- config


def server_config() -> dict:
    from stapel_auth.conf import auth_settings

    from .config import resolve_config

    return resolve_config(auth_settings.OAUTH_SERVER)


def _hook(key: str):
    value = server_config()[key]
    if not value:
        return None
    return import_string(value) if isinstance(value, str) else value


# ---------------------------------------------------------------- texts


@lru_cache(maxsize=1)
def available_languages() -> frozenset[str]:
    """Languages with an ``oauth_consent`` catalog, English always."""
    from stapel_core.i18n.catalogs import CATALOG_DIRNAME, catalog_search_dirs

    found = {"en"}
    prefix = CATALOG_DOMAIN + "."
    for directory in catalog_search_dirs():
        folder = Path(directory) / CATALOG_DIRNAME
        if not folder.is_dir():
            continue
        for path in folder.glob(f"{CATALOG_DOMAIN}.*.json"):
            language = path.name[len(prefix):-len(".json")]
            if _LANGUAGE.fullmatch(language):
                found.add(language)
    return frozenset(found)


@lru_cache(maxsize=32)
def _catalog(language: str) -> dict[str, str]:
    from stapel_core.i18n.catalogs import load_app_catalogs

    merged = dict(TEXTS)
    merged.update(load_app_catalogs(CATALOG_DOMAIN, "en"))
    if language != "en":
        merged.update(load_app_catalogs(CATALOG_DOMAIN, language))
    return merged


def _forget_catalogs(**kwargs):
    available_languages.cache_clear()
    _catalog.cache_clear()


setting_changed.connect(_forget_catalogs, dispatch_uid="stapel_auth.oauth_server.consent.catalogs")


class Texts:
    """The page's texts in one language: ``texts["key"]`` is plain text (the
    template escapes it), ``texts.html("key", slot=value)`` fills slots with
    escaped values and returns safe HTML."""

    def __init__(self, language: str):
        self.language = language
        self._texts = _catalog(language)

    def __getitem__(self, key: str) -> str:
        return self._texts.get(key) or TEXTS[key]

    def get(self, key: str) -> str | None:
        return self._texts.get(key)

    def html(self, key: str, **slots) -> SafeString:
        escaped = {name: escape(value) for name, value in slots.items()}
        try:
            return mark_safe(escape(self[key]).format(**escaped))
        except (KeyError, IndexError, ValueError):
            # A catalog entry with a broken slot: the canonical text instead.
            return mark_safe(escape(TEXTS[key]).format(**escaped))

    def as_dict(self) -> dict[str, str]:
        return {key.replace(".", "_"): self[key] for key in TEXTS}


def texts_for(request) -> Texts:
    from stapel_core.language import default_language, resolve_language_from_request

    supported = set(available_languages())
    fallback = default_language()
    language = resolve_language_from_request(
        request, supported_languages=supported, default=fallback if fallback in supported else "en"
    )
    language = (language or "en").lower()
    if language not in supported:
        language = language.split("-")[0]
    return Texts(language if language in supported else "en")


def _plural(language: str, n: int) -> str:
    if language.split("-")[0] == "ru":
        if n % 10 == 1 and n % 100 != 11:
            return "one"
        if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
            return "few"
        return "many"
    return "one" if n == 1 else "other"


def duration(seconds: int, texts: Texts) -> str:
    """*seconds* in the largest unit that divides it exactly (days, hours,
    else minutes, rounded down)."""
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size and seconds % size == 0 or unit == "minute":
            break
    n = max(1, seconds // size)
    template = texts.get(f"unit.{unit}.{_plural(texts.language, n)}") or texts[f"unit.{unit}.other"]
    return template.replace("{n}", str(n))


# ---------------------------------------------------------------- display


def display_name(raw, limit: int = NAME_LIMIT, *, links: bool = False) -> str:
    """A client's self-declared name, safe to show as text.

    NFKC-normalised; every control, format (bidi overrides, zero-width
    characters), private-use, surrogate, unassigned and symbol (check marks,
    emoji, currency and math signs) code point removed; every word holding a
    "verified" stem of a shipped language (:data:`VERIFIED_STEMS`) removed,
    with the brackets it leaves empty; every kind of whitespace collapsed to
    one space; at most two combining marks in a row, none on a dot; cut to
    *limit* characters. Unless *links* (the account's own label): a URL
    scheme marker removed, the dots ("." and the ideographic full stops
    U+3002, U+FF61) of a host-looking word ("www.", "example.net") and of a
    dotted-quad IPv4 address (decimal, octal or hex parts; a four-part
    version such as "1.2.3.4" goes with it) replaced by U+00B7 (stable under
    NFKC, so a renderer that normalises again gets no dot back), a run of backslashes
    collapsed to one (no UNC path), and template syntax removed (braces, a
    "%" opening a placeholder). Not handled: a host spelled with look-alike
    letters of another script and no dot. HTML escaping is the template's
    job, not this function's; a host template must still escape every
    variable and never render the name as a link.
    """
    if not isinstance(raw, str):
        return ""
    text = unicodedata.normalize("NFKC", raw[: limit * 8])
    kept, marks, dropped = [], 0, False
    for char in text:
        category = unicodedata.category(char)
        if category.startswith(("C", "S")) or (dropped and category.startswith("M")):
            # A mark after a removed symbol (an emoji's variation selector)
            # goes with it.
            dropped = True
            continue
        if category.startswith("M") and kept and kept[-1] in _DOTS:
            # A dot with marks on it is still a dot to a renderer.
            continue
        dropped = False
        if category in ("Zs", "Zl", "Zp") or char.isspace():
            char = " "
        if category.startswith("M"):
            marks += 1
            if marks > 2:
                continue
        else:
            marks = 0
        kept.append(char)
    cleaned = "".join(kept)
    if not links:
        cleaned = _TEMPLATE.sub("", _SCHEME.sub(" ", cleaned))
        cleaned = _IPV4.sub(lambda match: re.sub(f"[{_DOTS}]", _SAFE_DOT, match.group(0)), cleaned)
        cleaned = _BACKSLASHES.sub("\\\\", _LINK_DOT.sub(_SAFE_DOT, cleaned))
    cleaned = _EMPTY_BRACKETS.sub(" ", _VERIFIED_WORD.sub(" ", cleaned))
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1].rstrip() + "\u2026"
    return cleaned


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def ascii_host(hostname: str) -> str:
    """*hostname* in ASCII (IDNA), so a look-alike Unicode host shows as the
    punycode it really is."""
    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return hostname.encode("ascii", "backslashreplace").decode("ascii")


def redirect_target(uri: str) -> tuple[str | None, bool]:
    """``(host to show, is loopback)`` for a validated redirect URI. The
    host carries its port when it is not the scheme's default."""
    parts = urlsplit(uri)
    host = parts.hostname or ""
    if host in LOOPBACK_HOSTS:
        return None, True
    shown = ascii_host(host)
    port = parts.port
    if port and port != {"https": 443, "http": 80}.get(parts.scheme):
        shown = f"{shown}:{port}"
    return shown, False


def account_label(user) -> str:
    """The signed-in account, shown so the person notices a wrong one: the
    masked e-mail address, else the masked phone number, else the display
    name, else the username."""
    from stapel_auth.utils import mask_email, mask_phone

    email = getattr(user, "email", "") or ""
    if isinstance(email, str) and "@" in email:
        return display_name(mask_email(email), limit=128, links=True)
    phone = getattr(user, "phone", "") or ""
    if isinstance(phone, str) and phone:
        return display_name(mask_phone(phone), limit=128, links=True)
    full = user.get_full_name() if hasattr(user, "get_full_name") else ""
    return display_name(full or user.get_username(), limit=128, links=True)


# ---------------------------------------------------------------- transactions


def _checksum(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _binding(request, *, create: bool) -> str | None:
    session = request.session
    value = session.get(SESSION_BINDING_KEY)
    if not isinstance(value, str) or not value:
        if not create:
            return None
        value = secrets.token_urlsafe(32)
        session[SESSION_BINDING_KEY] = value
    return value


def open_transaction(request, client_id: str, data: dict) -> str | None:
    """Store *data* for this user and browser session; the opaque id, or
    None when the user already has TRANSACTIONS_PER_USER pending pages and
    none of them is older than TRANSACTION_EVICT_AFTER_SECONDS. The cap is
    checked without a lock: concurrent requests may overshoot it by their
    number, never evict a young page."""
    now = timezone.now()
    AuthorizationTransaction.objects.filter(expires__lt=now).delete()
    pending = AuthorizationTransaction.objects.filter(user=request.user)
    surplus = pending.count() - TRANSACTIONS_PER_USER + 1
    if surplus > 0:
        evictable = list(
            pending.filter(created__lte=now - timedelta(seconds=TRANSACTION_EVICT_AFTER_SECONDS))
            .order_by("created", "pk")
            .values_list("pk", flat=True)[:surplus]
        )
        if len(evictable) < surplus:
            return None
        AuthorizationTransaction.objects.filter(pk__in=evictable).delete()
    token = secrets.token_urlsafe(32)
    AuthorizationTransaction.objects.create(
        id_checksum=_checksum(token),
        user=request.user,
        session_binding=_checksum(_binding(request, create=True)),
        client_id=client_id,
        request=data,
        created=now,
        expires=now + timedelta(seconds=TRANSACTION_SECONDS),
    )
    return token


#: Why a posted transaction id is not answered.
EXPIRED, FOREIGN = "expired", "foreign"


def load_transaction(request, token) -> tuple[AuthorizationTransaction | None, str | None]:
    """The live transaction *token* names for this user and session, or
    ``(None, reason)``: :data:`EXPIRED` for an unknown, used or expired id,
    :data:`FOREIGN` for one opened by another user or in another session."""
    from .validators import storable_text

    if not isinstance(token, str) or not token or len(token) > 128 or not storable_text(token):
        return None, EXPIRED
    transaction = AuthorizationTransaction.objects.filter(id_checksum=_checksum(token)).first()
    if transaction is None:
        return None, EXPIRED
    if transaction.expires <= timezone.now():
        transaction.delete()
        return None, EXPIRED
    binding = _binding(request, create=False)
    if (
        transaction.user_id != request.user.pk
        or binding is None
        or not constant_time_compare(_checksum(binding), transaction.session_binding)
    ):
        return None, FOREIGN
    return transaction, None


def consume_transaction(transaction: AuthorizationTransaction) -> bool:
    """Delete the row; True for the one request whose DELETE removed it."""
    deleted, _ = AuthorizationTransaction.objects.filter(pk=transaction.pk).delete()
    return deleted > 0


# ---------------------------------------------------------------- recent sign-in


def authenticated_at(request) -> datetime | None:
    """When the request's user last signed in interactively, as far as this
    server can tell; None when it cannot.

    The built-in signal is ``UserSession.authenticated_at`` of the session
    the request's first-party token belongs to
    (``stapel_auth.sessions.services.current_session``): when an interactive
    credential was last verified for that session's lineage. A session
    derived from another (QR share, QR login request) carries its parent's
    value, so a session minted from a stolen token is no fresher than that
    token's own; a guest session, a row older than the column and a request
    authenticated by a Django session alone (no first-party token) give
    None. ``OAUTH_SERVER["AUTHENTICATED_AT"]`` replaces this function.
    """
    hook = _hook("AUTHENTICATED_AT")
    if hook is not None:
        return hook(request)
    from stapel_auth.sessions.services import current_session

    session = current_session(request)
    if session is None or session.is_revoked or session.expires_at <= timezone.now():
        return None
    return session.authenticated_at


def _mark_binding(query) -> str:
    parts = (query.get("client_id") or "", query.get("redirect_uri") or "", query.get("state") or "")
    return hashlib.sha256("\x00".join(parts).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def login_mark(query) -> str:
    """A signed "a sign-in was asked for now" for the authorize request
    whose query is *query*: bound to its client_id, redirect_uri and state,
    with a random nonce so no two marks are equal."""
    from django.core import signing

    # Microseconds: a sign-in in the same second as the request must not count.
    data = {"t": int(timezone.now().timestamp() * 1_000_000), "b": _mark_binding(query), "n": secrets.token_hex(8)}
    return signing.dumps(data, salt=LOGIN_MARK_SALT, compress=False)


def login_mark_time(value, query) -> datetime | None:
    """When the sign-in carried by *value* was asked for; None if absent,
    forged, older than :data:`LOGIN_MARK_SECONDS` or minted for another
    request than *query*'s (client_id, redirect_uri, state)."""
    from django.core import signing

    if not isinstance(value, str) or not value or len(value) > 256:
        return None
    try:
        data = signing.loads(value, salt=LOGIN_MARK_SALT, max_age=LOGIN_MARK_SECONDS)
    except signing.BadSignature:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("b"), str):
        return None
    if not constant_time_compare(data["b"], _mark_binding(query)):
        return None
    stamp = data.get("t")
    if not isinstance(stamp, int) or isinstance(stamp, bool):
        return None
    return datetime.fromtimestamp(stamp / 1_000_000, tz=timezone.get_current_timezone())


# ---------------------------------------------------------------- blocks


def identity_block(
    texts: Texts, *, client_host, verified_name, redirect_host, loopback, claimed_name, redirect_elsewhere=False
) -> SafeString:
    """Who is asking: rendered from code, required once in every consent page.
    *redirect_elsewhere*: the answer goes to a host other than the
    metadata-document client's own (a neutral notice, not a refusal)."""
    rows = []
    if client_host:
        rows.append(
            format_html(
                '<div class="sa-row sa-verified"><dt>{}</dt><dd class="sa-host">{}</dd></div>',
                texts["identity.client_label"],
                client_host,
            )
        )
    elif verified_name:
        rows.append(
            format_html(
                '<div class="sa-row sa-verified"><dt>{}</dt><dd class="sa-host">{}</dd></div>',
                texts["identity.registered_label"],
                verified_name,
            )
        )
    else:
        rows.append(
            format_html(
                '<div class="sa-row"><dt>{}</dt><dd class="sa-host">{}</dd></div>',
                texts["identity.unnamed_label"],
                texts["identity.registered_unnamed"],
            )
        )
    rows.append(
        format_html(
            '<div class="sa-row sa-verified"><dt>{}</dt><dd class="sa-host">{}</dd></div>',
            texts["identity.redirect_label"],
            texts["identity.redirect_device"] if loopback else redirect_host,
        )
    )
    if claimed_name:
        rows.append(
            format_html(
                '<div class="sa-row sa-claimed"><dt>{}</dt><dd>{}</dd></div>',
                texts["identity.name_label"],
                claimed_name,
            )
        )
    notice = (
        format_html('<p class="sa-elsewhere">{}</p>', texts["identity.redirect_elsewhere"]) if redirect_elsewhere else ""
    )
    return format_html(
        '<section class="sa-identity" id="stapel-consent-identity" aria-labelledby="sa-identity-heading">'
        '<h2 id="sa-identity-heading">{}</h2><dl>{}</dl>{}</section>',
        texts["identity.heading"],
        mark_safe("".join(rows)),
        notice,
    )


def resource_labels(resources, config: dict) -> list[tuple[str, str]]:
    """``(resource, label)`` for each resource: its ``RESOURCE_LABELS``
    entry, else its host."""
    return [
        (resource, config["RESOURCE_LABELS"].get(resource) or ascii_host(urlsplit(resource).hostname or ""))
        for resource in resources
    ]


def scope_descriptions(scopes, texts: Texts, config: dict) -> list[tuple[str, str]]:
    """``(scope, description)``: the catalog's ``scope.<name>``, else ``SCOPES``."""
    return [(name, texts.get(f"scope.{name}") or config["SCOPES"].get(name, "")) for name in scopes]


def grant_is_read_only(scopes, config: dict) -> bool:
    """Read-only only when every granted scope is in ``READ_ONLY_SCOPES``."""
    return bool(scopes) and set(scopes) <= set(config["READ_ONLY_SCOPES"])


def grant_block(texts: Texts, *, account, resources, scopes, read_only, idle) -> SafeString:
    """What is granted, to whom and for how long."""
    resource_items = format_html_join("", "<li>{}</li>", ((label,) for label in resources))
    scope_items = format_html_join(
        "", '<li><span class="sa-scope">{}</span> {}</li>', ((name, description) for name, description in scopes)
    )
    read_only_line = format_html('<p class="sa-read-only">{}</p>', texts["grant.read_only"]) if read_only else ""
    return format_html(
        '<section class="sa-grant" aria-labelledby="sa-grant-heading"><h2 id="sa-grant-heading">{}</h2>'
        '<dl><div class="sa-row"><dt>{}</dt><dd>{}</dd></div>'
        '<div class="sa-row"><dt>{}</dt><dd><ul>{}</ul></dd></div>'
        '<div class="sa-row"><dt>{}</dt><dd><ul>{}</ul></dd></div></dl>'
        "{}<p>{}</p><p>{}</p></section>",
        texts["grant.heading"],
        texts["grant.account_label"],
        account,
        texts["grant.resource_label"],
        resource_items,
        texts["grant.scopes_label"],
        scope_items,
        read_only_line,
        texts.html("grant.lifetime", idle=idle),
        texts["grant.revoke"],
    )


def decision_block(texts: Texts, *, action: str, csrf_token: str, transaction: str, notice: str = "") -> SafeString:
    """The form: the CSRF token, the opaque transaction id and two submit
    buttons, Deny first (the form's default button, and first in focus
    order). Required once in every consent page."""
    return format_html(
        '<form class="sa-decision" id="stapel-consent-decision" method="post" action="{}">'
        '<input type="hidden" name="csrfmiddlewaretoken" value="{}">'
        '<input type="hidden" name="{}" value="{}">'
        '<p class="sa-question" id="sa-question">{}</p>{}<p class="sa-hint">{}</p>'
        '<div class="sa-buttons" role="group" aria-labelledby="sa-question">'
        '<button type="submit" class="sa-deny" name="{}" value="{}">{}</button>'
        '<button type="submit" class="sa-allow" name="{}" value="{}">{}</button>'
        "</div></form>",
        action,
        csrf_token,
        TRANSACTION_FIELD,
        transaction,
        texts["decision.question"],
        format_html('<p class="sa-notice" role="alert">{}</p>', notice) if notice else "",
        texts["decision.hint"],
        ACTION_FIELD,
        DENY,
        texts["decision.deny"],
        ACTION_FIELD,
        ALLOW,
        texts["decision.allow"],
    )


# ---------------------------------------------------------------- pages


@lru_cache(maxsize=1)
def stylesheet() -> SafeString:
    return mark_safe(STYLESHEET.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _own_engine():
    from django.template import Engine

    return Engine(dirs=[str(TEMPLATES_DIR)], app_dirs=False, autoescape=True)


def _render(template_name: str, context: dict, request) -> str:
    """The host's template engines first (a host overrides a page by
    template name); the package's own engine when no engine finds it, so the
    pages do not depend on the host's template configuration."""
    from django.template import Context, TemplateDoesNotExist
    from django.template.loader import get_template

    try:
        template = get_template(template_name)
    except TemplateDoesNotExist:
        return _own_engine().get_template(template_name).render(Context(context, autoescape=True))
    return template.render(context, request)


def csp(nonce: str) -> str:
    return (
        f"default-src 'none'; style-src 'nonce-{nonce}'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )


def secure(response, nonce: str):
    """The headers every page of the consent step carries."""
    response["Content-Security-Policy"] = csp(nonce)
    response["X-Frame-Options"] = "DENY"
    response["Referrer-Policy"] = "no-referrer"
    response["Cache-Control"] = "no-store"
    response["X-Content-Type-Options"] = "nosniff"
    return response


#: Context keys a host's CONSENT_CONTEXT hook may not replace.
RESERVED_CONTEXT = frozenset(
    {"identity_block", "grant_block", "decision_block", "csp_nonce", "stylesheet", "texts", "language"}
)


def render_page(
    request,
    template_name: str,
    context: dict,
    texts: Texts,
    *,
    status: int = 200,
    required: tuple = (),
) -> HttpResponse:
    """Render a page of the consent step with its headers.

    Every block in *required* must appear exactly once in the output, or the
    page is refused (``ImproperlyConfigured``): an overriding template may
    restyle the page but not drop who is asking or change the form. This
    proves textual presence only; it cannot see a block hidden by the
    template's own CSS or markup.
    """
    nonce = secrets.token_urlsafe(18)
    full = {"texts": texts.as_dict(), "language": texts.language}
    hook = _hook("CONSENT_CONTEXT")
    if hook is not None:
        extra = hook(request, dict(context)) or {}
        full.update({key: value for key, value in extra.items() if key not in RESERVED_CONTEXT})
    full.update(context)
    full["csp_nonce"] = nonce
    full["stylesheet"] = stylesheet()
    html = _render(template_name, full, request)
    for block in required:
        if html.count(str(block)) != 1:
            raise ImproperlyConfigured(
                f"The template {template_name!r} must render each security block of the consent page "
                "exactly once (identity_block, decision_block); it restyles the page, it cannot drop "
                "who is asking or replace the form."
            )
    response = HttpResponse(html, status=status, content_type="text/html; charset=utf-8")
    response["Content-Language"] = texts.language
    return secure(response, nonce)


def continue_page(request, target: str, texts: Texts) -> HttpResponse:
    """The answer to the consent POST: a page that moves on to *target* by
    an immediate ``<meta http-equiv="refresh">`` and a link (no script, no
    form), with the step's headers. *target* is the validated redirect URI
    with the response parameters; anything but an absolute http(s) URL is
    refused here, whatever the caller passed."""
    from django.core.exceptions import SuspiciousOperation

    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise SuspiciousOperation("The consent step only continues to an http(s) redirect URI.")
    return render_page(request, CONTINUE_TEMPLATE, {"target": target}, texts)
