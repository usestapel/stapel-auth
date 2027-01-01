"""Views of the authorization server.

The authorize view keeps django-oauth-toolkit's request validation and code
issuance; the consent step is this package's own (:mod:`.consent`).

- GET validates the request and renders the consent page; it never issues a
  code (stock DOT does for ``skip_authorization`` rows and
  ``approval_prompt=auto``). A client's ``approval_prompt`` is ignored.
- The page carries an opaque transaction id; the validated request is stored
  server-side, bound to the user and the browser session, single-use. The
  POST answers ``allow`` or ``deny`` for that transaction only: its own query
  and body never reach the code issuance.
- ``prompt`` is handled here (none, login, consent); a first consent needs a
  recent sign-in (``CONSENT_FRESH_LOGIN_SECONDS``).
- Every redirect back to the client carries the RFC 9207 ``iss`` parameter,
  error redirects included (stock DOT adds it to successful responses only).
- It refuses to serve under a path containing ``/api/`` (stapel_auth.E019).
- The resource owner is the first-party cookie identity (the session, or
  the first-party JWT cookie, which stapel-core's ``JWTAuthMiddleware`` turns
  into a login); a request carrying a bearer ``Authorization`` header is
  refused (403). The middleware has already logged in whoever that header
  names when the view runs, so the refusal undoes a login made within the
  request (:func:`undo_login_of_this_request`); a browser session that
  existed before the request is kept. This is not a "session only"
  boundary: a holder of a valid first-party token can send it as the JWT
  cookie and obtain a longer-lived grant, bound to the first-party session
  it names (``Connection.approved_sid``): that session's end ends the
  grant only through the triggers in ``connections``. With core's
  ``EmailAuthBackend`` in ``AUTHENTICATION_BACKENDS`` a bearer header on ANY
  path of the origin leaves a usable session (stapel_auth.E024). A signed-in
  user who is not active is refused (403), whatever the session backend lets
  through.

The token view answers ``unsupported_grant_type`` for any grant other than
``authorization_code`` and ``refresh_token`` before DOT sees the request
(stock DOT serves every grant a row allows, and its device-code branch reads
a missing parameter into a 500).

Token and revocation views: with ``CLIENT_ID_FROM_ASSERTION`` on, a request
without ``client_id`` whose jwt-bearer ``client_assertion`` names a public
metadata-document client is handled as if it carried that ``client_id``
(:func:`client_id_from_assertion`); a ``client_id`` and an assertion naming
different clients is ``invalid_request``.

Introspection is this module's own view (RFC 7662), not DOT's.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import copy
import hashlib
import json
import re
from datetime import timedelta
from urllib.parse import unquote_plus, urlsplit

from django.contrib.auth.hashers import check_password, identify_hasher
from django.core.exceptions import ImproperlyConfigured
from django.core.signals import setting_changed
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.debug import sensitive_post_parameters
from oauth2_provider.compat import login_not_required
from oauth2_provider.exceptions import OAuthToolkitError
from oauth2_provider.models import get_access_token_model, get_application_model
from oauth2_provider.oauth2_backends import _add_iss_to_redirect
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views import AuthorizationView as DotAuthorizationView
from oauth2_provider.views import OAuthServerMetadataView as DotServerMetadataView
from oauth2_provider.views import RevokeTokenView as DotRevokeTokenView
from oauth2_provider.views import TokenView as DotTokenView
from oauth2_provider.views.mixins import OAuthLibMixin
from oauthlib.common import add_params_to_uri

from stapel_auth.utils import dummy_password_hash

from . import consent
from . import registration
from .checks import login_url_problem, mount_refusal
from .config import SERVED_GRANT_TYPES, default_resource, listed_name_for_addresses
from . import connections
from .validators import (
    begin_token_request,
    end_replayed_code,
    end_token_request,
    presented,
    principal_refusal,
    redirect_scheme_allowed,
    server_config,
    storable_text,
)

#: The serving verdict (:func:`serving_refusal`), computed once per process.
_verdict: list[str] | None = None


def serving_refusal() -> list[str]:
    """Why these views must not serve; empty = serve.

    The mount-time verdict (gate on, ``E009``-``E018``, ``E020``, ``E022``
    clean), computed on the first request and kept for the process: settings
    do not change under a running server. Tests that change settings reset it
    through ``setting_changed``.
    """
    global _verdict
    if _verdict is None:
        _verdict = mount_refusal()
    return _verdict


def _forget_verdict(**kwargs):
    global _verdict
    _verdict = None


setting_changed.connect(_forget_verdict, dispatch_uid="stapel_auth.oauth_server.views.verdict")


class ServedByPosture:
    """Refuses every request unless the server is on with the builder's
    posture: a view mounted without the factory (stapel_auth.E021) would
    otherwise run over django-oauth-toolkit's defaults."""

    @classmethod
    def as_view(cls, **initkwargs):
        """Django copies only ``cls.dispatch.__dict__`` onto the view, and
        this package overrides ``dispatch``: the attributes every
        ``dispatch`` up the MRO carries (django-oauth-toolkit's
        ``login_not_required``, ``csrf_exempt``) are copied too, the most
        derived class winning (``tests/test_oauth_server_view_attributes.py``
        compares them with the stock views)."""
        view = super().as_view(**initkwargs)
        inherited = {}
        for klass in reversed(cls.__mro__):
            dispatch = klass.__dict__.get("dispatch")
            if dispatch is not None:
                inherited.update(getattr(dispatch, "__dict__", {}))
        for key, value in inherited.items():
            if not key.startswith("__"):
                view.__dict__.setdefault(key, value)
        return view

    def dispatch(self, request, *args, **kwargs):
        """The serving refusal, before anything the view does: a view's own
        handling lives in :meth:`serve`, never in an override of this."""
        refusal = serving_refusal()
        if refusal:
            raise ImproperlyConfigured(
                "The authorization server refuses to serve:\n  " + "\n  ".join(refusal)
            )
        return self.serve(request, *args, **kwargs)

    def serve(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)


def undo_login_of_this_request(request) -> None:
    """Log out a session login made while handling *request*.

    stapel-core's JWT middleware calls ``login()`` only when the session does
    not already hold the user a token names, and ``login()`` always moves the
    session to a new key. So the session the request arrived with (read
    again from its cookie) holding the same user means the login predates
    the request and is kept; anything else was made by this request and is
    flushed, leaving the response without an authenticated session cookie.
    A browser session of ANOTHER user that the middleware replaced is gone
    either way: ``login()`` deleted it.
    """
    from django.conf import settings
    from django.contrib.auth import SESSION_KEY
    from django.contrib.auth.models import AnonymousUser

    session = getattr(request, "session", None)
    if session is None or session.get(SESSION_KEY) is None:
        return
    incoming = request.COOKIES.get(settings.SESSION_COOKIE_NAME)
    before = type(session)(session_key=incoming).load() if incoming else {}
    if before.get(SESSION_KEY) == session.get(SESSION_KEY):
        return
    session.flush()
    request.user = AnonymousUser()


class _ConsentRequired(Exception):
    """Raised instead of issuing an authorization response on a GET."""


#: Longest ``state`` accepted (characters). RFC 6749 sets no limit; the value
#: is stored with the transaction and echoed in the redirect.
STATE_MAX_LENGTH = 2048
#: Longest redirect URI or resource stored (characters); both also have to
#: match a registered or configured value exactly.
URI_MAX_LENGTH = 2048
#: Longest scope name stored.
SCOPE_MAX_LENGTH = 255
#: RFC 7636 §4.2: a S256 challenge is 43 base64url characters; the grammar
#: allows 43..128 unreserved characters, and the grant column is 128 wide.
CODE_CHALLENGE = re.compile(r"[A-Za-z0-9._~-]{43,128}")


def _fits(value, limit: int) -> bool:
    return isinstance(value, str) and storable_text(value) and len(value) <= limit


def state_acceptable(state) -> bool:
    """An absent ``state``, or one that can be stored and echoed."""
    return state is None or state == "" or _fits(state, STATE_MAX_LENGTH)


def stored_request_problem(data: dict) -> str | None:
    """Why a value the code issuance will write does not fit, or None.

    *data* holds exactly what the transaction stores and the POST hands to
    the code issuance; each key is bounded here, so a NUL, a lone surrogate
    or an oversized value is refused before anything is written and before
    a transaction is consumed.
    """
    if not _fits(data.get("redirect_uri"), URI_MAX_LENGTH):
        return "redirect_uri"
    if data.get("response_type") != "code":
        return "response_type"
    if not state_acceptable(data.get("state")):
        return "state"
    challenge = data.get("code_challenge")
    if not isinstance(challenge, str) or not CODE_CHALLENGE.fullmatch(challenge):
        return "code_challenge"
    if data.get("code_challenge_method") != "S256":
        return "code_challenge_method"
    scopes = data.get("scopes")
    if not isinstance(scopes, list) or not all(_fits(scope, SCOPE_MAX_LENGTH) for scope in scopes):
        return "scopes"
    resources = data.get("resources")
    if resources is not None and (
        not isinstance(resources, list) or not all(_fits(resource, URI_MAX_LENGTH) for resource in resources)
    ):
        return "resources"
    return None


#: The ``prompt`` values served. ``none`` never shows a page and never issues
#: a code here; ``login`` asks for a new sign-in; ``consent`` is what always
#: happens anyway. Not advertised in the metadata (OIDC is off).
PROMPTS = frozenset({"none", "login", "consent"})


def parse_prompt(query) -> tuple[frozenset, bool]:
    """``(prompt values, acceptable)``. One space-delimited ``prompt``
    parameter of known values, ``none`` alone (OIDC Core 3.1.2.1)."""
    values = query.getlist("prompt")
    if not values:
        return frozenset(), True
    if len(values) != 1:
        return frozenset(), False
    prompts = frozenset(value for value in values[0].split(" ") if value)
    if prompts - PROMPTS or ("none" in prompts and len(prompts) > 1):
        return prompts, False
    return prompts, True


def _clean_request(request):
    """*request* with no query and no body: the oauthlib call that issues
    the code reads every parameter from the stored transaction only."""
    from django.http import QueryDict

    clean = copy.copy(request)
    clean.META = {**request.META, "QUERY_STRING": ""}
    clean.GET = QueryDict()
    clean.POST = QueryDict()
    return clean


class AuthorizationView(ServedByPosture, DotAuthorizationView):
    """The authorize endpoint and its consent page (``consent.py``)."""

    # ------------------------------------------------------------ dispatch

    def serve(self, request, *args, **kwargs):
        # stapel-core's CsrfExemptAPIMiddleware keys on this exact test.
        if "/api/" in request.path:
            raise ImproperlyConfigured(
                f"The authorization server must not be served under '/api/' ({request.path!r}): "
                "the consent form loses its CSRF protection there (stapel_auth.E019)."
            )
        scheme = request.META.get("HTTP_AUTHORIZATION", "").split(" ", 1)[0]
        if scheme.lower() == "bearer":
            undo_login_of_this_request(request)
            return self.error_page("error.refused", 403)
        if request.user.is_authenticated and self.principal_refused(request.user):
            return self.error_page("error.principal", 403)
        return super().serve(request, *args, **kwargs)

    def principal_refused(self, user) -> bool:
        """The built-in floor, then the host policy (``refuse_principal``,
        ``step="consent"``, no oauthlib request)."""
        if principal_refusal(user):
            return True
        validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()
        return bool(validator.refuse_principal(user, None, step="consent"))

    # ------------------------------------------------------------ GET

    def get(self, request, *args, **kwargs):
        prompts, prompt_ok = parse_prompt(request.GET)
        try:
            scopes, credentials = self.validate_authorization_request(request)
        except OAuthToolkitError as error:
            return self.error_response(error, application=None)
        application = get_application_model().objects.get(client_id=credentials["client_id"])
        refusal = self.unstorable_request(credentials, application, scopes)
        if refusal is not None:
            return refusal
        if not prompt_ok:
            return self.client_error(credentials, application, "invalid_request", "Unsupported prompt value.")
        if "none" in prompts:
            # Never silent here: consent is always an explicit answer.
            return self.client_error(credentials, application, "interaction_required")
        resources = self.requested_resources(request)
        if resources is None:
            return self.client_error(credentials, application, "invalid_target")
        demand = self.sign_in_demand(request, prompts, application)
        if demand is not None:
            return demand
        connections.sweep()
        if connections.at_cap(request.user):
            return self.cap_page()
        data = {
            "redirect_uri": credentials["redirect_uri"],
            "response_type": credentials["response_type"],
            "state": credentials.get("state"),
            "code_challenge": credentials["code_challenge"],
            "code_challenge_method": credentials["code_challenge_method"],
            "scopes": list(scopes),
            "resources": resources,
        }
        if stored_request_problem(data) is not None:
            return self.client_error(credentials, application, "invalid_request")
        # What the page shows is stored with the transaction: the connection
        # records exactly that, whatever the client's row says by the time
        # the user answers.
        data["shown"] = self.shown_identity(application, data)
        token = consent.open_transaction(request, application.client_id, data)
        if token is None:
            response = self.error_page("error.busy", 429)
            response["Retry-After"] = str(consent.TRANSACTION_EVICT_AFTER_SECONDS)
            return response
        return self.consent_page(application, data, token)

    def unstorable_request(self, credentials, application, scopes):
        """``invalid_request`` at the validated redirect when a value the
        transaction and the grant would store does not fit (a ``state`` that
        does not fit is not echoed); None to go on. Resources are judged
        later, against the configured list."""
        if credentials.get("code_challenge_method") != "S256":
            return self.client_error(credentials, application, "invalid_request", "PKCE with S256 is required.")
        probe = {
            "redirect_uri": credentials.get("redirect_uri"),
            "response_type": credentials.get("response_type"),
            "state": credentials.get("state"),
            "code_challenge": credentials.get("code_challenge"),
            "code_challenge_method": credentials.get("code_challenge_method"),
            "scopes": list(scopes),
            "resources": None,
        }
        problem = stored_request_problem(probe)
        if problem is None:
            return None
        if problem == "redirect_uri":
            return self.error_page("error.invalid_request", 400)
        return self.client_error(credentials, application, "invalid_request", f"Invalid {problem}.")

    def requested_resources(self, request) -> list[str] | None:
        """The RFC 8707 resources asked for (repeated ``resource``), the
        default when none; None when any is not one of RESOURCES."""
        allowed = list(server_config()["RESOURCES"] or [])
        asked = request.GET.getlist("resource")
        if not asked:
            fallback = default_resource(server_config())
            return [fallback] if fallback in allowed else None
        if any(resource not in allowed for resource in asked):
            return None
        return list(dict.fromkeys(asked))

    def approved_before(self, user, application) -> bool:
        """*user* holds a live connection to *application*: active, inside
        its absolute and idle lifetimes, its user passing the floor
        (:func:`.connections.has_live`). An ended, expired or merely pending
        connection is no approval."""
        return connections.has_live(user, application.client_id)

    def sign_in_demand(self, request, prompts, application):
        """A response asking for a (new) sign-in, or None to go on.

        ``prompt=login`` needs a sign-in after the request first arrived; the
        first consent to a client needs one within
        ``CONSENT_FRESH_LOGIN_SECONDS``. The first time, the user is sent to
        ``LOGIN_URL`` with a signed mark of when that was asked; coming back
        with the mark and still without such a sign-in is a page, never a
        loop.
        """
        mark = consent.login_mark_time(request.GET.get(consent.LOGIN_MARK_PARAM), request.GET)
        needed_after = None
        if "login" in prompts:
            if mark is None:
                return self.send_to_login(request, mark=True)
            needed_after = mark
        config = server_config()
        fresh = config["CONSENT_FRESH_LOGIN_SECONDS"]
        exempt = config["CONSENT_APPROVED_BEFORE_EXEMPT"] and self.approved_before(request.user, application)
        if fresh is not None and not exempt:
            floor = timezone.now() - timedelta(seconds=fresh)
            needed_after = max(needed_after, floor) if needed_after else floor
        if needed_after is None:
            return None
        signed_in = consent.authenticated_at(request)
        if signed_in is not None and signed_in > needed_after:
            return None
        if mark is None:
            return self.send_to_login(request, mark=True)
        return self.error_page("error.reauth", 403, signin_url=self.login_location(request, mark=True))

    # ------------------------------------------------------------ sign-in

    def login_location(self, request, *, mark: bool, drop_login_prompt: bool = False) -> str:
        """LOGIN_URL with ``next`` = this package's authorize path and the
        original query (``approval_prompt`` dropped, a sign-in mark added on
        request). Never a URL the client supplied."""
        from django.conf import settings
        from django.contrib.auth.views import redirect_to_login
        from django.shortcuts import resolve_url
        from django.urls import reverse

        problem = login_url_problem()
        if problem:
            raise ImproperlyConfigured(f"LOGIN_URL: {problem} (stapel_auth.E025).")
        query = request.GET.copy()
        query.pop("approval_prompt", None)
        query.pop(consent.LOGIN_MARK_PARAM, None)
        if drop_login_prompt and "prompt" in query:
            rest = [value for value in query.get("prompt", "").split(" ") if value and value != "login"]
            if rest:
                query["prompt"] = " ".join(rest)
            else:
                query.pop("prompt")
        if mark:
            query[consent.LOGIN_MARK_PARAM] = consent.login_mark(query)
        next_url = reverse("oauth2_provider:authorize") + ("?" + query.urlencode() if query else "")
        return redirect_to_login(next_url, resolve_url(settings.LOGIN_URL), self.get_redirect_field_name())["Location"]

    def send_to_login(self, request, *, mark: bool, drop_login_prompt: bool = False):
        response = HttpResponseRedirect(self.login_location(request, mark=mark, drop_login_prompt=drop_login_prompt))
        return _no_store(response)

    def handle_no_permission(self):
        """A signed-out user. GET: the request is validated first (an unknown
        client or redirect is an error page, never a redirect); then
        ``prompt=none`` answers ``login_required`` and anything else goes to
        LOGIN_URL. A POST without a user answers nothing."""
        request = self.request
        if request.method != "GET":
            return self.error_page("error.expired", 400)
        prompts, prompt_ok = parse_prompt(request.GET)
        try:
            _scopes, credentials = self.validate_authorization_request(request)
        except OAuthToolkitError as error:
            return self.error_response(error, application=None)
        application = get_application_model().objects.get(client_id=credentials["client_id"])
        refusal = self.unstorable_request(credentials, application, _scopes)
        if refusal is not None:
            return refusal
        if not prompt_ok:
            return self.client_error(credentials, application, "invalid_request", "Unsupported prompt value.")
        if "none" in prompts:
            return self.client_error(credentials, application, "login_required")
        # Whoever signs in now has signed in after this request: prompt=login
        # is satisfied by that sign-in.
        return self.send_to_login(request, mark=False, drop_login_prompt=True)

    # ------------------------------------------------------------ POST

    def post(self, request, *args, **kwargs):
        token = request.POST.get(consent.TRANSACTION_FIELD)
        transaction, problem = consent.load_transaction(request, token)
        if transaction is None:
            if problem == consent.FOREIGN:
                return self.error_page("error.refused", 403)
            return self.error_page("error.expired", 400)
        data = transaction.request
        actions = request.POST.getlist(consent.ACTION_FIELD)
        action = actions[0] if len(actions) == 1 else None
        if action not in (consent.ALLOW, consent.DENY):
            application = self.current_client(transaction.client_id, data["redirect_uri"])
            if application is None:
                consent.consume_transaction(transaction)
                return self.error_page("error.client_gone", 400)
            texts = consent.texts_for(request)
            return self.consent_page(application, data, token, status=400, notice=texts["decision.choose"])
        if stored_request_problem(data) is not None:
            consent.consume_transaction(transaction)
            return self.error_page("error.invalid_request", 400)
        if not consent.consume_transaction(transaction):
            return self.error_page("error.expired", 400)
        application = self.current_client(transaction.client_id, data["redirect_uri"])
        if application is None:
            return self.error_page("error.client_gone", 400)
        if action == consent.DENY:
            return self.client_error(data, application, "access_denied")
        if not set(data["resources"]) <= set(server_config()["RESOURCES"] or []):
            return self.error_page("error.resource", 400)
        return self.issue_code(request, application, data)

    def issue_code(self, request, application, data):
        """Issue the code for the consumed transaction *data*, together with
        its pending connection, in one transaction under the user's row lock:
        concurrent answers cannot pass the cap together, and the approving
        first-party session must still be live when the connection is
        written (an empty or revoked one refuses, as an answer after sign
        out does)."""
        from django.db import transaction as db_transaction

        credentials = {
            "client_id": application.client_id,
            "redirect_uri": data["redirect_uri"],
            "response_type": data["response_type"],
            "state": data["state"],
            "code_challenge": data["code_challenge"],
            "code_challenge_method": data["code_challenge_method"],
            "resource": list(data["resources"]),
            "stapel_consent": self.consent_record(request, data),
        }
        approving_sid = credentials["stapel_consent"]["sid"]
        try:
            with db_transaction.atomic(using=connections._db()):
                connections.lock_user(request.user.pk)
                # Read again under the lock: a sign out everywhere (or any
                # other trigger) that committed since this request was
                # authenticated refuses the answer, and one that has not yet
                # listed the user's connections waits for this commit.
                if not connections.approving_session_alive(request.user.pk, approving_sid):
                    return self.error_page("error.expired", 400)
                if connections.at_cap(request.user):
                    return self.cap_page()
                uri, _headers, _body, _status = self.create_authorization_response(
                    request=_clean_request(request), scopes=" ".join(data["scopes"]), credentials=credentials, allow=True
                )
        except OAuthToolkitError as error:
            return self.error_response(error, application)
        return self.redirect(uri, application)

    def consent_record(self, request, data) -> dict:
        """What the connection records about this answer: what the page
        showed, the approving first-party session and when it last proved a
        credential, the address and user agent (shown only to the user,
        cleared when the connection ends) and the page's language."""
        from stapel_core.security import client_ip

        from stapel_auth.sessions.services import current_session

        session = current_session(request)
        return {
            "shown": dict(data.get("shown") or {}),
            "sid": str(session.pk) if session is not None else "",
            "authenticated_at": consent.authenticated_at(request),
            "ip": client_ip(request),
            "user_agent": request.META.get("HTTP_USER_AGENT", "")[:256],
            "language": consent.texts_for(request).language,
        }

    def cap_page(self):
        texts = consent.texts_for(self.request)
        config = server_config()
        cap = str(config["CONNECTION_MAX_PER_USER"])
        manage_url = config["CONNECTIONS_URL"] or ""
        key = "error.connection_cap" if manage_url else "error.connection_cap_sign_out"
        context = {"message": texts.html(key, cap=cap), "signin_url": "", "manage_url": manage_url}
        return consent.render_page(self.request, consent.ERROR_TEMPLATE, context, texts, status=409)

    def current_client(self, client_id: str, redirect_uri: str):
        """The client row, if it is still served (CIMD allowlist judged
        again) and *redirect_uri* is still one of its redirect URIs."""
        from oauthlib.common import Request as OAuthlibRequest

        validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()
        probe = OAuthlibRequest(oauth2_settings.OIDC_ISS_ENDPOINT or "https://issuer.invalid/")
        application = validator._load_application(client_id, probe)
        if application is None or not redirect_scheme_allowed(redirect_uri):
            return None
        if not application.redirect_uri_allowed(redirect_uri):
            return None
        return application

    def create_authorization_response(self, request, scopes, credentials, allow):
        if request.method != "POST":
            raise _ConsentRequired()
        return super().create_authorization_response(request, scopes, credentials, allow)

    # ------------------------------------------------------------ answers

    def client_error(self, credentials, application, error, description=None):
        """An error sent to the client's validated redirect URI, with
        ``state`` and ``iss``."""
        params = [("error", error)]
        if description:
            params.append(("error_description", description))
        if credentials.get("state") and state_acceptable(credentials["state"]):
            params.append(("state", credentials["state"]))
        return self.redirect(add_params_to_uri(credentials["redirect_uri"], params), application)

    def error_response(self, error, application, **kwargs):
        redirect, response = OAuthLibMixin.error_response(self, error, **kwargs)
        if redirect:
            url = response["url"]
            if not state_acceptable(self.request.GET.get("state")):
                url = _without_param(url, "state")
            return self.redirect(url, application)
        return self.error_page("error.invalid_request", response["error"].status_code)

    def redirect(self, redirect_to, application):
        """Every redirect back to the client carries ``iss``. Every answer
        to the consent form (a POST: Allow, Deny, an issuance error) is the
        continue page, never a redirect: the page's CSP is
        ``form-action 'self'``, and Chromium applies ``form-action`` to the
        whole redirect chain after a form submission."""
        redirect_to = _add_iss_to_redirect(redirect_to, oauth2_settings.OIDC_ISS_ENDPOINT)
        response = super().redirect(redirect_to, application)
        if self.request.method == "POST":
            return consent.continue_page(self.request, response["Location"], consent.texts_for(self.request))
        return _no_store(response)

    # ------------------------------------------------------------ pages

    def error_page(self, key: str, status: int, *, signin_url: str = ""):
        texts = consent.texts_for(self.request)
        context = {"message": texts[key], "signin_url": signin_url}
        return consent.render_page(self.request, consent.ERROR_TEMPLATE, context, texts, status=status)

    def verified_name(self, application) -> str | None:
        """The operator-vouched name of a registered client, or None
        (never for a metadata-document client).

        For a DCR row the name comes from ``DCR_ALLOWED_REDIRECT_URIS``
        through the row's stored addresses, so renaming the setting
        entry changes the consent page at once.
        ``VERIFIED_CLIENT_NAMES`` is not consulted for DCR rows -- the
        list of addresses is the one source of truth.
        """
        source = application.registration_source
        if source == application.RegistrationSource.CIMD:
            return None
        if source == application.RegistrationSource.DCR:
            addresses = application.redirect_uris.split() if application.redirect_uris else []
            name = listed_name_for_addresses(server_config(), addresses)
            return consent.display_name(name or "") or None
        return consent.display_name(server_config()["VERIFIED_CLIENT_NAMES"].get(application.client_id, "")) or None

    def shown_identity(self, application, data) -> dict:
        """The identity the consent page shows for *application* and the
        redirect in *data*, as the connection records it: the verified
        host (metadata-document client) or empty, the verified name if the
        operator vouches for one else the client's sanitised own name, and
        the redirect host."""
        from_document = application.registration_source == application.RegistrationSource.CIMD
        client_host = consent.ascii_host(urlsplit(application.client_id).hostname or "") if from_document else ""
        verified_name = self.verified_name(application)
        redirect_host, _loopback = consent.redirect_target(data["redirect_uri"])
        return {
            "client_host": client_host,
            "client_name": verified_name or consent.display_name(application.name),
            "client_verified": bool(verified_name),
            "redirect_host": redirect_host or "",
        }

    def consent_page(self, application, data, token, *, status=200, notice=""):
        from django.middleware.csrf import get_token
        from django.urls import reverse

        request = self.request
        texts = consent.texts_for(request)
        config = server_config()
        from_document = application.registration_source == application.RegistrationSource.CIMD
        from_listed = application.registration_source == application.RegistrationSource.DCR
        client_host = consent.ascii_host(urlsplit(application.client_id).hostname or "") if from_document else None
        verified_name = self.verified_name(application)
        redirect_host, loopback = consent.redirect_target(data["redirect_uri"])
        resources = [label for _, label in consent.resource_labels(data["resources"], config)]
        scopes = consent.scope_descriptions(data["scopes"], texts, config)
        read_only = consent.grant_is_read_only(data["scopes"], config)
        # Nothing the client sent is shown for a DCR row: the address is
        # the verified signal, the name is the operator's, and the row's
        # stored ``name`` (which equals the listed name at create time)
        # is not asserted on the page.
        claimed_name = "" if from_listed else consent.display_name(application.name)
        identity = consent.identity_block(
            texts,
            client_host=client_host,
            verified_name=verified_name,
            redirect_host=redirect_host,
            loopback=loopback,
            claimed_name=claimed_name,
            redirect_elsewhere=bool(
                client_host
                and not loopback
                and consent.ascii_host(urlsplit(data["redirect_uri"]).hostname or "") != client_host
            ),
        )
        grant = consent.grant_block(
            texts,
            account=consent.account_label(request.user),
            resources=resources,
            scopes=scopes,
            read_only=read_only,
            idle=consent.duration(config["REFRESH_TOKEN_IDLE_SECONDS"], texts),
        )
        decision = consent.decision_block(
            texts,
            action=reverse("oauth2_provider:authorize"),
            csrf_token=get_token(request),
            transaction=token,
            notice=notice,
        )
        context = {
            "identity_block": identity,
            "grant_block": grant,
            "decision_block": decision,
            "client_host": client_host,
            "redirect_host": redirect_host,
            "redirect_is_loopback": loopback,
            "read_only": read_only,
        }
        return consent.render_page(
            request,
            consent.CONSENT_TEMPLATE,
            context,
            texts,
            status=status,
            required=(identity, decision),
        )


def _without_param(url: str, name: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlunsplit

    parts = urlsplit(url)
    kept = [(key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True) if key != name]
    return urlunsplit(parts._replace(query=urlencode(kept)))


def _no_store(response):
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response


def _oauth_error(error: str, status: int, **headers) -> JsonResponse:
    response = JsonResponse({"error": error}, status=status)
    response["Cache-Control"] = "no-store"
    for key, value in headers.items():
        response[key] = value
    return response


JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
#: Longest client_assertion this server will look into, in characters.
MAX_ASSERTION_LENGTH = 8192
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
#: The only names an assertion may carry: an https URL of at most 255
#: visible ASCII characters (no space, no control character, no NUL).
_ASSERTED_NAME = re.compile(r"https://[\x21-\x7e]{1,247}")


def assertion_names(assertion) -> str | None:
    """The client a JWT assertion names (``iss`` equal to ``sub``), read from
    the payload WITHOUT verifying anything; None for any other input,
    including a name that is not an https URL of at most 255 visible ASCII
    characters (such a name could not be a metadata-document client)."""
    if not isinstance(assertion, str) or not assertion or len(assertion) > MAX_ASSERTION_LENGTH:
        return None
    segments = assertion.split(".")
    if len(segments) != 3 or not _BASE64URL.fullmatch(segments[1]):
        return None
    payload = segments[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (binascii.Error, ValueError, RecursionError):
        return None
    if not isinstance(claims, dict):
        return None
    issuer, subject = claims.get("iss"), claims.get("sub")
    if not isinstance(issuer, str) or issuer != subject or not _ASSERTED_NAME.fullmatch(issuer):
        return None
    return issuer


def client_id_from_assertion(request) -> JsonResponse | None:
    """Fill in ``client_id`` from a ``client_assertion`` that names a public
    metadata-document client, or answer the refusal; None = carry on.

    Identifying a public client is not authenticating it, so this is the same
    as the client sending ``client_id``: the assertion is never verified,
    never makes a confidential client usable, never triggers a fetch, and the
    tokens are not bound to any client key.
    """
    if not server_config()["CLIENT_ID_FROM_ASSERTION"]:
        return None
    post = request.POST
    if post.get("client_assertion_type") != JWT_BEARER_ASSERTION or not post.get("client_assertion"):
        return None
    named = assertion_names(post.get("client_assertion"))
    if named is None:
        return None
    sent = post.get("client_id")
    if sent:
        # RFC 6749 §5.2: the request identifies the client two ways at once.
        return None if sent == named else _oauth_error("invalid_request", 400)
    if request.META.get("HTTP_AUTHORIZATION"):
        return None
    Application = get_application_model()
    # A plain lookup, never DOT's CIMD-resolving one: nothing is fetched.
    application = Application.objects.filter(client_id=named).first()
    if (
        application is None
        or application.client_type != Application.CLIENT_PUBLIC
        or application.registration_source != Application.RegistrationSource.CIMD
    ):
        return None
    request.POST = post.copy()
    request.POST["client_id"] = named
    return None


# Django copies ``csrf_exempt`` from the class's own ``dispatch``; ServedByPosture
# overrides it, so DOT's exemption has to be stated again here.
@method_decorator(csrf_exempt, name="dispatch")
class TokenView(ServedByPosture, DotTokenView):
    def post(self, request, *args, **kwargs):
        if request.POST.get("grant_type") not in SERVED_GRANT_TYPES:
            return _oauth_error("unsupported_grant_type", 400)
        refusal = client_id_from_assertion(request)
        if refusal is not None:
            return refusal
        handle = begin_token_request()
        try:
            return super().post(request, *args, **kwargs)
        finally:
            end_token_request(handle)

    @method_decorator(sensitive_post_parameters("password", "client_secret"))
    def authorization_flow_token_response(self, request, *args, **kwargs):
        """django-oauth-toolkit's, except when the tokens just issued are
        already gone: a concurrent replay of the same code (or an end of the
        connection) revoked them between the commit and this lookup. The
        client gets ``invalid_grant`` instead of a 500 or dead tokens."""
        from oauth2_provider.signals import app_authorized

        url, headers, body, status = self.create_token_response(request)
        if status == 200:
            issued = json.loads(body).get("access_token")
            if issued is not None:
                token = (
                    get_access_token_model()
                    .objects.filter(token_checksum=hashlib.sha256(issued.encode("utf-8")).hexdigest())
                    .first()
                )
                if token is None:
                    return _oauth_error("invalid_grant", 400)
                app_authorized.send(sender=self, request=request, token=token)
        else:
            self._end_if_replayed(status, body)
        response = HttpResponse(content=body, status=status)
        for key, value in headers.items():
            response[key] = value
        return response

    @staticmethod
    def _end_if_replayed(status, body) -> None:
        """A code exchange refused (any 400 but ``invalid_client``) for a
        code already redeemed, presented by the application that redeemed it
        (a confidential one authenticated), is a replay (OAuth 2.1 §4.1.3),
        whichever check refused it: a concurrent exchange can redeem the
        code after this request passed the code checks, so they alone cannot
        see it. The client, grant type and code are the ones the validator
        authenticated and read (:func:`.validators.presented`), never
        re-read from the form: a request refused before its client was
        authenticated or identified ends nothing."""
        if status != 400:
            return
        try:
            error = json.loads(body).get("error")
        except (TypeError, ValueError, AttributeError):
            return
        if error == "invalid_client":
            return
        seen = presented()
        if seen.get("grant_type") != "authorization_code":
            return
        end_replayed_code(seen.get("code"), seen.get("client"), authenticated=bool(seen.get("authenticated")))


@method_decorator(csrf_exempt, name="dispatch")
class RevokeTokenView(ServedByPosture, DotRevokeTokenView):
    def post(self, request, *args, **kwargs):
        refusal = client_id_from_assertion(request)
        if refusal is not None:
            return refusal
        return super().post(request, *args, **kwargs)


def _check_secret(provided: str, stored: str) -> bool:
    if not provided or not stored:
        return False
    try:
        identify_hasher(stored)
    except ValueError:
        return constant_time_compare(provided, stored)
    return check_password(provided, stored)


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
@method_decorator(never_cache, name="dispatch")
class ResourceServerEndpoint(ServedByPosture, View):
    """An endpoint only the configured resource servers call
    (introspection, token exchange).

    - POST only, form-encoded.
    - The caller authenticates as a confidential client (HTTP Basic, or
      ``client_id`` + ``client_secret`` in the body) whose client_id is a key
      of ``OAUTH_SERVER["RESOURCE_SERVERS"]``. No bearer-token caller, no
      public client, never an empty secret. Anything else: 401.
    - HTTP Basic credentials are form-urlencoded (RFC 6749 §2.3.1): a secret
      holding ``+`` or ``%`` must be sent encoded.
    - Every refusal after the credentials are read costs one secret-hash
      verification, a dummy one when the client id is unknown or unlisted.
    """

    http_method_names = ["post", "options"]
    realm = "resource-server"

    def _credentials(self, request) -> tuple[str, str] | None:
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if header:
            scheme, _, value = header.partition(" ")
            if scheme != "Basic" or not value:
                return None
            try:
                decoded = base64.b64decode(value, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                return None
            client_id, sep, secret = decoded.partition(":")
            if not sep:
                return None
            return unquote_plus(client_id), unquote_plus(secret)
        client_id = request.POST.get("client_id")
        secret = request.POST.get("client_secret")
        if client_id and secret:
            return client_id, secret
        return None

    def _caller(self, request) -> tuple[str, str] | None:
        """``(client_id, resource)`` of the authenticated resource server."""
        credentials = self._credentials(request)
        if credentials is None:
            return None
        client_id, secret = credentials
        servers = server_config()["RESOURCE_SERVERS"]
        listed = isinstance(servers, dict) and client_id in servers and storable_text(client_id)
        Application = get_application_model()
        # A plain lookup, never DOT's CIMD-resolving one: a URL client_id
        # must not make this endpoint fetch anything.
        application = Application.objects.filter(client_id=client_id).first() if listed else None
        eligible = (
            application is not None
            and application.client_type == Application.CLIENT_CONFIDENTIAL
            and bool(application.client_secret)
        )
        # Exactly one secret check on every path, against a dummy hash when
        # there is no real secret: the time to refuse does not tell whether a
        # client id exists or is listed.
        matched = _check_secret(secret, application.client_secret if eligible else dummy_password_hash())
        if not (eligible and matched):
            return None
        return client_id, servers[client_id]

    def _caller_resource(self, request) -> str | None:
        caller = self._caller(request)
        return caller[1] if caller else None

    def unauthorized(self):
        return _oauth_error("invalid_client", 401, **{"WWW-Authenticate": f'Basic realm="{self.realm}"'})


def _registration_error(error: str, description: str, *, status: int = 400) -> JsonResponse:
    """RFC 7591 error body with ``Cache-Control: no-store``."""
    response = JsonResponse({"error": error, "error_description": description}, status=status)
    response["Cache-Control"] = "no-store"
    return response


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
@method_decorator(never_cache, name="dispatch")
class ClientRegistrationView(ServedByPosture, View):
    """RFC 7591 client registration restricted to the operator-listed
    return addresses (``OAUTH_SERVER["DCR_ALLOWED_REDIRECT_URIS"]``).

    Off (404 for every method, decided in :meth:`serve` after the posture
    refusal) while the setting is empty, like the token-exchange route.
    POST only when on; every refusal writes ``Cache-Control: no-store``.
    Never a ``client_secret`` in the answer (public client), never a
    registration access token or management URL: RFC 7592 stays off.
    """

    http_method_names = ["post"]

    def serve(self, request, *args, **kwargs):
        if not server_config()["DCR_ALLOWED_REDIRECT_URIS"]:
            # Same body shape the token-exchange route uses when off:
            # ``{"error": "not_found"}``, no description.
            return _oauth_error("not_found", 404)
        return super().serve(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        config = server_config()
        try:
            metadata = registration.parse_metadata_body(request)
            sorted_addresses, listed_name = registration.validate_metadata(metadata, config)
            application = registration.client_row(sorted_addresses, listed_name)
        except registration.ClientRegistrationError as exc:
            return _registration_error(exc.error, exc.description, status=exc.status)
        payload = registration.response_payload(application, sorted_addresses, listed_name)
        response = JsonResponse(payload, status=201)
        response["Cache-Control"] = "no-store"
        return response


def _access_token(value):
    """The stored access token whose checksum matches *value*, with its user
    and application, or None (also for a value no database can compare)."""
    if not storable_text(value) or len(value) > MAX_PRESENTED_TOKEN_LENGTH:
        return None
    return (
        get_access_token_model()
        .objects.select_related("user", "application")
        .filter(token_checksum=hashlib.sha256(value.encode("utf-8")).hexdigest())
        .first()
    )


#: Longest token value this server looks up, in characters. Its own tokens
#: are far shorter; anything longer is unknown without a query.
MAX_PRESENTED_TOKEN_LENGTH = 512


def _host_policy_refusal(user, *, step: str) -> str | None:
    validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()
    return validator.refuse_principal(user, None, step=step)


def _client_admitted(token, request) -> bool:
    """Whether the client the token was issued to is still admitted.

    Suspends a CIMD client whose host left the allowlist (or with CIMD
    off) and a DCR client whose address left ``DCR_ALLOWED_REDIRECT_URIS``
    (or is no longer in it under one name): a suspension, nothing is
    revoked, re-listing restores.
    """
    application = token.application
    if application is None:
        return False
    validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()
    return validator.client_admitted(application, request)


# Secrets and tokens stay out of error reports.
@method_decorator(sensitive_post_parameters("client_secret", "token", "subject_token", "actor_token"), name="post")
class IntrospectionView(ResourceServerEndpoint):
    """RFC 7662 introspection for the configured resource servers only.

    ``active: true`` only for a live access token whose audience holds the
    caller's resource, whose connection is alive (:func:`.connections.verdict`:
    active, inside its lifetimes, its user passing the floor) and whose user
    the host policy does not refuse; everything else is ``{"active": false}``.
    Introspection is a read: it never ends a connection and does not move
    ``last_used_at``. ``aud`` lists the caller's resource only; the answer
    carries the ``connection_id``.
    """

    realm = "introspection"

    def post(self, request, *args, **kwargs):
        resource = self._caller_resource(request)
        if resource is None:
            return self.unauthorized()
        token_value = request.POST.get("token")
        if not token_value:
            return _oauth_error("invalid_request", 400)
        token = _access_token(token_value)
        if token is None or not token.is_valid() or resource not in (token.resource or []):
            return JsonResponse({"active": False})
        connection = connections.for_access_token(token)
        if (
            principal_refusal(token.user)
            or not connections.verdict(connection)[0]
            or connection.user_id != token.user_id
            or _host_policy_refusal(token.user, step="introspect")
            or not _client_admitted(token, request)
        ):
            return JsonResponse({"active": False})
        data = {
            "active": True,
            "scope": token.scope,
            # Never past the connection's absolute end.
            "exp": int(calendar.timegm(min(token.expires, connection.absolute_expires_at).timetuple())),
            # Only the caller's own resource: a resource server does not learn
            # which other resources the token is also valid for.
            "aud": [resource],
            "connection_id": str(connection.pk),
        }
        if token.application:
            data["client_id"] = token.application.client_id
        if token.user:
            data["username"] = token.user.get_username()
        return JsonResponse(data)


TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
#: RFC 8693 parameters this server does not support in v1: any of them is
#: ``invalid_request``. Other unknown parameters are ignored (RFC 6749 §3.2).
UNSUPPORTED_EXCHANGE_PARAMETERS = ("actor_token", "actor_token_type", "audience", "resource")
#: Unexpired delegated tokens one connection may hold at once; past it the
#: exchange answers 429 until some expire. A resource server that caches its
#: token for its lifetime holds one.
MINTS_PER_CONNECTION = 100


@method_decorator(sensitive_post_parameters("client_secret", "token", "subject_token", "actor_token"), name="post")
class TokenExchangeView(ResourceServerEndpoint):
    """RFC 8693 token exchange: a resource server trades the connector access
    token it was presented for a stapel-core delegated token (read-only,
    scope-limited, at most ``DELEGATION_LIFETIME_SECONDS``).

    Not advertised in the metadata document; answers 404 while
    ``DELEGATION_SCOPES`` is empty. The user is read from the subject
    token's row only, never from a parameter. Every refusal of the subject
    token is the same ``invalid_grant`` body. Contract: MODULE.md.
    """

    realm = "token-exchange"

    def post(self, request, *args, **kwargs):
        config = server_config()
        mapping = config["DELEGATION_SCOPES"]
        if not mapping:
            return _oauth_error("not_found", 404)
        caller = self._caller(request)
        if caller is None:
            return self.unauthorized()
        caller_id, resource = caller
        post = request.POST
        if any(len(post.getlist(name)) > 1 for name in post):
            return _oauth_error("invalid_request", 400)
        if post.get("grant_type") != TOKEN_EXCHANGE_GRANT:
            return _oauth_error("unsupported_grant_type", 400)
        if any(name in post for name in UNSUPPORTED_EXCHANGE_PARAMETERS):
            return _oauth_error("invalid_request", 400)
        if post.get("requested_token_type", JWT_TOKEN_TYPE) != JWT_TOKEN_TYPE:
            return _oauth_error("invalid_request", 400)
        if post.get("subject_token_type") != ACCESS_TOKEN_TYPE or not post.get("subject_token"):
            return _oauth_error("invalid_request", 400)
        requested = None
        if "scope" in post:
            raw = post.get("scope")
            if not storable_text(raw) or len(raw) > 1024:
                return _oauth_error("invalid_request", 400)
            requested = {name for name in raw.split(" ") if name}
            if not requested:
                return _oauth_error("invalid_request", 400)
        return self.exchange(post["subject_token"], caller_id, resource, requested, config)

    def exchange(self, subject_token, caller_id, resource, requested, config):
        from django.db import transaction as db_transaction

        refused = _oauth_error("invalid_grant", 400)
        token = _access_token(subject_token)
        # The audience is compared with the caller's resource itself, never
        # through allows_audience(): an empty audience is no audience.
        if token is None or not token.is_valid() or resource not in (token.resource or []):
            return refused
        found = connections.for_access_token(token)
        if found is None or found.user_id != token.user_id or not _client_admitted(token, self.request):
            return refused
        with db_transaction.atomic(using=connections._db()):
            connection = connections.lock(found.pk)
            if connection is None or not connections.settle(connection):
                return refused
            user = connection.user
            if _host_policy_refusal(user, step="exchange"):
                return refused
            granted = set(token.scope.split()) & set(connection.scopes or [])
            if requested is not None:
                if not requested <= granted:
                    return _oauth_error("invalid_scope", 400)
                granted = requested
            delegated = sorted({config["DELEGATION_SCOPES"][name] for name in granted if name in config["DELEGATION_SCOPES"]})
            if not delegated:
                return refused
            now = timezone.now()
            remaining = int((connection.absolute_expires_at - now).total_seconds())
            lifetime = min(config["DELEGATION_LIFETIME_SECONDS"], remaining)
            if lifetime < 1:
                return refused
            if connection.mints.filter(expires_at__gt=now).count() >= MINTS_PER_CONNECTION:
                response = _oauth_error("temporarily_unavailable", 429)
                response["Retry-After"] = str(config["DELEGATION_LIFETIME_SECONDS"])
                return response
            minted, jti, expires_at, issued_at = _mint_delegated(user, delegated, connection, lifetime)
            connections.record_mint(connection, jti=jti, resource_server=caller_id, issued_at=issued_at, expires_at=expires_at)
            connections.touch(connection, now)
        connections.purge_mints(now)
        answer = JsonResponse(
            {
                "access_token": minted,
                "issued_token_type": JWT_TOKEN_TYPE,
                "token_type": "Bearer",
                "expires_in": max(0, int((expires_at - issued_at).total_seconds())),
                "scope": " ".join(delegated),
                "sub": str(user.pk),
                "connection_id": str(connection.pk),
            }
        )
        answer["Cache-Control"] = "no-store"
        answer["Pragma"] = "no-cache"
        return answer


def _mint_delegated(user, scopes, connection, lifetime):
    """THE one call of stapel-core's ``create_delegated_token`` in this
    package (``tests/test_oauth_server_connections.py`` pins the roster).
    Claims come from the user's database row; ``sid`` is the connection.
    Returns ``(token, jti, expires_at, issued_at)``."""
    from datetime import datetime
    from datetime import timezone as dt_timezone

    from stapel_core.django.jwt.provider import jwt_provider

    minted = jwt_provider.create_delegated_token(
        user, scope=list(scopes), actor=connection.client_id, session_id=str(connection.pk), lifetime=lifetime
    )
    # Our own output, just minted: read without verifying.
    claims = jwt_provider.handler.decode_token(minted, verify=False) or {}
    expires_at = datetime.fromtimestamp(int(claims["exp"]), tz=dt_timezone.utc)
    issued_at = datetime.fromtimestamp(int(claims["iat"]), tz=dt_timezone.utc)
    return minted, str(claims["jti"]), expires_at, issued_at


class ServerMetadataView(ServedByPosture, DotServerMetadataView):
    """RFC 8414 document; issuer and endpoint URLs come from ``ISSUER`` only.

    Stock DOT advertises the token endpoint's client authentication methods
    for introspection too; introspection never accepts ``none``.

    Adds ``registration_endpoint`` only while
    ``OAUTH_SERVER["DCR_ALLOWED_REDIRECT_URIS"]`` is non-empty (the listed
    route exists only then). Stock DOT would add it on ``DCR_ENABLED``,
    which ``FIXED`` keeps ``False``, so it never gets in here by itself.
    """

    def get(self, request, *args, **kwargs):
        if not oauth2_settings.OIDC_ISS_ENDPOINT:
            # Stock DOT would derive the issuer from the Host header.
            raise ImproperlyConfigured("STAPEL_AUTH['OAUTH_SERVER']['ISSUER'] is not set (stapel_auth.E011)")
        response = super().get(request, *args, **kwargs)
        data = json.loads(response.content)
        methods = data.get("introspection_endpoint_auth_methods_supported")
        if methods is not None:
            data["introspection_endpoint_auth_methods_supported"] = [m for m in methods if m != "none"]
        if server_config()["DCR_ALLOWED_REDIRECT_URIS"]:
            registration_url = self._get_endpoint_url(request, "register-client")
            if registration_url:
                data["registration_endpoint"] = registration_url
        response.content = json.dumps(data).encode()
        return response
