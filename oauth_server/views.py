"""Views of the authorization server.

The authorize view is django-oauth-toolkit's stock view and template with
these changes; the consent page proper is a later slice.

- GET never issues an authorization response: stock DOT answers a GET with a
  code when the application row has ``skip_authorization`` or when the
  client's ``approval_prompt=auto`` meets a live token. Here consent is always
  an explicit POST; the GET renders the consent page.
- A client's ``approval_prompt`` parameter is dropped as well.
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
  cookie and obtain a longer-lived grant, until grants are bound to the
  first-party session (the connections slice). With core's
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
import hashlib
import json
import re
from urllib.parse import unquote_plus

from django.contrib.auth.hashers import check_password, get_hasher, identify_hasher, make_password
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.core.signals import setting_changed
from django.http import JsonResponse
from django.utils.crypto import constant_time_compare, get_random_string
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from oauth2_provider.compat import login_not_required
from oauth2_provider.models import get_access_token_model, get_application_model
from oauth2_provider.oauth2_backends import _add_iss_to_redirect
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views import AuthorizationView as DotAuthorizationView
from oauth2_provider.views import OAuthServerMetadataView as DotServerMetadataView
from oauth2_provider.views import RevokeTokenView as DotRevokeTokenView
from oauth2_provider.views import TokenView as DotTokenView

from .checks import mount_refusal
from .config import SERVED_GRANT_TYPES
from .validators import principal_refusal, server_config, storable_text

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

    def dispatch(self, request, *args, **kwargs):
        refusal = serving_refusal()
        if refusal:
            raise ImproperlyConfigured(
                "The authorization server refuses to serve:\n  " + "\n  ".join(refusal)
            )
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


class AuthorizationView(ServedByPosture, DotAuthorizationView):
    def dispatch(self, request, *args, **kwargs):
        # stapel-core's CsrfExemptAPIMiddleware keys on this exact test.
        if "/api/" in request.path:
            raise ImproperlyConfigured(
                f"The authorization server must not be served under '/api/' ({request.path!r}): "
                "the consent form loses its CSRF protection there (stapel_auth.E019)."
            )
        scheme = request.META.get("HTTP_AUTHORIZATION", "").split(" ", 1)[0]
        if scheme.lower() == "bearer":
            undo_login_of_this_request(request)
            raise PermissionDenied(
                "The authorization endpoint takes the resource owner from the first-party cookie "
                "identity; a bearer header is refused."
            )
        if request.user.is_authenticated and principal_refusal(request.user):
            raise PermissionDenied("This account may not authorize clients.")
        return super().dispatch(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        if "approval_prompt" in request.GET:
            request.GET = request.GET.copy()
            request.GET.pop("approval_prompt")
        try:
            return super().get(request, *args, **kwargs)
        except _ConsentRequired:
            # DOT took its skip_authorization / auto-approval branch; the
            # context it built is complete, render the consent page instead.
            return self.render_to_response(self.get_context_data(**self.oauth2_data))

    def create_authorization_response(self, request, scopes, credentials, allow):
        if request.method != "POST":
            raise _ConsentRequired()
        return super().create_authorization_response(request, scopes, credentials, allow)

    def redirect(self, redirect_to, application):
        return super().redirect(_add_iss_to_redirect(redirect_to, oauth2_settings.OIDC_ISS_ENDPOINT), application)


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
        return super().post(request, *args, **kwargs)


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


_dummy_hashes: dict[str, str] = {}


def _dummy_secret_hash() -> str:
    """A hash of a random secret under the current default hasher: checked
    against when there is no real client secret to check, so a refusal costs
    the same either way."""
    algorithm = get_hasher().algorithm
    if algorithm not in _dummy_hashes:
        _dummy_hashes[algorithm] = make_password(get_random_string(32))
    return _dummy_hashes[algorithm]


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
@method_decorator(never_cache, name="dispatch")
class IntrospectionView(ServedByPosture, View):
    """RFC 7662 introspection for the configured resource servers only.

    - POST only, token in the body.
    - The caller authenticates as a confidential client (HTTP Basic, or
      ``client_id`` + ``client_secret`` in the body) whose client_id is a key
      of ``OAUTH_SERVER["RESOURCE_SERVERS"]``. No bearer-token caller, no
      public client, never an empty secret. Anything else: 401.
    - ``active: true`` only for a live access token whose audience holds the
      caller's resource and whose user is active; everything else is
      ``{"active": false}``. ``aud`` lists the caller's resource only.
    - HTTP Basic credentials are form-urlencoded (RFC 6749 §2.3.1): a secret
      holding ``+`` or ``%`` must be sent encoded.
    - Every refusal after the credentials are read costs one secret-hash
      verification, a dummy one when the client id is unknown or unlisted.
    """

    http_method_names = ["post", "options"]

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

    def _caller_resource(self, request) -> str | None:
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
        matched = _check_secret(secret, application.client_secret if eligible else _dummy_secret_hash())
        if not (eligible and matched):
            return None
        return servers[client_id]

    def post(self, request, *args, **kwargs):
        resource = self._caller_resource(request)
        if resource is None:
            return _oauth_error("invalid_client", 401, **{"WWW-Authenticate": 'Basic realm="introspection"'})
        token_value = request.POST.get("token")
        if not token_value:
            return _oauth_error("invalid_request", 400)
        token = (
            get_access_token_model()
            .objects.select_related("user", "application")
            .filter(token_checksum=hashlib.sha256(token_value.encode("utf-8")).hexdigest())
            .first()
        )
        if (
            token is None
            or not token.is_valid()
            or resource not in (token.resource or [])
            or principal_refusal(token.user)
        ):
            return JsonResponse({"active": False})
        data = {
            "active": True,
            "scope": token.scope,
            "exp": int(calendar.timegm(token.expires.timetuple())),
            # Only the caller's own resource: a resource server does not learn
            # which other resources the token is also valid for.
            "aud": [resource],
        }
        if token.application:
            data["client_id"] = token.application.client_id
        if token.user:
            data["username"] = token.user.get_username()
        return JsonResponse(data)


class ServerMetadataView(ServedByPosture, DotServerMetadataView):
    """RFC 8414 document; issuer and endpoint URLs come from ``ISSUER`` only.

    Stock DOT advertises the token endpoint's client authentication methods
    for introspection too; introspection never accepts ``none``.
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
        response.content = json.dumps(data).encode()
        return response
