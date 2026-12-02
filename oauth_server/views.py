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
- The resource owner is the session user only: a request carrying a bearer
  ``Authorization`` header is refused (stapel-core's ``JWTAuthMiddleware``
  would otherwise log in whoever a first-party JWT in that header names). A
  signed-in user who is not active is refused (403), whatever the session
  backend lets through.

The token view answers ``unsupported_grant_type`` for any grant other than
``authorization_code`` and ``refresh_token`` before DOT sees the request
(stock DOT serves every grant a row allows, and its device-code branch reads
a missing parameter into a 500).

Introspection is this module's own view (RFC 7662), not DOT's.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import json
from urllib.parse import unquote_plus

from django.contrib.auth.hashers import check_password, identify_hasher
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.http import JsonResponse
from django.utils.crypto import constant_time_compare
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
from oauth2_provider.views import TokenView as DotTokenView

from .config import SERVED_GRANT_TYPES
from .validators import principal_refusal, server_config


class _ConsentRequired(Exception):
    """Raised instead of issuing an authorization response on a GET."""


class AuthorizationView(DotAuthorizationView):
    def dispatch(self, request, *args, **kwargs):
        # stapel-core's CsrfExemptAPIMiddleware keys on this exact test.
        if "/api/" in request.path:
            raise ImproperlyConfigured(
                f"The authorization server must not be served under '/api/' ({request.path!r}): "
                "the consent form loses its CSRF protection there (stapel_auth.E019)."
            )
        scheme = request.META.get("HTTP_AUTHORIZATION", "").split(" ", 1)[0]
        if scheme.lower() == "bearer":
            raise PermissionDenied("The authorization endpoint knows the resource owner from the session only.")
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


class TokenView(DotTokenView):
    def post(self, request, *args, **kwargs):
        if request.POST.get("grant_type") not in SERVED_GRANT_TYPES:
            return _oauth_error("unsupported_grant_type", 400)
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
class IntrospectionView(View):
    """RFC 7662 introspection for the configured resource servers only.

    - POST only, token in the body.
    - The caller authenticates as a confidential client (HTTP Basic, or
      ``client_id`` + ``client_secret`` in the body) whose client_id is a key
      of ``OAUTH_SERVER["RESOURCE_SERVERS"]``. No bearer-token caller, no
      public client, never an empty secret. Anything else: 401.
    - ``active: true`` only for a live access token whose audience holds the
      caller's resource and whose user is active; everything else is
      ``{"active": false}``.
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
        if not isinstance(servers, dict) or client_id not in servers:
            return None
        Application = get_application_model()
        # A plain lookup, never DOT's CIMD-resolving one: a URL client_id
        # must not make this endpoint fetch anything.
        application = Application.objects.filter(client_id=client_id).first()
        if application is None or application.client_type != Application.CLIENT_CONFIDENTIAL:
            return None
        if not _check_secret(secret, application.client_secret or ""):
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
            "aud": list(token.resource),
        }
        if token.application:
            data["client_id"] = token.application.client_id
        if token.user:
            data["username"] = token.user.get_username()
        return JsonResponse(data)


class ServerMetadataView(DotServerMetadataView):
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
