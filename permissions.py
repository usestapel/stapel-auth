from rest_framework import permissions
from stapel_core.django.openapi.contract import Credential
from django.utils import timezone
from .models import ServiceAPIKey
import logging

logger = logging.getLogger(__name__)


# ── Enroll-only sessions (workspaces-org-program §C2) ────────────────────────
#
# The first-login mfa_enroll intermediate mints a LIMITED access token with
# the JWT claim ``enroll_only`` (see mfa.views.MfaEnrollViewSet.exchange).
# Auth has no scope machinery, so the restriction is expressed the DRF way:
# ``DenyEnrollOnly`` rides in ``permission_classes`` of every authenticated
# view (AND-composed after IsAuthenticated), with a central allowlist of the
# only actions an enroll session may perform — TOTP setup/confirm, passkey
# registration, and logout.

#: (view class name, viewset action) pairs an enroll-only session may call.
ENROLL_ONLY_ALLOWED_ACTIONS = frozenset({
    ("TOTPViewSet", "setup"),
    ("TOTPViewSet", "confirm_setup"),
    ("PasskeyViewSet", "register_begin"),
    ("PasskeyViewSet", "register_complete"),
    ("AuthViewSet", "logout"),
})


def is_enroll_only_request(request) -> bool:
    """Whether the request authenticated with an ``enroll_only`` token."""
    return bool(_access_payload(request).get("enroll_only"))


def _access_payload(request) -> dict:
    """The claims of the access token the request presented, ``{}`` if none.

    Reads the claim from the access token the (already-run) authentication
    layer validated — the signature was verified there, so a plain decode
    suffices here; a request that failed authentication never gets past
    ``IsAuthenticated`` to a decision that depends on this claim.
    """
    from stapel_core.django.jwt.provider import jwt_provider
    from stapel_core.django.jwt.utils import extract_jwt_from_request

    try:
        access_token, _ = extract_jwt_from_request(request)
        if not access_token:
            return {}
        return jwt_provider.handler.decode_token(access_token, verify=False) or {}
    except Exception:
        # An unreadable/undecodable token cannot be an enroll session (and
        # it never authenticated either) — the guard must not preempt the
        # view's own error handling with a 500 from check_permissions.
        return {}


def _enroll_token_current(request) -> bool:
    """Whether the account still has the password it had when this enroll-only
    token was issued. It has no session row that could be revoked."""
    from django.utils.crypto import constant_time_compare

    from .password.services import FirstLoginPolicyService

    return constant_time_compare(
        str(_access_payload(request).get("enroll_credential") or ""),
        FirstLoginPolicyService.credential_digest(request.user),
    )


class DenyEnrollOnly(permissions.BasePermission):
    """Deny enroll-only sessions everywhere except the enrollment surface.

    Passes silently for normal sessions. For an ``enroll_only`` token it
    consults :data:`ENROLL_ONLY_ALLOWED_ACTIONS` and otherwise raises the
    structured 403 ``error.403.mfa_enrollment_required`` (via
    StapelServiceError → stapel_exception_handler), telling the client
    exactly why the surface is closed.
    """

    def has_permission(self, request, view):
        if not is_enroll_only_request(request):
            return True
        key = (type(view).__name__, getattr(view, "action", None))
        if key in ENROLL_ONLY_ALLOWED_ACTIONS and (
            key[1] == "logout" or _enroll_token_current(request)
        ):
            return True
        from stapel_core.django.api.errors import StapelServiceError

        from .errors import ERR_403_MFA_ENROLLMENT_REQUIRED

        raise StapelServiceError(403, ERR_403_MFA_ENROLLMENT_REQUIRED)


def _refresh_cookie_scheme() -> dict:
    from stapel_core.django.jwt.utils import jwt_cookie_names

    return {
        "type": "apiKey",
        "in": "cookie",
        "name": jwt_cookie_names()[1],
        "description": "Refresh token cookie set by login and by every refresh.",
    }


#: The refresh cookie as an OpenAPI security scheme. Token refresh reads it in
#: the view body; no authenticator sees it, and an access token does not do.
REFRESH_COOKIE_CREDENTIAL = Credential("JWTRefreshCookieAuth", _refresh_cookie_scheme)

#: A service API key (``X-API-KEY``), checked by :class:`IsServiceAPIKey`.
SERVICE_API_KEY_CREDENTIAL = Credential(
    "ServiceAPIKeyAuth",
    {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-KEY",
        "description": "Service-to-service API key (ServiceAPIKey).",
    },
)


class IsServiceAPIKey(permissions.BasePermission):
    """
    Permission class to check if request has valid service API key
    """

    def has_permission(self, request, view):
        # Check for API key in header
        api_key = request.headers.get('x-api-key')

        if not api_key:
            return False

        try:
            service_key = ServiceAPIKey.objects.get(key=api_key, is_active=True)

            # Update last used timestamp
            service_key.last_used_at = timezone.now()
            service_key.save(update_fields=['last_used_at'])

            # Attach service to request for later use
            request.service = service_key

            return True
        except ServiceAPIKey.DoesNotExist:
            logger.warning(f"Invalid API key attempt: {api_key[:10]}...")
            return False


class IsStaffOrServiceAPIKey(permissions.BasePermission):
    """A staff session or a valid service API key — the admin-broker surface.

    Written as a permission class, not as an ``if`` inside one handler, so
    that the class-level answer to "who may call this?" is the real one.
    ``AdminUserViewSet`` used to declare ``AllowAny`` and keep the staff /
    service-key check in the body of ``create_user``: correct for that one
    action, and open for every action added next to it.
    """

    def has_permission(self, request, view):
        if IsServiceAPIKey().has_permission(request, view):
            return True
        user = getattr(request, 'user', None)
        if user is not None and user.is_authenticated and user.is_staff:
            return True
        # Structured 403, exactly what the in-handler check returned. Letting
        # DRF answer would turn an anonymous call into a 401 ("authenticate
        # and retry"), which is wrong advice for a surface no ordinary
        # session can reach, and a change of contract for existing clients.
        from stapel_core.django.api.errors import ERR_403_FORBIDDEN, StapelServiceError

        raise StapelServiceError(403, ERR_403_FORBIDDEN)


class IsInternalService(permissions.BasePermission):
    """
    Permission class for internal service-to-service communication
    """

    def has_permission(self, request, view):
        from django.conf import settings

        # Check for internal service key
        internal_key = request.headers.get('x-internal-service-key')

        if not internal_key:
            return False

        if internal_key == settings.INTERNAL_SERVICE_KEY:
            return True

        logger.warning("Invalid internal service key attempt")
        return False


class IsOwnerOrReadOnly(permissions.BasePermission):
    """
    Object-level permission to only allow owners of an object to edit it.
    """

    def has_object_permission(self, request, view, obj):
        # Read permissions are allowed to any request
        if request.method in permissions.SAFE_METHODS:
            return True

        # Write permissions are only allowed to the owner
        return obj.user == request.user
