"""OTP authentication views: email/phone OTP, OAuth callbacks, authenticator change."""

import logging

from django.conf import settings
from django.contrib.auth import get_user_model
from drf_spectacular.utils import (
    OpenApiExample,
    extend_schema,
    extend_schema_view,
    inline_serializer,
)
from rest_framework import permissions, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response
from stapel_core.django.api.permissions import (
    ANONYMOUS_DENIED,
    IsNotAnonymousUser,
)
from stapel_core.django.errors import (
    ERR_400_BAD_REQUEST,
    ERR_401_UNAUTHORIZED,
    StapelErrorResponse,
    StapelResponse,
    error_429_rate_limit,
    error_500_internal,
)
from stapel_core.django.openapi import (
    StapelErrorSerializer,
)
from stapel_core.django.openapi.contract import accepts_credentials

from stapel_auth.attribution import (
    attribution_from_query,
    from_state as attribution_from_state,
    lenient_signup_attribution,
    record_signup_attribution,
    to_state as attribution_to_state,
)
from stapel_auth import flow_binding
from stapel_auth.errors import *
from stapel_auth.hosts import frontend_url_for
from stapel_auth.mfa.dto import TOTPChallengeResponse, TOTPChallengeStatus
from stapel_auth.mfa.serializers import (
    TOTPChallengeResponseSerializer,
)
from stapel_auth.models import LoginAttempt, MergeSource
from stapel_auth.oauth.serializers import OAuthSerializer
from stapel_auth.oauth.services import OAuthService
from stapel_auth.otp.dto import (
    DelayedCancelResponse,
    DelayedInitiateResponse,
    DelayedStatusResponse,
    InstantRequestNewResponse,
    InstantRequestOldResponse,
    InstantVerifyOldResponse,
    OtpSentResponse,
)
from stapel_auth.otp.serializers import (
    AnonymousAuthSerializer,
    DelayedCancelResponseSerializer,
    DelayedChangeCancelSerializer,
    DelayedChangeInitiateSerializer,
    DelayedChangeRequestNewSerializer,
    DelayedInitiateResponseSerializer,
    DelayedStatusResponseSerializer,
    EmailAuthRequestSerializer,
    EmailAuthVerifySerializer,
    ForCurrentAccountMixin,
    InstantChangeRequestNewSerializer,
    InstantChangeRequestOldSerializer,
    InstantChangeVerifyNewSerializer,
    InstantChangeVerifyOldSerializer,
    InstantRequestNewResponseSerializer,
    InstantRequestOldResponseSerializer,
    InstantVerifyOldResponseSerializer,
    OtpSentResponseSerializer,
    PhoneAuthRequestSerializer,
    PhoneAuthVerifySerializer,
)
from stapel_auth.otp.services import (
    AuthenticatorChangeService,
    EmailVerificationService,
    PhoneVerificationService,
    merge_anonymous_into,
    needs_real_code,
    promote_anonymous_session,
    spoken_for,
)
from stapel_auth.registration import (
    BEHAVIOR_REQUEST,
    BEHAVIOR_SILENT,
    RegistrationClosed,
    closed_behavior,
    registration_open,
    require_registration_open,
)
from stapel_auth.sessions.dto import (
    TOKENS_EXAMPLE,
    USER_EXAMPLE,
    AuthResponse,
    AuthStatus,
    LogoutResponse,
    TokenPairResponse,
    TokenVerifyResponse,
)
from stapel_auth.sessions.serializers import (
    AuthResponseSerializer,
    LoginResponseSerializer,
    LogoutRequestSerializer,
    LogoutResponseSerializer,
    TokenVerifyResponseSerializer,
    TokenVerifySerializer,
    UserSerializer,
)
from stapel_auth.signup import notify_user_signed_up
from stapel_auth.signup_context import signup_context_from_body, signup_context_from_query
from stapel_auth.accounts import (
    PROMOTED,
    account_for_proof,
    holder_for_proof,
    claim_by_proof,
    contact_reserved,
    contact_taken,
    contact_transaction,
    credentials_removed,
    create_account,
    lock_active,
    mark_released,
    proof_params,
    release_contact,
    save_account,
    users_by_contact,
    was_released_elsewhere,
)

logger = logging.getLogger(__name__)

#: The flow_binding name of the OAuth redirect flow, and how long it may take.
_OAUTH_FLOW = "oauth"
_OAUTH_STATE_TTL = 600


def _current_account_error(request):
    """The refusal of a contact request or proof made for the wrong account,
    or ``None``. Called before the body is validated, so that neither a code
    nor a captcha answer is spent.

    An account that is signed in goes on only with ``for_current_account:
    true``. Anything else is a sign-in form in a browser that holds somebody's
    session (two fronts can share its cookies): 409, or the contact typed there
    would become a way into that account. For anybody else:

    - ``for_current_account: true`` is refused. So is a guest's: its proof can
      end in another account.
    - an ``Authorization: Bearer`` that authenticated nobody is refused. The
      other public routes ignore such a token; here the answer would open or
      create an account beside the caller's own.
    - a refresh cookie of a live session means "signed in, access expired" and
      is refused, unless the body says ``for_current_account: false``: that is
      a sign-in screen. With a dead cookie the caller is signed out.
    """
    from stapel_core.django.jwt.utils import extract_jwt_from_request

    from stapel_auth.sessions.services import SessionService

    user = request.user
    signed_in = bool(user and user.is_authenticated)
    asked = ForCurrentAccountMixin.for_current_account_in(request.data)
    if signed_in and not user.is_anonymous:
        return None if asked is True else StapelErrorResponse(409, ERR_409_ALREADY_SIGNED_IN)
    live = SessionService.is_live_refresh(extract_jwt_from_request(request)[1])
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    key = None
    if asked is True:
        key = ERR_401_SIGN_IN_REQUIRED
    elif signed_in:
        return None
    elif scheme.lower() == "bearer" and token.strip():
        key = ERR_401_UNAUTHORIZED
    elif live and asked is not False:
        key = ERR_401_UNAUTHORIZED
    if key and live:
        # Nor may it delete the refresh cookie the caller is told to use,
        # because the access cookie beside it is dead.
        request._request._jwt_clear_cookies = False
    if key or asked is False:
        # stapel-core's middleware may have renewed the access cookie of the
        # lapsed session on the way in; it must not reach the browser, neither
        # with a 401 nor over the cookies of the account being opened.
        request._request._jwt_skip_cookie_update = True
    return StapelErrorResponse(401, key) if key else None


class OAuthEmailNotVerified(Exception):
    """OAuth email matches an existing account but the provider did not
    verify it — auto-merge would be an account-takeover vector."""


def _would_register(existing_user, request_user) -> bool:
    """Would this OTP target end in a NEW account (#86)?

    Two callers are NOT registering and must never be gated: an address that
    already belongs to somebody (that is a login, or a merge for a guest),
    and an authenticated non-anonymous caller (that is an email/phone change
    on their own account). Everything else — no account yet, caller is
    unauthenticated or on a guest session — creates one, either fresh or by
    promoting the guest row.
    """
    if existing_user is not None:
        return False
    return not (request_user is not None and not request_user.is_anonymous)


def _registration_closed_verify_response():
    """The refusal a */verify handler returns when registration is closed.

    Under ``'silent'`` this must be indistinguishable from a wrong code —
    the whole point of that mode is that the endpoint answers strangers and
    members alike (registration.py). Reaching it at all means the stranger
    presented the right code for a message that was never delivered, so the
    coarse ``invalid_code`` (no attempts counter) is what is left; the other
    two modes name the real reason.
    """
    if closed_behavior() == BEHAVIOR_SILENT:
        return StapelErrorResponse(400, ERR_400_INVALID_CODE)
    return StapelErrorResponse(403, ERR_403_REGISTRATION_CLOSED)


def _sanitize_redirect_after(value: str) -> str:
    """Allow a relative path, or an absolute URL on a host this deployment serves.

    An unvalidated value here is an open redirect, and (worse) the OAuth
    callback used to append session tokens to it — full token exfiltration
    to an attacker-chosen host.

    The allowlist is ``stapel_auth.hosts.allowed_return_origins()``:
    ``FRONTEND_URL``'s own origin plus every origin in the site registry, so a
    deployment serving two brands can finish a flow on either. Membership is
    tested on the **parsed** ``scheme://netloc`` and by equality — a prefix
    test would accept ``https://example.com.attacker.test/``, which is
    somebody else's site whose name happens to start with ours.

    ``https`` only, with one exception kept deliberately: ``FRONTEND_URL``'s
    own scheme, which is how ``http://localhost:3000`` stays usable in local
    development without opening the door to ``http://<registered host>/``.
    """
    from stapel_auth.hosts import safe_return_target

    if not value:
        return ""
    safe = safe_return_target(value)
    if safe:
        return safe
    logger.warning("Rejected oauth redirect_after target: %r", value)
    return ""


def _with_oauth_outcome(url: str, auth_status, provider: str, user) -> str:
    """Append the outcome of an OAuth round-trip to a sanitized redirect target.

    `auth_status` is the only way the SPA can tell a registration from a login
    — same button, same redirect, and the answer exists only on the server.
    `provider` rides along because the landing page otherwise has no idea
    which button started the flow. Neither is a credential. What the proof
    changed on *user* follows (``accounts.proof_params``), named as in
    ``AuthResponse``; absent means nothing.
    """
    from stapel_auth.hosts import with_query

    return with_query(
        url, {"auth_status": auth_status.value, "provider": provider, **proof_params(user)}
    )


User = get_user_model()


def _notify_user_registered(user, request=None, language=None, display_name=None) -> None:
    """Fan out the registration milestone.

    1. stapel_core.signals.user_registered — in-process extension point.
    2. stapel_core.comm.emit("user.registered") — cross-module/cross-service
       action with the same payload the legacy bus publish carried.
    Failures are logged, never raised — registration must not fail because a
    listener/broker is down.

    The event is written with the account. The signal is sent after the
    transaction commits: a receiver is host code, and inside it a query that
    fails would undo the account even when the exception is caught, other
    connections would not see the row, and the contact would stay locked.
    """
    from django.db import router, transaction

    def send_signal():
        try:
            from stapel_core.signals import user_registered

            user_registered.send(sender=user.__class__, user=user, request=request)
        except Exception:
            logger.exception("user_registered signal failed for user %s", user.id)

    transaction.on_commit(
        send_signal, using=router.db_for_write(user.__class__, instance=user), robust=True
    )

    try:
        from stapel_core.comm import emit

        # Emit inside its OWN atomic block so this best-effort fan-out is
        # honest in BOTH request modes. Under ATOMIC_REQUESTS=True the caller
        # runs inside the request transaction; a failing emit there marks that
        # transaction rollback-only (comm/actions.py), so swallowing the
        # exception would NOT save registration — the next DB query raises
        # TransactionManagementError and the whole request (created user
        # included) rolls back with a 500. Wrapping emit in a nested atomic
        # isolates the failure to a savepoint: Django rolls that savepoint
        # back and clears needs_rollback, leaving the request transaction
        # healthy. In autocommit mode the block is the outermost atomic and
        # behaves identically. Being inside an atomic also silences the
        # emit-outside-atomic runtime guard's per-registration WARNING spam.
        with transaction.atomic():
            emit(  # emit-check: ok — best-effort fan-out wrapped in its own atomic; the user is already saved by the caller, this helper has no local ORM write, and the swallow + savepoint isolation mean a broker/outbox/schema failure never fails registration in either request mode
                "user.registered",
                {
                    "user_id": str(user.id),
                    "auth_type": user.auth_type or "unknown",
                    "email": user.email,
                    # Only OAuth populates User.avatar today
                    # (_resolve_oauth_user); "" normalizes to None so the
                    # schema's ["string", "null"] holds for every auth_type.
                    "avatar_url": user.avatar or None,
                    # Dead-reckoning hint like avatar_url: auth stores no
                    # language field — only login-grant provisioning passes
                    # one today (workspaces-org-program §B3).
                    "language": language or None,
                    # Dead-reckoning hint like language: only org
                    # provisioning (auth.provision_user, §C1) passes one.
                    "display_name": display_name or None,
                    # Whether this milestone is a GUEST account's. Always
                    # present, on every path, so a listener can branch on it
                    # without `.get(..., False)` — an absent key would make a
                    # typo read as "not a guest", which is the wrong way for
                    # a flag whose job is suppressing mail to an account that
                    # has no address. Not derivable from `auth_type`:
                    # `promote_anonymous_session` rewrites that field on the
                    # SAME row when the guest attaches an anchor, so a
                    # consumer storing "auth_type == anonymous" would be
                    # holding a fact with an expiry date on it.
                    "is_anonymous": bool(getattr(user, "is_anonymous", False)),
                },
                key=str(user.id),
                service="auth",
            )
    except Exception:
        logger.exception("Failed to emit user.registered for user %s", user.id)


def _rewrites_a_verified_authenticator(user, field, verified_flag, new_value) -> bool:
    """Whether applying *new_value* would overwrite a PROVEN authenticator.

    A single OTP to a NEW address proves the caller controls that address.
    It proves nothing about the address already on the account — so it is
    enough to SET a first authenticator, and not enough to REPLACE one.

    Letting it replace one is account takeover with extra steps: whoever
    holds a live session (a stolen JWT, a borrowed unlocked phone, an XSS)
    rewrites the recovery address to their own and the real owner can never
    get back in — no code was ever sent to the address they still control.
    Proving the current authenticator is what the request-old → verify-old →
    ``change_token`` flow in this module exists for (audit F4).

    True only when there IS something to protect: a non-empty current value
    that the account has actually verified, differing from the new one.
    Re-verifying the same value, or setting one where none is verified, is
    the legitimate single-step case and stays.
    """
    if not getattr(user, verified_flag, False):
        return False
    current = (getattr(user, field, "") or "").strip()
    if not current:
        return False
    incoming = (new_value or "").strip()
    if field == "email":
        return current.casefold() != incoming.casefold()
    return current != incoming


def _anonymous_mint_budget_spent(client_ip: str) -> int:
    """Spend one guest-minting slot for *client_ip*; retry-after when empty.

    ``POST /anonymous/`` is unauthenticated by design and hands out a real
    User row plus a JWT on every call, with a caller-supplied ``device_id``
    as the only dedup — a faucet anyone could hold open, growing the user
    table and the session table at request speed. A rolling hourly budget per
    client caps that without touching the legitimate flow: a guest mints once
    and then carries the session.

    Returns ``0`` while budget remains (and consumes a slot), otherwise the
    number of seconds until the window rolls over. ``0`` for the setting
    disables the limit entirely.
    """
    from django.core.cache import cache

    from stapel_auth.conf import auth_settings

    limit = auth_settings.ANONYMOUS_RATE_LIMIT_PER_HOUR or 0
    if limit <= 0:
        return 0
    from stapel_auth.counters import bump

    window = 60 * 60
    key = f'anon_mint_rate:{client_ip or "unknown"}'
    if bump(key, window) > limit:
        # cache.ttl is a django-redis extension; locmem has no ttl to read.
        ttl = cache.ttl(key) if hasattr(cache, 'ttl') else 0
        return max(int(ttl or 0), 1)
    return 0


# ── Sub-package cross-imports ─────────────────────────────────────────────────
from stapel_auth.sessions.guard import (
    SessionIssuanceDenied,
    SessionPath,
    account_disabled_error,
    audited_refusal,
    denial_redirect_url,
)
from stapel_auth.sessions.services import current_session, inherit
from stapel_auth.sessions.views import (
    _CH_HINTS,
    _add_login_hints,
    _issue_session_tokens,
)
from stapel_auth.utils import (
    SerializerSeamsMixin,
    mask_email,
    mask_phone,
    require_object_body,
)
from stapel_auth.permissions import DenyEnrollOnly


#: What `/email/verify/` and `/phone/verify/` answer to a wrong code, and when.
#:
#: One block, shared by both endpoints, because a consumer doc that described
#: this ladder in prose got it wrong in exactly the way two independent limits
#: invite: it listed 422 and 423 side by side as if either might come back for
#: "too many wrong codes", leaving a client no rule for which to render. They
#: are different limits with different keys, different counters and different
#: durations, and which one a caller meets is decided by *how* the guesses were
#: spread — not by how many there were.
_WRONG_CODE_LADDER = """
**Wrong codes — 400, then 422 or 423.** Two independent limits guard this
endpoint, and they are not interchangeable:

- `400 error.400.invalid_code_attempts` (`params.attempts_remaining`) — the
  code in the user's hands still has budget. Keep the input open.
  `attempts_remaining` is the smaller of that code's budget and the failures
  left before the next cross-code lockout tier, so it never promises guesses
  a 423 would cut short.
- `422 error.422.blocked` (`params.retry_after_minutes`) — that ONE code's own
  budget is spent: the `OTP_MAX_ATTEMPTS`-th wrong guess (default 5) against a
  single code destroys it and blocks the identifier for `OTP_BLOCK_DURATION`
  (default 10 minutes). For that window every call here answers 422 — the
  correct code included. Requesting a new code is refused too, as 429 while
  the 30-second resend cooldown is still running and as 422 after it.
- `423 error.423.account_locked` (`params.retry_after_minutes`) — the
  CROSS-code failure counter crossed a tier: by default 5, 10 or 20 failures
  within an hour lock the identifier for 15 minutes, 1 hour and 24 hours
  (`LOCKOUT_THRESHOLDS`, `LOCKOUT_WINDOW`; empty thresholds disable it). Only wrong
  codes that were actually checked advance it, so this tier is reached by
  spreading guesses over RE-REQUESTED codes; emptying one code's budget meets
  422 first (the counter stops one short). The lock is consulted before the
  code is, so while it stands the endpoint answers 423 without looking at the
  code at all.
- `503 error.503.verification_unavailable` — the store behind either limit
  could not answer. Not a rejection: nothing was checked.

A successful verification clears the cross-code counter and the lock.
"""


@extend_schema_view(
    email_request=extend_schema(tags=["Email Auth"]),
    email_verify=extend_schema(tags=["Email Auth"]),
    phone_request=extend_schema(tags=["Phone Auth"]),
    phone_verify=extend_schema(tags=["Phone Auth"]),
    anonymous=extend_schema(tags=["Anonymous Auth"]),
    oauth_login=extend_schema(tags=["OAuth"]),
    oauth_authorize=extend_schema(tags=["OAuth"]),
    oauth_callback=extend_schema(tags=["OAuth"]),
    logout=extend_schema(tags=["Session"]),
    me=extend_schema(tags=["User"]),
    verify_token=extend_schema(tags=["Token"]),
)
class AuthViewSet(SerializerSeamsMixin, viewsets.GenericViewSet):
    """
    ViewSet for authentication operations
    """

    # DenyEnrollOnly alone: the public actions stay public (it passes for
    # non-enroll requests), while an enroll-only session is cut down to the
    # logout pair via the central allowlist (permissions.py, org-program C2).
    permission_classes = [DenyEnrollOnly]

    # Overridable serializer seams (see SerializerSeamsMixin).
    email_request_serializer_class = EmailAuthRequestSerializer
    email_verify_request_serializer_class = EmailAuthVerifySerializer
    phone_request_serializer_class = PhoneAuthRequestSerializer
    phone_verify_request_serializer_class = PhoneAuthVerifySerializer
    anonymous_request_serializer_class = AnonymousAuthSerializer
    otp_sent_response_serializer_class = OtpSentResponseSerializer
    auth_response_serializer_class = AuthResponseSerializer
    totp_challenge_response_serializer_class = TOTPChallengeResponseSerializer
    logout_response_serializer_class = LogoutResponseSerializer
    me_response_serializer_class = UserSerializer
    oauth_login_request_serializer_class = OAuthSerializer
    logout_request_serializer_class = LogoutRequestSerializer
    verify_token_request_serializer_class = TokenVerifySerializer
    token_verify_response_serializer_class = TokenVerifyResponseSerializer

    def get_client_ip(self, request):
        """The caller's IP, as the deployment has declared it can be known.

        Delegates to :func:`stapel_core.security.client_ip`: ``REMOTE_ADDR``
        unless the deployment names a proxy-set header in
        ``STAPEL_SECURITY["TRUSTED_PROXY_HEADER"]``.

        Never read ``X-Forwarded-For`` by hand here. Any client can send that
        header, and behind an *appending* proxy (nginx
        ``$proxy_add_x_forwarded_for``) the leftmost element is whatever the
        client wrote — which is exactly what this method used to return. That
        value keys the anonymous-mint budget, the lockout counters and every
        audit row, so rotating one header reset all three (audit F6).
        """
        from stapel_core.security import client_ip

        return client_ip(request)

    def log_login_attempt(self, identifier, attempt_type, request):
        """Log login attempt"""
        try:
            LoginAttempt.objects.create(
                identifier=identifier,
                attempt_type=attempt_type,
                ip_address=self.get_client_ip(request),
                user_agent=request.headers.get("user-agent", ""),
            )
        except Exception as e:
            logger.error(f"Failed to log login attempt: {e}")

    @extend_schema(
        description="""Request email verification code (OTP).

**Notes:**
- OTP codes expire after 10 minutes
- Rate limited to 1 request per 30 seconds per email/device
- If authenticated non-anonymous user requests OTP for an email already registered to another account, returns 409 Conflict
- If the caller already has a VERIFIED email, requesting a code for a different one returns 403 `error.403.change_requires_current` — replacing a verified authenticator goes through the email change flow, which proves the current address first
- Admin accounts (staff/superuser) always receive real OTP even in mock mode for security
- `target` in the 200 body is MASKED (`u***@example.com`) — it is there to show the user which address the code went to, never to echo the address back
- `429 error.429.rate_limit` when the 30-second cooldown or the hourly send budget is not clear yet, `422 error.422.blocked` when it IS clear but the identifier is still blocked for burning a code's attempt budget (see `POST /email/verify/`). The cooldown is checked first, so inside those 30 seconds a blocked identifier is told 429 — the two are a sequence, not a choice
""",
        request=EmailAuthRequestSerializer,
        responses={
            200: OtpSentResponseSerializer,
            400: StapelErrorSerializer,
            401: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            429: StapelErrorSerializer,
            500: StapelErrorSerializer,
        },
        examples=[
            OpenApiExample(
                "Email request",
                value={"email": "user@example.com", "device_id": "device-12345"},
                request_only=True,
            ),
            OpenApiExample(
                "Success response",
                value={
                    "message": "Verification code sent successfully",
                    "target": "u***@example.com",
                },
                response_only=True,
                status_codes=["200"],
            ),
            OpenApiExample(
                "Rate limit error",
                value={
                    "localizable_error": "error.429.rate_limit",
                    "error": "Too many attempts. Try again in 1 minutes.",
                    "params": {
                        "retry_after": 30,
                        "retry_after_minutes": 1,
                        "retry_after_display": "0:30",
                    },
                },
                response_only=True,
                status_codes=["429"],
            ),
        ],
    )
    @accepts_credentials(anonymous=True)  # a declared 401 alone reads as "session only"
    @action(detail=False, methods=["post"], url_path="email/request")
    def email_request(self, request):  # noqa: R007
        """Request email verification code"""
        from stapel_core.django.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings

        if (
            not auth_settings.AUTH_EMAIL_LOGIN
            and not auth_settings.AUTH_EMAIL_REGISTRATION
        ):
            return error_403_forbidden()
        denied = _current_account_error(request)
        if denied is not None:
            return denied
        serializer = self.get_email_request_serializer_class()(data=request.data)
        if serializer.is_valid(raise_exception=True):
            email = serializer.validated_data["email"]
            device_id = serializer.validated_data.get("device_id")

            # Check if authenticated non-anonymous user is requesting OTP for existing email
            request_user = request.user if request.user.is_authenticated else None
            if request_user and not request_user.is_anonymous:
                # Non-anonymous user trying to add/change email
                if contact_taken("email", email, exclude=request_user):
                    return StapelErrorResponse(409, ERR_409_EMAIL_TAKEN)
                # A code to the new address can never apply over a verified
                # one (audit F4) — refuse before spending a send, so the
                # caller is pointed at the change flow instead of at an OTP
                # that is going to be rejected on verify.
                if _rewrites_a_verified_authenticator(
                    request_user, "email", "is_email_verified", email
                ):
                    return StapelErrorResponse(403, ERR_403_CHANGE_REQUIRES_CURRENT)

            # Check if email is reserved by a pending change request
            reserved = contact_reserved("email", email)
            # Only a signed-in account changing its own contact is told the
            # address is reserved. Anybody else gets the ordinary answer and
            # no code (below): a 409 here told a stranger that somebody is
            # moving their account to this email.
            signed_in = request_user is not None and not request_user.is_anonymous
            if reserved and signed_in:
                return StapelErrorResponse(409, ERR_409_EMAIL_RESERVED)

            # Whoever proves an address an account with elevated rights has signs in to it or
            # takes the address off it: never on the mock code.
            # Nor may it put a contact on such an account that is signed in here.
            target_user = holder_for_proof("email", email)
            force_real_otp = needs_real_code("email", email, request_user)
            if force_real_otp:
                logger.info("Account with elevated rights: a real code is sent")

            # Registration gate (#86). Only the branch that would END in a new
            # account is affected: an existing address is a login, and an
            # authenticated non-anonymous caller is changing their own email.
            # Everything else about this handler stays identical, on purpose —
            # see registration.py on the oracle.
            deliver = not reserved
            if _would_register(target_user, request_user) and not registration_open("email"):
                behavior = closed_behavior()
                if behavior == BEHAVIOR_REQUEST:
                    return StapelErrorResponse(403, ERR_403_REGISTRATION_CLOSED)
                if behavior == BEHAVIOR_SILENT:
                    deliver = False

            # Store device_id in session if provided
            if device_id:
                request.session["device_id"] = device_id

            # Send verification code
            verification_service = EmailVerificationService()
            verification = verification_service.send_verification_code(
                email, device_id, force_real_otp=force_real_otp, deliver=deliver
            )

            # Handle different response types
            if isinstance(verification, dict):
                # Error responses from service
                if verification.get("error") == "rate_limit":
                    return error_429_rate_limit(verification.get("retry_after"))
                elif verification.get("error") == "blocked":
                    return StapelErrorResponse(
                        422,
                        ERR_422_BLOCKED,
                        params=retry_params(verification.get("retry_after")),
                    )
            elif verification:
                dto = OtpSentResponse(
                    message="Verification code sent successfully",
                    target=mask_email(email),
                )
                return StapelResponse(
                    self.get_otp_sent_response_serializer_class()(dto),
                    status=status.HTTP_200_OK,
                )

            return StapelErrorResponse(500, ERR_500_SEND_FAILED)

    @extend_schema(
        description="""Verify email and authenticate/register.

**Authentication Flows:**
- **Unauthenticated user + new email** → REGISTERED (new account created)
- **Unauthenticated user + existing email** → LOGGED_IN (login to existing account)
- **Anonymous user + new email** → REGISTERED (anonymous completes registration)
- **Anonymous user + existing email** → MERGED (anonymous merged into existing account)
- **Authenticated user + FIRST email** → MODIFIED (user sets an email the account did not have verified)
- **Authenticated user + a DIFFERENT email over a verified one** → 403 `error.403.change_requires_current` (use the email change flow: it proves the current email first)
- **Invalid/expired code** → REJECTED

**Status values:**
- `REJECTED` - Invalid code, expired code, or blocked
- `REGISTERED` - New account created or anonymous completed registration
- `LOGGED_IN` - Existing user logged in
- `MERGED` - Anonymous user merged into existing account
- `MODIFIED` - Authenticated user set an email with `for_current_account: true`, or re-verified the one already on the account
- `TOTP_REQUIRED` - LOGGED_IN or MERGED into an account with TOTP enabled (`OTP_LOGIN_STEP_UP`, default on): no session yet — pass `challenge_token` to `POST /totp/challenge/verify/`
"""
        + _WRONG_CODE_LADDER,
        request=EmailAuthVerifySerializer,
        responses={
            200: LoginResponseSerializer,
            400: StapelErrorSerializer,
            401: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            423: StapelErrorSerializer,
            503: StapelErrorSerializer,
        },
        examples=[
            OpenApiExample(
                "Email verify request",
                value={"email": "user@example.com", "code": "123456"},
                request_only=True,
            ),
            OpenApiExample(
                "Success - new user registered",
                value={
                    "status": "REGISTERED",
                    "user": USER_EXAMPLE,
                    "tokens": TOKENS_EXAMPLE,
                },
                response_only=True,
                status_codes=["200"],
            ),
            OpenApiExample(
                "Success - existing user logged in",
                value={
                    "status": "LOGGED_IN",
                    "user": USER_EXAMPLE,
                    "tokens": TOKENS_EXAMPLE,
                },
                response_only=True,
                status_codes=["200"],
            ),
            OpenApiExample(
                "Invalid code error",
                value={
                    "localizable_error": "error.400.invalid_code_attempts",
                    "error": "Invalid verification code. 2 attempts remaining.",
                    "params": {"attempts_remaining": 2},
                },
                response_only=True,
                status_codes=["400"],
            ),
        ],
    )
    @accepts_credentials(anonymous=True)  # a declared 401 alone reads as "session only"
    @action(detail=False, methods=["post"], url_path="email/verify")
    def email_verify(self, request):  # noqa: R007
        """
        Verify email and authenticate/register.

        Returns status:
        - REJECTED: Invalid or expired code
        - REGISTERED: New account created (or anonymous completed registration)
        - LOGGED_IN: Existing user logged in
        - MERGED: Anonymous user merged into existing account
        - MODIFIED: Authenticated user set an email (replacing a VERIFIED one
          needs the change flow — 403 error.403.change_requires_current)
        """
        from stapel_auth.security.services import LockoutService

        denied = _current_account_error(request)
        if denied is not None:
            return denied
        serializer = self.get_email_verify_request_serializer_class()(data=request.data)
        if serializer.is_valid(raise_exception=True):
            email = serializer.validated_data["email"]
            code = serializer.validated_data["code"]
            attribution = serializer.validated_data.get("attribution")
            signup_context = serializer.validated_data.get("signup_context")

            # Progressive lockout across verification records (same pattern
            # as password login) — blocks unbounded OTP guessing via
            # re-requested codes.
            is_locked, retry_after = LockoutService.check(email)
            if is_locked:
                return StapelErrorResponse(
                    423, ERR_423_ACCOUNT_LOCKED, params=retry_params(retry_after)
                )

            # Verify code
            verification_service = EmailVerificationService()
            result = verification_service.verify_code(
                email, spoken_for("email", code, request.user)
            )

            # Handle verification errors (REJECTED status)
            if isinstance(result, dict):
                if result.get("error") == "blocked":
                    return StapelErrorResponse(
                        422,
                        ERR_422_BLOCKED,
                        params=retry_params(result.get("retry_after")),
                    )
                elif result.get("error") == "unavailable":
                    # Fail closed and say why. Rendering an outage as a wrong
                    # code tells the user they made a mistake we never checked.
                    return StapelErrorResponse(503, ERR_503_VERIFICATION_UNAVAILABLE)
                elif result.get("error") == "expired":
                    return StapelErrorResponse(400, ERR_400_CODE_EXPIRED)
                elif result.get("error") == "invalid_code":
                    self.log_login_attempt(email, "failed", request)
                    outcome = LockoutService.register_failure(email, request=request)
                    if outcome.lockout_seconds:
                        return StapelErrorResponse(
                            423,
                            ERR_423_ACCOUNT_LOCKED,
                            params=retry_params(outcome.lockout_seconds),
                        )
                    attempts_remaining = LockoutService.clamp_remaining(
                        result.get("attempts_remaining"), outcome
                    )
                    if attempts_remaining is not None:
                        return StapelErrorResponse(
                            400,
                            ERR_400_INVALID_CODE_ATTEMPTS,
                            params={"attempts_remaining": attempts_remaining},
                        )
                    return StapelErrorResponse(400, ERR_400_INVALID_CODE)
                elif not result.get("success"):
                    self.log_login_attempt(email, "failed", request)
                    outcome = LockoutService.register_failure(email, request=request)
                    if outcome.lockout_seconds:
                        return StapelErrorResponse(
                            423,
                            ERR_423_ACCOUNT_LOCKED,
                            params=retry_params(outcome.lockout_seconds),
                        )
                    return StapelErrorResponse(400, ERR_400_INVALID_CODE)

            # Code verified successfully - determine auth status
            LockoutService.clear(email)
            request_user = request.user if request.user.is_authenticated else None
            auth_status = None
            user = None

            with audited_refusal(
                request, SessionPath.OTP_EMAIL,
                lambda _: self.log_login_attempt(email, "success", request),
            ), contact_transaction(("email", email)):
                # The row a proof of this email signs in to. A row that only claimed
                # it is not one: it loses the email below and keeps the rest.
                # An inactive one refuses here, before anything is written.
                existing_user = None
                if not request_user or request_user.is_anonymous:
                    existing_user = account_for_proof("email", email)

                if request_user and not request_user.is_anonymous:
                    # CASE: Authenticated non-anonymous user adding/changing email
                    lock_active(request_user)
                    if contact_taken("email", email, exclude=request_user):
                        # Email belongs to another account - should not happen (checked in request)
                        return StapelErrorResponse(409, ERR_409_EMAIL_TAKEN)

                    # Replacing a verified email is an authenticator CHANGE and
                    # needs proof of the current one — see
                    # _rewrites_a_verified_authenticator (audit F4). Setting a
                    # first email still happens right here, in one step.
                    if _rewrites_a_verified_authenticator(
                        request_user, "email", "is_email_verified", email
                    ):
                        return StapelErrorResponse(403, ERR_403_CHANGE_REQUIRES_CURRENT)

                    # Update current user's email
                    release_contact("email", email, keep=request_user)
                    request_user.email = email
                    request_user.is_email_verified = True
                    save_account(request_user, "email", "is_email_verified")
                    user = request_user
                    auth_status = AuthStatus.MODIFIED

                elif request_user and request_user.is_anonymous:
                    # CASE: Anonymous user
                    if existing_user and existing_user.pk != request_user.pk:
                        # MERGED: Email already exists - fold the guest into it.
                        user = merge_anonymous_into(
                            request_user.id,
                            existing_user,
                            "is_email_verified",
                            source=MergeSource.EMAIL_OTP,
                            request=request,
                            signup_context=signup_context,
                        )
                        auth_status = AuthStatus.MERGED
                    else:
                        # REGISTERED: Convert anonymous to registered user.
                        # Promotion IS registration — the guest row becomes a real
                        # account — so it answers to the same gate (#86).
                        # A guest that holds this email already is signing in
                        # to its own row, signed out or not: no gate.
                        if not existing_user and not registration_open("email"):
                            return _registration_closed_verify_response()
                        lock_active(request_user)
                        released = release_contact("email", email, keep=request_user)
                        if existing_user:  # its own row, read a second time
                            mark_released(request_user, released or was_released_elsewhere(existing_user))
                        request_user.email = email
                        request_user.is_email_verified = True
                        promote_anonymous_session(request_user, auth_type="email")
                        save_account(request_user, "email", "is_email_verified", *PROMOTED)
                        notify_user_signed_up(
                            request_user, request=request, was_guest=True,
                            signup_context=signup_context,
                        )
                        user = request_user
                        auth_status = AuthStatus.REGISTERED
                        record_signup_attribution(user, attribution)

                else:
                    # CASE: Unauthenticated user
                    if existing_user:
                        # LOGGED_IN: Existing account. An address that account
                        # never proved is taken over by this proof.
                        user = existing_user
                        claim_by_proof(
                            user, "is_email_verified",
                            request=request, signup_context=signup_context,
                        )
                        auth_status = AuthStatus.LOGGED_IN
                    else:
                        # REGISTERED: New account — the creation site, and
                        # therefore where the registration gate lives (#86).
                        if not registration_open("email"):
                            return _registration_closed_verify_response()
                        released = release_contact("email", email)
                        user = create_account(
                            announce=lambda created: self._publish_user_registered(
                                created, request=request
                            ),
                            email=email, auth_type="email", is_email_verified=True,
                        )
                        mark_released(user, released)
                        notify_user_signed_up(
                            user, request=request, was_guest=False,
                            signup_context=signup_context,
                        )
                        auth_status = AuthStatus.REGISTERED
                        record_signup_attribution(user, attribution)

            # An existing account's second factor is not waived because the
            # first one was a code instead of a password (OTP_LOGIN_STEP_UP).
            if auth_status in (AuthStatus.LOGGED_IN, AuthStatus.MERGED):
                challenge = self._otp_login_step_up(user)
                if challenge is not None:
                    self.log_login_attempt(email, "success", request)
                    return challenge

            self.log_login_attempt(email, "success", request)
            access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.OTP_EMAIL)
            tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
            auth_dto = AuthResponse(
                status=auth_status, user=user, tokens=tokens_dto,
                contact_released_from_another_account=was_released_elsewhere(user),
                credentials_removed=credentials_removed(user),
            )
            response = Response(
                self.get_auth_response_serializer_class()(auth_dto).data,
                status=status.HTTP_200_OK,
            )
            from stapel_core.django.jwt.utils import set_jwt_cookies

            from stapel_auth.hint_cookie import set_auth_hint_cookie

            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            return _add_login_hints(response)

    def _otp_login_step_up(self, user):
        """A TOTP challenge for *user*, or ``None`` when no second factor is owed.

        Same rule as the password door (``PASSWORD_LOGIN_STEP_UP``): an
        account with an active TOTP device gets ``TOTP_REQUIRED`` and a
        ``challenge_token`` for ``POST /totp/challenge/verify/`` instead of a
        session. Staff accounts are not exempt.
        """
        from stapel_auth.conf import auth_settings
        from stapel_auth.mfa.services import TOTPService

        if not auth_settings.OTP_LOGIN_STEP_UP or not TOTPService.is_enabled(user):
            return None
        dto = TOTPChallengeResponse(
            status=TOTPChallengeStatus.TOTP_REQUIRED,
            challenge_token=TOTPService.create_challenge(str(user.id)),
            expires_in=TOTPService.CHALLENGE_TTL,
        )
        return StapelResponse(self.get_totp_challenge_response_serializer_class()(dto))

    @extend_schema(
        description="""Request phone verification code (SMS OTP).

**Notes:**
- OTP codes expire after 10 minutes
- Rate limited to 1 request per 30 seconds per phone/device
- If authenticated non-anonymous user requests OTP for a phone already registered to another account, returns 409 Conflict
- If the caller already has a VERIFIED phone, requesting a code for a different one returns 403 `error.403.change_requires_current` — replacing a verified authenticator goes through the phone change flow, which proves the current number first
- Admin accounts (staff/superuser) always receive real OTP even in mock mode for security
- `target` in the 200 body is MASKED (`+7 *** *** 12 34`) — it is there to show the user which number the code went to, never to echo the number back
- `429 error.429.rate_limit` when the 30-second cooldown or the hourly send budget is not clear yet, `422 error.422.blocked` when it IS clear but the identifier is still blocked for burning a code's attempt budget (see `POST /phone/verify/`). The cooldown is checked first, so inside those 30 seconds a blocked identifier is told 429 — the two are a sequence, not a choice
""",
        request=PhoneAuthRequestSerializer,
        responses={
            200: OtpSentResponseSerializer,
            400: StapelErrorSerializer,
            401: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            429: StapelErrorSerializer,
            500: StapelErrorSerializer,
        },
        examples=[
            OpenApiExample(
                "Phone request",
                value={"phone": "+12345678900", "device_id": "device-12345"},
                request_only=True,
            ),
            OpenApiExample(
                "Success response",
                value={
                    "message": "Verification code sent successfully",
                    "target": "+1 *** *** 89 00",
                },
                response_only=True,
                status_codes=["200"],
            ),
        ],
    )
    @accepts_credentials(anonymous=True)  # a declared 401 alone reads as "session only"
    @action(detail=False, methods=["post"], url_path="phone/request")
    def phone_request(self, request):  # noqa: R007
        """Request phone verification code (OTP)"""
        from stapel_core.django.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings

        if (
            not auth_settings.AUTH_PHONE_LOGIN
            and not auth_settings.AUTH_PHONE_REGISTRATION
        ):
            return error_403_forbidden()
        denied = _current_account_error(request)
        if denied is not None:
            return denied
        serializer = self.get_phone_request_serializer_class()(data=request.data)
        if serializer.is_valid(raise_exception=True):
            phone = serializer.validated_data["phone"]
            device_id = serializer.validated_data.get("device_id")

            # Check if authenticated non-anonymous user is requesting OTP for existing phone
            request_user = request.user if request.user.is_authenticated else None
            if request_user and not request_user.is_anonymous:
                # Non-anonymous user trying to add/change phone
                if contact_taken("phone", phone, exclude=request_user):
                    return StapelErrorResponse(409, ERR_409_PHONE_TAKEN)
                # A code to the new number can never apply over a verified
                # one (audit F4) — refuse before spending an SMS, so the
                # caller is pointed at the change flow instead of at an OTP
                # that is going to be rejected on verify.
                if _rewrites_a_verified_authenticator(
                    request_user, "phone", "is_phone_verified", phone
                ):
                    return StapelErrorResponse(403, ERR_403_CHANGE_REQUIRES_CURRENT)

            # Check if phone is reserved by a pending change request
            reserved = contact_reserved("phone", phone)
            # Only a signed-in account changing its own contact is told the
            # address is reserved. Anybody else gets the ordinary answer and
            # no code (below): a 409 here told a stranger that somebody is
            # moving their account to this phone.
            signed_in = request_user is not None and not request_user.is_anonymous
            if reserved and signed_in:
                return StapelErrorResponse(409, ERR_409_PHONE_RESERVED)

            # Whoever proves a number an account with elevated rights has signs in to it or
            # takes the number off it: never on the mock code.
            # Nor may it put a contact on such an account that is signed in here.
            target_user = holder_for_proof("phone", phone)
            force_real_otp = needs_real_code("phone", phone, request_user)
            if force_real_otp:
                logger.info("Account with elevated rights: a real code is sent")

            # Registration gate (#86) — same shape as email/request above.
            deliver = not reserved
            if _would_register(target_user, request_user) and not registration_open("phone"):
                behavior = closed_behavior()
                if behavior == BEHAVIOR_REQUEST:
                    return StapelErrorResponse(403, ERR_403_REGISTRATION_CLOSED)
                if behavior == BEHAVIOR_SILENT:
                    deliver = False

            # Store device_id in session if provided
            if device_id:
                request.session["device_id"] = device_id

            # Send verification code
            verification_service = PhoneVerificationService()
            verification = verification_service.send_verification_code(
                phone,
                device_id,
                force_real_otp=force_real_otp,
                deliver=deliver,
                client_ip=self.get_client_ip(request),
            )

            # Handle different response types
            if isinstance(verification, dict):
                # Error responses from service
                if verification.get("error") == "rate_limit":
                    return error_429_rate_limit(verification.get("retry_after"))
                elif verification.get("error") == "blocked":
                    return StapelErrorResponse(
                        422,
                        ERR_422_BLOCKED,
                        params=retry_params(verification.get("retry_after")),
                    )
            elif verification:
                dto = OtpSentResponse(
                    message="Verification code sent successfully",
                    target=mask_phone(phone),
                )
                return StapelResponse(
                    self.get_otp_sent_response_serializer_class()(dto),
                    status=status.HTTP_200_OK,
                )

            return StapelErrorResponse(500, ERR_500_SEND_FAILED)

    @extend_schema(
        description="""Verify phone number and authenticate/register.

**Authentication Flows:**
- **Unauthenticated user + new phone** → REGISTERED (new account created)
- **Unauthenticated user + existing phone** → LOGGED_IN (login to existing account)
- **Anonymous user + new phone** → REGISTERED (anonymous completes registration)
- **Anonymous user + existing phone** → MERGED (anonymous merged into existing account)
- **Authenticated user + FIRST phone** → MODIFIED (user sets a phone the account did not have verified)
- **Authenticated user + a DIFFERENT phone over a verified one** → 403 `error.403.change_requires_current` (use the phone change flow: it proves the current phone first)
- **Invalid/expired code** → REJECTED

**Status values:**
- `REJECTED` - Invalid code, expired code, or blocked
- `REGISTERED` - New account created or anonymous completed registration
- `LOGGED_IN` - Existing user logged in
- `MERGED` - Anonymous user merged into existing account
- `MODIFIED` - Authenticated user set a phone with `for_current_account: true`, or re-verified the one already on the account
- `TOTP_REQUIRED` - LOGGED_IN or MERGED into an account with TOTP enabled (`OTP_LOGIN_STEP_UP`, default on): no session yet — pass `challenge_token` to `POST /totp/challenge/verify/`
"""
        + _WRONG_CODE_LADDER,
        request=PhoneAuthVerifySerializer,
        responses={
            200: LoginResponseSerializer,
            400: StapelErrorSerializer,
            401: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            423: StapelErrorSerializer,
            503: StapelErrorSerializer,
        },
        examples=[
            OpenApiExample(
                "Phone verify request",
                value={"phone": "+12345678900", "code": "1234"},
                request_only=True,
            ),
        ],
    )
    @accepts_credentials(anonymous=True)  # a declared 401 alone reads as "session only"
    @action(detail=False, methods=["post"], url_path="phone/verify")
    def phone_verify(self, request):  # noqa: R007
        """
        Verify phone number and authenticate/register.

        Returns status:
        - REJECTED: Invalid or expired code
        - REGISTERED: New account created (or anonymous completed registration)
        - LOGGED_IN: Existing user logged in
        - MERGED: Anonymous user merged into existing account
        - MODIFIED: Authenticated user set a phone (replacing a VERIFIED one
          needs the change flow — 403 error.403.change_requires_current)
        """
        from stapel_auth.security.services import LockoutService

        denied = _current_account_error(request)
        if denied is not None:
            return denied
        serializer = self.get_phone_verify_request_serializer_class()(data=request.data)
        if serializer.is_valid(raise_exception=True):
            phone = serializer.validated_data["phone"]
            code = serializer.validated_data["code"]
            attribution = serializer.validated_data.get("attribution")
            signup_context = serializer.validated_data.get("signup_context")

            # Progressive lockout across verification records (same pattern
            # as password login) — blocks unbounded OTP guessing via
            # re-requested codes.
            is_locked, retry_after = LockoutService.check(phone)
            if is_locked:
                return StapelErrorResponse(
                    423, ERR_423_ACCOUNT_LOCKED, params=retry_params(retry_after)
                )

            # Verify code
            verification_service = PhoneVerificationService()
            result = verification_service.verify_code(
                phone, spoken_for("phone", code, request.user)
            )

            # Handle verification errors (REJECTED status)
            if isinstance(result, dict):
                if result.get("error") == "blocked":
                    return StapelErrorResponse(
                        422,
                        ERR_422_BLOCKED,
                        params=retry_params(result.get("retry_after")),
                    )
                elif result.get("error") == "unavailable":
                    # Fail closed and say why. Rendering an outage as a wrong
                    # code tells the user they made a mistake we never checked.
                    return StapelErrorResponse(503, ERR_503_VERIFICATION_UNAVAILABLE)
                elif result.get("error") == "expired":
                    return StapelErrorResponse(400, ERR_400_CODE_EXPIRED)
                elif result.get("error") == "invalid_code":
                    self.log_login_attempt(phone, "failed", request)
                    outcome = LockoutService.register_failure(phone, request=request)
                    if outcome.lockout_seconds:
                        return StapelErrorResponse(
                            423,
                            ERR_423_ACCOUNT_LOCKED,
                            params=retry_params(outcome.lockout_seconds),
                        )
                    attempts_remaining = LockoutService.clamp_remaining(
                        result.get("attempts_remaining"), outcome
                    )
                    if attempts_remaining is not None:
                        return StapelErrorResponse(
                            400,
                            ERR_400_INVALID_CODE_ATTEMPTS,
                            params={"attempts_remaining": attempts_remaining},
                        )
                    return StapelErrorResponse(400, ERR_400_INVALID_CODE)
                elif not result.get("success"):
                    self.log_login_attempt(phone, "failed", request)
                    outcome = LockoutService.register_failure(phone, request=request)
                    if outcome.lockout_seconds:
                        return StapelErrorResponse(
                            423,
                            ERR_423_ACCOUNT_LOCKED,
                            params=retry_params(outcome.lockout_seconds),
                        )
                    return StapelErrorResponse(400, ERR_400_INVALID_CODE)

            # Code verified successfully - determine auth status
            LockoutService.clear(phone)
            request_user = request.user if request.user.is_authenticated else None
            auth_status = None
            user = None

            with audited_refusal(
                request, SessionPath.OTP_PHONE,
                lambda _: self.log_login_attempt(phone, "success", request),
            ), contact_transaction(("phone", phone)):
                # The row a proof of this phone signs in to. A row that only claimed
                # it is not one: it loses the phone below and keeps the rest.
                # An inactive one refuses here, before anything is written.
                existing_user = None
                if not request_user or request_user.is_anonymous:
                    existing_user = account_for_proof("phone", phone)

                if request_user and not request_user.is_anonymous:
                    # CASE: Authenticated non-anonymous user adding/changing phone
                    lock_active(request_user)
                    if contact_taken("phone", phone, exclude=request_user):
                        # Phone belongs to another account - should not happen (checked in request)
                        return StapelErrorResponse(409, ERR_409_PHONE_TAKEN)

                    # Replacing a verified phone is an authenticator CHANGE and
                    # needs proof of the current one — see
                    # _rewrites_a_verified_authenticator (audit F4). Setting a
                    # first phone still happens right here, in one step.
                    if _rewrites_a_verified_authenticator(
                        request_user, "phone", "is_phone_verified", phone
                    ):
                        return StapelErrorResponse(403, ERR_403_CHANGE_REQUIRES_CURRENT)

                    # Update current user's phone
                    release_contact("phone", phone, keep=request_user)
                    request_user.phone = phone
                    request_user.is_phone_verified = True
                    save_account(request_user, "phone", "is_phone_verified")
                    user = request_user
                    auth_status = AuthStatus.MODIFIED

                elif request_user and request_user.is_anonymous:
                    # CASE: Anonymous user
                    if existing_user and existing_user.pk != request_user.pk:
                        # MERGED: Phone already exists - fold the guest into it.
                        user = merge_anonymous_into(
                            request_user.id,
                            existing_user,
                            "is_phone_verified",
                            source=MergeSource.PHONE_OTP,
                            request=request,
                            signup_context=signup_context,
                        )
                        auth_status = AuthStatus.MERGED
                    else:
                        # REGISTERED: Convert anonymous to registered user —
                        # promotion is registration, so it takes the gate (#86).
                        # A guest that holds this phone already is signing in
                        # to its own row, signed out or not: no gate.
                        if not existing_user and not registration_open("phone"):
                            return _registration_closed_verify_response()
                        lock_active(request_user)
                        released = release_contact("phone", phone, keep=request_user)
                        if existing_user:  # its own row, read a second time
                            mark_released(request_user, released or was_released_elsewhere(existing_user))
                        request_user.phone = phone
                        request_user.is_phone_verified = True
                        promote_anonymous_session(request_user, auth_type="phone")
                        save_account(request_user, "phone", "is_phone_verified", *PROMOTED)
                        notify_user_signed_up(
                            request_user, request=request, was_guest=True,
                            signup_context=signup_context,
                        )
                        user = request_user
                        auth_status = AuthStatus.REGISTERED
                        record_signup_attribution(user, attribution)

                else:
                    # CASE: Unauthenticated user
                    if existing_user:
                        # LOGGED_IN: Existing account. A number that account
                        # never proved is taken over by this proof.
                        user = existing_user
                        claim_by_proof(
                            user, "is_phone_verified",
                            request=request, signup_context=signup_context,
                        )
                        auth_status = AuthStatus.LOGGED_IN
                    else:
                        # REGISTERED: New account — the creation site, and
                        # therefore where the registration gate lives (#86).
                        if not registration_open("phone"):
                            return _registration_closed_verify_response()
                        released = release_contact("phone", phone)
                        user = create_account(
                            request=request,
                            phone=phone, auth_type="phone", is_phone_verified=True,
                        )
                        mark_released(user, released)
                        notify_user_signed_up(
                            user, request=request, was_guest=False,
                            signup_context=signup_context,
                        )
                        auth_status = AuthStatus.REGISTERED
                        record_signup_attribution(user, attribution)

            # An existing account's second factor is not waived because the
            # first one was a code instead of a password (OTP_LOGIN_STEP_UP).
            if auth_status in (AuthStatus.LOGGED_IN, AuthStatus.MERGED):
                challenge = self._otp_login_step_up(user)
                if challenge is not None:
                    self.log_login_attempt(phone, "success", request)
                    return challenge

            self.log_login_attempt(phone, "success", request)
            access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.OTP_PHONE)
            tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
            auth_dto = AuthResponse(
                status=auth_status, user=user, tokens=tokens_dto,
                contact_released_from_another_account=was_released_elsewhere(user),
                credentials_removed=credentials_removed(user),
            )
            response = Response(
                self.get_auth_response_serializer_class()(auth_dto).data,
                status=status.HTTP_200_OK,
            )
            from stapel_core.django.jwt.utils import set_jwt_cookies

            from stapel_auth.hint_cookie import set_auth_hint_cookie

            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            return _add_login_hints(response)

    @extend_schema(
        description=(
            "Create anonymous user. Minting a NEW guest is capped per client "
            "per hour (`ANONYMOUS_RATE_LIMIT_PER_HOUR`) — reusing an existing "
            "guest session, by `device_id` from the SAME client address or by "
            "presenting the anonymous session itself, is free. `device_id` is "
            "a dedup key, not a credential: its 60-second slot is scoped to "
            "the caller's address, and a value short enough to guess is "
            "refused (`error.400.device_id_weak`). An optional `attribution` "
            "object (the same one the OTP verify body takes) is stored "
            "against a newly minted guest; a malformed one is dropped, never "
            "refused, and it follows the guest into the account it becomes."
        ),
        request=AnonymousAuthSerializer,
        responses={
            201: AuthResponseSerializer,
            400: StapelErrorSerializer,
            429: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"])
    def anonymous(self, request):  # noqa: R007
        """Create anonymous user (or return existing anonymous session)."""
        from stapel_core.django.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings

        if not auth_settings.AUTH_ANONYMOUS:
            return error_403_forbidden()
        serializer = self.get_anonymous_request_serializer_class()(data=request.data)
        if serializer.is_valid(raise_exception=True):
            # Whether this call CREATED the account, which is not the same
            # question as whether it answered 201 — reuse answers 201 too.
            # The registration milestone belongs to the row, not to the
            # response: fired per call it would bootstrap a second personal
            # workspace every time a guest's client re-enrolled.
            minted = False
            # If caller already has a valid anonymous session, reuse it
            if (
                request.user
                and request.user.is_authenticated
                and request.user.is_anonymous
            ):
                user = request.user
            else:
                # Dedup by device_id: reuse a recent guest for the same device
                # AND the same caller address. The device_id is caller-supplied
                # and proves nothing, so on its own the slot was a bearer token
                # under a name anyone could send — and handing back a guest's
                # session now hands over its rows too (user.merged reassigns
                # them on sign-in). The address is what a claimer cannot pick.
                # A client that changes address inside the 60s window simply
                # mints a second guest: the cheap direction to fail in.
                device_id = serializer.validated_data.get("device_id")
                client_ip = self.get_client_ip(request)
                cache_key = f'anon_device:{client_ip or "unknown"}:{device_id}'
                user = None
                if device_id:
                    from django.core.cache import cache

                    existing_user_id = cache.get(cache_key)
                    if existing_user_id:
                        try:
                            existing = User.objects.get(
                                pk=existing_user_id, is_anonymous=True
                            )
                            user = existing
                        except User.DoesNotExist:
                            pass
                if user is None:
                    # Minting a NEW guest is the only branch that costs a
                    # User row, so it is the only branch that spends budget.
                    retry_after = _anonymous_mint_budget_spent(client_ip)
                    if retry_after:
                        return error_429_rate_limit(retry_after)
                    user = User.create_anonymous_user()
                    minted = True
                if device_id:
                    from django.core.cache import cache

                    cache.set(cache_key, str(user.id), timeout=60)

            if minted:
                # A guest account is an account: it owns rows from its first
                # second, it is the only key to them, and it keeps its user
                # id through `promote_anonymous_session` when it signs up.
                # So it reaches the registration milestone like every other
                # creation site (OTP, password, OAuth, provision_user) —
                # which is what gets it a personal workspace from
                # `stapel_workspaces.consume_auth_events`. Without this,
                # every workspace-scoped surface in a consuming fleet
                # answered a guest 403, because a guest belonged to nothing.
                # Best-effort by contract (see `_notify_user_registered`):
                # enroll must not fail because a listener is down.
                _notify_user_registered(user, request=request)
                # Only on the mint: a reused guest session registers nothing.
                record_signup_attribution(
                    user, serializer.validated_data.get("attribution")
                )
            self.log_login_attempt(str(user.id), "success", request)
            access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.ANONYMOUS)
            tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
            auth_dto = AuthResponse(
                status=AuthStatus.REGISTERED, user=user, tokens=tokens_dto
            )
            response = Response(
                self.get_auth_response_serializer_class()(auth_dto).data,
                status=status.HTTP_201_CREATED,
            )
            from stapel_core.django.jwt.utils import set_jwt_cookies

            from stapel_auth.hint_cookie import set_auth_hint_cookie

            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            return response

    @extend_schema(
        description="OAuth authentication (Google, Facebook, etc.). Returns `LoginResponse` — normally `AuthResponse` (status=LOGGED_IN); with the `OAUTH_STEP_UP` setting enabled and TOTP enrolled, `TOTPChallengeResponse` (status=TOTP_REQUIRED) — pass `challenge_token` to `POST /totp/challenge/verify/`.",
        request=OAuthSerializer,
        responses={200: LoginResponseSerializer, 400: StapelErrorSerializer},
        examples=[
            OpenApiExample(
                "OAuth login request",
                value={"provider": "google", "access_token": "ya29.xxx"},
                request_only=True,
            ),
        ],
    )
    @action(detail=False, methods=["post"])
    def oauth_login(self, request):  # noqa: R007
        """OAuth authentication"""
        from stapel_core.django.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings

        if (
            not auth_settings.AUTH_OAUTH_LOGIN
            and not auth_settings.AUTH_OAUTH_REGISTRATION
        ):
            return error_403_forbidden()
        provider = request.data.get("provider")
        access_token = request.data.get("access_token")

        if not provider or not access_token:
            return StapelErrorResponse(400, ERR_400_OAUTH_FIELDS_REQUIRED)

        # The body is read field-by-field above rather than through the
        # serializer, so the optional attribution object is validated on its
        # own; a malformed one is dropped with a warning, never a 400.
        attribution = lenient_signup_attribution(request.data.get("attribution"))
        # Unlike the attribution, a malformed signup_context refuses: it is
        # checked before the provider is asked anything.
        signup_context = signup_context_from_body(request.data)

        ocore = OAuthService()
        user_data = ocore.get_user_data(provider, access_token)

        if not user_data:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        request_user = request.user if request.user.is_authenticated else None
        try:
            with audited_refusal(
                request, SessionPath.OAUTH_LOGIN,
                lambda refused: self.log_login_attempt(str(refused.id), "success", request),
            ), contact_transaction(("email", user_data.email)):
                user, auth_status = self._resolve_oauth_user(
                    provider, user_data, request_user=request_user, request=request,
                    signup_context=signup_context,
                )
        except OAuthEmailNotVerified:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)
        except RegistrationClosed:
            return StapelErrorResponse(403, ERR_403_REGISTRATION_CLOSED)
        if auth_status == AuthStatus.REGISTERED:
            record_signup_attribution(user, attribution)
        self.log_login_attempt(str(user.id), "success", request)

        # No forced TOTP: the OAuth provider already authenticated the user.
        # Hosts that still want a second factor here opt in via OAUTH_STEP_UP.
        if auth_settings.OAUTH_STEP_UP:
            from stapel_auth.mfa.services import TOTPService

            if TOTPService.is_enabled(user):
                challenge_token = TOTPService.create_challenge(str(user.id))
                dto = TOTPChallengeResponse(
                    status=TOTPChallengeStatus.TOTP_REQUIRED,
                    challenge_token=challenge_token,
                    expires_in=TOTPService.CHALLENGE_TTL,
                )
                return StapelResponse(
                    self.get_totp_challenge_response_serializer_class()(dto)
                )

        access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.OAUTH_LOGIN)
        tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
        # The resolver's own verdict: REGISTERED when this call created the
        # account, MERGED when a guest was folded into an existing one.
        auth_dto = AuthResponse(
            status=auth_status, user=user, tokens=tokens_dto,
            contact_released_from_another_account=was_released_elsewhere(user),
            credentials_removed=credentials_removed(user),
        )
        response = Response(
            self.get_auth_response_serializer_class()(auth_dto).data,
            status=status.HTTP_200_OK,
        )
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.hint_cookie import set_auth_hint_cookie

        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return _add_login_hints(response)

    @extend_schema(
        description="Redirect browser to OAuth provider authorization page",
        responses={302: None},
    )
    @action(
        detail=False, methods=["get"], url_path="oauth/(?P<provider>[^/.]+)/authorize"
    )
    def oauth_authorize(self, request, provider=None):  # noqa: R007
        """Initiate server-side OAuth flow"""
        import secrets

        from django.core.cache import cache
        from django.shortcuts import redirect
        from stapel_core.django.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings
        from stapel_auth.oauth_providers import PROVIDER_REGISTRY

        if (
            not auth_settings.AUTH_OAUTH_LOGIN
            and not auth_settings.AUTH_OAUTH_REGISTRATION
        ):
            return error_403_forbidden()

        p = PROVIDER_REGISTRY.get(provider)
        if not p:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        configs = auth_settings.OAUTH_PROVIDERS
        cfg = configs.get(provider)
        if not cfg or not cfg.client_id:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        state = secrets.token_urlsafe(32)
        redirect_uri = self._build_callback_uri(request, provider)

        # The redirect flow has no request body: the browser leaves for the
        # provider and comes back on a URL only the provider controls. So an
        # attribution captured on the landing page rides in as query
        # parameters HERE and is parked server-side with the rest of the flow
        # state — it never travels through the provider, and the callback
        # does not have to trust anything the browser re-presents.
        attribution = attribution_from_query(request.query_params)

        # `user_id` pins the flow to the session that STARTED it. The live
        # cookie at the callback still decides (see oauth_callback): honouring
        # a pinned id WITHOUT it would turn login-CSRF into account takeover.
        # The pin closes the other direction — a cookie that changed
        # mid-flight (another tab signed out, a second guest minted) must not
        # silently upgrade a session that never opened this flow.
        # The state alone proves somebody started this flow, not that THIS
        # browser did: the cookie set below binds it (flow_binding), and the
        # callback refuses a browser that cannot present it.
        binding_nonce, binding_digest = flow_binding.new_binding()
        cache.set(
            f"oauth_state:{state}",
            {
                "provider": provider,
                "binding": binding_digest,
                "redirect_uri": redirect_uri,
                "redirect_after": request.query_params.get("redirect_uri", ""),
                "user_id": (
                    str(request.user.id)
                    if request.user and request.user.is_authenticated
                    else None
                ),
                "attribution": attribution_to_state(attribution),
                "signup_context": signup_context_from_query(request.query_params),
            },
            timeout=_OAUTH_STATE_TTL,
        )

        response = redirect(p.get_authorization_url(cfg.client_id, redirect_uri, state))
        flow_binding.bind(response, _OAUTH_FLOW, binding_nonce, _OAUTH_STATE_TTL)
        return response

    @extend_schema(
        description="OAuth provider callback — exchanges code for JWT and redirects to frontend",
        responses={302: None, 400: StapelErrorSerializer},
    )
    @action(
        detail=False, methods=["get"], url_path="oauth/(?P<provider>[^/.]+)/callback"
    )
    def oauth_callback(self, request, provider=None):  # noqa: R007
        """Handle OAuth authorization code callback"""
        # One flow, one use: whatever the outcome, the browser's binding
        # cookie for it is spent.
        response = self._oauth_callback(request, provider)
        flow_binding.clear(response, _OAUTH_FLOW)
        return response

    def _oauth_callback(self, request, provider):
        from urllib.parse import urlencode

        from django.core.cache import cache
        from django.shortcuts import redirect

        from stapel_auth.conf import auth_settings
        from stapel_auth.oauth_providers import PROVIDER_REGISTRY

        error = request.query_params.get("error")
        code = request.query_params.get("code")
        state = request.query_params.get("state")

        if error or not code or not state:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        state_data = cache.get(f"oauth_state:{state}")
        if not state_data or state_data.get("provider") != provider:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)
        cache.delete(f"oauth_state:{state}")
        if not flow_binding.is_bound(request, _OAUTH_FLOW, state_data.get("binding")):
            # A valid state presented by a browser that did not start the
            # flow: somebody else's code being replayed into this browser
            # (login CSRF). Nothing is exchanged, nobody is signed in, and
            # no guest in this browser is merged anywhere.
            logger.warning(
                "oauth callback refused: state %s... not bound to this browser",
                state[:8],
            )
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        p = PROVIDER_REGISTRY.get(provider)
        if not p:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        configs = auth_settings.OAUTH_PROVIDERS
        cfg = configs.get(provider)
        if not cfg or not cfg.client_id:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        redirect_uri = state_data["redirect_uri"]
        access_token = p.exchange_code(
            cfg.client_id, cfg.client_secret, code, redirect_uri
        )
        if not access_token:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        ocore = OAuthService()
        # The ONLY caller allowed to skip the audience check: this token came
        # out of the exchange three lines up, signed with our own
        # client_secret, so its audience is ours by construction.
        user_data = ocore.get_user_data(provider, access_token, token_is_ours=True)
        if not user_data:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)

        request_user = request.user if request.user.is_authenticated else None
        pinned = state_data.get("user_id")
        if (
            request_user is not None
            and pinned is not None
            and pinned != str(request_user.id)
        ):
            # The session changed between authorize and callback. The provider
            # login is still legitimate; the session in the browser now is not
            # the one that asked, so it takes no part in the resolution.
            logger.warning(
                "oauth callback session changed mid-flow (pinned %s, present %s)",
                pinned,
                request_user.id,
            )
            request_user = None

        def denied_redirect(denied):
            return redirect(
                denial_redirect_url(
                    denied,
                    frontend_url=frontend_url_for(request),
                    next_url=_sanitize_redirect_after(
                        state_data.get("redirect_after", "")
                    ),
                )
            )

        try:
            with audited_refusal(
                request, SessionPath.OAUTH_CALLBACK,
                lambda refused: self.log_login_attempt(str(refused.id), "success", request),
            ), contact_transaction(("email", user_data.email)):
                user, auth_status = self._resolve_oauth_user(
                    provider, user_data, request_user=request_user, request=request,
                    signup_context=state_data.get("signup_context"),
                )
        except SessionIssuanceDenied as denied:
            return denied_redirect(denied)
        except OAuthEmailNotVerified:
            return StapelErrorResponse(400, ERR_400_OAUTH_FAILED)
        except RegistrationClosed:
            return StapelErrorResponse(403, ERR_403_REGISTRATION_CLOSED)
        if auth_status == AuthStatus.REGISTERED:
            # Recorded before the TOTP branch below: a step-up challenge
            # interrupts the RESPONSE, not the registration — the account
            # already exists, and the attribution that produced it must not
            # depend on whether the person finishes a second factor.
            record_signup_attribution(
                user, attribution_from_state(state_data.get("attribution"))
            )
        self.log_login_attempt(str(user.id), "success", request)

        # No forced TOTP: the OAuth provider already authenticated the user.
        # Hosts that still want a second factor here opt in via OAUTH_STEP_UP.
        if auth_settings.OAUTH_STEP_UP:
            from stapel_auth.mfa.services import TOTPService

            if TOTPService.is_enabled(user):
                challenge_token = TOTPService.create_challenge(str(user.id))
                redirect_after = _sanitize_redirect_after(state_data.get("redirect_after", ""))
                # Encode redirect_after inside the TOTP challenge URL so the
                # frontend can resume the OAuth redirect flow after TOTP verify.
                params = {
                    "token": challenge_token,
                    "auth_status": auth_status.value,
                    "provider": provider,
                }
                if redirect_after:
                    params["redirect_after"] = redirect_after
                # /totp-challenge is a FRONTEND route: anchor it to the SPA of
                # the host this request arrived on, so the browser lands on the
                # brand it started the flow on and not on the (differently
                # mounted) backend origin. Empty base preserves the historical
                # same-origin relative redirect when FRONTEND_URL is unset.
                frontend = frontend_url_for(request)
                return redirect(f"{frontend}/totp-challenge?" + urlencode(params))

        # Browser navigation (the provider redirected here), so a denial goes
        # to the front-end challenge screen, not to a JSON body the user
        # would stare at in the address bar — same rule as the TOTP step-up
        # redirect directly above (sessions/guard.py).
        try:
            access_token, refresh_token = _issue_session_tokens(
                user, request, path=SessionPath.OAUTH_CALLBACK
            )
        except SessionIssuanceDenied as denied:
            return denied_redirect(denied)

        redirect_after = _sanitize_redirect_after(state_data.get("redirect_after", ""))
        if redirect_after:
            # Tokens travel as httponly cookies, never in the URL — query
            # strings end up in proxy logs, browser history and referrers.
            # `auth_status` is not a credential: it is the outcome name, and
            # it is the only way the SPA can tell a registration from a login
            # (same button, same redirect; the answer exists only here). It is
            # NOT put on /me — "created" is a fact about this event, not a
            # property of the account.
            from stapel_core.django.jwt.utils import set_jwt_cookies

            from stapel_auth.hint_cookie import set_auth_hint_cookie

            response = redirect(
                _with_oauth_outcome(
                    redirect_after, auth_status, provider, user
                )
            )
            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            return response

        tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
        auth_dto = AuthResponse(
            status=auth_status, user=user, tokens=tokens_dto,
            contact_released_from_another_account=was_released_elsewhere(user),
            credentials_removed=credentials_removed(user),
        )
        response = Response(
            self.get_auth_response_serializer_class()(auth_dto).data,
            status=status.HTTP_200_OK,
        )
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.hint_cookie import set_auth_hint_cookie

        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return response

    def _resolve_oauth_user(self, provider, user_data, request_user=None, request=None,
                            signup_context=None):
        """Find or create a user for an OAuth sign-in.

        Returns ``(user, AuthStatus)`` — the caller reports the outcome, which
        is the only place a client can tell registration from login (both are
        the same button, and the answer exists only here).

        Priority:
        1. Exact match by (oauth_provider, oauth_id) — returning user.
        2. Existing account with the same verified email — authenticate as
           that user without overwriting their auth_type or existing OAuth
           link.
        3. *request_user* is an anonymous guest session and neither of the
           above found a pre-existing account for this provider identity —
           attach the OAuth anchor to the SAME guest row (promote) instead
           of creating a brand-new one, which would orphan it.
        4. Create a fresh user.

        *request_user* is ``request.user`` from the caller (may be ``None``
        for an unauthenticated caller, or a non-anonymous authenticated user
        — in either case this falls through to case 4). *request* is the
        view's request, handed to the sign-up consent resolver.

        WHEN CASES 1-2 HIT AND THE CALLER IS A GUEST, the guest is folded into
        the account it just proved it owns (:func:`merge_anonymous_into`,
        status ``MERGED``) — the same answer the OTP verifiers have always
        given. Returning the survivor and walking away, which is what this did
        before, left the guest's recordings under a user id nothing would ever
        look up again.
        """
        oauth_id = str(user_data.id)
        email = user_data.email
        guest = (
            request_user
            if request_user is not None
            and request_user.is_authenticated
            and request_user.is_anonymous
            else None
        )

        def claim(survivor, verified_flag, source):
            """Hand *survivor* back, taking the guest's rows along if there is one."""
            denied = account_disabled_error(survivor)
            if denied is not None:
                raise denied
            if guest is None or str(guest.id) == str(survivor.id):
                if verified_flag:
                    claim_by_proof(
                        survivor, verified_flag,
                        request=request, signup_context=signup_context,
                    )
                return survivor, AuthStatus.LOGGED_IN
            return (
                merge_anonymous_into(
                    guest.id, survivor, verified_flag, source=source,
                    request=request, signup_context=signup_context,
                ),
                AuthStatus.MERGED,
            )

        # 1. Exact provider match. The (provider, oauth_id) pair identifies
        # the survivor on its own, so no anchor flag is asserted here — the
        # provider said nothing about this account's email.
        try:
            return claim(
                User.objects.get(oauth_provider=provider, oauth_id=oauth_id),
                None,
                MergeSource.OAUTH_IDENTITY,
            )
        except User.DoesNotExist:
            pass

        # 2. Same email → the existing account, but ONLY when the provider
        # asserts the email is verified. Merging on an unverified address lets
        # an attacker set a victim's email on their own OAuth account and log
        # in as the victim.
        email_verified = bool(getattr(user_data, "email_verified", False))
        if email:
            # Addresses are compared case-insensitively: Victim@x and victim@x
            # are one mailbox, and an exact match would let the first one
            # through as a "new" identity beside the real account.
            existing = account_for_proof("email", email) if email_verified else (
                users_by_contact("email", email).first()
            )
            if existing is not None:
                if email_verified:
                    return claim(
                        existing, "is_email_verified", MergeSource.OAUTH_EMAIL
                    )
                # Unverified email matching an existing account: neither
                # merge nor duplicate — the user must sign in with the
                # account's original method. The guest stays a guest and
                # keeps everything.
                raise OAuthEmailNotVerified(email)

        # Avatar is untrusted external data; a pathologically long provider URL
        # must degrade to no-avatar, never 500 the login (field is 500 wide).
        avatar = user_data.avatar
        if avatar and len(avatar) > 500:
            avatar = None

        # An address the provider did not verify is not stored at all. Kept,
        # it would occupy that mailbox here: its real owner's later email
        # sign-in would land in THIS account, which the OAuth identity can
        # still open (pre-account takeover).
        if not email_verified:
            email = None

        # 3. Fresh anchor + an anonymous guest session already in progress —
        # attach to that row instead of creating (and thereby orphaning) a
        # second one. Nothing to reassign: the user id does not change.
        if guest is not None:
            # Promoting the guest row creates a real account just as surely
            # as case 4 does — same gate (#86).
            require_registration_open("oauth")
            lock_active(guest)
            if email:
                release_contact("email", email, keep=guest)
            guest.email = email
            guest.oauth_provider = provider
            guest.oauth_id = oauth_id
            guest.avatar = avatar
            guest.is_email_verified = email_verified
            promote_anonymous_session(guest, auth_type="oauth")
            save_account(
                guest, "email", "is_email_verified", "oauth_provider", "oauth_id", "avatar", *PROMOTED
            )
            notify_user_signed_up(
                guest, request=request, was_guest=True, signup_context=signup_context
            )
            return guest, AuthStatus.REGISTERED

        # 4. Brand-new user — the OAuth creation site (#86). No oracle to
        # protect here: the caller had to hold a valid provider token for
        # this identity to get this far, so the refusal is named.
        require_registration_open("oauth")
        released = release_contact("email", email) if email else 0
        user = create_account(
            announce=lambda created: self._publish_user_registered(created, request=request),
            email=email,
            oauth_provider=provider,
            oauth_id=oauth_id,
            auth_type="oauth",
            avatar=avatar,
            is_email_verified=email_verified,
        )
        mark_released(user, released)
        notify_user_signed_up(
            user, request=request, was_guest=False, signup_context=signup_context
        )
        return user, AuthStatus.REGISTERED

    def _publish_user_registered(self, user, request=None) -> None:
        _notify_user_registered(user, request=request)

    def _build_callback_uri(self, request, provider):
        """Build the OAuth callback URI this service sends as redirect_uri.

        The path comes from ``OAUTH_CALLBACK_PATH`` because it is
        registered verbatim in the provider's console — see the setting's
        note in conf.py for why a library must not move it on its own.
        """
        from stapel_auth.conf import auth_settings

        base = getattr(settings, "OAUTH_CALLBACK_BASE_URL", "").rstrip("/")
        url_prefix = getattr(settings, "URL_PREFIX", "")
        template = auth_settings.OAUTH_CALLBACK_PATH
        path = template.format(url_prefix=url_prefix, provider=provider)
        if not path.startswith("/"):
            path = "/" + path
        if base:
            return base + path
        return request.build_absolute_uri(path)

    @extend_schema(
        description="Logout user and blacklist both access and refresh tokens",
        request=inline_serializer(
            name="LogoutRequest",
            fields={
                "refresh_token": serializers.CharField(
                    required=False,
                    help_text="Refresh token to blacklist (optional, will also use cookie if available)",
                ),
            },
        ),
        responses={200: LogoutResponseSerializer, 400: StapelErrorSerializer},
    )
    # No IsAuthenticated: a client whose access token already expired logs
    # out with its refresh token alone (body or cookie), and an anonymous
    # call is a no-op that clears cookies (with STAPEL_JWT_COOKIE_CSRF on it
    # clears none: ``logout_leaves_cookies``). The route is mounted with
    # as_view() in urls_v1, which never applied an @action-level permission.
    @action(detail=False, methods=["post"])
    def logout(self, request):  # noqa: R007
        """POST endpoint to logout user"""
        return self._logout(request)

    def _logout(self, request):
        """Internal method to handle logout and blacklist tokens"""
        try:
            from datetime import datetime
            from datetime import timezone as dt_timezone

            from stapel_core.core.jwt_handler import JWTHandler
            from stapel_core.core.token_blacklist import TokenBlacklist
            from stapel_core.django.jwt.utils import (
                extract_jwt_from_request,
                jwt_cookie_names,
                load_jwt_config_from_settings,
            )

            # Extract tokens from cookies/headers
            access_token, refresh_token_cookie = extract_jwt_from_request(request)

            # Also check request body for refresh token (POST only)
            refresh_token_body = None
            if request.method == "POST":
                refresh_token_body = require_object_body(request.data).get("refresh_token")

            from stapel_auth.sessions.cookie_origin import (
                enforce_refresh_cookie_origin,
                logout_leaves_cookies,
            )

            enforce_refresh_cookie_origin(request, refresh_token_body)

            # Use cookie refresh token if body not provided
            refresh_token = refresh_token_body or refresh_token_cookie

            blacklist = TokenBlacklist()

            config = load_jwt_config_from_settings()
            jwt_handler = JWTHandler(config)

            # Blacklist access token
            if access_token:
                try:
                    payload = jwt_handler.decode_token(access_token, verify=False)
                    if payload and "jti" in payload:
                        jti = payload["jti"]
                        exp = payload.get("exp")
                        logger.info(f"Access token JTI: {jti[:8]}..., exp: {exp}")
                        if exp:
                            expires_in = datetime.fromtimestamp(
                                exp, tz=dt_timezone.utc
                            ) - datetime.now(dt_timezone.utc)
                            if expires_in.total_seconds() > 0:
                                success = blacklist.blacklist_token(jti, expires_in)
                                logger.info(
                                    f"Blacklisted access token {jti[:8]}...: {success}"
                                )
                            else:
                                logger.warning(
                                    "Access token already expired, not blacklisting"
                                )
                except Exception as e:
                    logger.warning(f"Failed to blacklist access token: {e}")

            # Whether the request carried a token that verifies.
            ended = False

            # Blacklist refresh token and revoke session
            if refresh_token:
                try:
                    # Verified: this jti revokes a session row, and an
                    # unsigned token naming somebody else's jti must not.
                    payload = jwt_handler.decode_token(refresh_token)
                    if payload and "jti" in payload:
                        ended = True
                        jti = payload["jti"]
                        exp = payload.get("exp")
                        logger.info(f"Refresh token JTI: {jti[:8]}..., exp: {exp}")
                        if exp:
                            expires_in = datetime.fromtimestamp(
                                exp, tz=dt_timezone.utc
                            ) - datetime.now(dt_timezone.utc)
                            if expires_in.total_seconds() > 0:
                                success = blacklist.blacklist_token(jti, expires_in)
                                logger.info(
                                    f"Blacklisted refresh token {jti[:8]}...: {success}"
                                )
                            else:
                                logger.warning(
                                    "Refresh token already expired, not blacklisting"
                                )
                        # Revoke session in DB so it disappears from active list immediately
                        from stapel_auth.sessions.services import SessionService as _SS

                        _SS.revoke_by_jti(jti)
                except Exception as e:
                    logger.warning(f"Failed to blacklist refresh token: {e}")
            else:
                # A bearer client that sends no refresh token: end the session
                # its (verified) access token belongs to, so its refresh token
                # stops working too instead of outliving the logout.
                from stapel_auth.sessions.services import (
                    SessionService as _SS,
                    current_session,
                )

                try:
                    session = current_session(request)
                    if session is not None:
                        _SS.revoke_session(session)
                except Exception as e:
                    logger.warning(f"Failed to revoke the caller's session: {e}")

            # A bearer, never the access cookie: core's authenticator has
            # asked that one for its origin already.
            if not ended and access_token and not request.COOKIES.get(jwt_cookie_names()[0]):
                try:
                    ended = bool(jwt_handler.decode_token(access_token))
                except Exception as e:
                    logger.warning(f"Failed to verify access token: {e}")

            # Create response
            dto = LogoutResponse(message="Successfully logged out")
            response = Response(
                self.get_logout_response_serializer_class()(dto).data,
                status=status.HTTP_200_OK,
            )

            if logout_leaves_cookies(request, ended):
                return response

            # Clear JWT cookies
            cookie_name = getattr(settings, "JWT_COOKIE_NAME", "stapel_jwt")
            refresh_cookie_name = getattr(
                settings, "JWT_REFRESH_COOKIE_NAME", "stapel_refresh_jwt"
            )
            cookie_domain = getattr(settings, "JWT_COOKIE_DOMAIN", None)

            response.delete_cookie(cookie_name, path="/", domain=cookie_domain)
            response.delete_cookie(refresh_cookie_name, path="/", domain=cookie_domain)

            from stapel_auth.hint_cookie import clear_auth_hint_cookie

            clear_auth_hint_cookie(response)

            return response
        except (PermissionDenied, ValidationError):
            raise
        except Exception as e:
            logger.error(f"Logout error: {e}")
            return error_500_internal()

    @extend_schema(
        description="Get current authenticated user information",
        responses={200: UserSerializer, 401: StapelErrorSerializer},
    )
    # The handler is the gate (401 below, with Accept-CH and a diagnostic
    # log line); the profile-2 contract reads that 401 to mark the operation
    # credential-bound. The route is mounted with as_view() in urls_v1, which
    # never applied an @action-level permission, so none is declared here.
    @action(detail=False, methods=["get"])
    def me(self, request):  # noqa: R007
        """Get current user information"""
        # Check if user is actually authenticated
        if not request.user or not request.user.is_authenticated:
            # Log detailed info about failed authentication
            auth_header = request.headers.get("authorization", "")
            user_agent = request.headers.get("user-agent", "unknown")
            from stapel_core.security import client_ip as _client_ip

            client_ip = _client_ip(request) or "unknown"

            # Check cookies
            _cookie_name = getattr(settings, "JWT_COOKIE_NAME", "stapel_jwt")
            _refresh_cookie_name = getattr(settings, "JWT_REFRESH_COOKIE_NAME", "stapel_refresh_jwt")
            jwt_cookie = request.COOKIES.get(_cookie_name, "")
            refresh_cookie = request.COOKIES.get(_refresh_cookie_name, "")

            # Log token info (last 10 chars for debugging without exposing full token)
            token_suffix = "no_token"
            if auth_header:
                token_suffix = f"header:{auth_header[-10:]}"
            elif jwt_cookie:
                token_suffix = f"cookie:{jwt_cookie[-10:]}"

            logger.warning(
                f"401 Unauthorized /api/me/ - "
                f"user={getattr(request.user, 'id', 'AnonymousUser')}, "
                f"token_suffix={token_suffix}, "
                f"auth_header_present={bool(auth_header)}, "
                f"jwt_cookie_present={bool(jwt_cookie)}, "
                f"refresh_cookie_present={bool(refresh_cookie)}, "
                f"user_agent={user_agent}, "
                f"client_ip={client_ip}"
            )

            resp = StapelErrorResponse(401, ERR_401_UNAUTHORIZED)
            resp["Accept-CH"] = _CH_HINTS
            return resp

        serializer = self.get_me_response_serializer_class()(request.user)
        resp = StapelResponse(serializer)
        resp["Accept-CH"] = _CH_HINTS
        return resp

    @extend_schema(
        description="Verify JWT token",
        request=TokenVerifySerializer,
        responses={200: TokenVerifyResponseSerializer, 401: StapelErrorSerializer},
    )
    @action(detail=False, methods=["post"])
    def verify_token(self, request):  # noqa: R007
        """Verify JWT token"""
        from stapel_core.django.jwt.provider import jwt_provider

        token = request.data.get("token")
        if not token:
            return StapelErrorResponse(400, ERR_400_TOKEN_REQUIRED)

        try:
            # Validate token using jwt_provider
            payload = jwt_provider.validate_token(token)

            if not payload:
                return StapelErrorResponse(401, ERR_401_TOKEN_INVALID)

            # Check if blacklisted
            if jwt_provider.is_blacklisted(token):
                return StapelErrorResponse(401, ERR_401_TOKEN_REVOKED)

            user_id = payload.get("user_id")
            user = User.objects.get(id=user_id)
            # The token check above knows the token, not the account.
            from stapel_auth.sessions.guard import account_disabled_error

            if account_disabled_error(user) is not None:
                return StapelErrorResponse(401, ERR_401_ACCOUNT_DISABLED)

            verify_dto = TokenVerifyResponse(valid=True, user=user)
            return StapelResponse(
                self.get_token_verify_response_serializer_class()(verify_dto),
                status=status.HTTP_200_OK,
            )
        except User.DoesNotExist:
            return StapelErrorResponse(401, ERR_401_USER_NOT_FOUND)
        except Exception as e:
            logger.error(f"Token verification error: {e}")
            return StapelErrorResponse(401, ERR_401_TOKEN_INVALID)


@extend_schema_view(
    phone_instant_request_old=extend_schema(tags=["Phone Change"]),
    phone_instant_verify_old=extend_schema(tags=["Phone Change"]),
    phone_instant_request_new=extend_schema(tags=["Phone Change"]),
    phone_instant_verify_new=extend_schema(tags=["Phone Change"]),
    phone_delayed_request_new=extend_schema(tags=["Phone Change"]),
    phone_delayed_initiate=extend_schema(tags=["Phone Change"]),
    phone_delayed_status=extend_schema(tags=["Phone Change"]),
    phone_delayed_cancel=extend_schema(tags=["Phone Change"]),
    email_instant_request_old=extend_schema(tags=["Email Change"]),
    email_instant_verify_old=extend_schema(tags=["Email Change"]),
    email_instant_request_new=extend_schema(tags=["Email Change"]),
    email_instant_verify_new=extend_schema(tags=["Email Change"]),
    email_delayed_request_new=extend_schema(tags=["Email Change"]),
    email_delayed_initiate=extend_schema(tags=["Email Change"]),
    email_delayed_status=extend_schema(tags=["Email Change"]),
    email_delayed_cancel=extend_schema(tags=["Email Change"]),
)
class AuthenticatorChangeViewSet(SerializerSeamsMixin, viewsets.GenericViewSet):
    """ViewSet for authenticator (phone/email) change flows."""

    permission_classes = [permissions.IsAuthenticated, DenyEnrollOnly, IsNotAnonymousUser]

    # Changing an authenticator starts by proving the CURRENT one, and a
    # guest holds none: setting an address on an anonymous session promotes
    # it (otp/services.promote_anonymous_session), which is the other door.
    # The service already answers no_current_value here; the gate says why.
    stapel_anonymous_access = ANONYMOUS_DENIED


    # Overridable serializer seams (see SerializerSeamsMixin); the same
    # serializers back both the phone and the email flavours of each flow.
    instant_request_old_request_serializer_class = InstantChangeRequestOldSerializer
    instant_verify_old_request_serializer_class = InstantChangeVerifyOldSerializer
    instant_request_new_request_serializer_class = InstantChangeRequestNewSerializer
    instant_verify_new_request_serializer_class = InstantChangeVerifyNewSerializer
    delayed_request_new_request_serializer_class = DelayedChangeRequestNewSerializer
    delayed_initiate_request_serializer_class = DelayedChangeInitiateSerializer
    delayed_cancel_request_serializer_class = DelayedChangeCancelSerializer
    phone_instant_request_old_request_serializer_class = InstantChangeRequestOldSerializer
    phone_instant_verify_old_request_serializer_class = InstantChangeVerifyOldSerializer
    phone_instant_request_new_request_serializer_class = InstantChangeRequestNewSerializer
    phone_instant_verify_new_request_serializer_class = InstantChangeVerifyNewSerializer
    phone_delayed_request_new_request_serializer_class = DelayedChangeRequestNewSerializer
    phone_delayed_initiate_request_serializer_class = DelayedChangeInitiateSerializer
    phone_delayed_cancel_request_serializer_class = DelayedChangeCancelSerializer
    email_instant_request_old_request_serializer_class = InstantChangeRequestOldSerializer
    email_instant_verify_old_request_serializer_class = InstantChangeVerifyOldSerializer
    email_instant_request_new_request_serializer_class = InstantChangeRequestNewSerializer
    email_instant_verify_new_request_serializer_class = InstantChangeVerifyNewSerializer
    email_delayed_request_new_request_serializer_class = DelayedChangeRequestNewSerializer
    email_delayed_initiate_request_serializer_class = DelayedChangeInitiateSerializer
    email_delayed_cancel_request_serializer_class = DelayedChangeCancelSerializer
    instant_request_old_response_serializer_class = InstantRequestOldResponseSerializer
    instant_verify_old_response_serializer_class = InstantVerifyOldResponseSerializer
    instant_request_new_response_serializer_class = InstantRequestNewResponseSerializer
    auth_response_serializer_class = AuthResponseSerializer
    delayed_initiate_response_serializer_class = DelayedInitiateResponseSerializer
    delayed_status_response_serializer_class = DelayedStatusResponseSerializer
    delayed_cancel_response_serializer_class = DelayedCancelResponseSerializer

    def _service_error_to_response(self, result):
        """Convert service error dict to StapelErrorResponse."""
        error = result.get("error", "unknown_error")

        if error == "rate_limit":
            return error_429_rate_limit(result.get("retry_after"))
        if error == "blocked":
            return StapelErrorResponse(
                422,
                ERR_422_BLOCKED,
                params=retry_params(result.get("retry_after")),
            )
        if error == "not_available":
            return StapelErrorResponse(409, ERR_400_NOT_AVAILABLE)
        if error == "no_current_value":
            return StapelErrorResponse(400, ERR_400_NO_CURRENT_VALUE)
        if error == "proof_required":
            return StapelErrorResponse(400, ERR_400_NEW_VALUE_PROOF_REQUIRED)
        if error in ("invalid_change_token", "value_mismatch"):
            return StapelErrorResponse(400, ERR_400_INVALID_CHANGE_TOKEN)
        if error == "not_found":
            return StapelErrorResponse(404, ERR_404_CHANGE_NOT_FOUND)
        if error == "invalid_code":
            return StapelErrorResponse(
                400,
                ERR_400_INVALID_CODE,
                params={"attempts_remaining": result.get("attempts_remaining")},
            )
        if error == "unavailable":
            return StapelErrorResponse(503, ERR_503_VERIFICATION_UNAVAILABLE)
        if error == "expired":
            return StapelErrorResponse(400, ERR_400_CODE_EXPIRED)
        if error == "send_failed":
            return StapelErrorResponse(500, ERR_500_SEND_FAILED)

        return StapelErrorResponse(400, ERR_400_BAD_REQUEST)

    def _delayed_change_closed(self):
        """The refusal to start a delayed change while its axis is off. The
        URLconf does not mount those routes then; this covers a host that did."""
        from stapel_auth.conf import auth_settings

        if auth_settings.AUTH_DELAYED_CONTACT_CHANGE:
            return None
        return StapelErrorResponse(403, ERR_403_DELAYED_CHANGE_DISABLED)

    def _delayed_request_new(self, request, kind, missing_key):
        closed = self._delayed_change_closed()
        if closed is not None:
            return closed
        serializer = self.get_delayed_request_new_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get(kind)
        if not new_value:
            return StapelErrorResponse(400, missing_key)
        from stapel_core.security import client_ip

        result = AuthenticatorChangeService().request_new_delayed_otp(
            request.user, kind, new_value,
            device_id=serializer.validated_data.get("device_id"),
            client_ip=client_ip(request) or None,
        )
        if result.get("success"):
            dto = InstantRequestNewResponse(message=f"Verification code sent to new {kind}")
            return StapelResponse(self.get_instant_request_new_response_serializer_class()(dto))
        return self._service_error_to_response(result)

    # ── Phone Instant ────────────────────────────────────────

    @extend_schema(
        request=InstantChangeRequestOldSerializer,
        responses={200: InstantRequestOldResponseSerializer},
    )
    @action(detail=False, methods=["post"], url_path="phone/change/instant/request-old")
    def phone_instant_request_old(self, request):  # noqa: R007
        serializer = self.get_instant_request_old_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        svc = AuthenticatorChangeService()
        result = svc.request_old_otp(
            request.user, "phone", serializer.validated_data.get("device_id")
        )
        if result.get("success"):
            dto = InstantRequestOldResponse(
                message="Verification code sent to your current phone",
                masked_target=result["masked_target"],
            )
            return StapelResponse(
                self.get_instant_request_old_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    @extend_schema(
        request=InstantChangeVerifyOldSerializer,
        responses={200: InstantVerifyOldResponseSerializer},
    )
    @action(detail=False, methods=["post"], url_path="phone/change/instant/verify-old")
    def phone_instant_verify_old(self, request):  # noqa: R007
        serializer = self.get_instant_verify_old_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        svc = AuthenticatorChangeService()
        result = svc.verify_old_otp(
            request.user, "phone", serializer.validated_data["code"]
        )
        if result.get("success"):
            dto = InstantVerifyOldResponse(
                status="OLD_VERIFIED",
                change_token=result["change_token"],
                expires_at=result["expires_at"],
            )
            return StapelResponse(
                self.get_instant_verify_old_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    @extend_schema(
        request=InstantChangeRequestNewSerializer,
        responses={
            200: InstantRequestNewResponseSerializer,
            409: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="phone/change/instant/request-new")
    def phone_instant_request_new(self, request):  # noqa: R007
        serializer = self.get_instant_request_new_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get("phone")
        if not new_value:
            return StapelErrorResponse(400, ERR_400_PHONE_REQUIRED)
        svc = AuthenticatorChangeService()
        result = svc.request_new_otp(
            request.user, "phone", new_value, serializer.validated_data["change_token"]
        )
        if result.get("success"):
            dto = InstantRequestNewResponse(
                message="Verification code sent to new phone"
            )
            return StapelResponse(
                self.get_instant_request_new_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    @extend_schema(
        request=InstantChangeVerifyNewSerializer,
        responses={200: AuthResponseSerializer, 409: None},
    )
    @action(detail=False, methods=["post"], url_path="phone/change/instant/verify-new")
    def phone_instant_verify_new(self, request):  # noqa: R007
        serializer = self.get_instant_verify_new_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get("phone")
        if not new_value:
            return StapelErrorResponse(400, ERR_400_PHONE_REQUIRED)
        svc = AuthenticatorChangeService()
        # A code to the NEW phone proves that phone, not the account: the
        # new session is as fresh as the one making the change.
        parent = inherit(current_session(request))
        result = svc.verify_new_and_apply(
            request.user,
            "phone",
            new_value,
            serializer.validated_data["code"],
            serializer.validated_data["change_token"],
        )
        if result.get("success"):
            request.user.refresh_from_db()
            access_token, refresh_token = _issue_session_tokens(
                request.user, request, path=SessionPath.PHONE_INSTANT, authenticated_at=parent
            )
            tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
            auth_dto = AuthResponse(
                status=AuthStatus.MODIFIED, user=request.user, tokens=tokens_dto,
                contact_released_from_another_account=was_released_elsewhere(request.user),
            )
            response = Response(
                self.get_auth_response_serializer_class()(auth_dto).data
            )
            from stapel_core.django.jwt.utils import set_jwt_cookies

            from stapel_auth.hint_cookie import set_auth_hint_cookie

            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            return response
        return self._service_error_to_response(result)

    # ── Email Instant ────────────────────────────────────────

    @extend_schema(
        request=InstantChangeRequestOldSerializer,
        responses={200: InstantRequestOldResponseSerializer},
    )
    @action(detail=False, methods=["post"], url_path="email/change/instant/request-old")
    def email_instant_request_old(self, request):  # noqa: R007
        serializer = self.get_instant_request_old_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        svc = AuthenticatorChangeService()
        result = svc.request_old_otp(
            request.user, "email", serializer.validated_data.get("device_id")
        )
        if result.get("success"):
            dto = InstantRequestOldResponse(
                message="Verification code sent to your current email",
                masked_target=result["masked_target"],
            )
            return StapelResponse(
                self.get_instant_request_old_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    @extend_schema(
        request=InstantChangeVerifyOldSerializer,
        responses={200: InstantVerifyOldResponseSerializer},
    )
    @action(detail=False, methods=["post"], url_path="email/change/instant/verify-old")
    def email_instant_verify_old(self, request):  # noqa: R007
        serializer = self.get_instant_verify_old_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        svc = AuthenticatorChangeService()
        result = svc.verify_old_otp(
            request.user, "email", serializer.validated_data["code"]
        )
        if result.get("success"):
            dto = InstantVerifyOldResponse(
                status="OLD_VERIFIED",
                change_token=result["change_token"],
                expires_at=result["expires_at"],
            )
            return StapelResponse(
                self.get_instant_verify_old_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    @extend_schema(
        request=InstantChangeRequestNewSerializer,
        responses={
            200: InstantRequestNewResponseSerializer,
            409: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="email/change/instant/request-new")
    def email_instant_request_new(self, request):  # noqa: R007
        serializer = self.get_instant_request_new_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get("email")
        if not new_value:
            return StapelErrorResponse(400, ERR_400_EMAIL_REQUIRED)
        svc = AuthenticatorChangeService()
        result = svc.request_new_otp(
            request.user, "email", new_value, serializer.validated_data["change_token"]
        )
        if result.get("success"):
            dto = InstantRequestNewResponse(
                message="Verification code sent to new email"
            )
            return StapelResponse(
                self.get_instant_request_new_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    @extend_schema(
        request=InstantChangeVerifyNewSerializer,
        responses={200: AuthResponseSerializer, 409: None},
    )
    @action(detail=False, methods=["post"], url_path="email/change/instant/verify-new")
    def email_instant_verify_new(self, request):  # noqa: R007
        serializer = self.get_instant_verify_new_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get("email")
        if not new_value:
            return StapelErrorResponse(400, ERR_400_EMAIL_REQUIRED)
        svc = AuthenticatorChangeService()
        # A code to the NEW email proves that email, not the account: the
        # new session is as fresh as the one making the change.
        parent = inherit(current_session(request))
        result = svc.verify_new_and_apply(
            request.user,
            "email",
            new_value,
            serializer.validated_data["code"],
            serializer.validated_data["change_token"],
        )
        if result.get("success"):
            request.user.refresh_from_db()
            access_token, refresh_token = _issue_session_tokens(
                request.user, request, path=SessionPath.EMAIL_INSTANT, authenticated_at=parent
            )
            tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
            auth_dto = AuthResponse(
                status=AuthStatus.MODIFIED, user=request.user, tokens=tokens_dto,
                contact_released_from_another_account=was_released_elsewhere(request.user),
            )
            response = Response(
                self.get_auth_response_serializer_class()(auth_dto).data
            )
            from stapel_core.django.jwt.utils import set_jwt_cookies

            from stapel_auth.hint_cookie import set_auth_hint_cookie

            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            return response
        return self._service_error_to_response(result)

    # ── Phone Delayed ────────────────────────────────────────

    @extend_schema(
        description=(
            "Send a code to the NEW phone. Pass it as `code` to "
            "`change/delayed/initiate/`. Creates no change request."
        ),
        request=DelayedChangeRequestNewSerializer,
        responses={
            200: InstantRequestNewResponseSerializer,
            400: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            429: StapelErrorSerializer,
            500: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="phone/change/delayed/request-new")
    def phone_delayed_request_new(self, request):  # noqa: R007
        return self._delayed_request_new(request, "phone", ERR_400_PHONE_REQUIRED)

    @extend_schema(
        description=(
            "Schedule the change of the account's phone in 14 days. `code` is the "
            "one `change/delayed/request-new/` sent to the new phone; without it "
            "the answer is 400 `error.400.new_value_proof_required` and nothing "
            "is created. The current phone is notified and the request can be "
            "cancelled until it is applied. If the new phone belongs to another "
            "account by then, the change is not applied."
        ),
        request=DelayedChangeInitiateSerializer,
        responses={
            201: DelayedInitiateResponseSerializer,
            400: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            503: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="phone/change/delayed/initiate")
    def phone_delayed_initiate(self, request):  # noqa: R007
        closed = self._delayed_change_closed()
        if closed is not None:
            return closed
        if isinstance(request.data, dict) and not request.data.get("code"):
            return StapelErrorResponse(400, ERR_400_NEW_VALUE_PROOF_REQUIRED)
        serializer = self.get_delayed_initiate_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get("phone")
        if not new_value:
            return StapelErrorResponse(400, ERR_400_PHONE_REQUIRED)
        svc = AuthenticatorChangeService()
        from stapel_auth.utils import mask_value

        from stapel_core.security import client_ip

        ip = client_ip(request)
        result = svc.initiate_delayed(
            request.user,
            "phone",
            new_value,
            code=serializer.validated_data["code"],
            device_id=serializer.validated_data.get("device_id", ""),
            ip=ip or None,
            user_agent=request.headers.get("user-agent", ""),
        )
        if result.get("success"):
            dto = DelayedInitiateResponse(
                status="PENDING",
                change_request_id=result["change_request_id"],
                new_value_masked=mask_value(new_value, "phone"),
                scheduled_at=result["scheduled_at"],
                can_cancel_until=result["scheduled_at"],
            )
            return StapelResponse(
                self.get_delayed_initiate_response_serializer_class()(dto),
                status=status.HTTP_201_CREATED,
            )
        return self._service_error_to_response(result)

    @extend_schema(responses={200: DelayedStatusResponseSerializer})
    @action(detail=False, methods=["get"], url_path="phone/change/delayed/status")
    def phone_delayed_status(self, request):  # noqa: R007
        svc = AuthenticatorChangeService()
        info = svc.get_pending_status(request.user, "phone")
        if info:
            dto = DelayedStatusResponse(has_pending_change=True, **info)
            return StapelResponse(
                self.get_delayed_status_response_serializer_class()(dto)
            )
        dto = DelayedStatusResponse(has_pending_change=False)
        return StapelResponse(self.get_delayed_status_response_serializer_class()(dto))

    @extend_schema(
        request=DelayedChangeCancelSerializer,
        responses={200: DelayedCancelResponseSerializer, 404: StapelErrorSerializer},
    )
    @action(detail=False, methods=["post"], url_path="phone/change/delayed/cancel")
    def phone_delayed_cancel(self, request):  # noqa: R007
        serializer = self.get_delayed_cancel_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        svc = AuthenticatorChangeService()
        result = svc.cancel_pending(
            request.user, "phone", serializer.validated_data["change_request_id"]
        )
        if result.get("success"):
            dto = DelayedCancelResponse(
                status="CANCELLED", message="Authenticator change request cancelled"
            )
            return StapelResponse(
                self.get_delayed_cancel_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)

    # ── Email Delayed ────────────────────────────────────────

    @extend_schema(
        description=(
            "Send a code to the NEW email. Pass it as `code` to "
            "`change/delayed/initiate/`. Creates no change request."
        ),
        request=DelayedChangeRequestNewSerializer,
        responses={
            200: InstantRequestNewResponseSerializer,
            400: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            429: StapelErrorSerializer,
            500: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="email/change/delayed/request-new")
    def email_delayed_request_new(self, request):  # noqa: R007
        return self._delayed_request_new(request, "email", ERR_400_EMAIL_REQUIRED)

    @extend_schema(
        description=(
            "Schedule the change of the account's email in 14 days. `code` is the "
            "one `change/delayed/request-new/` sent to the new email; without it "
            "the answer is 400 `error.400.new_value_proof_required` and nothing "
            "is created. The current email is notified and the request can be "
            "cancelled until it is applied. If the new email belongs to another "
            "account by then, the change is not applied."
        ),
        request=DelayedChangeInitiateSerializer,
        responses={
            201: DelayedInitiateResponseSerializer,
            400: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
            422: StapelErrorSerializer,
            503: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="email/change/delayed/initiate")
    def email_delayed_initiate(self, request):  # noqa: R007
        closed = self._delayed_change_closed()
        if closed is not None:
            return closed
        if isinstance(request.data, dict) and not request.data.get("code"):
            return StapelErrorResponse(400, ERR_400_NEW_VALUE_PROOF_REQUIRED)
        serializer = self.get_delayed_initiate_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        new_value = serializer.validated_data.get("email")
        if not new_value:
            return StapelErrorResponse(400, ERR_400_EMAIL_REQUIRED)
        svc = AuthenticatorChangeService()
        from stapel_auth.utils import mask_value

        from stapel_core.security import client_ip

        ip = client_ip(request)
        result = svc.initiate_delayed(
            request.user,
            "email",
            new_value,
            code=serializer.validated_data["code"],
            device_id=serializer.validated_data.get("device_id", ""),
            ip=ip or None,
            user_agent=request.headers.get("user-agent", ""),
        )
        if result.get("success"):
            dto = DelayedInitiateResponse(
                status="PENDING",
                change_request_id=result["change_request_id"],
                new_value_masked=mask_value(new_value, "email"),
                scheduled_at=result["scheduled_at"],
                can_cancel_until=result["scheduled_at"],
            )
            return StapelResponse(
                self.get_delayed_initiate_response_serializer_class()(dto),
                status=status.HTTP_201_CREATED,
            )
        return self._service_error_to_response(result)

    @extend_schema(responses={200: DelayedStatusResponseSerializer})
    @action(detail=False, methods=["get"], url_path="email/change/delayed/status")
    def email_delayed_status(self, request):  # noqa: R007
        svc = AuthenticatorChangeService()
        info = svc.get_pending_status(request.user, "email")
        if info:
            dto = DelayedStatusResponse(has_pending_change=True, **info)
            return StapelResponse(
                self.get_delayed_status_response_serializer_class()(dto)
            )
        dto = DelayedStatusResponse(has_pending_change=False)
        return StapelResponse(self.get_delayed_status_response_serializer_class()(dto))

    @extend_schema(
        request=DelayedChangeCancelSerializer,
        responses={200: DelayedCancelResponseSerializer, 404: StapelErrorSerializer},
    )
    @action(detail=False, methods=["post"], url_path="email/change/delayed/cancel")
    def email_delayed_cancel(self, request):  # noqa: R007
        serializer = self.get_delayed_cancel_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        svc = AuthenticatorChangeService()
        result = svc.cancel_pending(
            request.user, "email", serializer.validated_data["change_request_id"]
        )
        if result.get("success"):
            dto = DelayedCancelResponse(
                status="CANCELLED", message="Authenticator change request cancelled"
            )
            return StapelResponse(
                self.get_delayed_cancel_response_serializer_class()(dto)
            )
        return self._service_error_to_response(result)


# ── Password ViewSet ──────────────────────────────────────────────────────────
