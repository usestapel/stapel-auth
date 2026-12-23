"""Views for the password authentication domain."""

import logging

from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import permissions, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from stapel_core.django.api.errors import (
    ERR_400_BAD_REQUEST,
    StapelErrorResponse,
    StapelResponse,
)
from stapel_core.django.openapi.schemas import StapelErrorSerializer

from stapel_auth.mfa.dto import TOTPChallengeResponse, TOTPChallengeStatus
from stapel_auth.otp.dto import OtpSentResponse
from stapel_auth.sessions.dto import AuthResponse, AuthStatus, TokenPairResponse
from stapel_auth.errors import (
    ERR_400_NO_PASSWORD,
    ERR_400_WRONG_PASSWORD,
    ERR_401_INVALID_CREDENTIALS,
    ERR_409_EMAIL_TAKEN,
    ERR_409_PHONE_TAKEN,
    ERR_409_USERNAME_TAKEN,
)
from stapel_auth.password.dto import (
    FirstLoginChallengeResponse,
    FirstLoginChallengeStatus,
    FirstLoginRequirement,
    PasswordMethodsResponse,
)
from stapel_auth.password.serializers import (
    FirstLoginChallengeResponseSerializer,
    ForcedPasswordChangeSerializer,
    PasswordChangeDirectSerializer,
    PasswordLoginSerializer,
    PasswordMethodsResponseSerializer,
    PasswordOtpRequestSerializer,
    PasswordOtpVerifySerializer,
    PasswordRegisterSerializer,
    PasswordResetEmailRequestSerializer,
    PasswordResetEmailVerifySerializer,
    PasswordResetPhoneRequestSerializer,
    PasswordResetPhoneVerifySerializer,
)
from stapel_auth.password.services import FirstLoginPolicyService, PasswordService
from stapel_auth.mfa.serializers import TOTPChallengeResponseSerializer
from stapel_auth.otp.serializers import OtpSentResponseSerializer
from stapel_auth.sessions.serializers import (
    AuthResponseSerializer,
    LoginResponseSerializer,
    PasswordChangedResponseSerializer,
    PasswordOtpChangeResponseSerializer,
    SimpleStatusSerializer,
)
from stapel_auth.sessions.guard import (
    SessionPath,
    account_disabled_error,
    audited_refusal,
    first_login_error,
)
from stapel_auth.sessions.services import current_session_jti
from stapel_auth.sessions.views import _add_login_hints, _issue_session_tokens
from stapel_auth.utils import SerializerSeamsMixin
from stapel_auth.permissions import DenyEnrollOnly

logger = logging.getLogger(__name__)


def first_login_intermediate_response(
    user, serializer_class=None, *, path=SessionPath.PASSWORD
):
    """Interactive form of the first-login denial, or None when clear.

    The *interactive* rendering of the same rule the session gate enforces
    (see :mod:`stapel_auth.sessions.guard`): where the minter raises
    ``SessionIssuanceDenied``, an already-interactive credential path
    returns the challenge as a 200 DTO instead, so the client's login state
    machine stays on the happy path. The rule itself is NOT re-implemented
    here — it is read off :func:`~stapel_auth.sessions.guard.first_login_error`,
    so there is exactly one definition of "which flag owes which step" and
    one place that mints the challenge.

    Returns ``None`` when no step is owed; accounts without flags keep a
    byte-identical login path.
    """
    denial = first_login_error(user, path=path)
    if denial is None:
        return None
    dto = FirstLoginChallengeResponse(
        status=FirstLoginChallengeStatus.FIRST_LOGIN_REQUIRED,
        requires=FirstLoginRequirement(denial.requires),
        challenge_token=denial.challenge_token,
        expires_in=denial.expires_in,
    )
    return StapelResponse((serializer_class or FirstLoginChallengeResponseSerializer)(dto))


# ── Password ViewSet ──────────────────────────────────────────────────────────


@extend_schema_view(
    login=extend_schema(tags=["Password Auth"]),
    methods=extend_schema(tags=["Password Auth"]),
    change_direct=extend_schema(tags=["Password Auth"]),
    change_otp_request=extend_schema(tags=["Password Auth"]),
    change_otp_verify=extend_schema(tags=["Password Auth"]),
    reset_email_request=extend_schema(tags=["Password Auth"]),
    reset_email_verify=extend_schema(tags=["Password Auth"]),
    reset_phone_request=extend_schema(tags=["Password Auth"]),
    reset_phone_verify=extend_schema(tags=["Password Auth"]),
    forced_change=extend_schema(tags=["Password Auth"]),
)
class PasswordViewSet(SerializerSeamsMixin, viewsets.GenericViewSet):
    permission_classes = [permissions.AllowAny]

    # Overridable serializer seams (see SerializerSeamsMixin).
    login_request_serializer_class = PasswordLoginSerializer
    change_direct_request_serializer_class = PasswordChangeDirectSerializer
    change_otp_request_serializer_class = PasswordOtpRequestSerializer
    change_otp_verify_request_serializer_class = PasswordOtpVerifySerializer
    reset_email_request_serializer_class = PasswordResetEmailRequestSerializer
    reset_email_verify_request_serializer_class = PasswordResetEmailVerifySerializer
    reset_phone_request_serializer_class = PasswordResetPhoneRequestSerializer
    reset_phone_verify_request_serializer_class = PasswordResetPhoneVerifySerializer
    register_request_serializer_class = PasswordRegisterSerializer
    forced_change_request_serializer_class = ForcedPasswordChangeSerializer
    auth_response_serializer_class = AuthResponseSerializer
    totp_challenge_response_serializer_class = TOTPChallengeResponseSerializer
    first_login_challenge_response_serializer_class = FirstLoginChallengeResponseSerializer
    methods_response_serializer_class = PasswordMethodsResponseSerializer
    otp_sent_response_serializer_class = OtpSentResponseSerializer
    status_response_serializer_class = SimpleStatusSerializer

    #: The actions a caller with no session may reach. Everything else — an
    #: action added tomorrow included — needs one.
    #:
    #: This list used to run the other way round: it named the AUTHENTICATED
    #: actions and answered AllowAny for the rest, so the cost of forgetting
    #: to update it was a public endpoint. Deny-by-default makes the same
    #: forgetting cost a 401 instead, which is the failure a test catches on
    #: the first run (see tests/test_permission_default_deny.py).
    _public_actions = frozenset(
        {
            "login",
            "register",
            # Password reset: the caller has lost the credential by
            # definition, so the flow authenticates by OTP, not by session.
            "reset_email_request",
            "reset_email_verify",
            "reset_phone_request",
            "reset_phone_verify",
            # Forced first-login change: authenticated by the challenge_token
            # the intermediate response handed out, not by a session.
            "forced_change",
        }
    )

    def get_permissions(self):
        if self.action in self._public_actions:
            return [permissions.AllowAny()]
        return [permissions.IsAuthenticated(), DenyEnrollOnly()]

    @extend_schema(
        description="Login with email/username and password. Returns `LoginResponse` — either `AuthResponse` (status=LOGGED_IN) or `TOTPChallengeResponse` (status=TOTP_REQUIRED). When TOTP is required, pass `challenge_token` to `POST /totp/challenge/verify/`.",
        request=PasswordLoginSerializer,
        responses={200: LoginResponseSerializer, 401: StapelErrorSerializer},
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="login",
        permission_classes=[permissions.AllowAny],
    )
    def login(self, request):  # noqa: R007
        from stapel_core.django.api.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings

        if not auth_settings.AUTH_PASSWORD_LOGIN:
            return error_403_forbidden()

        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.errors import ERR_423_ACCOUNT_LOCKED, retry_params
        from stapel_auth.hint_cookie import set_auth_hint_cookie
        from stapel_auth.mfa.services import TOTPService
        from stapel_auth.security.services import LockoutService
        from stapel_auth.sessions.services import AuditService

        serializer = self.get_login_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        identifier = serializer.validated_data["login"]

        is_locked, retry_after = LockoutService.check(identifier)
        if is_locked:
            return StapelErrorResponse(
                423, ERR_423_ACCOUNT_LOCKED, params=retry_params(retry_after)
            )

        user = PasswordService.login(identifier, serializer.validated_data["password"])
        if user is None:
            outcome = LockoutService.register_failure(identifier, request=request)
            if outcome.lockout_seconds:
                return StapelErrorResponse(
                    423, ERR_423_ACCOUNT_LOCKED, params=retry_params(outcome.lockout_seconds)
                )
            AuditService.log("login_failed", request=request, identifier=identifier)
            return StapelErrorResponse(401, ERR_401_INVALID_CREDENTIALS)
        # Same rule the session gate enforces (sessions/guard.py), read off
        # the one predicate rather than re-checked here. Refused before the
        # step-up/first-login branches: a disabled account gets no challenge
        # of any kind, and the body carries no account detail.
        disabled = account_disabled_error(user)
        if disabled is not None:
            AuditService.log(
                "login_failed", user=user, request=request, reason="account_disabled"
            )
            return StapelErrorResponse(disabled.http_status, disabled.error_key)

        LockoutService.clear(identifier)

        # last_login is NOT stamped here: the two branches below can still turn
        # this request away with a TOTP challenge or a first-login challenge,
        # and a challenge is not a login. It is stamped by the choke point
        # (_issue_session_tokens) once a session is actually handed out.

        # TOTP step-up on password login, gated by PASSWORD_LOGIN_STEP_UP
        # (default True — a password alone is phishable).
        if auth_settings.PASSWORD_LOGIN_STEP_UP and TOTPService.is_enabled(user):
            challenge_token = TOTPService.create_challenge(str(user.id))
            dto = TOTPChallengeResponse(
                status=TOTPChallengeStatus.TOTP_REQUIRED,
                challenge_token=challenge_token,
                expires_in=TOTPService.CHALLENGE_TTL,
            )
            return StapelResponse(
                self.get_totp_challenge_response_serializer_class()(dto)
            )

        # First-login policy (org-program §C2): a flagged org-provisioned
        # account gets an intermediate challenge instead of a session. Runs
        # AFTER the TOTP step-up on purpose — a TOTP-enabled flagged account
        # must still prove the second factor first (the step-up verify
        # repeats this check before minting its session). Unflagged
        # accounts: required_intermediate() is None and nothing changes.
        intermediate = first_login_intermediate_response(
            user, self.get_first_login_challenge_response_serializer_class()
        )
        if intermediate is not None:
            return intermediate

        access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.PASSWORD)
        dto = AuthResponse(
            status=AuthStatus.LOGGED_IN,
            user=user,
            tokens=TokenPairResponse(refresh=refresh_token, access=access_token),
        )
        response = Response(self.get_auth_response_serializer_class()(dto).data)
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return _add_login_hints(response, critical=True)

    @extend_schema(
        description="Return available methods for changing the account password.",
        responses={200: PasswordMethodsResponseSerializer},
    )
    @action(
        detail=False,
        methods=["get"],
        url_path="methods",
        permission_classes=[permissions.IsAuthenticated],
    )
    def methods(self, request):  # noqa: R007
        dto = PasswordMethodsResponse(
            has_password=request.user.has_usable_password(),
            methods=PasswordService.get_available_methods(request.user),
        )
        return StapelResponse(self.get_methods_response_serializer_class()(dto))

    @extend_schema(
        description="Change password by providing the current password.",
        request=PasswordChangeDirectSerializer,
        responses={200: PasswordChangedResponseSerializer, 400: StapelErrorSerializer},
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="change",
        permission_classes=[permissions.IsAuthenticated],
    )
    def change_direct(self, request):  # noqa: R007
        if not request.user.has_usable_password():
            return StapelErrorResponse(400, ERR_400_NO_PASSWORD)
        serializer = self.get_change_direct_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        # A password change revokes every OTHER session (audit AUTH-05): the
        # user changing a password they still know is the classic reaction to
        # "someone else may be in my account", and leaving those sessions
        # alive is what lets the attacker outlive the reaction. The session
        # this request is made from survives, so the reaction does not log
        # the user out of the device they are reacting on — and no token is
        # re-issued here, which keeps this endpoint out of the admission
        # gate's business.
        ok = PasswordService.change_via_old(
            request.user,
            serializer.validated_data["old_password"],
            serializer.validated_data["new_password"],
            keep_session_jti=current_session_jti(request),
        )
        if not ok:
            return StapelErrorResponse(400, ERR_400_WRONG_PASSWORD)
        from stapel_auth.dto import SimpleStatusResponse

        return StapelResponse(
            self.get_status_response_serializer_class()(
                SimpleStatusResponse(status="password_changed")
            )
        )

    @extend_schema(
        description="Request OTP to own verified email or phone in order to change password.",
        request=PasswordOtpRequestSerializer,
        responses={
            200: OtpSentResponseSerializer,
            400: StapelErrorSerializer,
            422: StapelErrorSerializer,
            429: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="change/otp/request",
        permission_classes=[permissions.IsAuthenticated],
    )
    def change_otp_request(self, request):  # noqa: R007
        serializer = self.get_change_otp_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        masked = PasswordService.send_change_otp(
            request.user, serializer.validated_data["method"]
        )
        dto = OtpSentResponse(message="Verification code sent", target=masked)
        return StapelResponse(self.get_otp_sent_response_serializer_class()(dto))

    @extend_schema(
        description=(
            "Verify OTP and set new password (for authenticated users). Returns "
            "`SimpleStatusResponse` (status=password_changed) normally. If the "
            "caller was an anonymous guest session, a successful contact OTP "
            "verification here is itself an identity anchor — the same one "
            "email_verify/phone_verify promote on — so the account is promoted "
            "to registered and this instead returns a full `AuthResponse` "
            "(status=REGISTERED) with fresh tokens, since the promotion "
            "invalidated the session that was just revoked below."
        ),
        request=PasswordOtpVerifySerializer,
        responses={200: PasswordOtpChangeResponseSerializer, 400: StapelErrorSerializer},
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="change/otp/verify",
        permission_classes=[permissions.IsAuthenticated],
    )
    def change_otp_verify(self, request):  # noqa: R007
        serializer = self.get_change_otp_verify_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        was_anonymous = request.user.is_anonymous
        user = PasswordService.change_via_otp(
            request.user,
            method=serializer.validated_data["method"],
            code=serializer.validated_data["code"],
            new_password=serializer.validated_data["new_password"],
        )

        if was_anonymous and not user.is_anonymous:
            from stapel_auth.signup import notify_user_signed_up

            notify_user_signed_up(
                user, request=request, was_guest=True,
                signup_context=serializer.validated_data.get("signup_context"),
            )

        if not was_anonymous:
            from stapel_auth.dto import SimpleStatusResponse

            return StapelResponse(
                self.get_status_response_serializer_class()(
                    SimpleStatusResponse(status="password_changed")
                )
            )

        # The guest session was promoted mid-flow — `change_via_otp` already
        # revoked ALL sessions (including this request's own, same as the
        # `reset_email_verify`/`reset_phone_verify` precedent below), so a
        # fresh one is minted here and returned as a User-bearing AuthResponse
        # so the client's `session.adopt()` sees `user.is_anonymous === false`
        # and flips the local session to registered.
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from django.contrib.auth import get_user_model
        from django.db import router, transaction

        from stapel_auth.hint_cookie import keep_new_session_cookies, set_auth_hint_cookie
        from stapel_auth.sessions.guard import stale_credential_error
        from stapel_auth.sessions.services import stamp_last_login
        from stapel_auth.staff_roles import create_tokens_for_user

        from stapel_auth.sessions.services import (
            INTERACTIVE_NOW,
            SessionService,
            lock_user,
            new_session_id,
        )

        # Mints around the choke point (see the bypass roster in
        # tests/test_session_issuance_gate.py), so it stamps for itself: the
        # promoted account is authenticating as a registered user right here.
        # The pair gets its session row like any login, so it is listed, can
        # be refreshed, and a per-device revoke reaches its access token.
        # The OTP code verified in this request is the credential.
        # Under the user's lock, against the stored password, like any other.
        with transaction.atomic(using=router.db_for_write(get_user_model())):
            denied = stale_credential_error(user, lock_user(user.pk))
            if denied is None:
                access_token, refresh_token = create_tokens_for_user(
                    user, session_id=new_session_id()
                )
                SessionService.create_for_pair(
                    user, access_token, refresh_token, request=request,
                    authenticated_at=INTERACTIVE_NOW,
                )
        if denied is not None:
            raise denied
        keep_new_session_cookies(request)
        stamp_last_login(user)
        dto = AuthResponse(
            status=AuthStatus.REGISTERED,
            user=user,
            tokens=TokenPairResponse(refresh=refresh_token, access=access_token),
        )
        response = Response(self.get_auth_response_serializer_class()(dto).data)
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return response

    @extend_schema(
        description="Request OTP to verified email to reset a forgotten password (unauthenticated).",
        request=PasswordResetEmailRequestSerializer,
        responses={
            200: OtpSentResponseSerializer,
            403: StapelErrorSerializer,
            404: StapelErrorSerializer,
            429: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="reset/email/request",
        permission_classes=[permissions.AllowAny],
    )
    def reset_email_request(self, request):  # noqa: R007
        serializer = self.get_reset_email_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        masked = PasswordService.reset_request(email=serializer.validated_data["email"])
        return StapelResponse(
            self.get_otp_sent_response_serializer_class()(
                OtpSentResponse(message="Verification code sent", target=masked)
            )
        )

    @extend_schema(
        description="Verify email OTP and set new password. Returns tokens — the user is logged in.",
        request=PasswordResetEmailVerifySerializer,
        responses={
            200: AuthResponseSerializer,
            400: StapelErrorSerializer,
            404: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="reset/email/verify",
        permission_classes=[permissions.AllowAny],
    )
    def reset_email_verify(self, request):  # noqa: R007
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.hint_cookie import set_auth_hint_cookie

        serializer = self.get_reset_email_verify_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        with audited_refusal(request, SessionPath.PASSWORD_RESET):
            user = PasswordService.reset_verify(
                email=serializer.validated_data["email"],
                code=serializer.validated_data["code"],
                new_password=serializer.validated_data["new_password"],
            )
        # Recovery, not admission. Through the one issuer, so the account
        # gate, the first-login policy, the tracked session, the audit event
        # and the login notification all happen exactly as on any other
        # login (audit AUTH-04).
        access_token, refresh_token = _issue_session_tokens(
            user, request, path=SessionPath.PASSWORD_RESET
        )
        dto = AuthResponse(
            status=AuthStatus.LOGGED_IN,
            user=user,
            tokens=TokenPairResponse(refresh=refresh_token, access=access_token),
        )
        response = Response(self.get_auth_response_serializer_class()(dto).data)
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return response

    @extend_schema(
        description="Request OTP to verified phone to reset a forgotten password (unauthenticated).",
        request=PasswordResetPhoneRequestSerializer,
        responses={
            200: OtpSentResponseSerializer,
            403: StapelErrorSerializer,
            404: StapelErrorSerializer,
            429: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="reset/phone/request",
        permission_classes=[permissions.AllowAny],
    )
    def reset_phone_request(self, request):  # noqa: R007
        serializer = self.get_reset_phone_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        from stapel_core.security import client_ip

        masked = PasswordService.reset_request(
            phone=serializer.validated_data["phone"], client_ip=client_ip(request)
        )
        return StapelResponse(
            self.get_otp_sent_response_serializer_class()(
                OtpSentResponse(message="Verification code sent", target=masked)
            )
        )

    @extend_schema(
        description="Verify phone OTP and set new password. Returns tokens — the user is logged in.",
        request=PasswordResetPhoneVerifySerializer,
        responses={
            200: AuthResponseSerializer,
            400: StapelErrorSerializer,
            404: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="reset/phone/verify",
        permission_classes=[permissions.AllowAny],
    )
    def reset_phone_verify(self, request):  # noqa: R007
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.hint_cookie import set_auth_hint_cookie

        serializer = self.get_reset_phone_verify_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)
        with audited_refusal(request, SessionPath.PASSWORD_RESET):
            user = PasswordService.reset_verify(
                phone=serializer.validated_data["phone"],
                code=serializer.validated_data["code"],
                new_password=serializer.validated_data["new_password"],
            )
        # Same as the email path: recovery goes through the one issuer.
        access_token, refresh_token = _issue_session_tokens(
            user, request, path=SessionPath.PASSWORD_RESET
        )
        dto = AuthResponse(
            status=AuthStatus.LOGGED_IN,
            user=user,
            tokens=TokenPairResponse(refresh=refresh_token, access=access_token),
        )
        response = Response(self.get_auth_response_serializer_class()(dto).data)
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return response

    @extend_schema(
        description="Register a new account with email/phone/username and password. Disabled by default — enable via AUTH_PASSWORD_REGISTRATION setting.",
        request=PasswordRegisterSerializer,
        responses={
            200: AuthResponseSerializer,
            400: StapelErrorSerializer,
            403: StapelErrorSerializer,
            409: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="register",
        permission_classes=[permissions.AllowAny],
    )
    def register(self, request):  # noqa: R007
        from django.contrib.auth import get_user_model
        from django.contrib.auth.password_validation import validate_password
        from django.core.exceptions import ValidationError
        from stapel_core.django.api.errors import error_403_forbidden

        from stapel_auth.conf import auth_settings

        if not auth_settings.AUTH_PASSWORD_REGISTRATION:
            return error_403_forbidden()

        serializer = self.get_register_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        # Validate password strength via Django validators
        try:
            validate_password(data["password"])
        except ValidationError:
            return StapelErrorResponse(400, ERR_400_BAD_REQUEST)

        User = get_user_model()

        # Check uniqueness
        email = data.get("email")
        phone = data.get("phone")
        username = data.get("username")

        from django.contrib.auth.hashers import make_password

        from stapel_auth.accounts import (
            PROMOTED,
            contact_reserved,
            contact_transaction,
            create_account,
            lock_active,
            save_account,
            users_by_contact,
        )

        with audited_refusal(request, SessionPath.PASSWORD_REGISTER), contact_transaction(
            ("email", email), ("phone", phone)
        ):
            # Nothing is proved here, so any holder is in the way, and so is a
            # pending change that proved the value.
            if email and (users_by_contact("email", email).exists() or contact_reserved("email", email)):
                return StapelErrorResponse(409, ERR_409_EMAIL_TAKEN)
            if phone and (users_by_contact("phone", phone).exists() or contact_reserved("phone", phone)):
                return StapelErrorResponse(409, ERR_409_PHONE_TAKEN)
            if username and User.objects.filter(username=username).exists():
                return StapelErrorResponse(409, ERR_409_USERNAME_TAKEN)
            # The name a new account gets when none was asked for. A phone-only
            # account signs in with it, so a taken one is the caller's to
            # replace; with an e-mail it is decoration and one is generated.
            default_username = email.split("@")[0] if email else phone
            if default_username and User.objects.filter(username=default_username).exists():
                default_username = None

            # A caller already on an anonymous guest session: attach the new
            # fields to that SAME row instead of creating a second one, which
            # would silently orphan the guest row (and any data already hung off
            # it) — uniqueness against any OTHER account was already cleared
            # above. A logged-in NON-anonymous caller re-hitting this endpoint,
            # or no session at all, keeps the original behavior of creating a
            # brand-new account.
            auth_status = AuthStatus.REGISTERED
            signed_up = False
            was_guest = False
            if request.user.is_authenticated and request.user.is_anonymous:
                was_guest = True
                user = request.user
                lock_active(user)
                changed = ["password"]
                # Unverified for the same reason as the fresh-account branch below.
                if email:
                    user.email = email
                    user.is_email_verified = False
                    changed += ["email", "is_email_verified"]
                if phone:
                    user.phone = phone
                    user.is_phone_verified = False
                    changed += ["phone", "is_phone_verified"]
                if username:
                    user.username = username
                    changed.append("username")
                user.set_password(data["password"])
                if email or phone:
                    # THE IDENTITY MODEL: a verified anchor (email/phone) was
                    # just attached — promote. Matches the auth_type the
                    # fresh-account branch below gets implicitly (the model
                    # field's default, since that branch never sets auth_type
                    # explicitly either) when email is present; phone-only picks
                    # "phone" for the same reason.
                    from stapel_auth.otp.services import promote_anonymous_session

                    promote_anonymous_session(user, auth_type="email" if email else "phone")
                    signed_up = True
                elif auth_settings.AUTH_PASSWORD_DEANONYMIZES:
                    # Opt-in (THE IDENTITY MODEL knob): this deployment treats a
                    # password AS identity ("90s-style" login/password accounts),
                    # so a password-only register() on an anonymous session
                    # promotes it just like an anchor would.
                    from stapel_auth.otp.services import promote_anonymous_session

                    promote_anonymous_session(user, auth_type="password")
                    signed_up = True
                else:
                    # Default: password/passkey/TOTP are CREDENTIALS, not identity
                    # (THE IDENTITY MODEL): this only makes the SAME anonymous
                    # account portable (loginable from another device), it does
                    # not promote it. `auth_status` reflects that: MODIFIED
                    # (credential added), not REGISTERED.
                    auth_status = AuthStatus.MODIFIED
                if signed_up:
                    changed += PROMOTED
                save_account(user, *changed)
            else:
                if not (username or default_username or email):
                    return StapelErrorResponse(409, ERR_409_USERNAME_TAKEN)
                # The anchors are NOT verified: nothing proved the caller holds
                # the mailbox or the number. Whoever proves one later is not
                # bound to this row (``accounts.accepts_proof``).
                user = create_account(
                    announce=lambda created: self._publish_user_registered(created, request=request),
                    email=email,
                    phone=phone,
                    username=username or default_username or "",
                    is_email_verified=False,
                    is_phone_verified=False,
                    password=make_password(data["password"]),
                )
                # A password-only account holds no sign-in identity: not a sign-up.
                signed_up = bool(email or phone)

        if signed_up:
            from stapel_auth.signup import notify_user_signed_up

            notify_user_signed_up(
                user, request=request, was_guest=was_guest,
                signup_context=data.get("signup_context"),
            )

        access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.PASSWORD_REGISTER)
        dto = AuthResponse(
            status=auth_status,
            user=user,
            tokens=TokenPairResponse(refresh=refresh_token, access=access_token),
        )
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.hint_cookie import set_auth_hint_cookie

        response = StapelResponse(self.get_auth_response_serializer_class()(dto))
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return response

    @extend_schema(
        description=(
            "Complete a forced first-login password change (org-provisioned "
            "accounts, requires=password_change). Takes the challenge_token "
            "from the login intermediate plus the new password (validated by "
            "the deployment's password canon), clears the flag and returns a "
            "full `AuthResponse` — or, when the account ALSO has the "
            "mfa_enroll policy, the next `FirstLoginChallengeResponse` "
            "(requires=mfa_enroll) instead of a session. An invalid/expired "
            "token yields 400 `first_login_challenge_invalid`; a rejected "
            "password does NOT consume the challenge."
        ),
        request=ForcedPasswordChangeSerializer,
        responses={200: LoginResponseSerializer, 400: StapelErrorSerializer},
    )
    @action(
        detail=False,
        methods=["post"],
        url_path="forced-change",
        permission_classes=[permissions.AllowAny],
    )
    def forced_change(self, request):  # noqa: R007
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from django.contrib.auth import get_user_model
        from django.db import router, transaction

        from stapel_auth.accounts import lock_active, save_account
        from stapel_auth.errors import ERR_400_FIRST_LOGIN_CHALLENGE_INVALID
        from stapel_auth.hint_cookie import set_auth_hint_cookie
        from stapel_auth.sessions.services import AuditService

        serializer = self.get_forced_change_request_serializer_class()(
            data=request.data
        )
        serializer.is_valid(raise_exception=True)

        token = serializer.validated_data["challenge_token"]
        user = FirstLoginPolicyService.resolve_challenge(
            token, FirstLoginPolicyService.REQUIRES_PASSWORD_CHANGE
        )
        if user is None:
            return StapelErrorResponse(400, ERR_400_FIRST_LOGIN_CHALLENGE_INVALID)

        with (
            audited_refusal(request, SessionPath.FORCED_PASSWORD_CHANGE),
            transaction.atomic(using=router.db_for_write(get_user_model())),
        ):
            lock_active(user)
            user.set_password(serializer.validated_data["new_password"])
            user.password_change_required = False
            save_account(user, "password", "password_change_required")
        FirstLoginPolicyService.burn_challenge(token)
        AuditService.log("forced_password_change", user=user, request=request)

        # Both flags up: chain straight into the mfa_enroll intermediate —
        # the password is now the user's own, but a session still waits on
        # the strong factor (org-program §C2).
        intermediate = first_login_intermediate_response(
            user, self.get_first_login_challenge_response_serializer_class()
        )
        if intermediate is not None:
            return intermediate

        access_token, refresh_token = _issue_session_tokens(user, request, path=SessionPath.FORCED_PASSWORD_CHANGE)
        dto = AuthResponse(
            status=AuthStatus.LOGGED_IN,
            user=user,
            tokens=TokenPairResponse(refresh=refresh_token, access=access_token),
        )
        response = Response(self.get_auth_response_serializer_class()(dto).data)
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return _add_login_hints(response, critical=True)

    def _publish_user_registered(self, user, request=None) -> None:
        from stapel_auth.otp.views import _notify_user_registered

        _notify_user_registered(user, request=request)
