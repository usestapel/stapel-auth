"""Session views: JWT token issuance and session management."""

import logging

from django.contrib.auth import authenticate, get_user_model
from django.db import router, transaction
from drf_spectacular.utils import (
    extend_schema,
    extend_schema_view,
    inline_serializer,
)
from rest_framework import permissions, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView
from stapel_core.django.api.permissions import ANONYMOUS_ALLOWED
from stapel_core.django.openapi.contract import accepts_credentials
from stapel_core.django.errors import (
    StapelErrorResponse,
    StapelResponse,
)
from stapel_core.django.openapi import (
    StapelErrorSerializer,
)

from stapel_auth.conf import auth_settings
from stapel_auth.errors import *
from stapel_auth.mfa.dto import TOTPChallengeResponse, TOTPChallengeStatus
from stapel_auth.mfa.serializers import TOTPChallengeResponseSerializer
from stapel_auth.sessions.dto import (
    TokenPairResponse,
)
from stapel_auth.sessions.guard import (
    SessionIssuanceDenied,
    SessionPath,
    account_disabled_error,
    session_precondition_error,
    stale_credential_error,
)
from stapel_auth.sessions.serializers import (
    LegacyTokenResponseSerializer,
    SessionResponseSerializer,
    SimpleStatusSerializer,
    TokenPairSerializer,
    TokenRefreshRequestSerializer,
)
from stapel_auth.utils import SerializerSeamsMixin, require_object_body

logger = logging.getLogger(__name__)
User = get_user_model()


# ── Sub-package cross-imports ─────────────────────────────────────────────────
from stapel_auth.models import UserSession
from stapel_auth.permissions import REFRESH_COOKIE_CREDENTIAL, DenyEnrollOnly


@extend_schema(
    tags=["Token"],
    description=(
        "Deprecated alias of `POST /password/login/`. Mounted only while both "
        "`AUTH_LEGACY_TOKEN_LOGIN` and `AUTH_PASSWORD_LOGIN` are on; otherwise "
        "403. Subject to the same lockout and the same TOTP step-up "
        "(`PASSWORD_LOGIN_STEP_UP`), so the answer is either a `TokenPair` or a "
        "`TOTPChallengeResponse` — pass its `challenge_token` to "
        "`POST /totp/challenge/verify/`."
    ),
    request=inline_serializer(
        name="TokenObtainRequest",
        fields={
            "username": serializers.CharField(help_text="Username or email"),
            "password": serializers.CharField(help_text="Password"),
        },
    ),
    responses={
        200: LegacyTokenResponseSerializer,
        401: StapelErrorSerializer,
        403: StapelErrorSerializer,
        423: StapelErrorSerializer,
    },
)
class CustomTokenObtainPairView(SerializerSeamsMixin, APIView):
    """
    JWT token obtain view using unified jwt_provider.

    Accepts username/email and password, returns access and refresh tokens.

    Legacy alias of ``POST /password/login/``: same credential trade, older
    response shape. It is a second door onto the same room, so it must carry
    the same locks — the gate, the lockout counter and the TOTP step-up are
    the ones ``PasswordViewSet.login`` applies, read off the same settings.
    """

    permission_classes = [permissions.AllowAny]

    # Overridable serializer seams (see SerializerSeamsMixin).
    response_serializer_class = TokenPairSerializer
    totp_challenge_response_serializer_class = TOTPChallengeResponseSerializer

    def post(self, request):
        from stapel_core.django.api.errors import error_403_forbidden
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.errors import ERR_423_ACCOUNT_LOCKED, retry_params
        from stapel_auth.hint_cookie import set_auth_hint_cookie
        from stapel_auth.mfa.services import TOTPService
        from stapel_auth.security.services import LockoutService
        from stapel_auth.sessions.services import AuditService

        # Both gates must be open. AUTH_PASSWORD_LOGIN answers "may a password
        # buy a session at all" (/password/login/ has always consulted it);
        # AUTH_LEGACY_TOKEN_LOGIN answers "may it be bought through this
        # deprecated alias". Until this check the route was mounted with an
        # empty flag tuple and read neither, so a deployment on stock defaults
        # (AUTH_PASSWORD_LOGIN=False) believed password login was off while it
        # stood wide open here.
        if not (
            auth_settings.AUTH_LEGACY_TOKEN_LOGIN and auth_settings.AUTH_PASSWORD_LOGIN
        ):
            return error_403_forbidden()

        # Accept both 'username' and 'email' as login field (for backwards compatibility)
        username = request.data.get("username") or request.data.get("email")
        password = request.data.get("password")

        if not username or not password:
            return StapelErrorResponse(400, ERR_400_CREDENTIALS_REQUIRED)

        # The same lockout /password/login/ applies, keyed on the same
        # identifier so attempts through either door share one counter.
        # Without it this endpoint was an unlimited guessing oracle: no
        # throttle, no captcha, no attempt count.
        is_locked, retry_after = LockoutService.check(username)
        if is_locked:
            return StapelErrorResponse(
                423, ERR_423_ACCOUNT_LOCKED, params=retry_params(retry_after)
            )

        # Authenticate user
        user = authenticate(request, username=username, password=password)

        if user is None:
            # Try email authentication
            from stapel_auth.accounts import users_by_email

            for user_by_email in users_by_email(username):
                user = authenticate(
                    request, username=user_by_email.username, password=password
                )
                if user is not None:
                    break

        if user is None:
            from stapel_auth.accounts import authenticate_released

            released = authenticate_released(username, password)
            user = released if released is not None and released.is_active else None

        if user is None:
            outcome = LockoutService.register_failure(username, request=request)
            if outcome.lockout_seconds:
                return StapelErrorResponse(
                    423, ERR_423_ACCOUNT_LOCKED, params=retry_params(outcome.lockout_seconds)
                )
            AuditService.log("login_failed", request=request, identifier=username)
            return StapelErrorResponse(401, ERR_401_INVALID_CREDENTIALS)

        LockoutService.clear(username)

        # TOTP step-up, gated by PASSWORD_LOGIN_STEP_UP exactly as
        # /password/login/. Minting the session here unconditionally was an
        # MFA bypass: a TOTP-enabled account was one password away from a full
        # session as long as the caller knocked on the legacy door.
        if auth_settings.PASSWORD_LOGIN_STEP_UP and TOTPService.is_enabled(user):
            challenge = TOTPChallengeResponse(
                status=TOTPChallengeStatus.TOTP_REQUIRED,
                challenge_token=TOTPService.create_challenge(str(user.id)),
                expires_in=TOTPService.CHALLENGE_TTL,
            )
            return StapelResponse(
                self.get_totp_challenge_response_serializer_class()(challenge)
            )

        # One issuer for every full session (sessions/guard.py). This used to
        # run the admission predicate by hand and then mint directly, which
        # passed the gate but skipped everything else the choke-point does —
        # above all the tracked UserSession. An untracked session cannot be
        # listed, cannot be revoked, and is the precondition that made a
        # forged refresh token exploitable (audit AUTH-01/AUTH-02/AUTH-04).
        # The denial is raised, not returned: SessionIssuanceDenied renders
        # identically on every JSON path and carries the challenge_token, so
        # a flagged account can still finish the forced step.
        try:
            access_token, refresh_token = _issue_session_tokens(
                user, request, path=SessionPath.LEGACY_TOKEN
            )
        except SessionIssuanceDenied as denied:
            return StapelErrorResponse(
                denied.http_status, denied.error_key, denied.error_params
            )

        # (last_login is stamped inside _issue_session_tokens — it used to be
        # stamped by hand here, which is why this one endpoint told the truth
        # and every other login flow did not.)
        tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
        response = Response(
            self.get_response_serializer_class()(tokens_dto).data,
            status=status.HTTP_200_OK,
        )

        # Set cookies
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)

        return response


@extend_schema_view(
    refresh_post=extend_schema(tags=["Token"]),
    refresh_get=extend_schema(tags=["Token"]),
)
class CustomTokenRefreshView(SerializerSeamsMixin, viewsets.GenericViewSet):
    """
    Custom token refresh view that checks refresh token from cookies/body
    and resets cookies with new access token
    """

    permission_classes = [permissions.AllowAny]

    # Overridable serializer seams (see SerializerSeamsMixin).
    refresh_post_request_serializer_class = TokenRefreshRequestSerializer
    response_serializer_class = TokenPairSerializer

    @extend_schema(
        description="Refresh access token using refresh token from cookies or request body",
        request=inline_serializer(
            name="TokenRefreshRequest",
            fields={
                "refresh": serializers.CharField(
                    required=False, help_text="Refresh token (optional if in cookies)"
                )
            },
        ),
        responses={200: TokenPairSerializer, 401: StapelErrorSerializer},
    )
    @accepts_credentials(REFRESH_COOKIE_CREDENTIAL, session=False, anonymous=True)
    @action(detail=False, methods=["post"], url_path="")
    def refresh_post(self, request):  # noqa: R007
        """POST endpoint to refresh access token"""
        return self._refresh_token(request)

    @extend_schema(
        description=(
            "Refresh access token using refresh token from cookies. While "
            "`STAPEL_JWT_COOKIE_CSRF` is on, a request from another origin is "
            "answered 403 `error.403.refresh_origin_unproven` unless its "
            "`Origin` or `Referer` is trusted or it carries "
            "`X-Requested-With: XMLHttpRequest`. Prefer `POST`."
        ),
        responses={
            200: TokenPairSerializer,
            401: StapelErrorSerializer,
            403: StapelErrorSerializer,
        },
    )
    @accepts_credentials(REFRESH_COOKIE_CREDENTIAL, session=False)
    @action(detail=False, methods=["get"], url_path="")
    def refresh_get(self, request):  # noqa: R007
        """GET endpoint to refresh access token"""
        from .cookie_origin import refresh_read_refused

        if refresh_read_refused(request):
            logger.warning("%s token/refresh/ refused: origin not proven", request.method)
            return StapelErrorResponse(403, ERR_403_REFRESH_ORIGIN_UNPROVEN)
        return self._refresh_token(request)

    @staticmethod
    def _refuse_inactive_account(request, payload, refresh_token):
        """The 401 for a verified refresh token of an inactive account, or
        ``None``. Every session of the account is revoked in the same step, so
        the token stays refused after a reactivation too."""
        from .services import AuditService, SessionService, TokenService

        user = User.objects.filter(pk=payload.get("user_id")).first()
        denied = account_disabled_error(user) if user is not None else None
        if denied is None:
            return None
        SessionService.revoke_deactivated(user.pk)
        # A token without a session row has only the blacklist.
        TokenService.blacklist_token(refresh_token)
        AuditService.log(
            "login_denied", user=user, request=request,
            reason=denied.error_key, path="token_refresh",
        )
        return StapelErrorResponse(denied.http_status, denied.error_key, denied.error_params)

    def _refresh_token(self, request):
        """Internal method to handle token refresh with rotation."""
        from stapel_core.django.jwt.provider import jwt_provider
        from stapel_core.django.jwt.utils import extract_jwt_from_request, set_jwt_cookies

        from stapel_auth.hint_cookie import keep_new_session_cookies, set_auth_hint_cookie

        from .cookie_origin import enforce_refresh_cookie_origin
        from .services import SessionService

        _, refresh_token_from_cookie = extract_jwt_from_request(request)
        refresh_token_from_body = (
            require_object_body(request.data).get("refresh")
            if request.method == "POST"
            else None
        )
        enforce_refresh_cookie_origin(request, refresh_token_from_body)
        refresh_token = refresh_token_from_body or refresh_token_from_cookie

        if not refresh_token:
            return StapelErrorResponse(401, ERR_401_REFRESH_NOT_PROVIDED)

        # FULL cryptographic verification FIRST — signature, algorithm,
        # expiry, issuer and audience — before a single claim is read.
        # Reversing these two steps (decode with verify=False, trust user_id,
        # mint, validate afterwards) turned a JWT-shaped string with an
        # attacker-chosen user_id into a real token pair for that user
        # (audit AUTH-02). A claim from an unverified token is not data, it
        # is an argument supplied by the caller.
        _payload = jwt_provider.handler.decode_token(refresh_token)
        if not _payload:
            return StapelErrorResponse(401, ERR_401_REFRESH_INVALID)

        # A verified signature is not enough: an ACCESS token is signed by the
        # same key. Without this the shorter-lived, more widely exposed token
        # is a valid refresh credential.
        if _payload.get("token_type") != "refresh":
            return StapelErrorResponse(401, ERR_401_REFRESH_INVALID)

        # The account before the session: an inactive account is refused with
        # the answer every sign-in door gives, whatever state its session is in.
        disabled = self._refuse_inactive_account(request, _payload, refresh_token)
        if disabled is not None:
            return disabled

        if jwt_provider.is_blacklisted(refresh_token):
            return StapelErrorResponse(401, ERR_401_REFRESH_REVOKED)

        old_jti = _payload.get("jti")
        _uid = _payload.get("user_id")

        # A verified token with no jti names no session, so the rotation below
        # has nothing to bind it to — the same untracked state an unknown jti
        # lands in, and the same answer (audit AUTH-02). Every token this
        # library issues carries a jti; the branch exists so the absence
        # cannot become a quiet way around the session check.
        if not old_jti and not auth_settings.ALLOW_UNTRACKED_REFRESH:
            return StapelErrorResponse(401, ERR_401_REFRESH_INVALID)

        from stapel_core.django.jwt.authentication import is_user_blacklisted

        if _uid and is_user_blacklisted(_uid):
            logger.warning(f"Token refresh blocked: user {_uid} is blacklisted")
            return StapelErrorResponse(401, ERR_401_REFRESH_REVOKED)

        # Session-level check: reject revoked sessions
        session = None
        if old_jti:
            from stapel_auth.models import UserSession

            session = UserSession.objects.filter(jti=old_jti).first()
            if session and session.is_revoked:
                return StapelErrorResponse(401, ERR_401_REFRESH_REVOKED)

        def token_pair_response(access_token: str, refresh_token: str):
            tokens_dto = TokenPairResponse(refresh=refresh_token, access=access_token)
            response = Response(
                self.get_response_serializer_class()(tokens_dto).data,
                status=status.HTTP_200_OK,
            )
            set_jwt_cookies(response, access_token, refresh_token)
            set_auth_hint_cookie(response)
            keep_new_session_cookies(request)
            return response

        def load_user_data(user_id: str):
            try:
                user = User.objects.get(pk=user_id)
                # Read again next to the mint: the flag may have changed since
                # the check at the top.
                if account_disabled_error(user) is not None:
                    return None
                # AS-2: fresh staff_roles claim on every refresh — this is
                # what bounds role-revocation latency by the access-token
                # lifetime (admin-suite A3).
                from stapel_auth.staff_roles import serialize_user_to_jwt_data

                return serialize_user_to_jwt_data(user)
            except User.DoesNotExist:
                return None

        def _grace_pair_response(graced, *, retry: bool = False):
            """The response for a presented jti that is ``graced``'s previous
            jti, built from the pair the winning rotation cached — or
            ``None`` if that pair isn't (yet) reachable, in which case the
            caller falls through to the ordinary revoke path.

            ``retry`` covers the CAS-lost caller (below): that loser was
            unblocked by the winner's row lock releasing, not by the
            winner's cache write completing, so the two can interleave.
            Two 50ms tries are enough to cross that gap without holding the
            loser hostage; the pre-rotate caller never hits this race (the
            winner has long since committed and cached by the time a later
            request's non-locking lookup finds the row already rotated), so
            it does not ask for a retry.
            """
            current_refresh = SessionService.current_refresh_for(old_jti)
            if not current_refresh and retry:
                import time

                for _ in range(2):
                    time.sleep(0.05)
                    current_refresh = SessionService.current_refresh_for(old_jti)
                    if current_refresh:
                        break
            if not current_refresh:
                return None
            grace_access = jwt_provider.refresh_access_token(current_refresh, load_user_data)
            if not grace_access:
                return StapelErrorResponse(401, ERR_401_REFRESH_INVALID)
            SessionService.record_access(graced, grace_access)
            logger.info(
                "refresh_grace_reuse: session %s answered a superseded refresh "
                "jti presented inside the rotation grace window (user %s)",
                graced.pk,
                _uid,
            )
            return token_pair_response(grace_access, current_refresh)

        # Refresh-rotation grace (D413). A page that boots while a refresh is
        # in flight presents the jti it booted with a couple of seconds after
        # the rotation. That is the same shape as a replay, and treating it as
        # one logs a legitimate user out for good. Inside the window the
        # session's *immediately previous* jti is answered with the pair the
        # winning rotation produced — the session is neither rotated again nor
        # revoked, and the window is measured from the rotation, so reuse
        # cannot walk it forward. Everything else (an older jti, a revoked
        # session, the previous jti after the window) falls through to the
        # rotation below and is refused exactly as before.
        # Only a jti that no session holds as its CURRENT one can be graced,
        # so the extra lookup costs nothing on the normal path.
        graced = (
            SessionService.graced_session(old_jti, user_id=_uid)
            if old_jti and session is None
            else None
        )
        if graced is not None:
            response = _grace_pair_response(graced)
            if response is not None:
                return response
            # In window, but the pair the winner got is not reachable (no
            # shared cache between the processes serving refresh, or the entry
            # aged out). Nothing can be answered with, so the rotation below
            # decides — and refuses. Loud, because a deployment that hits this
            # has the window configured and not working.
            logger.warning(
                "refresh_grace_reuse: session %s is inside the grace window but the "
                "rotated pair is not in the cache — the window needs a cache shared "
                "by every process serving refresh; falling back to revocation",
                graced.pk,
            )

        # Issue new access token; jwt_provider also issues a new refresh token
        if old_jti:
            user_data = load_user_data(_uid)
            if not user_data:
                return StapelErrorResponse(401, ERR_401_REFRESH_INVALID)
            if session is not None:
                # The rotated pair belongs to the same session: its id comes
                # from the row, so a pair minted before the claim existed
                # gains it on its first rotation.
                from stapel_core.core.jwt_handler import SESSION_CLAIM

                user_data[SESSION_CLAIM] = str(session.pk)
            new_access_token, new_refresh_token = jwt_provider.create_tokens_from_data(
                user_data
            )
        else:
            new_access_token = jwt_provider.refresh_access_token(
                refresh_token, load_user_data
            )
            new_refresh_token = refresh_token

        if not new_access_token:
            return StapelErrorResponse(401, ERR_401_REFRESH_INVALID)

        # Rotate session: update jti to point at the new refresh token.
        # If no session record exists (legacy token pre-dating session tracking),
        # we allow the refresh through — only explicitly revoked sessions are denied.
        if old_jti and new_refresh_token != refresh_token:
            new_payload = (
                jwt_provider.handler.decode_token(new_refresh_token, verify=False) or {}
            )
            new_jti = new_payload.get("jti", "")
            import datetime

            from django.utils import timezone

            exp = new_payload.get("exp")
            expires_at = (
                datetime.datetime.fromtimestamp(exp, tz=datetime.timezone.utc)
                if exp
                else timezone.now() + datetime.timedelta(days=7)
            )
            rotated = SessionService.rotate(
                old_jti,
                new_jti,
                expires_at,
                user_id=_uid,
                new_access_token=new_access_token,
                # Cached by rotate() itself, before it releases the row lock,
                # so a racing loser (below) can find it the instant it's
                # unblocked — see remember_rotated_refresh.
                new_refresh_token=new_refresh_token,
            )
            if rotated is not True:
                if rotated is None:
                    # CAS lost (D413 continued): both requests' initial,
                    # non-locking lookup (above) still saw the pre-rotation
                    # row, so neither took the pre-rotate graced branch —
                    # this request only discovers it lost the race here, in
                    # rotate()'s locked read. That is the loser of the reload
                    # race, not necessarily a replay: re-check whether the
                    # row's *current* previous_jti is what we presented and
                    # we're still inside the grace window before refusing.
                    graced_after_cas = SessionService.graced_session(
                        old_jti, user_id=_uid
                    )
                    if graced_after_cas is not None:
                        response = _grace_pair_response(graced_after_cas, retry=True)
                        if response is not None:
                            return response
                        logger.warning(
                            "refresh_grace_reuse: session %s lost the rotation "
                            "race and is inside the grace window, but the "
                            "winner's pair never showed up in the cache — "
                            "falling back to revocation",
                            graced_after_cas.pk,
                        )
                # `False` means "no tracked session row for this jti". That
                # used to be accepted as a pre-session-tracking legacy token;
                # it is also exactly the state a forged jti lands in, so the
                # exception is opt-in and off by default (AUTH-02). An earlier
                # token of a session that is over is not one.
                if (
                    rotated is False
                    and auth_settings.ALLOW_UNTRACKED_REFRESH
                    and SessionService.session_of(_payload) is None
                ):
                    logger.warning(
                        "Refreshing an untracked session for user %s — "
                        "STAPEL_AUTH['ALLOW_UNTRACKED_REFRESH'] is on",
                        _uid,
                    )
                else:
                    # A superseded token outside the grace window: the
                    # session it belonged to is compromised (reuse).
                    # revoke_on_reuse leaves a graced racer alone itself.
                    SessionService.revoke_on_reuse(old_jti, user_id=_uid)
                    return StapelErrorResponse(401, ERR_401_REFRESH_REVOKED)
        else:
            new_refresh_token = refresh_token

        return token_pair_response(new_access_token, new_refresh_token)


_CH_HINTS = "Sec-CH-UA-Platform-Version, Sec-CH-UA-Model"


def _add_login_hints(response, *, critical: bool = False):
    """Append UA Client Hints headers so Chromium sends real OS/model on login."""
    response["Accept-CH"] = _CH_HINTS
    if critical:
        response["Critical-CH"] = _CH_HINTS
    return response


#: ``_issue_session_tokens(authenticated_at=...)`` left out.
_NOT_GIVEN = object()


def _authenticated_at_for(path, given):
    """The ``authenticated_at=`` value for a session minted on *path*."""
    from .services import INTERACTIVE_NOW, Inherited

    if path in SessionPath.DERIVED:
        if not isinstance(given, Inherited):
            raise TypeError(
                f"session path {path!r} derives from another session: pass "
                "authenticated_at=inherit(parent) (or Inherited(...))"
            )
        return given
    if given is not _NOT_GIVEN:
        raise TypeError(f"session path {path!r} decides authenticated_at itself; do not pass it")
    if path in SessionPath.INTERACTIVE:
        return INTERACTIVE_NOW
    return None


def _issue_session_tokens(
    user, request, *, path=SessionPath.UNSPECIFIED, audit_event="login_success",
    authenticated_at=_NOT_GIVEN, still_allowed=None,
):
    """Create a token pair, register a UserSession, return (access_str, refresh_str).

    THE session choke-point (org-program §P13): every path that hands out a
    *full* session goes through here, so this is where the "may this account
    be admitted at all" invariant is enforced — see
    :mod:`stapel_auth.sessions.guard`. Deliberately not in
    ``create_tokens_for_user``: that one is shared with the intermediate
    paths (forced change, MFA enroll exchange, SSO), which must stay outside
    the invariant or the user can never complete the very step they are held
    on.

    *path* is the :class:`~stapel_auth.sessions.guard.SessionPath` label of
    the caller; it selects the first-login gate scope and is the enumeration
    the gate's test suite walks. An undeclared caller fails closed.
    *audit_event* lets a path keep its own audit verb (SSO logs
    ``sso_login``) while still sharing this one body.

    The session's ``authenticated_at`` follows from *path*
    (:data:`SessionPath.INTERACTIVE`: now; :data:`SessionPath.DERIVED`: the
    caller MUST pass ``authenticated_at=inherit(parent)``, else
    ``TypeError``; a guest or an undeclared path: None).

    The row is created under the user's lock (``services.lock_user``), after
    the password and ``is_active`` of *user* were compared with the stored
    ones. *still_allowed*, a callable, is asked there too: a session derived
    from another one passes the check that the other one is live.

    Raises :class:`~stapel_auth.sessions.guard.SessionIssuanceDenied` — the
    stapel-core DRF handler renders it identically on every JSON path; the
    three browser-redirect paths catch it and build a front-end URL from
    ``requires``/``challenge_token`` instead.
    """
    import datetime

    from stapel_core.django.jwt.provider import jwt_provider

    from stapel_auth.staff_roles import create_tokens_for_user

    from .services import (
        AuditService,
        LoginNotificationService,
        SessionService,
        lock_user,
        new_session_id,
        stamp_last_login,
    )

    def refuse(denied):
        AuditService.log(
            "login_denied",
            user=user,
            request=request,
            reason=denied.error_key,
            path=path,
        )
        raise denied

    denied = session_precondition_error(user, path=path)
    if denied is not None:
        refuse(denied)

    authenticated_at = _authenticated_at_for(path, authenticated_at)
    session = None
    # Under the user's lock from the last check to the session row, so that
    # whatever ends the sessions meanwhile either lists this one or refuses it.
    with transaction.atomic(using=router.db_for_write(type(user))):
        denied = stale_credential_error(user, lock_user(user.pk))
        if denied is None and still_allowed is not None and not still_allowed():
            denied = SessionIssuanceDenied(401, ERR_401_INVALID_CREDENTIALS, stale=True)
        if denied is None:
            # The claims name the contacts the row has now.
            user.refresh_from_db(fields=[
                "username", "email", "phone", "is_email_verified", "is_phone_verified",
            ])
            session_id = new_session_id()
            access_token, refresh_token = create_tokens_for_user(user, session_id=session_id)
            rt_payload = jwt_provider.handler.decode_token(refresh_token, verify=False) or {}
            jti = rt_payload.get("jti", "")
            exp = rt_payload.get("exp")
            expires_at = (
                datetime.datetime.fromtimestamp(exp, tz=datetime.timezone.utc)
                if exp
                else datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7)
            )
            if jti:
                session = SessionService.create(
                    user, jti, expires_at, request=request, access_token=access_token,
                    session_id=session_id, authenticated_at=authenticated_at,
                )
    if denied is not None:
        refuse(denied)

    from stapel_auth.hint_cookie import keep_new_session_cookies

    keep_new_session_cookies(request)
    # Django's own last_login stamp rides on the user_logged_in signal, which
    # no JWT path sends — so it happens here, at the choke point, and a login
    # flow added later gets it without knowing it exists (see stamp_last_login).
    stamp_last_login(user)
    AuditService.log(audit_event, user=user, request=request, session=session)
    if session:
        LoginNotificationService.check_and_notify(user, session, request=request)
    return access_token, refresh_token


@extend_schema_view(
    list_sessions=extend_schema(tags=["Session"]),
    revoke_one=extend_schema(tags=["Session"]),
    confirm_session=extend_schema(tags=["Session"]),
    revoke_all=extend_schema(tags=["Session"]),
)
class SessionViewSet(SerializerSeamsMixin, viewsets.GenericViewSet):
    permission_classes = [permissions.IsAuthenticated, DenyEnrollOnly]

    # Own sessions only, listed and revoked by request.user. A guest that
    # cannot end its own session has no way to sign out of a shared device.
    stapel_anonymous_access = ANONYMOUS_ALLOWED


    # Overridable serializer seams (see SerializerSeamsMixin).
    list_response_serializer_class = SessionResponseSerializer
    status_response_serializer_class = SimpleStatusSerializer

    @extend_schema(
        description="List all active sessions for the current user.",
        responses={200: SessionResponseSerializer(many=True)},
    )
    @action(detail=False, methods=["get"], url_path="")
    def list_sessions(self, request):  # noqa: R007
        from .dto import SessionResponse
        from .services import SessionService, current_session

        # The caller's own session, by bearer or cookie (services.current_session).
        current = current_session(request)
        current_pk = current.pk if current is not None else None

        sessions = SessionService.get_active(request.user)
        dtos = [
            SessionResponse(
                id=str(s.id),
                device_type=s.device_type or "unknown",
                device_name=s.device_name or "Unknown device",
                device_details=s.device_details or "",
                ip_address=s.ip_address,
                created_at=s.created_at.isoformat(),
                last_used_at=s.last_used_at.isoformat(),
                is_current=current_pk is not None and s.pk == current_pk,
                is_suspicious=s.is_suspicious,
            )
            for s in sessions
        ]
        return StapelResponse(
            self.get_list_response_serializer_class()(dtos, many=True)
        )

    @extend_schema(
        description="Revoke a specific session by ID.",
        responses={200: SimpleStatusSerializer, 404: StapelErrorSerializer},
    )
    @action(detail=False, methods=["delete"], url_path=r"(?P<session_id>[^/.]+)")
    def revoke_one(self, request, session_id=None):  # noqa: R007

        try:
            session = UserSession.objects.get(id=session_id, user=request.user)
        except UserSession.DoesNotExist:
            return StapelErrorResponse(404, ERR_404_NOT_FOUND)
        from .services import SessionService

        # Flips is_revoked + writes the user.session_revoked outbox row
        # atomically (no-op if already revoked).
        # Blacklists the refresh jti and every live access token the session
        # handed out (sessions.services.revoke_session_tokens).
        SessionService.revoke_session(session)
        from stapel_auth.dto import SimpleStatusResponse

        return StapelResponse(
            self.get_status_response_serializer_class()(
                SimpleStatusResponse(status="revoked")
            )
        )

    @extend_schema(
        description='Mark a suspicious session as confirmed ("this was me"). Clears the suspicious flag.',
        request=None,
        responses={200: SimpleStatusSerializer, 404: StapelErrorSerializer},
    )
    @action(detail=False, methods=["post"], url_path=r"(?P<session_id>[^/.]+)/confirm")
    def confirm_session(self, request, session_id=None):  # noqa: R007
        try:
            session = UserSession.objects.get(
                id=session_id, user=request.user, is_revoked=False
            )
        except UserSession.DoesNotExist:
            return StapelErrorResponse(404, ERR_404_NOT_FOUND)
        if session.is_suspicious:
            session.is_suspicious = False
            session.save(update_fields=["is_suspicious"])
        from stapel_auth.dto import SimpleStatusResponse

        return StapelResponse(
            self.get_status_response_serializer_class()(
                SimpleStatusResponse(status="ok")
            )
        )

    @extend_schema(
        description="Revoke all sessions except the current one.",
        responses={200: SimpleStatusSerializer},
    )
    @action(detail=False, methods=["delete"], url_path="")
    def revoke_all(self, request):  # noqa: R007
        from .services import SessionService, current_session_jti

        # The caller's own session, by bearer or cookie. None (a request that
        # cannot vouch for a session) spares nothing — never everything.
        SessionService.revoke_all(
            request.user, except_jti=current_session_jti(request)
        )
        from stapel_auth.dto import SimpleStatusResponse

        return StapelResponse(
            self.get_status_response_serializer_class()(
                SimpleStatusResponse(status="revoked")
            )
        )


# =============================================================================
# Security Status ViewSet
# =============================================================================
