"""Views for QR auth domain."""

import logging

from django.urls import reverse
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from stapel_core.django.api.errors import StapelErrorResponse, StapelResponse
from stapel_core.django.openapi.schemas import StapelErrorSerializer

from stapel_auth.errors import (
    ERR_400_QR_FULFILLED,
    ERR_400_QR_TYPE_REQUIRED,
    ERR_401_QR_AUTH_REQUIRED,
    ERR_404_QR_NOT_FOUND,
)
from stapel_auth.qr.dto import QRGenerateResponse, QRStatus, QRStatusResponse, QRType
from stapel_auth.qr.serializers import (
    QRGenerateResponseSerializer,
    QRGenerateSerializer,
    QRStatusResponseSerializer,
)
from stapel_auth.qr.services import QRAuthService
from stapel_auth.sessions.serializers import SimpleStatusSerializer
from stapel_auth.sessions.services import (
    AuditService,
    Inherited,
    LoginNotificationService,
    SessionService,
    current_session,
    inherit,
)
from stapel_auth.sessions.guard import (
    SessionIssuanceDenied,
    SessionPath,
    account_disabled_error,
    denial_redirect_url,
)
from stapel_auth.sessions.views import _issue_session_tokens
from stapel_auth.utils import SerializerSeamsMixin
from stapel_auth.permissions import DenyEnrollOnly

logger = logging.getLogger(__name__)


# ── QR Auth ViewSet ───────────────────────────────────────────────────────────


@extend_schema_view(
    generate=extend_schema(tags=["QR Auth"]),
    qr_status=extend_schema(tags=["QR Auth"]),
    scan=extend_schema(tags=["QR Auth"]),
    confirm=extend_schema(tags=["QR Auth"]),
)
class QRAuthViewSet(SerializerSeamsMixin, viewsets.GenericViewSet):
    permission_classes = [permissions.AllowAny]

    # Overridable serializer seams (see SerializerSeamsMixin).
    generate_request_serializer_class = QRGenerateSerializer
    generate_response_serializer_class = QRGenerateResponseSerializer
    status_response_serializer_class = QRStatusResponseSerializer
    simple_status_response_serializer_class = SimpleStatusSerializer

    #: The actions a caller with no session may reach — the halves of the QR
    #: dance that a not-yet-signed-in device performs. Everything else needs
    #: a session, including any action added later: the list used to name the
    #: AUTHENTICATED actions and answer AllowAny for the rest, so forgetting
    #: to update it published an endpoint. `scan` stays public on purpose —
    #: it decides per QR type whether an anonymous scanner is acceptable
    #: (ERR_403_QR_UNAUTH_SCAN) and redirects to sign-in when it is not.
    _public_actions = frozenset({"generate", "qr_status", "scan", "reject"})

    def get_permissions(self):
        if self.action in self._public_actions:
            return [permissions.AllowAny()]
        return [permissions.IsAuthenticated(), DenyEnrollOnly()]

    QR_TTL = QRAuthService.TTL

    @extend_schema(
        description="""Generate a short-lived QR auth key (5 min TTL).

**Types:**
- `session_share` — a logged-in device generates a QR; when another device scans it, that device receives the same session. Requires authentication.
- `login_request` — an unauthenticated device generates a QR and polls for approval; a logged-in scanner confirms the login.

**`redirect_url`** (optional) — where to send the scanner after the auth flow completes. Defaults to `/`.

**Response:** encode `scan_url` into a QR image (e.g. via qrcode.js) and display it. Poll `GET /qr/{key}/status/` to know when the flow completes. `redirect_url` and `allow_unauthenticated_scanner` echo back the accepted, normalized values actually stored against the key (including applied defaults), so the response is never silent about what was recorded.
""",
        request=QRGenerateSerializer,
        responses={
            201: QRGenerateResponseSerializer,
            400: StapelErrorSerializer,
            401: StapelErrorSerializer,
        },
    )
    @action(detail=False, methods=["post"], url_path="generate")
    def generate(self, request):  # noqa: R007
        import secrets as _secrets

        serializer = self.get_generate_request_serializer_class()(data=request.data)
        serializer.is_valid(raise_exception=True)
        qr_type = serializer.validated_data["type"]
        redirect_url = serializer.validated_data.get("redirect_url")
        allow_unauth = serializer.validated_data.get(
            "allow_unauthenticated_scanner", False
        )

        if qr_type == QRType.SESSION_SHARE and not request.user.is_authenticated:
            return StapelErrorResponse(401, ERR_401_QR_AUTH_REQUIRED)

        owner_user_id = request.user.id if request.user.is_authenticated else None
        # Bind the QR to the generating device: the nonce travels back only
        # as an httponly cookie, so another device polling a stolen key can
        # never present it.
        nonce = _secrets.token_urlsafe(32)
        session = current_session(request) if request.user.is_authenticated else None
        key = QRAuthService.generate(
            qr_type=qr_type,
            owner_user_id=owner_user_id,
            redirect_url=redirect_url,
            nonce=nonce,
            allow_unauthenticated_scanner=allow_unauth,
            # The shared session is as fresh as the session sharing it.
            owner_authenticated_at=(
                inherit(session).as_record()
                if request.user.is_authenticated
                else None
            ),
            owner_session_id=getattr(session, "pk", None),
        )

        # reverse() follows whatever prefix this URLconf is mounted under
        # (STAPEL_MOUNTS / include()), so the scan URL never hardcodes the
        # historical "/auth/api/" mount point and stays correct under any mount.
        scan_url = request.build_absolute_uri(reverse("qr_scan", kwargs={"key": key}))
        # Echo back what was actually stored against the key (see
        # QRAuthService.generate) rather than the raw request payload, so the
        # response is honest about applied defaults/normalization — e.g. a
        # blank redirect_url collapses to null, matching the cached record.
        dto = QRGenerateResponse(
            key=key,
            type=qr_type,
            expires_in=self.QR_TTL,
            scan_url=scan_url,
            redirect_url=redirect_url or None,
            allow_unauthenticated_scanner=bool(allow_unauth),
        )
        response = StapelResponse(
            self.get_generate_response_serializer_class()(dto),
            status=status.HTTP_201_CREATED,
        )
        response.set_cookie(
            self._nonce_cookie_name(key),
            nonce,
            max_age=self.QR_TTL,
            httponly=True,
            secure=request.is_secure(),
            samesite="Lax",
            path="/",
        )
        return response

    @staticmethod
    def _discard_pair(request, data: dict) -> None:
        """Blacklist the pair ``confirm`` minted and nobody received. When the
        account was deactivated since, the refusal is audited."""
        from django.contrib.auth import get_user_model

        from stapel_auth.sessions.services import TokenService

        for token in (data.get("access_token"), data.get("refresh_token")):
            if token:
                TokenService.blacklist_token(token)
        user = get_user_model().objects.filter(pk=data.get("fulfilled_user_id")).first()
        if user is not None and not user.is_active:
            AuditService.log(
                "login_denied", user=user, request=request,
                reason="account_disabled", path="qr_login_request",
            )

    @staticmethod
    def _nonce_cookie_name(key: str) -> str:
        return f"stapel_qr_{key}"

    @classmethod
    def _nonce_matches(cls, request, key: str, data: dict) -> bool:
        """Constant-time check of the device-binding cookie against the QR record."""
        import hmac as _hmac

        expected = data.get("nonce")
        if not expected:
            # Legacy record without a nonce (created before upgrade) — allow.
            return True
        presented = request.COOKIES.get(cls._nonce_cookie_name(key), "")
        return _hmac.compare_digest(str(presented), str(expected))

    @extend_schema(
        description="""Poll the status of a QR auth key.

**Statuses:**
- `pending` — waiting for scan/confirm.
- `fulfilled` — action completed; for `login_request`, tokens are included so the polling device can authenticate, AND the same session is set as httponly JWT cookies on this response (plus the non-httponly `stapel_auth_hint`), so a cookie-mode front end is signed in without touching the body.
- `expired` — key was not found (TTL elapsed), or no session could be created for the polling device: the session that approved it was signed out before the tokens were collected, or the write failed. Start again with a new key.
- `rejected` — scanner or confirmer rejected the request; show error UI.
""",
        responses={200: QRStatusResponseSerializer},
    )
    @action(detail=False, methods=["get"], url_path=r"(?P<key>[^/.]+)/status")
    def qr_status(self, request, key=None):  # noqa: R007
        from stapel_auth.errors import ERR_403_QR_DEVICE_MISMATCH

        data = QRAuthService.get(key)
        if data is None:
            dto = QRStatusResponse(status=QRStatus.EXPIRED)
            return StapelResponse(self.get_status_response_serializer_class()(dto))

        # login_request status polling hands out session tokens once
        # fulfilled — only the device that generated the QR (and thus holds
        # the httponly nonce cookie) may claim them.
        if data["type"] == QRType.LOGIN_REQUEST and not self._nonce_matches(
            request, key, data
        ):
            return StapelErrorResponse(403, ERR_403_QR_DEVICE_MISMATCH)

        if data["status"] == QRStatus.REJECTED:
            return StapelResponse(
                self.get_status_response_serializer_class()(
                    QRStatusResponse(status=QRStatus.REJECTED)
                )
            )

        if data["status"] == QRStatus.FULFILLED:
            access_token = data.get("access_token")
            refresh_token = data.get("refresh_token")
            # The polling device's session, once: the key is deleted after.
            # The tokens leave only with a session row behind them.
            if access_token:
                if not QRAuthService.collect(key):
                    # Another poll of this device is being answered with them.
                    return StapelResponse(
                        self.get_status_response_serializer_class()(
                            QRStatusResponse(status=QRStatus.PENDING)
                        )
                    )
                released = self._create_polled_session(request, key, data)
                QRAuthService.delete(key)
                if not released:
                    self._discard_pair(request, data)
                    return StapelResponse(
                        self.get_status_response_serializer_class()(
                            QRStatusResponse(status=QRStatus.EXPIRED)
                        )
                    )
            dto = QRStatusResponse(
                status=QRStatus.FULFILLED,
                access_token=access_token,
                refresh_token=refresh_token,
            )
            response = StapelResponse(self.get_status_response_serializer_class()(dto))
            if access_token:
                # THE POLLING DEVICE IS THE ONE BEING SIGNED IN — so it is
                # signed in the same way every other flow signs a browser in:
                # httponly JWT cookies on the response, plus the non-httponly
                # hint cookie (`scan` above, magic link, SSO, OAuth all do
                # this). The JSON token pair stays for native/bearer callers.
                #
                # Without this, a cookie-mode front end (the default for
                # `@stapel/auth-react`, where `getAccessToken()` is null by
                # contract) received a grant it could not use on a single
                # subsequent request: its user-resolution call went out with
                # no credential at all, was refused, and the delivered session
                # was dropped on the floor without a word.
                from stapel_core.django.jwt.utils import set_jwt_cookies

                from stapel_auth.hint_cookie import set_auth_hint_cookie

                set_jwt_cookies(response, access_token, refresh_token)
                set_auth_hint_cookie(response)
            return response

        dto = QRStatusResponse(
            status=QRStatus.PENDING
            if data["status"] == QRStatus.PENDING
            else QRStatus.EXPIRED
        )
        return StapelResponse(self.get_status_response_serializer_class()(dto))

    @staticmethod
    def _create_polled_session(request, key, data) -> bool:
        """Create the session of the polling device for the pair ``confirm``
        minted. False when there is none to back it: the approving session or
        the account ended meanwhile, or the row could not be written."""
        from datetime import datetime
        from datetime import timezone as _tz

        from django.contrib.auth import get_user_model
        from django.db import router, transaction
        from stapel_core.django.jwt.provider import jwt_provider

        from stapel_auth.sessions.services import lock_user, session_claim

        User = get_user_model()
        user_id = data.get("fulfilled_user_id")
        try:
            claims = jwt_provider.handler.decode_token(data.get("refresh_token", ""), verify=False) or {}
            jti = claims.get("jti", "")
            # Under the user's lock from the check to the row (lock_user).
            with transaction.atomic(using=router.db_for_write(User)):
                stored = lock_user(user_id)
                if (
                    not jti or stored is None or not stored["is_active"]
                    or not QRAuthService.redeemable(user_id, data.get("approver_session_id"))
                ):
                    return False
                user = User.objects.get(pk=user_id)
                access = jwt_provider.handler.decode_token(data["access_token"], verify=False) or {}
                if any((access.get(f) or None) != (getattr(user, f) or None) for f in ("email", "phone")):
                    # The pair names a contact the account has lost since.
                    return False
                session = SessionService.create(
                    user,
                    jti,
                    datetime.fromtimestamp(claims.get("exp", 0), tz=_tz.utc),
                    request=request,
                    access_token=data["access_token"],
                    session_id=session_claim(claims),
                    authenticated_at=Inherited.from_record(data.get("approver_authenticated_at")),
                )
        except Exception:
            logger.exception(
                "QR login_request fulfilment: could not record the session for "
                "the polling device, its tokens are not released (key=%s)",
                key,
            )
            return False
        from stapel_auth.hint_cookie import keep_new_session_cookies

        keep_new_session_cookies(request)
        AuditService.log("login_success", user=user, request=request, session=session)
        LoginNotificationService.check_and_notify(user, session, request=request)
        return True

    @extend_schema(
        description="""Browser endpoint embedded in QR code. Processes the scan and redirects.

**session_share** (scanner has no session) → logs scanner in as the QR owner and redirects to `redirect_url`.
**session_share** (scanner already logged in as the same user) → marks fulfilled, redirects.
**session_share** (scanner logged in as a *different* user) → redirects with `?qr_status=account_conflict`.
**login_request** (scanner logged in) → redirects to `/qr-confirm?key=…` for confirmation.
**login_request** (scanner not logged in) → redirects to `/login?redirect=<scan_url>`.
""",
        responses={302: None, 404: StapelErrorSerializer},
    )
    @action(detail=False, methods=["get"], url_path=r"(?P<key>[^/.]+)/scan")
    def scan(self, request, key=None):  # noqa: R007
        from urllib.parse import urlencode

        from django.contrib.auth import get_user_model as _get_user_model
        from django.http import HttpResponseRedirect
        from stapel_core.django.jwt.utils import set_jwt_cookies

        from stapel_auth.hint_cookie import set_auth_hint_cookie

        data = QRAuthService.get(key)
        if data is None:
            return StapelErrorResponse(404, ERR_404_QR_NOT_FOUND)
        if data["status"] != QRStatus.PENDING:
            return StapelErrorResponse(400, ERR_400_QR_FULFILLED)

        qr_type = data["type"]
        redirect_url = data.get("redirect_url") or "/"
        scanner = request.user if request.user.is_authenticated else None

        if qr_type == QRType.SESSION_SHARE:
            _User = _get_user_model()
            try:
                owner = _User.objects.get(pk=data["owner_user_id"])
            except _User.DoesNotExist:
                return StapelErrorResponse(404, ERR_404_QR_NOT_FOUND)

            if scanner is None:
                # Handing the owner's session to an anonymous scanner is
                # account takeover by QR swap — only allowed when the QR was
                # created with explicit allow_unauthenticated_scanner.
                if not data.get("allow_unauthenticated_scanner"):
                    from stapel_auth.errors import ERR_403_QR_UNAUTH_SCAN

                    return StapelErrorResponse(403, ERR_403_QR_UNAUTH_SCAN)
                # The session being shared is gone: so is the key.
                if not QRAuthService.redeemable(owner.id, data.get("owner_session_id")):
                    QRAuthService.delete(key)
                    return StapelErrorResponse(404, ERR_404_QR_NOT_FOUND)
                disabled = account_disabled_error(owner)
                if disabled is not None:
                    from stapel_auth.hosts import frontend_url_for

                    AuditService.log(
                        "login_denied", user=owner, request=request,
                        reason=disabled.error_key, path=SessionPath.QR_SESSION_SHARE,
                    )
                    return HttpResponseRedirect(
                        denial_redirect_url(
                            disabled,
                            frontend_url=frontend_url_for(request),
                            next_url=redirect_url,
                        )
                    )
                # Issue tokens for the owner and log in the scanner
                if not QRAuthService.fulfill_session_share(key, scanner_user_id=owner.id):
                    return StapelErrorResponse(400, ERR_400_QR_FULFILLED)
                # Browser navigation (a phone camera followed this URL): a
                # denial lands on the front-end challenge screen carrying the
                # next step, not on a JSON body (sessions/guard.py).
                try:
                    access_token, refresh_token = _issue_session_tokens(
                        owner,
                        request,
                        path=SessionPath.QR_SESSION_SHARE,
                        authenticated_at=Inherited.from_record(
                            data.get("owner_authenticated_at")
                        ),
                        still_allowed=lambda: QRAuthService.redeemable(
                            owner.id, data.get("owner_session_id")
                        ),
                    )
                except SessionIssuanceDenied as denied:
                    if denied.stale:
                        # The shared session ended while this scan ran.
                        QRAuthService.delete(key)
                        return StapelErrorResponse(404, ERR_404_QR_NOT_FOUND)
                    from stapel_auth.hosts import frontend_url_for

                    return HttpResponseRedirect(
                        denial_redirect_url(
                            denied,
                            frontend_url=frontend_url_for(request),
                            next_url=redirect_url,
                        )
                    )
                response = HttpResponseRedirect(redirect_url)
                set_jwt_cookies(response, access_token, refresh_token)
                set_auth_hint_cookie(response)
                return response

            if str(scanner.id) == str(owner.id):
                # Same user already logged in — no new session, just redirect
                if not QRAuthService.fulfill_session_share(key, scanner_user_id=scanner.id):
                    return StapelErrorResponse(400, ERR_400_QR_FULFILLED)
                return HttpResponseRedirect(redirect_url)

            # Different user — mark QR rejected, let the generator know, redirect scanner to conflict
            if not QRAuthService.reject(key):
                return StapelErrorResponse(400, ERR_400_QR_FULFILLED)
            from stapel_auth.hosts import frontend_url_for

            _frontend = frontend_url_for(request)
            from urllib.parse import urlencode as _ue

            return HttpResponseRedirect(
                f"{_frontend}/login?{_ue({'error': 'account_conflict'})}"
            )

        else:  # login_request
            if scanner is None:
                # `/login`, not `/sign-in`: the same path the account-conflict
                # branch below already redirects to, and the one the pair's own
                # nav manifest declares for the sign-in screen
                # (`@stapel/auth-react`'s `auth.login`). The two halves of this
                # very view used to name two different addresses, so one of
                # them was always a fall-through to whatever the host's
                # catch-all does — silently, since a redirect to a route that
                # does not exist fails nowhere.
                scan_url = request.build_absolute_uri()
                sign_in_url = "/login?" + urlencode({"redirect": scan_url})
                return HttpResponseRedirect(sign_in_url)

            # Logged-in scanner → confirm page
            confirm_url = "/qr-confirm?" + urlencode({"key": key})
            return HttpResponseRedirect(confirm_url)

    @extend_schema(
        description="Reject a QR auth request. The device polling `/status` will receive `rejected`.",
        request=None,
        responses={200: SimpleStatusSerializer, 404: StapelErrorSerializer},
    )
    @action(detail=False, methods=["post"], url_path=r"(?P<key>[^/.]+)/reject")
    def reject(self, request, key=None):  # noqa: R007
        data = QRAuthService.get(key)
        if data is None:
            return StapelErrorResponse(404, ERR_404_QR_NOT_FOUND)
        QRAuthService.reject(key)
        from stapel_auth.dto import SimpleStatusResponse

        return StapelResponse(
            self.get_simple_status_response_serializer_class()(
                SimpleStatusResponse(status="rejected")
            )
        )

    @extend_schema(
        description="""Confirm a `login_request` QR code (called by the logged-in scanner after reviewing).

Issues tokens for the waiting device. The device polling `/status` will receive the tokens.
""",
        request=None,
        responses={
            200: SimpleStatusSerializer,
            400: StapelErrorSerializer,
            401: StapelErrorSerializer,
            404: StapelErrorSerializer,
        },
    )
    @action(
        detail=False,
        methods=["post"],
        url_path=r"(?P<key>[^/.]+)/confirm",
        permission_classes=[permissions.IsAuthenticated],
    )
    def confirm(self, request, key=None):  # noqa: R007
        from stapel_auth.sessions.services import stamp_last_login
        from stapel_auth.staff_roles import create_tokens_for_user

        data = QRAuthService.get(key)
        if data is None:
            return StapelErrorResponse(404, ERR_404_QR_NOT_FOUND)
        if data["status"] != QRStatus.PENDING:
            return StapelErrorResponse(400, ERR_400_QR_FULFILLED)
        if data["type"] != QRType.LOGIN_REQUEST:
            return StapelErrorResponse(400, ERR_400_QR_TYPE_REQUIRED)

        from stapel_auth.sessions.services import new_session_id

        # The waiting device's session row is created when it polls; the
        # pair already carries the id that row will get.
        access_token, refresh_token = create_tokens_for_user(
            request.user, session_id=new_session_id()
        )
        session = current_session(request)
        confirmed = QRAuthService.fulfill_login_request(
            key,
            approver_user_id=request.user.id,
            access_token=access_token,
            refresh_token=refresh_token,
            # The waiting device's session is as fresh as the confirming one.
            approver_authenticated_at=inherit(session).as_record(),
            approver_session_id=getattr(session, "pk", None),
        )
        if not confirmed:
            self._discard_pair(
                request, {"access_token": access_token, "refresh_token": refresh_token}
            )
            return StapelErrorResponse(400, ERR_400_QR_FULFILLED)
        # Mints around the choke point (bypass roster): the scanner is handing
        # the waiting device a session on this account, so this account is
        # logging in — on the other device — right now.
        stamp_last_login(request.user)
        from stapel_auth.dto import SimpleStatusResponse

        return StapelResponse(
            self.get_simple_status_response_serializer_class()(
                SimpleStatusResponse(status="confirmed")
            )
        )
