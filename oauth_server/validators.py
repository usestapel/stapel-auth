"""Request validator of the authorization server (``OAUTH2_VALIDATOR_CLASS``).

On top of django-oauth-toolkit's validator:

- **Resource allowlist** (RFC 8707) at every step that writes a binding: the
  authorization code (``save_authorization_code``), the code exchange and the
  refresh (``_check_and_set_request_resource``). Stock DOT lets a grant that
  carries no resource bind any absolute URI at the token step.
- **Default resource**: a client that names none gets
  ``OAUTH_SERVER["DEFAULT_RESOURCE"]`` written onto the grant, once, before
  the row exists. Every later step inherits it.
- **``http`` redirects only on loopback** (127.0.0.1, ::1, localhost), and
  no redirect with an invalid port.
- **Only the advertised grants**: ``authorization_code`` and
  ``refresh_token``, for every client, whatever its row says; a token never
  gets the default resource without a user.
- **A metadata-document client dies with its allowlist entry**: a row
  registered through CIMD is refused at every endpoint once CIMD is off or its
  host no longer passes the registration permission classes.
- **Interleaved refreshes are reuse**: after the presented refresh token's
  row is locked for rotation, a token another request already rotated
  revokes the family and answers ``invalid_grant`` (stock DOT takes it for a
  grace-period retry and fails on the hashed token).
- **A replayed authorization code revokes what its first use minted**
  (OAuth 2.1 §4.1.3): every exchange records the code's SHA-256 with the
  token family it started (``RedeemedAuthorizationCode``, kept for the code
  lifetime); a later use of that code is refused and the family revoked,
  rotated descendants included. Two concurrent exchanges of one code meet on
  that record's uniqueness: the second is refused and revokes the first.
- **A family revocation waits for a rotation in flight** (:func:`revoke_family`):
  code replay, interleaved refresh and DOT's stale-token reuse detection all
  lock the family's live rows before revoking, so a successor inserted by a
  concurrent rotation is revoked too.
- **The principal floor**: a user who is not active (or no user at all) is
  refused at the code exchange and at refresh (:func:`principal_refusal`,
  also applied by the authorize and introspection views). It runs before the
  host hook and no hook can lift it.
- **Hook points** for later slices, called after the floor and doing nothing
  by default: ``refuse_principal`` (token endpoint, code and refresh) and
  ``connection_alive`` (refresh).
"""
from __future__ import annotations

import hashlib
import logging
from datetime import timedelta
from urllib.parse import urlsplit

from django.db import IntegrityError, router, transaction
from django.utils import timezone
from django.utils.module_loading import import_string
from oauth2_provider.models import get_access_token_model, get_refresh_token_model, refresh_token_expire_timedelta
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.settings import oauth2_settings
from oauthlib.oauth2.rfc6749 import errors

from .config import SERVED_GRANT_TYPES, default_resource, resolve_config
from .models import RedeemedAuthorizationCode

log = logging.getLogger(__name__)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _checksum(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class _CodeAlreadyRedeemed(Exception):
    def __init__(self, record):
        super().__init__("authorization code already redeemed")
        self.record = record


def storable_text(value) -> bool:
    """Whether *value* is a str every database can compare against: no NUL
    (PostgreSQL refuses it in a text column) and no lone surrogate (not
    encodable as UTF-8). Anything else is an unknown value, never a query."""
    if not isinstance(value, str) or "\x00" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def honoured_refresh_tokens(queryset, now=None):
    """The rows of *queryset* (refresh tokens) the refresh grant would still
    accept, by django-oauth-toolkit's own validation-time test
    (``validate_refresh_token``): not revoked, still paired with an access
    token, and, with idle expiry on (``refresh_token_expire_timedelta()``,
    the function that test calls), that access token expired less than the
    idle window ago. There is no absolute lifetime to apply.
    ``tests/test_oauth_server_approved_before.py`` pins the agreement with
    the token endpoint on both sides of the window."""
    now = now or timezone.now()
    queryset = queryset.filter(revoked__isnull=True, access_token__isnull=False)
    idle = refresh_token_expire_timedelta()
    if idle:
        queryset = queryset.filter(access_token__expires__gt=now - idle)
    return queryset


def revoke_family(token_family) -> None:
    """Revoke a refresh-token family, a member rotated in concurrently included.

    DOT's ``revoke_family`` is one UPDATE: a rotation in flight holds the
    presented row and has inserted its successor uncommitted, so the UPDATE
    waits on the presented row and then never sees the successor, which
    stays live (without an access token). Locking the family's live rows
    first (pk order, the same as every other path) waits for that rotation to
    commit; the UPDATE that follows is a new statement and sees its row.
    Every family revocation of this package goes through here.
    """
    if not token_family:
        return
    RefreshToken = get_refresh_token_model()
    with transaction.atomic(using=router.db_for_write(RefreshToken)):
        list(
            RefreshToken.objects.select_for_update()
            .filter(token_family=token_family, revoked__isnull=True)
            .order_by("pk")
            .values_list("pk", flat=True)
        )
        RefreshToken.revoke_family(token_family)


def revoke_redemption(record) -> None:
    """Revoke every token the exchange behind *record* minted."""
    if record is None:
        return
    if record.token_family:
        revoke_family(record.token_family)
    if record.access_token_checksum:
        for access_token in get_access_token_model().objects.filter(token_checksum=record.access_token_checksum):
            access_token.revoke()


def server_config() -> dict:
    from stapel_auth.conf import auth_settings

    return resolve_config(auth_settings.OAUTH_SERVER)


def principal_refusal(user) -> str | None:
    """Why *user* may not hold or use a credential of this server, whatever
    the host policy says: missing (deleted) or not active."""
    if user is None or getattr(user, "pk", None) is None:
        return "no such user"
    if not getattr(user, "is_active", False):
        return "user is not active"
    return None


def redirect_uri_problem(uri) -> str | None:
    """Why *uri* may not be a redirect URI here: ``http`` only on a loopback
    host (RFC 8252 §7.3), and a port, when present, in 1..65535."""
    if not isinstance(uri, str) or not uri:
        return "redirect URI is empty"
    try:
        parts = urlsplit(uri)
        port = parts.port
    except ValueError:
        return f"redirect URI {uri!r} has an invalid port"
    if port == 0:
        return f"redirect URI {uri!r} has an invalid port"
    if parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS:
        return f"redirect URI {uri!r} uses http on a non-loopback host"
    return None


def redirect_scheme_allowed(uri: str | None) -> bool:
    return redirect_uri_problem(uri) is None


class StapelOAuth2Validator(OAuth2Validator):
    # ----------------------------------------------------------- redirects

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        if not redirect_scheme_allowed(redirect_uri):
            return False
        return super().validate_redirect_uri(client_id, redirect_uri, request, *args, **kwargs)

    def get_default_redirect_uri(self, client_id, request, *args, **kwargs):
        # oauthlib does not run validate_redirect_uri on the default it gets
        # here, so the scheme rule is applied to it as well.
        uri = super().get_default_redirect_uri(client_id, request, *args, **kwargs)
        return uri if redirect_scheme_allowed(uri) else None

    # ----------------------------------------------------------- clients

    def cimd_client_admitted(self, client, request) -> bool:
        """A CIMD-registered row is usable only while CIMD is on and its
        client_id still passes the registration permission classes (the
        host allowlist). Other rows are not affected."""
        if client.registration_source != client.RegistrationSource.CIMD:
            return True
        if not oauth2_settings.CIMD_ENABLED:
            return False
        permissions = oauth2_settings.CIMD_REGISTRATION_PERMISSION_CLASSES or ()
        return bool(permissions) and all(
            permission().has_permission(request, client.client_id) for permission in permissions
        )

    def _load_application(self, client_id, request):
        # Every client lookup (authorize, token, revoke) goes through here.
        if not storable_text(client_id):
            request.client = None
            return None
        client = super()._load_application(client_id, request)
        if client is not None and not self.cimd_client_admitted(client, request):
            log.info("oauth_server: CIMD client %r refused: CIMD off or host no longer allowed", client_id)
            request.client = None
            return None
        return client

    # ----------------------------------------------------------- grants

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        if grant_type not in SERVED_GRANT_TYPES:
            return False
        return super().validate_grant_type(client_id, grant_type, client, request, *args, **kwargs)

    # ----------------------------------------------------------- resources

    def resource_allowlist(self) -> list[str]:
        return list(server_config()["RESOURCES"] or [])

    def default_resource(self) -> str | None:
        return default_resource(server_config())

    def enforce_resource_allowlist(self, request, resources) -> None:
        allowed = set(self.resource_allowlist())
        for resource in resources:
            if resource not in allowed:
                raise errors.CustomOAuth2Error(
                    error="invalid_target",
                    description=f"The resource '{resource}' is not served by this authorization server.",
                    state=getattr(request, "state", None),
                    request=request,
                )

    def normalise_grant_resource(self, request) -> list[str]:
        """The resource list a new grant is written with.

        A missing ``resource`` becomes ``[DEFAULT_RESOURCE]`` here and nowhere
        else; the code exchange and every refresh inherit it from the row.
        """
        resource = getattr(request, "resource", None)
        if isinstance(resource, str):
            resource = resource.split()
        resources = [r for r in (resource or []) if r]
        if not resources:
            fallback = self.default_resource()
            resources = [fallback] if fallback else []
        if not resources:
            raise errors.CustomOAuth2Error(
                error="invalid_target",
                description="No resource is configured for this authorization server.",
                state=getattr(request, "state", None),
                request=request,
            )
        self.enforce_resource_allowlist(request, resources)
        return resources

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        request.resource = self.normalise_grant_resource(request)
        return super().save_authorization_code(client_id, code, request, *args, **kwargs)

    def _check_and_set_request_resource(self, request):
        # DOT normalises, narrows to the grant's / refresh token's resources
        # and validates the URI shape. A grant or refresh token that carries no
        # resource leaves the client's value unchecked; the allowlist closes it.
        super()._check_and_set_request_resource(request)
        if not request.resource and getattr(request, "user", None) is not None:
            # Never for a token without a user (a machine grant): it would
            # carry an audience no person consented to.
            fallback = self.default_resource()
            request.resource = [fallback] if fallback else []
        self.enforce_resource_allowlist(request, request.resource)

    # ----------------------------------------------------------- refresh reuse

    def save_bearer_token(self, token, request, *args, **kwargs):
        AccessToken = get_access_token_model()
        try:
            with transaction.atomic(using=router.db_for_write(AccessToken)):
                if not self._presented_refresh_token_reused(request):
                    saved = self._save_bearer_token(token, request, *args, **kwargs)
                    if request.grant_type == "authorization_code":
                        self._remember_redeemed_code(token, request)
                    return saved
        except _CodeAlreadyRedeemed as replay:
            # This exchange's tokens were rolled back with the block.
            revoke_redemption(replay.record)
            log.warning("oauth_server: authorization code redeemed twice at once; first use revoked")
            raise errors.InvalidGrantError(description="The authorization code was already used.", request=request)
        # Outside the block: the family revocation above is committed.
        raise errors.InvalidGrantError(description="The refresh token was already used.", request=request)

    def _remember_redeemed_code(self, token, request) -> None:
        """Record this exchange for the code lifetime; a concurrent exchange
        of the same code that got here first raises ``_CodeAlreadyRedeemed``."""
        now = timezone.now()
        refresh_value = token.get("refresh_token")
        family = None
        if refresh_value:
            family = (
                get_refresh_token_model()
                .objects.filter(token_checksum=_checksum(refresh_value), revoked__isnull=True)
                .values_list("token_family", flat=True)
                .first()
            )
        code_checksum = _checksum(request.code)
        RedeemedAuthorizationCode.objects.filter(expires__lt=now).delete()
        try:
            with transaction.atomic(using=router.db_for_write(RedeemedAuthorizationCode)):
                RedeemedAuthorizationCode.objects.create(
                    code_checksum=code_checksum,
                    token_family=family,
                    access_token_checksum="" if family else _checksum(token["access_token"]),
                    expires=now + timedelta(seconds=oauth2_settings.AUTHORIZATION_CODE_EXPIRE_SECONDS),
                )
        except IntegrityError:
            raise _CodeAlreadyRedeemed(
                RedeemedAuthorizationCode.objects.filter(code_checksum=code_checksum).first()
            ) from None

    def _replayed_code(self, code) -> bool:
        """A code that no grant holds any more but that was redeemed within
        its lifetime: revoke what that redemption minted."""
        record = RedeemedAuthorizationCode.objects.filter(
            code_checksum=_checksum(code), expires__gte=timezone.now()
        ).first()
        if record is None:
            return False
        revoke_redemption(record)
        log.warning("oauth_server: authorization code replayed; tokens of its first use revoked")
        return True

    def _presented_refresh_token_reused(self, request) -> bool:
        """Lock the presented refresh token's row; if another request rotated
        or revoked it after this one validated it, revoke its family."""
        RefreshToken = get_refresh_token_model()
        presented = getattr(request, "refresh_token_instance", None)
        if request.grant_type != "refresh_token" or not isinstance(presented, RefreshToken):
            return False
        locked = RefreshToken.objects.select_for_update().filter(pk=presented.pk).first()
        if locked is not None and locked.revoked is None:
            return False
        revoke_family((locked or presented).token_family)
        log.warning("oauth_server: refresh token %s used twice; family revoked", presented.pk)
        return True

    def _revoke_reused_family(self, refresh_token) -> None:
        """DOT's reuse detection revoked the family of a superseded token with
        its own unlocked UPDATE; revoke it again through :func:`revoke_family`
        so a rotation in flight loses its new row too. The row DOT judged is
        found the way DOT finds it."""
        if not storable_text(refresh_token) or not oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION:
            return
        from django.db.models import F

        judged = (
            get_refresh_token_model()
            .objects.filter(token_checksum=_checksum(refresh_token))
            .order_by(F("revoked").desc(nulls_first=True))
            .values_list("revoked", "token_family")
            .first()
        )
        if judged is not None and judged[0] is not None:
            revoke_family(judged[1])

    # ----------------------------------------------------- hooks (later slices)

    def refuse_principal(self, user, request, *, step: str) -> str | None:
        """Host policy: a reason to refuse *user* at the token endpoint, or None.

        Called from ``validate_code`` (``step="code"``) and
        ``validate_refresh_token`` (``step="refresh"``), after
        :func:`principal_refusal` passed. Runs
        ``OAUTH_SERVER["PRINCIPAL_POLICY"]`` when one is configured; none is
        configured by default.
        """
        path = server_config()["PRINCIPAL_POLICY"]
        if not path:
            return None
        policy = import_string(path) if isinstance(path, str) else path
        return policy(user)

    def connection_alive(self, refresh_token, request) -> bool:
        """Whether the connection behind *refresh_token* may still refresh.

        Called from ``validate_refresh_token`` after DOT accepted the token.
        Always True until connections exist.
        """
        return True

    def _principal_refused(self, request, *, step: str) -> bool:
        user = request.user
        reason = principal_refusal(user) or self.refuse_principal(user, request, step=step)
        if reason:
            log.info("oauth_server: %s refused for user %s: %s", step, getattr(user, "pk", None), reason)
            return True
        return False

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        if not storable_text(code):
            return False
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            if isinstance(code, str) and code:
                self._replayed_code(code)
            return False
        return not self._principal_refused(request, step="code")

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            self._revoke_reused_family(refresh_token)
            return False
        if self._principal_refused(request, step="refresh"):
            return False
        return self.connection_alive(request.refresh_token_instance, request)
