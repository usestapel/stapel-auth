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
- **A metadata-document client is suspended with its allowlist entry**: a
  row registered through CIMD is refused at authorize, token and revocation
  (here, on every client lookup) once CIMD is off or its host no longer
  passes the registration permission classes, and its tokens introspect
  inactive and are refused by the token exchange (``views._client_admitted``).
  Nothing is revoked: re-allowing the host restores the connection.
- **Interleaved refreshes are reuse**: after the presented refresh token's
  row is locked for rotation, a token another request already rotated
  revokes the family and answers ``invalid_grant`` (stock DOT takes it for a
  grace-period retry and fails on the hashed token).
- **A replayed authorization code revokes what its first use minted**
  (OAuth 2.1 §4.1.3): every exchange records the code's SHA-256 with the
  token family it started and the application that redeemed it
  (``RedeemedAuthorizationCode``, kept for the code lifetime from the
  exchange); a later presentation of that code by THAT application (a
  confidential one authenticated) refused with any 400 but
  ``invalid_client`` ends the connection, rotated descendants included
  (:func:`end_replayed_code`, called by the token view). Two concurrent
  exchanges of one code meet on that record's uniqueness: the second is
  refused, and its refusal ends the first.
- **A family revocation waits for a rotation in flight** (:func:`revoke_family`):
  code replay, interleaved refresh and DOT's stale-token reuse detection all
  lock the family's live rows before revoking, so a successor inserted by a
  concurrent rotation is revoked too.
- **The principal floor**: a user who is missing, not active, staff,
  superuser or a guest (``is_anonymous``) is refused at consent, the code
  exchange, refresh, introspection and token exchange
  (:func:`principal_refusal`). It runs before the host policy and no hook
  can lift it.
- **Connections** (:mod:`.connections`): the code is issued only with a
  pending connection recorded in the same transaction
  (``save_authorization_code``); ``validate_code`` honours a code only with
  that pending connection; the code exchange activates it with the token
  family it starts; refresh needs the family's connection alive (a dead one
  is ended, its family revoked; a host-policy refusal only suspends);
  every family revocation ends the connection holding that family
  (``token_replay``), an RFC 7009 revocation of one of its tokens ends it
  (``client_revoked``). Lock order: the connection row, then the family.
- **Hook points**: ``refuse_principal`` (host policy, after the floor) and
  ``connection_alive`` (refresh, after the library's own liveness rule; it
  can only narrow).
"""
from __future__ import annotations

import hashlib
import logging
from contextvars import ContextVar
from datetime import timedelta
from urllib.parse import urlsplit

from django.db import IntegrityError, router, transaction
from django.utils import timezone
from django.utils.module_loading import import_string
from oauth2_provider.models import get_access_token_model, get_grant_model, get_refresh_token_model
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.settings import oauth2_settings
from oauthlib.oauth2.rfc6749 import errors

from . import connections
from .config import SERVED_GRANT_TYPES, default_resource, listed_name_for_addresses, resolve_config
from .models import Connection, RedeemedAuthorizationCode

log = logging.getLogger(__name__)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _checksum(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class _CodeAlreadyRedeemed(Exception):
    """The code was redeemed by a concurrent exchange."""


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
    """Revoke every token the exchange behind *record* minted, ending the
    connection that holds them (``token_replay``)."""
    if record is None:
        return
    if record.token_family:
        connections.end_family(record.token_family, connections.TOKEN_REPLAY)
    if record.access_token_checksum:
        connection = Connection.objects.filter(access_token_checksum=record.access_token_checksum).first()
        if connection is not None:
            connections.end_connection(connection, connections.TOKEN_REPLAY)
        for access_token in get_access_token_model().objects.filter(token_checksum=record.access_token_checksum):
            access_token.revoke()


#: What the token request being served presented, as the validator saw it:
#: the client it authenticated or identified, whether it proved a secret,
#: the grant type and the code. Set by ``TokenView`` around each request.
_TOKEN_REQUEST: ContextVar[dict | None] = ContextVar("stapel_oauth_token_request", default=None)


def begin_token_request():
    """Start recording what the current token request presents; returns the
    reset handle for :func:`end_token_request`."""
    return _TOKEN_REQUEST.set({})


def end_token_request(handle) -> None:
    _TOKEN_REQUEST.reset(handle)


def presented() -> dict:
    """What the current token request presented so far (empty outside one,
    or before its client was authenticated or identified)."""
    return dict(_TOKEN_REQUEST.get() or {})


def _note_client(request, *, authenticated: bool) -> None:
    seen = _TOKEN_REQUEST.get()
    if seen is None or getattr(request, "client", None) is None:
        return
    seen.update(
        client=request.client,
        authenticated=authenticated,
        grant_type=getattr(request, "grant_type", None),
        code=getattr(request, "code", None),
    )


def end_replayed_code(code, application, *, authenticated: bool) -> bool:
    """A code redeemed within its record's lifetime, presented again by the
    application that redeemed it and refused: revoke what that redemption
    minted, ending its connection (``token_replay``), whichever check refused
    it. Another client presenting the code ends nothing, and neither does a
    confidential application's request that did not authenticate."""
    if not isinstance(code, str) or not code or not storable_text(code):
        return False
    if application is None or getattr(application, "pk", None) is None:
        return False
    if application.client_type == application.CLIENT_CONFIDENTIAL and not authenticated:
        return False
    record = RedeemedAuthorizationCode.objects.filter(
        code_checksum=_checksum(code), expires__gte=timezone.now()
    ).first()
    if record is None or record.application_pk != application.pk:
        return False
    revoke_redemption(record)
    log.warning("oauth_server: authorization code replayed by its client; tokens of its first use revoked")
    return True


def server_config() -> dict:
    from stapel_auth.conf import auth_settings

    return resolve_config(auth_settings.OAUTH_SERVER)


def principal_refusal(user) -> str | None:
    """Why *user* may not hold or use a credential of this server, whatever
    the host policy says: missing (deleted), not active, staff, superuser
    or a guest account (``is_anonymous`` true). stapel-core refuses the last
    three on every delegated request, so a connection for them could never
    read; least privilege for a third-party grant."""
    if user is None or getattr(user, "pk", None) is None:
        return "no such user"
    if not getattr(user, "is_active", False):
        return "user is not active"
    if getattr(user, "is_superuser", False):
        return "user is a superuser"
    if getattr(user, "is_staff", False):
        return "user is staff"
    if getattr(user, "is_anonymous", False) is not False:
        return "user is a guest account"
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
        client = request.client
        if (
            client.registration_source == client.RegistrationSource.DCR
            and redirect_uri not in client.redirect_uris.split()
        ):
            # The toolkit compares the parsed scheme, host and port, so
            # "https://ASSISTANT.example/cb" would pass for
            # "https://assistant.example/cb". A listed address is served
            # exactly as it is listed.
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

    def dcr_client_admitted(self, client, request) -> bool:
        """A DCR-registered row (listed-address registration) is usable
        only while every stored address is still a
        ``DCR_ALLOWED_REDIRECT_URIS`` key and they all carry one name.
        Other rows are not affected.

        This also suspends DCR rows some host may have created earlier
        with the stock toolkit (``DCR_ENABLED=True`` off the builder's
        path): without the list, :func:`listed_name_for_addresses`
        returns ``None`` and the row is refused.
        """
        if client.registration_source != client.RegistrationSource.DCR:
            return True
        addresses = client.redirect_uris.split() if client.redirect_uris else []
        return bool(addresses) and listed_name_for_addresses(server_config(), addresses) is not None

    def client_admitted(self, client, request) -> bool:
        """Both source-specific admission rules over *client*.

        The one entry point called by :meth:`_load_application` (authorize,
        token and revocation) and by :func:`.views._client_admitted`
        (introspection and token exchange). Sources other than CIMD and
        DCR go through untouched; each rule narrows only its own source.
        """
        return self.cimd_client_admitted(client, request) and self.dcr_client_admitted(client, request)

    def _load_application(self, client_id, request):
        # Every client lookup (authorize, token, revoke) goes through here.
        if not storable_text(client_id):
            request.client = None
            return None
        client = super()._load_application(client_id, request)
        if client is not None and not self.client_admitted(client, request):
            if client.registration_source == client.RegistrationSource.CIMD:
                log.info(
                    "oauth_server: CIMD client %r refused: CIMD off or host no longer allowed",
                    client_id,
                )
            elif client.registration_source == client.RegistrationSource.DCR:
                log.info(
                    "oauth_server: DCR client %r refused: return address no longer listed "
                    "in DCR_ALLOWED_REDIRECT_URIS",
                    client_id,
                )
            else:
                log.info(
                    "oauth_server: client %r refused by source-specific admission",
                    client_id,
                )
            request.client = None
            return None
        return client

    def authenticate_client(self, request, *args, **kwargs):
        authenticated = super().authenticate_client(request, *args, **kwargs)
        if authenticated:
            _note_client(request, authenticated=True)
        return authenticated

    def authenticate_client_id(self, client_id, request, *args, **kwargs):
        identified = super().authenticate_client_id(client_id, request, *args, **kwargs)
        if identified:
            _note_client(request, authenticated=False)
        return identified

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
        """Write the grant and, in the same transaction, the pending
        connection it belongs to. Only the authorize view's consent POST
        hands over the consent record (``stapel_consent``); a code issued
        any other way has no connection and mints nothing."""
        request.resource = self.normalise_grant_resource(request)
        consent = getattr(request, "stapel_consent", None)
        with transaction.atomic(using=router.db_for_write(Connection)):
            grant = super().save_authorization_code(client_id, code, request, *args, **kwargs)
            if isinstance(consent, dict):
                connections.record_consent(
                    user=request.user,
                    client_id=request.client.client_id,
                    code=code["code"],
                    redirect_uri=request.redirect_uri,
                    scopes=list(request.scopes or []),
                    resources=list(request.resource or []),
                    consent=consent,
                )
        return grant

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

    # ----------------------------------------------------------- token writes

    def save_bearer_token(self, token, request, *args, **kwargs):
        """Write the tokens of a code exchange or a refresh under the lock of
        their connection (connection row first, then the family).

        Code exchange: the pending connection of the code is locked; gone
        (a concurrent exchange of the same code activated it first) is a
        replay. Refresh: the family's connection is locked and must still be
        active (an ``end`` that won the race leaves nothing to mint).
        """
        AccessToken = get_access_token_model()
        try:
            with transaction.atomic(using=router.db_for_write(AccessToken)):
                connection = self._lock_connection(request)
                if not self._presented_refresh_token_reused(request, connection):
                    saved = self._save_bearer_token(token, request, *args, **kwargs)
                    if request.grant_type == "authorization_code":
                        family = self._remember_redeemed_code(token, request)
                        connections.activate(
                            connection, token_family=family, access_token_checksum=_checksum(token["access_token"])
                        )
                    else:
                        connections.touch(connection)
                    return saved
        except _CodeAlreadyRedeemed:
            # This exchange's tokens were rolled back with the block; the
            # token view ends the first redemption on this refusal.
            log.warning("oauth_server: authorization code redeemed twice at once")
            raise errors.InvalidGrantError(
                description="The authorization code was already used.", request=request
            ) from None
        except _ConnectionGone:
            raise errors.InvalidGrantError(description="The grant is no longer valid.", request=request) from None
        # Outside the block: the family revocation above is committed.
        raise errors.InvalidGrantError(description="The refresh token was already used.", request=request)

    def _lock_connection(self, request):
        """The connection this token request writes for, locked; raises
        ``_CodeAlreadyRedeemed`` / ``_ConnectionGone`` when there is none to
        write for."""
        if request.grant_type == "authorization_code":
            code_checksum = _checksum(request.code)
            connection = (
                Connection.objects.select_for_update()
                .filter(code_checksum=code_checksum, status=Connection.PENDING)
                .first()
            )
            if connection is None:
                if RedeemedAuthorizationCode.objects.filter(code_checksum=code_checksum).exists():
                    raise _CodeAlreadyRedeemed()
                raise _ConnectionGone()
            return connection
        presented = getattr(request, "refresh_token_instance", None)
        family = getattr(presented, "token_family", None)
        connection = connections.for_family(family, locked=True)
        if connection is None:
            raise _ConnectionGone()
        if connection.status != Connection.ACTIVE:
            # Ended while this refresh was being validated; whoever ended
            # it revoked the family.
            raise _ConnectionGone()
        return connection

    def _remember_redeemed_code(self, token, request):
        """Record this exchange for the code lifetime; a concurrent exchange
        of the same code that got here first raises ``_CodeAlreadyRedeemed``.
        Returns the token family the exchange started."""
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
                    application_pk=request.client.pk,
                    token_family=family,
                    access_token_checksum="" if family else _checksum(token["access_token"]),
                    expires=now + timedelta(seconds=oauth2_settings.AUTHORIZATION_CODE_EXPIRE_SECONDS),
                )
        except IntegrityError:
            raise _CodeAlreadyRedeemed() from None
        return family

    def _presented_refresh_token_reused(self, request, connection) -> bool:
        """Lock the presented refresh token's row (after its connection); if
        another request rotated or revoked it after this one validated it,
        end the connection (its family revoked)."""
        RefreshToken = get_refresh_token_model()
        presented = getattr(request, "refresh_token_instance", None)
        if request.grant_type != "refresh_token" or not isinstance(presented, RefreshToken):
            return False
        locked = RefreshToken.objects.select_for_update().filter(pk=presented.pk).first()
        if locked is not None and locked.revoked is None:
            return False
        connections.end_connection(connection, connections.TOKEN_REPLAY)
        log.warning("oauth_server: refresh token %s used twice; family revoked", presented.pk)
        return True

    def _revoke_reused_family(self, refresh_token) -> None:
        """DOT's reuse detection revoked the family of a superseded token with
        its own unlocked UPDATE; end that family's connection, which revokes
        it again through :func:`revoke_family` so a rotation in flight loses
        its new row too. The row DOT judged is found the way DOT finds it."""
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
            connections.end_family(judged[1], connections.TOKEN_REPLAY)

    def _settle_refused_refresh(self, refresh_token) -> None:
        """DOT refused a live refresh token (its own idle window): end the
        connection when it is past one of the library's limits too, so the
        refusal and the connection's state agree."""
        if not storable_text(refresh_token):
            return
        family = (
            get_refresh_token_model()
            .objects.filter(token_checksum=_checksum(refresh_token), revoked__isnull=True)
            .values_list("token_family", flat=True)
            .first()
        )
        connection = connections.for_family(family)
        if connection is not None:
            connections.settle(connection)

    # ----------------------------------------------------------- revocation

    def revoke_token(self, token, token_type_hint, request, *args, **kwargs):
        """RFC 7009: revoking a live refresh or access token of the calling
        client ends its connection (``client_revoked``), every token of the
        family with it. (django-oauth-toolkit never refreshes a refresh token
        whose access token is gone, so revoking the access token alone would
        leave a connection nothing can use.) A token of another client, or
        an unknown one, changes nothing."""
        application_pk = getattr(getattr(request, "client", None), "pk", None)
        if application_pk is not None and storable_text(token):
            lookup = {"token_checksum": _checksum(token), "application_id": application_pk}
            families = set(
                get_refresh_token_model()
                .objects.filter(revoked__isnull=True, **lookup)
                .values_list("token_family", flat=True)
            )
            for family in families:
                connections.end_family(family, connections.CLIENT_REVOKED)
            for access_token in get_access_token_model().objects.filter(**lookup):
                connection = connections.for_access_token(access_token)
                if connection is not None:
                    connections.end_connection(connection, connections.CLIENT_REVOKED)
        return super().revoke_token(token, token_type_hint, request, *args, **kwargs)

    # ----------------------------------------------------- hooks

    def refuse_principal(self, user, request, *, step: str) -> str | None:
        """Host policy: a reason to refuse *user*, or None.

        Called after :func:`principal_refusal` passed, at consent
        (``step="consent"``), the code exchange (``"code"``), refresh
        (``"refresh"``), introspection (``"introspect"``) and the token
        exchange (``"exchange"``); *step* is for the log line. Runs
        ``OAUTH_SERVER["PRINCIPAL_POLICY"]`` (``policy(user) -> reason |
        None``) when one is configured. A refusal suspends: nothing is
        revoked or ended. A policy that raises refuses (fail closed): the
        error is logged and the step answers as for a refusal.
        """
        path = server_config()["PRINCIPAL_POLICY"]
        if not path:
            return None
        policy = import_string(path) if isinstance(path, str) else path
        try:
            return policy(user)
        except Exception:
            log.exception("oauth_server: PRINCIPAL_POLICY raised at %s; refused", step)
            return "the principal policy failed"

    def connection_alive(self, refresh_token, request) -> bool:
        """Whether the connection behind *refresh_token* may still refresh.

        Called from ``validate_refresh_token`` only after the library's own
        rule (:func:`.connections.settle`) found the connection alive, so an
        override can refuse more but never revive an ended, expired or
        floor-refused connection. The default reads the same rule again.
        """
        return connections.verdict(connections.for_family(refresh_token.token_family))[0]

    def _principal_refused(self, request, *, step: str) -> bool:
        user = request.user
        reason = principal_refusal(user) or self.refuse_principal(user, request, step=step)
        if reason:
            log.info("oauth_server: %s refused for user %s: %s", step, getattr(user, "pk", None), reason)
            return True
        return False

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        """DOT's checks, then: the floor and the host policy, and a pending
        connection recorded with this code (a code without one mints
        nothing)."""
        if not storable_text(code):
            return False
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            return False
        if self._principal_refused(request, step="code"):
            return False
        pending = Connection.objects.filter(
            code_checksum=_checksum(code),
            status=Connection.PENDING,
            user=request.user,
            client_id=client_id,
        ).exists()
        if not pending:
            log.info("oauth_server: a code without a pending connection was refused")
        return pending

    # The grant lookups that follow validate_code: a concurrent exchange of the
    # same code may have deleted the grant since. That is a refused grant, not
    # a server error; the token view then judges the refusal as a replay.

    def get_code_challenge(self, code, request):
        try:
            return super().get_code_challenge(code, request)
        except get_grant_model().DoesNotExist:
            raise errors.InvalidGrantError(request=request) from None

    def get_code_challenge_method(self, code, request):
        try:
            return super().get_code_challenge_method(code, request)
        except get_grant_model().DoesNotExist:
            raise errors.InvalidGrantError(request=request) from None

    def confirm_redirect_uri(self, client_id, code, redirect_uri, client, *args, **kwargs):
        try:
            return super().confirm_redirect_uri(client_id, code, redirect_uri, client, *args, **kwargs)
        except get_grant_model().DoesNotExist:
            raise errors.InvalidGrantError() from None

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        """DOT's checks; then the family's connection must be alive by the
        library's rule (one past a limit, or whose user fails the floor, is
        ended and its family revoked); then the host policy (a refusal
        suspends, nothing revoked); then the ``connection_alive`` hook."""
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            self._revoke_reused_family(refresh_token)
            self._settle_refused_refresh(refresh_token)
            return False
        presented = request.refresh_token_instance
        connection = connections.for_family(presented.token_family)
        if connection is None:
            # A family no connection holds (written outside this package):
            # nothing vouches for it.
            revoke_family(presented.token_family)
            log.info("oauth_server: refresh of a family without a connection refused")
            return False
        if not connections.settle(connection):
            return False
        if self._principal_refused(request, step="refresh"):
            return False
        return bool(self.connection_alive(presented, request))


class _ConnectionGone(Exception):
    """No connection to write tokens for."""
