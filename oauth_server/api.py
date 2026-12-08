"""Connected applications: the signed-in user lists and disconnects their own
connections (``GET connections/``, ``DELETE connections/<id>/``).

First-party DRF views under the auth API mount, in the ``oauth_server.connections``
block of ``AUTH_OAUTH_SERVER`` (not mounted, and absent from the schema, while
it is off). Free of django-oauth-toolkit and of this package's models at import:
``stapel_auth.urls_v1`` imports this module on every host.

Who may call: an authenticated, non-guest, non-enroll-only principal of a
first-party session (:class:`FirstPartyPrincipalOnly`). A connected
application never may: a delegated (read-only) request and a request carrying
an access token this server issued are refused with 403, so an assistant
cannot list or disconnect connections, its own included.

Disconnect ends the connection through ``connections.end_connection`` only
(reason ``user_revoked``, the user as actor): refresh, introspection and the
token exchange refuse at once and every delegated token minted for it is
blacklisted. When the revocation store refuses a write, nothing is ended and
the answer is 503: never a 204 while a minted token stays admitted.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import timedelta

from django.core.exceptions import ImproperlyConfigured
from django.http import Http404
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import permissions, viewsets
from stapel_core.django.api.permissions import ANONYMOUS_DENIED, IsNotAnonymousUser
from stapel_core.django.errors import StapelErrorResponse, StapelResponse
from stapel_core.django.openapi import StapelErrorSerializer

from stapel_auth.errors import (
    ERR_403_FIRST_PARTY_SESSION_REQUIRED,
    ERR_404_NOT_FOUND,
    ERR_503_CONNECTION_END_FAILED,
)
from stapel_auth.permissions import DenyEnrollOnly
from stapel_auth.utils import SerializerSeamsMixin

from .serializers import ConnectedApplicationListSerializer, ConnectionListQuerySerializer

APP_LABEL = "stapel_auth.oauth_server"


def issued_by_this_server(request) -> bool:
    """Whether the request authenticates with an access token this
    authorization server issued: DRF's ``request.auth`` is one of
    django-oauth-toolkit's tokens (a host listed its authentication class),
    or the bearer value is one by checksum (a host authenticates it in a
    middleware)."""
    from oauth2_provider.models import get_access_token_model

    AccessToken = get_access_token_model()
    if isinstance(getattr(request, "auth", None), AccessToken):
        return True
    header = request.META.get("HTTP_AUTHORIZATION", "")
    scheme, _, value = header.partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not value or len(value) > 4096:
        return False
    checksum = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
    return AccessToken.objects.filter(token_checksum=checksum).exists()


class FirstPartyPrincipalOnly(permissions.BasePermission):
    """Refuse a delegated (read-only) request and a request made with an
    access token this server issued (403 ``first_party_session_required``)."""

    def has_permission(self, request, view):
        from stapel_core.django.api.errors import StapelServiceError
        from stapel_core.django.jwt.delegation import is_read_only

        if is_read_only(request) or issued_by_this_server(request):
            raise StapelServiceError(403, ERR_403_FIRST_PARTY_SESSION_REQUIRED)
        return True


def _served() -> None:
    """Defence in depth behind the URL gate: 404 while ``AUTH_OAUTH_SERVER``
    is off (a host mounted the block by hand), a loud error when it is on
    without the server's app."""
    from django.apps import apps

    from stapel_auth.conf import auth_settings

    if not auth_settings.AUTH_OAUTH_SERVER:
        raise Http404
    if not apps.is_installed(APP_LABEL) or not apps.is_installed("oauth2_provider"):
        raise ImproperlyConfigured(
            "AUTH_OAUTH_SERVER is on but oauth2_provider / stapel_auth.oauth_server "
            "is not in INSTALLED_APPS (stapel_auth.E009)."
        )


def _iso(value):
    return value.isoformat() if value is not None else None


def _item(connection, texts, config):
    from . import consent
    from .dto import ConnectedApplication, ConnectionResource, ConnectionScope

    _, loopback = consent.redirect_target(connection.redirect_uri)
    idle = timedelta(seconds=config["REFRESH_TOKEN_IDLE_SECONDS"])
    idle_end = None
    if connection.last_used_at is not None:
        idle_end = min(connection.last_used_at + idle, connection.absolute_expires_at)
    return ConnectedApplication(
        id=str(connection.pk),
        client_name=connection.client_name,
        client_host=connection.client_host,
        client_verified=connection.client_verified,
        redirect_host=connection.redirect_host,
        on_this_device=loopback,
        scopes=[
            ConnectionScope(name=name, description=description)
            for name, description in consent.scope_descriptions(connection.scopes or [], texts, config)
        ],
        resources=[
            ConnectionResource(uri=uri, label=label)
            for uri, label in consent.resource_labels(connection.resources or [], config)
        ],
        read_only=consent.grant_is_read_only(connection.scopes or [], config),
        consented_at=connection.consented_at.isoformat(),
        last_used_at=_iso(connection.last_used_at),
        expires_at=connection.absolute_expires_at.isoformat(),
        idle_expires_at=_iso(idle_end) if connection.status == connection.ACTIVE else None,
        approved_ip=connection.approved_ip,
        approved_user_agent=connection.approved_user_agent,
        status=connection.status,
        ended_at=_iso(connection.ended_at),
        end_reason=connection.end_reason,
    )


@extend_schema_view(
    list_connections=extend_schema(tags=["Connected applications"]),
    disconnect=extend_schema(tags=["Connected applications"]),
)
class ConnectionViewSet(SerializerSeamsMixin, viewsets.GenericViewSet):
    permission_classes = [permissions.IsAuthenticated, DenyEnrollOnly, IsNotAnonymousUser, FirstPartyPrincipalOnly]

    # A guest cannot pass the consent floor, so it never holds a connection.
    stapel_anonymous_access = ANONYMOUS_DENIED

    # Overridable serializer seams (see SerializerSeamsMixin).
    list_response_serializer_class = ConnectedApplicationListSerializer
    list_query_serializer_class = ConnectionListQuerySerializer

    def initial(self, request, *args, **kwargs):
        _served()
        super().initial(request, *args, **kwargs)

    @extend_schema(
        summary="List the applications connected to the account",
        description=(
            "Active connections of the signed-in user. include=ended adds the ended ones "
            "still kept (30 days). Refused (403) to a connected application itself."
        ),
        parameters=[ConnectionListQuerySerializer],
        responses={200: ConnectedApplicationListSerializer, 400: StapelErrorSerializer, 403: StapelErrorSerializer},
    )
    def list_connections(self, request):
        from . import consent
        from .connections import listing
        from .dto import ConnectedApplicationList
        from .validators import server_config

        query = self.get_list_query_serializer_class()(data=request.query_params)
        query.is_valid(raise_exception=True)
        rows, truncated = listing(request.user, include_ended=query.validated_data.get("include") == "ended")
        texts = consent.texts_for(request)
        config = server_config()
        body = ConnectedApplicationList(
            connections=[_item(row, texts, config) for row in rows],
            ended_truncated=truncated,
        )
        response = StapelResponse(self.get_list_response_serializer_class()(body))
        response["Cache-Control"] = "no-store"
        return response

    @extend_schema(
        summary="Disconnect an application",
        description=(
            "Ends the connection at once: its refresh token, access tokens and every delegated "
            "token minted for it stop working. 204 also when it had already ended; 404 for an id "
            "the user does not hold. 503 when a minted token could not be revoked (nothing ended; retry)."
        ),
        request=None,
        responses={204: None, 403: StapelErrorSerializer, 404: StapelErrorSerializer, 503: StapelErrorSerializer},
    )
    def disconnect(self, request, connection_id=None):
        from .connections import BlacklistWriteFailed, disconnect

        try:
            pk = uuid.UUID(str(connection_id))
        except ValueError:
            return StapelErrorResponse(404, ERR_404_NOT_FOUND)
        try:
            found = disconnect(request.user, pk)
        except BlacklistWriteFailed:
            return StapelErrorResponse(503, ERR_503_CONNECTION_END_FAILED)
        if not found:
            return StapelErrorResponse(404, ERR_404_NOT_FOUND)
        return StapelResponse(status=204)
