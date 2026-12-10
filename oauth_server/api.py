"""Connected applications: the signed-in user lists and disconnects their own
connections (``GET connections/``, ``DELETE connections/<id>/``) and reads
what they did (``GET connections/activity/``, :mod:`.activity`).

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
blacklisted once the end commits. The end never depends on the revocation
store: a ``jti`` it does not take stays pending and is retried (by the
sweeps, and by this list at most once per user per 30 s) until written or
expired, and the list item says ``revocation_pending`` meanwhile. Every answer is ``Cache-Control: no-store``.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import timedelta

from django.http import Http404
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import permissions, viewsets
from stapel_core.django.api.pagination import AnchorPagination
from stapel_core.django.api.permissions import ANONYMOUS_DENIED, IsNotAnonymousUser
from stapel_core.django.errors import StapelErrorResponse, StapelResponse
from stapel_core.django.openapi import StapelErrorSerializer

from stapel_auth.errors import (
    ERR_403_FIRST_PARTY_SESSION_REQUIRED,
    ERR_404_NOT_FOUND,
)
from stapel_auth.permissions import DenyEnrollOnly
from stapel_auth.utils import SerializerSeamsMixin

from .serializers import (
    ConnectedApplicationListSerializer,
    ConnectionActivityPageSerializer,
    ConnectionActivityQuerySerializer,
    ConnectionListQuerySerializer,
)

APP_LABEL = "stapel_auth.oauth_server"


def issued_by_this_server(request) -> bool:
    """Whether the request authenticates with an access token this
    authorization server issued: DRF's ``request.auth`` is one of
    django-oauth-toolkit's tokens (a host listed its authentication class),
    or the bearer value is one by checksum (a host authenticates it in a
    middleware). The header is read as oauthlib reads it (any whitespace
    run after a case-insensitive scheme), so no spelling a DOT middleware
    accepts escapes it."""
    from oauth2_provider.models import get_access_token_model

    AccessToken = get_access_token_model()
    if isinstance(getattr(request, "auth", None), AccessToken):
        return True
    parts = request.META.get("HTTP_AUTHORIZATION", "").split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    value = parts[1].strip()
    if not value or len(value) > 4096:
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


def server_installed() -> bool:
    """Whether the server's apps are installed (stapel_auth.E009 otherwise)."""
    from django.apps import apps

    return apps.is_installed(APP_LABEL) and apps.is_installed("oauth2_provider")


def _served() -> None:
    """Defence in depth behind the URL gate: 404 while ``AUTH_OAUTH_SERVER``
    is off or the server's apps are not installed (a host mounted the block
    by hand; E009 names the second)."""
    from stapel_auth.conf import auth_settings

    if not auth_settings.AUTH_OAUTH_SERVER or not server_installed():
        raise Http404


def _iso(value):
    return value.isoformat() if value is not None else None


def _item(connection, texts, config, pending=frozenset()):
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
        revocation_pending=connection.pk in pending,
    )


class _ConnectedApplicationsAPI(SerializerSeamsMixin, viewsets.GenericViewSet):
    """What every connected-applications view shares: who may call, the
    serving rule (404 while the axis is off or the server's apps are not
    installed) and ``Cache-Control: no-store`` on every answer."""

    permission_classes = [permissions.IsAuthenticated, DenyEnrollOnly, IsNotAnonymousUser, FirstPartyPrincipalOnly]

    # A guest cannot pass the consent floor, so it never holds a connection.
    stapel_anonymous_access = ANONYMOUS_DENIED

    def initial(self, request, *args, **kwargs):
        # Negotiate first, so the refusal leaves as a rendered 404.
        self.format_kwarg = self.get_format_suffix(**kwargs)
        request.accepted_renderer, request.accepted_media_type = self.perform_content_negotiation(request)
        _served()
        super().initial(request, *args, **kwargs)

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response


@extend_schema_view(
    list_connections=extend_schema(tags=["Connected applications"]),
    disconnect=extend_schema(tags=["Connected applications"]),
)
class ConnectionViewSet(_ConnectedApplicationsAPI):
    # Overridable serializer seams (see SerializerSeamsMixin).
    list_response_serializer_class = ConnectedApplicationListSerializer
    list_query_serializer_class = ConnectionListQuerySerializer

    @extend_schema(
        summary="List the applications connected to the account",
        description=(
            "Active connections of the signed-in user. include=ended adds the ended ones "
            "still kept (RETENTION_DAYS, 30 by default). Refused (403) to a connected application itself."
        ),
        parameters=[ConnectionListQuerySerializer],
        responses={200: ConnectedApplicationListSerializer, 400: StapelErrorSerializer, 403: StapelErrorSerializer},
    )
    def list_connections(self, request):
        from . import consent
        from .connections import listing, pending_revocation_ids, retry_pending_for_list
        from .dto import ConnectedApplicationList
        from .validators import server_config

        query = self.get_list_query_serializer_class()(data=request.query_params)
        query.is_valid(raise_exception=True)
        retry_pending_for_list(request.user.pk)
        rows, truncated = listing(request.user, include_ended=query.validated_data.get("include") == "ended")
        pending = pending_revocation_ids(row.pk for row in rows if row.status == row.ENDED)
        texts = consent.texts_for(request)
        config = server_config()
        body = ConnectedApplicationList(
            connections=[_item(row, texts, config, pending) for row in rows],
            ended_truncated=truncated,
        )
        return StapelResponse(self.get_list_response_serializer_class()(body))

    @extend_schema(
        summary="Disconnect an application",
        description=(
            "Ends the connection at once: its refresh token, access tokens and every delegated "
            "token minted for it stop working. 204 also when it had already ended; 404 for an id "
            "the user does not hold. A delegated token the revocation store could not take yet "
            "may work for the rest of its lifetime (at most 300 s); the list says revocation_pending."
        ),
        request=None,
        responses={204: None, 403: StapelErrorSerializer, 404: StapelErrorSerializer},
    )
    def disconnect(self, request, connection_id=None):
        from .connections import disconnect

        try:
            pk = uuid.UUID(str(connection_id))
        except ValueError:
            return StapelErrorResponse(404, ERR_404_NOT_FOUND)
        found = disconnect(request.user, pk)
        if not found:
            return StapelErrorResponse(404, ERR_404_NOT_FOUND)
        return StapelResponse(status=204)


#: Connections a page names in ``trimmed`` at most (a user holds at most
#: CONNECTION_MAX_PER_USER live ones, plus the ended ones still kept).
TRIMMED_LIMIT = 200


class ActivityPagination(AnchorPagination):
    """Newest minute first, tie-safe on the row id. The minute a row was
    opened never moves, so a page boundary is stable while rows are counted.
    Bounded: at most ``max_page_size`` rows; a limit below 1 is 1."""

    anchor_field = "bucket"
    ordering = "-bucket"
    tie_safe = True
    page_size = 50
    max_page_size = 200

    def _get_limit(self, request) -> int:
        return max(1, super()._get_limit(request))


@extend_schema_view(list_activity=extend_schema(tags=["Connected applications"]))
class ConnectionActivityViewSet(_ConnectedApplicationsAPI):
    """``GET connections/activity/``: what the user's connected applications
    read, newest first, from this server's activity log. Own rows only,
    selected through ``Connection.user``; never a write."""

    list_response_serializer_class = ConnectionActivityPageSerializer
    list_query_serializer_class = ConnectionActivityQuerySerializer
    pagination_class = ActivityPagination

    @extend_schema(
        summary="Recent activity of connected applications",
        description=(
            "What connected applications read with the account's delegated access, newest first, "
            "counted per minute, service, route, object and outcome. Recent activity, not an audit "
            "trail: a record a service could not deliver is missing, distinct reads past a per-minute "
            "limit are counted in one overflow row, the oldest rows of a connection past its row limit "
            "are removed (trimmed says how many), and nothing older than RETENTION_DAYS is listed. "
            "connection= narrows it to one connection the user holds (404 otherwise). Refused (403) "
            "to a connected application itself."
        ),
        parameters=[ConnectionActivityQuerySerializer],
        responses={
            200: ConnectionActivityPageSerializer,
            400: StapelErrorSerializer,
            403: StapelErrorSerializer,
            404: StapelErrorSerializer,
        },
    )
    def list_activity(self, request):
        from django.utils import timezone

        from .connections import retention
        from .dto import ConnectionActivityItem, ConnectionActivityPage, ConnectionActivityTrimmed
        from .models import Connection, ConnectionActivity

        query = self.get_list_query_serializer_class()(data=request.query_params)
        query.is_valid(raise_exception=True)
        # The retention the purge applies, applied when reading too: a row
        # past it is never shown, whether or not a sweep has deleted it yet.
        since = timezone.now() - retention()
        rows = ConnectionActivity.objects.filter(connection__user=request.user, bucket__gt=since)
        held = Connection.objects.filter(user=request.user)
        connection_id = query.validated_data.get("connection")
        if connection_id is not None:
            if not held.filter(pk=connection_id).exists():
                return StapelErrorResponse(404, ERR_404_NOT_FOUND)
            rows = rows.filter(connection_id=connection_id)
            held = held.filter(pk=connection_id)
        trimmed = [
            ConnectionActivityTrimmed(connection_id=str(pk), rows=count, last_at=_iso(last_at))
            # A trim older than the retention describes rows nothing would
            # list anyway.
            for pk, count, last_at in held.filter(activity_trimmed__gt=0, activity_trimmed_last_at__gt=since)
            .order_by("-activity_trimmed_last_at", "pk")
            .values_list("pk", "activity_trimmed", "activity_trimmed_last_at")[:TRIMMED_LIMIT]
        ]
        paginator = self.pagination_class()
        paginator.paginate_queryset(rows, request, view=self)
        state = paginator.page_state()
        body = ConnectionActivityPage(
            items=[
                ConnectionActivityItem(
                    connection_id=str(row.connection_id),
                    service=row.service,
                    route=row.route,
                    object_id=row.object_id or None,
                    workspace_id=row.workspace_id or None,
                    outcome=row.outcome,
                    count=row.count,
                    first_at=row.first_at.isoformat(),
                    last_at=row.last_at.isoformat(),
                )
                for row in paginator.page_items
            ],
            next_anchor=state.next_anchor,
            prev_anchor=state.prev_anchor,
            has_next=state.has_next,
            has_prev=state.has_prev,
            count=len(paginator.page_items),
            trimmed=trimmed,
        )
        return StapelResponse(self.get_list_response_serializer_class()(body))
