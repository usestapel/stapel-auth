"""Serializers of the connected-applications API (the HTTP edge)."""
from rest_framework import serializers
from stapel_core.django.api.serializers import StapelDataclassSerializer

from .dto import (
    ConnectedApplication,
    ConnectedApplicationList,
    ConnectionActivityItem,
    ConnectionActivityPage,
    ConnectionActivityTrimmed,
    ConnectionResource,
    ConnectionScope,
)


class ConnectionScopeSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectionScope


class ConnectionResourceSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectionResource


class ConnectedApplicationSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectedApplication


class ConnectedApplicationListSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectedApplicationList


class ConnectionListQuerySerializer(serializers.Serializer):
    """Query of the list call."""

    include = serializers.ChoiceField(
        choices=["ended"],
        required=False,
        help_text="ended: also list the ended connections still kept (RETENTION_DAYS, 30 by default).",
    )


class ConnectionActivityItemSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectionActivityItem


class ConnectionActivityTrimmedSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectionActivityTrimmed


class ConnectionActivityPageSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = ConnectionActivityPage


class ConnectionActivityQuerySerializer(serializers.Serializer):
    """Query of the activity call."""

    connection = serializers.UUIDField(
        required=False, help_text="Only this connection's activity (one the user holds; 404 otherwise)."
    )
    anchor = serializers.CharField(
        required=False, max_length=128, help_text="next_anchor or prev_anchor of a previous page, unchanged."
    )
    limit = serializers.IntegerField(required=False, min_value=1, max_value=200, help_text="Rows per page (50 by default).")
    direction = serializers.ChoiceField(
        choices=["next", "prev"], required=False, help_text="next (older, the default) or prev (newer)."
    )
