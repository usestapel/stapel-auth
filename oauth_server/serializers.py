"""Serializers of the connected-applications API (the HTTP edge)."""
from rest_framework import serializers
from stapel_core.django.api.serializers import StapelDataclassSerializer

from .dto import ConnectedApplication, ConnectedApplicationList, ConnectionResource, ConnectionScope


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
        help_text="ended: also list the ended connections still kept (30 days).",
    )
