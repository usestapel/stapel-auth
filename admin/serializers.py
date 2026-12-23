"""Serializers for the admin sub-package."""
from rest_framework import serializers
from stapel_core.django.api.serializers import StapelDataclassSerializer
from stapel_core.django.api.errors import StapelValidationError


from stapel_auth.models import ServiceAPIKey, StaffRoleAssignment
from stapel_auth.errors import ERR_400_EMAIL_OR_PHONE_REQUIRED
from stapel_auth.admin.dto import AdminUserCreateResponse
from stapel_auth.phones import normalize_phone


class ServiceAPIKeySerializer(serializers.ModelSerializer):
    """Serializer for Service API Keys"""

    class Meta:
        model = ServiceAPIKey
        fields = ['id', 'name', 'key', 'description', 'is_active', 'created_at', 'last_used_at', 'allowed_endpoints']
        read_only_fields = ['id', 'key', 'created_at', 'last_used_at']


class AdminUserCreateRequestSerializer(serializers.Serializer):
    email = serializers.EmailField(required=False, allow_null=True, default=None)
    phone = serializers.CharField(required=False, allow_null=True, default=None)
    username = serializers.CharField(required=False, allow_null=True, default=None)
    display_name = serializers.CharField(required=False, allow_null=True, default=None)
    password = serializers.CharField(required=False, allow_null=True, default=None, min_length=8)
    send_welcome = serializers.BooleanField(default=False)
    mark_verified = serializers.BooleanField(default=True)

    def validate(self, attrs):
        if not any([attrs.get("email"), attrs.get("phone"), attrs.get("username")]):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_REQUIRED)
        if attrs.get("phone"):
            attrs["phone"] = normalize_phone(attrs["phone"])
        return attrs


class AdminUserCreateResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = AdminUserCreateResponse


# =============================================================================
# Staff roles (admin-suite AS-2)
# =============================================================================


class StaffRoleAssignmentSerializer(serializers.ModelSerializer):
    """One user → role assignment row (read-only representation)."""

    class Meta:
        model = StaffRoleAssignment
        fields = ['id', 'user', 'role_name', 'assigned_by', 'created_at']
        read_only_fields = fields


class StaffRoleAssignRequestSerializer(serializers.Serializer):
    """Assign a staff role: target user UUID + a role name from the
    STAPEL_ACCESS["ROLES"] registry (validated in the service layer)."""

    user_id = serializers.UUIDField()
    role = serializers.CharField(max_length=100)
