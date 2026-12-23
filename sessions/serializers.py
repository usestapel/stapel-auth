"""Serializers for the sessions sub-package."""
from rest_framework import serializers
from drf_spectacular.utils import PolymorphicProxySerializer, extend_schema_field
from stapel_core.django.api.serializers import StapelDataclassSerializer

from .dto import (
    TokenPairResponse,
    AuthResponse,
    TokenVerifyResponse,
    LogoutResponse,
    SessionResponse,
)

# UserSerializer lives at the top level — import it to avoid duplication
from django.contrib.auth import get_user_model
from stapel_auth.mfa.serializers import TOTPChallengeResponseSerializer

_User = get_user_model()


class UserSerializer(serializers.ModelSerializer):
    contacts_to_confirm = serializers.SerializerMethodField(
        help_text=(
            "Contacts removed from this account because somebody else confirmed "
            "them and this account never had. A kind leaves the list once the "
            "account has a contact of that kind again. Offer to add it, not to "
            "confirm it: one proved elsewhere answers 409."
        ),
    )

    @extend_schema_field(
        serializers.ListField(child=serializers.ChoiceField(choices=["email", "phone"]))
    )
    def get_contacts_to_confirm(self, user) -> list:
        from stapel_auth.accounts import contacts_to_confirm

        return contacts_to_confirm(user)

    class Meta:
        model = _User
        fields = [
            'id', 'username', 'email', 'phone', 'auth_type',
            'is_email_verified', 'is_phone_verified', 'is_anonymous',
            'is_staff', 'is_superuser',
            'oauth_provider', 'avatar', 'bio', 'created_at', 'last_login',
            'onboarding_completed', 'profile_completed', 'contacts_to_confirm',
        ]
        read_only_fields = [
            'id', 'auth_type', 'is_email_verified', 'is_phone_verified',
            'is_anonymous', 'is_staff', 'is_superuser',
            'oauth_provider', 'created_at', 'last_login',
        ]


class TokenPairSerializer(StapelDataclassSerializer):
    """Serializer for JWT token pair."""
    class Meta:
        dataclass = TokenPairResponse


class AuthResponseSerializer(StapelDataclassSerializer):
    """Serializer for authentication response with user and tokens."""
    user = UserSerializer(read_only=True)

    class Meta:
        dataclass = AuthResponse

    def to_representation(self, instance):
        data = super().to_representation(instance)
        if not data.get("credentials_removed"):
            data.pop("credentials_removed", None)
        return data


class TokenVerifyResponseSerializer(StapelDataclassSerializer):
    """Serializer for token verify response."""
    user = UserSerializer()

    class Meta:
        dataclass = TokenVerifyResponse


class TokenVerifySerializer(serializers.Serializer):
    """Serializer for token verification"""
    token = serializers.CharField()


class TokenRefreshRequestSerializer(serializers.Serializer):
    """Body of POST token/refresh/ — the refresh token, when not in a cookie."""

    refresh = serializers.CharField(
        required=False, help_text="Refresh token (optional if in cookies)"
    )


class LogoutRequestSerializer(serializers.Serializer):
    """Body of POST logout — the refresh token, when not in a cookie."""

    refresh_token = serializers.CharField(
        required=False,
        help_text=(
            "Refresh token to blacklist (optional, will also use cookie if "
            "available)"
        ),
    )


class LogoutResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = LogoutResponse


# Polymorphic union: password login / oauth login return either a full
# AuthResponse (status=LOGGED_IN/REGISTERED), a TOTPChallengeResponse
# (status=TOTP_REQUIRED), or — org-provisioned accounts with a first-login
# policy flag (workspaces-org-program §C2) — a FirstLoginChallengeResponse
# (status=FIRST_LOGIN_REQUIRED). The `status` field is the discriminator.
# drf-spectacular emits oneOf + discriminator so API generators produce
# a proper TypeScript union with type narrowing.
#
# NOTE: AuthResponseSerializer is also needed by otp/views.py and other
# sub-packages; keep it importable from both here and the top-level serializers.py.
from stapel_auth.password.serializers import FirstLoginChallengeResponseSerializer  # noqa: E402

LoginResponseSerializer = PolymorphicProxySerializer(
    component_name='LoginResponse',
    serializers=[
        AuthResponseSerializer,
        TOTPChallengeResponseSerializer,
        FirstLoginChallengeResponseSerializer,
    ],
    resource_type_field_name='status',
)


# Legacy POST /token/ (CustomTokenObtainPairView) answers with the historic
# TokenPair shape, or — once the TOTP step-up applies there too, as it always
# has on /password/login/ — with the challenge instead. Undiscriminated union:
# TokenPairResponse carries no `status` field to discriminate on, and inventing
# one would change the legacy success payload the endpoint exists to preserve.
LegacyTokenResponseSerializer = PolymorphicProxySerializer(
    component_name='LegacyTokenResponse',
    serializers=[TokenPairSerializer, TOTPChallengeResponseSerializer],
    resource_type_field_name=None,
)


class SessionResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = SessionResponse


from stapel_auth.dto import SimpleStatusResponse


class SimpleStatusSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = SimpleStatusResponse


class PasswordChangedResponseSerializer(serializers.Serializer):
    """A password change that issued no new session.

    The body is a ``SimpleStatusResponse`` with one possible ``status``; this
    declaration names that value so the union below can be keyed by it.
    """

    status = serializers.ChoiceField(
        choices=["password_changed"], help_text="Always password_changed"
    )


# Polymorphic union: PasswordViewSet.change_otp_verify returns either a plain
# SimpleStatusResponse with status=password_changed (ordinary password change
# — no promotion, no user change) or a full User-bearing AuthResponse (the caller was an anonymous
# guest session and the contact OTP verification promoted it — the client's
# session.adopt() needs the `user` to flip anon -> registered). See
# password/services.py PasswordService.change_via_otp and
# password/views.py PasswordViewSet.change_otp_verify.
PasswordOtpChangeResponseSerializer = PolymorphicProxySerializer(
    component_name='PasswordOtpChangeResponse',
    serializers=[AuthResponseSerializer, PasswordChangedResponseSerializer],
    resource_type_field_name='status',
)
