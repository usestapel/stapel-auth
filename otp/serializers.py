"""
Serializers for OTP authentication flows and authenticator change flows.
"""

import re

from collections.abc import Mapping

from rest_framework import serializers
from stapel_core.django.api.errors import StapelValidationError
from stapel_core.django.api.serializers import StapelDataclassSerializer
from stapel_core.django.captcha import CaptchaMixin

from stapel_auth.attribution import ATTRIBUTION_HELP, SignupAttributionSerializer
from stapel_auth.signup_context import SignupContextField
from stapel_auth.errors import (
    ERR_400_DEVICE_ID_WEAK,
    ERR_400_EMAIL_OR_PHONE_NOT_BOTH,
    ERR_400_EMAIL_OR_PHONE_REQUIRED,
)
from stapel_auth.otp.constants import OTP_CODE_LENGTH
from stapel_auth.phones import normalize_phone
from stapel_auth.otp.dto import (
    DelayedCancelResponse,
    DelayedInitiateResponse,
    DelayedStatusResponse,
    InstantRequestNewResponse,
    InstantRequestOldResponse,
    InstantVerifyOldResponse,
    OtpSentResponse,
)


FOR_CURRENT_ACCOUNT_HELP = (
    "`true`: confirm the contact for the account that is signed in, never sign "
    "in to another one. Without a signed-in account (a guest is not one) the "
    "answer is 401 `error.401.sign_in_required`. Set it on every confirmation "
    "started from a settings screen. `false`: this is a sign-in. Without "
    "`true`, an account that is signed in gets 409 "
    "`error.409.already_signed_in` and nothing is added to it. Absent: a caller whose access has "
    "expired and whose refresh cookie is of a live session gets 401 "
    "`error.401.unauthorized`: refresh and retry. Neither refusal sends or uses a code."
)


class ForCurrentAccountMixin(serializers.Serializer):
    """``for_current_account``, read by ``otp.views._current_account_error``."""

    for_current_account = serializers.BooleanField(
        required=False, help_text=FOR_CURRENT_ACCOUNT_HELP
    )

    @staticmethod
    def for_current_account_in(data):
        """What the field of an unvalidated body says, read the way validation
        reads it; ``None`` when it is absent or not a boolean (the validation
        that follows answers 400)."""
        if not isinstance(data, Mapping) or "for_current_account" not in data:
            return None
        try:
            return serializers.BooleanField().run_validation(data["for_current_account"])
        except serializers.ValidationError:
            return None


class EmailAuthRequestSerializer(CaptchaMixin, ForCurrentAccountMixin):
    """Serializer for email authentication request (OTP)"""

    email = serializers.EmailField()
    device_id = serializers.CharField(max_length=255, required=False)
    captcha_token = serializers.CharField(required=False, allow_blank=True)

    def validate(self, attrs):
        self._require_captcha_if_configured(attrs)
        return attrs


class EmailAuthVerifySerializer(ForCurrentAccountMixin):
    """Serializer for email verification (OTP)"""

    email = serializers.EmailField()
    code = serializers.CharField(max_length=OTP_CODE_LENGTH)
    attribution = SignupAttributionSerializer(
        required=False, allow_null=True, help_text=ATTRIBUTION_HELP
    )
    signup_context = SignupContextField()


class PhoneAuthRequestSerializer(CaptchaMixin, ForCurrentAccountMixin):
    """Serializer for phone authentication request"""

    phone = serializers.CharField()
    device_id = serializers.CharField(max_length=255, required=False)
    captcha_token = serializers.CharField(required=False, allow_blank=True)

    def validate_phone(self, value):
        return normalize_phone(value)

    def validate(self, attrs):
        self._require_captcha_if_configured(attrs)
        return attrs


class PhoneAuthVerifySerializer(ForCurrentAccountMixin):
    """Serializer for phone verification"""

    phone = serializers.CharField()
    code = serializers.CharField(max_length=OTP_CODE_LENGTH)
    attribution = SignupAttributionSerializer(
        required=False, allow_null=True, help_text=ATTRIBUTION_HELP
    )
    signup_context = SignupContextField()

    def validate_phone(self, value):
        return normalize_phone(value)


#: Minimum length of a `device_id` sent to POST /anonymous/. That value keys
#: the 60-second dedup slot that hands a guest SESSION back, so it has to be
#: as unguessable as the session it stands for: 16 characters of the alphabet
#: below is 64+ bits for a randomly generated id (a UUID, a hex or a base64
#: token all clear it by a wide margin) and rejects every hand-written
#: placeholder — "device1", "test", "1".
DEVICE_ID_MIN_LENGTH = 16
#: Opaque-token alphabet: URL-safe base64 plus the punctuation UUIDs and
#: standard base64 use, so no real generator's output is turned away.
DEVICE_ID_CHARS = re.compile(r"^[A-Za-z0-9\-._~:+/=]+$")


class AnonymousAuthSerializer(serializers.Serializer):
    """Serializer for anonymous authentication"""

    device_id = serializers.CharField(
        max_length=255,
        required=False,
        help_text=(
            "Optional opaque random token identifying this install, used to "
            "deduplicate guest mints for 60 seconds. At least "
            f"{DEVICE_ID_MIN_LENGTH} characters of [A-Za-z0-9-._~:+/=] — a "
            "UUID or a random hex/base64 value, not a readable name. The "
            "dedup slot is scoped to the caller's IP, so this is not a "
            "credential and cannot resume another client's session. Omit it "
            "to mint a fresh guest every time."
        ),
    )

    attribution = SignupAttributionSerializer(
        required=False, allow_null=True, help_text=ATTRIBUTION_HELP
    )

    def validate_device_id(self, value):
        if not value:
            return value
        if len(value) < DEVICE_ID_MIN_LENGTH or not DEVICE_ID_CHARS.match(value):
            raise StapelValidationError(ERR_400_DEVICE_ID_WEAK)
        return value


class OtpSentResponseSerializer(StapelDataclassSerializer):
    """The "code sent" body — and the one place `target` is guaranteed masked.

    `target` exists so a client can render "code sent to u***@example.com";
    the dataclass, the generated `auth.d.ts` and every consumer doc have
    described it as masked from the start. Six views build this DTO, across
    four modules, and until 0.39.2 two of them (`POST /email/request/`,
    `POST /phone/request/`) put the raw address in it — so the response echoed
    back the full e-mail of whoever asked for a code, on the one screen most
    likely to be read over a shoulder.

    Masking here rather than only at those two call sites is the difference
    between fixing the two producers that were wrong and making the promise
    unbreakable: a subclass, or a seventh view added later, cannot opt out of
    it by forgetting. The mask is idempotent (`utils.mask_target`), so the
    four call sites that already masked keep their own rendering.
    """

    class Meta:
        dataclass = OtpSentResponse

    def to_representation(self, instance):
        from stapel_auth.utils import mask_target

        data = super().to_representation(instance)
        if data.get("target"):
            data["target"] = mask_target(data["target"])
        return data


class EmailVerificationSerializer(serializers.Serializer):
    """Serializer for email verification"""

    uid = serializers.CharField()
    token = serializers.CharField()


class ConvertAnonymousUserSerializer(serializers.Serializer):
    """Serializer for converting anonymous user to registered user via OTP"""

    email = serializers.EmailField(required=False)
    phone = serializers.CharField(required=False)
    code = serializers.CharField(max_length=OTP_CODE_LENGTH, required=True)

    def validate_phone(self, value):
        if not value:
            return value
        return normalize_phone(value)

    def validate(self, attrs):
        if not attrs.get("email") and not attrs.get("phone"):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_REQUIRED)

        if attrs.get("email") and attrs.get("phone"):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_NOT_BOTH)

        return attrs


# ── Authenticator Change serializers ──────────────────────────


class InstantChangeRequestOldSerializer(serializers.Serializer):
    """Request OTP to current (old) authenticator."""

    device_id = serializers.CharField(max_length=255, required=False)


class InstantChangeVerifyOldSerializer(serializers.Serializer):
    """Verify OTP from old authenticator."""

    code = serializers.CharField(max_length=OTP_CODE_LENGTH)


class InstantChangeRequestNewSerializer(serializers.Serializer):
    """Request OTP to new authenticator (phone or email)."""

    phone = serializers.CharField(required=False)
    email = serializers.EmailField(required=False)
    change_token = serializers.UUIDField()

    def validate_phone(self, value):
        if not value:
            return value
        return normalize_phone(value)

    def validate(self, attrs):
        if not attrs.get("phone") and not attrs.get("email"):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_REQUIRED)
        return attrs


class InstantChangeVerifyNewSerializer(serializers.Serializer):
    """Verify OTP from new authenticator and apply change."""

    phone = serializers.CharField(required=False)
    email = serializers.EmailField(required=False)
    code = serializers.CharField(max_length=OTP_CODE_LENGTH)
    change_token = serializers.UUIDField()

    def validate_phone(self, value):
        if not value:
            return value
        return normalize_phone(value)

    def validate(self, attrs):
        if not attrs.get("phone") and not attrs.get("email"):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_REQUIRED)
        return attrs


class DelayedChangeRequestNewSerializer(serializers.Serializer):
    """Request the code that proves the new value of a delayed change."""

    phone = serializers.CharField(required=False)
    email = serializers.EmailField(required=False)
    device_id = serializers.CharField(max_length=255, required=False)

    def validate_phone(self, value):
        if not value:
            return value
        return normalize_phone(value)

    def validate(self, attrs):
        if not attrs.get("phone") and not attrs.get("email"):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_REQUIRED)
        return attrs


class DelayedChangeInitiateSerializer(serializers.Serializer):
    """Initiate a delayed (14-day) authenticator change."""

    phone = serializers.CharField(required=False)
    email = serializers.EmailField(required=False)
    code = serializers.CharField(
        max_length=OTP_CODE_LENGTH,
        help_text=(
            "The code sent to the new value by change/delayed/request-new/. "
            "Without it: 400 error.400.new_value_proof_required, nothing is created."
        ),
    )
    device_id = serializers.CharField(max_length=255, required=False)

    def validate_phone(self, value):
        if not value:
            return value
        return normalize_phone(value)

    def validate(self, attrs):
        if not attrs.get("phone") and not attrs.get("email"):
            raise StapelValidationError(ERR_400_EMAIL_OR_PHONE_REQUIRED)
        return attrs


class DelayedChangeCancelSerializer(serializers.Serializer):
    """Cancel a pending delayed change request."""

    change_request_id = serializers.UUIDField()


class InstantRequestOldResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = InstantRequestOldResponse


class InstantVerifyOldResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = InstantVerifyOldResponse


class InstantRequestNewResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = InstantRequestNewResponse


class DelayedInitiateResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = DelayedInitiateResponse


class DelayedStatusResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = DelayedStatusResponse


class DelayedCancelResponseSerializer(StapelDataclassSerializer):
    class Meta:
        dataclass = DelayedCancelResponse
