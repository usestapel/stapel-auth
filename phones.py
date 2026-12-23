"""The one phone normalisation this package uses at its HTTP boundary."""
from __future__ import annotations

import phonenumbers
from stapel_core.django.api.errors import StapelValidationError

from stapel_auth.errors import (
    ERR_400_INVALID_PHONE,
    ERR_400_INVALID_PHONE_FORMAT,
    ERR_400_PHONE_TOO_LONG,
)

__all__ = ["normalize_phone"]


def normalize_phone(value):
    """*value* as E.164 (``+79991234567``), or a ``StapelValidationError``.

    Strict: no default region, so the number must carry its country code, and
    ``is_valid_number`` must accept it. An extension is dropped.
    """
    try:
        phone_number = phonenumbers.parse(value, None)
    except phonenumbers.NumberParseException:
        raise StapelValidationError(ERR_400_INVALID_PHONE_FORMAT)
    if not phonenumbers.is_valid_number(phone_number):
        raise StapelValidationError(ERR_400_INVALID_PHONE)
    e164 = phonenumbers.format_number(phone_number, phonenumbers.PhoneNumberFormat.E164)
    if len(e164) > 16:  # E.164: '+' + up to 15 digits
        raise StapelValidationError(ERR_400_PHONE_TOO_LONG)
    return e164
