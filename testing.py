"""Test helpers for projects that install stapel-auth (a pytest plugin).

Register it explicitly in the project's root ``conftest.py``::

    pytest_plugins = ["stapel_auth.testing"]

Nothing loads it uninvited: there is no ``pytest11`` entry point. The fixtures
need pytest-django (``settings``, ``db``). The module imports nothing from
Django at import time, so it is safe to list before ``django.setup()``.

The default OTP limiter (``OTP_RATE_LIMIT_PER_HOUR`` sends per identifier and
an ``OTP_RESEND_COOLDOWN`` between sends) lives in the cache, which a project's
suite does not usually clear between tests. A test that signs in with a fixed
phone therefore fails from its fourth run in an hour; ``unique_phone()`` gives
every sign-in its own identifier, so the limiter stays on and out of the way.
"""

from __future__ import annotations

import itertools
import random
import secrets

import pytest

from .fictional import FICTIONAL_PHONE_POOL_SIZE, fictional_phone_at

__all__ = ["otp_limiter_off", "signed_in_client", "unique_email", "unique_phone"]

_phone_seq = itertools.count(random.SystemRandom().randrange(FICTIONAL_PHONE_POOL_SIZE))
_email_seq = itertools.count(1)
_RUN = secrets.token_hex(3)


def _self_check(phone: str) -> str:
    """``phone`` in E.164 as stapel-auth's own validator normalizes it.

    Raises ``ValueError`` for a number the sign-in endpoints would refuse.
    """
    from stapel_auth.otp.serializers import normalize_phone

    try:
        normalized = normalize_phone(phone)
    except Exception as exc:  # StapelValidationError carries the error key
        raise ValueError(f"{phone!r} is not a valid phone for stapel-auth: {exc}") from exc
    if normalized != phone:
        raise ValueError(f"{phone!r} normalizes to {normalized!r}, not to itself")
    return normalized


def unique_phone() -> str:
    """A fresh valid E.164 phone (a fictional NANP 555-01XX number) per call.

    The pool is :func:`stapel_auth.fictional.fictional_phone`'s, walked in
    sequence so a run does not repeat a number before the pool is spent."""
    return _self_check(fictional_phone_at(next(_phone_seq)))


def unique_email() -> str:
    """A fresh e-mail address per call, on the reserved ``example.com`` domain."""
    return f"user-{_RUN}-{next(_email_seq)}@example.com"


#: The doors ``signed_in_client`` can drive, in the order it tries them.
_DOOR_ORDER = ("phone", "email", "password")


def _door(auth_settings, wanted: str | None) -> str:
    """The first door of ``_DOOR_ORDER`` whose login or registration axis is on.

    *wanted* names the only door that will do.
    """
    candidates = (wanted,) if wanted else _DOOR_ORDER
    for kind in candidates:
        if any(
            getattr(auth_settings, f"AUTH_{kind.upper()}_{axis}")
            for axis in ("LOGIN", "REGISTRATION")
        ):
            return kind
    axes = ", ".join(
        f"AUTH_{kind.upper()}_{axis}" for kind in candidates for axis in ("LOGIN", "REGISTRATION")
    )
    why = "signed_in_client(phone=...) signs in by phone code" if wanted else (
        "signed_in_client signs in by phone code, e-mail code or password"
    )
    raise AssertionError(
        f"{why}, and every axis for that is off in STAPEL_AUTH: {axes}. "
        "Turn one on, or authenticate the client in the test itself."
    )


def _mock_codes(settings, channel: str) -> str:
    """Turn the mock of *channel* (SMS, EMAIL) on for this test; return the code it issues."""
    from stapel_auth.conf import auth_settings

    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        f"USE_MOCK_{channel}_OTP": True,
    }
    auth_settings.reload()
    return str(auth_settings.MOCK_OTP_CODE)


def _posted(client, route: str, who: str, body: dict):
    from django.urls import reverse

    answer = client.post(reverse(route), body, format="json")
    if answer.status_code != 200:
        raise AssertionError(
            f"{route} for {who} answered {answer.status_code}: {answer.content[:300]!r}"
        )
    return answer


@pytest.fixture
def signed_in_client(db, settings):
    """Factory: ``signed_in_client(phone=None)`` returns an APIClient signed in by an enabled door.

    The door is the first of these whose ``AUTH_*_LOGIN`` or
    ``AUTH_*_REGISTRATION`` axis is on: phone code, e-mail code, password.
    With ``phone`` given it is the phone code. When none is on, the call fails
    and names the axes.

    Each call runs the real flow (``phone_request`` then ``phone_verify``, the
    same pair for e-mail, ``password_register`` or ``password_login``), with
    the code channel mocked for this test, so the client carries the session
    cookies the endpoints set, exactly as a browser would. Where the door's
    registration axis is off, the account is created first and then signs in.
    The identifier defaults to ``unique_phone()`` or ``unique_email()``. The
    returned client has ``.user``, ``.phone`` and ``.email``; the one that was
    not used is ``None``.
    """
    from django.contrib.auth import get_user_model
    from django.contrib.auth.hashers import make_password
    from rest_framework.test import APIClient

    from stapel_auth.accounts import create_account
    from stapel_auth.conf import auth_settings

    def sign_in(phone: str | None = None):
        door = _door(auth_settings, "phone" if phone else None)
        registers = getattr(auth_settings, f"AUTH_{door.upper()}_REGISTRATION")
        field = "phone" if door == "phone" else "email"
        if door == "phone":
            who = _self_check(phone) if phone else unique_phone()
        else:
            who = unique_email()
        User = get_user_model()
        client = APIClient()
        # The proof a cookie-authenticated unsafe request carries when the host
        # turns on STAPEL_JWT_COOKIE_CSRF; harmless when it is off.
        client.credentials(HTTP_X_REQUESTED_WITH="XMLHttpRequest")

        password = f"Pw-{secrets.token_urlsafe(16)}"
        if not registers and not User.objects.filter(**{field: who}).exists():
            create_account(**{
                field: who, f"is_{field}_verified": True, "auth_type": door,
                "password": make_password(password if door == "password" else None),
            })
        if door == "password":
            if registers:
                _posted(client, "password_register", who, {"email": who, "password": password})
            else:
                _posted(client, "password_login", who, {"login": who, "password": password})
        else:
            code = _mock_codes(settings, "SMS" if door == "phone" else "EMAIL")
            _posted(client, f"{door}_request", who, {field: who})
            _posted(client, f"{door}_verify", who, {field: who, "code": code})

        client.user = User.objects.get(**{field: who})
        client.phone = who if field == "phone" else None
        client.email = who if field == "email" else None
        return client

    return sign_in


@pytest.fixture
def otp_limiter_off(settings):
    """Opt-in: no hourly OTP cap and no resend cooldown for this test (never autouse)."""
    from django.core.cache import cache

    from stapel_auth.conf import auth_settings

    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "OTP_RATE_LIMIT_PER_HOUR": 0,
        "OTP_RESEND_COOLDOWN": 0,
    }
    auth_settings.reload()
    cache.clear()
    yield
    cache.clear()
