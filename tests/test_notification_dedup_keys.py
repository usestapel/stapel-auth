"""Every notification this package requests names its event in ``dedup_key``:
the same event has one key however often it is requested, another event of the
same kind has another. stapel-notifications sends one per type and key."""

import ast
import functools
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.signing import TimestampSigner
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

import stapel_auth
from stapel_auth import tasks
from stapel_auth.accounts import release_contact
from stapel_auth.magic_link.services import MagicLinkService
from stapel_auth.mfa.services import TOTPService
from stapel_auth.models import AuthAuditLog, AuthenticatorChangeRequest, UserSession
from stapel_auth.otp.services import (
    AuthenticatorChangeService,
    EmailVerificationService,
    PhoneVerificationService,
    _current_send,
)

User = get_user_model()
pytestmark = pytest.mark.django_db


@pytest.fixture
def notices(settings):
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "USE_MOCK_SMS_OTP": False, "USE_MOCK_EMAIL_OTP": False,
        "OTP_RESEND_COOLDOWN": 0, "OTP_RATE_LIMIT_PER_HOUR": 0,
        "LOGIN_NOTIFICATION_ENABLED": True,
    }
    with patch("stapel_core.notifications.request_notification", return_value=True) as core, \
         patch("stapel_auth.tasks.request_notification", core):
        yield core


def sent(notices, kind=None):
    """The keys requested so far, all of them distinct strings core accepts."""
    keys = [
        call.kwargs["dedup_key"] for call in notices.call_args_list
        if kind in (None, call.kwargs["notification_type"])
    ]
    assert all(isinstance(key, str) and 0 < len(key) <= 255 for key in keys)
    return keys


def person(**fields):
    name = uuid.uuid4().hex[:10]
    return User.objects.create_user(**{
        "username": name, "email": f"{name}@example.com", "is_email_verified": True,
        "password": "testpass123", **fields,
    })


def pending(user, days, **fields):
    now = timezone.now()
    row = AuthenticatorChangeRequest.objects.create(**{
        "user": user, "change_type": "email", "old_value": user.email,
        "new_value": f"new-{user.email}", "new_value_proved_at": now,
        "scheduled_at": now + timedelta(days=14 - days), **fields,
    })
    AuthenticatorChangeRequest.objects.filter(pk=row.pk).update(
        created_at=now - timedelta(days=days)
    )
    row.refresh_from_db()
    return row


def test_every_request_in_the_package_has_a_key():
    package = Path(stapel_auth.__file__).parent
    calls = 0
    for path in package.rglob("*.py"):
        if path.relative_to(package).parts[0] in ("tests", "build", ".venv", "venv"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(
                node.func, "id", getattr(node.func, "attr", "")
            ) == "request_notification":
                calls += 1
                assert "dedup_key" in {k.arg for k in node.keywords}, f"{path}:{node.lineno}"
    assert calls >= 15


@pytest.mark.parametrize("service, contact", [
    (PhoneVerificationService, "+12025550143"),
    (EmailVerificationService, "someone@example.com"),
])
def test_a_code_has_its_own_key(notices, service, contact):
    with patch.object(service, "generate_code", return_value="123456"):
        for _ in range(2):  # a second code after the cooldown, of the same digits
            assert service().send_verification_code(contact)
    first, second = sent(notices, "otp_code")
    assert first != second
    for key in (first, second):
        assert contact not in key and "123456" not in key


def _own_send(self, identifier, code):
    """An override that requests the notification by itself."""
    from stapel_core.notifications import request_notification

    return bool(request_notification(
        notification_type="otp_code", email=identifier, variables={"code": code},
        dedup_key=None,
    ))


_library = EmailVerificationService._deliver


@functools.wraps(_library)
def _wraps_two(self, identifier, code):
    return _library(self, identifier, code)


@functools.wraps(_library)
def _wraps_args(*args):
    return _library(*args)


@functools.wraps(_library)
def _wraps_all(*args, **kwargs):
    return _library(*args, **kwargs)


class _SuperCall(EmailVerificationService):
    def _deliver(self, identifier, code):
        return super()._deliver(identifier, code)


def _with_hook(hook):
    return type("Overridden", (EmailVerificationService,), {"_deliver": hook})


def _ask_through(service, client=None):
    with patch("stapel_auth.otp.views.EmailVerificationService", service):
        return (client or APIClient()).post(
            reverse("email_request"), {"email": "someone@example.com"}, format="json"
        )


@pytest.mark.parametrize("service", [
    EmailVerificationService, _SuperCall, _with_hook(_wraps_two),
    _with_hook(_wraps_args), _with_hook(_wraps_all),
], ids=["default", "super", "wraps-two", "wraps-args", "wraps-all"])
def test_a_code_sent_by_the_library_has_a_key(notices, service):
    answer = _ask_through(service)
    assert answer.status_code == 200, answer.content
    [key] = sent(notices, "otp_code")
    assert key.startswith("otp_code:email:")
    assert _current_send.get() is None


def test_an_override_that_sends_by_itself_has_no_key(notices):
    service = _with_hook(_own_send)
    assert _ask_through(service).status_code == 200
    [call] = notices.call_args_list
    assert call.kwargs["dedup_key"] is None
    code = call.kwargs["variables"]["code"]
    assert service().verify_code("someone@example.com", code) == {"success": True}


def test_the_hook_is_called_with_two_positional_arguments(notices):
    seen = []

    def hook(*args, **kwargs):
        seen.append((args[1:], kwargs))
        return True

    assert _ask_through(_with_hook(hook)).status_code == 200
    [((address, code), kwargs)] = seen
    assert address == "someone@example.com" and code.isdigit() and kwargs == {}


def test_one_code_has_one_key_per_address(notices):
    def hook(self, identifier, code):
        return all([
            _library(self, address, code)
            for address in (identifier, identifier, "second@example.com")
        ])

    assert _ask_through(_with_hook(hook)).status_code == 200
    first, again, second = sent(notices, "otp_code")
    assert first == again != second


def test_the_key_ends_with_its_send(notices):
    def hook(self, identifier, code):
        assert _current_send.get()
        raise RuntimeError("not delivered")

    answer = _ask_through(_with_hook(hook), APIClient(raise_request_exception=False))
    assert answer.status_code == 500
    assert _current_send.get() is None
    assert _library(EmailVerificationService(), "someone@example.com", "123456")
    assert notices.call_args.kwargs["dedup_key"] is None


@pytest.mark.parametrize("days, kinds", [
    (1, ["day_1"]), (7, ["day_1", "day_7"]), (13, ["day_1", "day_7", "day_13"]),
])
def test_a_warning_that_is_repeated_keeps_its_key(notices, days, kinds):
    row, other = pending(person(), days), pending(person(), days)
    for _ in range(2):
        tasks.send_change_notifications()
        # The run was cut short before it was recorded that they went out.
        AuthenticatorChangeRequest.objects.update(
            notification_day_1_sent=False, notification_day_7_sent=False,
            notification_day_13_sent=False,
        )
    keys = sent(notices)
    assert sorted(keys) == sorted(
        2 * [f"auth_change:{r.pk}:{kind}" for r in (row, other) for kind in kinds]
    )


def test_a_rejection_is_named_by_its_request(notices):
    row, other = pending(person(), 1), pending(person(), 1)
    for request in (row, row, other):
        AuthenticatorChangeService.notify_not_applied(request, "overdue")
    assert sent(notices, "auth_change_rejected") == [
        f"auth_change:{row.pk}:rejected"
    ] * 2 + [f"auth_change:{other.pk}:rejected"]


def test_a_completed_change_tells_both_addresses(notices):
    user = person()
    row = pending(
        user, 15, notification_day_1_sent=True, notification_day_7_sent=True,
        notification_day_13_sent=True,
    )
    AuthenticatorChangeRequest.objects.filter(pk=row.pk).update(
        scheduled_at=timezone.now() - timedelta(minutes=5)
    )
    assert tasks.execute_pending_changes() == 1
    told = {
        call.kwargs["email"]: call.kwargs["dedup_key"] for call in notices.call_args_list
        if call.kwargs["notification_type"] == "auth_change_completed"
    }
    assert told == {
        row.new_value: f"auth_change:{row.pk}:completed:new",
        row.old_value: f"auth_change:{row.pk}:completed:old",
    }


def test_each_release_of_a_contact_has_its_own_key(
    notices, django_capture_on_commit_callbacks
):
    user, phone = person(), "+12025550144"
    for _ in range(2):  # released, registered again without proof, released again
        User.objects.filter(pk=user.pk).update(phone=phone, is_phone_verified=False)
        with django_capture_on_commit_callbacks(execute=True):
            assert release_contact("phone", phone) == 1
    first, second = sent(notices, "auth_contact_released")
    assert first != second
    assert phone not in first


def test_a_magic_link_is_named_by_a_digest_of_its_token(notices):
    user = person()
    for _ in range(2):
        assert MagicLinkService.send(user)
    first, second = sent(notices, "magic_link_login")
    assert first != second
    link = notices.call_args_list[0].kwargs["variables"]["link"]
    assert link.split("token=")[1] not in first


def test_a_login_alert_is_named_by_its_session(notices):
    user = person()
    sessions = [
        UserSession.objects.create(
            user=user, jti=uuid.uuid4().hex, expires_at=timezone.now() + timedelta(days=1)
        ) for _ in range(2)
    ]
    for session in (sessions[0], *sessions):
        tasks._send_login_alert_email(user, session, is_suspicious=False)
    assert sent(notices, "new_device_login") == [
        f"login_alert:{s.pk}" for s in (sessions[0], *sessions)
    ]


def test_each_revocation_by_the_mailed_link_has_its_own_key(notices):
    user = person()
    token = TimestampSigner().sign(f"{user.pk}:{uuid.uuid4()}")
    for _ in range(2):
        APIClient().get(reverse("revoke_suspicious"), {"token": token})
    keys = sent(notices, "all_sessions_revoked")
    assert sorted(keys) == sorted(
        f"auth_audit:{pk}" for pk in AuthAuditLog.objects.filter(
            user=user, event_type="session_revoke_all"
        ).values_list("pk", flat=True)
    )
    assert len(set(keys)) == 2


def test_each_change_of_the_authenticator_app_has_its_own_key(notices):
    user = person()
    client = APIClient()
    client.force_authenticate(user)
    with patch.object(TOTPService, "confirm", return_value=["AAAA-BBBB"]), \
         patch.object(TOTPService, "disable", return_value=True):
        for _ in range(2):
            assert client.post(
                reverse("totp_setup_confirm"), {"code": "1"}, format="json"
            ).status_code == 200
            assert client.post(
                reverse("totp_disable"), {"method": "totp", "code": "1"}, format="json"
            ).status_code == 200
    assert len(sent(notices, "totp_enabled")) == len(sent(notices, "totp_disabled")) == 2
    assert len(set(sent(notices))) == 4


def test_a_welcome_is_named_by_its_account(notices):
    client = APIClient()
    client.force_authenticate(person(is_staff=True))
    for name in ("one", "two"):
        answer = client.post(
            reverse("admin-users"),
            {"email": f"{name}@example.com", "send_welcome": True}, format="json",
        )
        assert answer.status_code == 201, answer.content
    assert sent(notices, "welcome") == [
        f"welcome:{User.objects.get(email=f'{name}@example.com').pk}" for name in ("one", "two")
    ]


def test_an_audit_entry_that_was_not_written_gives_no_key():
    from stapel_auth.sessions.services import AuditService

    with patch.object(AuthAuditLog.objects, "create", side_effect=RuntimeError):
        assert AuditService.dedup_key(AuditService.log("totp_enabled")) is None
