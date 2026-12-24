"""A delayed TOTP removal follows the rules of a delayed contact change.

It is applied only after the account was warned and a day passed, only within
``DELAYED_CHANGE_MAX_OVERDUE_DAYS`` of its date, and lapses otherwise, whichever
beat task runs first.
"""
import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone

from stapel_auth import tasks
from stapel_auth.models import AuthAuditLog, AuthenticatorChangeRequest, TOTPDevice

User = get_user_model()
pytestmark = pytest.mark.django_db

#: Every beat task that touches a delayed change; any of them may run first.
TASKS = ["send_change_notifications", "execute_pending_changes", "cleanup_expired_requests"]


@pytest.fixture
def notices():
    with patch("stapel_core.notifications.request_notification", return_value=True) as core, \
         patch("stapel_auth.tasks.request_notification", core):
        yield core


def _sent(notices):
    return [call.kwargs["notification_type"] for call in notices.call_args_list]


def _removal(*, age, **user_fields):
    """A removal asked for *age* ago, as the service writes it, and its account."""
    fields = {"email": "owner@example.com", "is_email_verified": True, **user_fields}
    user = User.objects.create_user(username=f"u_{uuid.uuid4().hex[:8]}", **fields)
    TOTPDevice.objects.create(user=user, secret="S" * 32, is_active=True)
    now = timezone.now()
    row = AuthenticatorChangeRequest.objects.create(
        user=user, change_type="totp", old_value="", new_value=f"totp:{uuid.uuid4().hex}",
        scheduled_at=now + timedelta(days=14) - age,
    )
    AuthenticatorChangeRequest.objects.filter(pk=row.pk).update(created_at=now - age)
    row.refresh_from_db()
    return user, row


def _protected(user):
    return TOTPDevice.objects.filter(user=user, is_active=True).exists()


@pytest.mark.parametrize("days", [14.1, 20, 22, 60, 400])
def test_no_removal_is_applied_on_age_alone(days, notices):
    user, _ = _removal(age=timedelta(days=days))
    assert tasks.execute_pending_changes() == 0
    assert _protected(user)


@pytest.mark.parametrize("first", TASKS)
@pytest.mark.parametrize("days", [22, 60])
def test_a_removal_past_its_limit_lapses_with_a_notice_whichever_task_runs_first(first, days, notices):
    user, row = _removal(age=timedelta(days=days))
    getattr(tasks, first)()
    row.refresh_from_db()
    assert row.status == "expired"
    assert _sent(notices) == ["auth_change_rejected"]
    notice = notices.call_args.kwargs
    assert notice["email"] == user.email
    assert notice["variables"] == {
        "change_type": "totp", "masked_new_value": "authenticator app", "reason": "overdue",
    }
    for task in TASKS:
        getattr(tasks, task)()
    assert _protected(user) and len(_sent(notices)) == 1


def test_the_limit_holds_for_a_removal_that_was_warned_about(notices):
    user, row = _removal(age=timedelta(days=30))
    AuthenticatorChangeRequest.objects.update(notification_day_13_sent=True)
    assert tasks.execute_pending_changes() == 0
    row.refresh_from_db()
    assert row.status == "expired" and _protected(user)


@pytest.mark.parametrize("task", ["send_change_notifications", "execute_pending_changes"])
def test_a_removal_that_could_not_be_closed_is_still_not_applied(task, notices):
    user, row = _removal(age=timedelta(days=30))
    AuthenticatorChangeRequest.objects.update(notification_day_13_sent=True)
    with patch("stapel_auth.otp.services.AuthenticatorChangeService.reject_pending", side_effect=RuntimeError):
        assert getattr(tasks, task)() == 0
    date = row.scheduled_at
    row.refresh_from_db()
    assert row.scheduled_at == date and _protected(user)


def test_a_late_schedule_warns_first_and_applies_a_day_later(notices):
    user, row = _removal(age=timedelta(days=16))
    assert tasks.execute_pending_changes() == 0
    before = timezone.now()
    assert tasks.send_change_notifications() == 3
    assert _sent(notices) == ["auth_change_requested", "auth_change_reminder", "auth_change_urgent"]
    row.refresh_from_db()
    assert row.status == "pending" and row.scheduled_at >= before + timedelta(hours=24)
    assert tasks.execute_pending_changes() == 0 and _protected(user)

    AuthenticatorChangeRequest.objects.update(scheduled_at=timezone.now())
    assert tasks.execute_pending_changes() == 1
    row.refresh_from_db()
    assert row.status == "completed" and not _protected(user)


def test_warnings_in_time_leave_the_date_alone(notices):
    _, row = _removal(age=timedelta(days=13, hours=0.5) - timedelta(hours=1))
    assert tasks.send_change_notifications() == 2
    date = row.scheduled_at
    row.refresh_from_db()
    assert row.scheduled_at == date


def test_a_warning_that_was_not_queued_does_not_count(notices):
    user, row = _removal(age=timedelta(days=15))
    notices.return_value = False
    assert tasks.send_change_notifications() == 0
    AuthenticatorChangeRequest.objects.update(scheduled_at=timezone.now())
    assert tasks.execute_pending_changes() == 0
    row.refresh_from_db()
    assert not row.notification_day_13_sent and _protected(user)


def test_an_account_without_a_verified_contact_is_not_counted_as_warned(notices):
    """The notice has no address to go to; the removal waits, then lapses."""
    user, row = _removal(age=timedelta(days=15), is_email_verified=False)
    assert tasks.send_change_notifications() == 0
    assert tasks.execute_pending_changes() == 0
    row.refresh_from_db()
    assert not row.notification_day_13_sent and _protected(user) and not notices.called

    AuthenticatorChangeRequest.objects.update(scheduled_at=timezone.now() - timedelta(days=8))
    assert tasks.execute_pending_changes() == 0
    row.refresh_from_db()
    assert row.status == "expired" and _protected(user)


def test_a_removal_is_not_applied_to_an_inactive_account(notices):
    user, row = _removal(age=timedelta(days=15), is_active=False)
    AuthenticatorChangeRequest.objects.update(notification_day_13_sent=True)
    assert tasks.execute_pending_changes() == 0
    row.refresh_from_db()
    assert row.status == "failed" and _protected(user) and not notices.called
    record = AuthAuditLog.objects.get(user=user)
    assert record.event_type == "contact_change_rejected"
    assert record.metadata == {"contact": "totp", "reason": "account_inactive"}


def test_a_cancellation_does_not_overwrite_a_finished_request():
    from stapel_auth.otp.services import AuthenticatorChangeService

    user, row = _removal(age=timedelta(days=1))

    def finished_meanwhile():
        AuthenticatorChangeRequest.objects.filter(pk=row.pk).update(status="completed")
        return timezone.now()

    with patch("stapel_auth.otp.services.timezone") as clock:
        clock.now.side_effect = finished_meanwhile
        result = AuthenticatorChangeService().cancel_pending(user, "totp", str(row.pk))
    assert result["error"] == "not_found"
    row.refresh_from_db()
    assert row.status == "completed" and row.cancelled_at is None
