"""Two callers deciding who holds one contact, on a real PostgreSQL.

SQLite has one writer, so the lock of ``accounts.contact_transaction`` shows
only here. Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency``
job runs it).
"""
import os
import threading
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.db import connection, connections
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from stapel_auth.models import AuthenticatorChangeRequest

User = get_user_model()

PHONE = "+13125550100"
AUTH = {
    "AUTH_DELAYED_CONTACT_CHANGE": True,
    "AUTH_PHONE_LOGIN": True,
    "AUTH_PHONE_REGISTRATION": True,
    "AUTH_PASSWORD_REGISTRATION": True,
}

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)


@pytest.mark.skipif(
    not os.environ.get("STAPEL_TEST_DATABASE_URL"), reason="only where a server is promised"
)
def test_the_database_url_was_honoured():
    assert connection.vendor == "postgresql"


def _together(*calls):
    barrier, results = threading.Barrier(len(calls)), [None] * len(calls)

    def run(i, call):
        try:
            barrier.wait(timeout=10)
            results[i] = call()
        except Exception as exc:  # noqa: BLE001 - asserted by the caller
            results[i] = exc
        finally:
            connections.close_all()

    threads = [threading.Thread(target=run, args=(i, c)) for i, c in enumerate(calls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    return results


def _verify():
    return APIClient().post(reverse("phone_verify"), {"phone": PHONE, "code": "123456"}).status_code


def _register():
    return APIClient().post(
        reverse("password_register"),
        {"phone": PHONE, "username": "typed", "password": "Owner-pass-123!"},
    ).status_code


@requires_postgres
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("round_", range(10))
def test_two_sign_ins_with_one_new_phone_make_one_account(round_):
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH), patch(
        "stapel_auth.otp.services.PhoneVerificationService.verify_code", return_value={"success": True}
    ):
        assert _together(_verify, _verify) == [200, 200]
    assert User.objects.filter(phone=PHONE).count() == 1


@requires_postgres
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("round_", range(10))
def test_a_registration_and_a_sign_in_leave_one_holder(round_):
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH), patch(
        "stapel_auth.otp.services.PhoneVerificationService.verify_code", return_value={"success": True}
    ):
        verified, registered = _together(_verify, _register)
    assert verified == 200 and registered in (200, 409)
    [holder] = User.objects.filter(phone=PHONE)
    assert holder.is_phone_verified


@requires_postgres
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("round_", range(10))
def test_a_due_change_and_a_sign_in_leave_one_holder(round_):
    from stapel_auth.tasks import execute_pending_changes

    owner = User.objects.create_user(username="owner", phone="+13125550199", is_phone_verified=True)
    now = timezone.now()
    row = AuthenticatorChangeRequest.objects.create(
        user=owner, change_type="phone", old_value=owner.phone, new_value=PHONE,
        new_value_proved_at=now, scheduled_at=now - timedelta(minutes=1), notification_day_13_sent=True,
    )
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH), patch(
        "stapel_auth.otp.services.PhoneVerificationService.verify_code", return_value={"success": True}
    ), patch("stapel_auth.tasks.request_notification"):
        verified, applied = _together(_verify, execute_pending_changes)
    row.refresh_from_db()
    assert verified == 200
    assert User.objects.filter(phone=PHONE).count() == 1
    assert (applied, row.status) in ((1, "completed"), (0, "failed"))
