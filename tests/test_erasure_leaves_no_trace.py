"""After an account closure no table of this package names the person.

The scan reads every model of the package, so a table added later is covered.
"""
import datetime
import json
import uuid

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from stapel_auth.erasure import erase_subject
from stapel_auth.gdpr import AuthGDPRProvider
from stapel_auth.models import (
    AuthAuditLog, AuthenticatorChangeRequest, LoginAttempt, RefreshTokenTracker, UserMerge, UserSession,
)

pytestmark = pytest.mark.django_db

User = get_user_model()
EMAIL, PHONE, USERNAME = "Subject@example.com", "+13125550142", "subject-name"
EARLIER, EARLIER_PHONE = "earlier@example.com", "+13125550143"
#: The same phone as people type it at a password door.
TYPED = ("+1 (312) 555-0142", "13125550142", "001 312.555.0142", "+1\u00a0312\u2013555\u20130142")
IP, AGENT = "203.0.113.7", "SubjectAgent/1.0"
#: What makes a row that names the account by id a trace of the person.
DEVICE = (IP, AGENT)


def _package_models():
    return [
        model for config in apps.get_app_configs()
        if config.name in ("stapel_auth", "stapel_auth.oauth_server") for model in config.get_models()
    ]


def _traces(user_id, contacts):
    """``table: why`` of every row that still names the person."""
    found = []
    for model in _package_models():
        for row in model._base_manager.values():
            text = json.dumps(row, default=str).lower()
            if any(contact.lower() in text for contact in contacts):
                found.append(f"{model._meta.db_table}: contact")
            named = str(user_id) in text or uuid.UUID(str(user_id)).hex in text
            if named and any(value.lower() in text for value in DEVICE):
                found.append(f"{model._meta.db_table}: id with device")
    return found


@pytest.fixture
def subject():
    return User.objects.create_user(
        username=USERNAME, email=EMAIL, phone=PHONE, password="testpass123!",
        is_email_verified=True, is_phone_verified=True,
    )


def _attempt(identifier):
    return LoginAttempt.objects.create(
        identifier=identifier, attempt_type="success", ip_address=IP, user_agent=AGENT,
    )


def _leave_traces(user):
    now = timezone.now()
    expires = now + datetime.timedelta(days=7)
    session = UserSession.objects.create(
        user=user, jti=uuid.uuid4().hex, expires_at=expires, ip_address=IP, user_agent=AGENT,
    )
    RefreshTokenTracker.objects.create(
        user=user, token=uuid.uuid4().hex, expires_at=expires, ip_address=IP, device_info=AGENT,
    )
    device = {"ip_address": IP, "user_agent": AGENT}
    AuthAuditLog.objects.create(user=user, event_type="login_success", **device)
    AuthAuditLog.objects.create(session=session, event_type="logout", metadata={"user": str(user.pk)}, **device)
    def refused(*identifiers):
        for identifier in identifiers:
            AuthAuditLog.objects.create(event_type="login_failed", metadata={"identifier": identifier}, **device)

    refused(EARLIER, EARLIER_PHONE)
    _attempt(EARLIER)
    changed = [
        AuthenticatorChangeRequest.objects.create(
            user=user, change_type=kind, old_value=old, new_value=new, status="completed",
            completed_at=timezone.now(), **device,
        ) for kind, old, new in (("email", EARLIER, EMAIL), ("phone", EARLIER_PHONE, PHONE))
    ]
    refused(EMAIL.lower(), PHONE, USERNAME)
    for identifier in (str(user.pk), EMAIL, EMAIL.lower(), PHONE):
        _attempt(identifier)
    return changed


def test_sign_ins_recorded_by_account_id_are_erased(subject):
    _attempt(str(subject.pk))
    counts = erase_subject("account", str(subject.pk))
    assert not LoginAttempt.objects.exists()
    assert counts["login_attempts"] == 1


def test_sign_ins_of_a_guest_merged_into_the_account_are_erased(subject):
    guest = uuid.uuid4()
    UserMerge.objects.create(merged_id=guest, survivor_id=subject.pk)
    _attempt(str(guest))
    erase_subject("account", str(subject.pk))
    assert not LoginAttempt.objects.exists()


def test_the_scan_sees_what_it_looks_for(subject):
    _leave_traces(subject)
    tables = {trace.split(":")[0] for trace in _traces(subject.pk, (EMAIL, PHONE, EARLIER, EARLIER_PHONE))}
    assert tables == {
        "user_sessions", "refresh_token_tracker", "auth_audit_log", "login_attempts",
        "authenticator_change_requests",
    }


@override_settings(
    STAPEL_COMM={"OUTBOX_ENABLED": False, "ACTION_TRANSPORT": "inprocess"},
    STAPEL_GDPR={
        "DATA_OWNERS": ["auth"], "DATA_OWNERS_VERSION": "test-traces-1",
        "SUBJECT_TYPES": ["account"], "GRACE_PERIOD_DAYS": 0,
    },
)
def test_a_completed_closure_leaves_no_row_that_names_the_person(subject):
    from stapel_gdpr.models import AccountClosureRequest
    from stapel_gdpr.orchestrator import gdpr_orchestrator

    _leave_traces(subject)
    closure = gdpr_orchestrator.initiate_closure(subject.pk)
    gdpr_orchestrator.execute_deletion(closure)

    closure.refresh_from_db()
    assert closure.status == AccountClosureRequest.STATUS_DELETED
    assert _traces(subject.pk, (EMAIL, PHONE, EARLIER, EARLIER_PHONE)) == []
    # A refused sign-in under the username is not attributed: the name is free text.
    assert AuthAuditLog.objects.get(user=None).metadata["identifier"] == USERNAME


@pytest.mark.parametrize("typed", TYPED)
def test_a_phone_is_found_however_it_was_typed(subject, typed):
    _attempt(typed)
    AuthAuditLog.objects.create(event_type="login_failed", metadata={"identifier": typed}, ip_address=IP)
    counts = erase_subject("account", str(subject.pk))
    assert (counts["login_attempts"], counts["audit_log"]) == (1, 1)


@pytest.mark.parametrize("typed", [
    "user13125550142", "+131255501420", "+113125550142", "13125550143", "3125550142", "", 13125550143, None,
])
def test_what_is_not_the_phone_with_its_country_code_stays(subject, typed):
    AuthAuditLog.objects.create(event_type="login_failed", metadata={"identifier": typed}, ip_address=IP)
    assert erase_subject("account", str(subject.pk))["audit_log"] == 0


def _refused(login):
    from rest_framework.test import APIClient

    answer = APIClient(REMOTE_ADDR=IP, HTTP_USER_AGENT=AGENT).post(
        reverse("password_login"), {"login": login, "password": "wrong-Pass-1!"}, format="json",
    )
    assert answer.status_code == 401, answer.content


def test_refused_sign_ins_under_an_earlier_contact_are_erased(subject):
    for login in (EARLIER, EARLIER_PHONE, "+1 (312) 555-0143"):
        _refused(login)
    for kind, old, new in (("email", EARLIER, EMAIL), ("phone", EARLIER_PHONE, PHONE)):
        AuthenticatorChangeRequest.objects.create(
            user=subject, change_type=kind, old_value=old, new_value=new, status="completed",
            completed_at=timezone.now(), ip_address=IP, user_agent=AGENT,
        )
    # Since the change they may be somebody else's.
    for login in (EARLIER, EARLIER_PHONE):
        _refused(login)
    assert AuthAuditLog.objects.filter(user=None, event_type="login_failed").count() == 5
    assert erase_subject("account", str(subject.pk))["audit_log"] == 3
    assert AuthAuditLog.objects.count() == 2


def test_somebody_elses_username_is_not_the_phone(subject):
    User.objects.create_user(username="13125550142", email="other@example.com")
    for typed in ("13125550142", "+1 312 555 0142"):
        AuthAuditLog.objects.create(event_type="login_failed", metadata={"identifier": typed}, ip_address=IP)
    assert erase_subject("account", str(subject.pk))["audit_log"] == 1
    assert AuthAuditLog.objects.get().metadata["identifier"] == "13125550142"


def test_a_consent_page_left_open_is_erased(subject):
    pytest.importorskip("oauth2_provider")
    from stapel_auth.oauth_server.connections import erase_for_user
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    now = timezone.now()
    AuthorizationTransaction.objects.create(
        id_checksum="a" * 64, user=subject, session_binding="b" * 64, client_id="c",
        request={}, created=now, expires=now,
    )
    erase_for_user(subject.pk)
    assert not AuthorizationTransaction.objects.exists()


def test_the_rows_of_another_account_stay(subject):
    other = User.objects.create_user(username="other", email="other@example.com", is_email_verified=True)
    _attempt(str(other.pk))
    _attempt("other@example.com")
    # The earlier address belongs to somebody else since the change.
    _leave_traces(subject)
    kept = _attempt(EARLIER)
    LoginAttempt.objects.filter(pk=kept.pk).update(created_at=timezone.now() + datetime.timedelta(hours=1))
    AuthAuditLog.objects.create(user=other, event_type="account_locked", metadata={"identifier": EMAIL})

    erase_subject("account", str(subject.pk))

    assert set(LoginAttempt.objects.values_list("identifier", flat=True)) == {
        str(other.pk), "other@example.com", EARLIER,
    }
    assert AuthAuditLog.objects.get(user__isnull=False).user_id == other.pk
    assert AuthAuditLog.objects.get(user=None).metadata["identifier"] == USERNAME


def test_the_export_lists_the_attempts_the_erasure_removes(subject):
    _leave_traces(subject)
    listed = AuthGDPRProvider().export(subject.pk)["login_attempts"]
    assert len(listed) == erase_subject("account", subject.pk)["login_attempts"] == 5
