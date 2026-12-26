"""
Background tasks: authenticator change flows and the login alert.

Celery is optional (the ``celery`` extra). With it, every function below is a
``shared_task`` under its usual dotted name; without it they stay plain
callables a host can run from any scheduler, and the login alert is evaluated
in the request (``LoginNotificationService.check_and_notify``;
``stapel_auth.W014`` says so at ``manage.py check``).
"""

import logging
from django.db import transaction
from django.utils import timezone
from datetime import timedelta

from stapel_core.notifications import request_notification

logger = logging.getLogger(__name__)

try:
    from celery import shared_task as _shared_task
except ImportError:  # the celery extra is not installed
    _shared_task = None

#: Whether the functions below are celery tasks in this process.
CELERY_AVAILABLE = _shared_task is not None


def _task(fn):
    """``shared_task`` when celery is installed (same default name), else *fn*."""
    return _shared_task(fn) if _shared_task is not None else fn

# =============================================================================
# Beat schedule (MODULE.md "Celery beat schedule") — a HOST APP concern, not
# auto-wired by this module (installing this app does not touch a host's
# celery.py). Without a beat entry, `send_change_notifications`,
# `execute_pending_changes` and `cleanup_expired_requests` below never run on
# their own: a delayed (14-day) authenticator change is created, its day-1/7/13
# notifications never fire, and it never actually applies at `scheduled_at` —
# the request just sits `PENDING` until a schedule is wired, which then closes
# it or warns first; it is never applied without its warnings. A host merges this dict into its own
# `CELERY_BEAT_SCHEDULE` (see MODULE.md for the exact merge snippet); this
# constant is the single source of truth for the task names + intervals so the
# three tasks stay discoverable from the code that defines them, not only from
# prose.
BEAT_SCHEDULE = {
    "stapel-auth-send-change-notifications": {
        "task": "stapel_auth.tasks.send_change_notifications",
        # Hourly: cheap (a `PENDING`-status filter + a per-day-threshold flag
        # check), and keeps the day-1/7/13 notifications from lagging a
        # full day behind the actual threshold.
        "schedule": timedelta(hours=1),
    },
    "stapel-auth-execute-pending-changes": {
        "task": "stapel_auth.tasks.execute_pending_changes",
        # Every 5 minutes: this is what actually flips the user's email/phone
        # at `scheduled_at` — a coarser interval would mean the change sits
        # applied-but-not-yet-executed for up to a full schedule tick.
        "schedule": timedelta(minutes=5),
    },
    "stapel-auth-sweep-expired-sessions": {
        "task": "stapel_auth.tasks.sweep_expired_sessions",
        # Every 10 minutes: bounds how long a session's per-session state
        # elsewhere (push device rows) outlives its expiry.
        "schedule": timedelta(minutes=10),
    },
    "stapel-auth-cleanup-expired-requests": {
        "task": "stapel_auth.tasks.cleanup_expired_requests",
        # Daily: marks >30-day-old abandoned requests EXPIRED. Nothing
        # time-sensitive depends on it running sooner.
        "schedule": timedelta(hours=24),
    },
}

#: The entries every deployment with a sign-in door needs (stapel_auth.W019).
#: The other two serve the delayed authenticator changes only.
REQUIRED_BEAT_ENTRIES = (
    "stapel-auth-cleanup-expired-requests",
    "stapel-auth-sweep-expired-sessions",
)


def _contact_kwargs(change_type: str, value: str) -> dict:
    """Build email/phone kwargs for request_notification based on change_type."""
    return {
        "email": value if change_type == "email" else None,
        "phone": value if change_type == "phone" else None,
    }


def _notify_kwargs_for_request(req) -> dict:
    """Resolve the email/phone kwargs to notify for a change request.

    Phone/email changes notify the OLD (pre-change) contact — the address
    the account is being taken away from — via ``req.old_value``. TOTP
    changes have no such address (see AuthenticatorChangeRequest
    docstring): they notify the user's CURRENT verified email (falling
    back to verified phone), since that channel is unaffected by a TOTP
    change and is exactly what ``initiate_delayed_totp`` required to
    exist before it would create the request.
    """
    if req.change_type in ("email", "phone"):
        return _contact_kwargs(req.change_type, req.old_value)

    user = req.user
    if user.email and getattr(user, "is_email_verified", False):
        return {"email": user.email, "phone": None}
    if user.phone and getattr(user, "is_phone_verified", False):
        return {"email": None, "phone": user.phone}
    return {"email": None, "phone": None}


def _masked_new_value_for_request(req) -> str:
    """Display-safe 'new value' for a change request (see get_pending_status)."""
    if req.change_type == "totp":
        return "authenticator app"
    from .utils import mask_value

    return mask_value(req.new_value, req.change_type)


def overdue_cutoff(now):
    """A delayed change scheduled before this is never applied any more
    (``DELAYED_CHANGE_MAX_OVERDUE_DAYS``)."""
    from .conf import auth_settings

    return now - timedelta(days=int(auth_settings.DELAYED_CHANGE_MAX_OVERDUE_DAYS))


def _applicable(now):
    """The pending delayed changes that may be applied, as a query filter.

    None that is overdue by more than the limit, also when closing it failed.
    Otherwise TOTP removals always, phone/e-mail changes only while
    ``AUTH_DELAYED_CONTACT_CHANGE`` is on and only with a proved new value.
    """
    from django.db.models import Q

    from .conf import auth_settings

    allowed = Q(change_type="totp")
    if auth_settings.AUTH_DELAYED_CONTACT_CHANGE:
        allowed |= Q(change_type__in=("phone", "email"), new_value_proved_at__isnull=False)
    return allowed & Q(scheduled_at__gte=overdue_cutoff(now))


#: A change is applied no sooner than this after its last notice.
NOTICE_LEAD = timedelta(hours=24)


def _after_notice(req, now):
    """When *req* may be applied once a notice about it goes out now: its own
    date, or ``NOTICE_LEAD`` from now when that is later."""
    return max(req.scheduled_at, now + NOTICE_LEAD)


def _reject_inapplicable(now) -> int:
    """Close the delayed changes that must not be applied any more.

    First the phone/e-mail ones without a proved new value, then every one
    overdue by more than ``DELAYED_CHANGE_MAX_OVERDUE_DAYS``, TOTP removals
    included. Each of the three tasks starts with it, so it does not matter
    which of them runs first. It holds whether ``AUTH_DELAYED_CONTACT_CHANGE``
    is on or off: with it off, a proved request waits (it can be cancelled)
    until this limit closes it.
    """
    from .models import AuthenticatorChangeRequest, AuthenticatorChangeStatus
    from .otp.services import AuthenticatorChangeService

    pending = AuthenticatorChangeRequest.objects.filter(
        status=AuthenticatorChangeStatus.PENDING,
        scheduled_at__isnull=False,
    )
    rejected = 0
    for reason, rows in (
        ("unproven", pending.filter(change_type__in=("phone", "email"), new_value_proved_at__isnull=True)),
        ("overdue", pending.filter(scheduled_at__lt=overdue_cutoff(now))),
    ):
        for req_id in list(rows.values_list("id", flat=True)):
            try:
                rejected += AuthenticatorChangeService.reject_pending(
                    req_id, AuthenticatorChangeStatus.EXPIRED, reason
                )
            except Exception:
                logger.exception("Failed to reject change request %s", req_id)
    if rejected:
        logger.info("Rejected %d change requests that must not be applied", rejected)
    return rejected


@_task
def send_change_notifications():
    """Send notifications for pending delayed authenticator changes (day 1/7/13).

    Only for changes that can still be applied: a notice about one that never
    will be would announce a change that is not coming. A notice that goes out
    late moves the date of the change (:func:`_after_notice`), so the person
    always has a day to cancel. One with no address to go to is not sent and
    does not count as sent.
    """
    from .models import AuthenticatorChangeRequest, AuthenticatorChangeStatus

    now = timezone.now()
    # First, or a late notice would give a long overdue change a new date.
    _reject_inapplicable(now)
    pending = AuthenticatorChangeRequest.objects.filter(
        _applicable(now),
        status=AuthenticatorChangeStatus.PENDING,
        scheduled_at__isnull=False,
    )

    sent_count = 0
    for req in pending:
        if not any(_notify_kwargs_for_request(req).values()):
            logger.warning("Change request %s has no verified contact to warn", req.id)
            continue
        days_since = (now - req.created_at).days

        if days_since >= 1 and not req.notification_day_1_sent:
            scheduled_at = _after_notice(req, now)
            try:
                queued = request_notification(
                    notification_type="auth_change_requested",
                    user_id=str(req.user_id),
                    variables={
                        "change_type": req.change_type,
                        "masked_new_value": _masked_new_value_for_request(req),
                        "scheduled_date": scheduled_at.strftime("%Y-%m-%d %H:%M UTC"),
                    },
                    source_service="auth",
                    dedup_key=f"auth_change:{req.id}:day_1",
                    **_notify_kwargs_for_request(req),
                )
                if queued is False:
                    raise RuntimeError("the notification was not queued")
                req.notification_day_1_sent = True
                req.scheduled_at = scheduled_at
                req.save(update_fields=['notification_day_1_sent', 'scheduled_at'])
                sent_count += 1
            except Exception:
                logger.exception("Failed to send day-1 notification for request %s", req.id)

        if days_since >= 7 and not req.notification_day_7_sent:
            scheduled_at = _after_notice(req, now)
            try:
                queued = request_notification(
                    notification_type="auth_change_reminder",
                    user_id=str(req.user_id),
                    variables={
                        "change_type": req.change_type,
                        "masked_new_value": _masked_new_value_for_request(req),
                        "days_remaining": str(max(round((scheduled_at - now) / timedelta(days=1)), 1)),
                    },
                    source_service="auth",
                    dedup_key=f"auth_change:{req.id}:day_7",
                    **_notify_kwargs_for_request(req),
                )
                if queued is False:
                    raise RuntimeError("the notification was not queued")
                req.notification_day_7_sent = True
                req.scheduled_at = scheduled_at
                req.save(update_fields=['notification_day_7_sent', 'scheduled_at'])
                sent_count += 1
            except Exception:
                logger.exception("Failed to send day-7 notification for request %s", req.id)

        if days_since >= 13 and not req.notification_day_13_sent:
            scheduled_at = _after_notice(req, now)
            try:
                queued = request_notification(
                    notification_type="auth_change_urgent",
                    user_id=str(req.user_id),
                    variables={
                        "change_type": req.change_type,
                        "scheduled_date": scheduled_at.strftime("%Y-%m-%d"),
                    },
                    source_service="auth",
                    dedup_key=f"auth_change:{req.id}:day_13",
                    **_notify_kwargs_for_request(req),
                )
                if queued is False:
                    raise RuntimeError("the notification was not queued")
                req.notification_day_13_sent = True
                req.scheduled_at = scheduled_at
                req.save(update_fields=['notification_day_13_sent', 'scheduled_at'])
                sent_count += 1
            except Exception:
                logger.exception("Failed to send day-13 notification for request %s", req.id)

    logger.info(f"Sent {sent_count} change notifications")
    return sent_count


@_task
def execute_pending_changes():
    """Execute authenticator changes that have reached their scheduled time.

    Order matters: phone/e-mail requests without a proved new value and long
    overdue requests of any kind are rejected first (``_reject_inapplicable``).
    A change is applied only when its last warning (day 13) was sent: when
    ``send_change_notifications`` was not running, the change waits for it and
    then for ``NOTICE_LEAD`` more. One of an account that is inactive by then
    is not applied: the request becomes ``failed``, with an audit row
    (``contact_change_rejected``) and no notification.
    """
    from .accounts import contact_transaction
    from .models import AuthenticatorChangeRequest, AuthenticatorChangeStatus
    from .otp.services import AuthenticatorChangeService
    from .sessions.services import AuditService, lock_user

    now = timezone.now()
    _reject_inapplicable(now)
    due = list(
        AuthenticatorChangeRequest.objects.filter(
            _applicable(now),
            notification_day_13_sent=True,
            status=AuthenticatorChangeStatus.PENDING,
            scheduled_at__lte=now,
            scheduled_at__isnull=False,
        ).values_list('id', 'user_id', 'change_type', 'new_value')
    )

    executed = 0
    for req_id, user_id, change_type, new_value in due:
        try:
            # The value's lock, the user's, then the row: the order of every
            # path (MODULE.md, "Lock order").
            contacts = [] if change_type == "totp" else [(change_type, new_value)]
            with transaction.atomic(), contact_transaction(*contacts):
                lock_user(user_id)
                req = AuthenticatorChangeRequest.objects.select_for_update().get(
                    id=req_id,
                    status=AuthenticatorChangeStatus.PENDING,
                    scheduled_at__lte=now,  # a late notice may have moved it
                )
                user = req.user
                inactive = False

                if not user.is_active:
                    # Nothing changes an inactive account; the request ends
                    # here instead of waiting for it to come back.
                    AuditService.log(
                        "contact_change_rejected", user=user,
                        contact=req.change_type, reason="account_inactive",
                    )
                    inactive = True
                    applied = False
                elif req.change_type == "totp":
                    # No "new value" to apply — TOTP delayed mode is a
                    # scheduled disable (see initiate_delayed_totp); the
                    # user re-enrolls afterward via the normal instant
                    # setup/confirm_setup pair. force_disable also writes
                    # the user.mfa_disabled outbox transition (org-program
                    # §C3) inside this same transaction when the account
                    # loses its last strong factor.
                    from .mfa.services import TOTPService

                    TOTPService.force_disable(user)
                    applied = True
                else:
                    applied = AuthenticatorChangeService.apply_if_available(
                        user, req.change_type, req.new_value
                    )
                if applied:
                    AuthenticatorChangeService._invalidate_all_tokens(user)

                    req.status = AuthenticatorChangeStatus.COMPLETED
                    req.completed_at = now
                else:
                    req.status = AuthenticatorChangeStatus.FAILED
                req.save(update_fields=['status', 'completed_at'])

            if not applied:
                if not inactive:
                    AuthenticatorChangeService.notify_not_applied(req, "not_available")
                continue

            # Notify. Phone/email changes notify BOTH the old and new
            # contact (the address gained the account, and the address
            # that lost it); TOTP has no "new contact" — a single
            # notification to the verified contact suffices.
            if req.change_type == "totp":
                try:
                    request_notification(
                        notification_type="auth_change_completed",
                        user_id=str(req.user_id),
                        variables={"change_type": req.change_type},
                        source_service="auth",
                        dedup_key=f"auth_change:{req.id}:completed",
                        **_notify_kwargs_for_request(req),
                    )
                except Exception:
                    logger.exception("Failed to send auth_change_completed notification for request %s", req.id)
            else:
                for side, target_value in ("new", req.new_value), ("old", req.old_value):
                    try:
                        request_notification(
                            notification_type="auth_change_completed",
                            user_id=str(req.user_id),
                            variables={"change_type": req.change_type},
                            source_service="auth",
                            dedup_key=f"auth_change:{req.id}:completed:{side}",
                            **_contact_kwargs(req.change_type, target_value),
                        )
                    except Exception:
                        logger.exception("Failed to send auth_change_completed notification for request %s", req.id)

            executed += 1
        except AuthenticatorChangeRequest.DoesNotExist:
            # Already processed by another worker
            continue
        except Exception as e:
            logger.error(f"Failed to execute change request {req_id}: {e}")

    logger.info(f"Executed {executed} pending changes")
    return executed


@_task
def cleanup_expired_requests():
    """Mark old pending requests (>30 days) as expired, and delete the released
    sign-in names past ``RELEASED_LOGIN_RETENTION_DAYS``.

    Delayed changes past their limit are closed first, with their notice, as in
    the other two tasks. Returns how many requests ended here.
    """
    from .accounts import released_logins_in_force
    from .models import AuthenticatorChangeRequest, AuthenticatorChangeStatus, ReleasedLogin

    ReleasedLogin.objects.exclude(pk__in=released_logins_in_force().values("pk")).delete()

    now = timezone.now()
    rejected = _reject_inapplicable(now)
    cutoff = now - timedelta(days=30)
    expired = rejected + AuthenticatorChangeRequest.objects.filter(
        status=AuthenticatorChangeStatus.PENDING,
        created_at__lt=cutoff,
    ).update(status=AuthenticatorChangeStatus.EXPIRED)

    logger.info(f"Marked {expired} requests as expired")
    return expired


@_task
def sweep_expired_sessions(limit: int = 500):
    """Announce sessions that expired unrevoked (``user.session_expired``).

    One bounded batch per run (``SessionService.announce_expired``); safe to
    run concurrently and to re-run.
    """
    from .sessions.services import SessionService

    announced = SessionService.announce_expired(limit=limit)
    if announced:
        logger.info("Announced %d expired session(s)", announced)
    return announced


# =============================================================================
# Login notification tasks
# =============================================================================

@_task
def evaluate_login_notification(user_id: str, session_id: str, frontend_url: str = ""):
    """Check if login is from new/suspicious device and send appropriate email.

    ``frontend_url`` is the base of the host the login actually happened on,
    resolved by the view (``LoginNotificationService.check_and_notify``) and
    carried here as an argument. Empty means the caller had no request, and
    the primary site (``FRONTEND_URL``) is then the only honest answer.
    """
    from django.contrib.auth import get_user_model
    from .models import UserSession, AuthEventType
    from .sessions.services import LoginNotificationService, AuditService

    User = get_user_model()
    try:
        user = User.objects.get(id=user_id)
        session = UserSession.objects.get(id=session_id)
    except Exception:
        logger.warning('evaluate_login_notification: missing user or session %s/%s', user_id, session_id)
        return

    is_new = LoginNotificationService.is_new_device(user, session)
    is_suspicious = LoginNotificationService.is_suspicious_ip(user, session)

    if is_suspicious:
        session.is_suspicious = True
        session.save(update_fields=['is_suspicious'])
        AuditService.log(AuthEventType.SUSPICIOUS_LOGIN, user=user, session=session)

    if is_new or is_suspicious:
        _send_login_alert_email(user, session, is_suspicious, frontend_url=frontend_url)


def _send_login_alert_email(user, session, is_suspicious: bool, frontend_url: str = ""):
    from stapel_core.notifications import request_notification
    from django.core.signing import TimestampSigner

    from .conf import auth_settings

    # LOGIN_NOTIFICATION_ENABLED existed (default False) in DEFAULTS, in
    # MODULE.md, in downstream settings.py -- but nothing read it, so emails
    # went out unconditionally, contradicting the documented "off" default.
    #
    # This suppresses ONLY the email. The evaluation above (the
    # `session.is_suspicious` flag + the SUSPICIOUS_LOGIN audit entry) stays
    # unconditional: it's a security log, not a mailing preference. "My
    # sessions" still shows the flag with emails switched off.
    if not auth_settings.LOGIN_NOTIFICATION_ENABLED:
        logger.debug(
            'login alert suppressed for user %s: LOGIN_NOTIFICATION_ENABLED is off',
            user.id,
        )
        return

    # A worker has no Host header. The host the login happened on rides in as
    # an argument (see the task's docstring); with none, FRONTEND_URL — the
    # primary site — is the deployment's default face, by design.
    frontend_url = frontend_url or auth_settings.FRONTEND_URL or ''
    secure_url = f'{frontend_url}/security/sessions'

    notification_type = 'suspicious_login' if is_suspicious else 'new_device_login'
    extra = {}
    if is_suspicious:
        signer = TimestampSigner()
        token = signer.sign(f'{session.user_id}:{session.id}')
        backend_url = auth_settings.BACKEND_URL or frontend_url
        extra['revoke_url'] = f'{backend_url}/auth/api/v1/security/revoke-suspicious/?token={token}'

    if user.email:
        try:
            request_notification(
                notification_type=notification_type,
                user_id=str(user.id),
                email=user.email,
                variables={
                    'device_name': session.device_name or 'Unknown device',
                    'ip_address': session.ip_address or '',
                    'secure_url': secure_url,
                    **extra,
                },
                source_service='auth',
                dedup_key=f'login_alert:{session.id}',
            )
        except Exception:
            logger.exception('Failed to send login notification for user %s', user.id)
