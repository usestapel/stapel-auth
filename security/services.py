"""Service classes for security operations: SecurityService and LockoutService."""
from __future__ import annotations

from dataclasses import dataclass
from django.utils import timezone
from datetime import timedelta
import logging
import warnings

logger = logging.getLogger(__name__)


class SecurityService:
    """
    Service for security-related operations
    """

    @staticmethod
    def check_login_attempts(identifier, time_window=timedelta(minutes=15), max_attempts=5):
        """Check if login attempts exceed threshold"""
        from stapel_auth.models import LoginAttempt

        cutoff_time = timezone.now() - time_window

        attempts = LoginAttempt.objects.filter(
            identifier=identifier,
            created_at__gte=cutoff_time,
            attempt_type='failed'
        ).count()

        return attempts >= max_attempts

    @staticmethod
    def cleanup_expired_anonymous_users():
        """Clean up expired anonymous users"""
        from django.contrib.auth import get_user_model
        from stapel_auth.conf import auth_settings

        User = get_user_model()

        lifetime = timedelta(days=auth_settings.ANONYMOUS_USER_LIFETIME_DAYS)
        expired_users = User.objects.filter(
            is_anonymous=True,
            anonymous_created_at__lt=timezone.now() - lifetime
        )

        count = expired_users.count()
        expired_users.delete()

        logger.info(f"Cleaned up {count} expired anonymous users")
        return count


# =============================================================================
# LockoutService  (Redis-based, no schema changes needed)
# =============================================================================

def _normalize(name: str, value):
    if name == 'WINDOW':
        return int(value)
    return tuple(sorted((int(n), int(s)) for n, s in (value or ())))


@dataclass(frozen=True)
class FailureOutcome:
    """What one recorded failure did to the cross-code lockout.

    ``lockout_seconds`` is set when this failure locked the identifier.
    ``attempts_before_lock`` is how many further failures until the next lock
    (the last of them locks), or ``None`` when lockout is disabled.
    """

    lockout_seconds: int | None
    attempts_before_lock: int | None


class LockoutService:
    """Failure counter with tiered locks, one counter per identifier string;
    an e-mail address counts under ``accounts.fold_address`` of it.

    Tiers and the counting window are ``STAPEL_AUTH['LOCKOUT_THRESHOLDS']``
    and ``['LOCKOUT_WINDOW']``, read on every call. Empty thresholds disable
    the lockout: nothing is counted and nothing is locked.

    The ``THRESHOLDS`` / ``WINDOW`` class attributes are gone. A host that
    still assigns one to a value other than the old default has it honoured,
    with a ``DeprecationWarning``, until the attributes are dropped for good.
    """

    @classmethod
    def _deprecated_attr(cls, name: str, setting: str):
        from stapel_auth.conf import DEFAULTS

        value = getattr(cls, name, None)
        if value is None or _normalize(name, value) == _normalize(name, DEFAULTS[setting]):
            return None
        warnings.warn(
            f"LockoutService.{name} is deprecated; set STAPEL_AUTH['{setting}'] "
            "instead.",
            DeprecationWarning,
            stacklevel=3,
        )
        return value

    @classmethod
    def thresholds(cls) -> tuple[tuple[int, int], ...]:
        """``(failures, lock_seconds)`` tiers, ascending by failures."""
        from stapel_auth.conf import auth_settings

        tiers = cls._deprecated_attr('THRESHOLDS', 'LOCKOUT_THRESHOLDS')
        if tiers is None:
            tiers = auth_settings.LOCKOUT_THRESHOLDS
        return _normalize('THRESHOLDS', tiers)

    @classmethod
    def window(cls) -> int:
        """Seconds a failure counter lives, from the first failure it counts."""
        from stapel_auth.conf import auth_settings

        window = cls._deprecated_attr('WINDOW', 'LOCKOUT_WINDOW')
        if window is None:
            window = auth_settings.LOCKOUT_WINDOW
        return int(window)

    @staticmethod
    def _keys(identifier: str):
        if '@' in identifier:
            # Every spelling of a mailbox is one counter, as it is one lookup.
            from stapel_auth.accounts import fold_address

            identifier = fold_address(identifier)
        safe = identifier.replace(':', '_')
        return f'lockout_attempts:{safe}', f'lockout_lock:{safe}'

    @classmethod
    def record_failure(cls, identifier: str) -> int:
        """Increment failure counter. Returns current count (0 when disabled).

        Atomic (counters.bump): parallel wrong guesses each get their own
        number, so a burst cannot all read the count below the first tier.
        """
        if not cls.thresholds():
            return 0
        from stapel_auth.counters import bump
        attempts_key, _ = cls._keys(identifier)
        return bump(attempts_key, cls.window())

    @classmethod
    def attempts_before_lock(cls, count: int) -> int | None:
        """Further failures, after *count*, until the next tier locks.

        ``None`` when lockout is disabled. From the first tier on, every
        failure locks again (``apply_lockout`` locks whenever the count is at
        or past a tier), so the answer there is 1.
        """
        tiers = cls.thresholds()
        if not tiers:
            return None
        first = tiers[0][0]
        if count >= first:
            return 1
        return first - count

    @classmethod
    def register_failure(cls, identifier: str, user=None, request=None) -> FailureOutcome:
        """Count one failure and lock when it crosses a tier."""
        count = cls.record_failure(identifier)
        duration = cls.apply_lockout(identifier, count, user=user, request=request)
        return FailureOutcome(
            lockout_seconds=duration or None,
            attempts_before_lock=cls.attempts_before_lock(count),
        )

    @staticmethod
    def clamp_remaining(attempts_remaining: int | None, outcome: FailureOutcome) -> int | None:
        """The attempts a caller may be told it has left.

        The smaller of the code's own budget and the failures left before the
        next lockout tier, so the number never promises guesses the lockout
        will not allow.
        """
        if attempts_remaining is None or outcome.attempts_before_lock is None:
            return attempts_remaining
        return min(attempts_remaining, outcome.attempts_before_lock)

    @classmethod
    def apply_lockout(cls, identifier: str, count: int, user=None, request=None):
        """Lock the identifier if count crosses a threshold. Logs audit event."""
        from django.core.cache import cache
        from stapel_auth.sessions.services import AuditService
        _, lock_key = cls._keys(identifier)
        for threshold, duration in reversed(cls.thresholds()):
            if count >= threshold:
                cache.set(lock_key, {'count': count}, duration)
                AuditService.log(
                    'account_locked', user=user, request=request,
                    identifier=identifier, duration_seconds=duration, attempt_count=count,
                )
                return duration
        return None

    @classmethod
    def check(cls, identifier: str):
        """Returns (is_locked, retry_after_seconds).

        Raises 503 when the store cannot answer. This gate stands in front of
        every credential check on the login path, and an unanswerable gate has
        no verdict to give: admitting would hand an attacker an unlimited
        guessing budget by taking the cache down, and answering "locked" would
        accuse a user of something nothing checked. Both are lies; the honest
        answer is that we could not ask.
        """
        from django.core.cache import cache

        from stapel_core.django.api.errors import StapelServiceError

        from stapel_auth.errors import ERR_503_VERIFICATION_UNAVAILABLE

        if not cls.thresholds():
            return False, 0
        _, lock_key = cls._keys(identifier)
        try:
            val = cache.get(lock_key)
            if val is None:
                return False, 0
            ttl = cache.ttl(lock_key) if hasattr(cache, 'ttl') else 0
        except Exception as exc:  # noqa: BLE001 — any backend error is an outage
            logger.error(f"Lockout store unavailable: {exc}")
            raise StapelServiceError(503, ERR_503_VERIFICATION_UNAVAILABLE) from exc
        return True, max(ttl, 1)

    @classmethod
    def clear(cls, identifier: str):
        from django.core.cache import cache
        attempts_key, lock_key = cls._keys(identifier)
        cache.delete(attempts_key)
        cache.delete(lock_key)
