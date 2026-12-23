"""The local copy of an account: its shape, its status, its erasure.

Shared by the event handler (:mod:`stapel_auth.projection.handlers`) and the
``reconcile_user_activation`` command, so both leave a copy in the same state.
Nothing here writes identity onto a row.
"""
import logging
import re

logger = logging.getLogger(__name__)

#: ``stapel_core.gdpr.identity.anonymize_identity`` writes exactly this name.
#: Matched whole: a person may have picked a name that starts with "deleted-".
_ERASED_USERNAME = re.compile(r"deleted-[0-9a-f]{32}")


def holds_copies() -> bool:
    """Are this service's users copies of the issuer's, or the originals?

    ``JWT_CREATE_USERS_FROM_TOKEN`` answers where it is declared: a service
    that makes users from tokens holds copies. Where it is not, the installed
    apps do: with ``stapel_auth`` the users are the originals. The event
    handler and the ``reconcile_user_activation`` command both ask here.
    """
    from django.apps import apps
    from django.conf import settings

    if hasattr(settings, "JWT_CREATE_USERS_FROM_TOKEN"):
        return bool(settings.JWT_CREATE_USERS_FROM_TOKEN)
    return not apps.is_installed("stapel_auth")


def _markers(username, email) -> tuple[bool, bool]:
    from stapel_core.gdpr.identity import TOMBSTONE_EMAIL_SUFFIX

    return (
        _ERASED_USERNAME.fullmatch(str(username or "")) is not None,
        str(email or "").endswith(TOMBSTONE_EMAIL_SUFFIX),
    )


def is_erased(row) -> bool:
    """Is *row* in erased shape? Either marker is enough: the answer only
    ever withholds a write."""
    return any(_markers(getattr(row, "username", ""), getattr(row, "email", "")))


def erased_clean(row) -> bool:
    """Erased shape with nothing personal and no privilege left on it. A row
    can have the name and still carry the rest: core's field sync never writes
    ``username``, so it can refill the other columns of an erased row."""
    from stapel_core.gdpr.identity import IDENTITY_FIELDS

    left = {*IDENTITY_FIELDS, "is_active", "is_staff", "is_superuser", "staff_roles"} - {"username", "email"}
    return (
        all(_markers(getattr(row, "username", ""), getattr(row, "email", "")))
        and not any(getattr(row, name, None) for name in left)
    )


def is_erased_payload(payload: dict) -> bool:
    """Does *payload* describe an erased account? Both markers are needed:
    the answer anonymises a copy, which cannot be undone."""
    return all(_markers(payload.get("username"), payload.get("email")))


def ended_at_issuer(user_id) -> bool:
    """Has the issuer published that *user_id* is deactivated or deleted?

    Raises when the revocation store cannot be read (unless the deployment
    set ``STAPEL_BLACKLIST_FAIL_OPEN``): core's readers answer "yes" then,
    which is right for a token and would drop an event.
    """
    from stapel_core.core.revocation_store import revocation_cache
    from stapel_core.django.jwt.deactivation import DEACTIVATION_PREFIX, is_user_deactivated
    from stapel_core.django.jwt.tombstone import TOMBSTONE_PREFIX, is_user_tombstoned

    if not (is_user_tombstoned(user_id) or is_user_deactivated(user_id)):
        return False
    store = revocation_cache()
    return any(bool(store.get(f"{prefix}{user_id}")) for prefix in (TOMBSTONE_PREFIX, DEACTIVATION_PREFIX))


def set_active(copy, active: bool) -> bool:
    """Write the issuer's status onto *copy*. True when it changed."""
    if bool(copy.is_active) == active:
        return False
    copy.is_active = active
    copy.save(update_fields=["is_active"])
    logger.info("user copy %s: is_active=%s, as the issuer states", copy.pk, active)
    return True


def set_guest_flag(copy, is_anonymous: bool, auth_type: str) -> None:
    """Write whether the account is a guest, and how it signs in."""
    copy.is_anonymous, copy.auth_type = is_anonymous, auth_type
    copy.save(update_fields=["is_anonymous", "auth_type"])


def drop_privileges(copy, payload: dict) -> None:
    """Take away what *payload* says the account no longer has; grant nothing."""
    changed = []
    for flag in ("is_staff", "is_superuser"):
        if payload.get(flag) is False and getattr(copy, flag, False):
            setattr(copy, flag, False)
            changed.append(flag)
    if "staff_roles" in payload and getattr(copy, "staff_roles", None):
        held = list(copy.staff_roles)
        kept = [role for role in held if role in (payload["staff_roles"] or [])]
        if kept != held:
            copy.staff_roles = kept
            changed.append("staff_roles")
    if changed:
        copy.save(update_fields=changed)


def erase(copy) -> None:
    """Anonymise *copy* the way an erasure request does."""
    from stapel_core.gdpr.identity import anonymize_identity

    anonymize_identity(copy)
    logger.info("user copy %s anonymised: the account is erased at the issuer", copy.pk)


__all__ = [
    "drop_privileges", "ended_at_issuer", "erase", "erased_clean", "holds_copies", "is_erased", "is_erased_payload",
    "set_active", "set_guest_flag",
]
