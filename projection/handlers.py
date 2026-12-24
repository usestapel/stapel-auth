"""Apply the owner's user facts to this service's shadow ``users`` row.

Two questions, answered in this order.

**May this row be written, and is the account active?** Answered here
(:func:`apply_user_projection`), because core's writer refuses an inactive
identity and never moves ``is_active`` on an existing row: it serves token
claims, which must not decide that. An event is the issuer's own statement, so
its ``is_active`` overrides the copy's in both directions.

**What does the row look like?** Answered by ``get_or_create_user_from_jwt``,
the function the JWT middleware materialises a shadow row with; the event
payload is the same claim set (``serialize_user_to_jwt_data`` on the owner's
side). Only an active account on an active (or missing) copy gets that far.

Both only where the users are copies (:func:`.copies.holds_copies`). Core
decides whether a *token* may make a user by the same setting, but reads an
undeclared one as "no"; here the installed apps then decide.

| copy | payload | result |
|---|---|---|
| erased, nothing personal left | any | nothing |
| erased name or address, the rest refilled | erased shape | anonymised again |
| erased name or address | any other | status off if the payload says so, privileges only removed |
| any other | erased shape | the copy is anonymised |
| missing | erased shape or inactive | nothing; no row is inserted |
| any | inactive | ``is_active`` off, privileges only removed, no identity |
| any | active, but the issuer's revocation store says deactivated or deleted | nothing: the event is older |
| inactive | active | ``is_active`` on, privileges only removed, no identity |
| inactive | no ``is_active`` | nothing |
| active or missing | active, or no ``is_active`` | core's get-or-create and field sync |

Two answers leave a trace for the operator, because the copy may now differ
from the issuer: a WARNING that starts with a stable key and one count on
:data:`METRIC`. :data:`IGNORED`: an event that is not inactive met a published
end. :data:`STORE_UNREADABLE`: the end could not be looked up and the event is
raised back to the transport.

Every row of the table is idempotent, and an inactive payload never raises, so
it is never retried or parked. Events carry no per-user version: one replayed
out of order can still move an active or inactive copy until the next event.
"""

import logging

from stapel_core.comm import on_action

from stapel_auth.events import EVENT_USER_CREATED, EVENT_USER_UPDATED

logger = logging.getLogger(__name__)

#: The first word of each WARNING, and the ``reason`` label of the counter.
IGNORED = "user_projection_event_ignored"
STORE_UNREADABLE = "user_projection_store_unreadable"

#: Counter in stapel-core's metrics facade.
METRIC = "stapel_auth_user_projection_unapplied_total"

__all__ = ["apply_user_projection"]


def apply_user_projection(payload: dict):
    """Apply *payload* to the local copy (the table in the module docstring).
    Returns the copy, or ``None`` when there is none and none was made.

    Raises when an active account's row could not be materialised, or the
    issuer's revocation store could not be read, so the caller's transport
    (the outbox relay in-process, the bus consumer across services) applies
    its own retry/DLQ policy instead of silently dropping a user a foreign
    key is about to need.
    """
    from django.contrib.auth import get_user_model
    from django.core.exceptions import ValidationError
    from django.db import router, transaction

    from stapel_auth.sessions.services import lock_user

    from . import copies

    user_id = payload.get("user_id")
    if not user_id:
        raise ValueError("user projection event carries no user_id")
    if not copies.holds_copies():
        logger.debug("user projection %s ignored: this service owns its user table", user_id)
        return None
    active = payload.get("is_active")
    if active is not None and not isinstance(active, bool):
        raise ValueError(f"user projection event for {user_id}: is_active is not a boolean")

    User = get_user_model()
    using = router.db_for_write(User)
    # The row stays locked from the decision to the last write, so an erasure
    # of the same copy runs before or after, never in between.
    with transaction.atomic(using=using):
        try:
            # The package's one form of the user lock (sessions.services).
            lock_user(user_id)
            copy = User._default_manager.using(using).filter(pk=user_id).first()
        except (ValueError, ValidationError):
            if active is False:
                logger.warning("user projection: unusable user_id in an inactive payload, ignored")
                return None
            raise
        if _settled_here(copy, user_id, payload, active):
            return copy
        user = _materialise(payload) if copy is not None else None
    if copy is None:
        user = _materialise(payload)
    if user is None:
        raise RuntimeError(f"could not project user {user_id} into the local store")
    return user


def _materialise(payload: dict):
    import inspect

    from stapel_core.django.jwt.utils import get_or_create_user_from_jwt

    # From 0.107.5 core believes a token less than an event and takes a caller
    # that does not say which it is for a token. Older versions have no such
    # argument and apply both alike.
    if "source" in inspect.signature(get_or_create_user_from_jwt).parameters:
        return get_or_create_user_from_jwt(payload, source="event")
    return get_or_create_user_from_jwt(payload)


def _count(reason: str) -> None:
    from stapel_core.observability.metrics import counter

    counter(METRIC, labels={"reason": reason}, description="User events the projection did not apply")


def _settled_here(copy, user_id, payload: dict, active) -> bool:
    """Apply the account's status to *copy*. False: core's writer goes on."""
    from . import copies

    if copy is not None and copies.is_erased(copy) and (
        copies.erased_clean(copy) or not copies.is_erased_payload(payload)
    ):
        if active is False:
            copies.set_active(copy, False)
        copies.drop_privileges(copy, payload)
        return True
    if copies.is_erased_payload(payload):
        if copy is not None:
            copies.erase(copy)
        return True
    if active is False:
        if copy is not None:
            copies.set_active(copy, False)
            copies.drop_privileges(copy, payload)
        return True
    try:
        ended = copies.ended_at_issuer(user_id)
    except Exception:
        logger.warning(
            "%s user=%s: the revocation store cannot be read, the event goes back to its transport",
            STORE_UNREADABLE, user_id,
        )
        _count(STORE_UNREADABLE)
        raise
    if ended:
        logger.warning(
            "%s user=%s: the revocation store says the account is deactivated or deleted",
            IGNORED, user_id,
        )
        _count(IGNORED)
        return True
    if copy is not None and not copy.is_active:
        # Status only. The rest of the payload lands with the next event or
        # with the person's next token.
        if active is True:
            copies.drop_privileges(copy, payload)
            copies.set_active(copy, True)
        return True
    return False


@on_action(EVENT_USER_CREATED)
def project_user_created(event) -> None:
    apply_user_projection(event.payload)


@on_action(EVENT_USER_UPDATED)
def project_user_updated(event) -> None:
    # Same handler body as created: the payload is the full claim set, not a
    # delta, so a service that missed the birth still ends up with a correct
    # row rather than an update against nothing.
    apply_user_projection(event.payload)
