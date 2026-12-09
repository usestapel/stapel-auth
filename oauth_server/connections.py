"""Connections: one consent, every credential minted under it, one way to end.

Lifecycle::

    Allow on the consent page ──► pending ──(code exchanged)──► active ──► ended
              │                      │                            │
              │                      └─ code never redeemed ──────┼──► ended (not_redeemed)
              └─ at the per-user cap: refused, nothing written    └─ every trigger below

A connection is **alive** (:func:`verdict`) only while it is ``active``,
``now < absolute_expires_at``, ``now - last_used_at`` is inside
``REFRESH_TOKEN_IDLE_SECONDS`` and its user passes the built-in floor
(:func:`stapel_auth.oauth_server.validators.principal_refusal`). Refresh and
token exchange END a connection found past a limit (``absolute_expired``,
``idle_expired``, ``account_deactivated`` for an inactive user,
``principal_refused`` for staff, superuser or guest); introspection only
answers ``active: false`` (it is a read). The host ``PRINCIPAL_POLICY``
never ends anything: its refusal SUSPENDS (refresh, introspection and
exchange refuse; lifting the policy restores the connection).

Ending triggers and their reasons: ``user_revoked`` (the user, S4d),
``revoke_all`` (every ``SessionService.revoke_all`` caller: sign out
everywhere, password change and reset), ``session_compromised`` (refresh
reuse detected on the approving first-party session: only the connections
that session approved), ``account_deactivated`` (``is_active`` flips off),
``account_erased`` (erasure; the rows are then deleted), ``token_replay``
(code replay, refresh-token reuse: that family's connection only),
``client_revoked`` (RFC 7009 revocation of one of its refresh tokens),
``absolute_expired``, ``idle_expired``, ``principal_refused``,
``not_redeemed`` (a pending connection whose code expired).

:func:`end_connection` is the only writer of ``status = "ended"``
(``tests/test_oauth_server_connections.py`` pins it with an AST roster). In
one transaction it locks the row, marks it ended, clears the approving
address and user agent, revokes its token family and its access token, and
emits ``user.connection_ended`` (only for a connection that was active)
and blacklists every unexpired delegated ``jti`` minted for it in
stapel-core's revocation store. The end never depends on the store: a
``jti`` it refuses is recorded (``PendingRevocation``) in the same commit
and retried (:func:`retry_pending_revocations`) until written or expired.

**Lock order: the connection row first, then the token family.** Every
path that holds both takes them in that order (:func:`end_connection`, the
refresh and code-exchange writes in ``StapelOAuth2Validator.save_bearer_token``,
the token exchange). A path that knows only a family (code replay, refresh
reuse, RFC 7009) locks the connection holding that family first
(:func:`end_family`). PostgreSQL test:
``test_oauth_server_connections_pg.py::test_lock_order_connection_before_family``.

This module imports django-oauth-toolkit only inside the functions that
touch its tables.
"""
from __future__ import annotations

import hashlib
import logging
from datetime import timedelta

from django.core.exceptions import ValidationError
from django.db import router, transaction
from django.utils import timezone

from .models import Connection, DelegatedMint

log = logging.getLogger(__name__)

PENDING, ACTIVE, ENDED = Connection.PENDING, Connection.ACTIVE, Connection.ENDED

USER_REVOKED = "user_revoked"
REVOKE_ALL = "revoke_all"
SESSION_COMPROMISED = "session_compromised"
ACCOUNT_DEACTIVATED = "account_deactivated"
ACCOUNT_ERASED = "account_erased"
TOKEN_REPLAY = "token_replay"
CLIENT_REVOKED = "client_revoked"
ABSOLUTE_EXPIRED = "absolute_expired"
IDLE_EXPIRED = "idle_expired"
PRINCIPAL_REFUSED = "principal_refused"
NOT_REDEEMED = "not_redeemed"

END_REASONS = frozenset(
    {
        USER_REVOKED,
        REVOKE_ALL,
        SESSION_COMPROMISED,
        ACCOUNT_DEACTIVATED,
        ACCOUNT_ERASED,
        TOKEN_REPLAY,
        CLIENT_REVOKED,
        ABSOLUTE_EXPIRED,
        IDLE_EXPIRED,
        PRINCIPAL_REFUSED,
        NOT_REDEEMED,
    }
)

#: A delegated-mint row is kept this long past its token's expiry, then
#: deleted by the next token exchange.
MINT_RETENTION = timedelta(days=1)
#: Rows one sweep looks at, at most (purges and lazy endings run on use,
#: never by cron; a backlog drains over successive requests).
SWEEP_LIMIT = 200


def checksum(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _config() -> dict:
    from .validators import server_config

    return server_config()


def _db():
    return router.db_for_write(Connection)


def retention() -> timedelta:
    """How long an ended connection (the user's list shows it) and any
    activity row are kept: ``RETENTION_DAYS``. One period for both, owned by
    :func:`purge_retained`."""
    return timedelta(days=_config()["RETENTION_DAYS"])


# ---------------------------------------------------------------- creation


def live(queryset=None, now=None):
    """Connections that count against the per-user cap: active, or pending
    with a code that may still be redeemed."""
    from oauth2_provider.settings import oauth2_settings

    now = now or timezone.now()
    queryset = Connection.objects.all() if queryset is None else queryset
    code_window = timedelta(seconds=oauth2_settings.AUTHORIZATION_CODE_EXPIRE_SECONDS)
    pending = queryset.filter(status=PENDING, consented_at__gt=now - code_window)
    return queryset.filter(status=ACTIVE) | pending


def at_cap(user, now=None) -> bool:
    cap = _config()["CONNECTION_MAX_PER_USER"]
    return live(Connection.objects.filter(user=user), now).count() >= cap


def record_consent(*, user, client_id: str, code: str, redirect_uri: str, scopes, resources, consent: dict):
    """The pending connection for the code being issued (called from
    ``save_authorization_code``, inside the transaction that writes the
    grant row). *consent* is what the authorize view recorded."""
    now = timezone.now()
    shown = consent.get("shown") or {}
    return Connection.objects.create(
        user=user,
        client_id=client_id,
        client_host=str(shown.get("client_host") or "")[:255],
        client_name=str(shown.get("client_name") or "")[:64],
        client_verified=bool(shown.get("client_verified")),
        redirect_uri=redirect_uri,
        redirect_host=str(shown.get("redirect_host") or "")[:255],
        resources=list(resources),
        scopes=list(scopes),
        status=PENDING,
        code_checksum=checksum(code),
        approved_sid=str(consent.get("sid") or "")[:64],
        approved_authenticated_at=consent.get("authenticated_at"),
        approved_ip=consent.get("ip") or None,
        approved_user_agent=str(consent.get("user_agent") or "")[:256],
        language=str(consent.get("language") or "")[:16],
        consented_at=now,
        absolute_expires_at=now + timedelta(seconds=_config()["CONNECTION_ABSOLUTE_SECONDS"]),
    )


def activate(connection: Connection, *, token_family, access_token_checksum: str) -> None:
    """Mark the locked pending *connection* active for the family its code
    exchange started; emits ``user.connection_created`` in the same
    transaction."""
    now = timezone.now()
    connection.status = ACTIVE
    connection.code_checksum = None
    connection.token_family = token_family
    connection.access_token_checksum = "" if token_family else access_token_checksum
    connection.activated_at = now
    connection.last_used_at = now
    connection.save(
        update_fields=[
            "status",
            "code_checksum",
            "token_family",
            "access_token_checksum",
            "activated_at",
            "last_used_at",
        ]
    )
    _emit_created(connection)
    schedule_notification(connection)


# ---------------------------------------------------------------- notification

#: New-connection notifications requested per user in 24 hours, at most. The
#: rest are counted and logged, never queued: the list is the record.
NOTIFICATIONS_PER_DAY = 10
NOTIFICATION_WINDOW = timedelta(hours=24)


def schedule_notification(connection: Connection) -> None:
    """After the activation commits, request the new-connection notification
    (:func:`notify_created`). An activation rolled back requests nothing."""
    if not _config()["CONNECTION_NOTIFICATION_TYPE"]:
        return
    pk = connection.pk
    transaction.on_commit(lambda: notify_created(pk), using=_db())


def notify_created(pk) -> bool:
    """Request the new-connection notification for connection *pk*, once.
    True when this call requested it. Never raises: the consent and token
    flows never depend on it."""
    try:
        return _notify_created(pk)
    except Exception:
        log.exception("oauth_server: the new-connection notification for connection %s failed", pk)
        return False


def _notify_created(pk) -> bool:
    from stapel_core.notifications import request_notification

    config = _config()
    notification_type = config["CONNECTION_NOTIFICATION_TYPE"]
    if not notification_type:
        return False
    now = timezone.now()
    with transaction.atomic(using=_db()):
        row = (
            Connection.objects.select_related("user")
            .filter(pk=pk, status=ACTIVE, activated_at__isnull=False)
            .first()
        )
        if row is None or row.notified_at is not None or row.notice_suppressed_at is not None:
            return False
        # Serialises the count and the claim per user: two activations at
        # once cannot both see room under the cap.
        lock_user(row.user_id)
        recent = Connection.objects.filter(user_id=row.user_id, notified_at__gt=now - NOTIFICATION_WINDOW).count()
        if recent >= NOTIFICATIONS_PER_DAY:
            from stapel_auth.counters import bump

            suppressed = bump(
                f"stapel_auth:oauth_server:notice_suppressed:{row.user_id}",
                int(NOTIFICATION_WINDOW.total_seconds()),
            )
            log.warning(
                "oauth_server: new-connection notification for connection %s not requested: user %s "
                "reached %d in 24 h (%d suppressed in this window)",
                pk, row.user_id, NOTIFICATIONS_PER_DAY, suppressed,
            )
            Connection.objects.filter(pk=pk, notified_at__isnull=True).update(notice_suppressed_at=now)
            return False
        # Conditional: one claim per connection, and none for a connection
        # that ended meanwhile (a code redeemed twice at once).
        claimed = Connection.objects.filter(
            pk=pk, status=ACTIVE, notified_at__isnull=True, notice_suppressed_at__isnull=True
        ).update(notified_at=now)
        if not claimed:
            return False
    sent = False
    try:
        sent = request_notification(
            notification_type=notification_type,
            user_id=str(row.user_id),
            email=getattr(row.user, "email", None) or None,
            variables=notification_variables(row, config),
            language=row.language or None,
            source_service="auth",
            dedup_key=f"oauth_connection:{row.pk}",
        )
    finally:
        if not sent:
            Connection.objects.filter(pk=pk, notified_at=now).update(notified_at=None)
    return bool(sent)


#: Notifications re-requested per sweep, at most.
NOTIFICATION_RETRY_LIMIT = 10


def retry_notifications(now=None) -> int:
    """Request again the notification of active connections activated in
    the last 24 hours that have none (a refused or failed request), unless
    the cap suppressed it. The idempotency key makes a repeat safe. Called
    by :func:`sweep`; returns how many were requested."""
    if not _config()["CONNECTION_NOTIFICATION_TYPE"]:
        return 0
    now = now or timezone.now()
    due = Connection.objects.filter(
        status=ACTIVE,
        activated_at__gt=now - NOTIFICATION_WINDOW,
        notified_at__isnull=True,
        notice_suppressed_at__isnull=True,
    ).order_by("activated_at")
    return sum(notify_created(pk) for pk in list(due.values_list("pk", flat=True)[:NOTIFICATION_RETRY_LIMIT]))


def notification_variables(connection: Connection, config: dict) -> dict:
    """What the new-connection message may say: the application as it named
    itself (and whether an operator vouches for the name), what it may do in
    the user's language, when and from where it was approved, and where to
    disconnect. Never a token, a code, a checksum or a family."""
    from . import consent
    from .config import manage_url

    scopes = list(connection.scopes or [])
    texts = consent.Texts(connection.language or "en")
    return {
        "connection_id": str(connection.pk),
        "client_name": connection.client_name,
        "client_host": connection.client_host,
        "client_verified": connection.client_verified,
        "scopes": [
            {"name": name, "description": description}
            for name, description in consent.scope_descriptions(scopes, texts, config)
        ],
        "read_only": consent.grant_is_read_only(scopes, config),
        "connected_at": connection.activated_at.isoformat(),
        "ip_address": connection.approved_ip or "",
        "manage_url": manage_url(config),
    }


def touch(connection: Connection, now=None) -> None:
    now = now or timezone.now()
    Connection.objects.filter(pk=connection.pk).update(last_used_at=now)
    connection.last_used_at = now


# ---------------------------------------------------------------- lookups


def lock(pk, *, nowait: bool = False):
    """The connection row *pk*, locked (call inside a transaction). With
    *nowait* a row another transaction holds raises instead of waiting
    (PostgreSQL: ``OperationalError``, SQLSTATE 55P03)."""
    return Connection.objects.select_for_update(nowait=nowait).filter(pk=pk).first()


def for_family(token_family, *, locked: bool = False):
    if not token_family:
        return None
    queryset = Connection.objects.select_for_update() if locked else Connection.objects
    return queryset.filter(token_family=token_family).first()


def for_access_token(access_token):
    """The connection an access token belongs to: through its refresh-token
    family, else through its own checksum (an exchange with no refresh
    token)."""
    from oauth2_provider.models import get_refresh_token_model

    if access_token is None:
        return None
    family = (
        get_refresh_token_model()
        .objects.filter(access_token=access_token)
        .values_list("token_family", flat=True)
        .first()
    )
    if family:
        return for_family(family)
    if access_token.token_checksum:
        return Connection.objects.filter(access_token_checksum=access_token.token_checksum).first()
    return None


def has_live(user, client_id: str, now=None) -> bool:
    """A connection of *user* to *client_id* that is alive now (the consent
    step's "approved before")."""
    now = now or timezone.now()
    for connection in Connection.objects.filter(user=user, client_id=client_id, status=ACTIVE).select_related(
        "user"
    ):
        if verdict(connection, now) == (True, None):
            return True
    return False


#: Ended connections one list call carries at most (newest end first).
ENDED_LIST_LIMIT = 50


def listing(user, *, include_ended: bool, now=None) -> tuple[list, bool]:
    """``(connections, ended_truncated)`` for the user's own list: active
    connections still inside their absolute and idle lifetimes, newest
    first; with *include_ended*, then the ended ones that had been active
    and are still kept (:func:`retention`), newest end first, at most
    :data:`ENDED_LIST_LIMIT`. Pending connections (a code not yet
    redeemed) are not listed. A read: nothing is ended here."""
    now = now or timezone.now()
    idle = timedelta(seconds=_config()["REFRESH_TOKEN_IDLE_SECONDS"])
    own = Connection.objects.filter(user=user)
    active = list(
        own.filter(status=ACTIVE, absolute_expires_at__gt=now, last_used_at__gt=now - idle).order_by(
            "-activated_at", "-pk"
        )
    )
    if not include_ended:
        return active, False
    ended = list(
        own.filter(status=ENDED, activated_at__isnull=False, ended_at__gt=now - retention()).order_by(
            "-ended_at", "-pk"
        )[: ENDED_LIST_LIMIT + 1]
    )
    return active + ended[:ENDED_LIST_LIMIT], len(ended) > ENDED_LIST_LIMIT


def disconnect(user, connection_id) -> bool:
    """The user ends their own connection *connection_id* (``user_revoked``,
    the user as actor). False when the user holds no connection with that
    id (another user's included); True otherwise, also for one already
    ended. Never fails because of the revocation store: what it refused is
    pending (:func:`retry_pending_revocations`)."""
    pk = Connection.objects.filter(pk=connection_id, user=user).values_list("pk", flat=True).first()
    if pk is None:
        return False
    end_connection(pk, USER_REVOKED, actor=user)
    retry_pending_revocations(user_id=user.pk)
    return True


# ---------------------------------------------------------------- liveness


def verdict(connection, now=None) -> tuple[bool, str | None]:
    """``(alive, end_reason)`` by the library's own rules (never the host
    policy). ``end_reason`` is set when the connection is past a limit and
    must end; ``(False, None)`` is a connection that is not active (pending,
    ended, missing)."""
    from .validators import principal_refusal

    if connection is None or connection.status != ACTIVE:
        return False, None
    now = now or timezone.now()
    if now >= connection.absolute_expires_at:
        return False, ABSOLUTE_EXPIRED
    idle = timedelta(seconds=_config()["REFRESH_TOKEN_IDLE_SECONDS"])
    last = connection.last_used_at or connection.activated_at or connection.consented_at
    if now - last >= idle:
        return False, IDLE_EXPIRED
    refusal = principal_refusal(connection.user)
    if refusal:
        inactive = getattr(connection.user, "pk", None) is not None and not getattr(connection.user, "is_active", False)
        return False, ACCOUNT_DEACTIVATED if inactive else PRINCIPAL_REFUSED
    return True, None


def settle(connection, now=None) -> bool:
    """Whether *connection* is alive; one found past a limit is ended now
    with the matching reason. For the paths that use a connection (refresh,
    token exchange); introspection reads :func:`verdict` only."""
    alive, reason = verdict(connection, now)
    if reason:
        end_connection(connection, reason)
    return alive


# ---------------------------------------------------------------- ending


def end_connection(connection, reason: str, actor=None) -> bool:
    """End *connection* (an instance or its id) for *reason*. Returns True
    when this call ended it, False when it was already ended or is gone.

    THE only way a connection ends. In one transaction: lock the row, mark
    it ended, clear the approving address and user agent, revoke its
    refresh-token family (rotated descendants included) and its access
    token, emit ``user.connection_ended`` when it had been active, and
    blacklist every unexpired delegated ``jti`` minted for it; the ones the
    revocation store refuses are recorded as pending, never a reason not to
    end. *actor* (a user, an id, or None for the system) rides on the event.
    """
    if reason not in END_REASONS:
        raise ValueError(f"unknown connection end reason {reason!r}")
    pk = getattr(connection, "pk", connection)
    with transaction.atomic(using=_db()):
        row = lock(pk)
        if row is None or row.status == ENDED:
            return False
        was_active = row.status == ACTIVE
        now = timezone.now()
        row.status = ENDED
        row.ended_at = now
        row.end_reason = reason
        row.code_checksum = None
        row.approved_ip = None
        row.approved_user_agent = ""
        row.save(
            update_fields=["status", "ended_at", "end_reason", "code_checksum", "approved_ip", "approved_user_agent"]
        )
        _revoke_credentials(row)
        minted = list(
            DelegatedMint.objects.filter(connection_id=row.pk, expires_at__gt=now).values_list("jti", "expires_at")
        )
        if was_active:
            _emit_ended(row, actor)
        # Inside the transaction: the row lock makes the list complete (an
        # exchange inserts its mint under the same lock), and what the store
        # refused is recorded in the same commit as the end. The end never
        # depends on the store.
        refused = blacklist_mints(minted)
        if refused:
            record_pending(row.pk, refused, now)
    if isinstance(connection, Connection):
        for field in ("status", "ended_at", "end_reason", "code_checksum", "approved_ip", "approved_user_agent"):
            setattr(connection, field, getattr(row, field))
    if refused:
        _report_refused(row.pk, len(refused), len(minted))
    log.info("oauth_server: connection %s ended (%s)", row.pk, reason)
    return True


def _revoke_credentials(row: Connection) -> None:
    from oauth2_provider.models import get_access_token_model

    from .validators import revoke_family

    if row.token_family:
        revoke_family(row.token_family)
    if row.access_token_checksum:
        for access_token in get_access_token_model().objects.filter(token_checksum=row.access_token_checksum):
            access_token.revoke()


def blacklist_mints(minted, now=None) -> list:
    """Put every ``(jti, expires_at)`` into stapel-core's revocation store
    for the rest of its lifetime: every service that admits delegated tokens
    refuses them from then on. Returns the ``(jti, expires_at)`` the store
    did not take (refused or raised); never raises."""
    if not minted:
        return []
    now = now or timezone.now()
    try:
        from stapel_core.core.token_blacklist import TokenBlacklist

        blacklist = TokenBlacklist()
    except Exception:
        log.debug("oauth_server: the revocation store is unavailable", exc_info=True)
        return [(jti, expires_at) for jti, expires_at in minted if expires_at > now]
    refused = []
    for jti, expires_at in minted:
        ttl = expires_at - now
        if ttl.total_seconds() <= 0:
            continue
        try:
            written = blacklist.blacklist_token(jti, ttl + timedelta(seconds=1))
        except Exception:
            log.debug("oauth_server: the revocation store raised on a write", exc_info=True)
            written = False
        if not written:
            refused.append((jti, expires_at))
    return refused


def record_pending(connection_pk, refused, now) -> None:
    """Record the ``(jti, expires_at)`` the store refused for the connection
    *connection_pk* (inside the end's transaction)."""
    from .models import PendingRevocation

    PendingRevocation.objects.bulk_create(
        [
            PendingRevocation(jti=jti, expires_at=expires_at, connection_id=connection_pk, recorded_at=now)
            for jti, expires_at in refused
        ],
        ignore_conflicts=True,
    )


def _report_refused(connection_pk, refused: int, minted: int) -> None:
    """One ERROR per end, with counts and no jti, and a counter."""
    log.error(
        "oauth_server: connection %s ended, but %d of %d delegated tokens were not blacklisted "
        "(the revocation store refused): recorded, retried until written or expired (at most %d s)",
        connection_pk, refused, minted, MINTED_LIFETIME_CEILING,
    )
    try:
        from stapel_auth.counters import bump

        bump("stapel_auth:oauth_server:blacklist_refused", 24 * 3600)
    except Exception:
        log.debug("oauth_server: the counter could not be bumped", exc_info=True)


#: A delegated token never lives longer (core clamps the exchange's lifetime).
MINTED_LIFETIME_CEILING = 300


def retry_pending_revocations(now=None, *, user_id=None) -> int:
    """Write the pending revocations again (every one, or the user's): the
    ones the store takes, and the ones whose token has expired, are deleted.
    Returns how many are still pending (bounded per call; never raises for
    the store)."""
    from .models import PendingRevocation

    now = now or timezone.now()
    moot = list(PendingRevocation.objects.filter(expires_at__lte=now).values_list("pk", flat=True)[:SWEEP_LIMIT])
    if moot:
        PendingRevocation.objects.filter(pk__in=moot).delete()
    queryset = PendingRevocation.objects.filter(expires_at__gt=now)
    if user_id is not None:
        queryset = queryset.filter(connection__user_id=user_id)
    rows = list(queryset.values_list("pk", "jti", "expires_at")[:SWEEP_LIMIT])
    if not rows:
        return 0
    refused = {jti for jti, _ in blacklist_mints([(jti, expires_at) for _, jti, expires_at in rows], now)}
    written = [pk for pk, jti, _ in rows if jti not in refused]
    if written:
        PendingRevocation.objects.filter(pk__in=written).delete()
    return len(refused)


def pending_revocation_ids(connection_pks, now=None) -> set:
    """The connections among *connection_pks* with a revocation still pending."""
    from .models import PendingRevocation

    now = now or timezone.now()
    return set(
        PendingRevocation.objects.filter(connection_id__in=list(connection_pks), expires_at__gt=now).values_list(
            "connection_id", flat=True
        )
    )


def end_family(token_family, reason: str) -> None:
    """End the connection holding *token_family* (locked first: connection
    before family), or, when none holds it, revoke the family alone."""
    from .validators import revoke_family

    if not token_family:
        return
    with transaction.atomic(using=_db()):
        connection = for_family(token_family, locked=True)
        if connection is not None and connection.status != ENDED:
            end_connection(connection, reason)
        else:
            revoke_family(token_family)


def lock_user(user_id) -> None:
    """Take the user's row lock (inside the caller's transaction). The
    consent answer holds it from the approving-session check to the commit
    of its pending connection, and :func:`end_for_user` takes it before
    listing: a trigger either sees the new connection or the answer sees
    the revoked session, never neither.

    ``FOR NO KEY UPDATE``: the two holders exclude each other, while the
    ``FOR KEY SHARE`` a token or grant insert takes on the user row (its
    foreign key) does not wait, so a refresh holding a connection lock never
    deadlocks against a trigger holding this one."""
    from django.contrib.auth import get_user_model

    User = get_user_model()
    list(
        User.objects.using(_db()).select_for_update(no_key=True).filter(pk=user_id).values_list("pk", flat=True)
    )


def approving_session_alive(user_id, sid, now=None) -> bool:
    """Whether the first-party session *sid* of the user is unrevoked and
    unexpired, read from the database now (not from the request's tokens,
    which may predate a sign out everywhere)."""
    from stapel_auth.models import UserSession

    if not sid:
        return False
    now = now or timezone.now()
    try:
        return UserSession.objects.filter(pk=sid, user_id=user_id, is_revoked=False, expires_at__gt=now).exists()
    except (ValueError, ValidationError):
        return False


def end_for_user(user_id, reason: str, *, approved_sid=None, actor=None) -> int:
    """End every pending or active connection of the user (only those the
    first-party session *approved_sid* approved, when given), under the
    user's row lock (see :func:`lock_user`)."""
    queryset = Connection.objects.filter(user_id=user_id, status__in=(PENDING, ACTIVE))
    if approved_sid is not None:
        if not str(approved_sid):
            return 0
        queryset = queryset.filter(approved_sid=str(approved_sid))
    ended = 0
    with transaction.atomic(using=_db()):
        lock_user(user_id)
        for pk in list(queryset.values_list("pk", flat=True)):
            ended += end_connection(pk, reason, actor)
    retry_pending_revocations(user_id=user_id)
    return ended


def erase_for_user(user_id) -> int:
    """Erasure: end every connection of the user (so what they minted is
    blacklisted), then delete the rows with their mints and activity."""
    end_for_user(user_id, ACCOUNT_ERASED)
    with transaction.atomic(using=_db()):
        clear_activity_locked(user_id)
        deleted, _ = Connection.objects.filter(user_id=user_id).delete()
    return deleted


def clear_activity_locked(user_id) -> None:
    """Lock every connection of the user, whatever its status, then delete
    their activity rows (inside the caller's transaction). The activity
    consumer writes only under a connection lock, so once these are held no
    row can appear that a cascade collected earlier would miss (a row it
    missed would fail the deletion of its connection on the foreign key)."""
    from .models import ConnectionActivity

    pks = list(Connection.objects.select_for_update().filter(user_id=user_id).order_by("pk").values_list("pk", flat=True))
    if pks:
        ConnectionActivity.objects.filter(connection_id__in=pks).delete()


# ---------------------------------------------------------------- sweeps


def sweep(now=None) -> None:
    """Run on every consent page: end pending connections whose code can no
    longer be redeemed (``not_redeemed``) and active ones past a limit, and
    delete what is past :func:`retention` (:func:`purge_retained`). Bounded
    per call."""
    from oauth2_provider.settings import oauth2_settings

    now = now or timezone.now()
    code_window = timedelta(seconds=oauth2_settings.AUTHORIZATION_CODE_EXPIRE_SECONDS)
    stale = Connection.objects.filter(status=PENDING, consented_at__lte=now - code_window)
    for pk in list(stale.values_list("pk", flat=True)[:SWEEP_LIMIT]):
        end_connection(pk, NOT_REDEEMED)
    expired = Connection.objects.filter(status=ACTIVE, absolute_expires_at__lte=now)
    for pk in list(expired.values_list("pk", flat=True)[:SWEEP_LIMIT]):
        end_connection(pk, ABSOLUTE_EXPIRED)
    idle = timedelta(seconds=_config()["REFRESH_TOKEN_IDLE_SECONDS"])
    unused = Connection.objects.filter(status=ACTIVE, last_used_at__lte=now - idle)
    for pk in list(unused.values_list("pk", flat=True)[:SWEEP_LIMIT]):
        end_connection(pk, IDLE_EXPIRED)
    purge_retained(now)
    retry_pending_revocations(now)
    retry_notifications(now)


def purge_retained(now=None) -> None:
    """THE retention owner, one period (:func:`retention`): delete ended
    connections whose end is older than it (their mints and activity go
    with them) and activity rows opened before it, and forget consumed
    access-record ids past the accept window. Deletes only rows already
    ended: never a way to end a connection. Bounded per call; locks the
    connections before their cascade is collected and skips activity rows
    the consumer holds."""
    from .activity import forget_consumed
    from .models import ConnectionActivity

    now = now or timezone.now()
    cutoff = now - retention()
    with transaction.atomic(using=_db()):
        old = list(
            Connection.objects.select_for_update()
            .filter(status=ENDED, ended_at__lte=cutoff)
            .order_by("pk")
            .values_list("pk", flat=True)[:SWEEP_LIMIT]
        )
        if old:
            Connection.objects.filter(pk__in=old, status=ENDED).delete()
    with transaction.atomic(using=_db()):
        stale = list(
            ConnectionActivity.objects.select_for_update(skip_locked=True)
            .filter(bucket__lt=cutoff)
            .values_list("pk", flat=True)[:SWEEP_LIMIT]
        )
        if stale:
            ConnectionActivity.objects.filter(pk__in=stale).delete()
    forget_consumed(now)


def purge_mints(now=None) -> None:
    now = now or timezone.now()
    retry_pending_revocations(now)
    stale = list(
        DelegatedMint.objects.filter(expires_at__lte=now - MINT_RETENTION).values_list("pk", flat=True)[:SWEEP_LIMIT]
    )
    if stale:
        DelegatedMint.objects.filter(pk__in=stale).delete()


# ---------------------------------------------------------------- events


def _payload(connection: Connection) -> dict:
    payload = {
        "user_id": str(connection.user_id),
        "connection_id": str(connection.pk),
        "client_id": connection.client_id,
        "client_host": connection.client_host,
        "client_name": connection.client_name,
        "client_verified": connection.client_verified,
        "redirect_host": connection.redirect_host,
        "scopes": list(connection.scopes or []),
        "resources": list(connection.resources or []),
        "consented_at": connection.consented_at.isoformat(),
        "absolute_expires_at": connection.absolute_expires_at.isoformat(),
    }
    if connection.activated_at:
        payload["activated_at"] = connection.activated_at.isoformat()
    if connection.language:
        payload["language"] = connection.language
    return payload


def _emit_created(connection: Connection) -> None:
    from stapel_core.comm import emit

    from stapel_auth.events import EVENT_USER_CONNECTION_CREATED

    emit(  # emit-check: ok — called only from activate(), inside save_bearer_token's atomic that writes the activation
        EVENT_USER_CONNECTION_CREATED,
        _payload(connection),
        key=str(connection.user_id),
        service="auth",
    )


def _emit_ended(connection: Connection, actor) -> None:
    from stapel_core.comm import emit

    from stapel_auth.events import EVENT_USER_CONNECTION_ENDED

    payload = {**_payload(connection), "ended_at": connection.ended_at.isoformat(), "reason": connection.end_reason}
    actor_id = getattr(actor, "pk", actor)
    if actor_id is not None:
        payload["actor_id"] = str(actor_id)
    emit(  # emit-check: ok — called only from end_connection(), inside the atomic that writes status=ended
        EVENT_USER_CONNECTION_ENDED,
        payload,
        key=str(connection.user_id),
        service="auth",
    )


# ---------------------------------------------------------------- session side


def on_account_event(event: str, user_id, *, session_id=None, **kwargs) -> None:
    """The session service's account-event listener (registered by this
    app's ``ready``): ``revoke_all`` → every connection ends (``revoke_all``);
    ``session_compromised`` → the connections *session_id* approved;
    ``deactivated`` → every connection (``account_deactivated``);
    ``erased`` → every connection ended, then deleted. Other events are
    ignored (a single sign-out ends no connection)."""
    if event == "revoke_all":
        end_for_user(user_id, REVOKE_ALL)
    elif event == "session_compromised":
        end_for_user(user_id, SESSION_COMPROMISED, approved_sid=session_id)
    elif event == "deactivated":
        end_for_user(user_id, ACCOUNT_DEACTIVATED)
    elif event == "erased":
        erase_for_user(user_id)


def on_user_delete(sender, instance, **kwargs) -> None:
    """``pre_delete`` of the user model: end the user's connections (their
    delegated tokens blacklisted) before the cascade removes the rows."""
    if instance.pk is not None:
        end_for_user(instance.pk, ACCOUNT_ERASED)
        clear_activity_locked(instance.pk)


def record_mint(connection: Connection, *, jti: str, resource_server: str, issued_at, expires_at) -> None:
    """Record a delegated token minted for the locked, alive *connection*."""
    DelegatedMint.objects.create(
        connection=connection,
        jti=jti,
        resource_server=resource_server[:255],
        issued_at=issued_at,
        expires_at=expires_at,
    )
