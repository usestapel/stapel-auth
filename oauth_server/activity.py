"""Activity log: what a connected application read through a connection.

Fed by stapel-core's access records (``DelegationAccessMiddleware``, event
type ``delegation.access``): every resource service that admits delegated
tokens publishes one record per admitted request and per scope refusal on
its ``STAPEL_DELEGATION["ACCESS_TOPIC"]``. This module consumes the topic
named by ``OAUTH_SERVER["ACTIVITY_TOPIC"]`` and keeps coalesced rows
(``ConnectionActivity``) the user reads through ``GET connections/activity/``.
It is "recent activity", a transparency feature: not an audit trail and not
the alert channel. Delivery is at-most-once from the services.

**Registered only when** ``AUTH_OAUTH_SERVER`` is on, the app is installed
and ``ACTIVITY_TOPIC`` is set (``apps.ready`` subscribes in-process; on a
broker the ``consume_oauth_activity`` command reads the topic). Every record
is judged again here, so turning the axis or the topic off stops the writes
even where a subscription survives.

**Ownership comes from the connection, never from the record.** A record is
counted only when, under the connection's row lock:

- the connection ``connection_id`` names exists (an erased one is gone, so a
  late record never recreates anything; this module never creates or changes
  a connection, the trim counters below aside);
- its user is the record's ``user_id`` and its client the record's ``actor``;
- the record's ``jti`` is a delegated token minted for THIS connection
  (``DelegatedMint``): a publisher cannot write for a connection whose token
  it never saw;
- the record's ``service`` is bound (``ACTIVITY_SERVICES``) to the resource
  the token was minted for, and that resource is one the connection granted;
- the record happened while that token lived: ``issued_at - CLOCK_SKEW <=
  occurred_at <= expires_at + CLOCK_SKEW``.

What the bus cannot tell: who published. A service allowed to publish to the
topic that saw a connection's token can claim another bound service's name
for it, and add rows for that token's lifetime. Anything else is dropped,
counted (``stapel_auth_oauth_activity_total{outcome=...}``) and logged at
INFO.

**What is stored**: the connection, the minute, the service, the route name
(the resolver's ``view_name``, ``[A-Za-z0-9_.:-]``, at most 128), the first
UUID path parameter that is not ``workspace_id``, the workspace id the
request named (path or query ``workspace_id``), the outcome (``ok`` below
400, ``refused`` for 401/403, ``error`` otherwise) and counts with first and
last times. The minute and the times are ``min(occurred_at, now)``: a
publisher's clock never places a row in the future. Never the method, query
values, titles, addresses, user agents, tokens or token ids.

**Idempotent**: a record's ``event_id`` is remembered
(``ConsumedAccessRecord``) for :data:`ACCEPT_WINDOW`, and a record older than
that is not accepted at all, so a redelivery is never counted twice.

**Late records**: one after the connection ended is kept while it could
still be a read made before the end (``ended_at`` + ``DELEGATION_LIFETIME_SECONDS``
+ :data:`CLOCK_SKEW`). An ``ok`` read later than that means a revoked token
was admitted: it is not stored, it is counted (``outcome="after_end"``, every
record) and logged at ERROR at most once per connection per
:data:`ALARM_LOG_WINDOW`. That counter is an alarm.

**Volume**: a connection opens at most ``ACTIVITY_MAX_NEW_ROWS_PER_MINUTE``
distinct rows in one minute; further distinct reads of that minute are
counted in one ``overflow`` row (no service, route or object). At most
``ACTIVITY_MAX_ROWS_PER_CONNECTION`` rows per connection: when a row is
added past it, the first INSERTED rows go (never ordered by a time a
publisher supplied), and the connection keeps how many were trimmed and the
latest time they recorded (``activity_trimmed``,
``activity_trimmed_last_at``), which the API shows. Write cost per delegated
request: one connection row lock, one mint lookup, one consumed-id lookup and
insert, one row update (or a count, an insert and a bounded trim), one
commit.

**Forgetting**: consumed ids past the accept window and rows past
``RETENTION_DAYS`` are deleted by the consumer itself
(:func:`forget_if_due`, every :data:`FORGET_EVERY_RECORDS` records or
:data:`FORGET_INTERVAL`), in batches, as well as by the consent page's sweep.

**Lock order**: the connection row first, then this module's rows; the
consumer never takes a connection lock while holding an activity row. The
in-process subscriber runs inside a resource request and never writes in a
transaction of its caller: inside one it consumes the record once the
caller commits (``transaction.on_commit``, in a transaction of its own; a
rollback loses the record), and with autocommit off and no atomic block
(manual transaction management, unsupported) it drops it. In its own
transaction, on PostgreSQL, it waits at most :data:`IN_PROCESS_LOCK_TIMEOUT`
for the connection lock (``SET LOCAL lock_timeout``) and drops the record
(``busy``) only when that passes; an application's own parallel reads queue
behind each other for milliseconds and are all counted. Other databases wait as
their backend does (SQLite serialises writers under its own busy timeout).
The lock stays exclusive: the per-minute bound and the trim count rows
under it, and a shared lock would let two consumers pass the bound together
or deadlock on the trim counter.
"""
from __future__ import annotations

import functools
import logging
import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as dt_timezone

from django.db import DatabaseError, DataError, IntegrityError, transaction
from django.db.models import F
from django.db.models.functions import Greatest, Least
from django.utils import timezone

from . import connections
from .config import SERVICE_PATTERN, resolve_config
from .models import Connection, ConnectionActivity, ConsumedAccessRecord, DelegatedMint

log = logging.getLogger(__name__)

#: ``Event.event_type`` of stapel-core's access records.
ACCESS_EVENT_TYPE = "delegation.access"
#: A record older than this is not accepted (and a consumed id is forgotten
#: after it). The mint rows that bind a record live this long past expiry.
ACCEPT_WINDOW = connections.MINT_RETENTION
#: A record stamped further in the future than this is not accepted.
FUTURE_SKEW = timedelta(minutes=5)
#: Clock difference allowed between a resource service and this server.
CLOCK_SKEW = timedelta(seconds=30)
#: Rows one trim deletes at most.
TRIM_BATCH = 100
#: The ERROR line of the after-end alarm, at most once per connection per
#: this window (the counter counts every record).
ALARM_LOG_WINDOW = timedelta(minutes=10)
#: The consumer forgets expired ids and rows every this many records ...
FORGET_EVERY_RECORDS = 1000
#: ... or when this long has passed since it last did.
FORGET_INTERVAL = timedelta(minutes=10)
#: Rows one forgetting statement deletes at most.
FORGET_BATCH = 500
#: Prometheus counter of consumed records by outcome.
METRIC = "stapel_auth_oauth_activity_total"

STORED = "stored"
DUPLICATE = "duplicate"
AFTER_END = "after_end"
MALFORMED = "malformed"
#: The in-process subscriber waited :data:`IN_PROCESS_LOCK_TIMEOUT` for the
#: connection lock and did not get it: dropped.
BUSY = "busy"
#: The in-process subscriber found its caller's transaction open: the
#: record is consumed once the caller commits, in a transaction of its own
#: (``transaction.on_commit``), and counted then with the outcome it gets;
#: a rollback of the caller's transaction loses it. Not counted itself.
DEFERRED = "deferred"
#: The in-process subscriber found autocommit off with no atomic block (the
#: caller manages its transaction itself; ``on_commit`` is not available):
#: dropped, without a lock or a session setting. Unsupported.
MANUAL_TRANSACTION = "manual_transaction"
#: The in-process subscriber found its own thread holding the connection's
#: turn (a host receiver causing another record of that connection while it
#: is consumed): dropped at once rather than waiting for itself.
REENTRANT = "reentrant"
#: How long the in-process subscriber (inside a resource request) waits for
#: the connection lock, at most (PostgreSQL ``lock_timeout``).
IN_PROCESS_LOCK_TIMEOUT = timedelta(milliseconds=250)
#: Records of one connection in one process queue behind each other (a
#: thread lock per connection) before they ask the database: an
#: application's own parallel reads wait their turn, and the database lock
#: is then contended only by an end, an erasure or another process. A
#: record waits while the queue moves; it is dropped (``busy``) once no
#: record of its connection has finished for this long.
IN_PROCESS_QUEUE_TIMEOUT = timedelta(seconds=1)
#: The longest a record waits in its queue however the queue moves: the
#: resource request it rides on is never held longer.
IN_PROCESS_QUEUE_LIMIT = timedelta(seconds=5)
#: After a stall (no turn finished for :data:`IN_PROCESS_QUEUE_TIMEOUT`), the
#: records of that connection do not wait for this long: each takes the turn
#: if it is free and is dropped (``busy``) at once if not. A turn takes
#: milliseconds and its database wait is bounded (250 ms), so a holder
#: stuck for a whole second is stuck on something outside these bounds (a
#: hung statement, a lost database connection, a paused process) that
#: rarely clears within seconds; this many is the longest any record may
#: wait anyway (:data:`IN_PROCESS_QUEUE_LIMIT`). Any finished turn (the
#: stuck holder's included) ends the skip: records arriving after it wait
#: their turn again.
IN_PROCESS_QUEUE_STALL_SKIP = timedelta(seconds=5)

_ROUTE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
#: A delegated token id as stapel-core mints it (a UUID); anything else is
#: not a token this server minted.
_JTI = re.compile(r"[A-Za-z0-9_-]{1,64}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
WORKSPACE_KEY = "workspace_id"


@dataclass(frozen=True)
class AccessRecord:
    """The fields of one access record this module reads, validated."""

    event_id: uuid.UUID
    occurred_at: datetime
    service: str
    connection_id: uuid.UUID
    user_id: str
    actor: str
    jti: str
    route: str
    object_id: str
    workspace_id: str
    outcome: str


def _text(value, limit: int) -> str | None:
    """*value* when it is non-empty text of at most *limit* characters that
    every database stores (no NUL, no lone surrogate), else ``None``."""
    if not isinstance(value, str) or not value or len(value) > limit or "\x00" in value:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def _uuid(value) -> str:
    """*value* as a canonical UUID string, or ``""``."""
    if isinstance(value, str) and _UUID.fullmatch(value):
        return str(uuid.UUID(value))
    return ""


def _outcome(status) -> str | None:
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        return None
    if status < 400:
        return ConnectionActivity.OK
    if status in (401, 403):
        return ConnectionActivity.REFUSED
    return ConnectionActivity.ERROR


def parse(event) -> AccessRecord | None:
    """The access record *event* carries, or ``None`` when it is not one or
    a field this module needs is missing or malformed. Every value is
    untrusted: identifiers are checked by shape, text is bounded."""
    if getattr(event, "event_type", None) != ACCESS_EVENT_TYPE:
        return None
    payload = getattr(event, "payload", None)
    if not isinstance(payload, dict):
        return None
    event_id = _uuid(payload.get("event_id"))
    connection_id = _uuid(payload.get("connection_id"))
    service = payload.get("service")
    occurred = _text(payload.get("occurred_at"), 64)
    user_id = payload.get("user_id")
    if isinstance(user_id, int) and not isinstance(user_id, bool):
        user_id = str(user_id)
    user_id = _text(user_id, 64)
    actor = _text(payload.get("actor"), 255)
    jti = payload.get("jti")
    jti = jti if isinstance(jti, str) and _JTI.fullmatch(jti) else None
    outcome = _outcome(payload.get("status"))
    if not (event_id and connection_id and user_id and actor and jti and occurred and outcome):
        return None
    if not isinstance(service, str) or not SERVICE_PATTERN.fullmatch(service):
        return None
    try:
        occurred_at = datetime.fromisoformat(occurred)
        if occurred_at.tzinfo is None:
            return None
        occurred_at = occurred_at.astimezone(dt_timezone.utc)
    except (ValueError, OverflowError):
        return None
    route = payload.get("route")
    route = route if isinstance(route, str) and _ROUTE.fullmatch(route) else ""
    path_params = payload.get("path_params")
    path_params = path_params if isinstance(path_params, dict) else {}
    query = payload.get("query")
    query = query if isinstance(query, dict) else {}
    object_id = next(
        (found for key, value in path_params.items() if key != WORKSPACE_KEY and (found := _uuid(value))),
        "",
    )
    workspace_id = _uuid(path_params.get(WORKSPACE_KEY)) or _uuid(query.get(WORKSPACE_KEY))
    return AccessRecord(
        event_id=uuid.UUID(event_id),
        occurred_at=occurred_at,
        service=service,
        connection_id=uuid.UUID(connection_id),
        user_id=user_id,
        actor=actor,
        jti=jti,
        route=route,
        object_id=object_id,
        workspace_id=workspace_id,
        outcome=outcome,
    )


def _config() -> dict:
    """``OAUTH_SERVER`` resolved, without importing django-oauth-toolkit."""
    from stapel_auth.conf import auth_settings

    return resolve_config(auth_settings.OAUTH_SERVER)


def activity_topic() -> str | None:
    """The topic this server consumes: ``ACTIVITY_TOPIC`` while the axis is
    on and the server's apps are installed, else ``None``."""
    from django.apps import apps

    from stapel_auth.conf import auth_settings

    if not auth_settings.AUTH_OAUTH_SERVER:
        return None
    if not (apps.is_installed("stapel_auth.oauth_server") and apps.is_installed("oauth2_provider")):
        return None
    topic = _config()["ACTIVITY_TOPIC"]
    return topic if isinstance(topic, str) and topic.strip() else None


def _count(outcome: str) -> None:
    from stapel_core.observability.metrics import counter

    counter(METRIC, labels={"outcome": outcome}, description="Access records consumed by the activity log, by outcome.")


def _drop(outcome: str, record: AccessRecord | None = None) -> str:
    _count(outcome)
    if record is None:
        log.info("oauth_server activity: record dropped (%s)", outcome)
    else:
        log.info(
            "oauth_server activity: record %s for connection %s from %s dropped (%s)",
            record.event_id, record.connection_id, record.service, outcome,
        )
    return outcome


def _lock_unavailable(exc: DatabaseError) -> bool:
    """*exc* is PostgreSQL giving up on a row lock (``lock_timeout``)."""
    cause = exc.__cause__
    return getattr(cause, "sqlstate", None) == "55P03" or getattr(cause, "pgcode", None) == "55P03"


def consume(event, now=None, *, wait: bool = True, budget: "_Budget | None" = None) -> str:
    """Count one access record, or drop it. Returns the outcome label
    (``stored``, ``duplicate`` or the reason it was dropped). A malformed or
    foreign record never raises: any error that is not the database's while
    judging or writing it is ``malformed`` (counted), and so is a value the
    database refuses (``DataError``). Any other database failure raises (the
    caller's bus redelivers, and the consumed id makes that safe). With
    *wait* false (the in-process subscriber, inside a resource request) the
    connection lock is waited for at most :data:`IN_PROCESS_LOCK_TIMEOUT`;
    past it the record is dropped (``busy``); and nothing is written inside
    a transaction of the caller: inside one, the record is consumed after
    its commit (``deferred``), and with autocommit off and no atomic block
    it is dropped (``manual_transaction``). *budget* is the wait the
    records deferred by one host transaction share on its commit."""
    if activity_topic() is None:
        return _drop("not_served")
    try:
        record = parse(event)
    except Exception:
        log.debug("oauth_server activity: an access record could not be read", exc_info=True)
        record = None
    if record is None:
        return _drop(MALFORMED)
    now = now or timezone.now()
    if record.occurred_at > now + FUTURE_SKEW:
        return _drop("future", record)
    if record.occurred_at < now - ACCEPT_WINDOW:
        return _drop("too_old", record)
    from django.db import connections as databases

    database = databases[connections._db()]
    if not wait:
        held = _caller_transaction(database)
        if held == "atomic":
            transaction.on_commit(
                functools.partial(handle_in_process, event, budget=_pending_budget(database)),
                using=connections._db(),
                robust=True,
            )
            return DEFERRED
        if held == "manual":
            _warn_manual()
            return _drop(MANUAL_TRANSACTION, record)
    outermost = database.get_autocommit() and not database.in_atomic_block
    queued, turn = None, False
    try:
        # Read before the queue and the lock (a mint row never changes;
        # erasure is caught by the connection checks under the lock): a
        # record without one (an unknown connection, a forged token) never
        # creates a queue, and the locked part stays short.
        mint = DelegatedMint.objects.filter(connection_id=record.connection_id, jti=record.jti).first()
        deadline = budget.start() if budget is not None else None
        if deadline is not None and _clock() >= deadline:
            _warn_busy(record, "lock")
            return _drop(BUSY, record)
        if not wait and mint is not None:
            queued = _join(record.connection_id)
            if queued.owner == threading.get_ident():
                return _drop(REENTRANT, record)
            if not _wait_turn(queued, deadline=deadline):
                _warn_busy(record, "queue")
                return _drop(BUSY, record)
            turn = True
        with transaction.atomic(using=connections._db()):
            outcome = _consume_locked(record, now, mint, wait=wait, outermost=outermost, deadline=deadline)
    except DataError:
        log.debug("oauth_server activity: the database refused a value of a record", exc_info=True)
        return _drop(MALFORMED, record)
    except DatabaseError as exc:
        if not wait and _lock_unavailable(exc):
            _warn_busy(record, "lock")
            return _drop(BUSY, record)
        raise
    except Exception:
        log.debug("oauth_server activity: a record could not be judged", exc_info=True)
        return _drop(MALFORMED, record)
    finally:
        if queued is not None:
            if turn:
                _leave(queued)
            _part(record.connection_id, queued)
    if outcome == STORED:
        _count(STORED)
        return STORED
    if outcome == AFTER_END:
        _count(AFTER_END)
        return AFTER_END
    return _drop(outcome, record)


def _caller_transaction(database) -> str | None:
    """``"atomic"`` while the caller holds an atomic block on *database*,
    ``"manual"`` with autocommit off (no atomic block, or one entered with
    autocommit already off: Django then commits nothing on its exit,
    ``commit_on_exit`` False, and runs no commit hook until autocommit is
    turned back on), else ``None``. A test case's own wrapping block is not
    the caller's (as Django's ``durable`` check reads it)."""
    if any(not getattr(block, "_from_testcase", False) for block in database.atomic_blocks):
        return "atomic" if database.commit_on_exit else "manual"
    if not database.in_atomic_block and not database.get_autocommit():
        return "manual"
    return None


class _Budget:
    """The wait the records deferred by one host transaction share on its
    commit: :data:`IN_PROCESS_LOCK_TIMEOUT` in all, counted from the first of
    them, so the wait for the deferred records is bounded by that however
    many the transaction deferred (a rate-limited forgetting batch may still
    run once per burst)."""

    __slots__ = ("deadline",)

    def __init__(self):
        self.deadline = None

    def start(self) -> float:
        if self.deadline is None:
            self.deadline = _clock() + IN_PROCESS_LOCK_TIMEOUT.total_seconds()
        return self.deadline


def _pending_budget(database) -> _Budget:
    """The budget of the records already deferred in the caller's open
    transaction (its commit hooks, ``run_on_commit``), or a new one."""
    for _sids, hook, _robust in database.run_on_commit:
        budget = getattr(hook, "keywords", {}).get("budget") if getattr(hook, "func", None) is handle_in_process else None
        if isinstance(budget, _Budget):
            return budget
    return _Budget()


def _warn_manual() -> None:
    """One WARNING per process or cache per :data:`ALARM_LOG_WINDOW` for
    records dropped ``manual_transaction`` (the counter counts each)."""
    if connections.claim_mark("stapel_auth:oauth_server:manual_transaction", int(ALARM_LOG_WINDOW.total_seconds())):
        log.warning(
            "oauth_server activity: a delegated read arrived with autocommit off and no atomic block (manual "
            "transaction management, unsupported by the in-process activity log): its access records are dropped "
            "(manual_transaction)"
        )


def _lock_connection(pk, *, wait: bool, outermost: bool, deadline: float | None = None):
    """The connection row, locked. Without *wait*, on PostgreSQL, in the
    consumer's own transaction (*outermost*: autocommit on and no atomic
    block when it began), the lock is waited for at most
    :data:`IN_PROCESS_LOCK_TIMEOUT` (``lock_timeout``, local to the
    transaction; a timeout raises ``OperationalError``, SQLSTATE 55P03) and
    the commit skips the wait for the WAL flush (``synchronous_commit =
    off``): the lock is held until the commit, and the flush is most of that
    time; a crash can lose the last records of the log (recent activity,
    never an audit trail), never corrupt it. Both settings end with that
    transaction. Anywhere else (the broker consumer, other databases, a test
    case's wrapping transaction) the lock is waited for as the backend
    waits, and no setting is touched. A *deadline* (a deferred record's
    share of its host transaction's bound) shortens the wait to what is left
    of it."""
    from django.db import connections as databases

    database = databases[connections._db()]
    if wait or not outermost or database.vendor != "postgresql":
        return connections.lock(pk)
    seconds = IN_PROCESS_LOCK_TIMEOUT.total_seconds()
    if deadline is not None:
        seconds = min(seconds, deadline - _clock())
    bound = f"{max(1, int(seconds * 1000))}ms"
    with database.cursor() as cursor:
        cursor.execute(
            "SELECT set_config('lock_timeout', %s, true), set_config('synchronous_commit', 'off', true)", [bound]
        )
    return connections.lock(pk)


#: The in-process queues of this process, by connection id: only while a
#: record of that connection holds or waits for its turn.
_queues: dict = {}
_queues_guard = threading.Lock()


class _Queue:
    """A connection's in-process queue: the lock its records take in turn,
    the thread holding the turn, how many turns have finished (the progress
    a waiter watches) and how many records hold or wait for a turn (the
    queue goes at none)."""

    __slots__ = ("lock", "owner", "done", "users", "skip_until")

    def __init__(self):
        self.lock = threading.Lock()
        self.owner = None
        self.done = 0
        self.users = 0
        self.skip_until = 0.0


def _join(connection_id) -> _Queue:
    """The queue the in-process records of *connection_id* wait on in this
    process, created when there is none; the caller counts as one of its
    users until :func:`_part`. Called only for a record whose token was
    minted for that connection."""
    connection_id = str(connection_id)
    with _queues_guard:
        queue = _queues.get(connection_id)
        if queue is None:
            queue = _queues[connection_id] = _Queue()
        queue.users += 1
        return queue


def _part(connection_id, queue: _Queue) -> None:
    """The caller is done with *queue*; the queue goes once no record holds
    or waits for it."""
    connection_id = str(connection_id)
    with _queues_guard:
        queue.users -= 1
        if queue.users <= 0 and _queues.get(connection_id) is queue:
            del _queues[connection_id]


#: The queue's clock (tests drive it).
_clock = time.monotonic


def _wait_turn(queue: _Queue, *, deadline: float | None = None) -> bool:
    """Take *queue*'s lock. False when no turn finished for
    :data:`IN_PROCESS_QUEUE_TIMEOUT` (a stall: until the next finished turn,
    for at most :data:`IN_PROCESS_QUEUE_STALL_SKIP`, the lock is only tried,
    never waited for), or after :data:`IN_PROCESS_QUEUE_LIMIT` in all, or at
    *deadline*."""
    stall = IN_PROCESS_QUEUE_TIMEOUT.total_seconds()
    began = _clock()
    if queue.skip_until > began:
        if not queue.lock.acquire(blocking=False):
            return False
        queue.skip_until = 0.0
        queue.owner = threading.get_ident()
        return True
    limit = began + IN_PROCESS_QUEUE_LIMIT.total_seconds()
    if deadline is not None:
        limit = min(limit, deadline)
    seen, moved = queue.done, began
    while True:
        now = _clock()
        left = min(moved + stall, limit) - now
        if left <= 0:
            if moved + stall <= limit:
                queue.skip_until = now + IN_PROCESS_QUEUE_STALL_SKIP.total_seconds()
            return False
        if queue.lock.acquire(timeout=min(left, stall / 4)):
            queue.owner = threading.get_ident()
            return True
        if queue.done != seen:
            seen, moved = queue.done, _clock()


def _leave(queue: _Queue) -> None:
    queue.owner = None
    queue.done += 1
    queue.skip_until = 0.0
    queue.lock.release()


def _warn_busy(record: AccessRecord, reason: str) -> None:
    """One WARNING per connection and *reason* (``lock``: the database row
    lock timed out; ``queue``: the in-process queue did not move) per
    :data:`ALARM_LOG_WINDOW` for records dropped ``busy`` (the counter counts
    each; the mark is :func:`connections.claim_mark`'s)."""
    if not connections.claim_mark(
        f"stapel_auth:oauth_server:busy:{reason}:{record.connection_id}", int(ALARM_LOG_WINDOW.total_seconds())
    ):
        return
    if reason == "lock":
        log.warning(
            "oauth_server activity: connection %s stayed locked by another transaction for more than %d ms during "
            "a delegated read: its access records are dropped (busy) while that lasts",
            record.connection_id, int(IN_PROCESS_LOCK_TIMEOUT.total_seconds() * 1000),
        )
    else:
        log.warning(
            "oauth_server activity: the in-process queue of connection %s did not move for %d ms (a record of it "
            "is stuck in this process): its access records are dropped (busy) while that lasts",
            record.connection_id, int(IN_PROCESS_QUEUE_TIMEOUT.total_seconds() * 1000),
        )


def _consume_locked(
    record: AccessRecord, now, mint, *, wait: bool = True, outermost: bool = False, deadline: float | None = None
) -> str:
    connection = _lock_connection(record.connection_id, wait=wait, outermost=outermost, deadline=deadline)
    if connection is None:
        return "unknown_connection"
    if str(connection.user_id) != record.user_id:
        return "foreign_user"
    if connection.client_id != record.actor:
        return "foreign_client"
    if connection.end_reason == connections.ACCOUNT_ERASED:
        return "erased"
    if mint is None:
        return "unknown_token"
    if not _service_bound(record.service, mint, connection):
        return "foreign_service"
    if record.occurred_at < mint.issued_at - CLOCK_SKEW:
        return "before_token"
    if ConsumedAccessRecord.objects.filter(event_id=record.event_id).exists():
        return DUPLICATE
    ConsumedAccessRecord.objects.create(event_id=record.event_id, consumed_at=now)
    if connection.status == Connection.ENDED and record.occurred_at > _last_possible_read(connection):
        # Judged before the token's own lifetime: a service that claims an
        # admitted read this late is the alarm, whatever the token said.
        if record.outcome == ConnectionActivity.OK:
            _alarm(connection, record)
            return AFTER_END
        return "late"
    if record.occurred_at > mint.expires_at + CLOCK_SKEW:
        return "after_token"
    _upsert(connection, record, now)
    return STORED


def _alarm(connection, record: AccessRecord) -> None:
    """The ERROR line of an admitted read after the end, at most once per
    connection per :data:`ALARM_LOG_WINDOW` (the counter counts each)."""
    first = connections.claim_mark(
        f"stapel_auth:oauth_server:after_end:{connection.pk}", int(ALARM_LOG_WINDOW.total_seconds())
    )
    log_at = log.error if first else log.info
    log_at(
        "oauth_server activity: ALARM: %s answered an admitted read for connection %s at %s, "
        "after it ended at %s (%s); its delegated tokens should have been refused",
        record.service, connection.pk, record.occurred_at.isoformat(),
        connection.ended_at.isoformat(), connection.end_reason,
    )


def _service_bound(service: str, mint, connection) -> bool:
    """*service* is bound to the resource the token was minted for, and
    the connection granted that resource."""
    config = _config()
    resource = (config["RESOURCE_SERVERS"] or {}).get(mint.resource_server)
    if not resource:
        return False
    bound = (config["ACTIVITY_SERVICES"] or {}).get(service) or ()
    return resource in bound and resource in (connection.resources or [])


def _last_possible_read(connection) -> datetime:
    lifetime = timedelta(seconds=_config()["DELEGATION_LIFETIME_SECONDS"])
    return connection.ended_at + lifetime + CLOCK_SKEW


def _upsert(connection, record: AccessRecord, now) -> None:
    at = min(record.occurred_at, now)
    bucket = at.astimezone(dt_timezone.utc).replace(second=0, microsecond=0)
    key = {
        "connection": connection,
        "bucket": bucket,
        "service": record.service,
        "route": record.route,
        "object_id": record.object_id,
        "workspace_id": record.workspace_id,
        "outcome": record.outcome,
    }
    if _bump(key, at):
        return
    opened = (
        ConnectionActivity.objects.filter(connection_id=connection.pk, bucket=bucket)
        .exclude(outcome=ConnectionActivity.OVERFLOW)
        .count()
    )
    if opened >= _config()["ACTIVITY_MAX_NEW_ROWS_PER_MINUTE"]:
        key = {
            "connection": connection,
            "bucket": bucket,
            "service": "",
            "route": "",
            "object_id": "",
            "workspace_id": "",
            "outcome": ConnectionActivity.OVERFLOW,
        }
        if _bump(key, at):
            return
    if _insert(key, at):
        _trim(connection)


def _insert(key: dict, at) -> bool:
    """Insert the row *key*; True when this call inserted it (a concurrent
    insert of the same key is counted on instead)."""
    try:
        with transaction.atomic(using=connections._db()):
            ConnectionActivity.objects.create(**key, count=1, first_at=at, last_at=at)
    except IntegrityError:
        _bump(key, at)
        return False
    return True


def _bump(key: dict, at) -> bool:
    return bool(
        ConnectionActivity.objects.filter(**key).update(
            count=F("count") + 1, first_at=Least(F("first_at"), at), last_at=Greatest(F("last_at"), at)
        )
    )


def _trim(connection) -> None:
    """Keep the connection's newest ``ACTIVITY_MAX_ROWS_PER_CONNECTION``
    rows by insertion (pk), never by a time a publisher supplied; count what
    goes on the (locked) connection."""
    cap = _config()["ACTIVITY_MAX_ROWS_PER_CONNECTION"]
    excess = list(
        ConnectionActivity.objects.filter(connection_id=connection.pk)
        .order_by("-pk")
        .values_list("pk", "last_at")[cap : cap + TRIM_BATCH]
    )
    if not excess:
        return
    deleted, _ = ConnectionActivity.objects.filter(pk__in=[pk for pk, _ in excess]).delete()
    latest = max(last_at for _, last_at in excess)
    if connection.activity_trimmed_last_at is not None:
        latest = max(latest, connection.activity_trimmed_last_at)
    connection.activity_trimmed += deleted
    connection.activity_trimmed_last_at = latest
    Connection.objects.filter(pk=connection.pk).update(
        activity_trimmed=connection.activity_trimmed, activity_trimmed_last_at=latest
    )


def handle_in_process(event, *, budget: _Budget | None = None) -> None:
    """The in-process subscriber: never lets a failure reach the publisher
    (the resource service's response), waits for a connection lock at most
    :data:`IN_PROCESS_LOCK_TIMEOUT` (then drops the record, ``busy``),
    writes nothing inside its caller's transaction (``deferred`` to its
    commit, or ``manual_transaction``), and forgets at most one batch when
    forgetting is due."""
    try:
        if consume(event, wait=False, budget=budget) not in (DEFERRED, MANUAL_TRANSACTION):
            forget_if_due(max_batches=1)
    except Exception:
        _count("failed")
        log.exception("oauth_server activity: an access record could not be counted")


def ensure_in_process_consumer() -> bool:
    """Subscribe :func:`handle_in_process` to the activity topic when it is
    served (``activity_topic``); idempotent. True when subscribed."""
    from stapel_core.bus import subscribe_in_process

    topic = activity_topic()
    if topic is None:
        return False
    subscribe_in_process(topic, handle_in_process)
    return True


def forget_consumed(now=None, *, batch: int | None = None) -> int:
    """Delete one batch of consumed ids older than the accept window, by
    ``consumed_at``. Returns how many went."""
    now = now or timezone.now()
    stale = list(
        ConsumedAccessRecord.objects.filter(consumed_at__lt=now - ACCEPT_WINDOW - FUTURE_SKEW)
        .order_by("consumed_at")
        .values_list("pk", flat=True)[: batch or FORGET_BATCH]
    )
    if stale:
        ConsumedAccessRecord.objects.filter(pk__in=stale).delete()
    return len(stale)


def forget_rows(now=None, *, batch: int | None = None) -> int:
    """Delete one batch of activity rows opened before ``RETENTION_DAYS``,
    skipping rows the consumer holds. Returns how many went."""
    now = now or timezone.now()
    with transaction.atomic(using=connections._db()):
        stale = list(
            ConnectionActivity.objects.select_for_update(skip_locked=True)
            .filter(bucket__lt=now - connections.retention())
            .values_list("pk", flat=True)[: batch or FORGET_BATCH]
        )
        if stale:
            ConnectionActivity.objects.filter(pk__in=stale).delete()
    return len(stale)


def forget_expired(now=None, max_batches: int | None = None) -> int:
    """Forget consumed ids past the accept window and activity rows past the
    retention, in batches of :data:`FORGET_BATCH`, until none is left (or
    *max_batches* of each ran). Returns how many rows went."""
    now = now or timezone.now()
    gone = 0
    for forget in (forget_consumed, forget_rows):
        rounds = 0
        while max_batches is None or rounds < max_batches:
            rounds += 1
            deleted = forget(now, batch=FORGET_BATCH)
            gone += deleted
            if deleted < FORGET_BATCH:
                break
    return gone


#: Records consumed and the monotonic time of the last forgetting, per process.
_forget_state = {"records": 0, "at": time.monotonic()}


def forget_if_due(max_batches: int | None = None) -> int:
    """Run :func:`forget_expired` every :data:`FORGET_EVERY_RECORDS` calls or
    when :data:`FORGET_INTERVAL` has passed since the last run; the consumers
    call it after each record. Returns how many rows went."""
    _forget_state["records"] += 1
    elapsed = time.monotonic() - _forget_state["at"]
    if _forget_state["records"] < FORGET_EVERY_RECORDS and elapsed < FORGET_INTERVAL.total_seconds():
        return 0
    _forget_state["records"] = 0
    _forget_state["at"] = time.monotonic()
    return forget_expired(max_batches=max_batches)
