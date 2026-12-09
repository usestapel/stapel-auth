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
  a connection);
- its user is the record's ``user_id`` and its client the record's ``actor``;
- the record's ``jti`` is a delegated token minted for THIS connection
  (``DelegatedMint``): a publisher cannot write for a connection whose token
  it never saw;
- the record's ``service`` is bound (``ACTIVITY_SERVICES``) to the resource
  the token was minted for, and that resource is one the connection granted.

What the bus cannot tell: who published. A service allowed to publish to the
topic that saw a connection's token can claim another bound service's name
for it. Anything else is dropped, counted
(``stapel_auth_oauth_activity_total{outcome=...}``) and logged at INFO.

**What is stored**: the connection, the minute, the service, the route name
(the resolver's ``view_name``, ``[A-Za-z0-9_.:-]``, at most 128), the first
UUID path parameter that is not ``workspace_id``, the workspace id the
request named (path or query ``workspace_id``), the outcome (``ok`` below
400, ``refused`` for 401/403, ``error`` otherwise) and counts with first and
last times. Never the method, query values, titles, addresses, user agents,
tokens or token ids.

**Idempotent**: a record's ``event_id`` is remembered
(``ConsumedAccessRecord``) for :data:`ACCEPT_WINDOW`, and a record older than
that is not accepted at all, so a redelivery is never counted twice.

**Late records**: one after the connection ended is kept while it could
still be a read made before the end (``ended_at`` + ``DELEGATION_LIFETIME_SECONDS``
+ :data:`CLOCK_SKEW`). An ``ok`` read later than that means a revoked token
was admitted: it is not stored, it is logged at ERROR and counted
(``outcome="after_end"``). That counter is an alarm.

**Volume**: at most ``ACTIVITY_MAX_ROWS_PER_CONNECTION`` rows per connection,
the oldest trimmed when a new row is written. Write cost per delegated
request: one connection row lock, one mint lookup, one consumed-id insert,
one row update (or insert, plus a bounded trim query), one commit.

**Lock order**: the connection row first, then this module's rows; the
consumer never takes a connection lock while holding an activity row.
"""
from __future__ import annotations

import logging
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as dt_timezone

from django.db import IntegrityError, transaction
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
#: Prometheus counter of consumed records by outcome.
METRIC = "stapel_auth_oauth_activity_total"

STORED = "stored"
DUPLICATE = "duplicate"
AFTER_END = "after_end"

_ROUTE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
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
    if not isinstance(value, str) or not value or len(value) > limit or "\x00" in value:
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
    jti = _text(payload.get("jti"), 64)
    outcome = _outcome(payload.get("status"))
    if not (event_id and connection_id and user_id and actor and jti and occurred and outcome):
        return None
    if not isinstance(service, str) or not SERVICE_PATTERN.fullmatch(service):
        return None
    try:
        occurred_at = datetime.fromisoformat(occurred)
    except ValueError:
        return None
    if occurred_at.tzinfo is None:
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


def consume(event, now=None) -> str:
    """Count one access record, or drop it. Returns the outcome label
    (``stored``, ``duplicate`` or the reason it was dropped). A malformed or
    foreign record never raises; a database failure does (the caller's bus
    redelivers, and the consumed id makes that safe)."""
    if activity_topic() is None:
        return _drop("not_served")
    record = parse(event)
    if record is None:
        return _drop("malformed")
    now = now or timezone.now()
    if record.occurred_at > now + FUTURE_SKEW:
        return _drop("future", record)
    if record.occurred_at < now - ACCEPT_WINDOW:
        return _drop("too_old", record)
    with transaction.atomic(using=connections._db()):
        outcome = _consume_locked(record, now)
    if outcome == STORED:
        _count(STORED)
        return STORED
    if outcome == AFTER_END:
        _count(AFTER_END)
        return AFTER_END
    return _drop(outcome, record)


def _consume_locked(record: AccessRecord, now) -> str:
    connection = connections.lock(record.connection_id)
    if connection is None:
        return "unknown_connection"
    if str(connection.user_id) != record.user_id:
        return "foreign_user"
    if connection.client_id != record.actor:
        return "foreign_client"
    if connection.end_reason == connections.ACCOUNT_ERASED:
        return "erased"
    mint = DelegatedMint.objects.filter(connection_id=connection.pk, jti=record.jti).first()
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
        if record.outcome == ConnectionActivity.OK:
            log.error(
                "oauth_server activity: ALARM: %s answered an admitted read for connection %s at %s, "
                "after it ended at %s (%s); its delegated tokens should have been refused",
                record.service, connection.pk, record.occurred_at.isoformat(),
                connection.ended_at.isoformat(), connection.end_reason,
            )
            return AFTER_END
        return "late"
    _upsert(connection, record)
    return STORED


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


def _upsert(connection, record: AccessRecord) -> None:
    bucket = record.occurred_at.astimezone(dt_timezone.utc).replace(second=0, microsecond=0)
    key = {
        "connection": connection,
        "bucket": bucket,
        "service": record.service,
        "route": record.route,
        "object_id": record.object_id,
        "workspace_id": record.workspace_id,
        "outcome": record.outcome,
    }
    at = record.occurred_at
    if _bump(key, at):
        return
    try:
        with transaction.atomic(using=connections._db()):
            ConnectionActivity.objects.create(**key, count=1, first_at=at, last_at=at)
    except IntegrityError:
        _bump(key, at)
        return
    _trim(connection)


def _bump(key: dict, at) -> bool:
    return bool(
        ConnectionActivity.objects.filter(**key).update(
            count=F("count") + 1, first_at=Least(F("first_at"), at), last_at=Greatest(F("last_at"), at)
        )
    )


def _trim(connection) -> None:
    cap = _config()["ACTIVITY_MAX_ROWS_PER_CONNECTION"]
    excess = list(
        ConnectionActivity.objects.filter(connection_id=connection.pk)
        .order_by("-bucket", "-pk")
        .values_list("pk", flat=True)[cap : cap + TRIM_BATCH]
    )
    if excess:
        ConnectionActivity.objects.filter(pk__in=excess).delete()


def handle_in_process(event) -> None:
    """The in-process subscriber: never lets a failure reach the publisher
    (the resource service's response)."""
    try:
        consume(event)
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


def forget_consumed(now=None) -> int:
    """Delete consumed ids older than the accept window (bounded)."""
    now = now or timezone.now()
    stale = list(
        ConsumedAccessRecord.objects.filter(consumed_at__lt=now - ACCEPT_WINDOW - FUTURE_SKEW).values_list(
            "pk", flat=True
        )[: connections.SWEEP_LIMIT]
    )
    if stale:
        ConsumedAccessRecord.objects.filter(pk__in=stale).delete()
    return len(stale)
