"""Activity log: what a connected application read through a connection.

The records are real: a resource service next to the auth service admits the
delegated token this server minted (stapel-core's ``JWTCookieAuthentication``)
and stapel-core's ``DelegationAccessMiddleware`` publishes the access record
on the in-process bus, which delivers it to the consumer this package
subscribes. Ownership comes from ``Connection.user`` and the mint, never
from the record.
"""
from __future__ import annotations

import logging
import time
import uuid
from datetime import timedelta

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection as db_connection  # noqa: E402
from django.test import Client, override_settings  # noqa: E402
from django.test.utils import CaptureQueriesContext  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    RESOURCE,
    RESOURCE_SERVER_ID,
    SECOND_RESOURCE,
    full_flow,
    make_application,
    provider_settings,
    sign_in_tracked,
)
from stapel_auth.tests.test_oauth_server_connections import (  # noqa: E402
    DELEGATED_SCOPE,
    EXCHANGE_CONFIG,
    OTHER_RS,
    OTHER_RS_SECRET,
    RS_SECRET,
    _mint,
)

user = support.user

pytestmark = pytest.mark.django_db

URLCONF = "stapel_auth.tests.oauth_server_activity_urls"
ACTIVITY = "/auth/api/v1/connections/activity/"
SERVICE = "docs-service"
TOPIC = "auth.delegation-access"
ACTIVITY_CONFIG = {**EXCHANGE_CONFIG, "ACTIVITY_TOPIC": TOPIC, "ACTIVITY_SERVICES": {SERVICE: [RESOURCE]}}
MIDDLEWARE = "stapel_core.django.jwt.delegation_access.DelegationAccessMiddleware"
#: What the resource service admits delegated tokens on.
RESOURCE_SIDE = {
    "ACCEPT": True,
    "SCOPES": {DELEGATED_SCOPE: {"paths": [r"/docs/.*"]}},
    "ACCESS_TOPIC": TOPIC,
    "ACCESS_QUERY_KEYS": ["workspace_id", "q"],
}
MARKER = "secret-marker-7f3a"


def _configure(settings, config):
    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": dict(config),
    }
    settings.OAUTH2_PROVIDER = provider_settings(config)


@pytest.fixture
def server(settings):
    from stapel_core.bus import unsubscribe_in_process

    from stapel_auth.oauth_server import activity

    _configure(settings, ACTIVITY_CONFIG)
    settings.ROOT_URLCONF = URLCONF
    settings.LOGIN_URL = "/signin/"
    settings.SERVICE_NAME = SERVICE
    settings.MIDDLEWARE = [*settings.MIDDLEWARE, MIDDLEWARE]
    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret=RS_SECRET, redirect_uris=())
    make_application(client_id=OTHER_RS, confidential=True, secret=OTHER_RS_SECRET, redirect_uris=())
    assert activity.ensure_in_process_consumer() is True
    yield settings
    unsubscribe_in_process(TOPIC, activity.handle_in_process)


@pytest.fixture
def published(server):
    """Every access record published on the topic, as the consumer got it."""
    from stapel_core.bus import subscribe_in_process, unsubscribe_in_process

    seen = []
    subscribe_in_process(TOPIC, seen.append)
    yield seen
    unsubscribe_in_process(TOPIC, seen.append)


def _browser(person):
    jar = Client()
    jar.first_party_session = sign_in_tracked(jar, person)
    return jar


@pytest.fixture
def browser(user, server):
    return _browser(user)


@pytest.fixture
def app(db):
    return make_application()


@pytest.fixture
def other(db):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.create_user(username="other-owner", email="other@example.com", password="x" * 16)


def _read(token, path, **query):
    """A delegated read on the resource service."""
    with override_settings(STAPEL_DELEGATION=RESOURCE_SIDE):
        return Client(HTTP_AUTHORIZATION=f"Bearer {token}", HTTP_USER_AGENT=f"agent-{MARKER}").get(path, query)


def _connection(person):
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects.get(user=person, status="active")


def _rows(**filters):
    from stapel_auth.oauth_server.models import ConnectionActivity

    return list(ConnectionActivity.objects.filter(**filters).order_by("pk"))


def _connected(browser, app):
    """A live connection and a delegated token minted for it."""
    return _mint(full_flow(browser, app))


def _forge(event, **payload):
    """The same record with *payload* changed and a fresh event id."""
    from stapel_core.bus import Event

    body = {**event.payload, "event_id": str(uuid.uuid4()), **payload}
    body = {key: value for key, value in body.items() if value is not _DROP}
    return Event(event_type=event.event_type, service=event.service, payload=body, event_id=body.get("event_id"))


_DROP = object()


@pytest.fixture
def record(server, browser, app, user, published):
    """One real access record for the user's connection, consumed."""
    token = _connected(browser, app)
    document = uuid.uuid4()
    response = _read(token, f"/docs/{document}/")
    assert response.status_code == 200, response.content
    assert len(published) == 1
    return published[0]


@pytest.fixture
def counter(monkeypatch):
    from stapel_core.observability import metrics

    seen = []
    real = metrics.counter

    def spy(name, value=1, labels=None, **kwargs):
        seen.append((name, (labels or {}).get("outcome")))
        return real(name, value, labels=labels, **kwargs)

    monkeypatch.setattr(metrics, "counter", spy)
    return lambda: [outcome for name, outcome in seen if name == "stapel_auth_oauth_activity_total"]


# ---------------------------------------------------------------- a real record


def test_a_real_access_record_is_counted(server, browser, app, user, published):
    from stapel_auth.oauth_server.models import ConnectionActivity

    token = _connected(browser, app)
    document, workspace = uuid.uuid4(), uuid.uuid4()
    response = _read(token, f"/docs/{document}/", workspace_id=str(workspace), q=MARKER)
    assert response.status_code == 200, response.content
    [event] = published
    assert event.event_type == "delegation.access"
    assert event.payload["service"] == SERVICE
    assert event.payload["connection_id"] == str(_connection(user).pk)
    [row] = _rows()
    assert (row.connection_id, row.service, row.route, row.object_id, row.workspace_id, row.outcome, row.count) == (
        _connection(user).pk, SERVICE, "docs-detail", str(document), str(workspace), ConnectionActivity.OK, 1
    )
    assert row.bucket == row.first_at.replace(second=0, microsecond=0)


def test_reads_in_one_minute_are_one_row(server, browser, app, user, published):
    token = _connected(browser, app)
    document = uuid.uuid4()
    for _ in range(3):
        assert _read(token, f"/docs/{document}/").status_code == 200
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    rows = _rows()
    assert sorted(row.count for row in rows) == [1, 3]
    assert len(published) == 4


def test_a_scope_refusal_and_an_error_are_counted_as_such(server, browser, app, user, published):
    token = _connected(browser, app)
    assert _read(token, f"/private/{uuid.uuid4()}/").status_code == 403
    assert _read(token, f"/docs/{uuid.uuid4()}/broken/").status_code == 500
    assert {(row.route, row.outcome) for row in _rows()} == {("private-detail", "refused"), ("docs-broken", "error")}


def test_nothing_but_identifiers_is_stored(server, browser, app, user, published):
    """Query text, the method, the token id, the user agent: none of it is a
    column, and none of it is in any stored value."""
    from stapel_auth.oauth_server.models import ConnectionActivity, ConsumedAccessRecord

    token = _connected(browser, app)
    _read(token, f"/docs/{uuid.uuid4()}/", q=MARKER)
    _read(token, "/docs/", q=MARKER, workspace_id=MARKER)
    [first, second] = published
    assert first.payload["query"] == {}, "core never sends text; the next record carries it anyway"
    from stapel_auth.oauth_server.activity import consume

    forged = _forge(
        first,
        query={"q": MARKER, "workspace_id": MARKER},
        path_params={"title": MARKER, "document_id": first.payload["path_params"]["document_id"]},
        title=MARKER,
        ip="203.0.113.7",
        user_agent=MARKER,
    )
    assert consume(forged) == "stored"
    assert {f.name for f in ConnectionActivity._meta.get_fields()} == {
        "id", "connection", "bucket", "service", "route", "object_id", "workspace_id", "outcome", "count",
        "first_at", "last_at",
    }
    assert {f.name for f in ConsumedAccessRecord._meta.get_fields()} == {"id", "event_id", "consumed_at"}
    stored = [str(value) for row in ConnectionActivity.objects.values() for value in row.values()]
    stored += [str(value) for row in ConsumedAccessRecord.objects.values() for value in row.values()]
    for secret in (MARKER, first.payload["jti"], "GET", "203.0.113.7"):
        assert not any(secret in value for value in stored), secret
    assert second.payload["route"] == "docs-list"


# ---------------------------------------------------------------- idempotence


def test_a_redelivered_record_is_counted_once(record, counter):
    from stapel_auth.oauth_server.activity import consume

    assert consume(record) == "duplicate"
    assert consume(record) == "duplicate"
    assert [row.count for row in _rows()] == [1]
    assert counter() == ["duplicate", "duplicate"]


def test_the_event_id_is_what_dedupes(record):
    """Inversion: the same record under a fresh event id is counted."""
    from stapel_auth.oauth_server.activity import consume

    assert consume(_forge(record)) == "stored"
    assert [row.count for row in _rows()] == [2]


# ---------------------------------------------------------------- ownership


def _second_connection(other, app):
    """Another user's live connection and a token minted for it."""
    token = _connected(_browser(other), app)
    return _connection(other), token


def test_a_record_naming_another_users_connection_is_dropped(record, other, app, user, counter):
    from stapel_auth.oauth_server.activity import consume

    theirs, _ = _second_connection(other, app)
    assert consume(_forge(record, connection_id=str(theirs.pk))) == "foreign_user"
    assert consume(_forge(record, connection_id=str(uuid.uuid4()))) == "unknown_connection"
    assert consume(_forge(record, user_id=str(other.pk))) == "foreign_user"
    assert [(row.connection_id, row.count) for row in _rows()] == [(_connection(user).pk, 1)]
    assert counter() == ["foreign_user", "unknown_connection", "foreign_user"]


def test_a_record_with_the_owners_claims_on_their_connection_is_counted(record, other, app):
    """Inversion: the other user's own record, with their token, is counted
    on their connection (the drops above are the ownership rule's)."""
    from stapel_auth.oauth_server.activity import consume

    theirs, _ = _second_connection(other, app)
    jti = _jti(theirs)
    assert consume(_forge(record, connection_id=str(theirs.pk), user_id=str(other.pk), jti=jti)) == "stored"
    assert {row.connection_id for row in _rows()} == {_connection(record_user(record)).pk, theirs.pk}


def record_user(record):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.get(pk=record.payload["user_id"])


def _jti(connection):
    from stapel_auth.oauth_server.models import DelegatedMint

    return DelegatedMint.objects.get(connection=connection).jti


def test_a_record_from_another_client_is_dropped(record):
    from stapel_auth.oauth_server.activity import consume

    assert consume(_forge(record, actor="some-other-client")) == "foreign_client"
    assert [row.count for row in _rows()] == [1]


def test_a_token_not_minted_for_the_connection_is_dropped(record, other, app):
    from stapel_auth.oauth_server.activity import consume

    theirs, _ = _second_connection(other, app)
    assert consume(_forge(record, jti=_jti(theirs))) == "unknown_token"
    assert consume(_forge(record, jti="never-minted")) == "unknown_token"
    assert [row.count for row in _rows()] == [1]


def test_a_service_not_bound_to_the_tokens_resource_is_dropped(record, settings, user):
    from stapel_auth.oauth_server.activity import consume
    from stapel_auth.oauth_server.models import DelegatedMint

    assert consume(_forge(record, service="files-service")) == "foreign_service"
    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_SERVICES": {SERVICE: [SECOND_RESOURCE]}})
    assert consume(_forge(record)) == "foreign_service"
    _configure(settings, ACTIVITY_CONFIG)
    mint = DelegatedMint.objects.get(jti=record.payload["jti"])
    mint.resource_server = OTHER_RS  # serves SECOND_RESOURCE, which the connection never granted
    mint.save()
    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_SERVICES": {SERVICE: [RESOURCE, SECOND_RESOURCE]}})
    assert consume(_forge(record)) == "foreign_service"
    assert [row.count for row in _rows()] == [1]


def test_a_bound_service_is_counted(record, settings):
    """Inversion of the binding: a second service bound to the same resource."""
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_SERVICES": {SERVICE: [RESOURCE], "files-service": [RESOURCE]}})
    assert consume(_forge(record, service="files-service")) == "stored"
    assert sorted(row.service for row in _rows()) == ["docs-service", "files-service"]


def test_a_record_before_its_token_is_dropped(record):
    from stapel_auth.oauth_server.activity import consume
    from stapel_auth.oauth_server.models import DelegatedMint

    issued = DelegatedMint.objects.get(jti=record.payload["jti"]).issued_at
    assert consume(_forge(record, occurred_at=(issued - timedelta(minutes=2)).isoformat())) == "before_token"
    assert consume(_forge(record, occurred_at=(issued - timedelta(seconds=10)).isoformat())) == "stored"


def test_the_consumer_never_creates_or_changes_a_connection(record, user):
    from stapel_auth.oauth_server.activity import consume
    from stapel_auth.oauth_server.models import Connection

    before = list(Connection.objects.values())
    consume(_forge(record))
    consume(_forge(record, connection_id=str(uuid.uuid4())))
    assert list(Connection.objects.values()) == before


# ---------------------------------------------------------------- untrusted input


@pytest.mark.parametrize(
    "change",
    [
        {"event_id": "not-a-uuid"},
        {"event_id": _DROP},
        {"connection_id": "x" * 40},
        {"connection_id": 7},
        {"service": "a" * 65},
        {"service": "docs service"},
        {"service": None},
        {"occurred_at": "2026-12-09T10:00:00"},
        {"occurred_at": "yesterday"},
        {"occurred_at": "9" * 100},
        {"status": "200"},
        {"status": True},
        {"status": 99},
        {"jti": "j" * 65},
        {"actor": None},
        {"user_id": True},
        {"user_id": "u\x00"},
    ],
    ids=lambda change: next(iter(change)) + "=" + repr(next(iter(change.values())))[:12],
)
def test_a_malformed_record_is_dropped(record, change):
    from stapel_auth.oauth_server.activity import consume

    assert consume(_forge(record, **change)) == "malformed"
    assert [row.count for row in _rows()] == [1]


@pytest.mark.parametrize(
    "change, route, object_id, workspace_id",
    [
        ({"route": "r" * 129}, "", "<doc>", ""),
        ({"route": "<script>"}, "", "<doc>", ""),
        ({"route": None}, "", "<doc>", ""),
        ({"path_params": {"document_id": "<b>not-a-uuid</b>"}}, "docs-detail", "", ""),
        ({"path_params": None, "query": None}, "docs-detail", "", ""),
        ({"path_params": ["x"], "query": "workspace_id=1"}, "docs-detail", "", ""),
        ({"path_params": {"document_id": 42}}, "docs-detail", "", ""),
        ({"path_params": {"workspace_id": "<ws>", "document_id": "<doc>"}}, "docs-detail", "<doc>", "<ws>"),
        ({"query": {"workspace_id": "<ws>"}}, "docs-detail", "<doc>", "<ws>"),
        ({"query": {"workspace_id": "W" * 36}}, "docs-detail", "<doc>", ""),
    ],
)
def test_untrusted_parts_are_bounded_or_left_out(record, change, route, object_id, workspace_id):
    from stapel_auth.oauth_server.activity import consume

    document = record.payload["path_params"]["document_id"]
    workspace = str(uuid.uuid4())

    def fill(value):
        if isinstance(value, dict):
            return {key: fill(item) for key, item in value.items()}
        return {"<doc>": document, "<ws>": workspace}.get(value, value) if isinstance(value, str) else value

    assert consume(_forge(record, **fill(change))) == "stored"
    newest = _rows()[-1] if len(_rows()) > 1 else _rows()[0]
    assert (newest.route, newest.object_id, newest.workspace_id) == tuple(fill(v) for v in (route, object_id, workspace_id))


@pytest.mark.parametrize(
    "status, outcome",
    [(200, "ok"), (204, "ok"), (302, "ok"), (304, "ok"), (401, "refused"), (403, "refused"), (400, "error"),
     (404, "error"), (429, "error"), (500, "error"), (503, "error")],
)
def test_the_outcome_follows_the_status(record, status, outcome):
    from stapel_auth.oauth_server.activity import consume

    assert consume(_forge(record, status=status, path_params={"document_id": str(uuid.uuid4())})) == "stored"
    assert _rows()[-1].outcome == outcome


def test_a_record_of_another_type_is_dropped(record):
    from stapel_core.bus import Event

    from stapel_auth.oauth_server.activity import consume

    assert consume(Event(event_type="delegation.other", service=SERVICE, payload=dict(record.payload))) == "malformed"
    assert consume(Event(event_type="delegation.access", service=SERVICE, payload=["x"])) == "malformed"
    assert consume(object()) == "malformed"


def test_a_record_from_the_future_or_too_old_is_dropped(record):
    from stapel_auth.oauth_server.activity import ACCEPT_WINDOW, FUTURE_SKEW, consume

    now = timezone.now()
    assert consume(_forge(record, occurred_at=(now + FUTURE_SKEW + timedelta(minutes=1)).isoformat()), now=now) == "future"
    assert consume(_forge(record), now=now + ACCEPT_WINDOW + timedelta(minutes=1)) == "too_old"
    assert consume(_forge(record), now=now + FUTURE_SKEW) == "stored"


# ---------------------------------------------------------------- after the end


def _end(person, reason="user_revoked"):
    from stapel_auth.oauth_server.connections import end_connection

    row = _connection(person)
    end_connection(row, reason)
    row.refresh_from_db()
    return row


def test_a_read_made_before_the_end_and_delivered_after_it_is_counted(record, user):
    from stapel_auth.oauth_server.activity import consume

    ended = _end(user)
    within = ended.ended_at + timedelta(seconds=ACTIVITY_CONFIG.get("DELEGATION_LIFETIME_SECONDS", 300))
    assert consume(_forge(record, occurred_at=(ended.ended_at - timedelta(seconds=5)).isoformat())) == "stored"
    assert consume(_forge(record, occurred_at=within.isoformat()), now=within) == "stored"
    assert sum(row.count for row in _rows()) == 3


def test_an_admitted_read_after_the_end_is_an_alarm(record, user, caplog, counter):
    from stapel_auth.oauth_server.activity import CLOCK_SKEW, consume

    ended = _end(user)
    late = ended.ended_at + timedelta(seconds=300) + CLOCK_SKEW + timedelta(seconds=1)
    with caplog.at_level(logging.INFO, logger="stapel_auth.oauth_server.activity"):
        assert consume(_forge(record, occurred_at=late.isoformat()), now=late) == "after_end"
        assert consume(_forge(record, occurred_at=late.isoformat(), status=403), now=late) == "late"
    alarms = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(alarms) == 1 and "ALARM" in alarms[0].getMessage()
    assert counter() == ["after_end", "late"]
    assert sum(row.count for row in _rows()) == 1
    assert _connection_row(ended.pk).status == "ended"


def _connection_row(pk):
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects.get(pk=pk)


def test_the_alarm_follows_the_delegated_lifetime(record, user, settings):
    """Inversion: with a shorter delegated lifetime the same read is late."""
    from stapel_auth.oauth_server.activity import CLOCK_SKEW, consume

    ended = _end(user)
    at = ended.ended_at + timedelta(seconds=60) + CLOCK_SKEW + timedelta(seconds=1)
    assert consume(_forge(record, occurred_at=at.isoformat()), now=at) == "stored"
    _configure(settings, {**ACTIVITY_CONFIG, "DELEGATION_LIFETIME_SECONDS": 60})
    assert consume(_forge(record, occurred_at=at.isoformat()), now=at) == "after_end"


# ---------------------------------------------------------------- erasure


def test_erasure_takes_the_activity_and_a_late_record_recreates_nothing(record, user):
    from stapel_auth.oauth_server.activity import consume
    from stapel_auth.oauth_server.connections import erase_for_user
    from stapel_auth.oauth_server.models import Connection, ConnectionActivity

    assert ConnectionActivity.objects.count() == 1
    erase_for_user(user.pk)
    assert ConnectionActivity.objects.count() == 0
    assert consume(_forge(record)) == "unknown_connection"
    assert consume(record) == "unknown_connection"
    assert (Connection.objects.count(), ConnectionActivity.objects.count()) == (0, 0)


def test_deleting_the_user_takes_the_activity(record, user):
    from stapel_auth.oauth_server.activity import consume
    from stapel_auth.oauth_server.models import Connection, ConnectionActivity

    user.delete()
    assert (Connection.objects.count(), ConnectionActivity.objects.count()) == (0, 0)
    assert consume(_forge(record)) == "unknown_connection"
    assert ConnectionActivity.objects.count() == 0


def test_an_erased_connection_still_present_takes_no_record(record, user):
    """Between the end and the deletion of an erasure the row is there,
    ended ``account_erased``: no record is written for it."""
    from stapel_auth.oauth_server.activity import consume

    ended = _end(user, "account_erased")
    assert consume(_forge(record, occurred_at=ended.ended_at.isoformat())) == "erased"
    assert sum(row.count for row in _rows()) == 1


# ---------------------------------------------------------------- retention


def _old_rows(connection, days, n=1):
    from stapel_auth.oauth_server.models import ConnectionActivity

    at = (timezone.now() - timedelta(days=days)).replace(second=0, microsecond=0)
    return ConnectionActivity.objects.bulk_create(
        ConnectionActivity(
            connection=connection, bucket=at - timedelta(minutes=i), service=SERVICE, outcome="ok",
            object_id=str(uuid.uuid4()),
            first_at=at, last_at=at,
        )
        for i in range(n)
    )


def test_the_purge_deletes_old_activity_and_never_ends_a_connection(record, user, other, app):
    from stapel_auth.oauth_server.connections import purge_retained
    from stapel_auth.oauth_server.models import Connection

    mine = _connection(user)
    _old_rows(mine, 31)
    _old_rows(mine, 29)
    pending_before = list(Connection.objects.filter(status="pending").values())
    before = list(Connection.objects.values())
    purge_retained()
    assert sorted(row.count for row in _rows(connection=mine)) == [1, 1]
    assert len(_rows(bucket__lt=timezone.now() - timedelta(days=30))) == 0
    assert list(Connection.objects.values()) == before
    assert list(Connection.objects.filter(status="pending").values()) == pending_before


def test_the_purge_deletes_only_what_is_ended(record, user):
    """An old end time on a row that is not ended (pending or active) is
    never a reason to delete it: only ``end_connection`` ends."""
    from stapel_auth.oauth_server.connections import purge_retained
    from stapel_auth.oauth_server.models import Connection

    mine = _connection(user)
    old = timezone.now() - timedelta(days=400)
    Connection.objects.filter(pk=mine.pk).update(ended_at=old)
    purge_retained()
    assert Connection.objects.filter(pk=mine.pk, status="active").exists()


def test_the_purge_deletes_ended_connections_past_the_period_with_their_activity(record, user, settings):
    from stapel_auth.oauth_server.connections import purge_retained
    from stapel_auth.oauth_server.models import Connection, ConnectionActivity

    ended = _end(user)
    Connection.objects.filter(pk=ended.pk).update(ended_at=timezone.now() - timedelta(days=8))
    purge_retained()
    assert Connection.objects.filter(pk=ended.pk).exists(), "30 days by default"
    _configure(settings, {**ACTIVITY_CONFIG, "RETENTION_DAYS": 7})
    purge_retained()
    assert not Connection.objects.filter(pk=ended.pk).exists()
    assert ConnectionActivity.objects.count() == 0


def test_one_period_governs_activity_too(record, user, settings):
    from stapel_auth.oauth_server.connections import purge_retained

    mine = _connection(user)
    _old_rows(mine, 8)
    purge_retained()
    assert len(_rows()) == 2
    _configure(settings, {**ACTIVITY_CONFIG, "RETENTION_DAYS": 7})
    purge_retained()
    assert len(_rows()) == 1


def test_the_purge_forgets_consumed_ids_after_the_window(record):
    from stapel_auth.oauth_server.activity import ACCEPT_WINDOW, FUTURE_SKEW, consume
    from stapel_auth.oauth_server.connections import purge_retained
    from stapel_auth.oauth_server.models import ConsumedAccessRecord

    within = timezone.now() + ACCEPT_WINDOW - timedelta(minutes=1)
    purge_retained(within + FUTURE_SKEW)
    assert ConsumedAccessRecord.objects.count() == 1
    assert consume(record, now=within) == "duplicate"
    after = timezone.now() + ACCEPT_WINDOW + FUTURE_SKEW + timedelta(minutes=1)
    purge_retained(after)
    assert ConsumedAccessRecord.objects.count() == 0
    assert consume(record, now=after) == "too_old", "a forgotten id is never accepted again"
    assert [row.count for row in _rows()] == [1]


def test_the_sweep_runs_the_purge(record, user, monkeypatch):
    from stapel_auth.oauth_server import connections

    calls = []
    monkeypatch.setattr(connections, "purge_retained", lambda now=None, batch=None: calls.append(batch) or 0)
    connections.sweep()
    assert calls == [connections.SWEEP_DELETES_PER_REQUEST]


# ---------------------------------------------------------------- volume


def test_rows_per_connection_are_capped_first_written_first(record, user, settings):
    """The trim follows insertion (pk), never a minute a publisher's clock
    supplied: the record's own row, written first, goes first although the
    rows written after it carry older minutes."""
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_MAX_ROWS_PER_CONNECTION": 100})
    mine = _connection(user)
    [first] = _rows()
    older_minutes = _old_rows(mine, 2, n=100)
    assert len(_rows()) == 101
    assert consume(_forge(record, path_params={"document_id": str(uuid.uuid4())})) == "stored"
    rows = _rows()
    assert len(rows) == 100
    gone = {first.pk, *(row.pk for row in older_minutes)} - {row.pk for row in rows}
    assert gone == {first.pk, older_minutes[0].pk}


def test_a_count_on_an_existing_row_trims_nothing(record, user, settings):
    """The trim runs when a row is added, not when one is counted."""
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_MAX_ROWS_PER_CONNECTION": 100})
    _old_rows(_connection(user), 2, n=100)
    assert consume(_forge(record)) == "stored"
    assert len(_rows()) == 101


# ---------------------------------------------------------------- outages


def test_a_failing_consumer_never_fails_the_read(server, browser, app, user, published, monkeypatch, counter):
    from stapel_auth.oauth_server import activity

    def broken(event, now=None):
        raise RuntimeError("database gone")

    monkeypatch.setattr(activity, "consume", broken)
    token = _connected(browser, app)
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    assert counter() == ["failed"]
    assert _rows() == []


def test_the_in_process_handler_swallows_what_consume_raises(monkeypatch, counter):
    """Inversion proxy: the handler itself (not only the bus) keeps the
    failure from the publisher."""
    from stapel_auth.oauth_server import activity

    monkeypatch.setattr(activity, "consume", lambda event, now=None: (_ for _ in ()).throw(RuntimeError("x")))
    activity.handle_in_process(object())
    assert counter() == ["failed"]


def test_a_failing_bus_never_fails_the_read_or_the_token_endpoint(server, browser, app, user, monkeypatch):
    import stapel_core.bus as bus

    tokens = full_flow(browser, app)

    class Down:
        in_process = True

        def publish(self, topic, event):
            raise ConnectionError("bus down")

    from stapel_core.observability import metrics

    dropped = []
    real = metrics.counter
    monkeypatch.setattr(
        metrics, "counter",
        lambda name, value=1, labels=None, **kw: dropped.append((name, (labels or {}).get("outcome")))
        or real(name, value, labels=labels, **kw),
    )
    monkeypatch.setattr(bus, "get_bus", lambda: Down())
    token = _mint(tokens)
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    assert _rows() == []
    assert ("stapel_delegation_access_total", "dropped") in dropped


# ---------------------------------------------------------------- registration


def test_the_consumer_is_registered_only_with_topic_axis_and_app(server, settings, monkeypatch):
    from django.apps import apps
    from stapel_core.bus import in_process_subscribers, unsubscribe_in_process

    from stapel_auth.oauth_server import activity

    assert activity.handle_in_process in in_process_subscribers(TOPIC)
    unsubscribe_in_process(TOPIC, activity.handle_in_process)

    _configure(settings, EXCHANGE_CONFIG)
    assert activity.ensure_in_process_consumer() is False
    _configure(settings, ACTIVITY_CONFIG)
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
    assert activity.ensure_in_process_consumer() is False
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": True}
    real = apps.is_installed
    monkeypatch.setattr(apps, "is_installed", lambda label: False if label == "stapel_auth.oauth_server" else real(label))
    assert activity.ensure_in_process_consumer() is False
    assert activity.handle_in_process not in in_process_subscribers(TOPIC)
    monkeypatch.setattr(apps, "is_installed", real)
    assert activity.ensure_in_process_consumer() is True
    assert activity.handle_in_process in in_process_subscribers(TOPIC)


def test_no_topic_means_no_writes_even_where_a_subscription_survived(record, settings):
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, EXCHANGE_CONFIG)
    assert consume(_forge(record)) == "not_served"
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False, "OAUTH_SERVER": ACTIVITY_CONFIG}
    assert consume(_forge(record)) == "not_served"
    assert [row.count for row in _rows()] == [1]


def test_the_app_ready_subscribes_through_the_same_gate(server, monkeypatch):
    from django.apps import apps

    from stapel_auth.oauth_server import activity

    calls = []
    monkeypatch.setattr(activity, "ensure_in_process_consumer", lambda: calls.append(1) or True)
    apps.get_app_config("stapel_auth_oauth_server").ready()
    assert calls == [1]


def test_the_broker_command_reads_the_topic_and_refuses_without_one(server, settings):
    from django.core.management.base import CommandError

    from stapel_auth.management.commands.consume_oauth_activity import Command

    command = Command()
    assert list(command.get_topics()) == [TOPIC]
    _configure(settings, EXCHANGE_CONFIG)
    with pytest.raises(CommandError):
        command.get_topics()


# ---------------------------------------------------------------- the API


def test_the_user_reads_their_activity(record, browser, user):
    response = browser.get(ACTIVITY)
    assert response.status_code == 200, response.content
    body = response.json()
    [item] = body["items"]
    assert item["connection_id"] == str(_connection(user).pk)
    assert (item["service"], item["route"], item["outcome"], item["count"]) == (SERVICE, "docs-detail", "ok", 1)
    assert item["object_id"] == record.payload["path_params"]["document_id"]
    assert item["workspace_id"] is None
    assert (body["has_next"], body["has_prev"], body["count"]) == (False, False, 1)


def test_only_own_activity_is_listed(record, other, app):
    theirs, token = _second_connection(other, app)
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    assert len(_rows()) == 2
    for person, connection in ((record_user(record), _connection(record_user(record))), (other, theirs)):
        items = _browser(person).get(ACTIVITY).json()["items"]
        assert [item["connection_id"] for item in items] == [str(connection.pk)], person


def test_a_foreign_connection_answers_like_an_unknown_one(record, other, app, browser):
    theirs, _ = _second_connection(other, app)
    answers = {}
    for label, pk in (("foreign", theirs.pk), ("unknown", uuid.uuid4())):
        with CaptureQueriesContext(db_connection) as queries:
            response = browser.get(ACTIVITY, {"connection": str(pk)})
        answers[label] = (response.status_code, response.content, len(queries))
    assert answers["foreign"] == answers["unknown"]
    assert answers["foreign"][0] == 404


def test_the_connection_filter_narrows_to_one_held_connection(record, browser, user, app):
    mine = _connection(user)
    second = _connected(browser, app)
    assert _read(second, f"/docs/{uuid.uuid4()}/").status_code == 200
    from stapel_auth.oauth_server.models import Connection

    assert Connection.objects.filter(user=user, status="active").count() == 2
    items = browser.get(ACTIVITY, {"connection": str(mine.pk)}).json()["items"]
    assert [item["connection_id"] for item in items] == [str(mine.pk)]
    assert len(browser.get(ACTIVITY).json()["items"]) == 2


@pytest.mark.parametrize(
    "query",
    [{"connection": "not-a-uuid"}, {"limit": "0"}, {"limit": "201"}, {"limit": "-5"}, {"direction": "up"}, {"anchor": "a" * 129}],
)
def test_a_malformed_query_is_400(server, browser, query):
    assert browser.get(ACTIVITY, query).status_code == 400


def test_a_permissive_query_seam_still_pages_from_one(record, browser, monkeypatch):
    """A host's query serializer that does not bound ``limit``: the
    paginator still serves at least one row instead of slicing backwards."""
    from rest_framework import serializers

    from stapel_auth.oauth_server.api import ConnectionActivityViewSet

    class Permissive(serializers.Serializer):
        connection = serializers.UUIDField(required=False)

    monkeypatch.setattr(ConnectionActivityViewSet, "list_query_serializer_class", Permissive)
    for limit in ("-5", "0"):
        response = browser.get(ACTIVITY, {"limit": limit})
        assert response.status_code == 200, (limit, response.content[:200])
        assert len(response.json()["items"]) == 1


def test_a_read_writes_nothing(record, browser, user):
    from stapel_auth.oauth_server.connections import end_connection

    _old_rows(_connection(user), 40)
    end_connection(_connection(user), "user_revoked")
    with CaptureQueriesContext(db_connection) as queries:
        assert browser.get(ACTIVITY).status_code == 200
    ours = [
        q["sql"] for q in queries
        if "stapel_auth_oauth_server_" in q["sql"] and q["sql"].split()[0].upper() != "SELECT"
    ]
    assert ours == [], ours
    assert any("stapel_auth_oauth_server_connectionactivity" in q["sql"] for q in queries)
    assert len(_rows()) == 2


def test_pages_are_bounded_and_cost_the_same(record, browser, user):
    mine = _connection(user)
    costs = {}
    for total in (5, 120):
        _old_rows(mine, 1, n=total - len(_rows()))
        with CaptureQueriesContext(db_connection) as queries:
            body = browser.get(ACTIVITY, {"limit": 200}).json()
        assert len(body["items"]) == total
        costs[total] = len(queries)
    assert costs[5] == costs[120]
    assert len(browser.get(ACTIVITY).json()["items"]) == 50


def test_anchor_pages_walk_every_row_once(record, browser, user):
    _old_rows(_connection(user), 1, n=24)
    seen, anchor, pages = [], None, 0
    while True:
        query = {"limit": 7, **({"anchor": anchor} if anchor else {})}
        body = browser.get(ACTIVITY, query).json()
        seen += [(item["first_at"], item["object_id"], item["route"]) for item in body["items"]]
        pages += 1
        if not body["has_next"]:
            break
        anchor = body["next_anchor"]
    assert pages == 4
    assert len(seen) == 25
    assert [item["first_at"] for item in browser.get(ACTIVITY, {"limit": 200}).json()["items"]] == [s[0] for s in seen]


def test_route_order_activity_is_not_an_id(record, browser):
    """``connections/activity/`` is its own route: GET lists, DELETE is 405
    (the detail route would read "activity" as an id and answer 404)."""
    assert browser.get(ACTIVITY).status_code == 200
    assert browser.delete(ACTIVITY).status_code == 405


def test_the_activity_route_comes_before_the_detail_route():
    from django.test import override_settings
    from django.urls import URLResolver
    from django.urls.resolvers import RegexPattern

    from stapel_auth.urls_v1 import get_oauth_connections_urls

    with override_settings(STAPEL_AUTH={"AUTH_OAUTH_SERVER": True, "OAUTH_SERVER": dict(ACTIVITY_CONFIG)}):
        patterns = get_oauth_connections_urls()
    names = [p.name for p in patterns]
    assert names.index("oauth_connection_activity") < names.index("oauth_connection_disconnect")
    resolve = lambda ordered: URLResolver(RegexPattern(r"^/"), ordered).resolve("/connections/activity/")  # noqa: E731
    assert resolve(patterns).url_name == "oauth_connection_activity"
    swapped = [p for p in patterns if p.name != "oauth_connection_activity"] + [
        p for p in patterns if p.name == "oauth_connection_activity"
    ]
    assert resolve(swapped).url_name == "oauth_connection_disconnect", "inversion: the order is what decides"


# ---------------------------------------------------------------- who may read


def test_signed_out_and_guests_cannot_read(server):
    from django.contrib.auth import get_user_model

    assert Client().get(ACTIVITY).status_code == 401
    guest = get_user_model().objects.create_user(
        username="guest-a", password="x" * 16, is_anonymous=True, auth_type="anonymous"
    )
    assert _browser(guest).get(ACTIVITY).status_code == 403


def test_a_connected_application_cannot_read_the_log(record, browser, app, settings):
    """Its delegated token (on a service that admits it on this path) and
    the access token this server issued it."""
    from stapel_auth.oauth_server import api

    tokens = full_flow(browser, app)
    minted = _mint(tokens)
    accepting = {"ACCEPT": True, "SCOPES": {DELEGATED_SCOPE: {"paths": [ACTIVITY]}}}
    with override_settings(STAPEL_DELEGATION=accepting):
        response = Client(HTTP_AUTHORIZATION=f"Bearer {minted}").get(ACTIVITY)
    assert response.status_code == 403, response.content
    assert "error.403.first_party_session_required" in response.content.decode()
    from oauth2_provider.contrib.rest_framework import OAuth2Authentication
    from oauth2_provider.models import AccessToken
    from stapel_core.django.jwt.authentication import JWTCookieAuthentication

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(api.ConnectionActivityViewSet, "authentication_classes", [JWTCookieAuthentication, OAuth2Authentication])
        patch.setattr(AccessToken, "allows_audience", lambda self, uri: True)
        response = Client(HTTP_AUTHORIZATION=f"Bearer {tokens['access_token']}").get(ACTIVITY)
        assert response.status_code == 403, response.content
        patch.setattr(api.FirstPartyPrincipalOnly, "has_permission", lambda self, request, view: True)
        assert Client(HTTP_AUTHORIZATION=f"Bearer {tokens['access_token']}").get(ACTIVITY).status_code == 200, (
            "inversion: the guard is what refuses"
        )


def test_a_service_key_cannot_read_the_log(record):
    from stapel_auth.models import ServiceAPIKey

    key = ServiceAPIKey.objects.create(key="svc-activity", name="activity", is_active=True)
    response = Client(HTTP_X_API_KEY=key.key).get(ACTIVITY)
    assert response.status_code in (401, 403), response.content
    assert "items" not in response.content.decode()


def test_the_admin_has_no_activity_model():
    from django.contrib import admin

    from stapel_auth.oauth_server.models import ConnectionActivity, ConsumedAccessRecord

    assert not admin.site.is_registered(ConnectionActivity)
    assert not admin.site.is_registered(ConsumedAccessRecord)


def test_gate_off_404(record, browser, settings):
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
    response = browser.get(ACTIVITY)
    assert response.status_code == 404
    assert response["Cache-Control"] == "no-store"


def test_no_store_on_every_answer(record, browser, user):
    from django.contrib.auth import get_user_model

    guest = get_user_model().objects.create_user(
        username="guest-c", password="x" * 16, is_anonymous=True, auth_type="anonymous"
    )
    answers = {
        "200": browser.get(ACTIVITY),
        "200 filtered": browser.get(ACTIVITY, {"connection": str(_connection(user).pk)}),
        "400": browser.get(ACTIVITY, {"connection": "x"}),
        "401": Client().get(ACTIVITY),
        "403": _browser(guest).get(ACTIVITY),
        "404": browser.get(ACTIVITY, {"connection": str(uuid.uuid4())}),
        "405": browser.post(ACTIVITY),
    }
    assert {label: (r.status_code, r.get("Cache-Control")) for label, r in answers.items()} == {
        label: (int(label[:3]), "no-store") for label in answers
    }


def test_text_reaches_the_reader_as_data(record, browser, user):
    """Route names are a closed alphabet; nothing a record says is rendered
    as markup by this API (JSON only)."""
    from stapel_auth.oauth_server.activity import consume

    consume(_forge(record, route="<img src=x onerror=alert(1)>"))
    response = browser.get(ACTIVITY)
    assert response["Content-Type"].startswith("application/json")
    assert "<img" not in response.content.decode()


# ---------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "change, refused",
    [
        ({}, False),
        ({"ACTIVITY_TOPIC": None, "ACTIVITY_SERVICES": {}}, False),
        ({"ACTIVITY_SERVICES": {}}, True),
        ({"ACTIVITY_TOPIC": "two words"}, True),
        ({"ACTIVITY_TOPIC": ""}, True),
        ({"ACTIVITY_SERVICES": {"docs service": [RESOURCE]}}, True),
        ({"ACTIVITY_SERVICES": {SERVICE: []}}, True),
        ({"ACTIVITY_SERVICES": {SERVICE: ["https://elsewhere.example.net/"]}}, True),
        ({"ACTIVITY_SERVICES": {SERVICE: [RESOURCE, SECOND_RESOURCE]}}, False),
    ],
)
def test_e032_refuses_a_log_that_cannot_be_served(change, refused, settings):
    from stapel_auth.oauth_server.checks import posture_errors
    from stapel_auth.oauth_server.config import activity_problems

    config = {**ACTIVITY_CONFIG, **change}
    assert bool(activity_problems(config)) is refused
    _configure(settings, config)
    assert ("stapel_auth.E032" in {e.id for e in posture_errors()}) is refused


@pytest.mark.parametrize(
    "key, value, refused",
    [
        ("ACTIVITY_MAX_ROWS_PER_CONNECTION", 99, True),
        ("ACTIVITY_MAX_ROWS_PER_CONNECTION", 100, False),
        ("ACTIVITY_MAX_ROWS_PER_CONNECTION", 100_000, False),
        ("ACTIVITY_MAX_ROWS_PER_CONNECTION", 100_001, True),
        ("ACTIVITY_MAX_ROWS_PER_CONNECTION", True, True),
        ("RETENTION_DAYS", 6, True),
        ("RETENTION_DAYS", 7, False),
        ("RETENTION_DAYS", 365, False),
        ("RETENTION_DAYS", 366, True),
        ("RETENTION_DAYS", "30", True),
    ],
)
def test_volume_and_retention_are_bounded(key, value, refused):
    from stapel_auth.oauth_server.config import lifetime_problems, type_problems

    config = {**ACTIVITY_CONFIG, key: value}
    assert bool(lifetime_problems(config) or type_problems(config)) is refused


def test_the_defaults():
    from stapel_auth.oauth_server.config import CONFIG_DEFAULTS

    assert (
        CONFIG_DEFAULTS["ACTIVITY_TOPIC"],
        CONFIG_DEFAULTS["ACTIVITY_SERVICES"],
        CONFIG_DEFAULTS["ACTIVITY_MAX_ROWS_PER_CONNECTION"],
        CONFIG_DEFAULTS["RETENTION_DAYS"],
    ) == (None, {}, 2000, 30)


# ---------------------------------------------------------------- poison records


POISON = {
    "lone surrogate in jti": {"jti": "ab\ud800cd"},
    "jti outside its alphabet": {"jti": "ab cd/ef"},
    "lone surrogate in actor": {"actor": "x\udfff"},
    "lone surrogate in user_id": {"user_id": "1\ud800"},
    "earliest datetime with an offset": {"occurred_at": "0001-01-01T00:00:00+23:59"},
    "latest datetime with an offset": {"occurred_at": "9999-12-31T23:59:59-23:59"},
    "status as float": {"status": 200.0},
    "status huge": {"status": 10**30},
    "user_id huge": {"user_id": 10**40},
    "service with a non-ASCII digit": {"service": "docs-service١"},
    "route with a newline": {"route": "docs-detail\n"},
}


@pytest.mark.parametrize("name", list(POISON))
def test_a_poison_record_is_dropped_and_never_raises(record, name, counter):
    """The broker command lets an exception through for redelivery: a record
    that raised every time would block its partition, so no value may reach
    the database in a shape it refuses."""
    from stapel_auth.oauth_server.activity import consume

    outcome = consume(_forge(record, **POISON[name]))
    assert outcome not in {"stored", "duplicate"} or name in {"route with a newline"}, outcome
    if name.startswith(("lone", "jti", "earliest", "latest", "status", "service")):
        assert outcome == "malformed"
    assert [row.count for row in _rows()][0] == 1


def test_an_unexpected_error_while_judging_is_malformed_not_raised(record, monkeypatch, counter):
    from django.db import OperationalError

    from stapel_auth.oauth_server import activity

    def broken(record, now, mint, **kwargs):
        raise ValueError("unexpected")

    monkeypatch.setattr(activity, "_consume_locked", broken)
    assert activity.consume(_forge(record)) == "malformed"
    assert counter()[-1] == "malformed"

    def database_down(record, now, mint, **kwargs):
        raise OperationalError("server closed the connection")

    monkeypatch.setattr(activity, "_consume_locked", database_down)
    with pytest.raises(OperationalError):
        activity.consume(_forge(record))


# ---------------------------------------------------------------- the token's lifetime bounds a record


def _mint_of(record):
    from stapel_auth.oauth_server.models import DelegatedMint

    return DelegatedMint.objects.get(jti=record.payload["jti"])


def test_a_record_after_its_token_expired_is_dropped(record):
    from stapel_auth.oauth_server.activity import CLOCK_SKEW, consume

    mint = _mint_of(record)
    late = mint.expires_at + CLOCK_SKEW + timedelta(seconds=1)
    assert consume(_forge(record, occurred_at=late.isoformat()), now=late) == "after_token"
    edge = mint.expires_at + CLOCK_SKEW
    assert consume(_forge(record, occurred_at=edge.isoformat()), now=edge) == "stored"


def test_a_record_stamped_ahead_is_stored_at_the_time_it_was_consumed(record):
    """A publisher's clock cannot place a row in the future: the minute and
    the times stored are never later than the consumer's now."""
    from stapel_auth.oauth_server.activity import consume

    now = timezone.now()
    ahead = now + timedelta(minutes=4)
    assert consume(_forge(record, occurred_at=ahead.isoformat(), path_params={"document_id": str(uuid.uuid4())}),
                   now=now) == "stored"
    newest = _rows()[-1]
    assert newest.bucket == now.replace(second=0, microsecond=0)
    assert newest.first_at == newest.last_at == now


# ---------------------------------------------------------------- new rows per minute


def _minute_after_the_mint(record, minutes=2):
    mint = _mint_of(record)
    return mint.issued_at.replace(second=0, microsecond=0) + timedelta(minutes=minutes, seconds=5)


def test_new_rows_per_minute_are_bounded_and_the_rest_fold_into_one_overflow_row(record, settings, browser, user):
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": 5})
    at = _minute_after_the_mint(record)
    documents = [str(uuid.uuid4()) for _ in range(12)]
    outcomes = [
        consume(_forge(record, occurred_at=at.isoformat(), path_params={"document_id": document}), now=at)
        for document in documents
    ]
    assert outcomes == ["stored"] * 12
    minute = at.replace(second=0, microsecond=0)
    rows = _rows(bucket=minute)
    assert len(rows) == 6
    [overflow] = [row for row in rows if row.outcome == "overflow"]
    assert (overflow.count, overflow.service, overflow.route, overflow.object_id, overflow.workspace_id) == (
        7, "", "", "", "")
    assert consume(_forge(record, occurred_at=at.isoformat(), path_params={"document_id": documents[0]}), now=at) == "stored"
    [known] = _rows(bucket=minute, object_id=documents[0])
    assert known.count == 2, "a row already open is counted on, never folded"
    assert _rows(bucket=minute, outcome="overflow")[0].count == 7
    listed = browser.get(ACTIVITY, {"limit": 200}).json()["items"]
    [item] = [item for item in listed if item["outcome"] == "overflow"]
    assert (item["route"], item["object_id"], item["count"]) == ("", None, 7)


def test_the_bound_is_per_minute_and_per_connection(record, settings):
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": 2})
    at = _minute_after_the_mint(record)
    later = at + timedelta(minutes=1)
    for when in (at, at, at, later, later):
        consume(_forge(record, occurred_at=when.isoformat(), path_params={"document_id": str(uuid.uuid4())}), now=when)
    assert sorted(row.outcome for row in _rows(bucket=at.replace(second=0, microsecond=0))) == ["ok", "ok", "overflow"]
    assert sorted(row.outcome for row in _rows(bucket=later.replace(second=0, microsecond=0))) == ["ok", "ok"]


@pytest.mark.parametrize("value, refused", [(0, True), (1, False), (20, False), (1000, False), (1001, True), (True, True)])
def test_new_rows_per_minute_is_bounded(value, refused):
    from stapel_auth.oauth_server.config import CONFIG_DEFAULTS, lifetime_problems, type_problems

    assert CONFIG_DEFAULTS["ACTIVITY_MAX_NEW_ROWS_PER_MINUTE"] == 20
    config = {**ACTIVITY_CONFIG, "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": value}
    assert bool(lifetime_problems(config) or type_problems(config)) is refused


# ---------------------------------------------------------------- trimming: insertion order, and a marker


def test_the_trim_follows_insertion_order_and_future_stamps_shield_nothing(server, browser, app, user, published, settings):
    """A publisher holding a jti stamps rows ahead of time; the trim keeps
    the newest INSERTED rows, so a real read made afterwards stays."""
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_MAX_ROWS_PER_CONNECTION": 100,
                          "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": 1000})
    token = _connected(browser, app)
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    [event] = published
    ahead = (timezone.now() + timedelta(minutes=4)).isoformat()
    for _ in range(100):
        assert consume(_forge(event, occurred_at=ahead, path_params={"document_id": str(uuid.uuid4())})) == "stored"
    real = uuid.uuid4()
    assert _read(token, f"/docs/{real}/").status_code == 200
    kept = _rows()
    assert len(kept) == 100
    assert any(row.object_id == str(real) for row in kept)


def test_the_trim_leaves_a_marker_the_api_shows(record, user, settings, browser):
    from stapel_auth.oauth_server.activity import consume

    _configure(settings, {**ACTIVITY_CONFIG, "ACTIVITY_MAX_ROWS_PER_CONNECTION": 100})
    mine = _connection(user)
    first = _rows()[0]
    _old_rows(mine, 1, n=99)
    assert consume(_forge(record, path_params={"document_id": str(uuid.uuid4())})) == "stored"
    assert consume(_forge(record, path_params={"document_id": str(uuid.uuid4())})) == "stored"
    mine.refresh_from_db()
    assert len(_rows()) == 100
    assert first.pk not in {row.pk for row in _rows()}
    assert mine.activity_trimmed == 2
    body = browser.get(ACTIVITY).json()
    assert body["trimmed"] == [{
        "connection_id": str(mine.pk), "rows": 2,
        "last_at": mine.activity_trimmed_last_at.isoformat(),
    }]
    narrowed = browser.get(ACTIVITY, {"connection": str(mine.pk)}).json()
    assert narrowed["trimmed"] == body["trimmed"]


def test_no_marker_while_nothing_was_trimmed(record, browser):
    assert browser.get(ACTIVITY).json()["trimmed"] == []


def test_the_marker_ages_out_with_the_retention(record, user, settings, browser):
    """A trim older than RETENTION_DAYS describes rows nothing would list
    anyway: the marker goes with them."""
    from stapel_auth.oauth_server.models import Connection

    _configure(settings, {**ACTIVITY_CONFIG, "RETENTION_DAYS": 7})
    mine = _connection(user)
    Connection.objects.filter(pk=mine.pk).update(
        activity_trimmed=3, activity_trimmed_last_at=timezone.now() - timedelta(days=6)
    )
    assert [entry["rows"] for entry in browser.get(ACTIVITY).json()["trimmed"]] == [3]
    Connection.objects.filter(pk=mine.pk).update(activity_trimmed_last_at=timezone.now() - timedelta(days=8))
    assert browser.get(ACTIVITY).json()["trimmed"] == []
    assert browser.get(ACTIVITY, {"connection": str(mine.pk)}).json()["trimmed"] == []


def test_the_marker_is_shown_to_its_owner_only(record, user, other, browser):
    from stapel_auth.oauth_server.models import Connection

    mine = _connection(user)
    Connection.objects.filter(pk=mine.pk).update(activity_trimmed=9, activity_trimmed_last_at=timezone.now())
    assert [entry["connection_id"] for entry in browser.get(ACTIVITY).json()["trimmed"]] == [str(mine.pk)]
    theirs = _browser(other)
    assert theirs.get(ACTIVITY).json()["trimmed"] == []
    assert theirs.get(ACTIVITY, {"connection": str(mine.pk)}).status_code == 404


# ---------------------------------------------------------------- the alarm is rate-limited in the log


def test_the_after_end_alarm_is_logged_once_per_connection_per_window(record, user, caplog, counter):
    from stapel_auth.oauth_server.activity import ALARM_LOG_WINDOW, CLOCK_SKEW, consume

    ended = _end(user)
    late = ended.ended_at + timedelta(seconds=300) + CLOCK_SKEW + timedelta(seconds=1)
    with caplog.at_level(logging.INFO, logger="stapel_auth.oauth_server.activity"):
        results = [consume(_forge(record, occurred_at=late.isoformat()), now=late) for _ in range(20)]
    assert results == ["after_end"] * 20
    assert counter().count("after_end") == 20
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "ALARM" in errors[0].getMessage()
    from django.core.cache import cache

    cache.clear()
    with caplog.at_level(logging.INFO, logger="stapel_auth.oauth_server.activity"):
        consume(_forge(record, occurred_at=late.isoformat()), now=late)
    assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 2, (
        f"a new window ({ALARM_LOG_WINDOW}) logs again"
    )


def _cache_without_answer(monkeypatch, answer):
    from django.core.cache import cache

    def unreachable(*args, **kwargs):
        raise ConnectionError("cache down")

    monkeypatch.setattr(cache, "add", unreachable if answer == "raises" else (lambda *a, **k: None))


def _later(monkeypatch, seconds):
    from stapel_auth.oauth_server import connections

    real = connections._clock
    monkeypatch.setattr(connections, "_clock", lambda: real() + seconds)


@pytest.mark.parametrize("answer", ["raises", "none"])
def test_the_alarm_without_a_cache_answer_is_logged_once_per_window_in_the_process(record, user, caplog, monkeypatch, answer):
    from stapel_auth.oauth_server.activity import ALARM_LOG_WINDOW, CLOCK_SKEW, consume

    ended = _end(user)
    late = ended.ended_at + timedelta(seconds=300) + CLOCK_SKEW + timedelta(seconds=1)
    _cache_without_answer(monkeypatch, answer)
    with caplog.at_level(logging.INFO, logger="stapel_auth.oauth_server.activity"):
        assert [consume(_forge(record, occurred_at=late.isoformat()), now=late) for _ in range(5)] == ["after_end"] * 5
        assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 1
        _later(monkeypatch, ALARM_LOG_WINDOW.total_seconds() + 1)
        consume(_forge(record, occurred_at=late.isoformat()), now=late)
    assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 2


@pytest.mark.parametrize("answer", ["raises", "none"])
def test_the_busy_warning_without_a_cache_answer_is_logged_once_per_window_in_the_process(record, caplog, monkeypatch, answer):
    from stapel_auth.oauth_server import activity

    monkeypatch.setattr(activity, "IN_PROCESS_QUEUE_TIMEOUT", timedelta(milliseconds=50))
    _cache_without_answer(monkeypatch, answer)
    queue = activity._join(record.payload["connection_id"])

    def busy():
        return activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)

    with queue.lock:
        assert [busy() for _ in range(3)] == ["busy"] * 3
        assert len([r for r in caplog.records if r.levelname == "WARNING"]) == 1
        _later(monkeypatch, activity.ALARM_LOG_WINDOW.total_seconds() + 1)
        assert busy() == "busy"
    assert len([r for r in caplog.records if r.levelname == "WARNING"]) == 2


# ---------------------------------------------------------------- forgetting without consent-page traffic


def test_the_broker_consumer_forgets_old_ids_and_rows_in_batches_until_done(record, user, monkeypatch):
    from stapel_auth.management.commands.consume_oauth_activity import Command
    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import ConsumedAccessRecord

    mine = _connection(user)
    long_ago = timezone.now() - activity.ACCEPT_WINDOW - activity.FUTURE_SKEW - timedelta(minutes=1)
    ConsumedAccessRecord.objects.bulk_create(
        ConsumedAccessRecord(event_id=uuid.uuid4(), consumed_at=long_ago) for _ in range(25)
    )
    _old_rows(mine, 31, n=25)
    monkeypatch.setattr(activity, "FORGET_BATCH", 10)
    monkeypatch.setattr(activity, "FORGET_EVERY_RECORDS", 2)
    monkeypatch.setattr(activity, "_forget_state", {"records": 0, "at": time.monotonic()})
    command = Command()
    command.handle_event(_forge(record))
    assert ConsumedAccessRecord.objects.count() == 27, "not due after one record"
    command.handle_event(_forge(record))
    assert ConsumedAccessRecord.objects.count() == 3
    assert len(_rows()) == 1
    assert sum(row.count for row in _rows()) == 3


def test_the_in_process_consumer_forgets_one_batch_when_due(record, user, monkeypatch):
    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import ConsumedAccessRecord

    long_ago = timezone.now() - activity.ACCEPT_WINDOW - activity.FUTURE_SKEW - timedelta(minutes=1)
    ConsumedAccessRecord.objects.bulk_create(
        ConsumedAccessRecord(event_id=uuid.uuid4(), consumed_at=long_ago) for _ in range(25)
    )
    monkeypatch.setattr(activity, "FORGET_BATCH", 10)
    monkeypatch.setattr(activity, "FORGET_EVERY_RECORDS", 1)
    monkeypatch.setattr(activity, "_forget_state", {"records": 0, "at": time.monotonic()})
    activity.handle_in_process(_forge(record))
    assert ConsumedAccessRecord.objects.count() == 17, "one batch of 10 inside a resource request"


def test_forgetting_is_due_on_a_timer_too(record, monkeypatch):
    from stapel_auth.oauth_server import activity

    calls = []
    monkeypatch.setattr(activity, "forget_expired", lambda now=None, max_batches=None: calls.append(max_batches) or 0)
    monkeypatch.setattr(activity, "FORGET_EVERY_RECORDS", 10**9)
    # The last run is one interval and a second ago on this host's clock:
    # time.monotonic() counts from boot, so a literal 0.0 is "long ago" only
    # on a host that has been up longer than the interval.
    last_run = time.monotonic() - activity.FORGET_INTERVAL.total_seconds() - 1
    monkeypatch.setattr(activity, "_forget_state", {"records": 0, "at": last_run})
    activity.forget_if_due()
    assert calls == [None], "the interval since the last run has passed"
    activity.forget_if_due()
    assert calls == [None], "not again inside the interval"


# ---------------------------------------------------------------- the in-process consumer's lock


def test_off_postgresql_both_consumers_take_the_lock_as_the_backend_waits(record, monkeypatch):
    """No NOWAIT anywhere: an application's parallel reads queue, they do
    not drop each other. The bounded wait is PostgreSQL's ``lock_timeout``
    (``test_oauth_server_activity_pg.py``)."""
    from stapel_auth.oauth_server import activity, connections

    seen = []
    real = connections.lock

    def lock(pk):
        seen.append(pk)
        return real(pk)

    monkeypatch.setattr(connections, "lock", lock)
    assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "stored"
    assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())})) == "stored"
    assert len(seen) == 2


def test_inside_a_callers_transaction_the_record_waits_for_its_commit(record, user, django_capture_on_commit_callbacks):
    """The in-process consumer writes nothing in its caller's transaction
    (the test case's own wrapping aside): the record is consumed when the
    caller commits. PostgreSQL tests: ``test_oauth_server_activity_pg.py``."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity

    inside = _forge(record, path_params={"document_id": str(uuid.uuid4())})
    with django_capture_on_commit_callbacks(execute=True) as callbacks:
        with transaction.atomic():
            assert activity.consume(inside, wait=False) == "deferred"
            assert not _rows(object_id=inside.payload["path_params"]["document_id"])
    assert len(callbacks) == 1
    assert len(_rows(object_id=inside.payload["path_params"]["document_id"])) == 1
    assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "stored"


def test_the_in_process_queues_hold_only_connections_being_consumed(record):
    """Records naming 200 connections that do not exist create no queue,
    and a connection's queue goes once its records are done."""
    from stapel_auth.oauth_server import activity

    before = set(activity._queues)
    unknown = [
        activity.consume(_forge(record, connection_id=str(uuid.uuid4())), wait=False) for _ in range(200)
    ]
    assert set(unknown) == {"unknown_connection"}
    assert set(activity._queues) == before
    assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "stored"
    assert set(activity._queues) == before
    assert str(uuid.UUID(record.payload["connection_id"])) not in activity._queues


def test_a_record_on_the_thread_that_holds_the_turn_is_dropped_at_once(record, counter):
    """Re-entrancy (a host receiver that causes another record of the same
    connection on the same thread) never waits for itself."""
    from stapel_auth.oauth_server import activity

    connection_id = record.payload["connection_id"]
    queue = activity._join(connection_id)
    assert activity._wait_turn(queue)
    try:
        began = time.monotonic()
        assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "reentrant"
        assert time.monotonic() - began < 0.3
    finally:
        activity._leave(queue)
        activity._part(connection_id, queue)
    assert counter()[-1] == "reentrant"
    assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "stored"


def test_the_busy_warning_is_kept_per_connection(record, other, app, published, monkeypatch, caplog):
    """One WARNING per connection per window: a busy connection does not
    silence the warning of another."""
    from stapel_auth.oauth_server import activity

    monkeypatch.setattr(activity, "IN_PROCESS_QUEUE_TIMEOUT", timedelta(milliseconds=50))
    token = _connected(_browser(other), app)
    published.clear()
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    theirs = published[-1]
    held = []
    for event in (record, theirs):
        queue = activity._join(event.payload["connection_id"])
        queue.lock.acquire()
        held.append((event.payload["connection_id"], queue))
    try:
        for event in (record, theirs, record, theirs):
            outcome = activity.consume(_forge(event, path_params={"document_id": str(uuid.uuid4())}), wait=False)
            assert outcome == "busy"
    finally:
        for connection_id, queue in held:
            queue.lock.release()
            activity._part(connection_id, queue)
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING" and "busy" in r.getMessage()]
    assert len(warnings) == 2, warnings
    assert all(any(str(uuid.UUID(cid)) in text for text in warnings) for cid, _ in held), warnings


def test_the_in_process_queue_of_a_connection_is_waited_for_a_bounded_time(record, monkeypatch, caplog):
    """Records of one connection queue in the process; one that waits past
    IN_PROCESS_QUEUE_TIMEOUT is dropped (busy, one WARNING), the next one in
    turn is counted."""
    from datetime import timedelta

    from stapel_auth.oauth_server import activity

    monkeypatch.setattr(activity, "IN_PROCESS_QUEUE_TIMEOUT", timedelta(milliseconds=50))
    queue = activity._join(record.payload["connection_id"])
    with queue.lock:
        assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "busy"
        assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "busy"
    assert activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "stored"
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "busy" in r.getMessage()]
    assert len(warnings) == 1
    assert "queue" in warnings[0].getMessage() and "locked" not in warnings[0].getMessage(), warnings[0].getMessage()


def _timed(call):
    began = time.monotonic()
    return call(), time.monotonic() - began


def test_after_a_stall_records_of_that_connection_skip_the_wait(record, monkeypatch):
    """A holder that does not finish its turn for IN_PROCESS_QUEUE_TIMEOUT
    (1 s, the real value) costs the next record that second; for
    IN_PROCESS_QUEUE_STALL_SKIP after it the records of that connection do
    not wait: dropped at once while the turn is still held, taken at once
    when it is free, and the queue waits normally again after that."""
    from stapel_auth.oauth_server import activity

    def fresh():
        return _forge(record, path_params={"document_id": str(uuid.uuid4())})

    connection_id = record.payload["connection_id"]
    holder = activity._join(connection_id)
    holder.lock.acquire()
    try:
        first, stalled = _timed(lambda: activity.consume(fresh(), wait=False))
        outcome, waited = _timed(lambda: activity.consume(fresh(), wait=False))
        assert first == "busy" and stalled >= 0.8, (first, stalled)
        assert outcome == "busy" and waited < 0.2, (outcome, waited)
        began = time.monotonic()
        assert [activity.consume(fresh(), wait=False) for _ in range(3)] == ["busy"] * 3
        assert time.monotonic() - began < 0.3
    finally:
        holder.lock.release()
        activity._part(connection_id, holder)
    assert activity.consume(fresh(), wait=False) == "stored"


def test_the_queue_stall_bound_is_one_second(record):
    """IN_PROCESS_QUEUE_TIMEOUT as shipped: a record behind a holder that
    does not finish is dropped after about 1 s, not later."""
    from stapel_auth.oauth_server import activity

    connection_id = record.payload["connection_id"]
    holder = activity._join(connection_id)
    holder.lock.acquire()
    try:
        outcome, waited = _timed(
            lambda: activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)
        )
    finally:
        holder.lock.release()
        activity._part(connection_id, holder)
    assert outcome == "busy" and 0.8 <= waited < 2.0, (outcome, waited)


def test_a_queue_that_moves_is_waited_for_and_a_stuck_one_is_not(monkeypatch):
    """The queue bound counts time without progress: a record behind a burst
    that drains one by one waits its turn past IN_PROCESS_QUEUE_TIMEOUT (a
    loaded host makes each turn slow, not stuck), a holder that does not
    finish within it costs the waiter its record, and IN_PROCESS_QUEUE_LIMIT
    caps the wait in any case."""
    import threading
    import time
    from datetime import timedelta

    from stapel_auth.oauth_server import activity

    monkeypatch.setattr(activity, "IN_PROCESS_QUEUE_TIMEOUT", timedelta(milliseconds=150))
    monkeypatch.setattr(activity, "IN_PROCESS_QUEUE_LIMIT", timedelta(seconds=2))

    def burst(queue, turns, each):
        started = threading.Event()

        def run():
            for turn in range(turns):
                queue.lock.acquire()
                if turn == 0:
                    started.set()
                time.sleep(each)
                activity._leave(queue)

        worker = threading.Thread(target=run)
        worker.start()
        started.wait(5)
        return worker

    moving = activity._join(uuid.uuid4())
    worker = burst(moving, turns=8, each=0.08)  # 640 ms in all, 80 ms a turn
    assert activity._wait_turn(moving) is True
    activity._leave(moving)
    worker.join(5)

    stuck = activity._join(uuid.uuid4())
    worker = burst(stuck, turns=1, each=0.6)
    began = time.monotonic()
    assert activity._wait_turn(stuck) is False
    assert 0.1 < time.monotonic() - began < 0.5
    worker.join(5)

    monkeypatch.setattr(activity, "IN_PROCESS_QUEUE_LIMIT", timedelta(milliseconds=300))
    endless = activity._join(uuid.uuid4())
    endless.lock.acquire()
    stop = threading.Event()

    def turns_finish_ahead():  # the queue moves, the waiter never reaches the front
        while not stop.wait(0.05):
            endless.done += 1

    worker = threading.Thread(target=turns_finish_ahead)
    worker.start()
    answer = []

    def waiter():  # on its own thread: without the overall limit it fails, it does not hang the suite
        began = time.monotonic()
        answer.append((activity._wait_turn(endless), time.monotonic() - began))

    waiting = threading.Thread(target=waiter, daemon=True)
    try:
        waiting.start()
        waiting.join(3)
        assert answer, "the overall limit did not end the wait"
        assert answer[0][0] is False
        assert 0.25 < answer[0][1] < 0.6, answer
    finally:
        stop.set()
        worker.join(5)
        waiting.join(5)
        endless.lock.release()


# ---------------------------------------------------------------- the queue on a driven clock


class DrivenClock:
    """``activity._clock`` under the test's control: time moves only when a
    lock wait spends it or the test advances it."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class DrivenLock:
    """A queue lock on a :class:`DrivenClock`: held until ``free_at`` (None:
    until released), a timed acquire spends the clock up to its timeout or
    up to the release, whichever comes first."""

    def __init__(self, clock):
        self.clock, self.held, self.free_at, self.acquires = clock, False, None, 0

    def hold(self, until=None):
        self.held, self.free_at = True, until

    def acquire(self, blocking=True, timeout=-1):
        self.acquires += 1
        if self.held and self.free_at is not None and self.free_at <= self.clock.now:
            self.held = False
        if not self.held:
            self.held, self.free_at = True, None
            return True
        if not blocking:
            return False
        if self.free_at is not None and self.free_at <= self.clock.now + timeout:
            self.clock.now = self.free_at
            self.free_at = None
            return True
        self.clock.now += timeout
        return False

    def release(self):
        self.held, self.free_at = False, None


@pytest.fixture
def driven(monkeypatch):
    """A queue whose lock and clock the test drives; its users are cleared
    by the test's own ``_part`` calls."""
    from stapel_auth.oauth_server import activity

    clock = DrivenClock()
    monkeypatch.setattr(activity, "_clock", clock)
    queue = activity._Queue()
    queue.lock = DrivenLock(clock)
    return clock, queue


STALL = 1.0  # IN_PROCESS_QUEUE_TIMEOUT as shipped
SKIP = 5.0  # IN_PROCESS_QUEUE_STALL_SKIP as shipped


def _stall(activity, clock, queue):
    """A holder takes the turn and gets stuck; the next record waits the
    stall bound and is dropped, which arms the skip."""
    queue.lock.hold()
    began = clock.now
    assert activity._wait_turn(queue) is False
    assert clock.now - began == pytest.approx(STALL)
    return clock.now


def test_the_shipped_queue_bounds():
    from stapel_auth.oauth_server import activity

    assert activity.IN_PROCESS_QUEUE_TIMEOUT == timedelta(seconds=STALL)
    assert activity.IN_PROCESS_QUEUE_STALL_SKIP == timedelta(seconds=SKIP)
    assert activity.IN_PROCESS_QUEUE_LIMIT == timedelta(seconds=5)


def test_while_the_holder_is_stuck_the_skip_drops_records_without_waiting(driven):
    from stapel_auth.oauth_server import activity

    clock, queue = driven
    armed = _stall(activity, clock, queue)
    assert queue.skip_until == pytest.approx(armed + SKIP)
    for _ in range(3):
        before = clock.now
        assert activity._wait_turn(queue) is False
        assert clock.now == before, "a record waited while the holder is stuck"
        clock.now += 0.5


def test_records_arriving_after_the_stuck_holder_left_wait_their_turn(driven):
    """The reviewer's open-loop loss, on a driven clock: the stuck holder
    finishes, another record of the backlog takes the turn, and a record
    arriving now waits for it instead of being dropped by the skip."""
    from stapel_auth.oauth_server import activity

    clock, queue = driven
    _stall(activity, clock, queue)
    clock.now += 0.2
    activity._leave(queue)  # the stuck holder finishes at last
    queue.lock.hold(until=clock.now + 0.05)  # a backlog record already waiting takes the turn
    assert activity._wait_turn(queue) is True, "a record after the holder left was dropped"
    activity._leave(queue)


def test_a_turn_taken_through_the_skip_ends_it(driven):
    """M15: the record that finds the turn free during the skip takes it and
    ends the skip, so the next record waits for that turn."""
    from stapel_auth.oauth_server import activity

    clock, queue = driven
    _stall(activity, clock, queue)
    queue.lock.release()  # the holder is gone without finishing a turn (its thread died)
    assert activity._wait_turn(queue) is True
    assert queue.skip_until == 0.0
    queue.lock.free_at = clock.now + 0.1  # this turn ends shortly
    assert activity._wait_turn(queue) is True
    activity._leave(queue)


def test_the_overall_limit_does_not_arm_the_skip(driven, monkeypatch):
    """M16: a record that reaches IN_PROCESS_QUEUE_LIMIT while the queue
    moves was not behind a stall: later records keep waiting."""
    from stapel_auth.oauth_server import activity

    clock, queue = driven
    queue.lock.hold()
    real = queue.lock.acquire

    def moving(blocking=True, timeout=-1):
        answer = real(blocking, timeout)
        queue.done += 1  # a turn ahead finished during every wait
        return answer

    monkeypatch.setattr(queue.lock, "acquire", moving)
    began = clock.now
    assert activity._wait_turn(queue) is False
    assert clock.now - began == pytest.approx(activity.IN_PROCESS_QUEUE_LIMIT.total_seconds())
    assert queue.skip_until == 0.0


@pytest.mark.parametrize("after, skipped", [(SKIP - 0.1, True), (SKIP + 0.1, False)])
def test_the_skip_lasts_its_bound(driven, after, skipped):
    """M17/M23: inside IN_PROCESS_QUEUE_STALL_SKIP a record does not wait,
    past it a record waits for the turn again."""
    from stapel_auth.oauth_server import activity

    clock, queue = driven
    armed = _stall(activity, clock, queue)
    clock.now = armed + after
    queue.lock.free_at = clock.now + 0.1
    before = clock.now
    taken = activity._wait_turn(queue)
    assert taken is (not skipped)
    assert (clock.now == before) is skipped


def test_a_finished_turn_leaves_no_owner(record, counter):
    """M18: after a turn finishes on this thread, a later record of this
    thread is not taken for a re-entrant one while the queue lives on."""
    from stapel_auth.oauth_server import activity

    connection_id = record.payload["connection_id"]
    keeper = activity._join(connection_id)  # another record still waits on the queue
    try:
        assert activity._wait_turn(keeper)
        activity._leave(keeper)
        assert keeper.owner is None
        outcome = activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)
        assert outcome == "stored", counter()
    finally:
        activity._part(connection_id, keeper)


def test_a_turn_taken_through_the_skip_is_owned(record, monkeypatch):
    """M21: a turn taken during the skip is owned by its thread, so a record
    it causes on that thread is dropped at once (``reentrant``)."""
    from stapel_auth.oauth_server import activity

    connection_id = record.payload["connection_id"]
    queue = activity._join(connection_id)
    try:
        queue.skip_until = activity._clock() + 60
        assert activity._wait_turn(queue)
        assert queue.owner is not None
        monkeypatch.setattr(activity, "_wait_turn", lambda q: pytest.fail("a re-entrant record waited"))
        outcome = activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)
        assert outcome == "reentrant"
    finally:
        activity._leave(queue)
        activity._part(connection_id, queue)


@pytest.mark.parametrize("held", ["atomic", "manual"])
def test_forgetting_never_runs_in_the_callers_transaction(record, monkeypatch, held):
    """M20: a deferred or dropped ``manual_transaction`` record forgets
    nothing: forgetting would write in the caller's transaction."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity

    ran = []
    monkeypatch.setattr(activity, "forget_if_due", lambda **kwargs: ran.append(kwargs) or 0)
    event = _forge(record, path_params={"document_id": str(uuid.uuid4())})
    if held == "atomic":
        with transaction.atomic():
            activity.handle_in_process(event)
            assert ran == []
    else:
        with monkeypatch.context() as patched:
            patched.setattr(activity, "_caller_transaction", lambda database: "manual")
            activity.handle_in_process(event)
        assert ran == []
    activity.handle_in_process(_forge(record, path_params={"document_id": str(uuid.uuid4())}))
    assert ran == [{"max_batches": 1}]


# ---------------------------------------------------------------- deferred records on the host's commit


@pytest.mark.django_db(transaction=True)
def test_deferred_records_share_one_wait_bound_on_the_host_commit(record, monkeypatch, counter):
    """The records a host transaction deferred run on its commit, one after
    the other: together they wait at most IN_PROCESS_LOCK_TIMEOUT. Once the
    first has spent it, the rest are dropped (``busy``, counted) without
    asking for the lock."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity

    clock = DrivenClock()
    monkeypatch.setattr(activity, "_clock", clock)
    real = activity._lock_connection
    locks = []

    def slow_lock(pk, **kwargs):
        locks.append(kwargs)
        clock.now += activity.IN_PROCESS_LOCK_TIMEOUT.total_seconds() + 0.05
        return real(pk, **kwargs)

    monkeypatch.setattr(activity, "_lock_connection", slow_lock)
    before = len(counter())
    with transaction.atomic():
        outcomes = [
            activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)
            for _ in range(3)
        ]
    assert outcomes == ["deferred"] * 3
    assert counter()[before:] == ["stored", "busy", "busy"]
    assert len(locks) == 1
    # The next transaction has a bound of its own.
    with transaction.atomic():
        activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)
    assert counter()[-1] == "stored"
    assert len(locks) == 2


@pytest.mark.django_db(transaction=True)
def test_autocommit_off_with_an_atomic_block_is_a_manual_transaction(record, caplog, counter):
    """Autocommit off and the host enters ``atomic()``: Django commits
    nothing on its exit (``commit_on_exit`` False) and runs no commit hook
    until autocommit is turned back on, so a deferred record would wait on a
    hook that may never run. The record is dropped (``manual_transaction``,
    one WARNING) and nothing is parked on the connection."""
    from django.db import connection, transaction

    from stapel_auth.oauth_server import activity

    transaction.set_autocommit(False)
    try:
        with transaction.atomic():
            assert connection.commit_on_exit is False
            parked = len(connection.run_on_commit)
            outcome = activity.consume(_forge(record, path_params={"document_id": str(uuid.uuid4())}), wait=False)
            assert outcome == "manual_transaction"
            assert len(connection.run_on_commit) == parked
    finally:
        transaction.rollback()
        transaction.set_autocommit(True)
    assert counter()[-1] == "manual_transaction"
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "manual" in r.getMessage()]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]


# ---------------------------------------------------------------- the API honours the retention


def test_the_api_lists_only_rows_inside_the_retention(record, user, browser, settings):
    mine = _connection(user)
    _old_rows(mine, 31)
    _old_rows(mine, 29)
    assert len(_rows()) == 3
    assert browser.get(ACTIVITY).json()["count"] == 2
    _configure(settings, {**ACTIVITY_CONFIG, "RETENTION_DAYS": 30})
    assert browser.get(ACTIVITY, {"connection": str(mine.pk)}).json()["count"] == 2
