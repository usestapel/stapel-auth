"""The activity consumer racing what ends or deletes a connection, on a real
PostgreSQL server.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
Each round takes one real access record (stapel-core's middleware on a
resource service, delivered in-process) and then releases consumers of
fresh copies of it together with, on their own threads and connections:

- the user's disconnect (``DELETE connections/<id>/``): every read made
  before the end is counted, the connection ends once;
- erasure (``erase_for_user``) and the user's deletion: nothing survives,
  nothing is recreated, and no foreign-key failure: a record committed
  between the cascade's collection and its delete (a host listening to every
  deletion makes Django collect the rows instead of deleting by query) is
  deleted under the connection locks, pinned deterministically and
  inverted;
- the retention purge: old rows go, the fresh counts are all there.
No error, no deadlock.
"""
from __future__ import annotations

import os
import uuid
from datetime import timedelta

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests.test_oauth_server_activity import (  # noqa: E402
    SERVICE,
    _browser,
    _connected,
    _forge,
    _read,
    app,
    published,
    server,
)
from stapel_auth.tests.test_oauth_server_connections_pg import _lock_waiters, _together  # noqa: E402

__all__ = ["app", "published", "server"]

ROUNDS = 20
CONSUMERS = 3

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)
pytestmark = [requires_postgres, pytest.mark.django_db(transaction=True)]


def test_the_suite_honoured_the_database_url():
    """This module cannot go green by quietly running on SQLite."""
    assert os.environ.get("STAPEL_TEST_DATABASE_URL")
    assert connection.vendor == "postgresql"


def _person(n):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.create_user(
        username=f"activity-{n}-{uuid.uuid4().hex[:6]}", email=f"a{n}-{uuid.uuid4().hex[:6]}@example.com",
        password="x" * 16,
    )


def _one_record(person, app, published):
    """A live connection of *person* and one real access record for it."""
    browser = _browser(person)
    token = _connected(browser, app)
    published.clear()
    assert _read(token, f"/docs/{uuid.uuid4()}/").status_code == 200
    [event] = published
    return browser, event


def _consumers(event, results):
    from stapel_auth.oauth_server.activity import consume

    # Each a new row (another object), and one more count on the first.
    copies = [_forge(event, path_params={"document_id": str(uuid.uuid4())}) for _ in range(CONSUMERS - 1)]
    copies.append(_forge(event))
    return [lambda copy=copy: results.append(consume(copy)) for copy in copies]


def _activity(**filters):
    from stapel_auth.oauth_server.models import ConnectionActivity

    return ConnectionActivity.objects.filter(**filters)


def test_consumption_racing_the_disconnect(server, app, published):
    from stapel_auth.oauth_server.models import Connection

    for n in range(ROUNDS):
        person = _person(n)
        browser, event = _one_record(person, app, published)
        row = Connection.objects.get(user=person)
        results, answers = [], []
        _together(*_consumers(event, results), lambda: answers.append(browser.delete(
            f"/auth/api/v1/connections/{row.pk}/").status_code))
        row.refresh_from_db()
        assert answers == [204] and row.status == "ended", (n, answers)
        assert results == ["stored"] * CONSUMERS, (n, results)
        assert sum(_activity(connection=row).values_list("count", flat=True)) == 1 + CONSUMERS


@pytest.mark.parametrize("erase", ["erase_for_user", "user.delete"])
def test_consumption_racing_erasure(server, app, published, erase):
    from stapel_auth.oauth_server.connections import erase_for_user
    from stapel_auth.oauth_server.models import Connection

    outcomes = set()
    for n in range(ROUNDS):
        person = _person(n)
        _, event = _one_record(person, app, published)
        row = Connection.objects.get(user=person)
        results = []
        target = (lambda: erase_for_user(person.pk)) if erase == "erase_for_user" else person.delete
        _together(*_consumers(event, results), target)
        outcomes |= set(results)
        assert set(results) <= {"stored", "unknown_connection", "erased"}, (n, results)
        assert not Connection.objects.filter(pk=row.pk).exists()
        assert not _activity(connection_id=row.pk).exists()
    print(f"\n{erase}: consumer outcomes seen {sorted(outcomes)}")


def test_consumption_racing_the_retention_purge(server, app, published):
    from stapel_auth.oauth_server.connections import end_connection, purge_retained
    from stapel_auth.oauth_server.models import Connection, ConnectionActivity

    for n in range(ROUNDS):
        person = _person(n)
        _, event = _one_record(person, app, published)
        row = Connection.objects.get(user=person)
        old = (timezone.now() - timedelta(days=40)).replace(second=0, microsecond=0)
        ConnectionActivity.objects.bulk_create(
            ConnectionActivity(
                connection=row, bucket=old - timedelta(minutes=i), service=SERVICE, outcome="ok",
                object_id=str(uuid.uuid4()), first_at=old, last_at=old,
            )
            for i in range(20)
        )
        # An ended connection of the same user, past the period, goes whole.
        _, gone_event = _one_record(person, app, published)
        gone = Connection.objects.get(pk=gone_event.payload["connection_id"])
        end_connection(gone, "user_revoked")
        Connection.objects.filter(pk=gone.pk).update(ended_at=timezone.now() - timedelta(days=40))
        results = []
        _together(*_consumers(event, results), lambda: purge_retained())
        assert results == ["stored"] * CONSUMERS, (n, results)
        row.refresh_from_db()
        assert row.status == "active" and row.ended_at is None
        assert not Connection.objects.filter(pk=gone.pk).exists()
        assert not _activity(connection=row, bucket__lt=timezone.now() - timedelta(days=30)).exists()
        assert sum(_activity(connection=row).values_list("count", flat=True)) == 1 + CONSUMERS


def _record_lands_after_collection(monkeypatch, event, results):
    """Deliver one more record, committed on its own connection, at the
    moment the user's deletion has collected its cascade and is about to
    end the connections (``on_user_delete`` calling ``end_for_user``)."""
    from stapel_auth.oauth_server import connections
    from stapel_auth.tests.test_oauth_server_race_pg import _run_pair

    from stapel_auth.oauth_server.activity import consume

    real = connections.end_for_user

    def late_record_first(user_id, reason):
        # A new row (another object), not a count on a collected one.
        fresh = _forge(event, path_params={"document_id": str(uuid.uuid4())})
        errors, finished = _run_pair(lambda: results.append(consume(fresh)))
        assert finished and not errors, errors
        return real(user_id, reason)

    monkeypatch.setattr(connections, "end_for_user", late_record_first)


@pytest.fixture
def every_model_observed():
    """A host listening to every deletion (an audit trail, a cache): Django
    then collects the activity rows one by one instead of deleting them by
    a query at delete time, so a row added after the collection is missed."""
    from django.db.models.signals import pre_delete

    def observe(sender, instance, **kwargs):
        pass

    pre_delete.connect(observe, weak=False, dispatch_uid="activity-pg-observer")
    yield
    pre_delete.disconnect(dispatch_uid="activity-pg-observer")


def test_a_record_landing_after_the_cascade_was_collected(server, app, published, monkeypatch, every_model_observed):
    from stapel_auth.oauth_server.models import Connection

    person = _person(0)
    _, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    results = []
    _record_lands_after_collection(monkeypatch, event, results)
    person.delete()
    assert results == ["stored"]
    assert not Connection.objects.filter(pk=row.pk).exists()
    assert not _activity(connection_id=row.pk).exists()


def test_without_the_locked_clear_that_record_fails_the_deletion(server, app, published, monkeypatch, every_model_observed):
    """Inversion: the cascade alone misses the row and the user's deletion
    fails on the foreign key."""
    from django.db import IntegrityError

    from stapel_auth.oauth_server import connections

    person = _person(0)
    _, event = _one_record(person, app, published)
    results = []
    _record_lands_after_collection(monkeypatch, event, results)
    monkeypatch.setattr(connections, "clear_activity_locked", lambda user_id: None)
    with pytest.raises(IntegrityError):
        person.delete()
    assert results == ["stored"]


def test_a_late_record_for_an_already_ended_connection_during_erasure(server, app, published, every_model_observed):
    """A connection the user ended earlier is not re-ended by the erasure,
    so a late record (a read made before its end) is still counted for it.
    Released once the erasure's delete has collected the connection (its
    ``pre_delete``): the consumer waits on the connection lock the erasure
    holds, then finds nothing; nothing fails the deletion."""
    import threading

    from django.db.models.signals import pre_delete

    from stapel_auth.oauth_server.activity import consume
    from stapel_auth.oauth_server.connections import end_connection, erase_for_user
    from stapel_auth.oauth_server.models import Connection
    from stapel_auth.tests.test_oauth_server_race_pg import _run_pair

    person = _person(0)
    _, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    end_connection(row, "user_revoked")
    results, threads = [], []
    fresh = _forge(event, path_params={"document_id": str(uuid.uuid4())})

    def late_record(sender, instance, **kwargs):
        if threads:
            return
        thread = threading.Thread(target=lambda: _run_pair(lambda: results.append(consume(fresh))))
        threads.append(thread)
        thread.start()
        thread.join(2)

    pre_delete.connect(late_record, sender=Connection, weak=False, dispatch_uid="activity-pg-late")
    try:
        erase_for_user(person.pk)
    finally:
        pre_delete.disconnect(sender=Connection, dispatch_uid="activity-pg-late")
    threads[0].join(10)
    assert results == ["unknown_connection"], results
    assert not Connection.objects.filter(pk=row.pk).exists()
    assert not _activity(connection_id=row.pk).exists()


def _holding(row):
    """Hold the connection row FOR UPDATE in another thread until the
    returned release event is set; returns ``(thread, release)``."""
    import threading

    from django.db import transaction

    from stapel_auth.oauth_server.models import Connection

    holding, release = threading.Event(), threading.Event()

    def hold():
        from django.db import connection as own

        try:
            with transaction.atomic():
                Connection.objects.select_for_update().get(pk=row.pk)
                holding.set()
                assert release.wait(20)
        finally:
            own.close()

    holder = threading.Thread(target=hold)
    holder.start()
    assert holding.wait(10)
    return holder, release


def test_the_in_process_consumer_waits_a_bounded_time_for_the_connection(server, app, published, caplog):
    """Inside a resource request the record waits at most
    IN_PROCESS_LOCK_TIMEOUT for a connection another transaction holds:
    held past it, the record is dropped (``busy``, counted, one WARNING per
    connection per window); released within it, the record is counted. The
    broker consumer waits for the lock however long it is held."""
    import threading
    import time

    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import Connection

    person = _person(0)
    _browser_, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    before = _activity(connection=row).count()

    holder, release = _holding(row)
    try:
        started = time.monotonic()
        assert activity.consume(_forge(event, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "busy"
        waited_for = time.monotonic() - started
        activity.handle_in_process(_forge(event, path_params={"document_id": str(uuid.uuid4())}))
    finally:
        release.set()
        holder.join(20)
    bound = activity.IN_PROCESS_LOCK_TIMEOUT.total_seconds()
    assert bound * 0.8 <= waited_for < bound + 1.0, waited_for
    assert _activity(connection=row).count() == before
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "busy" in r.getMessage()]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    assert "locked" in warnings[0].getMessage() and "queue" not in warnings[0].getMessage()

    holder, release = _holding(row)
    threading.Timer(bound / 4, release.set).start()
    try:
        assert activity.consume(_forge(event, path_params={"document_id": str(uuid.uuid4())}), wait=False) == "stored"
    finally:
        release.set()
        holder.join(20)

    holder, release = _holding(row)
    waited = []

    def consume_waiting():
        from django.db import connection as own

        try:
            waited.append(activity.consume(_forge(event, path_params={"document_id": str(uuid.uuid4())})))
        finally:
            own.close()

    broker = threading.Thread(target=consume_waiting)
    try:
        broker.start()
        time.sleep(bound * 3)
        assert waited == [] and _lock_waiters()
    finally:
        release.set()
        holder.join(20)
    broker.join(20)
    assert waited == ["stored"]
    assert _activity(connection=row).count() == before + 2


@pytest.mark.parametrize("parallel", [2, 8, 16])
def test_an_applications_parallel_reads_are_all_counted(server, app, published, settings, parallel):
    """One connection, *parallel* in-process records at once (an assistant
    reading several objects in parallel), 5 rounds: none is lost."""
    import threading

    from django.db.models import Sum

    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import Connection

    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {**settings.STAPEL_AUTH["OAUTH_SERVER"], "ACTIVITY_MAX_NEW_ROWS_PER_MINUTE": 1000},
    }
    person = _person(0)
    _browser_, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    before = _activity(connection=row).aggregate(n=Sum("count"))["n"] or 0
    for _ in range(5):
        go = threading.Barrier(parallel)
        copies = [_forge(event, path_params={"document_id": str(uuid.uuid4())}) for _ in range(parallel)]

        def deliver(copy):
            from django.db import connection as own

            try:
                go.wait(10)
                activity.handle_in_process(copy)
            finally:
                own.close()

        threads = [threading.Thread(target=deliver, args=(copy,)) for copy in copies]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
    counted = (_activity(connection=row).aggregate(n=Sum("count"))["n"] or 0) - before
    assert counted == 5 * parallel


# ---------------------------------------------------------------- the in-process consumer and the caller's transaction


def _session_settings(using=None):
    """``[lock_timeout, synchronous_commit]`` of this thread's connection."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('lock_timeout'), current_setting('synchronous_commit')")
        return list(cursor.fetchone())


def _on_its_own_thread(target, timeout=20):
    """Run *target* on a thread with its own database connection; returns
    ``(result, seconds)`` or raises what it raised."""
    import threading
    import time

    out = {}

    def run():
        from django.db import connection as own

        started = time.monotonic()
        try:
            out["result"] = target()
        except BaseException as exc:  # noqa: BLE001
            out["error"] = exc
        finally:
            out["seconds"] = time.monotonic() - started
            own.close()

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(timeout)
    assert not thread.is_alive(), "still running"
    if "error" in out:
        raise out["error"]
    return out["result"], out["seconds"]


def _locked_elsewhere(pk) -> bool:
    """Whether another transaction holds the connection row right now."""
    from django.db import OperationalError, transaction

    from stapel_auth.oauth_server.models import Connection

    def probe():
        try:
            with transaction.atomic():
                Connection.objects.select_for_update(nowait=True).get(pk=pk)
            return False
        except OperationalError:
            return True

    return _on_its_own_thread(probe)[0]


def _fresh(event):
    return _forge(event, path_params={"document_id": str(uuid.uuid4())})


def _object(event):
    return event.payload["path_params"]["document_id"]


def test_in_its_own_transaction_the_consumer_bounds_its_lock_wait_and_skips_the_flush(server, app, published, monkeypatch):
    """Outermost (autocommit on, no atomic block): the consumer's own
    transaction runs with ``lock_timeout = 250ms`` and ``synchronous_commit
    = off``, and the session is back to its own settings after it."""
    from stapel_auth.oauth_server import activity, connections

    person = _person(0)
    _, event = _one_record(person, app, published)
    seen = []
    real = connections.lock

    def lock(pk):
        row = real(pk)
        seen.append(_session_settings())
        return row

    monkeypatch.setattr(connections, "lock", lock)
    before = _session_settings()
    assert activity.consume(_fresh(event), wait=False) == "stored"
    assert seen == [["250ms", "off"]]
    assert _session_settings() == before == ["0", "on"]


def test_a_record_inside_a_callers_transaction_is_consumed_after_its_commit(server, app, published):
    """A caller's transaction is open (a host middleware wrapping the request
    in ``atomic``): nothing is written in it and nothing of the connection is
    locked by it; the record is consumed once the caller commits, in a
    transaction of its own. Meanwhile another thread's record is stored and
    the user's disconnect is not held up."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity, connections
    from stapel_auth.oauth_server.models import Connection

    person = _person(0)
    _, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    inside, parallel = _fresh(event), _fresh(event)
    with transaction.atomic():
        assert activity.consume(inside, wait=False) == "deferred"
        assert _session_settings() == ["0", "on"]
        assert not _locked_elsewhere(row.pk)
        outcome, _ = _on_its_own_thread(lambda: activity.consume(parallel, wait=False))
        assert outcome == "stored"
        ended, took = _on_its_own_thread(lambda: connections.end_connection(row.pk, connections.USER_REVOKED))
        assert ended is True and took < 2, took
        assert not _activity(connection=row, object_id=_object(inside)).exists()
    assert _session_settings() == ["0", "on"]
    assert _activity(connection=row, object_id=_object(inside)).count() == 1
    assert _activity(connection=row, object_id=_object(parallel)).count() == 1


def test_a_record_inside_a_transaction_the_caller_rolls_back_is_lost(server, app, published):
    """The accepted cost of deferring: the caller's rollback takes the record."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import Connection

    person = _person(0)
    _, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    lost = _fresh(event)
    with pytest.raises(RuntimeError):
        with transaction.atomic():
            assert activity.consume(lost, wait=False) == "deferred"
            raise RuntimeError("the host rolls back")
    assert not _activity(connection=row, object_id=_object(lost)).exists()
    assert _session_settings() == ["0", "on"]


def test_a_nested_read_in_an_atomic_request_is_recorded_after_the_view_commits(server, app, published, monkeypatch):
    """``ATOMIC_REQUESTS``: a host view makes a nested delegated read, then
    does its own work in the same transaction. The connection row is not
    locked by the view's transaction, a parallel read of the application is
    stored, the host's settings are its own, and the nested read is counted
    once the view commits."""
    from django.db import transaction
    from django.test import Client, override_settings

    from stapel_auth.oauth_server.models import Connection
    from stapel_auth.tests import oauth_server_activity_urls as urls
    from stapel_auth.tests.test_oauth_server_activity import RESOURCE_SIDE

    monkeypatch.setitem(connection.settings_dict, "ATOMIC_REQUESTS", True)
    person = _person(0)
    token = _connected(_browser(person), app)
    row = Connection.objects.get(user=person)
    nested, parallel = uuid.uuid4(), uuid.uuid4()

    def host_work(out):
        out["in_atomic"] = connection.in_atomic_block
        out["settings"] = _session_settings()
        out["locked"] = _locked_elsewhere(row.pk)
        out["parallel"] = _on_its_own_thread(lambda: _read(token, f"/docs/{parallel}/").status_code)[0]
        out["parallel_rows"] = _on_its_own_thread(
            lambda: _activity(connection=row, object_id=str(parallel)).count()
        )[0]
        with transaction.atomic():
            out["host_write"] = Connection.objects.filter(pk=row.pk).update(last_used_at=row.last_used_at)

    monkeypatch.setitem(urls.OUTER_HOOK, "after", host_work)
    with override_settings(STAPEL_DELEGATION=RESOURCE_SIDE):
        answer = Client(HTTP_AUTHORIZATION=f"Bearer {token}").get(f"/docs/{nested}/outer/")
    assert answer.status_code == 200, answer.content
    out = answer.json()
    assert out["nested_status"] == 200 and out["in_atomic"] is True
    assert out["settings"] == ["0", "on"]
    assert out["locked"] is False
    assert (out["parallel"], out["parallel_rows"]) == (200, 1)
    assert out["host_write"] == 1
    assert _activity(connection=row, object_id=str(nested), route="docs-detail").count() == 1
    assert _session_settings() == ["0", "on"]


def test_with_manual_transactions_the_record_is_dropped_untouched(server, app, published, caplog):
    """Autocommit off and no atomic block (the host manages the transaction
    itself): ``on_commit`` is not available, so the record is dropped
    (``manual_transaction``, one WARNING per window), no session setting is
    changed and no lock is taken."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import Connection

    person = _person(0)
    _, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    dropped = [_fresh(event) for _ in range(3)]
    transaction.set_autocommit(False)
    try:
        assert [activity.consume(record, wait=False) for record in dropped] == ["manual_transaction"] * 3
        assert _session_settings() == ["0", "on"]
        assert not _locked_elsewhere(row.pk)
    finally:
        transaction.rollback()
        transaction.set_autocommit(True)
    assert not any(_activity(connection=row, object_id=_object(record)).exists() for record in dropped)
    warnings = [r for r in caplog.records if r.levelname == "WARNING" and "manual" in r.getMessage()]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]


def test_deferred_records_of_one_commit_share_one_lock_wait(server, app, published, monkeypatch):
    """Eight records deferred by one host transaction, the connection row
    held by another transaction: on the commit the first waits the lock
    bound and is dropped, the other seven are dropped without asking for
    the lock, so the host's commit is held one bound, not eight."""
    from django.db import transaction

    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import Connection

    person = _person(0)
    _, event = _one_record(person, app, published)
    row = Connection.objects.get(user=person)
    outcomes, waits = [], []
    real_drop, real_lock = activity._drop, activity._lock_connection
    monkeypatch.setattr(activity, "_drop", lambda outcome, record=None: outcomes.append(outcome) or real_drop(outcome, record))
    monkeypatch.setattr(activity, "_lock_connection", lambda pk, **kw: waits.append(kw) or real_lock(pk, **kw))
    holder, release = _holding(row)
    try:
        with transaction.atomic():
            deferred = [activity.consume(_fresh(event), wait=False) for _ in range(8)]
    finally:
        release.set()
        holder.join(20)
    assert deferred == ["deferred"] * 8
    assert outcomes == ["busy"] * 8
    assert len(waits) == 1, waits
    assert _session_settings() == ["0", "on"]


def test_a_record_caused_by_a_record_on_the_same_thread_is_dropped_at_once(server, app, published, monkeypatch):
    """A host receiver on the activity row makes another delegated read of
    the same connection on the same thread: deferred to the consumer's own
    commit, it finds its thread holding the connection's turn and is
    dropped (``reentrant``) at once instead of waiting for itself."""
    from django.db.models.signals import post_save

    from stapel_auth.oauth_server import activity
    from stapel_auth.oauth_server.models import ConnectionActivity

    person = _person(0)
    _, event = _one_record(person, app, published)
    outcomes = []
    real = activity._drop
    monkeypatch.setattr(activity, "_drop", lambda outcome, record=None: outcomes.append(outcome) or real(outcome, record))
    inner = []

    def receiver(sender, instance, created, **kwargs):
        if created and not inner:
            inner.append(activity.consume(_fresh(event), wait=False))

    turns = []
    real_turn = activity._wait_turn
    monkeypatch.setattr(activity, "_wait_turn", lambda queue, **kw: turns.append(queue) or real_turn(queue, **kw))
    post_save.connect(receiver, sender=ConnectionActivity, weak=False, dispatch_uid="activity-pg-reentrant")
    try:
        assert activity.consume(_fresh(event), wait=False) == "stored"
    finally:
        post_save.disconnect(sender=ConnectionActivity, dispatch_uid="activity-pg-reentrant")
    assert inner == ["deferred"]
    assert outcomes == ["reentrant"]
    assert len(turns) == 1, "the re-entrant record waited for a turn"
