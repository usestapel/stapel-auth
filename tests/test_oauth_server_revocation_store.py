"""The revocation store and the end of a connection, in transactions that
really commit (``on_commit`` runs, as in production).

- No store call runs inside the end's transaction: the ids are recorded as
  pending with the end and written after the commit.
- A store that raises costs one call per flush or retry, not one per id.
- The connection list retries the user's pending ids at most once per
  ``LIST_RETRY_INTERVAL_SECONDS``.
- The exposure bound with the store down: refresh, introspection and the
  exchange die at the end; a delegated token already minted is admitted
  until the store takes its id (a retry after it recovers), never past its
  own lifetime.
"""
from __future__ import annotations

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection as db  # noqa: E402
from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import full_flow, make_application, refresh  # noqa: E402
from stapel_auth.tests.test_oauth_server_connected_apps import LIST, _browser, _detail, server  # noqa: E402
from stapel_auth.tests.test_oauth_server_connections import (  # noqa: E402
    _exchange,
    _introspect,
    _mint,
    resource_service_status,
)

user = support.user
__all__ = ["server", "user"]
pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def owner(user, server):
    return _browser(user)


@pytest.fixture
def store(monkeypatch):
    """The revocation store under test control: ``mode`` is ``ok``,
    ``refuse`` (answers no) or ``raise`` (unreachable); ``calls`` records,
    per write, whether a transaction was open on the default database."""
    from stapel_core.core.token_blacklist import TokenBlacklist

    real = TokenBlacklist.blacklist_token

    class Store:
        mode = "ok"
        calls: list = []

        def write(self, blacklist, jti, ttl):
            self.calls.append(db.in_atomic_block)
            if self.mode == "refuse":
                return False
            if self.mode == "raise":
                raise ConnectionError("store unreachable")
            return real(blacklist, jti, ttl)

    controlled = Store()
    controlled.calls = []
    monkeypatch.setattr(TokenBlacklist, "blacklist_token", lambda blacklist, jti, ttl: controlled.write(blacklist, jti, ttl))
    return controlled


@pytest.fixture(autouse=True)
def _fresh_retry_marks():
    from django.core.cache import cache

    cache.clear()
    yield
    cache.clear()


def _row(user):
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects.get(user=user)


def _pending():
    from stapel_auth.oauth_server.models import PendingRevocation

    return PendingRevocation.objects.count()


def _interval_passed(user):
    from django.core.cache import cache

    from stapel_auth.oauth_server.connections import list_retry_key

    cache.delete(list_retry_key(user.pk))


@pytest.mark.parametrize("how", ["disconnect", "sign_out_everywhere"])
def test_the_store_is_written_only_after_the_end_committed(server, owner, user, settings, store, how):
    from stapel_auth.oauth_server import connections as lib

    tokens = full_flow(owner, make_application())
    minted = [_mint(tokens) for _ in range(3)]
    if how == "disconnect":
        assert owner.delete(_detail(_row(user).pk)).status_code == 204
    else:
        lib.end_for_user(user.pk, lib.REVOKE_ALL)
    assert store.calls == [False, False, False], "a store write ran inside the end's transaction"
    assert [resource_service_status(token, settings) for token in minted] == [401, 401, 401]
    assert _pending() == 0


def test_a_store_that_raises_costs_one_call_per_flush(server, owner, user, settings, store, caplog):
    from stapel_auth.oauth_server import connections as lib

    tokens = full_flow(owner, make_application())
    for _ in range(5):
        _mint(tokens)
    store.mode = "raise"
    lib.end_for_user(user.pk, lib.REVOKE_ALL)
    assert len(store.calls) == 1
    assert _pending() == 5
    errors = [r for r in caplog.records if r.levelname == "ERROR" and "not blacklisted" in r.getMessage()]
    assert len(errors) == 1 and "5 of 5" in errors[0].getMessage()
    assert _row(user).status == "ended"


def test_the_list_retries_pending_ids_at_most_once_per_interval(server, owner, user, settings, store):
    tokens = full_flow(owner, make_application())
    minted = [_mint(tokens) for _ in range(4)]
    store.mode = "refuse"
    assert owner.delete(_detail(_row(user).pk)).status_code == 204
    writes = []
    for _ in range(3):
        before = len(store.calls)
        assert owner.get(LIST, {"include": "ended"}).status_code == 200
        writes.append(len(store.calls) - before)
    assert writes == [1, 0, 0], "the first refusal stops the retry"
    store.mode = "ok"
    owner.get(LIST)
    assert [resource_service_status(token, settings) for token in minted] == [200] * 4, "still inside the interval"
    _interval_passed(user)
    owner.get(LIST)
    assert [resource_service_status(token, settings) for token in minted] == [401] * 4
    assert _pending() == 0


def _unreachable(*args, **kwargs):
    raise ConnectionError("cache down")


@pytest.mark.parametrize("answer", ["raises", "none"])
def test_a_cache_without_an_answer_falls_back_to_a_mark_in_the_process(server, owner, user, settings, store, monkeypatch, answer):
    """Only True or False from ``cache.add`` is an answer. A cache that
    raises, or swallows its error and answers None, gets a mark in this
    process with the same interval: one retry per interval, never none and
    never every call."""
    from django.core.cache import cache

    from stapel_auth.oauth_server import connections as lib

    tokens = full_flow(owner, make_application())
    minted = _mint(tokens)
    store.mode = "refuse"
    assert owner.delete(_detail(_row(user).pk)).status_code == 204
    monkeypatch.setattr(cache, "add", _unreachable if answer == "raises" else (lambda *a, **k: None))
    writes = []
    for _ in range(3):
        before = len(store.calls)
        assert owner.get(LIST).status_code == 200
        writes.append(len(store.calls) - before)
    assert writes == [1, 0, 0]
    store.mode = "ok"
    owner.get(LIST)
    assert resource_service_status(minted, settings) == 200, "still inside the interval"
    real = lib._clock
    monkeypatch.setattr(lib, "_clock", lambda: real() + 31)
    owner.get(LIST)
    assert _pending() == 0


@pytest.mark.parametrize("answer", ["raises", "none"])
def test_the_shared_mark_without_a_cache_answer_retries_once_per_interval(server, owner, user, store, monkeypatch, answer):
    from django.core.cache import cache

    from stapel_auth.oauth_server import connections as lib

    tokens = full_flow(owner, make_application())
    _mint(tokens)
    store.mode = "refuse"
    assert owner.delete(_detail(_row(user).pk)).status_code == 204
    monkeypatch.setattr(cache, "add", _unreachable if answer == "raises" else (lambda *a, **k: None))
    writes = []
    for _ in range(3):
        before = len(store.calls)
        lib.sweep()
        writes.append(len(store.calls) - before)
    assert writes == [1, 0, 0]
    real = lib._clock
    monkeypatch.setattr(lib, "_clock", lambda: real() + 31)
    before = len(store.calls)
    lib.sweep()
    assert len(store.calls) - before == 1


@pytest.mark.parametrize("mode", ["refuse", "raise"])
def test_the_exposure_bound_with_the_store_down(server, owner, user, settings, store, mode):
    """What stays usable after an end while the store is down, and what
    makes it stop."""
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.oauth_server.connections import retry_pending_revocations

    app = make_application()
    tokens = full_flow(owner, app)
    minted = [_mint(tokens) for _ in range(3)]
    store.mode = mode
    assert owner.delete(_detail(_row(user).pk)).status_code == 204
    # Dead at once, whatever the store does.
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _exchange(tokens["access_token"]).status_code == 400
    # Already minted: admitted while the store holds nothing, and recorded.
    assert [resource_service_status(token, settings) for token in minted] == [200, 200, 200]
    assert _pending() == 3
    listed = owner.get(LIST, {"include": "ended"}).json()["connections"][0]
    assert (listed["status"], listed["revocation_pending"]) == ("ended", True)
    # The store recovers: the next retry (sweep, exchange or list after the
    # interval) writes every pending id.
    store.mode = "ok"
    _interval_passed(user)
    owner.get(LIST)
    assert [resource_service_status(token, settings) for token in minted] == [401, 401, 401]
    assert _pending() == 0
    # Never recovering: nothing stays pending past the tokens' own lifetime.
    store.mode = mode
    later = full_flow(owner, app)
    _mint(later)
    assert owner.delete(_detail(_row_of_family(later).pk)).status_code == 204
    assert _pending() == 1
    assert retry_pending_revocations(now=timezone.now() + timedelta(seconds=301)) == 0
    assert _pending() == 0


def _row_of_family(tokens):
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects.filter(status="active").get()


# ---------------------------------------------------------------- the store as stapel-core ships it


class _Backend:
    """The cache behind stapel-core's real ``TokenBlacklist``: ``down``
    (every write costs *latency*, then raises, which the class turns into
    False) or up (every write costs *latency*, then is kept)."""

    def __init__(self, *, down, latency=0.0):
        self.down, self.latency, self.sets, self.kept = down, latency, 0, {}

    def set(self, key, value, timeout=None):
        import time

        self.sets += 1
        time.sleep(self.latency)
        if self.down:
            raise ConnectionError("cache unreachable")
        self.kept[key] = value

    def get(self, key, default=None):
        return self.kept.get(key, default)


@pytest.fixture
def backend(monkeypatch):
    from stapel_core.core import token_blacklist

    holder = {}

    def use(**kwargs):
        holder["backend"] = _Backend(**kwargs)
        monkeypatch.setattr(token_blacklist, "revocation_cache", lambda: holder["backend"])
        return holder["backend"]

    return use


def test_a_real_store_down_costs_one_write_per_call_and_no_hot_path_repeats_it(server, owner, user, settings, backend):
    """The real class answers False when its cache raises. The flush, the
    list's retry, the exchange's retry and the consent page's sweep each
    stop at the first failed write; the exchange and the sweep share one
    retry mark, the list has one per user."""
    from stapel_auth.oauth_server import connections as lib

    tokens = full_flow(owner, make_application())
    for _ in range(12):
        _mint(tokens)
    other = full_flow(owner, make_application(client_id="second-client"))
    down = backend(down=True)
    costs = {}

    def cost(name, call):
        down.sets = 0
        call()
        costs[name] = down.sets

    cost("disconnect", lambda: owner.delete(_detail(_row_of(tokens).pk)))
    cost("list", lambda: owner.get(LIST))
    cost("list again", lambda: owner.get(LIST))
    cost("exchange", lambda: _exchange(other["access_token"]))
    cost("sweep", lib.sweep)
    cost("exchange again", lambda: _exchange(other["access_token"]))
    assert costs == {"disconnect": 1, "list": 1, "list again": 0, "exchange": 1, "sweep": 0, "exchange again": 0}
    assert _pending() == 12


def test_a_slow_store_is_given_a_bounded_time_per_call(server, owner, user, settings, backend):
    """Every write is slow but succeeds: a flush stops once
    STORE_BUDGET has passed and leaves the rest pending for the retry."""
    import time

    from stapel_auth.oauth_server import connections as lib

    tokens = full_flow(owner, make_application())
    for _ in range(12):
        _mint(tokens)
    slow = backend(down=False, latency=lib.STORE_BUDGET.total_seconds() / 4)
    started = time.monotonic()
    assert owner.delete(_detail(_row_of(tokens).pk)).status_code == 204
    took = time.monotonic() - started
    assert took < lib.STORE_BUDGET.total_seconds() * 1.6, took
    flushed = slow.sets
    assert 3 <= flushed <= 5
    assert _pending() == 12 - flushed
    left = lib.retry_pending_revocations()
    assert left == _pending() < 12 - flushed, "the retry goes on where the flush stopped"


def test_the_exposure_bound_with_the_real_store_down(server, owner, user, settings, backend):
    """Dead at once at the end whatever the store does; a delegated token
    already minted is admitted until a retry after the store recovers
    writes its id, and never past its own lifetime."""
    from datetime import timedelta

    from django.core.cache import cache
    from django.utils import timezone

    from stapel_auth.oauth_server import connections as lib

    app = make_application()
    tokens = full_flow(owner, app)
    minted = [_mint(tokens) for _ in range(3)]
    backend(down=True)
    assert owner.delete(_detail(_row(user).pk)).status_code == 204
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _pending() == 3
    backend(down=False)
    assert [resource_service_status(token, settings) for token in minted] == [200, 200, 200]
    cache.delete(lib.SHARED_RETRY_KEY)
    lib.sweep()
    assert [resource_service_status(token, settings) for token in minted] == [401, 401, 401]
    assert _pending() == 0
    backend(down=True)
    later = full_flow(owner, app)
    _mint(later)
    assert owner.delete(_detail(_row_of(later).pk)).status_code == 204
    assert _pending() == 1
    assert lib.retry_pending_revocations(now=timezone.now() + timedelta(seconds=301)) == 0
    assert _pending() == 0


def _row_of(tokens):
    from stapel_auth.oauth_server.models import Connection
    from stapel_auth.tests.test_oauth_server_connections_pg import _connection_of

    return Connection.objects.get(pk=_connection_of(tokens["refresh_token"]).pk)


# ---------------------------------------------------------------- draining a backlog after an outage


@pytest.fixture
def later(monkeypatch):
    """Advance the clock the cache's marks expire on (and the process-local
    marks'), not the marks themselves: ``later(seconds)``."""
    import time as real_time
    import types

    from django.core.cache.backends import base, locmem

    from stapel_auth.oauth_server import connections as lib

    offset = [0.0]
    clock = types.SimpleNamespace(time=lambda: real_time.time() + offset[0])
    monkeypatch.setattr(base, "time", clock)
    monkeypatch.setattr(locmem, "time", clock)
    real = lib._clock
    monkeypatch.setattr(lib, "_clock", lambda: real() + offset[0])

    def advance(seconds):
        offset[0] += seconds

    return advance


def _backlog(user, owner, n, *, first_expiry=120):
    """An ended connection of *user* and *n* pending ids for it, expiring
    one second apart from *first_expiry* seconds on."""
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.oauth_server.models import PendingRevocation

    tokens = full_flow(owner, make_application(client_id=f"backlog-{n}"))
    row = _row_of(tokens)
    assert owner.delete(_detail(row.pk)).status_code == 204
    now = timezone.now()
    PendingRevocation.objects.bulk_create(
        PendingRevocation(
            jti=f"backlog-{index}", expires_at=now + timedelta(seconds=first_expiry + index), connection_id=row.pk,
            recorded_at=now,
        )
        for index in range(n)
    )
    return row


@pytest.mark.parametrize("path", ["sweep", "list", "exchange"])
def test_a_marked_retry_drains_a_backlog_past_one_batch(server, owner, user, store, path, monkeypatch):
    """603 ids pending after an outage, the store back and fast: one marked
    retry writes every one (batch after batch inside its budget, the
    budget's clock held still so the machine's load is not the subject),
    then clears its mark."""
    from django.core.cache import cache

    from stapel_auth.oauth_server import connections as lib

    still = lib._clock()
    monkeypatch.setattr(lib, "_clock", lambda: still)
    other = full_flow(owner, make_application(client_id="still-connected"))
    _backlog(user, owner, 603)
    assert _pending() == 603
    if path == "sweep":
        lib.sweep()
        key = lib.SHARED_RETRY_KEY
    elif path == "exchange":
        assert _exchange(other["access_token"]).status_code == 200
        key = lib.SHARED_RETRY_KEY
    else:
        assert owner.get(LIST).status_code == 200
        key = lib.list_retry_key(user.pk)
    assert _pending() == 0
    assert cache.get(key) is None, "a retry that wrote everything clears its mark"


def test_the_sweep_command_writes_with_its_own_budget(server, monkeypatch):
    """``manage.py oauth_server_sweep`` gives the store two minutes, not a
    request path's one second."""
    from datetime import timedelta

    from stapel_auth.oauth_server import connections as lib

    budgets = []
    monkeypatch.setattr(lib, "retry_pending_revocations", lambda now=None, **kw: budgets.append(kw.get("budget")) or 0)
    lib.drain()
    assert budgets == [timedelta(minutes=2)]
    assert lib.STORE_BUDGET == timedelta(seconds=1)


def test_a_flush_writes_the_latest_expiry_first(server, owner, user, store, monkeypatch):
    """The flush after an end, against a store that takes two writes and
    then refuses: the two written are the ones that stay usable longest."""
    from stapel_auth.oauth_server import connections as lib
    from stapel_auth.oauth_server.models import PendingRevocation

    row = _backlog(user, owner, 6)
    taken = []
    real = store.write

    def two_then_refuse(blacklist, jti, ttl):
        if len(taken) >= 2:
            return False
        taken.append(jti)
        return real(blacklist, jti, ttl)

    monkeypatch.setattr(store, "write", two_then_refuse)
    lib.flush_pending(row.pk, [f"backlog-{index}" for index in range(6)])
    assert taken == ["backlog-5", "backlog-4"]
    assert sorted(PendingRevocation.objects.values_list("jti", flat=True)) == [f"backlog-{index}" for index in range(4)]


def test_releasing_a_mark_drops_the_mark_in_the_process_too(server, monkeypatch):
    """With no cache answer the mark lives in this process: releasing it
    makes the next claim due at once."""
    from django.core.cache import cache

    from stapel_auth.oauth_server import connections as lib

    monkeypatch.setattr(cache, "add", _unreachable)
    key = "stapel_auth:oauth_server:test-release"
    assert lib.claim_mark(key, 30) is True
    assert lib.claim_mark(key, 30) is False
    lib.release_mark(key)
    assert lib.claim_mark(key, 30) is True
    lib.release_mark(key)


def test_lapsed_marks_in_the_process_are_pruned(server, monkeypatch):
    """Past 1024 marks in the process, a claim drops the lapsed ones: the
    fallback never grows without bound."""
    from django.core.cache import cache

    from stapel_auth.oauth_server import connections as lib

    monkeypatch.setattr(cache, "add", _unreachable)
    monkeypatch.setattr(lib, "_local_marks", {f"lapsed-{index}": 0.0 for index in range(1024)})
    assert lib.claim_mark("stapel_auth:oauth_server:test-prune", 30) is True
    assert list(lib._local_marks) == ["stapel_auth:oauth_server:test-prune"]


def test_the_sweep_command_drains_every_pending_id(server, owner, user, store):
    from django.core.management import call_command

    _backlog(user, owner, 603)
    call_command("oauth_server_sweep", verbosity=0)
    assert _pending() == 0


def test_the_sweep_command_stops_at_a_refusal(server, owner, user, store):
    from django.core.management import call_command

    _backlog(user, owner, 603)
    store.mode = "refuse"
    before = len(store.calls)
    call_command("oauth_server_sweep", verbosity=0)
    assert len(store.calls) - before == 1
    assert _pending() == 603


def test_the_latest_expiry_is_written_first(server, owner, user, store, monkeypatch):
    """A store that takes a few writes and then refuses: the ids written are
    the ones that would stay usable longest."""
    from stapel_auth.oauth_server import connections as lib
    from stapel_auth.oauth_server.models import PendingRevocation

    _backlog(user, owner, 10)
    taken = []
    real = store.write

    def five_then_refuse(blacklist, jti, ttl):
        if len(taken) >= 5:
            store.calls.append(db.in_atomic_block)
            return False
        taken.append(jti)
        return real(blacklist, jti, ttl)

    monkeypatch.setattr(store, "write", five_then_refuse)
    lib.retry_pending_revocations()
    assert taken == [f"backlog-{index}" for index in range(9, 4, -1)]
    assert sorted(PendingRevocation.objects.values_list("jti", flat=True)) == [f"backlog-{index}" for index in range(5)]


def test_a_failed_marked_retry_keeps_its_mark_until_the_interval_passes(server, owner, user, store, later):
    from stapel_auth.oauth_server import connections as lib

    _backlog(user, owner, 3)
    store.mode = "refuse"
    writes = []
    for step in ("first", "inside the interval", "after it"):
        if step == "after it":
            later(31)  # the documented 30 s, as a number: the interval itself is under test
        before = len(store.calls)
        lib.sweep()
        writes.append(len(store.calls) - before)
    assert writes == [1, 0, 1]
    assert _pending() == 3


def test_a_retry_that_wrote_everything_leaves_the_next_one_due(server, owner, user, store):
    """No mark is left behind by a retry that finished: a new pending id is
    retried by the next call, not 30 s later."""
    from stapel_auth.oauth_server import connections as lib

    _backlog(user, owner, 3)
    lib.sweep()
    assert _pending() == 0
    tokens = full_flow(owner, make_application(client_id="ends-during-the-outage"))
    _mint(tokens)
    store.mode = "refuse"
    assert owner.delete(_detail(_row_of(tokens).pk)).status_code == 204
    assert _pending() == 1
    store.mode = "ok"
    lib.sweep()
    assert _pending() == 0
