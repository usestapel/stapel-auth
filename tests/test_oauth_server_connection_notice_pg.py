"""The new-connection notification under real concurrency (PostgreSQL).

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
Real commits, so the ``on_commit`` hook runs as in production:

- one activation, one request;
- twelve ``notify_created`` of one connection at once: one request (the
  atomic claim on ``notified_at``);
- sixteen activations of one user notified at once: exactly the cap (the
  count and the claim under the user's row lock);
- two redemptions of one code: one request if the hook claims it before the
  second redemption ends the connection, none if the end comes first; each
  order forced, then both left to race.
"""
from __future__ import annotations

import os
import threading

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection  # noqa: E402
from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import exchange, full_flow, make_application, obtain_code  # noqa: E402
from stapel_auth.tests.test_oauth_server_connected_apps import _browser, server  # noqa: E402

user = support.user
__all__ = ["server", "user"]

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)
pytestmark = [requires_postgres, pytest.mark.django_db(transaction=True)]


def test_the_suite_honoured_the_database_url():
    """This module cannot go green by quietly running on SQLite."""
    assert os.environ.get("STAPEL_TEST_DATABASE_URL")
    assert connection.vendor == "postgresql"


@pytest.fixture
def owner(user, server):
    return _browser(user)


@pytest.fixture
def requested(server, settings, monkeypatch):
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **settings.STAPEL_AUTH["OAUTH_SERVER"],
            "CONNECTION_NOTIFICATION_TYPE": "oauth_connection_created",
            "CONNECTIONS_URL": "/app/security",
            "CONNECTION_MAX_PER_USER": 50,
        },
    }
    calls = []
    lock = threading.Lock()

    def capture(**kwargs):
        with lock:
            calls.append(kwargs)
        return True

    monkeypatch.setattr("stapel_core.notifications.request_notification", capture)
    return calls


def _fan(n, target):
    from django.db import connection as thread_connection

    barrier = threading.Barrier(n)
    results, errors = [None] * n, []

    def run(i):
        try:
            barrier.wait(10)
            results[i] = target(i)
        except BaseException as exc:  # noqa: BLE001
            errors.append(repr(exc))
        finally:
            thread_connection.close()

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert all(not thread.is_alive() for thread in threads), "deadlock or hang"
    return results, errors


def test_one_activation_one_request(requested, owner):
    full_flow(owner, make_application())
    assert len(requested) == 1


def test_the_claim_holds_under_concurrency(requested, owner, user):
    from stapel_auth.oauth_server.connections import notify_created
    from stapel_auth.oauth_server.models import Connection

    full_flow(owner, make_application())
    row = Connection.objects.get(user=user)
    Connection.objects.filter(pk=row.pk).update(notified_at=None)
    requested.clear()
    results, errors = _fan(12, lambda i: notify_created(row.pk))
    assert not errors, errors
    assert results.count(True) == 1 and len(requested) == 1


def test_the_cap_holds_under_concurrency(requested, owner, user):
    from stapel_auth.oauth_server.connections import NOTIFICATIONS_PER_DAY, notify_created
    from stapel_auth.oauth_server.models import Connection

    app = make_application()
    for _ in range(16):
        full_flow(owner, app)
    Connection.objects.filter(user=user).update(notified_at=None, notice_suppressed_at=None)
    requested.clear()
    pks = list(Connection.objects.filter(user=user).values_list("pk", flat=True))
    results, errors = _fan(len(pks), lambda i: notify_created(pks[i]))
    assert not errors, errors
    assert results.count(True) == NOTIFICATIONS_PER_DAY and len(requested) == NOTIFICATIONS_PER_DAY
    assert Connection.objects.filter(user=user, notice_suppressed_at__isnull=False).count() == len(pks) - NOTIFICATIONS_PER_DAY


def _on_its_own_connection(target):
    """Run *target* to its end on another thread and database connection."""
    (result,), errors = _fan(1, lambda i: target())
    assert not errors, errors
    return result


@pytest.mark.parametrize("replay, requests", [
    ("before the hook", 0),
    ("between the hook's read and its claim", 0),
    ("after the hook", 1),
])
def test_a_code_redeemed_twice_in_each_order(requested, owner, user, monkeypatch, replay, requests):
    """The second redemption ends the connection of the first. The hook of the
    first runs after its commit, so either can come first: the notification is
    requested only if the hook claims it while the connection is active."""
    from stapel_auth.oauth_server import connections
    from stapel_auth.oauth_server.models import Connection

    app = make_application()
    code, verifier = obtain_code(owner, app)
    replayed = []

    def redeem_again():
        replayed.append(_on_its_own_connection(lambda: exchange(Client(), app, code, verifier).status_code))
        assert Connection.objects.get(user=user).status == "ended"

    real_hook, real_lock = connections.notify_created, connections.lock_user

    in_hook = threading.Event()

    def hook(pk):
        in_hook.set()
        if replay == "before the hook":
            redeem_again()
        answer = real_hook(pk)
        if replay == "after the hook":
            assert Connection.objects.get(pk=pk).status == "active"
            redeem_again()
        return answer

    def lock_user(user_id):
        if replay.startswith("between") and in_hook.is_set() and not replayed:
            redeem_again()
        return real_lock(user_id)

    monkeypatch.setattr(connections, "notify_created", hook)
    monkeypatch.setattr(connections, "lock_user", lock_user)
    first = exchange(Client(), app, code, verifier)

    # The first client is not given tokens that are dead already.
    assert (replayed, first.status_code) == ([400], 400), first.content
    assert len(requested) == requests
    row = Connection.objects.get(user=user)
    assert row.status == "ended" and (row.notified_at is not None) == bool(requests)


def test_a_code_redeemed_twice_at_once_requests_at_most_once(requested, owner, user):
    """The same two redemptions with nothing holding them: whichever order
    they take, the request matches the claim, and the claim is not later than
    the end."""
    from stapel_auth.oauth_server.models import Connection

    app = make_application()
    for _ in range(10):
        Connection.objects.filter(user=user).delete()
        requested.clear()
        code, verifier = obtain_code(owner, app)
        results, errors = _fan(2, lambda i: exchange(Client(), app, code, verifier).status_code)
        assert not errors, errors
        assert sorted(results) in ([200, 400], [400, 400]), results
        row = Connection.objects.get(user=user)
        assert row.status == "ended"
        assert len(requested) == (0 if row.notified_at is None else 1), (results, row.notified_at, row.ended_at)
        assert row.notified_at is None or row.notified_at <= row.ended_at
