"""Connections racing on a real PostgreSQL server.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job sets it
and runs this module). Each scenario runs ``ROUNDS`` times on real threads and
connections, with a barrier so both sides start together:

- token exchange vs disconnect: either the exchange is refused, or the token
  it minted is blacklisted; the connection ends; no 500, no deadlock;
- refresh vs disconnect: nothing of the family stays alive;
- two code exchanges of one code: one connection, nothing of it alive;
- disconnect vs disconnect: exactly one ends it, one event;
- sign out everywhere vs refresh: nothing of the family stays alive.

And the lock order (the connection row, then the token family) is pinned
from the SQL itself.
"""
from __future__ import annotations

import json
import os
import threading

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection  # noqa: E402
from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    exchange,
    full_flow,
    make_application,
    obtain_code,
    refresh,
)
from stapel_auth.tests.test_oauth_server_connections import (  # noqa: E402
    _exchange,
    resource_service_status,
    server,
)
from stapel_auth.tests.test_oauth_server_race_pg import _family_alive, _run_pair  # noqa: E402

user = support.user
__all__ = ["server", "user"]

ROUNDS = 30

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)
pytestmark = [requires_postgres, pytest.mark.django_db(transaction=True)]


@pytest.fixture
def owner(user):
    browser = Client()
    support.sign_in(browser, user)
    return browser


def _connection_of(refresh_token):
    from oauth2_provider.models import get_refresh_token_model

    from stapel_auth.oauth_server.models import Connection

    family = (
        get_refresh_token_model()
        .objects.filter(token_checksum=support.checksum(refresh_token))
        .values_list("token_family", flat=True)
        .first()
    )
    return Connection.objects.get(token_family=family)


def _together(*targets):
    barrier = threading.Barrier(len(targets))

    def gated(target):
        def run():
            barrier.wait(10)
            target()

        return run

    errors, finished = _run_pair(*(gated(t) for t in targets))
    assert finished, "deadlock or hang"
    assert not errors, errors


def test_the_suite_honoured_the_database_url():
    assert os.environ.get("STAPEL_TEST_DATABASE_URL")
    assert connection.vendor == "postgresql"


def test_exchange_racing_disconnect(server, owner, settings):
    from stapel_auth.oauth_server.connections import end_connection

    app = make_application()
    outcomes = {"refused": 0, "minted": 0}
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        answers = []
        _together(
            lambda: answers.append(_exchange(tokens["access_token"])),
            lambda: end_connection(target.pk, "user_revoked"),
        )
        (response,) = answers
        assert response.status_code in (200, 400), response.status_code
        if response.status_code == 200:
            outcomes["minted"] += 1
            assert resource_service_status(response.json()["access_token"], settings) == 401
        else:
            outcomes["refused"] += 1
        target.refresh_from_db()
        assert target.status == "ended"
        assert _family_alive(tokens["refresh_token"]) == (0, 0)
    print("exchange vs disconnect:", outcomes)


def test_refresh_racing_disconnect(server, owner):
    from stapel_auth.oauth_server.connections import end_connection

    app = make_application()
    outcomes = {200: 0, 400: 0}
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        answers = []
        _together(
            lambda: answers.append(refresh(Client(), app, tokens["refresh_token"]).status_code),
            lambda: end_connection(target.pk, "user_revoked"),
        )
        (status,) = answers
        assert status in (200, 400)
        outcomes[status] += 1
        assert _family_alive(tokens["refresh_token"]) == (0, 0)
    print("refresh vs disconnect:", outcomes)


def test_two_code_exchanges(server, owner):
    from stapel_auth.oauth_server.models import Connection

    app = make_application()
    for _ in range(ROUNDS):
        Connection.objects.all().delete()
        code, verifier = obtain_code(owner, app)
        answers = []
        _together(
            lambda: answers.append(exchange(Client(), app, code, verifier)),
            lambda: answers.append(exchange(Client(), app, code, verifier)),
        )
        statuses = sorted(response.status_code for response in answers)
        assert statuses in ([200, 400], [400, 400]), statuses
        assert Connection.objects.count() == 1
        (row,) = Connection.objects.all()
        if statuses == [200, 400]:
            assert row.status == "ended" and row.end_reason == "token_replay"
            winner = next(r for r in answers if r.status_code == 200).json()
            assert _family_alive(winner["refresh_token"]) == (0, 0)


def test_disconnect_racing_disconnect(server, owner):
    from stapel_core.django.outbox.models import OutboxEvent

    from stapel_auth.oauth_server.connections import end_connection

    app = make_application()
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        results = []
        _together(
            lambda: results.append(end_connection(target.pk, "user_revoked")),
            lambda: results.append(end_connection(target.pk, "revoke_all")),
        )
        assert sorted(results) == [False, True]
        ended = [
            json.loads(e.event_json)["payload"]
            for e in OutboxEvent.objects.filter(topic="user.connection_ended")
        ]
        assert sum(1 for p in ended if p["connection_id"] == str(target.pk)) == 1


def test_sign_out_everywhere_racing_refresh(server, owner, user):
    from stapel_auth.sessions.services import SessionService

    app = make_application()
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        answers = []
        _together(
            lambda: answers.append(refresh(Client(), app, tokens["refresh_token"]).status_code),
            lambda: SessionService.revoke_all(user),
        )
        assert answers[0] in (200, 400)
        assert _family_alive(tokens["refresh_token"]) == (0, 0)
        assert _connection_of(tokens["refresh_token"]).end_reason == "revoke_all"
        support.sign_in(owner, user)


def _lock_tables(queries):
    """Tables of the ``SELECT ... FOR UPDATE`` statements, in order."""
    order = []
    for query in queries:
        sql = query["sql"]
        if "FOR UPDATE" not in sql:
            continue
        for table in ("stapel_auth_oauth_server_connection", "oauth2_provider_refreshtoken"):
            if f'FROM "{table}"' in sql:
                order.append(table)
    return order


def test_lock_order_connection_before_family(server, owner):
    """Refresh and end both lock the connection row before any row of the
    token family; a deadlock between them needs the opposite order."""
    from django.test.utils import CaptureQueriesContext

    from stapel_auth.oauth_server.connections import end_connection

    app = make_application()
    tokens = full_flow(owner, app)
    with CaptureQueriesContext(connection) as captured:
        assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200
    order = _lock_tables(captured.captured_queries)
    assert order and order[0] == "stapel_auth_oauth_server_connection", order
    with CaptureQueriesContext(connection) as captured:
        end_connection(_connection_of(tokens["refresh_token"]).pk, "user_revoked")
    order = _lock_tables(captured.captured_queries)
    assert order[0] == "stapel_auth_oauth_server_connection" and "oauth2_provider_refreshtoken" in order, order


def test_hostile_exchange_input_on_postgresql(server, owner):
    """NUL, a lone surrogate (as UTF-8 bytes) and a 1 MB value: 400, never a
    500, on a server that refuses NUL in text columns."""
    full_flow(owner, make_application())
    prefix = b"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
    for tail in (b"&subject_token=%00", b"&subject_token=%ED%A0%80", b"&subject_token=" + b"a" * (1024 * 1024), b"&subject_token=x&scope=%00"):
        response = Client().post(
            "/token_exchange/",
            prefix + tail,
            content_type="application/x-www-form-urlencoded",
            HTTP_AUTHORIZATION=support.basic(support.RESOURCE_SERVER_ID, "resource-server-secret-0123456789"),
        )
        assert response.status_code == 400, (tail[:40], response.status_code)


@pytest.fixture
def held_under_lock(monkeypatch):
    """Exchange and refresh pause right after they locked the connection
    (``record_mint`` / ``touch`` run under that lock) until ``release`` is
    set; ``holding`` tells a racer the lock is taken."""
    from stapel_auth.oauth_server import connections

    state = {"holding": threading.Event(), "release": threading.Event()}
    for name in ("record_mint", "touch"):
        original = getattr(connections, name)

        def paused(*args, _original=original, **kwargs):
            state["holding"].set()
            state["release"].wait(10)
            return _original(*args, **kwargs)

        monkeypatch.setattr(connections, name, paused)
    return state


def _race_holder_first(holder, ender, state):
    """*holder* takes the connection lock and waits; *ender* starts and
    blocks on that lock; then the holder goes on."""

    def end_when_held():
        state["holding"].wait(10)
        timer = threading.Timer(0.3, state["release"].set)
        timer.start()
        ender()

    errors, finished = _run_pair(holder, end_when_held)
    assert finished, "deadlock or hang"
    assert not errors, errors
    state["holding"].clear()
    state["release"].clear()


def test_exchange_holding_the_lock_then_disconnect(server, owner, settings, held_under_lock):
    """The exchange wins the lock: its token is minted, then the disconnect
    that waited blacklists it."""
    from stapel_auth.oauth_server.connections import end_connection

    app = make_application()
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        answers = []
        _race_holder_first(
            lambda: answers.append(_exchange(tokens["access_token"])),
            lambda: end_connection(target.pk, "user_revoked"),
            held_under_lock,
        )
        (response,) = answers
        assert response.status_code == 200, response.content
        assert resource_service_status(response.json()["access_token"], settings) == 401


def test_refresh_holding_the_lock_then_disconnect(server, owner, held_under_lock):
    """The refresh wins the lock and rotates; the disconnect that waited
    revokes the new tokens too."""
    from stapel_auth.oauth_server.connections import end_connection

    app = make_application()
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        answers = []
        _race_holder_first(
            lambda: answers.append(refresh(Client(), app, tokens["refresh_token"])),
            lambda: end_connection(target.pk, "user_revoked"),
            held_under_lock,
        )
        (response,) = answers
        assert response.status_code == 200, response.content
        assert _family_alive(response.json()["refresh_token"]) == (0, 0)
