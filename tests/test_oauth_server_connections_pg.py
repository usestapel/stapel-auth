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
    answered_location,
    authorize_params,
    exchange,
    full_flow,
    make_application,
    obtain_code,
    pkce_pair,
    query,
    refresh,
    sign_in_tracked,
    transaction_of,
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
        assert (row.status, row.end_reason) == ("ended", "token_replay"), statuses
        if statuses == [200, 400]:
            winner = next(r for r in answers if r.status_code == 200).json()
            assert _family_alive(winner["refresh_token"]) == (0, 0)


@pytest.mark.parametrize(
    "parked_in", ["_principal_refused", "get_code_challenge", "get_code_challenge_method", "confirm_redirect_uri"]
)
def test_second_code_exchange_parked_after_the_code_checks(server, owner, monkeypatch, parked_in):
    """The window ``test_two_code_exchanges`` hits only under load, held open:
    the second exchange passes the grant check, then waits inside *parked_in*
    until the first exchange has answered 200 (committed, grant deleted).
    Its refusal must end the connection (``token_replay``), never leave it
    active, and never be a 500."""
    from stapel_auth.oauth_server.models import Connection
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    app = make_application()
    code, verifier = obtain_code(owner, app)
    original = getattr(StapelOAuth2Validator, parked_in)
    parked, first_answered = threading.Event(), threading.Event()
    second_thread = {}

    def park(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        if threading.get_ident() == second_thread.get("id") and not parked.is_set():
            parked.set()
            assert first_answered.wait(10)
        return result

    monkeypatch.setattr(StapelOAuth2Validator, parked_in, park)
    answers = {}

    def second():
        second_thread["id"] = threading.get_ident()
        answers["second"] = exchange(Client(), app, code, verifier)

    def first():
        assert parked.wait(10)
        answers["first"] = exchange(Client(), app, code, verifier)
        first_answered.set()

    errors, finished = _run_pair(second, first)
    assert finished and not errors, errors
    assert answers["first"].status_code == 200
    assert answers["second"].status_code == 400
    assert json.loads(answers["second"].content)["error"] == "invalid_grant"
    (row,) = Connection.objects.all()
    assert (row.status, row.end_reason) == ("ended", "token_replay")
    assert _family_alive(answers["first"].json()["refresh_token"]) == (0, 0)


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
    for captured in queries:
        sql = captured["sql"]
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


def _lock_waiters() -> int:
    """Backends of this database waiting for a row lock right now."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
        )
        return cursor.fetchone()[0]


def _race_holder_first(holder, ender, state, monkeypatch):
    """*holder* takes the connection lock and pauses; *ender* starts and is
    seen by PostgreSQL waiting for that lock; the holder goes on and gives
    its answer, and only then does the ender, granted the lock, end the
    connection. Every step waits on an event or on the server's lock
    table, never on a clock, so the order is the same in every round."""
    from stapel_auth.oauth_server import connections

    answered = threading.Event()
    ender_thread = {}
    real_lock = connections.lock

    def lock(pk, *args, **kwargs):
        row = real_lock(pk, *args, **kwargs)
        if threading.current_thread() is ender_thread.get("thread"):
            assert answered.wait(20), "the holder never answered"
        return row

    monkeypatch.setattr(connections, "lock", lock)

    def hold_then_answer():
        try:
            holder()
        finally:
            answered.set()

    errors = []

    def run(target):
        def body():
            from django.db import connection as own

            try:
                target()
            except Exception as exc:  # noqa: BLE001 - a 500 in production
                errors.append(repr(exc))
            finally:
                own.close()

        return body

    holding = threading.Thread(target=run(hold_then_answer))
    holding.start()
    assert state["holding"].wait(10), "the holder never took the lock"
    ending = threading.Thread(target=run(ender))
    ender_thread["thread"] = ending
    ending.start()
    for _ in range(2000):
        if _lock_waiters():
            break
        threading.Event().wait(0.005)
    else:
        raise AssertionError("the ender never waited for the connection lock")
    state["release"].set()
    for thread in (holding, ending):
        thread.join(30)
    assert not holding.is_alive() and not ending.is_alive(), "deadlock or hang"
    assert not errors, errors
    monkeypatch.setattr(connections, "lock", real_lock)
    state["holding"].clear()
    state["release"].clear()


def test_exchange_holding_the_lock_then_disconnect(server, owner, settings, held_under_lock, monkeypatch):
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
            monkeypatch,
        )
        (response,) = answers
        assert response.status_code == 200, response.content
        assert resource_service_status(response.json()["access_token"], settings) == 401


def test_refresh_holding_the_lock_then_disconnect(server, owner, held_under_lock, monkeypatch):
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
            monkeypatch,
        )
        (response,) = answers
        assert response.status_code == 200, response.content
        assert _family_alive(response.json()["refresh_token"]) == (0, 0)


# ---------------------------------------------------------------- the consent answer vs sign out everywhere

F1_ROUNDS = 100


def _open_page(jar, app):
    verifier, challenge = pkce_pair()
    page = jar.get("/authorize/", authorize_params(app, challenge=challenge))
    assert page.status_code == 200, page.status_code
    return verifier, transaction_of(page)


def _code_of(response):
    try:
        return query(answered_location(response)).get("code")
    except Exception:  # noqa: BLE001 - any non-redirect answer issued no code
        return None


def _live_connections(user):
    from stapel_auth.oauth_server.connections import live
    from stapel_auth.oauth_server.models import Connection

    return live(Connection.objects.filter(user=user)).count()


def _assert_no_survivor(user, app, code, verifier):
    """Nothing the answer produced is usable after the trigger."""
    if code is not None:
        assert exchange(Client(), app, code, verifier).status_code == 400
    assert _live_connections(user) == 0
    from stapel_auth.oauth_server.models import Connection

    assert not Connection.objects.filter(user=user, status="pending").exists()
    assert not Connection.objects.filter(user=user, approved_sid="").exists()


def test_answer_holding_the_user_lock_then_sign_out_everywhere(server, user, monkeypatch):
    """The answer passed its session check and holds the user's row lock;
    sign out everywhere runs meanwhile. Its listener waits for the lock, so
    the pending connection it then lists is ended: no survivor."""
    from stapel_auth.oauth_server import connections
    from stapel_auth.sessions.services import SessionService

    app = make_application()
    for _ in range(ROUNDS):
        jar = Client()
        sign_in_tracked(jar, user)
        verifier, tx = _open_page(jar, app)
        inside, go = threading.Event(), threading.Event()
        original = connections.at_cap

        def paused(u, now=None, _original=original):
            inside.set()
            go.wait(10)
            return _original(u, now)

        monkeypatch.setattr(connections, "at_cap", paused)
        out = []

        def trigger():
            inside.wait(10)
            threading.Timer(0.3, go.set).start()
            SessionService.revoke_all(user)

        errors, finished = _run_pair(lambda: out.append(jar.post("/authorize/", {"transaction": tx, "action": "allow"})), trigger)
        monkeypatch.setattr(connections, "at_cap", original)
        assert finished and not errors, errors
        _assert_no_survivor(user, app, _code_of(out[0]), verifier)


def test_sign_out_everywhere_committed_before_the_answer_writes(server, user, monkeypatch):
    """The answer was authenticated before sign out everywhere, which then
    ran to the end (sessions revoked, listener done) before the answer took
    the lock: the answer re-reads the session and is refused."""
    from stapel_auth.oauth_server.views import AuthorizationView
    from stapel_auth.sessions.services import SessionService

    app = make_application()
    original = AuthorizationView.consent_record
    for _ in range(ROUNDS):
        jar = Client()
        sign_in_tracked(jar, user)
        verifier, tx = _open_page(jar, app)
        authenticated, go = threading.Event(), threading.Event()

        def paused(self, request, data, _original=original):
            record = _original(self, request, data)
            authenticated.set()
            go.wait(10)
            return record

        monkeypatch.setattr(AuthorizationView, "consent_record", paused)
        out = []

        def trigger():
            authenticated.wait(10)
            SessionService.revoke_all(user)
            go.set()

        errors, finished = _run_pair(lambda: out.append(jar.post("/authorize/", {"transaction": tx, "action": "allow"})), trigger)
        monkeypatch.setattr(AuthorizationView, "consent_record", original)
        assert finished and not errors, errors
        assert out[0].status_code == 400 and _code_of(out[0]) is None
        _assert_no_survivor(user, app, None, verifier)


def test_answer_racing_sign_out_everywhere_free_running(server, user):
    from stapel_auth.sessions.services import SessionService

    app = make_application()
    outcomes = {"refused": 0, "code ended": 0}
    for _ in range(F1_ROUNDS):
        jar = Client()
        sign_in_tracked(jar, user)
        verifier, tx = _open_page(jar, app)
        out = []
        _together(
            lambda: out.append(jar.post("/authorize/", {"transaction": tx, "action": "allow"})),
            lambda: SessionService.revoke_all(user),
        )
        code = _code_of(out[0])
        outcomes["refused" if code is None else "code ended"] += 1
        _assert_no_survivor(user, app, code, verifier)
    print("answer vs sign out everywhere:", outcomes)


def test_cap_under_concurrent_answers(server, user, settings):
    """Two Allow answers at the cap minus one: at most one connection is
    written (the user's row lock serialises the cap check and the write)."""
    from stapel_auth.oauth_server.models import Connection

    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {**settings.STAPEL_AUTH["OAUTH_SERVER"], "CONNECTION_MAX_PER_USER": 1},
    }
    jar = Client()
    sign_in_tracked(jar, user)
    app = make_application()
    outcomes = {}
    for _ in range(ROUNDS):
        Connection.objects.all().delete()
        transactions = [_open_page(jar, app)[1] for _ in range(2)]
        out = []
        _together(
            *[
                (lambda tx=tx: out.append(jar.post("/authorize/", {"transaction": tx, "action": "allow"}).status_code))
                for tx in transactions
            ]
        )
        key = tuple(sorted(out))
        outcomes[key] = outcomes.get(key, 0) + 1
        assert Connection.objects.count() <= 1, Connection.objects.count()
    print("cap race:", outcomes)
