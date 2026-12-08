"""The user's disconnect (``DELETE connections/<id>/``) racing a connection's
own use, on a real PostgreSQL server.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
Each scenario runs ``ROUNDS`` times on real threads and connections, the HTTP
disconnect and the other side released together by a barrier:

- disconnect vs refresh: 204; nothing of the family stays alive;
- disconnect vs token exchange: 204; the exchange is refused, or the token
  it minted is blacklisted;
- disconnect vs code exchange (the activation): 204; the code exchange is
  refused, or the tokens it issued are dead;
- disconnect vs disconnect: both 204, one end, one event.
No 500, no deadlock, never a 204 that left something alive.
"""
from __future__ import annotations

import json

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
from stapel_auth.tests.test_oauth_server_connected_apps import (  # noqa: E402
    _browser,
    _detail,
    server,
)
from stapel_auth.tests.test_oauth_server_connections import _exchange, resource_service_status  # noqa: E402
from stapel_auth.tests.test_oauth_server_connections_pg import _connection_of, _together  # noqa: E402
from stapel_auth.tests.test_oauth_server_race_pg import _family_alive  # noqa: E402

user = support.user
__all__ = ["server", "user"]

ROUNDS = 30

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)
pytestmark = [requires_postgres, pytest.mark.django_db(transaction=True)]


@pytest.fixture
def owner(user, server):
    return _browser(user)


def test_disconnect_racing_refresh(server, owner):
    app = make_application()
    outcomes = {200: 0, 400: 0}
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        answers = {}
        _together(
            lambda: answers.__setitem__("refresh", refresh(Client(), app, tokens["refresh_token"])),
            lambda: answers.__setitem__("delete", owner.delete(_detail(target.pk))),
        )
        assert answers["delete"].status_code == 204, answers["delete"].content
        status = answers["refresh"].status_code
        assert status in (200, 400), status
        outcomes[status] += 1
        assert _family_alive(tokens["refresh_token"]) == (0, 0)
        if status == 200:
            assert _family_alive(answers["refresh"].json()["refresh_token"]) == (0, 0)
    print("disconnect vs refresh:", outcomes)


def test_disconnect_racing_token_exchange(server, owner, settings):
    app = make_application()
    outcomes = {"refused": 0, "minted": 0}
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        answers = {}
        _together(
            lambda: answers.__setitem__("exchange", _exchange(tokens["access_token"])),
            lambda: answers.__setitem__("delete", owner.delete(_detail(target.pk))),
        )
        assert answers["delete"].status_code == 204, answers["delete"].content
        response = answers["exchange"]
        assert response.status_code in (200, 400), response.status_code
        if response.status_code == 200:
            outcomes["minted"] += 1
            assert resource_service_status(response.json()["access_token"], settings) == 401
        else:
            outcomes["refused"] += 1
        target.refresh_from_db()
        assert target.status == "ended" and target.end_reason == "user_revoked"
    print("disconnect vs exchange:", outcomes)


def test_disconnect_racing_code_exchange(server, owner, user):
    from stapel_auth.oauth_server.models import Connection

    app = make_application()
    outcomes = {200: 0, 400: 0}
    for _ in range(ROUNDS):
        Connection.objects.filter(user=user).delete()
        code, verifier = obtain_code(owner, app)
        target = Connection.objects.get(user=user)
        answers = {}
        _together(
            lambda: answers.__setitem__("code", exchange(Client(), app, code, verifier)),
            lambda: answers.__setitem__("delete", owner.delete(_detail(target.pk))),
        )
        assert answers["delete"].status_code == 204, answers["delete"].content
        status = answers["code"].status_code
        assert status in (200, 400), status
        outcomes[status] += 1
        target.refresh_from_db()
        assert target.status == "ended"
        if status == 200:
            assert _family_alive(answers["code"].json()["refresh_token"]) == (0, 0)
    print("disconnect vs code exchange:", outcomes)


def test_disconnect_racing_disconnect(server, owner):
    from stapel_core.django.outbox.models import OutboxEvent

    app = make_application()
    for _ in range(ROUNDS):
        tokens = full_flow(owner, app)
        target = _connection_of(tokens["refresh_token"])
        second = Client()
        for name, morsel in owner.cookies.items():
            second.cookies[name] = morsel.value
        answers = []
        _together(
            lambda: answers.append(owner.delete(_detail(target.pk)).status_code),
            lambda: answers.append(second.delete(_detail(target.pk)).status_code),
        )
        assert answers == [204, 204]
        ended = [
            json.loads(e.event_json)["payload"]
            for e in OutboxEvent.objects.filter(topic="user.connection_ended")
        ]
        assert sum(1 for p in ended if p["connection_id"] == str(target.pk)) == 1
