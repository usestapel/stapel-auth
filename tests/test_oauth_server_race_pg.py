"""Authorization server races on a real PostgreSQL server.

SQLite gives every connection of an in-memory database its own database, so
two writers never meet and ``select_for_update`` locks nothing there. These
tests run real threads on real connections and skip unless
``STAPEL_TEST_DATABASE_URL`` points at PostgreSQL; CI's ``concurrency`` job
sets it and runs this module.

- Two refreshes of one token, both past validation before either saves:
  exactly one 200, the other ``invalid_grant``, the whole family revoked.
- A refresh racing the revocation of the same refresh token: no deadlock, no
  500, the presented token ends revoked, and a refresh that lost to the
  revocation leaves nothing of the family alive.
- Two exchanges of one authorization code, both past validation: one 200,
  the other ``invalid_grant``, and the tokens of the one that answered 200
  revoked (a code used twice revokes its first use).
- A family revocation (code replay, a stale refresh token) racing a rotation
  in flight: the rotation's new refresh row is revoked too, forced and free
  running. Every family revocation locks the family's live rows first, so its
  UPDATE runs after the rotation commits and sees the new row.
- Refresh, refresh, revocation and code replay at once: no deadlock, no 500,
  the family ends dead.
"""
from __future__ import annotations

import json
import os
import threading
import time

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    checksum,
    exchange,
    full_flow,
    make_application,
    obtain_code,
    refresh,
)

oauth_server = support.oauth_server
user = support.user

ROUNDS = 30
JOIN_SECONDS = 30

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)
pytestmark = [requires_postgres, pytest.mark.django_db(transaction=True)]


def _run_pair(*targets):
    """Run *targets* on their own threads and connections; return the
    exceptions raised and whether every thread finished in time."""
    from django.db import connection as thread_connection

    errors = []

    def wrap(target):
        def run():
            try:
                target()
            except Exception as exc:  # noqa: BLE001 - a 500 in production
                errors.append(repr(exc))
            finally:
                thread_connection.close()

        return run

    threads = [threading.Thread(target=wrap(t)) for t in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_SECONDS)
    return errors, all(not thread.is_alive() for thread in threads)


def _family_alive(refresh_token: str) -> tuple[int, int]:
    """(live refresh tokens, access tokens) of the family *refresh_token* belongs to."""
    from oauth2_provider.models import get_access_token_model, get_refresh_token_model

    RefreshToken = get_refresh_token_model()
    family = RefreshToken.objects.filter(token_checksum=checksum(refresh_token)).values_list("token_family", flat=True).first()
    members = RefreshToken.objects.filter(token_family=family)
    live = members.filter(revoked__isnull=True).count()
    access = get_access_token_model().objects.filter(pk__in=members.values("access_token_id")).count()
    return live, access


@pytest.fixture
def owner(user):
    from django.test import Client

    browser = Client()
    support.sign_in(browser, user)
    return browser


@pytest.fixture
def held_after_validation(monkeypatch):
    """Every refresh waits here, after validation and before saving, until
    the barrier of the round lets it go (and then for ``after``, if set)."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    state = {"barrier": None, "after": None}
    original = StapelOAuth2Validator.validate_refresh_token

    def validated_then_wait(self, *args, **kwargs):
        ok = original(self, *args, **kwargs)
        state["barrier"].wait()
        if state["after"] is not None:
            state["after"].wait(20)
        return ok

    monkeypatch.setattr(StapelOAuth2Validator, "validate_refresh_token", validated_then_wait)
    return state


def test_the_suite_honoured_the_database_url():
    """This module cannot go green by quietly running on SQLite."""
    assert os.environ.get("STAPEL_TEST_DATABASE_URL")
    assert connection.vendor == "postgresql"
    with connection.cursor() as cursor:
        cursor.execute("SHOW server_version")
        print("PostgreSQL server_version:", cursor.fetchone()[0])


def test_concurrent_double_refresh(oauth_server, owner, held_after_validation):
    from django.test import Client

    app = make_application()
    for round_ in range(ROUNDS):
        first = full_flow(owner, app)
        held_after_validation["barrier"] = threading.Barrier(2, timeout=20)
        results = []

        def one_refresh():
            results.append(refresh(Client(), app, first["refresh_token"]))

        errors, finished = _run_pair(one_refresh, one_refresh)
        assert finished, f"round {round_}: a refresh never returned (deadlock?)"
        assert errors == [], (round_, errors)
        statuses = sorted(r.status_code for r in results)
        # [400, 400]: the replay revoked the winner's tokens before its
        # response was built; the winner then answers invalid_grant too.
        assert statuses in ([200, 400], [400, 400]), (round_, [(r.status_code, r.content) for r in results])
        for loser in (r for r in results if r.status_code == 400):
            assert json.loads(loser.content)["error"] == "invalid_grant", round_
        winners = [r.json() for r in results if r.status_code == 200]
        for winner in winners:
            assert _family_alive(winner["refresh_token"]) == (0, 0), round_


def test_refresh_racing_revocation(oauth_server, owner, held_after_validation):
    from django.test import Client
    from oauth2_provider.models import get_refresh_token_model

    RefreshToken = get_refresh_token_model()
    app = make_application()
    outcomes = {"refresh won": 0, "revocation won": 0}
    for round_ in range(ROUNDS):
        first = full_flow(owner, app)
        barrier = threading.Barrier(2, timeout=20)
        # Odd rounds: the revocation commits while the refresh sits between
        # validation and saving. Even rounds: both run free after validation.
        revoked = threading.Event() if round_ % 2 else None
        held_after_validation.update(barrier=barrier, after=revoked)
        results = {}

        def one_refresh():
            results["refresh"] = refresh(Client(), app, first["refresh_token"])

        def one_revocation():
            barrier.wait()  # the refresh has validated the token
            results["revoke"] = Client().post(
                "/revoke_token/",
                {"token": first["refresh_token"], "token_type_hint": "refresh_token", "client_id": app.client_id},
            )
            if revoked is not None:
                revoked.set()

        errors, finished = _run_pair(one_refresh, one_revocation)
        assert finished, f"round {round_}: a request never returned (deadlock?)"
        assert errors == [], (round_, errors)
        assert results["revoke"].status_code == 200, (round_, results["revoke"].content)
        presented = RefreshToken.objects.filter(token_checksum=checksum(first["refresh_token"]))
        assert presented.exists() and not presented.filter(revoked__isnull=True).exists(), round_

        answer = results["refresh"]
        assert answer.status_code in (200, 400), (round_, answer.status_code, answer.content)
        if revoked is not None:
            assert answer.status_code == 400, (round_, "a refresh after the revocation committed succeeded")
        if answer.status_code == 400:
            outcomes["revocation won"] += 1
            assert json.loads(answer.content)["error"] == "invalid_grant", round_
            assert _family_alive(first["refresh_token"]) == (0, 0), round_
        else:
            outcomes["refresh won"] += 1
    print("refresh vs revocation outcomes:", outcomes)
    assert outcomes["revocation won"] >= ROUNDS // 2


def test_concurrent_double_code_exchange(oauth_server, owner, monkeypatch):
    from django.test import Client
    from oauth2_provider.models import get_access_token_model

    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    state = {"barrier": None}
    original = StapelOAuth2Validator.validate_code

    def validated_then_wait(self, *args, **kwargs):
        ok = original(self, *args, **kwargs)
        state["barrier"].wait()
        return ok

    monkeypatch.setattr(StapelOAuth2Validator, "validate_code", validated_then_wait)
    app = make_application()
    for round_ in range(ROUNDS):
        code, verifier = obtain_code(owner, app)
        state["barrier"] = threading.Barrier(2, timeout=20)
        results = []

        def one_exchange():
            results.append(exchange(Client(), app, code, verifier))

        errors, finished = _run_pair(one_exchange, one_exchange)
        assert finished, f"round {round_}: an exchange never returned (deadlock?)"
        assert errors == [], (round_, errors)
        statuses = sorted(r.status_code for r in results)
        # [400, 400]: the replay revoked the winner's tokens before its
        # response was built; the winner then answers invalid_grant too.
        assert statuses in ([200, 400], [400, 400]), (round_, [(r.status_code, r.content) for r in results])
        for loser in (r for r in results if r.status_code == 400):
            assert json.loads(loser.content)["error"] == "invalid_grant", round_
        winners = [r.json() for r in results if r.status_code == 200]
        for winner in winners:
            assert _family_alive(winner["refresh_token"]) == (0, 0), round_
            assert not get_access_token_model().objects.filter(token_checksum=checksum(winner["access_token"])).exists()


# ---------------------------------------------- family revocation vs rotation


@pytest.fixture
def rotation_held(monkeypatch):
    """A refresh that has saved its rotation (presented row locked, successor
    inserted, nothing committed) waits for ``go`` before committing."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    state = {"in_tx": None, "go": None}
    original = StapelOAuth2Validator._save_bearer_token

    def save_then_hold(self, token, request, *args, **kwargs):
        saved = original(self, token, request, *args, **kwargs)
        if request.grant_type == "refresh_token" and state["in_tx"] is not None and not state["in_tx"].is_set():
            state["in_tx"].set()
            state["go"].wait(5)
        return saved

    monkeypatch.setattr(StapelOAuth2Validator, "_save_bearer_token", save_then_hold)
    return state


def _hold_round(rotation_held, rotate, revoke):
    """*rotate* holds its transaction open; *revoke* starts once it is in,
    and the rotation commits 0.7 s later, while the revocation waits."""
    rotation_held.update(in_tx=threading.Event(), go=threading.Event())

    def revoke_after_rotation_saved():
        rotation_held["in_tx"].wait(10)
        timer = threading.Timer(0.7, rotation_held["go"].set)
        timer.start()
        revoke()

    errors, finished = _run_pair(rotate, revoke_after_rotation_saved)
    rotation_held.update(in_tx=None, go=None)
    return errors, finished


FORCED_ROUNDS = 3
FREE_ROUNDS = 20


def test_replay_revocation_lost_against_inflight_rotation(oauth_server, owner, rotation_held):
    """A code replay while the first exchange's refresh token is rotating:
    the replay's revocation must cover the successor the rotation inserts."""
    from django.test import Client

    app = make_application()
    for round_ in range(FORCED_ROUNDS):
        code, verifier = obtain_code(owner, app)
        first = exchange(Client(), app, code, verifier).json()
        results = {}

        def rotate():
            results["refresh"] = refresh(Client(), app, first["refresh_token"])

        def replay():
            results["replay"] = exchange(Client(), app, code, verifier)

        errors, finished = _hold_round(rotation_held, rotate, replay)
        assert finished and errors == [], (round_, errors)
        assert results["replay"].status_code == 400, round_
        assert _family_alive(first["refresh_token"]) == (0, 0), (round_, results["refresh"].status_code)
        if results["refresh"].status_code == 200:
            again = refresh(Client(), app, results["refresh"].json()["refresh_token"])
            assert again.status_code == 400, round_


def test_stale_refresh_revocation_lost_against_inflight_rotation(oauth_server, owner, rotation_held):
    """DOT's own reuse detection: a superseded refresh token replayed while
    the current one rotates revokes the successor too."""
    from django.test import Client

    app = make_application()
    for round_ in range(FORCED_ROUNDS):
        first = full_flow(owner, app)
        second = refresh(Client(), app, first["refresh_token"]).json()
        results = {}

        def rotate():
            results["current"] = refresh(Client(), app, second["refresh_token"])

        def replay_stale():
            results["stale"] = refresh(Client(), app, first["refresh_token"])

        errors, finished = _hold_round(rotation_held, rotate, replay_stale)
        assert finished and errors == [], (round_, errors)
        assert results["stale"].status_code == 400, round_
        assert _family_alive(first["refresh_token"]) == (0, 0), (round_, results["current"].status_code)


def test_replay_against_rotation_free_running(oauth_server, owner):
    from django.test import Client

    app = make_application()
    outcomes = {"refresh 200": 0, "refresh 400": 0}
    for round_ in range(FREE_ROUNDS):
        code, verifier = obtain_code(owner, app)
        first = exchange(Client(), app, code, verifier).json()
        barrier = threading.Barrier(2, timeout=20)
        results = {}

        def rotate():
            barrier.wait()
            results["refresh"] = refresh(Client(), app, first["refresh_token"])

        def replay():
            barrier.wait()
            # Staggered so the replay lands before, inside and after the rotation.
            time.sleep((round_ % 5) * 0.015)
            results["replay"] = exchange(Client(), app, code, verifier)

        errors, finished = _run_pair(rotate, replay)
        assert finished and errors == [], (round_, errors)
        assert results["replay"].status_code == 400, round_
        outcomes[f"refresh {results['refresh'].status_code}"] += 1
        assert _family_alive(first["refresh_token"]) == (0, 0), round_
    print("replay vs rotation outcomes:", outcomes)


def test_refresh_refresh_revoke_replay_never_deadlock(oauth_server, owner):
    """Every path that writes a family at once: lock order holds (no
    deadlock, no 500) and the replay leaves nothing of the family alive."""
    from django.test import Client

    app = make_application()
    for round_ in range(ROUNDS):
        code, verifier = obtain_code(owner, app)
        first = exchange(Client(), app, code, verifier).json()
        barrier = threading.Barrier(4, timeout=20)
        results = []

        def one(call):
            def run():
                barrier.wait()
                results.append(call())

            return run

        errors, finished = _run_pair(
            one(lambda: refresh(Client(), app, first["refresh_token"])),
            one(lambda: refresh(Client(), app, first["refresh_token"])),
            one(
                lambda: Client().post(
                    "/revoke_token/",
                    {"token": first["refresh_token"], "token_type_hint": "refresh_token", "client_id": app.client_id},
                )
            ),
            one(lambda: exchange(Client(), app, code, verifier)),
        )
        assert finished, f"round {round_}: a request never returned (deadlock?)"
        assert errors == [], (round_, errors)
        assert all(r.status_code < 500 for r in results), (round_, [r.status_code for r in results])
        assert _family_alive(first["refresh_token"]) == (0, 0), round_
