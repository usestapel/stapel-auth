"""A deactivation racing refreshes of the same account, on a real PostgreSQL
server.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
Every party has its own thread and connection, and really commits. Each
scenario runs with both ways to switch an account off: ``deactivate_user``, and
``QuerySet.update()`` followed by ``settle_deactivated``.

- the deactivation commits inside a refresh, at each point between its checks
  and its rotation: that refresh is refused;
- the deactivation arrives while a rotation holds the session row: it waits,
  both finish (no deadlock), and the pair just handed out is dead;
- four sessions refreshing without pause while the account is switched off:
  no refresh that starts after the deactivation succeeds, and nothing any of
  them was given works afterwards.

After each: no live session, also after a reactivation.

And the copy in another service: the event handler and the repair command hold
its row from the decision to the write, so another writer waits.
"""
from __future__ import annotations

import os
import threading
import time
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection, connections
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.django.jwt.provider import jwt_provider

from stapel_auth.activation import deactivate_user, reactivate_user, settle_deactivated
from stapel_auth.models import UserSession
from stapel_auth.sessions.guard import SessionPath
from stapel_auth.sessions.services import SessionService
from stapel_auth.sessions.views import CustomTokenRefreshView, _issue_session_tokens

User = get_user_model()

SESSIONS = 4
ROUNDS = 5
WAIT = 30

requires_postgres = pytest.mark.skipif(
    connection.vendor != "postgresql",
    reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
)
pytestmark = [requires_postgres, pytest.mark.django_db(transaction=True)]


def _deactivate(pk):
    assert deactivate_user(User.objects.get(pk=pk)) is True


def _update_and_settle(pk):
    User.objects.filter(pk=pk).update(is_active=False)
    assert settle_deactivated([pk])["accounts"] == 1


both_ways = pytest.mark.parametrize("switch_off", [_deactivate, _update_and_settle])


@pytest.fixture(autouse=True)
def _surface(settings):
    settings.JWT_REFRESH_ALLOWED = True
    cache.clear()


def _user():
    name = uuid.uuid4().hex[:12]
    return User.objects.create_user(username=name, email=f"{name}@example.com", password="x")


def _sign_in(user):
    return _issue_session_tokens(user, None, path=SessionPath.PASSWORD)


def _refresh(token):
    return APIClient().post(reverse("token_refresh"), {"refresh": token}, format="json")


class _Party(threading.Thread):
    """*target* on a thread and a connection of its own; :meth:`result` waits
    for it and raises what it raised."""

    def __init__(self, target, *args):
        super().__init__(daemon=True)
        self._call, self._outcome = (target, args), {}
        self.start()

    def run(self):
        target, args = self._call
        try:
            self._outcome["value"] = target(*args)
        except BaseException as exc:  # noqa: BLE001 - handed to result()
            self._outcome["error"] = exc
        finally:
            connections.close_all()

    def result(self):
        self.join(WAIT)
        assert not self.is_alive(), "deadlock or hang"
        if "error" in self._outcome:
            raise self._outcome["error"]
        return self._outcome["value"]


def _wait_for_a_lock_waiter():
    """Until PostgreSQL shows a backend of this database waiting for a lock."""
    deadline = time.monotonic() + WAIT
    while time.monotonic() < deadline:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
            )
            if cursor.fetchone()[0]:
                return
        time.sleep(0.01)
    raise AssertionError("nobody waited for a lock")


def _assert_ended(user, pairs):
    """No live session, and no pair of *pairs* ``(access, refresh)`` works,
    now or after a reactivation."""
    assert User.objects.get(pk=user.pk).is_active is False
    for _ in range(2):
        assert not UserSession.objects.filter(user=user, is_revoked=False).exists()
        for access, refresh in pairs:
            assert jwt_provider.validate_token(access) is None
            assert _refresh(refresh).status_code == 401
        reactivate_user(User.objects.get(pk=user.pk))


def test_the_suite_honoured_the_database_url():
    """This module cannot go green by quietly running on SQLite."""
    assert os.environ.get("STAPEL_TEST_DATABASE_URL")
    assert connection.vendor == "postgresql"


@both_ways
@pytest.mark.parametrize("point", ["after the first check", "before the mint", "before the rotation"])
def test_a_deactivation_that_commits_inside_a_refresh_wins(monkeypatch, switch_off, point):
    user = _user()
    pair = _sign_in(user)
    done = []

    def commit_it():
        if not done:
            done.append(True)
            _Party(switch_off, user.pk).result()

    if point == "after the first check":
        real_check = CustomTokenRefreshView._refuse_inactive_account

        def check(*args):
            answer = real_check(*args)
            commit_it()
            return answer

        monkeypatch.setattr(CustomTokenRefreshView, "_refuse_inactive_account", staticmethod(check))
    elif point == "before the mint":
        provider = type(jwt_provider)
        real_mint = provider.create_tokens_from_data

        def mint(self, data):
            commit_it()
            return real_mint(self, data)

        monkeypatch.setattr(provider, "create_tokens_from_data", mint)
    else:
        real_rotate = SessionService.rotate

        def rotate(*args, **kwargs):
            commit_it()
            return real_rotate(*args, **kwargs)

        monkeypatch.setattr(SessionService, "rotate", staticmethod(rotate))

    refused = _refresh(pair[1])
    assert done, "the refresh never got to the point"
    assert refused.status_code == 401, refused.content
    _assert_ended(user, [pair])


@both_ways
def test_a_deactivation_waits_for_a_rotation_in_flight(monkeypatch, switch_off):
    """The rotation holds the session row and has its inserts still to do when
    the deactivation, holding the account, starts to wait for that row."""
    user = _user()
    first = _sign_in(user)
    rotating, go_on = threading.Event(), threading.Event()
    real_record = SessionService.record_access

    def record(*args, **kwargs):
        if not rotating.is_set():
            rotating.set()
            assert go_on.wait(WAIT)
        return real_record(*args, **kwargs)

    monkeypatch.setattr(SessionService, "record_access", staticmethod(record))
    refresh = _Party(_refresh, first[1])
    assert rotating.wait(WAIT), "the refresh never rotated"
    deactivation = _Party(switch_off, user.pk)
    try:
        _wait_for_a_lock_waiter()
        assert deactivation.is_alive()
    finally:
        go_on.set()
    answer = refresh.result()
    deactivation.result()
    assert answer.status_code == 200, answer.content  # it was first
    _assert_ended(user, [first, (answer.data["access"], answer.data["refresh"])])


def _by_event(pk):
    from stapel_auth.projection.handlers import apply_user_projection

    apply_user_projection({"user_id": str(pk), "is_active": False})


def _by_command(pk):
    from stapel_auth.projection.reconcile import reconcile

    assert reconcile({pk: (False, False)}, apply=True)["deactivate"] == 1


@pytest.mark.parametrize("write", [_by_event, _by_command])
def test_another_writer_of_the_copy_waits(settings, monkeypatch, write):
    """Paused between the decision and the write, with nothing written yet:
    only the row lock can hold the other writer."""
    from stapel_auth.projection import copies

    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    copy = _user()
    decided, go_on = threading.Event(), threading.Event()
    real_write = copies.set_active

    def set_active(*args):
        decided.set()
        assert go_on.wait(WAIT)
        return real_write(*args)

    monkeypatch.setattr(copies, "set_active", set_active)
    first = _Party(write, copy.pk)
    assert decided.wait(WAIT)
    other = _Party(lambda: User.objects.filter(pk=copy.pk, is_active=True).update(first_name="late"))
    try:
        _wait_for_a_lock_waiter()
    finally:
        go_on.set()
    first.result()
    assert other.result() == 0  # it saw the finished write
    row = User.objects.get(pk=copy.pk)
    assert (row.is_active, row.first_name) == (False, "")


@both_ways
def test_no_refresh_succeeds_once_the_account_is_off(switch_off):
    for _ in range(ROUNDS):
        user = _user()
        first = [_sign_in(user) for _ in range(SESSIONS)]
        start = threading.Barrier(SESSIONS + 1)
        warm = threading.Barrier(SESSIONS + 1)
        off = threading.Event()

        def keep_refreshing(token):
            """Refresh, and refresh what that gave, until one that started
            after the deactivation has been answered."""
            pairs, waited = [], False
            start.wait(WAIT)
            deadline = time.monotonic() + WAIT
            while time.monotonic() < deadline:
                late = off.is_set()
                answer = _refresh(token)
                assert answer.status_code in (200, 401), answer.content
                if answer.status_code == 200:
                    assert not late, "a refresh succeeded after the deactivation"
                    pairs.append((answer.data["access"], answer.data["refresh"]))
                    token = answer.data["refresh"]
                if not waited:
                    waited = True
                    warm.wait(WAIT)  # everybody has refreshed once
                if late:
                    return pairs
            raise AssertionError("the deactivation never finished")

        def deactivation():
            start.wait(WAIT)
            warm.wait(WAIT)
            switch_off(user.pk)
            off.set()

        parties = [_Party(keep_refreshing, refresh) for _, refresh in first]
        _Party(deactivation).result()
        given = [party.result() for party in parties]
        assert all(given), "a session that never refreshed"
        _assert_ended(user, [*first, *(pair for pairs in given for pair in pairs)])
