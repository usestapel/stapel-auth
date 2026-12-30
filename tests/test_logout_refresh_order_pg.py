"""A renewal and a logout of one session, on two connections, in every order:
nothing of the session is accepted once both have answered, and its end is
announced once.

Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's ``concurrency`` job runs it).
"""
import threading
from unittest.mock import patch

import pytest
from django.db import connection

from stapel_auth.sessions.services import SessionService
from stapel_auth.tests.test_contact_lock_pg import WAIT, _Thread
from stapel_auth.tests.test_logout_names_a_session import (
    Signed,
    logout,
    refresh,
    revocations,
    usable,
)
from stapel_auth.tests.test_session_mint_lock_pg import _during

pytestmark = [
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
    ),
    pytest.mark.django_db(transaction=True),
]


def assert_nothing_accepted(session, *answers):
    session.assert_over()
    assert not usable(session.access)
    assert refresh(session.refresh).status_code == 401
    for answer in answers:
        if answer.status_code == 200:
            assert not usable(answer.data["access"])
            assert refresh(answer.data["refresh"]).status_code == 401


def test_a_logout_during_a_renewal_waits_and_ends_what_it_issued():
    session = Signed()
    answers = []
    ended, waited = _during(
        lambda: answers.append(refresh(session.refresh)), lambda: logout(body=session.refresh)
    )
    assert waited
    assert ended.status_code == answers[0].status_code == 200
    assert_nothing_accepted(session, *answers)


def test_a_renewal_during_a_logout_waits_and_is_refused():
    """The logout has written the row and not blacklisted anything yet."""
    session = Signed()

    def row_only():
        with patch("stapel_auth.sessions.services.revoke_session_tokens", return_value=True):
            SessionService.revoke_session(session.user.sessions.get())

    renewed, waited = _during(row_only, lambda: refresh(session.refresh))
    assert waited
    assert renewed.status_code == 401
    assert logout(body=session.refresh).status_code == 200
    assert_nothing_accepted(session)


def test_a_renewal_that_commits_after_the_logout_found_the_session():
    session = Signed()
    found, go_on = threading.Event(), threading.Event()

    def before_the_write(execute, sql, params, many, context):
        if sql.startswith('UPDATE "user_sessions"') and not found.is_set():
            found.set()
            assert go_on.wait(WAIT)
        return execute(sql, params, many, context)

    def run():
        with connection.execute_wrapper(before_the_write):
            return logout(body=session.refresh)

    leaving = _Thread(run)
    leaving.start()
    try:
        assert found.wait(WAIT), leaving.error
        renewed = refresh(session.refresh)
        assert renewed.status_code == 200
    finally:
        go_on.set()
    assert leaving.outcome().status_code == 200
    assert_nothing_accepted(session, renewed)


def _two_at_once(write, first, second):
    """*first* and *second* on their own connections, each held right before
    *write* until the other is there too."""
    both = threading.Barrier(2, timeout=WAIT)
    held = threading.local()

    def before_the_write(execute, sql, params, many, context):
        if write(sql) and not getattr(held, "once", False):
            held.once = True
            both.wait()
        return execute(sql, params, many, context)

    def run(target):
        def inner():
            with connection.execute_wrapper(before_the_write):
                return target()
        return _Thread(inner)

    threads = [run(first), run(second)]
    for thread in threads:
        thread.start()
    return [thread.outcome() for thread in threads]


@pytest.mark.parametrize("other", ["a logout", "every session", "this device"])
def test_ending_a_session_twice_at_once_announces_it_once(other):
    session = Signed()
    row = session.user.sessions.get()
    second = {
        "a logout": lambda: logout(body=session.refresh),
        "every session": lambda: SessionService.revoke_all(session.user),
        "this device": lambda: SessionService.revoke_session(row),
    }[other]
    _two_at_once(
        lambda sql: sql.startswith('UPDATE "user_sessions"'),
        lambda: logout(body=session.refresh), second,
    )
    assert len(revocations(session.pk)) == 1
    assert_nothing_accepted(session)
