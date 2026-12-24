"""``stapel_core.signals.user_registered`` against a real PostgreSQL.

A receiver is host code. It runs after the account is committed: a query that
fails in it does not undo the sign-up, and another connection sees the row.
SQLite shows neither. Skips without ``STAPEL_TEST_DATABASE_URL`` (CI's
``concurrency`` job runs it).
"""
import contextlib
import threading

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.signals import user_registered

from stapel_auth.models import UserSession
from stapel_auth.tests.test_inactive_accounts import (
    CODE,
    EMAIL,
    PASSWORD,
    PHONE,
    _config,  # noqa: F401  (the fixture that switches the doors on)
    _events,
)

User = get_user_model()

pytestmark = [
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="needs a real PostgreSQL: set STAPEL_TEST_DATABASE_URL",
    ),
    pytest.mark.django_db(transaction=True),
]


def _by_code(kind, value):
    client = APIClient()
    assert client.post(reverse(f"{kind}_request"), {kind: value}, format="json").status_code == 200
    return client.post(reverse(f"{kind}_verify"), {kind: value, "code": CODE}, format="json")


def _register():
    body = {"email": EMAIL, "password": PASSWORD}
    return APIClient().post(reverse("password_register"), body, format="json")


DOORS = pytest.mark.parametrize("door", [
    pytest.param(lambda: _by_code("email", EMAIL), id="email code"),
    pytest.param(lambda: _by_code("phone", PHONE), id="phone code"),
    pytest.param(_register, id="password"),
])


def _a_query_that_fails(*args, **kwargs):
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM no_such_table")


@contextlib.contextmanager
def _listening(receiver):
    user_registered.connect(receiver)
    try:
        yield
    finally:
        user_registered.disconnect(receiver)


def _signed_up(resp):
    assert resp.status_code == 200, resp.content
    row = User.objects.get()
    assert resp.data["user"]["id"] == str(row.pk)
    assert UserSession.objects.filter(user=row, is_revoked=False).count() == 1
    assert len(_events("user.registered")) == len(_events("user.signed_up")) == 1


@DOORS
def test_a_receiver_whose_query_fails_does_not_undo_the_sign_up(door):
    calls = []

    def receiver(**kwargs):
        calls.append(kwargs["user"].pk)
        _a_query_that_fails()

    with _listening(receiver):
        _signed_up(door())
    assert calls == [User.objects.get().pk]


@DOORS
def test_another_connection_sees_the_account_while_the_receiver_runs(door):
    seen = []

    def receiver(**kwargs):
        def look():
            try:
                seen.append(User.objects.filter(pk=kwargs["user"].pk).exists())
            finally:
                connection.close()

        other = threading.Thread(target=look)
        other.start()
        other.join(10)
        seen.append(connection.in_atomic_block)

    with _listening(receiver):
        _signed_up(door())
    assert seen == [True, False]


@DOORS
def test_a_consent_resolver_whose_query_fails_does_not_undo_the_sign_up(door):
    """It runs before the commit, because the event carries its answer; its
    own savepoint keeps the failure in."""
    from django.conf import settings

    config = {**settings.STAPEL_AUTH, "AUTH_SIGNUP_CONSENT_RESOLVER": _a_query_that_fails}
    with override_settings(STAPEL_AUTH=config):
        _signed_up(door())
    [event] = _events("user.signed_up")
    assert (event["ad_consent"], event["consent_source"]) == ("denied", "resolver_error")
