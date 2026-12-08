"""The new-connection notification (``CONNECTION_NOTIFICATION_TYPE``).

When a connection becomes active (its code exchanged, not at consent) the
package requests one notification through stapel-core's
``request_notification``, after the activation commits: idempotency key the
connection id, the user's language, the application's identity, the granted
scopes and where to disconnect (``CONNECTIONS_URL`` made absolute on the
issuer's origin). Never any token material. At most ten per user per day.
A failing request never fails the token response and is not recorded.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    exchange,
    full_flow,
    make_application,
    obtain_code,
    refresh,
)
from stapel_auth.tests.test_oauth_server_connected_apps import _browser, server  # noqa: E402

user = support.user
__all__ = ["server", "user"]

pytestmark = pytest.mark.django_db

NOTICE = "oauth_connection_created"


@pytest.fixture
def notifying(server, settings):
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **settings.STAPEL_AUTH["OAUTH_SERVER"],
            "CONNECTION_NOTIFICATION_TYPE": NOTICE,
            "CONNECTIONS_URL": "/app/security",
        },
    }
    return settings


@pytest.fixture
def sent(monkeypatch):
    """Every ``request_notification`` call, by its keyword arguments."""
    calls = []

    def capture(**kwargs):
        calls.append(kwargs)
        return True

    monkeypatch.setattr("stapel_core.notifications.request_notification", capture)
    return calls


@pytest.fixture
def browser(user, server):
    return _browser(user)


@pytest.fixture
def app(db):
    return make_application()


def _connection(user):
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects.get(user=user)


def test_notification_once_per_connection(notifying, browser, app, user, sent, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        tokens = full_flow(browser, app)
    (call,) = sent
    row = _connection(user)
    assert call["notification_type"] == NOTICE
    assert call["user_id"] == str(user.pk) and call["email"] == user.email
    assert call["dedup_key"] == f"oauth_connection:{row.pk}"
    assert call["language"] == "en"
    variables = call["variables"]
    assert variables["manage_url"] == "https://auth.example.com/app/security"
    assert variables["client_name"] == "Example client" and variables["client_verified"] is False
    assert variables["scopes"] == [{"name": "read", "description": "Read your data"}]
    assert variables["connection_id"] == str(row.pk)
    assert row.notified_at is not None
    blob = json.dumps(call)
    for secret in (tokens["access_token"], tokens["refresh_token"]):
        assert secret not in blob
    assert "code_checksum" not in blob and "token_family" not in blob

    with django_capture_on_commit_callbacks(execute=True):
        assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200
    assert len(sent) == 1


def test_a_new_consent_is_a_new_connection_and_a_new_notice(notifying, browser, app, user, sent, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        full_flow(browser, app)
        full_flow(browser, app)
    assert len(sent) == 2
    assert len({call["dedup_key"] for call in sent}) == 2


def test_no_notification_before_activation(notifying, browser, app, user, sent, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        code, verifier = obtain_code(browser, app)
    assert sent == []
    with django_capture_on_commit_callbacks(execute=True):
        assert exchange(Client(), app, code, verifier).status_code == 200
    assert len(sent) == 1


def test_no_notification_when_unconfigured(server, browser, app, user, sent, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        full_flow(browser, app)
    assert sent == []
    assert _connection(user).notified_at is None


def test_notification_cap(notifying, browser, app, user, sent, django_capture_on_commit_callbacks, caplog, monkeypatch):
    from stapel_auth.oauth_server import connections

    monkeypatch.setattr(connections, "NOTIFICATIONS_PER_DAY", 2)
    with django_capture_on_commit_callbacks(execute=True):
        for _ in range(3):
            full_flow(browser, app)
    assert len(sent) == 2
    assert any("not requested" in record.getMessage() for record in caplog.records)
    unnotified = connections.Connection.objects.filter(user=user, notified_at__isnull=True)
    assert unnotified.count() == 1 and unnotified.get().status == "active"


def test_a_failing_request_never_fails_the_token_response(notifying, browser, app, user, monkeypatch, django_capture_on_commit_callbacks):
    def broken(**kwargs):
        raise RuntimeError("bus down")

    monkeypatch.setattr("stapel_core.notifications.request_notification", broken)
    with django_capture_on_commit_callbacks(execute=True):
        tokens = full_flow(browser, app)
    row = _connection(user)
    assert row.status == "active" and row.notified_at is None
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200


def test_a_request_not_queued_is_not_recorded(notifying, browser, app, user, monkeypatch, django_capture_on_commit_callbacks):
    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kwargs: False)
    with django_capture_on_commit_callbacks(execute=True):
        full_flow(browser, app)
    assert _connection(user).notified_at is None


def test_a_second_call_requests_nothing(notifying, browser, app, user, sent, django_capture_on_commit_callbacks):
    from stapel_auth.oauth_server.connections import notify_created

    with django_capture_on_commit_callbacks(execute=True):
        full_flow(browser, app)
    assert notify_created(_connection(user).pk) is False
    assert len(sent) == 1


def test_a_rolled_back_activation_requests_nothing(notifying, browser, app, user, sent, django_capture_on_commit_callbacks):
    """The callback runs only after the activation commits (on_commit)."""
    from django.db import transaction

    from stapel_auth.oauth_server import connections

    code, verifier = obtain_code(browser, app)
    row = _connection(user)

    class Rollback(Exception):
        pass

    with django_capture_on_commit_callbacks(execute=True) as callbacks:
        with pytest.raises(Rollback):
            with transaction.atomic():
                locked = connections.lock(row.pk)
                connections.activate(locked, token_family=None, access_token_checksum="0" * 64)
                raise Rollback
    assert callbacks == [] and sent == []


@pytest.mark.parametrize(
    "url, refused",
    [
        ("/app/security", False),
        ("https://auth.example.com/app/security", False),
        ("https://auth.example.com:443/app/security", False),
        ("https://app.example.com/app/security", True),
        ("https://auth.example.com:8443/app/security", True),
        ("https://user@auth.example.com/app/security", True),
    ],
)
def test_manage_url_same_origin_only(settings, url, refused):
    from stapel_auth.oauth_server.config import connections_url_problems
    from stapel_auth.tests.oauth_server_support import CONFIG

    assert bool(connections_url_problems({**CONFIG, "CONNECTIONS_URL": url})) is refused


def test_notification_type_needs_a_connections_url():
    from stapel_auth.oauth_server.config import notification_problems
    from stapel_auth.tests.oauth_server_support import CONFIG

    assert notification_problems({**CONFIG, "CONNECTION_NOTIFICATION_TYPE": NOTICE})
    assert not notification_problems({**CONFIG, "CONNECTION_NOTIFICATION_TYPE": NOTICE, "CONNECTIONS_URL": "/x"})
    assert notification_problems({**CONFIG, "CONNECTION_NOTIFICATION_TYPE": "", "CONNECTIONS_URL": "/x"})
    assert not notification_problems(dict(CONFIG))
