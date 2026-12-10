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


def test_a_lost_notice_is_requested_again_by_the_sweep(notifying, browser, app, user, monkeypatch, django_capture_on_commit_callbacks):
    """One refused request; the next sweep (any consent page) asks again
    for an active connection activated within 24 h. The dedup key makes a
    repeat safe."""
    from stapel_auth.oauth_server import connections

    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kwargs: False)
    with django_capture_on_commit_callbacks(execute=True):
        full_flow(browser, app)
    assert _connection(user).notified_at is None
    calls = []
    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kwargs: calls.append(kwargs) or True)
    connections.sweep()
    assert len(calls) == 1 and calls[0]["dedup_key"] == f"oauth_connection:{_connection(user).pk}"
    assert _connection(user).notified_at is not None
    connections.sweep()
    assert len(calls) == 1


def test_the_sweep_does_not_retry_old_ended_or_suppressed_connections(notifying, browser, app, user, monkeypatch, django_capture_on_commit_callbacks):
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.oauth_server import connections

    monkeypatch.setattr(connections, "NOTIFICATIONS_PER_DAY", 1)
    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kwargs: True)
    with django_capture_on_commit_callbacks(execute=True):
        for _ in range(4):
            full_flow(browser, app)
    rows = list(connections.Connection.objects.filter(user=user).order_by("activated_at"))
    suppressed = [row for row in rows if row.notice_suppressed_at is not None]
    assert len(suppressed) == 3  # F5: recorded on the connection
    connections.Connection.objects.filter(pk=rows[1].pk).update(notice_suppressed_at=None, activated_at=timezone.now() - timedelta(hours=25))
    connections.Connection.objects.filter(pk=rows[2].pk).update(notice_suppressed_at=None)
    connections.end_connection(rows[2].pk, "user_revoked")
    calls = []
    monkeypatch.setattr(connections, "NOTIFICATIONS_PER_DAY", 100)
    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kwargs: calls.append(kwargs) or True)
    connections.sweep()
    assert calls == []


def test_failing_notices_never_starve_the_newer_ones(notifying, browser, app, user, monkeypatch, django_capture_on_commit_callbacks):
    """The retry takes the connections attempted longest ago first: the
    oldest ones failing on every attempt cannot hold the retry's slots."""
    from stapel_auth.oauth_server import connections

    monkeypatch.setattr(connections, "NOTIFICATION_RETRY_LIMIT", 2)
    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kwargs: False)
    with django_capture_on_commit_callbacks(execute=True):
        for _ in range(4):
            full_flow(browser, app)
    rows = list(connections.Connection.objects.filter(user=user).order_by("activated_at"))
    poisoned = {f"oauth_connection:{row.pk}" for row in rows[:2]}
    monkeypatch.setattr(
        "stapel_core.notifications.request_notification", lambda **kwargs: kwargs["dedup_key"] not in poisoned
    )
    for _ in range(3):
        connections.retry_notifications()
    notified = {row.pk for row in connections.Connection.objects.filter(user=user, notified_at__isnull=False)}
    assert notified == {rows[2].pk, rows[3].pk}


def test_an_attempt_is_stamped_before_anything_can_raise(notifying, user, monkeypatch):
    """A user over the daily cap goes through the suppression counter first;
    with the counter's cache down that raises. The attempt is stamped
    before, so those rows leave the head of the retry and another user's
    due notice is still requested."""
    from datetime import timedelta

    from django.contrib.auth import get_user_model
    from django.utils import timezone

    import stapel_auth.counters as counters
    from stapel_auth.oauth_server import connections
    from stapel_auth.oauth_server.models import Connection

    now = timezone.now()

    def make(owner, n, **fields):
        base = dict(
            user=owner, client_id="c", redirect_uri="https://app.example.org/callback", status="active",
            consented_at=now, activated_at=now, last_used_at=now, absolute_expires_at=now + timedelta(days=30),
            scopes=["read"], resources=[],
        )
        base.update(fields)
        return Connection.objects.bulk_create([Connection(**base) for _ in range(n)])

    make(user, connections.NOTIFICATIONS_PER_DAY, notified_at=now)
    capped = make(user, 12)
    other = get_user_model().objects.create_user(username="other-owner", email="other@example.com", password="x" * 16)
    (due,) = make(other, 1, notice_attempted_at=now - timedelta(minutes=5))
    sent = []
    monkeypatch.setattr("stapel_core.notifications.request_notification", lambda **kw: sent.append(kw["dedup_key"]) or True)

    def down(*args, **kwargs):
        raise ConnectionError("cache down")

    monkeypatch.setattr(counters, "bump", down)
    for _ in range(3):
        connections.retry_notifications()
    assert Connection.objects.get(pk=due.pk).notified_at is not None
    assert not Connection.objects.filter(pk__in=[row.pk for row in capped], notice_attempted_at__isnull=True).exists()


def test_no_notice_for_a_connection_ended_before_the_hook(notifying, browser, app, user, sent, django_capture_on_commit_callbacks):
    from stapel_auth.oauth_server.connections import end_connection

    with django_capture_on_commit_callbacks(execute=False) as callbacks:
        full_flow(browser, app)
    end_connection(_connection(user).pk, "token_replay")
    for callback in callbacks:
        callback()
    assert sent == []


@pytest.mark.parametrize(
    "url",
    [
        "https://[::1/app",
        "https://[auth.example.com]/app",
        "https://auth.example.com／evil.example.net/",
        "https://auth.example.com＠evil.example.net/",
        "https://@auth.example.com/app",
        "https://:@auth.example.com/app",
    ],
)
def test_e030_reports_malformed_and_empty_userinfo(url):
    from stapel_auth.oauth_server.config import connections_url_problems
    from stapel_auth.tests.oauth_server_support import CONFIG

    problems = connections_url_problems({**CONFIG, "CONNECTIONS_URL": url})
    assert problems and "CONNECTIONS_URL" in problems[0]


LEGITIMATE = ["Claude", "ChatGPT", "Microsoft Copilot", "Notion AI 2.0", "Agent 1.2.3", "100% local", "Яндекс Алиса", "通义千问", "Le Chat (Mistral)"]
HOSTILE = [
    "Your bank https://evil.example.net/login",
    "Visit www.evil.example.net now",
    "evil.example.net/reset?x=1",
    "[click](https://evil.example.net)",
    "Заявка: перейдите на evil.example.net",
    "{{ manage_url }}",
    "{% include 'x' %}",
    "%(manage_url)s and {manage_url}",
    "Sign in at 10.0.0.1/login",
    "Open http://192.168.1.1:8080",
    "\\\\fileserver\\share\\reset",
    "Open \\\\\\10.0.0.1\\c$",
    "evil\u3002com",  # U+3002 IDEOGRAPHIC FULL STOP: a dot to browsers and IDNA
    "www\uff61evil\uff61com",  # U+FF61 HALFWIDTH IDEOGRAPHIC FULL STOP
    "evil.\u0301com",  # a dot followed by a combining mark
    "evil.\u0301\u0302com",
    "Open 0177.0.0.1",  # octal
    "Open 0x7f.0.0.1",  # hex
    "Open 0x7F.0x0.0x0.0x1",
    "1\u30022\u30023\u30024",
]

#: A dot is a browser's and IDNA's: "." and the ideographic full stops.
_ANY_DOT = "[.\u3002\uff61]"


@pytest.mark.parametrize("name", LEGITIMATE)
def test_display_name_keeps_real_names(name):
    from stapel_auth.oauth_server.consent import display_name

    assert display_name(name) == name


@pytest.mark.parametrize("name", HOSTILE)
def test_display_name_breaks_links_and_template_syntax(name):
    import re
    import unicodedata

    from stapel_auth.oauth_server.consent import display_name

    shown = display_name(name)
    # A mail client or a renderer may normalise the text again: what it
    # shows then must still hold no link.
    for text in (shown, unicodedata.normalize("NFKC", shown), unicodedata.normalize("NFKD", shown)):
        assert "://" not in text
        dots = "".join(c for c in text if not unicodedata.category(c).startswith("M"))
        assert not re.search(rf"[^\W_]{_ANY_DOT}[^\W\d_]{{2,}}", dots), text  # no host-looking dotted word
        assert not re.search(rf"(?:0x[0-9a-f]+|\d+)(?:{_ANY_DOT}(?:0x[0-9a-f]+|\d+)){{3}}", dots, re.I), text  # no IPv4
        assert "\\\\" not in text, text  # no UNC path (two backslashes, then a host)
        assert not re.search(r"[{}]|%[(\w{]", text), text
    assert shown  # still something to show


def test_halfwidth_ideographic_full_stops_lose_their_dots():
    """U+FF61 is a dot to browsers and IDNA; NFKC folds it into U+3002
    before the patterns run (which is why dropping it from the dot set
    changes nothing), and either way the output has middle dots."""
    import unicodedata

    from stapel_auth.oauth_server.consent import display_name

    assert unicodedata.normalize("NFKC", "\uff61") == "\u3002"
    assert display_name("www\uff61evil\uff61com") == "www\u00b7evil\u00b7com"
    assert display_name("Open 127\uff610\uff610\uff611") == "Open 127\u00b70\u00b70\u00b71"


def test_short_ipv4_forms_keep_their_dots_like_version_numbers():
    """The documented residual: two- and three-part addresses read as
    version numbers and are left as written (templates escape the name and
    never link it)."""
    from stapel_auth.oauth_server.consent import display_name

    assert display_name("Open 127.1") == "Open 127.1"
    assert display_name("Open 127.0.1") == "Open 127.0.1"


def test_a_four_part_version_reads_as_an_address_and_loses_its_dots():
    """The accepted cost of breaking dotted quads: a four-part version
    number with parts of up to three digits is indistinguishable from an
    IPv4 address and shows with middle dots. Three parts stay."""
    from stapel_auth.oauth_server.consent import display_name

    assert display_name("MyApp 1.2.3.4") == "MyApp 1\u00b72\u00b73\u00b74"
    assert display_name("Agent 1.2.3") == "Agent 1.2.3"
    assert display_name("Build 10.0.19045.3803") == "Build 10.0.19045.3803"
