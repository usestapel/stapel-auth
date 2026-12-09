"""Connected applications: the signed-in user lists and disconnects their own
connections (``GET/DELETE <auth api>/v1/connections/``).

Disconnect goes through ``connections.end_connection`` only; its effects are
read the way a client and a resource service read them (refresh, the RFC 7662
introspection, the token exchange, core's admission of a minted delegated
token). Only the user's own first-party session may call: another user's id
is a 404, a connected application (a delegated token or an access token this
server issued) is a 403.
"""
from __future__ import annotations

import json
import uuid

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    full_flow,
    make_application,
    obtain_code,
    provider_settings,
    sign_in_tracked,
)
from stapel_auth.tests.test_oauth_server_connections import (  # noqa: E402
    DELEGATED_SCOPE,
    EXCHANGE_CONFIG,
    OTHER_RS,
    OTHER_RS_SECRET,
    RS_SECRET,
    _assert_dead,
    _error,
    _mint,
    resource_service_status,
)
from stapel_auth.tests.oauth_server_support import RESOURCE_SERVER_ID, refresh  # noqa: E402

user = support.user

pytestmark = pytest.mark.django_db

URLCONF = "stapel_auth.tests.oauth_server_connections_api_urls"
LIST = "/auth/api/v1/connections/"


def _detail(pk) -> str:
    return f"{LIST}{pk}/"


@pytest.fixture
def server(settings):
    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": dict(EXCHANGE_CONFIG),
    }
    settings.OAUTH2_PROVIDER = provider_settings(EXCHANGE_CONFIG)
    settings.ROOT_URLCONF = URLCONF
    settings.LOGIN_URL = "/signin/"
    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret=RS_SECRET, redirect_uris=())
    make_application(client_id=OTHER_RS, confidential=True, secret=OTHER_RS_SECRET, redirect_uris=())
    return settings


def _browser(person):
    jar = Client()
    jar.first_party_session = sign_in_tracked(jar, person)
    return jar


@pytest.fixture
def browser(user, server):
    return _browser(user)


@pytest.fixture
def app(db):
    return make_application()


@pytest.fixture
def other(db):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.create_user(username="other-owner", email="other@example.com", password="x" * 16)


def _connection(**filters):
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects.get(**filters)


def _ended_events(pk):
    from stapel_core.django.outbox.models import OutboxEvent

    return [
        json.loads(event.event_json)["payload"]
        for event in OutboxEvent.objects.filter(topic="user.connection_ended")
        if json.loads(event.event_json)["payload"]["connection_id"] == str(pk)
    ]


# ---------------------------------------------------------------- list


def test_list_shows_what_was_granted(server, browser, app, user):
    full_flow(browser, app)
    response = browser.get(LIST)
    assert response.status_code == 200, response.content
    assert response["Cache-Control"] == "no-store"
    (item,) = response.json()["connections"]
    row = _connection(user=user)
    assert item["id"] == str(row.pk)
    assert item["client_name"] == "Example client" and item["client_verified"] is False
    assert item["redirect_host"] == "app.example.org" and item["on_this_device"] is False
    assert item["scopes"] == [{"name": "read", "description": "Read your data"}]
    assert item["resources"] == [{"uri": support.RESOURCE, "label": "mcp.example.com"}]
    assert item["read_only"] is False
    assert item["status"] == "active" and item["ended_at"] is None and item["end_reason"] == ""
    assert item["approved_ip"] == "127.0.0.1"
    assert item["expires_at"] == row.absolute_expires_at.isoformat()
    assert item["idle_expires_at"] <= item["expires_at"]
    assert response.json()["ended_truncated"] is False


def test_list_only_own(server, browser, app, user, other):
    full_flow(browser, app)
    full_flow(_browser(other), app)
    mine = {item["id"] for item in browser.get(LIST).json()["connections"]}
    assert mine == {str(_connection(user=user).pk)}
    theirs = _connection(user=other)
    assert str(theirs.pk) not in browser.get(LIST, {"include": "ended"}).content.decode()


def test_ended_listed_only_on_request(server, browser, app, user):
    from stapel_auth.oauth_server.connections import end_connection

    full_flow(browser, app)
    row = _connection(user=user)
    end_connection(row, "user_revoked")
    assert browser.get(LIST).json()["connections"] == []
    (item,) = browser.get(LIST, {"include": "ended"}).json()["connections"]
    assert item["status"] == "ended" and item["end_reason"] == "user_revoked"
    assert item["ended_at"] and item["approved_ip"] is None and item["idle_expires_at"] is None


def test_never_active_connections_are_not_listed(server, browser, app, user):
    """A pending connection (code not yet redeemed) is not listed; ended
    without ever being active (not_redeemed) it is not listed either."""
    from stapel_auth.oauth_server.connections import end_connection

    obtain_code(browser, app)
    assert browser.get(LIST, {"include": "ended"}).json()["connections"] == []
    end_connection(_connection(user=user), "not_redeemed")
    assert browser.get(LIST, {"include": "ended"}).json()["connections"] == []


def test_ended_list_is_bounded(server, browser, app, user, monkeypatch):
    from stapel_auth.oauth_server import connections

    monkeypatch.setattr(connections, "ENDED_LIST_LIMIT", 2)
    for _ in range(3):
        full_flow(browser, app)
    for row in connections.Connection.objects.filter(user=user):
        connections.end_connection(row, "user_revoked")
    body = browser.get(LIST, {"include": "ended"}).json()
    assert len(body["connections"]) == 2 and body["ended_truncated"] is True


def test_unknown_include_is_400(server, browser):
    assert browser.get(LIST, {"include": "pending"}).status_code == 400


def test_expired_connection_not_listed_as_active(server, browser, app, user, monkeypatch):
    from datetime import timedelta

    from django.utils import timezone

    full_flow(browser, app)
    real_now = timezone.now
    monkeypatch.setattr(timezone, "now", lambda: real_now() + timedelta(days=91))
    _browser_again = _browser(user)
    assert _browser_again.get(LIST).json()["connections"] == []


# ---------------------------------------------------------------- disconnect


def test_delete_is_immediate(server, browser, app, user, settings, django_capture_on_commit_callbacks):
    tokens = full_flow(browser, app)
    minted = _mint(tokens)
    assert resource_service_status(minted, settings) == 200
    row = _connection(user=user)
    with django_capture_on_commit_callbacks(execute=True):
        response = browser.delete(_detail(row.pk))
    assert response.status_code == 204, response.content
    row.refresh_from_db()
    assert row.status == "ended" and row.end_reason == "user_revoked"
    _assert_dead(tokens, app, settings, minted=minted)
    (event,) = _ended_events(row.pk)
    assert event["reason"] == "user_revoked" and event["actor_id"] == str(user.pk)


def test_delete_idempotent(server, browser, app, user):
    full_flow(browser, app)
    row = _connection(user=user)
    assert browser.delete(_detail(row.pk)).status_code == 204
    assert browser.delete(_detail(row.pk)).status_code == 204
    assert len(_ended_events(row.pk)) == 1


def test_delete_pending_connection_ends_it(server, browser, app, user):
    """A code issued but not yet exchanged: disconnecting it means the code
    no longer redeems."""
    code, verifier = obtain_code(browser, app)
    row = _connection(user=user)
    assert browser.delete(_detail(row.pk)).status_code == 204
    response = support.exchange(Client(), app, code, verifier)
    assert _error(response) == "invalid_grant"


def test_delete_other_users_404(server, browser, app, other, settings):
    tokens = full_flow(_browser(other), app)
    theirs = _connection(user=other)
    bodies = set()
    for target in (str(theirs.pk), str(theirs.pk).upper(), theirs.pk.hex, str(uuid.uuid4()), "not-a-uuid"):
        response = browser.delete(_detail(target))
        assert response.status_code == 404, (target, response.status_code)
        assert "error.404.not_found" in response.content.decode()
        bodies.add(response.content)
    # Another user's connection and one that does not exist answer alike.
    assert len(bodies) == 1, bodies
    theirs.refresh_from_db()
    assert theirs.status == "active"
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200


@pytest.fixture
def store_refusing(monkeypatch):
    """stapel-core's revocation store answers reads but refuses writes (a
    full or read-only store). ``store_refusing.recover()`` brings it back."""
    from stapel_core.core.token_blacklist import TokenBlacklist

    real = TokenBlacklist.blacklist_token

    class Store:
        def recover(self):
            monkeypatch.setattr(TokenBlacklist, "blacklist_token", real)

    monkeypatch.setattr(TokenBlacklist, "blacklist_token", lambda self, jti, ttl: False)
    return Store()


def test_store_refusing_writes_still_ends_the_connection(server, browser, app, user, settings, store_refusing):
    """The database end always commits: refresh, introspection and the
    exchange die at once. The minted token the store did not take is
    recorded, reported on the list item and written when the store recovers."""
    from stapel_auth.oauth_server.connections import retry_pending_revocations

    tokens = full_flow(browser, app)
    minted = _mint(tokens)
    row = _connection(user=user)
    response = browser.delete(_detail(row.pk))
    assert response.status_code == 204, response.content
    row.refresh_from_db()
    assert row.status == "ended" and row.end_reason == "user_revoked"
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400
    item = browser.get(LIST, {"include": "ended"}).json()["connections"][0]
    assert item["status"] == "ended" and item["revocation_pending"] is True
    assert resource_service_status(minted, settings) == 200  # the bounded window, store still down

    store_refusing.recover()
    assert retry_pending_revocations() == 0
    assert resource_service_status(minted, settings) == 401
    assert browser.get(LIST, {"include": "ended"}).json()["connections"][0]["revocation_pending"] is False


def test_the_list_retries_pending_revocations(server, browser, app, user, settings, store_refusing):
    tokens = full_flow(browser, app)
    minted = _mint(tokens)
    assert browser.delete(_detail(_connection(user=user).pk)).status_code == 204
    store_refusing.recover()
    item = browser.get(LIST, {"include": "ended"}).json()["connections"][0]
    assert item["revocation_pending"] is False
    assert resource_service_status(minted, settings) == 401


def test_active_items_carry_no_pending_revocation(server, browser, app, user):
    full_flow(browser, app)
    assert browser.get(LIST).json()["connections"][0]["revocation_pending"] is False


# ---------------------------------------------------------------- who may call


def test_signed_out_is_401(server, app):
    assert Client().get(LIST).status_code == 401
    assert Client().delete(_detail(uuid.uuid4())).status_code == 401


def test_guest_is_refused(server):
    from django.contrib.auth import get_user_model

    guest = get_user_model().objects.create_user(
        username="guest-x", password="x" * 16, is_anonymous=True, auth_type="anonymous"
    )
    response = _browser(guest).get(LIST)
    assert response.status_code == 403, response.content


@pytest.fixture
def oauth_drf_authentication(monkeypatch):
    """A host that lets DRF authenticate this server's access tokens (DOT's
    own authentication class next to the first-party one) and treats its own
    API as a resource those tokens are bound to."""
    from oauth2_provider.contrib.rest_framework import OAuth2Authentication
    from oauth2_provider.models import AccessToken
    from stapel_core.django.jwt.authentication import JWTCookieAuthentication

    from stapel_auth.oauth_server.api import ConnectionViewSet

    monkeypatch.setattr(
        ConnectionViewSet, "authentication_classes", [JWTCookieAuthentication, OAuth2Authentication]
    )
    monkeypatch.setattr(AccessToken, "allows_audience", lambda self, uri: True)


def _as_connected_app(tokens):
    return Client(HTTP_AUTHORIZATION=f"Bearer {tokens['access_token']}")


def test_connected_app_cannot_list_or_disconnect(server, browser, app, user, oauth_drf_authentication):
    tokens = full_flow(browser, app)
    row = _connection(user=user)
    assistant = _as_connected_app(tokens)
    listed = assistant.get(LIST)
    assert listed.status_code == 403, listed.content
    assert "error.403.first_party_session_required" in listed.content.decode()
    assert assistant.delete(_detail(row.pk)).status_code == 403
    row.refresh_from_db()
    assert row.status == "active"


def test_connected_app_refusal_is_the_guard(server, browser, app, user, oauth_drf_authentication, monkeypatch):
    """Inversion: without the guard the same token lists the connections,
    so the 403 above is the guard's and not an accident of authentication."""
    from stapel_auth.oauth_server import api

    full_flow(browser, app)
    tokens = full_flow(browser, app)
    monkeypatch.setattr(api.FirstPartyPrincipalOnly, "has_permission", lambda self, request, view: True)
    assert _as_connected_app(tokens).get(LIST).status_code == 200


def test_bearer_of_this_server_is_refused_even_when_a_middleware_authenticated_it(server, browser, app, user, monkeypatch):
    """A host that authenticates this server's tokens outside DRF (a
    middleware): the bearer is recognised by its checksum."""
    from rest_framework.request import Request
    from rest_framework.test import APIRequestFactory

    from stapel_auth.oauth_server.api import FirstPartyPrincipalOnly

    tokens = full_flow(browser, app)
    request = Request(APIRequestFactory().get(LIST, HTTP_AUTHORIZATION=f"Bearer {tokens['access_token']}"))
    request._request.user = user
    from stapel_core.django.api.errors import StapelServiceError

    with pytest.raises(StapelServiceError):
        FirstPartyPrincipalOnly().has_permission(request, None)
    other = Request(APIRequestFactory().get(LIST, HTTP_AUTHORIZATION="Bearer not-one-of-ours"))
    assert FirstPartyPrincipalOnly().has_permission(other, None) is True


def _accept_delegated(settings):
    """A (misconfigured) auth service that admits delegated tokens on the
    connections path: core lets the request in as read-only. Set after the
    token is minted: the server itself refuses to serve with it (E028)."""
    settings.STAPEL_DELEGATION = {"ACCEPT": True, "SCOPES": {DELEGATED_SCOPE: {"paths": [LIST]}}}


def test_delegated_token_is_refused(server, browser, app, user, settings):
    minted = _mint(full_flow(browser, app))
    _accept_delegated(settings)
    response = Client(HTTP_AUTHORIZATION=f"Bearer {minted}").get(LIST)
    assert response.status_code == 403, response.content
    assert "error.403.first_party_session_required" in response.content.decode()


def test_delegated_refusal_is_the_guard(server, browser, app, user, settings, monkeypatch):
    from stapel_auth.oauth_server import api

    minted = _mint(full_flow(browser, app))
    _accept_delegated(settings)
    monkeypatch.setattr(api.FirstPartyPrincipalOnly, "has_permission", lambda self, request, view: True)
    assert Client(HTTP_AUTHORIZATION=f"Bearer {minted}").get(LIST).status_code == 200


def test_enroll_only_session_is_refused(server, user):
    from stapel_core.django.jwt.provider import jwt_provider
    from stapel_core.django.jwt.utils import jwt_cookie_names

    from stapel_auth.staff_roles import serialize_user_to_jwt_data

    for claims, expected in (({"enroll_only": True}, 403), ({}, 200)):
        token = jwt_provider.manager.create_access_token({**serialize_user_to_jwt_data(user), **claims})
        jar = Client()
        jar.cookies[jwt_cookie_names()[0]] = token
        assert jar.get(LIST).status_code == expected, claims


# ---------------------------------------------------------------- the gate


def test_gate_off_404(server, browser, app, settings):
    """Mounted by hand while AUTH_OAUTH_SERVER is off: the views answer 404."""
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
    assert browser.get(LIST).status_code == 404
    assert browser.delete(_detail(uuid.uuid4())).status_code == 404


def test_gate_off_not_mounted():
    from django.test import override_settings
    from django.urls import Resolver404, resolve

    from stapel_auth import urls_v1

    with override_settings(STAPEL_AUTH={"AUTH_OAUTH_SERVER": False}):
        patterns = urls_v1.get_oauth_connections_urls()
    assert patterns == []
    with override_settings(STAPEL_AUTH={"AUTH_OAUTH_SERVER": True}):
        patterns = urls_v1.get_oauth_connections_urls()
    assert {p.name for p in patterns} == {"oauth_connections", "oauth_connection_activity", "oauth_connection_disconnect"}
    import types

    module = types.ModuleType("_off")
    module.urlpatterns = []
    with pytest.raises(Resolver404):
        resolve(LIST, urlconf=module)


# ---------------------------------------------------------------- header spelling


SPELLINGS = {
    "Bearer": "Bearer {}",
    "bearer": "bearer {}",
    "BEARER": "BEARER {}",
    "two-spaces": "Bearer  {}",
    "tab": "Bearer\t{}",
    "trailing-space": "Bearer {} ",
}


@pytest.fixture
def middleware_host(server, monkeypatch):
    """A host that authenticates this server's tokens in a middleware
    (django-oauth-toolkit's OAuth2TokenMiddleware and backend), with a DRF
    authenticator that trusts the user the middleware set."""
    from oauth2_provider.models import AccessToken
    from rest_framework.authentication import SessionAuthentication
    from stapel_core.django.jwt.authentication import JWTCookieAuthentication

    from stapel_auth.oauth_server.api import ConnectionViewSet

    monkeypatch.setattr(ConnectionViewSet, "authentication_classes", [JWTCookieAuthentication, SessionAuthentication])
    monkeypatch.setattr(AccessToken, "allows_audience", lambda self, uri: True)
    server.MIDDLEWARE = [*server.MIDDLEWARE, "oauth2_provider.middleware.OAuth2TokenMiddleware"]
    server.AUTHENTICATION_BACKENDS = [*server.AUTHENTICATION_BACKENDS, "oauth2_provider.backends.OAuth2Backend"]
    return server


@pytest.mark.parametrize("spelling", list(SPELLINGS), ids=list(SPELLINGS))
def test_every_header_spelling_of_this_servers_token_is_refused(middleware_host, browser, app, user, spelling):
    tokens = full_flow(browser, app)
    header = SPELLINGS[spelling].format(tokens["access_token"])
    response = Client(HTTP_AUTHORIZATION=header).get(LIST)
    assert response.status_code == 403, (spelling, response.status_code)


@pytest.mark.parametrize("spelling", list(SPELLINGS), ids=list(SPELLINGS))
def test_the_recogniser_reads_the_header_as_the_validators_do(server, browser, app, user, spelling):
    from rest_framework.request import Request
    from rest_framework.test import APIRequestFactory

    from stapel_auth.oauth_server.api import issued_by_this_server

    tokens = full_flow(browser, app)
    header = SPELLINGS[spelling].format(tokens["access_token"])
    assert issued_by_this_server(Request(APIRequestFactory().get(LIST, HTTP_AUTHORIZATION=header)))
    refresh_header = SPELLINGS[spelling].format(tokens["refresh_token"])
    assert not issued_by_this_server(Request(APIRequestFactory().get(LIST, HTTP_AUTHORIZATION=refresh_header)))
    other_scheme = header.replace(header.split(None, 1)[0], "Basic", 1)
    assert not issued_by_this_server(Request(APIRequestFactory().get(LIST, HTTP_AUTHORIZATION=other_scheme)))


# ---------------------------------------------------------------- serving and caching


def test_axis_on_without_the_app_is_a_clean_404_and_not_mounted(server, browser, monkeypatch):
    from django.apps import apps
    from django.test import override_settings

    from stapel_auth import urls_v1

    real = apps.is_installed
    monkeypatch.setattr(apps, "is_installed", lambda label: False if label == "stapel_auth.oauth_server" else real(label))
    for client in (Client(), browser):
        for method in ("get", "post", "delete"):
            response = getattr(client, method)(LIST)
            assert response.status_code == 404, (method, response.status_code, response.content[:200])
    with override_settings(STAPEL_AUTH={"AUTH_OAUTH_SERVER": True}):
        assert urls_v1.get_oauth_connections_urls() == []


def test_no_store_on_every_answer(server, browser, app, user, store_refusing):
    from django.contrib.auth import get_user_model

    guest = get_user_model().objects.create_user(
        username="guest-cache", password="x" * 16, is_anonymous=True, auth_type="anonymous"
    )
    tokens = full_flow(browser, app)
    _mint(tokens)
    row = _connection(user=user)
    answers = {
        "200": browser.get(LIST),
        "400": browser.get(LIST, {"include": "x"}),
        "401 list": Client().get(LIST),
        "401 delete": Client().delete(_detail(row.pk)),
        "403": _browser(guest).get(LIST),
        "404": browser.delete(_detail(uuid.uuid4())),
        "405": browser.post(LIST),
        "204": browser.delete(_detail(row.pk)),
        "204 again": browser.delete(_detail(row.pk)),
    }
    assert {label: r.get("Cache-Control") for label, r in answers.items()} == {
        label: "no-store" for label in answers
    }
