"""Authorization server: connections, lifetimes, the principal floor and the
RFC 8693 token exchange.

One consent is one ``Connection``: created ``pending`` with the code,
``active`` at the code exchange, ``ended`` once, through
``connections.end_connection`` only. Every credential minted under it
(refresh family, access token, delegated tokens) dies with it; a delegated
token already minted is blacklisted in stapel-core's revocation store, which
a resource service checks on admission (``resource_service_status`` drives
core's real ``JWTCookieAuthentication``).

The clock moves by patching ``django.utils.timezone.now``: this package and
django-oauth-toolkit read time only through it.
"""
from __future__ import annotations

import ast
import json
import secrets
from datetime import timedelta
from pathlib import Path

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    APP_REDIRECT,
    CONFIG,
    RESOURCE,
    RESOURCE_SERVER_ID,
    SECOND_RESOURCE,
    answer,
    authorize_params,
    basic,
    exchange,
    full_flow,
    make_application,
    obtain_code,
    pkce_pair,
    provider_settings,
    refresh,
    sign_in_tracked,
)

user = support.user

pytestmark = pytest.mark.django_db

RS_SECRET = "resource-server-secret-0123456789"
OTHER_RS = "resource-server-api"
OTHER_RS_SECRET = "other-resource-server-secret-0123"
DELEGATED_SCOPE = "files.read"
PROBE_PATH = "/delegated/probe"
DAY = timedelta(days=1)

EXCHANGE_CONFIG = {
    **CONFIG,
    "SCOPES": {"read": "Read your data", "offline_access": "Stay connected"},
    "RESOURCE_SERVERS": {RESOURCE_SERVER_ID: RESOURCE, OTHER_RS: SECOND_RESOURCE},
    "DELEGATION_SCOPES": {"read": DELEGATED_SCOPE},
}


def _configure(settings, config):
    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": dict(config),
    }
    settings.OAUTH2_PROVIDER = provider_settings(config)
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_urls"


@pytest.fixture
def server(settings):
    _configure(settings, EXCHANGE_CONFIG)
    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret=RS_SECRET, redirect_uris=())
    make_application(client_id=OTHER_RS, confidential=True, secret=OTHER_RS_SECRET, redirect_uris=())
    return settings


@pytest.fixture
def browser(user, settings):
    settings.LOGIN_URL = "/signin/"
    jar = Client()
    jar.first_party_session = sign_in_tracked(jar, user)
    return jar


@pytest.fixture
def app(db):
    return make_application()


@pytest.fixture
def clock(monkeypatch):
    """``clock.advance(delta)`` moves every ``timezone.now()`` forward."""

    class Clock:
        offset = timedelta(0)

        def advance(self, delta):
            self.offset += delta

    real_now = timezone.now
    state = Clock()
    monkeypatch.setattr(timezone, "now", lambda: real_now() + state.offset)
    return state


def _connections():
    from stapel_auth.oauth_server.models import Connection

    return Connection.objects


def _only_connection():
    (connection,) = _connections().all()
    return connection


def _exchange(subject, *, client_id=RESOURCE_SERVER_ID, secret=RS_SECRET, **extra):
    data = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subject,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        **extra,
    }
    data = {key: value for key, value in data.items() if value is not None}
    return Client().post("/token_exchange/", data, HTTP_AUTHORIZATION=basic(client_id, secret))


def _introspect(token, *, client_id=RESOURCE_SERVER_ID, secret=RS_SECRET):
    return Client().post("/introspect/", {"token": token}, HTTP_AUTHORIZATION=basic(client_id, secret)).json()


def _error(response):
    return json.loads(response.content).get("error")


def resource_service_status(token: str, settings) -> int:
    """What a resource service that accepts delegated tokens answers for
    *token* on its allowlisted path: stapel-core's own admission
    (``JWTCookieAuthentication``) with the shared revocation store. 200 when
    admitted."""
    from rest_framework.exceptions import APIException
    from rest_framework.request import Request
    from rest_framework.test import APIRequestFactory
    from stapel_core.django.jwt.authentication import JWTCookieAuthentication

    from django.test import override_settings

    accepting = {"ACCEPT": True, "SCOPES": {DELEGATED_SCOPE: {"paths": [PROBE_PATH]}}}
    with override_settings(STAPEL_DELEGATION=accepting):
        request = Request(APIRequestFactory().get(PROBE_PATH, HTTP_AUTHORIZATION=f"Bearer {token}"))
        try:
            result = JWTCookieAuthentication().authenticate(request)
        except APIException as exc:
            return exc.status_code
        return 200 if result is not None else 401


def _connect(browser, app, **kwargs):
    tokens = full_flow(browser, app, **kwargs)
    return tokens


# ---------------------------------------------------------------- model


def test_consent_records_what_was_shown(server, browser, app, user):
    from stapel_auth.models import UserSession

    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge), HTTP_USER_AGENT="Probe/1.0")
    assert page.status_code == 200
    html = page.content.decode()
    answer(browser, page)
    connection = _only_connection()
    assert connection.status == "pending"
    assert connection.client_name and connection.client_name in html
    assert connection.client_verified is False
    assert connection.redirect_host == "app.example.org" and "app.example.org" in html
    assert connection.redirect_uri == APP_REDIRECT
    assert connection.scopes == ["read"] and connection.resources == [RESOURCE]
    session = UserSession.objects.get(pk=browser.first_party_session.pk)
    assert connection.approved_sid == str(session.pk)
    assert connection.approved_authenticated_at == session.authenticated_at
    assert connection.approved_ip == "127.0.0.1"
    assert connection.language == "en"
    assert connection.code_checksum and connection.token_family is None
    assert connection.absolute_expires_at - connection.consented_at == timedelta(days=90)


def test_shown_identity_is_kept_when_the_client_renames_before_the_answer(server, browser, app):
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    app.name = "Renamed After The Page"
    app.save()
    answer(browser, page)
    assert _only_connection().client_name == "Example client"


def test_denial_records_nothing(server, browser, app):
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    answer(browser, page, "deny")
    assert _connections().count() == 0


def test_code_exchange_activates_and_announces(server, browser, app):
    from stapel_core.django.outbox.models import OutboxEvent

    tokens = _connect(browser, app)
    connection = _only_connection()
    assert connection.status == "active" and connection.code_checksum is None
    from oauth2_provider.models import get_refresh_token_model

    family = get_refresh_token_model().objects.get(token_checksum=support.checksum(tokens["refresh_token"])).token_family
    assert connection.token_family == family
    created = OutboxEvent.objects.filter(topic="user.connection_created")
    assert created.count() == 1
    payload = json.loads(created.get().event_json)["payload"]
    assert payload["connection_id"] == str(connection.pk)
    assert "approved_ip" not in payload and "ip" not in json.dumps(payload).lower().split('"')
    assert tokens["access_token"] not in json.dumps(payload)


def test_code_without_connection_mints_nothing(server, browser, app, user):
    """A grant row written without the consent POST (no pending
    connection) is refused at the token endpoint."""
    from oauth2_provider.models import get_grant_model

    verifier, challenge = pkce_pair()
    code = secrets.token_urlsafe(30)
    get_grant_model().objects.create(
        application=app,
        user=user,
        code=code,
        expires=timezone.now() + timedelta(seconds=60),
        redirect_uri=APP_REDIRECT,
        scope="read",
        code_challenge=challenge,
        code_challenge_method="S256",
        resource=[RESOURCE],
    )
    response = exchange(Client(), app, code, verifier)
    assert response.status_code == 400 and _error(response) == "invalid_grant"
    from oauth2_provider.models import get_access_token_model

    assert get_access_token_model().objects.count() == 0


def test_validate_code_alone_refuses_a_code_without_connection(server, browser, app, user):
    """The first layer by itself: ``validate_code`` is False once the
    pending connection is gone, even with a valid grant row."""
    from oauthlib.common import Request as OAuthRequest

    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    code, _ = obtain_code(browser, app)
    request = OAuthRequest("https://auth.example.com/token/")
    request.user = user
    assert StapelOAuth2Validator().validate_code(app.client_id, code, app, request)
    _connections().all().delete()
    request = OAuthRequest("https://auth.example.com/token/")
    assert not StapelOAuth2Validator().validate_code(app.client_id, code, app, request)


def test_token_write_alone_refuses_a_code_without_connection(server, browser, app, monkeypatch):
    """The second layer by itself: the connection vanishes after
    ``validate_code`` passed (a concurrent end); the token write finds no
    pending connection and mints nothing."""
    from oauth2_provider.models import get_access_token_model

    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    code, verifier = obtain_code(browser, app)
    original = StapelOAuth2Validator.validate_code

    def validated_then_ended(self, *args, **kwargs):
        ok = original(self, *args, **kwargs)
        _connections().all().delete()
        return ok

    monkeypatch.setattr(StapelOAuth2Validator, "validate_code", validated_then_ended)
    response = exchange(Client(), app, code, verifier)
    assert response.status_code == 400 and _error(response) == "invalid_grant"
    assert get_access_token_model().objects.count() == 0


def test_tokens_revoked_before_the_answer_are_not_answered(server, browser, app, monkeypatch):
    """A replay that revokes the tokens between their commit and the
    response (the PostgreSQL race) yields invalid_grant, not a 500."""
    from oauth2_provider.models import get_access_token_model

    from stapel_auth.oauth_server.views import TokenView

    code, verifier = obtain_code(browser, app)
    original = TokenView.create_token_response

    def issued_then_revoked(self, request):
        answer_ = original(self, request)
        get_access_token_model().objects.all().delete()
        return answer_

    monkeypatch.setattr(TokenView, "create_token_response", issued_then_revoked)
    response = exchange(Client(), app, code, verifier)
    assert response.status_code == 400 and _error(response) == "invalid_grant"


def test_pending_connection_expires_with_code(server, browser, app, clock):
    code, verifier = obtain_code(browser, app)
    clock.advance(timedelta(seconds=61))
    _, challenge = pkce_pair()
    browser.get("/authorize/", authorize_params(app, challenge=challenge))
    connection = _connections().get(status="ended")
    assert connection.end_reason == "not_redeemed"
    response = exchange(Client(), app, code, verifier)
    assert response.status_code == 400


def test_cap_per_user(server, browser, app, settings):
    config = {**EXCHANGE_CONFIG, "CONNECTION_MAX_PER_USER": 2}
    _configure(settings, config)
    _connect(browser, app)
    _connect(browser, app)
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    assert page.status_code == 409
    assert "(2)" in page.content.decode()
    # An ended connection frees a place.
    from stapel_auth.oauth_server.connections import end_connection

    end_connection(_connections().filter(status="active").first(), "user_revoked")
    assert browser.get("/authorize/", authorize_params(app, challenge=challenge)).status_code == 200


def test_cap_page_names_a_way_out(server, browser, app, settings):
    """At the cap the page links to the host's connections page when
    CONNECTIONS_URL is set, and otherwise tells the user to sign out
    everywhere (which ends every connection)."""
    from stapel_auth.oauth_server.consent import TEXTS

    _configure(settings, {**EXCHANGE_CONFIG, "CONNECTION_MAX_PER_USER": 1})
    _connect(browser, app)
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    assert page.status_code == 409
    body = page.content.decode()
    assert TEXTS["error.connection_cap_sign_out"].split("(")[0] in body
    assert "href=\"/account/connections/\"" not in body

    _configure(settings, {**EXCHANGE_CONFIG, "CONNECTION_MAX_PER_USER": 1, "CONNECTIONS_URL": "/account/connections/"})
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    body = page.content.decode()
    assert page.status_code == 409
    assert 'href="/account/connections/"' in body
    assert TEXTS["error.connections_link"] in body


@pytest.mark.parametrize(
    "value, refused",
    [
        (None, False),
        ("/account/connections/", False),
        # On the ISSUER's origin only (the LOGIN_URL rule).
        ("https://auth.example.com/connections", False),
        ("https://accounts.example.com/connections", True),
        ("http://accounts.example.com/connections", True),
        ("//evil.example.com/x", True),
        ("javascript:alert(1)", True),
        ("account/connections", True),
        ("/a\\b", True),
        ("/a b", True),
        (42, True),
    ],
)
def test_connections_url_is_checked(settings, value, refused):
    from stapel_auth.oauth_server.checks import mount_refusal

    _configure(settings, {**EXCHANGE_CONFIG, "CONNECTIONS_URL": value})
    found = [line for line in mount_refusal() if "CONNECTIONS_URL" in line]
    assert bool(found) is refused, found


def test_cap_is_checked_again_when_the_user_answers(server, browser, app, settings):
    config = {**EXCHANGE_CONFIG, "CONNECTION_MAX_PER_USER": 1}
    _configure(settings, config)
    _, challenge = pkce_pair()
    first = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    second = browser.get("/authorize/", authorize_params(app, challenge=challenge, state="st-2"))
    answer(browser, first)
    response = answer(browser, second)
    assert response.status_code == 409
    assert _connections().count() == 1


def test_several_connections_per_user_and_client(server, browser, app):
    _connect(browser, app)
    _connect(browser, app)
    assert _connections().filter(status="active", client_id=app.client_id).count() == 2


# ---------------------------------------------------------------- lifetimes


def test_absolute_cap(server, browser, app, clock):
    tokens = _connect(browser, app)
    for _week in range(12):
        clock.advance(timedelta(days=7))
        response = refresh(Client(), app, tokens["refresh_token"])
        assert response.status_code == 200, response.content
        tokens = response.json()
    clock.advance(timedelta(days=7))  # day 91
    response = refresh(Client(), app, tokens["refresh_token"])
    assert response.status_code == 400 and _error(response) == "invalid_grant"
    connection = _only_connection()
    assert connection.status == "ended" and connection.end_reason == "absolute_expired"
    assert _exchange(tokens["access_token"]).status_code == 400


def test_introspection_refuses_a_live_token_past_the_absolute_end(server, browser, app, clock):
    """An access token issued just before the absolute end outlives it;
    introspection still answers inactive (the connection is the authority,
    not the token's own expiry), and introspecting ends nothing."""
    tokens = _connect(browser, app)
    absolute_end = _only_connection().absolute_expires_at
    while absolute_end - timezone.now() > timedelta(days=7):
        clock.advance(timedelta(days=7))
        tokens = refresh(Client(), app, tokens["refresh_token"]).json()
    clock.advance(absolute_end - timezone.now() - timedelta(minutes=5))
    tokens = refresh(Client(), app, tokens["refresh_token"]).json()
    assert _introspect(tokens["access_token"])["active"] is True
    clock.advance(timedelta(minutes=10))
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _only_connection().status == "active"


def test_introspection_exp_never_past_the_absolute_end(server, browser, app, clock):
    tokens = _connect(browser, app)
    absolute_end = _only_connection().absolute_expires_at
    while absolute_end - timezone.now() > timedelta(days=7):
        clock.advance(timedelta(days=7))
        tokens = refresh(Client(), app, tokens["refresh_token"]).json()
    clock.advance(absolute_end - timezone.now() - timedelta(minutes=5))
    tokens = refresh(Client(), app, tokens["refresh_token"]).json()
    answer_ = _introspect(tokens["access_token"])
    assert answer_["active"] is True
    assert answer_["exp"] <= int(absolute_end.timestamp())


@pytest.mark.parametrize("path, field", [("/introspect/", "token"), ("/token_exchange/", "subject_token")])
def test_resource_server_endpoints_hide_secrets_from_error_reports(server, browser, app, monkeypatch, path, field):
    """client_secret and the presented token are marked sensitive: Django's
    error reports never show them."""
    from stapel_auth.oauth_server import views

    seen = {}
    original = views.ResourceServerEndpoint._caller

    def spy(self, request, *args, **kwargs):
        seen["sensitive"] = set(getattr(request, "sensitive_post_parameters", ()) or ())
        return original(self, request, *args, **kwargs)

    monkeypatch.setattr(views.ResourceServerEndpoint, "_caller", spy)
    Client().post(path, {field: "x", "client_id": RESOURCE_SERVER_ID, "client_secret": RS_SECRET})
    assert {"client_secret", field} <= seen["sensitive"], seen


def test_idle_cap(server, browser, app, clock):
    tokens = _connect(browser, app)
    clock.advance(timedelta(days=30, seconds=1))
    response = refresh(Client(), app, tokens["refresh_token"])
    assert response.status_code == 400 and _error(response) == "invalid_grant"
    assert _only_connection().end_reason == "idle_expired"


def test_idle_cap_ends_on_exchange_too(server, browser, app, clock):
    from oauth2_provider.models import get_access_token_model

    tokens = _connect(browser, app)
    clock.advance(timedelta(days=30, seconds=1))
    get_access_token_model().objects.update(expires=timezone.now() + timedelta(hours=1))
    assert _exchange(tokens["access_token"]).status_code == 400
    assert _only_connection().end_reason == "idle_expired"


def test_exchange_moves_last_used_introspection_does_not(server, browser, app, clock):
    tokens = _connect(browser, app)
    before = _only_connection().last_used_at
    clock.advance(timedelta(minutes=5))
    assert _introspect(tokens["access_token"])["active"] is True
    assert _only_connection().last_used_at == before
    assert _exchange(tokens["access_token"]).status_code == 200
    assert _only_connection().last_used_at > before


def test_sweep_ends_expired_connections_on_the_next_consent_page(server, browser, app, clock):
    _connect(browser, app)
    clock.advance(timedelta(days=91))
    sign_in_tracked(browser, browser.first_party_session.user)
    _, challenge = pkce_pair()
    browser.get("/authorize/", authorize_params(app, challenge=challenge))
    assert _only_connection().end_reason == "absolute_expired"


def test_ended_connections_are_purged_after_retention(server, browser, app, clock):
    from stapel_auth.oauth_server.connections import end_connection

    _connect(browser, app)
    end_connection(_only_connection(), "user_revoked")
    clock.advance(timedelta(days=30) + DAY)  # RETENTION_DAYS' default
    sign_in_tracked(browser, browser.first_party_session.user)
    _, challenge = pkce_pair()
    browser.get("/authorize/", authorize_params(app, challenge=challenge))
    assert _connections().filter(status="ended").count() == 0


# ---------------------------------------------------------------- the floor


def _make(user, flag):
    if flag == "is_active":
        user.is_active = False
    else:
        setattr(user, flag, True)
    user.save()


@pytest.fixture
def lenient_backend(settings):
    settings.AUTHENTICATION_BACKENDS = [
        *settings.AUTHENTICATION_BACKENDS,
        "django.contrib.auth.backends.AllowAllUsersModelBackend",
    ]
    return settings


def allow_everyone(principal):
    return None


@pytest.mark.parametrize("flag", ["is_staff", "is_superuser", "is_anonymous", "is_active"])
def test_floor_refuses(server, browser, app, user, flag, settings, lenient_backend):
    """Consent, code, refresh, introspection and exchange each refuse a
    staff, superuser, guest or inactive principal, with a host policy that
    allows everyone (the floor cannot be lifted)."""
    from stapel_auth.oauth_server.validators import principal_refusal

    config = {**EXCHANGE_CONFIG, "PRINCIPAL_POLICY": "stapel_auth.tests.test_oauth_server_connections.allow_everyone"}
    _configure(settings, config)
    tokens = _connect(browser, app)
    code, verifier = obtain_code(browser, app)
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    assert page.status_code == 200
    type(user).objects.filter(pk=user.pk).update(**({"is_active": False} if flag == "is_active" else {flag: True}))
    user.refresh_from_db()
    assert principal_refusal(user)

    # The token endpoints read the user row; no browser involved.
    assert _introspect(tokens["access_token"]) == {"active": False}  # introspection
    assert exchange(Client(), app, code, verifier).status_code == 400  # code
    assert _exchange(tokens["access_token"]).status_code == 400  # exchange
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400  # refresh
    ended = _connections().get(token_family__isnull=False, status="ended")
    assert ended.end_reason == ("account_deactivated" if flag == "is_active" else "principal_refused")

    # Consent: a browser whose first-party token states the same flags.
    rows = _connections().count()
    if flag != "is_active":
        sign_in_tracked(browser, user)
    refused = browser.get("/authorize/", authorize_params(app, challenge=challenge, state="st-9"))
    assert refused.status_code in ((403,) if flag != "is_active" else (302, 403)), refused.status_code
    assert answer(browser, page).status_code in (400, 403)  # consent POST
    assert _connections().count() == rows


def refuse_everyone(principal):
    return "rollout allowlist"


def test_policy_refusal_suspends(server, browser, app, settings):
    tokens = _connect(browser, app)
    refusing = {**EXCHANGE_CONFIG, "PRINCIPAL_POLICY": "stapel_auth.tests.test_oauth_server_connections.refuse_everyone"}
    _configure(settings, refusing)
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400
    assert _exchange(tokens["access_token"]).status_code == 400
    assert _introspect(tokens["access_token"]) == {"active": False}
    connection = _only_connection()
    assert connection.status == "active"
    from oauth2_provider.models import get_refresh_token_model

    assert get_refresh_token_model().objects.filter(token_family=connection.token_family, revoked__isnull=True).exists()
    _configure(settings, EXCHANGE_CONFIG)
    assert _exchange(tokens["access_token"]).status_code == 200
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200


def raising_policy(principal):
    raise RuntimeError("policy backend down")


def test_raising_policy_fails_closed(server, browser, app, settings):
    """A PRINCIPAL_POLICY that raises refuses at every step (no 500, nothing
    minted) and, like a refusal, ends nothing."""
    from stapel_auth.oauth_server.models import DelegatedMint

    tokens = _connect(browser, app)
    _configure(settings, {**EXCHANGE_CONFIG, "PRINCIPAL_POLICY": "stapel_auth.tests.test_oauth_server_connections.raising_policy"})
    quiet = Client(raise_request_exception=False)
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _exchange(tokens["access_token"]).status_code == 400
    assert quiet.post(
        "/token/", {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": app.client_id}
    ).status_code == 400
    _, challenge = pkce_pair()
    assert browser.get("/authorize/", authorize_params(app, challenge=challenge)).status_code == 403
    assert DelegatedMint.objects.count() == 0
    assert _only_connection().status == "active"


def test_connection_alive_hook_can_only_narrow(server, browser, app, monkeypatch):
    from stapel_auth.oauth_server.connections import end_connection
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    tokens = _connect(browser, app)
    monkeypatch.setattr(StapelOAuth2Validator, "connection_alive", lambda self, token, request: True)
    end_connection(_only_connection(), "user_revoked")
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400

    second = _connect(browser, app)
    monkeypatch.setattr(StapelOAuth2Validator, "connection_alive", lambda self, token, request: False)
    assert refresh(Client(), app, second["refresh_token"]).status_code == 400


# ---------------------------------------------------------------- ending


def _assert_dead(tokens, app, settings, minted=None):
    """Every effect of an ended connection, as a client and a resource
    service see it."""
    assert _error(refresh(Client(), app, tokens["refresh_token"])) == "invalid_grant"
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _error(_exchange(tokens["access_token"])) == "invalid_grant"
    if minted is not None:
        assert resource_service_status(minted, settings) == 401


def _mint(tokens):
    response = _exchange(tokens["access_token"])
    assert response.status_code == 200, response.content
    return response.json()["access_token"]


def _store_writes(monkeypatch, answers):
    """Make the revocation store answer each write from *answers* (True:
    the real write, False: refused, an exception: raised); afterwards real."""
    from stapel_core.core.token_blacklist import TokenBlacklist

    real = TokenBlacklist.blacklist_token
    queue = list(answers)

    def write(self, jti, ttl):
        answer = queue.pop(0) if queue else True
        if isinstance(answer, BaseException):
            raise answer
        return real(self, jti, ttl) if answer else False

    monkeypatch.setattr(TokenBlacklist, "blacklist_token", write)
    return lambda: monkeypatch.setattr(TokenBlacklist, "blacklist_token", real)


def _pending():
    from stapel_auth.oauth_server.models import PendingRevocation

    return sorted(PendingRevocation.objects.values_list("jti", flat=True))


def _jti(token):
    from stapel_core.django.jwt.provider import jwt_provider

    return jwt_provider.handler.decode_token(token, verify=False)["jti"]


@pytest.mark.parametrize("failure", [False, ConnectionError("store unreachable")], ids=["refused", "raises"])
def test_a_store_refusing_writes_never_keeps_a_connection_alive(
    server, browser, app, user, settings, monkeypatch, caplog, failure, django_capture_on_commit_callbacks
):
    """The end commits whatever the store does: refresh, introspection and
    the exchange die at once; the jti the store did not take is recorded as
    pending (an ERROR is logged with counts, no jti)."""
    from stapel_auth.oauth_server.connections import end_connection

    tokens = _connect(browser, app)
    minted = _mint(tokens)
    recover = _store_writes(monkeypatch, [failure])
    with django_capture_on_commit_callbacks(execute=True):
        assert end_connection(_only_connection(), "user_revoked") is True
    assert _only_connection().status == "ended"
    _assert_db_side_dead(tokens, app)
    assert _pending() == [_jti(minted)]
    errors = [r for r in caplog.records if r.levelname == "ERROR" and "not blacklisted" in r.getMessage()]
    assert len(errors) == 1 and _jti(minted) not in errors[0].getMessage()
    recover()


def test_a_store_failing_half_way_records_only_what_it_refused(server, browser, app, user, settings, monkeypatch, django_capture_on_commit_callbacks):
    from stapel_auth.oauth_server.connections import end_connection, retry_pending_revocations

    tokens = _connect(browser, app)
    first, second = _mint(tokens), _mint(tokens)
    recover = _store_writes(monkeypatch, [True, False])
    with django_capture_on_commit_callbacks(execute=True):
        end_connection(_only_connection(), "user_revoked")
    statuses = sorted([resource_service_status(first, settings), resource_service_status(second, settings)])
    assert statuses == [200, 401]
    assert len(_pending()) == 1
    recover()
    assert retry_pending_revocations() == 0
    assert _pending() == []
    assert [resource_service_status(first, settings), resource_service_status(second, settings)] == [401, 401]


def test_a_pending_revocation_is_cleared_once_the_token_expired(server, browser, app, user, monkeypatch):
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.oauth_server.connections import end_connection, retry_pending_revocations

    tokens = _connect(browser, app)
    _mint(tokens)
    _store_writes(monkeypatch, [False, False, False])
    end_connection(_only_connection(), "user_revoked")
    assert retry_pending_revocations() == 1  # the store still refuses: kept
    assert len(_pending()) == 1
    assert retry_pending_revocations(now=timezone.now() + timedelta(seconds=301)) == 0
    assert _pending() == []


def test_sign_out_everywhere_with_the_store_refusing_writes_ends_everything(server, browser, app, user, settings, monkeypatch):
    """revoke_all (sign out everywhere, a password change or reset) never
    raises because of the store: every connection ends in the database."""
    from stapel_auth.oauth_server.models import Connection
    from stapel_auth.sessions.services import SessionService

    used = _connect(browser, app)
    minted = _mint(used)
    idle = _connect(browser, app)
    _store_writes(monkeypatch, [False] * 5)
    SessionService.revoke_all(user)
    assert set(Connection.objects.filter(user=user).values_list("status", flat=True)) == {"ended"}
    _assert_db_side_dead(used, app)
    _assert_db_side_dead(idle, app)
    assert _pending() == [_jti(minted)]


def test_erasure_keeps_the_pending_revocation(server, browser, app, user, monkeypatch):
    """The connection rows go with the user; the pending jti stays to be retried."""
    tokens = _connect(browser, app)
    minted = _mint(tokens)
    _store_writes(monkeypatch, [False] * 3)
    user.delete()
    assert _pending() == [_jti(minted)]


def _assert_db_side_dead(tokens, app):
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _exchange(tokens["access_token"]).status_code == 400


def test_end_blacklists_minted_jti(server, browser, app, settings, django_capture_on_commit_callbacks):
    from stapel_auth.oauth_server.connections import end_connection

    tokens = _connect(browser, app)
    minted = _mint(tokens)
    assert resource_service_status(minted, settings) == 200
    with django_capture_on_commit_callbacks(execute=True):
        end_connection(_only_connection(), "user_revoked")
    assert resource_service_status(minted, settings) == 401
    _assert_dead(tokens, app, settings)
    connection = _only_connection()
    assert connection.approved_ip is None and connection.approved_user_agent == ""


def test_ip_cleared_at_end(server, browser, app):
    from stapel_auth.oauth_server.connections import end_connection

    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge), HTTP_USER_AGENT="Probe/1.0")
    answer(browser, page, HTTP_USER_AGENT="Probe/1.0")
    connection = _only_connection()
    assert connection.approved_ip
    end_connection(connection, "user_revoked")
    connection.refresh_from_db()
    assert connection.approved_ip is None and connection.approved_user_agent == ""


def test_end_announces_once(server, browser, app):
    from stapel_core.django.outbox.models import OutboxEvent

    from stapel_auth.oauth_server.connections import end_connection

    tokens = _connect(browser, app)
    connection = _only_connection()
    assert end_connection(connection, "user_revoked", actor=connection.user) is True
    assert end_connection(connection, "user_revoked") is False
    (event,) = OutboxEvent.objects.filter(topic="user.connection_ended")
    payload = json.loads(event.event_json)["payload"]
    assert payload["reason"] == "user_revoked"
    assert payload["actor_id"] == str(connection.user_id)
    assert tokens["refresh_token"] not in event.event_json


def test_single_logout_keeps_connection(server, browser, app, settings):
    from stapel_auth.sessions.services import SessionService

    tokens = _connect(browser, app)
    SessionService.revoke_session(browser.first_party_session)
    assert _only_connection().status == "active"
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200


def test_revoke_all_ends_connections(server, browser, app, user, settings, django_capture_on_commit_callbacks):
    from stapel_auth.sessions.services import SessionService

    tokens = _connect(browser, app)
    minted = _mint(tokens)
    with django_capture_on_commit_callbacks(execute=True):
        SessionService.revoke_all(user)
    assert _only_connection().end_reason == "revoke_all"
    _assert_dead(tokens, app, settings, minted)


def test_sign_out_everywhere_endpoint_ends_connections(server, browser, app, settings):
    """``DELETE sessions/`` of the first-party API (sign out everywhere)."""
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_session_urls"
    tokens = _connect(browser, app)
    from django.urls import reverse

    response = browser.delete(reverse("sessions"))
    assert response.status_code in (200, 204), response.content
    assert _only_connection().end_reason == "revoke_all"
    _assert_dead(tokens, app, settings)


def test_password_change_ends_connections(server, browser, app, user, settings):
    from stapel_auth.password.services import PasswordService

    tokens = _connect(browser, app)
    PasswordService._revoke_all_sessions(user, except_jti=browser.first_party_session.jti)
    assert _only_connection().end_reason == "revoke_all"
    _assert_dead(tokens, app, settings)


def test_password_reset_ends_connections(server, browser, app, user, settings):
    import inspect

    from stapel_auth.password import services

    source = inspect.getsource(services)
    assert source.count("_revoke_all_sessions(") >= 3  # change, reset, set: all through revoke_all
    tokens = _connect(browser, app)
    services.PasswordService._revoke_all_sessions(user)
    assert _only_connection().end_reason == "revoke_all"
    _assert_dead(tokens, app, settings)


def test_session_reuse_ends_only_its_connections(server, browser, app, user, settings):
    from stapel_auth.models import UserSession
    from stapel_auth.sessions.services import SessionService

    approved_here = _connect(browser, app)
    other_browser = Client()
    other_session = sign_in_tracked(other_browser, user)
    approved_there = _connect(other_browser, app)

    session = UserSession.objects.get(pk=browser.first_party_session.pk)
    session.previous_jti = "superseded-jti"
    session.save(update_fields=["previous_jti"])
    assert SessionService.revoke_on_reuse("superseded-jti", user_id=user.pk) is True

    here = _connections().get(approved_sid=str(session.pk))
    there = _connections().get(approved_sid=str(other_session.pk))
    assert here.end_reason == "session_compromised"
    assert there.status == "active"
    _assert_dead(approved_here, app, settings)
    assert refresh(Client(), app, approved_there["refresh_token"]).status_code == 200


def test_deactivation_ends_connections(server, browser, app, user, settings, django_capture_on_commit_callbacks):
    from stapel_auth.activation import deactivate_user, reactivate_user

    tokens = _connect(browser, app)
    minted = _mint(tokens)
    with django_capture_on_commit_callbacks(execute=True):
        deactivate_user(user, reason="test")
    assert _only_connection().end_reason == "account_deactivated"
    reactivate_user(user)
    _assert_dead(tokens, app, settings, minted)


def test_erasure_deletes_connections(server, browser, app, user, settings, django_capture_on_commit_callbacks):
    from stapel_auth.erasure import erase_subject

    tokens = _connect(browser, app)
    minted = _mint(tokens)
    with django_capture_on_commit_callbacks(execute=True):
        erase_subject("account", user.pk)
    assert _connections().count() == 0
    assert resource_service_status(minted, settings) == 401
    from oauth2_provider.models import get_refresh_token_model

    assert not get_refresh_token_model().objects.filter(revoked__isnull=True).exists()


def test_user_delete_blacklists_minted_tokens(server, browser, app, user, settings, django_capture_on_commit_callbacks):
    """The ids are written after the deletion commits, when the connection
    rows are already gone: the flush works from the ids, not the rows."""
    tokens = _connect(browser, app)
    minted = _mint(tokens)
    with django_capture_on_commit_callbacks(execute=True):
        user.delete()
    assert _connections().count() == 0
    assert resource_service_status(minted, settings) == 401
    from stapel_core.core.token_blacklist import TokenBlacklist
    from stapel_core.django.jwt.provider import jwt_provider

    jti = jwt_provider.handler.decode_token(minted, verify=False)["jti"]
    assert TokenBlacklist().is_blacklisted(jti)


def test_code_obtained_before_a_password_change_does_not_redeem(server, browser, app, user):
    """A pending connection ends with the user's other connections: the code
    the page issued before the password change is refused after it."""
    from stapel_core.django.outbox.models import OutboxEvent

    from stapel_auth.password.services import PasswordService

    code, verifier = obtain_code(browser, app)
    assert _only_connection().status == "pending"
    PasswordService._revoke_all_sessions(user)
    assert _only_connection().status == "ended" and _only_connection().end_reason == "revoke_all"
    assert exchange(Client(), app, code, verifier).status_code == 400
    # Never active: no user.connection_ended (and no created) for it.
    assert not OutboxEvent.objects.filter(topic__in=("user.connection_ended", "user.connection_created")).exists()


def test_a_failing_account_listener_propagates(server, browser, app, user):
    """A listener that raises surfaces to the trigger's caller instead of
    being swallowed with a credential left alive."""
    from stapel_auth.sessions import services

    _connect(browser, app)

    def broken(event, user_id, **details):
        raise RuntimeError("listener down")

    services.register_account_listener(broken)
    try:
        with pytest.raises(RuntimeError, match="listener down"):
            services.SessionService.revoke_all(user)
    finally:
        services._ACCOUNT_LISTENERS.remove(broken)


def test_replay_ends_one_connection(server, browser, app, settings):
    """Refresh reuse on connection A leaves connection B of the same user
    and client alive."""
    first = _connect(browser, app)
    second = _connect(browser, app)
    rotated = refresh(Client(), app, first["refresh_token"])
    assert rotated.status_code == 200
    assert refresh(Client(), app, first["refresh_token"]).status_code == 400  # replay
    ended = _connections().get(status="ended")
    assert ended.end_reason == "token_replay"
    assert refresh(Client(), app, second["refresh_token"]).status_code == 200
    _assert_dead(rotated.json(), app, settings)


def test_code_replay_ends_its_connection(server, browser, app):
    code, verifier = obtain_code(browser, app)
    assert exchange(Client(), app, code, verifier).status_code == 200
    assert exchange(Client(), app, code, verifier).status_code == 400
    assert _only_connection().end_reason == "token_replay"


def test_code_redeemed_between_validation_and_the_pending_check_is_a_replay(server, browser, app, monkeypatch, settings):
    """The second exchange of one code passes DOT's grant check, then the
    first exchange commits (connection active, grant not yet deleted) before
    the second reads the pending connection: the refusal is a replay and ends
    the connection, whichever check refuses it."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    code, verifier = obtain_code(browser, app)
    original = StapelOAuth2Validator._principal_refused
    first = {}

    def first_exchange_lands_here(self, request, *, step):
        if step == "code" and not first:
            first["response"] = None
            first["response"] = exchange(Client(), app, code, verifier)
        return original(self, request, step=step)

    monkeypatch.setattr(StapelOAuth2Validator, "_principal_refused", first_exchange_lands_here)
    second = exchange(Client(), app, code, verifier)
    assert first["response"].status_code == 200
    assert second.status_code == 400 and _error(second) == "invalid_grant"
    connection = _only_connection()
    assert (connection.status, connection.end_reason) == ("ended", "token_replay")
    _assert_dead(first["response"].json(), app, settings)


def test_a_presentation_refused_after_the_code_checks_is_a_replay_too(server, browser, app, monkeypatch, settings):
    """A second presentation that passed the code checks and is refused later
    (here PKCE, with a wrong verifier) while the first exchange commits: the
    token endpoint ends the redemption on any refusal of a redeemed code."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    code, verifier = obtain_code(browser, app)
    original = StapelOAuth2Validator.get_code_challenge
    first = {}

    def first_exchange_lands_here(self, *args, **kwargs):
        challenge = original(self, *args, **kwargs)
        if not first:
            first["response"] = None
            first["response"] = exchange(Client(), app, code, verifier)
        return challenge

    monkeypatch.setattr(StapelOAuth2Validator, "get_code_challenge", first_exchange_lands_here)
    second = exchange(Client(), app, code, pkce_pair()[0])
    assert first["response"].status_code == 200
    assert second.status_code == 400
    connection = _only_connection()
    assert (connection.status, connection.end_reason) == ("ended", "token_replay")
    _assert_dead(first["response"].json(), app, settings)


@pytest.mark.parametrize("lookup", ["validate_code", "get_code_challenge", "get_code_challenge_method", "confirm_redirect_uri"])
def test_a_grant_deleted_after_the_code_checks_is_invalid_grant_not_500(server, browser, app, monkeypatch, settings, lookup):
    """The first exchange completes (grant deleted) after the second passed
    the code check: the grant lookups that follow answer invalid_grant, and
    the refusal ends the redemption."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    code, verifier = obtain_code(browser, app)
    original = getattr(StapelOAuth2Validator, lookup)
    first = {}

    def first_exchange_lands_after(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        if not first:
            first["response"] = None
            first["response"] = exchange(Client(), app, code, verifier)
        return result

    monkeypatch.setattr(StapelOAuth2Validator, lookup, first_exchange_lands_after)
    second = exchange(Client(), app, code, verifier)
    assert first["response"].status_code == 200
    assert second.status_code == 400 and _error(second) == "invalid_grant"
    connection = _only_connection()
    assert (connection.status, connection.end_reason) == ("ended", "token_replay")
    _assert_dead(first["response"].json(), app, settings)


def test_a_refused_client_presenting_a_redeemed_code_ends_nothing(server, browser, app):
    """``invalid_client`` never reaches the code, concurrent or not."""
    code, verifier = obtain_code(browser, app)
    assert exchange(Client(), app, code, verifier).status_code == 200
    stranger = Client().post(
        "/token/",
        {"grant_type": "authorization_code", "code": code, "redirect_uri": APP_REDIRECT,
         "client_id": "no-such-client", "code_verifier": verifier},
    )
    assert stranger.status_code == 401 and _error(stranger) == "invalid_client"
    assert _only_connection().status == "active"


OTHER_PUBLIC_REDIRECT = "https://other.example.net/cb"
VICTIM_SECRET = "confidential-client-secret-0123456789"


def _present_spent_code(code, client_id, *, redirect_uri=APP_REDIRECT, **extra):
    """The spent *code* presented again by *client_id*, with a verifier
    that is not the code's."""
    return Client().post(
        "/token/",
        {"grant_type": "authorization_code", "code": code, "client_id": client_id,
         "redirect_uri": redirect_uri, "code_verifier": pkce_pair()[0]},
        **extra,
    )


def test_a_spent_code_presented_by_another_client_ends_nothing(server, browser, app, settings):
    """Only the application that redeemed the code ends its connection by
    presenting it again: another client holding the leaked code is refused
    and the connection stays."""
    other = make_application(client_id="other-public-client", redirect_uris=(OTHER_PUBLIC_REDIRECT,))
    code, verifier = obtain_code(browser, app)
    tokens = exchange(Client(), app, code, verifier).json()
    stranger = _present_spent_code(code, other.client_id, redirect_uri=OTHER_PUBLIC_REDIRECT)
    assert stranger.status_code == 400 and _error(stranger) == "invalid_grant"
    assert _only_connection().status == "active"
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 200
    own = _present_spent_code(code, app.client_id)
    assert own.status_code == 400
    assert _only_connection().end_reason == "token_replay", "inversion: the redeeming client does end it"


def test_a_confidential_clients_spent_code_ends_only_with_its_secret(server, browser):
    """A confidential application's code ends its connection only when the
    presenting request authenticated as that application."""
    victim = make_application(client_id="confidential-client", confidential=True, secret=VICTIM_SECRET)
    public_twin = make_application(client_id="public-twin", redirect_uris=(APP_REDIRECT,))
    code, verifier = obtain_code(browser, victim)
    first = Client().post(
        "/token/",
        {"grant_type": "authorization_code", "code": code, "redirect_uri": APP_REDIRECT, "code_verifier": verifier},
        HTTP_AUTHORIZATION=basic(victim.client_id, VICTIM_SECRET),
    )
    assert first.status_code == 200, first.content
    wrong_secret = _present_spent_code(code, victim.client_id, HTTP_AUTHORIZATION=basic(victim.client_id, "wrong"))
    assert wrong_secret.status_code == 401 and _error(wrong_secret) == "invalid_client"
    no_secret = _present_spent_code(code, victim.client_id)
    assert no_secret.status_code == 401 and _error(no_secret) == "invalid_client"
    assert _present_spent_code(code, public_twin.client_id).status_code == 400
    assert _only_connection().status == "active"
    authenticated = _present_spent_code(code, victim.client_id, HTTP_AUTHORIZATION=basic(victim.client_id, VICTIM_SECRET))
    assert authenticated.status_code == 400
    assert _only_connection().end_reason == "token_replay"


def test_a_refresh_grant_carrying_a_spent_code_ends_nothing(server, browser, app):
    """Only a code exchange presents a code: ``code=`` on a refused refresh
    request is not a replay."""
    code, verifier = obtain_code(browser, app)
    assert exchange(Client(), app, code, verifier).status_code == 200
    refused = Client().post(
        "/token/", {"grant_type": "refresh_token", "refresh_token": "not-a-token", "code": code, "client_id": app.client_id}
    )
    assert refused.status_code == 400 and _error(refused) == "invalid_grant"
    assert _only_connection().status == "active"


def test_a_replay_after_the_record_lifetime_ends_nothing(server, browser, app, clock):
    """The redemption record lives the code lifetime (60 s) from the
    exchange; a presentation after it is a plain refusal."""
    code, verifier = obtain_code(browser, app)
    assert exchange(Client(), app, code, verifier).status_code == 200
    clock.advance(timedelta(seconds=61))
    assert exchange(Client(), app, code, verifier).status_code == 400
    assert _only_connection().status == "active"
    second, second_verifier = obtain_code(browser, app)
    assert exchange(Client(), app, second, second_verifier).status_code == 200
    clock.advance(timedelta(seconds=59))
    assert exchange(Client(), app, second, second_verifier).status_code == 400
    assert _connections().get(status="ended").end_reason == "token_replay", "inversion: inside the lifetime it ends"


@pytest.mark.parametrize("refusal", ["wrong_redirect", "no_verifier"])
def test_a_presentation_refused_as_invalid_request_after_the_redemption_is_a_replay(
    server, browser, app, monkeypatch, settings, refusal
):
    """The first exchange commits its tokens and has not deleted the grant
    yet when a second presentation of the code, already past the code
    checks, is refused by the redirect or PKCE check (``invalid_request``):
    a refusal of a redeemed code by the client that redeemed it is a replay,
    whatever error it carries."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    code, verifier = obtain_code(browser, app)
    original_challenge = StapelOAuth2Validator.get_code_challenge
    original_invalidate = StapelOAuth2Validator.invalidate_authorization_code
    first = {}

    def grant_kept_while_the_first_answers(self, *args, **kwargs):
        if first.get("running"):
            return None
        return original_invalidate(self, *args, **kwargs)

    def first_exchange_lands_here(self, *args, **kwargs):
        challenge = original_challenge(self, *args, **kwargs)
        if not first:
            first["running"] = True
            first["response"] = exchange(Client(), app, code, verifier)
            first["running"] = False
        return challenge

    monkeypatch.setattr(StapelOAuth2Validator, "get_code_challenge", first_exchange_lands_here)
    monkeypatch.setattr(StapelOAuth2Validator, "invalidate_authorization_code", grant_kept_while_the_first_answers)
    data = {"grant_type": "authorization_code", "code": code, "client_id": app.client_id,
            "redirect_uri": APP_REDIRECT, "code_verifier": verifier}
    if refusal == "wrong_redirect":
        data["redirect_uri"] = "https://elsewhere.example.org/cb"
    else:
        del data["code_verifier"]
    second = Client().post("/token/", data)
    assert first["response"].status_code == 200
    assert second.status_code == 400 and _error(second) == "invalid_request", second.content
    connection = _only_connection()
    assert (connection.status, connection.end_reason) == ("ended", "token_replay")
    _assert_dead(first["response"].json(), app, settings)


def test_a_refused_code_never_redeemed_ends_nothing(server, browser, app):
    """The catch-all acts on a redeemed code only: a wrong verifier for a
    fresh code is a plain refusal and the code still redeems."""
    code, verifier = obtain_code(browser, app)
    assert exchange(Client(), app, code, pkce_pair()[0]).status_code == 400
    assert _only_connection().status == "pending"
    assert exchange(Client(), app, code, verifier).status_code == 200
    assert _only_connection().status == "active"


def test_revocation_endpoint_ends_the_connection(server, browser, app, settings, django_capture_on_commit_callbacks):
    tokens = _connect(browser, app)
    minted = _mint(tokens)
    with django_capture_on_commit_callbacks(execute=True):
        response = Client().post(
            "/revoke_token/",
            {"token": tokens["refresh_token"], "token_type_hint": "refresh_token", "client_id": app.client_id},
        )
    assert response.status_code == 200
    assert _only_connection().end_reason == "client_revoked"
    _assert_dead(tokens, app, settings, minted)


def test_revoking_an_access_token_ends_the_connection(server, browser, app, settings):
    tokens = _connect(browser, app)
    Client().post("/revoke_token/", {"token": tokens["access_token"], "client_id": app.client_id})
    assert _only_connection().end_reason == "client_revoked"
    _assert_dead(tokens, app, settings)


def test_revoking_another_clients_token_changes_nothing(server, browser, app):
    other = make_application(client_id="other-public-client")
    tokens = _connect(browser, app)
    Client().post("/revoke_token/", {"token": tokens["refresh_token"], "client_id": other.client_id})
    assert _only_connection().status == "active"


def test_ended_connection_asks_for_fresh_login_again(server, browser, app, user):
    """The fresh-sign-in exemption is a live connection, nothing else."""
    from stapel_auth.models import UserSession
    from stapel_auth.oauth_server.connections import end_connection

    _connect(browser, app)
    then = timezone.now() - timedelta(days=2)
    UserSession.objects.filter(user=user).update(authenticated_at=then, created_at=then)
    _, challenge = pkce_pair()
    assert browser.get("/authorize/", authorize_params(app, challenge=challenge)).status_code == 200
    end_connection(_connections().get(status="active"), "user_revoked")
    response = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    assert response.status_code == 302 and response["Location"].startswith("/signin/")


def _writes_ended(node) -> bool:
    """An assignment ``<x>.status = ENDED | "ended"`` or a call carrying
    ``status=ENDED | "ended"`` as a keyword (``update``, ``create``)."""

    def is_ended(value):
        text = ast.unparse(value)
        return text in ("ENDED", "'ended'", '"ended"') or text.endswith(".ENDED")

    if isinstance(node, ast.Assign):
        return any(isinstance(t, ast.Attribute) and t.attr == "status" for t in node.targets) and is_ended(node.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
        "update",
        "create",
        "update_or_create",
        "get_or_create",
        "bulk_update",
    ):
        return any(kw.arg == "status" and is_ended(kw.value) for kw in node.keywords)
    return False


def test_the_only_writer_of_ended(server):
    """No code but ``end_connection`` writes the ended status, and stapel-core's
    ``create_delegated_token`` has exactly one caller outside core."""
    root = Path(__file__).resolve().parent.parent
    writers, minters, scanned = [], [], set()
    for path in root.rglob("*.py"):
        if {"tests", "migrations", ".venv", "build"} & set(path.parts):
            continue
        scanned.add(path.relative_to(root).as_posix())
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.FunctionDef):
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Attribute) and inner.attr == "create_delegated_token":
                        minters.append(f"{path.name}:{node.name}")
                    if _writes_ended(inner):
                        writers.append(f"{path.name}:{node.name}")
    assert {"oauth_server/connections.py", "oauth_server/activity.py", "oauth_server/api.py"} <= scanned
    assert sorted(set(writers)) == ["connections.py:end_connection"], writers
    assert minters == ["views.py:_mint_delegated"], minters


def test_the_roster_sees_a_writer():
    """The roster is not vacuous: each shape it looks for is found."""
    for source in ("row.status = ENDED", "Connection.objects.update(status='ended')", "x.status = Connection.ENDED"):
        assert any(_writes_ended(node) for node in ast.walk(ast.parse(source))), source


# ---------------------------------------------------------------- exchange


def test_exchange_answer(server, browser, app, user, settings):
    tokens = _connect(browser, app)
    response = _exchange(tokens["access_token"])
    assert response.status_code == 200, response.content
    assert "no-store" in response["Cache-Control"]
    body = response.json()
    assert set(body) == {"access_token", "issued_token_type", "token_type", "expires_in", "scope", "sub", "connection_id"}
    assert body["issued_token_type"] == "urn:ietf:params:oauth:token-type:jwt"
    assert body["token_type"] == "Bearer"
    assert 0 < body["expires_in"] <= 300
    assert body["scope"] == DELEGATED_SCOPE
    assert body["sub"] == str(user.pk)
    connection = _only_connection()
    assert body["connection_id"] == str(connection.pk)
    from stapel_core.django.jwt.provider import jwt_provider

    claims = jwt_provider.validate_delegated_token(body["access_token"])
    assert claims["sid"] == str(connection.pk) and claims["act"] == {"sub": app.client_id}
    assert connection.mints.count() == 1 and connection.mints.get().resource_server == RESOURCE_SERVER_ID
    assert resource_service_status(body["access_token"], settings) == 200


def test_delegated_token_refused_by_validate_token(server, browser, app, client):
    """The authorization server never accepts what it mints."""
    from stapel_core.django.jwt.provider import jwt_provider

    minted = _mint(_connect(browser, app))
    assert jwt_provider.validate_token(minted) is None
    from stapel_auth.oauth_server.checks import posture_errors

    assert not [error for error in posture_errors() if error.id == "stapel_auth.E028"]


def test_auth_service_accepting_delegated_tokens_is_refused(server, settings):
    from stapel_auth.oauth_server.checks import mount_refusal

    settings.STAPEL_DELEGATION = {"ACCEPT": True, "SCOPES": {DELEGATED_SCOPE: {"paths": [PROBE_PATH]}}}
    assert any("stapel_auth.E028" in line for line in mount_refusal())


@pytest.mark.parametrize(
    "client_id, secret",
    [
        ("test-public-client", "anything"),
        ("https://clients.example.com/app.json", "anything"),
        ("unlisted-confidential", "unlisted-secret-0123456789"),
        (RESOURCE_SERVER_ID, "wrong-secret"),
        ("no-such-client", "anything"),
    ],
)
def test_exchange_client_auth(server, browser, app, client_id, secret):
    make_application(client_id="unlisted-confidential", confidential=True, secret="unlisted-secret-0123456789", redirect_uris=())
    make_application(client_id="https://clients.example.com/app.json", registration_source="cimd")
    tokens = _connect(browser, app)
    response = _exchange(tokens["access_token"], client_id=client_id, secret=secret)
    assert response.status_code == 401 and _error(response) == "invalid_client"
    assert response["WWW-Authenticate"].startswith("Basic")


def test_exchange_spends_one_hash_on_every_refusal(server, browser, app, monkeypatch):
    from stapel_auth.oauth_server import views

    calls = []
    real = views._check_secret
    monkeypatch.setattr(views, "_check_secret", lambda provided, stored: calls.append(1) or real(provided, stored))
    tokens = _connect(browser, app)
    for client_id, secret in ((RESOURCE_SERVER_ID, "wrong"), ("no-such-client", "x"), (app.client_id, "x")):
        calls.clear()
        assert _exchange(tokens["access_token"], client_id=client_id, secret=secret).status_code == 401
        assert calls == [1]


def test_exchange_requires_aud(server, browser, app):
    """A token bound to another configured resource, and one bound to none,
    cannot be exchanged by this resource server."""
    from oauth2_provider.models import get_access_token_model

    other = _connect(browser, app, resource=SECOND_RESOURCE)
    assert _error(_exchange(other["access_token"])) == "invalid_grant"
    assert _exchange(other["access_token"], client_id=OTHER_RS, secret=OTHER_RS_SECRET).status_code == 200
    mine = _connect(browser, app)
    get_access_token_model().objects.filter(token_checksum=support.checksum(mine["access_token"])).update(resource=[])
    assert _error(_exchange(mine["access_token"])) == "invalid_grant"


def test_exchange_user_only_from_token(server, browser, app, user):
    from django.contrib.auth import get_user_model

    other = get_user_model().objects.create_user(username="other-user", email="other@example.com", password="x" * 16)
    tokens = _connect(browser, app)
    response = _exchange(tokens["access_token"], user_id=str(other.pk), sub=str(other.pk), requested_subject=str(other.pk))
    assert response.status_code == 200
    assert response.json()["sub"] == str(user.pk)


def test_exchange_lifetime_clamped(server, browser, app, clock):
    tokens = _connect(browser, app)
    connection = _only_connection()
    clock.advance(connection.absolute_expires_at - timezone.now() - timedelta(seconds=10))
    _connections().update(last_used_at=timezone.now())
    from oauth2_provider.models import get_access_token_model

    get_access_token_model().objects.update(expires=timezone.now() + timedelta(hours=1))
    response = _exchange(tokens["access_token"])
    assert response.status_code == 200, response.content
    assert response.json()["expires_in"] <= 10


@pytest.mark.parametrize(
    "change",
    [
        {"grant_type": "authorization_code"},
        {"grant_type": None},
        {"subject_token_type": "urn:ietf:params:oauth:token-type:refresh_token"},
        {"subject_token_type": None},
        {"subject_token": None},
        {"requested_token_type": "urn:ietf:params:oauth:token-type:access_token"},
        {"actor_token": "x"},
        {"actor_token_type": "urn:ietf:params:oauth:token-type:jwt"},
        {"audience": "files"},
        {"resource": RESOURCE},
        {"scope": ""},
        {"scope": "read\x00"},
    ],
)
def test_exchange_parameter_matrix(server, browser, app, change):
    tokens = _connect(browser, app)
    response = _exchange(tokens["access_token"], **change)
    assert response.status_code == 400, (change, response.content)
    expected = "unsupported_grant_type" if "grant_type" in change else "invalid_request"
    assert _error(response) == expected


def test_exchange_repeated_parameter_is_invalid(server, browser, app):
    tokens = _connect(browser, app)
    body = (
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
        f"&subject_token={tokens['access_token']}&subject_token={tokens['access_token']}"
        "&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
    )
    response = Client().post(
        "/token_exchange/",
        body,
        content_type="application/x-www-form-urlencoded",
        HTTP_AUTHORIZATION=basic(RESOURCE_SERVER_ID, RS_SECRET),
    )
    assert _error(response) == "invalid_request"


def test_exchange_explicit_jwt_type_is_accepted(server, browser, app):
    tokens = _connect(browser, app)
    response = _exchange(tokens["access_token"], requested_token_type="urn:ietf:params:oauth:token-type:jwt")
    assert response.status_code == 200


@pytest.mark.parametrize(
    "subject",
    ["", "no-such-token", "x" * 600, "nul\x00token"],
)
def test_exchange_unknown_subject(server, browser, app, subject):
    _connect(browser, app)
    response = _exchange(subject or None)
    assert response.status_code == 400


def test_exchange_refuses_refresh_expired_and_revoked_subjects(server, browser, app):
    from oauth2_provider.models import get_access_token_model

    tokens = _connect(browser, app)
    assert _error(_exchange(tokens["refresh_token"])) == "invalid_grant"
    second = _connect(browser, app)
    get_access_token_model().objects.filter(token_checksum=support.checksum(second["access_token"])).update(
        expires=timezone.now() - timedelta(seconds=1)
    )
    assert _error(_exchange(second["access_token"])) == "invalid_grant"
    third = _connect(browser, app)
    Client().post("/revoke_token/", {"token": third["access_token"], "client_id": app.client_id})
    assert _error(_exchange(third["access_token"])) == "invalid_grant"


def test_exchange_scope_narrowing(server, browser, app):
    _, challenge = pkce_pair()
    verifier, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge, scope="read offline_access")
    page = browser.get("/authorize/", params)
    location = support.answered_location(answer(browser, page))
    code = support.query(location)["code"]
    tokens = exchange(Client(), app, code, verifier).json()
    assert _exchange(tokens["access_token"]).json()["scope"] == DELEGATED_SCOPE  # offline_access dropped
    assert _exchange(tokens["access_token"], scope="read").json()["scope"] == DELEGATED_SCOPE
    assert _error(_exchange(tokens["access_token"], scope="offline_access")) == "invalid_grant"  # nothing maps
    assert _error(_exchange(tokens["access_token"], scope="write")) == "invalid_scope"  # widening
    assert _error(_exchange(tokens["access_token"], scope="read write")) == "invalid_scope"


def test_exchange_carries_several_scopes(server, browser, app, settings):
    config = {
        **EXCHANGE_CONFIG,
        "SCOPES": {"read": "Read your data", "ask": "Ask questions"},
        "DELEGATION_SCOPES": {"read": DELEGATED_SCOPE, "ask": "assistant.ask"},
    }
    _configure(settings, config)
    verifier, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge, scope="read ask"))
    code = support.query(support.answered_location(answer(browser, page)))["code"]
    tokens = exchange(Client(), app, code, verifier).json()
    assert _exchange(tokens["access_token"]).json()["scope"] == f"assistant.ask {DELEGATED_SCOPE}"
    assert _only_connection().scopes == ["read", "ask"] or set(_only_connection().scopes) == {"read", "ask"}


def test_exchange_off_is_404(server, browser, app, settings):
    _configure(settings, {**EXCHANGE_CONFIG, "DELEGATION_SCOPES": {}})
    tokens = _connect(browser, app)
    assert _exchange(tokens["access_token"]).status_code == 404


def test_exchange_not_advertised(server):
    document = Client().get("/.well-known/oauth-authorization-server").json()
    assert not any("exchange" in json.dumps(value) for value in document.values())


def test_exchange_get_is_405(server):
    assert Client().get("/token_exchange/").status_code == 405


def test_exchange_mint_cap(server, browser, app, monkeypatch):
    from stapel_auth.oauth_server import views

    monkeypatch.setattr(views, "MINTS_PER_CONNECTION", 2)
    tokens = _connect(browser, app)
    assert _exchange(tokens["access_token"]).status_code == 200
    assert _exchange(tokens["access_token"]).status_code == 200
    response = _exchange(tokens["access_token"])
    assert response.status_code == 429 and response["Retry-After"]


def test_mint_rows_are_purged(server, browser, app):
    from stapel_auth.oauth_server.connections import MINT_RETENTION
    from stapel_auth.oauth_server.models import DelegatedMint

    tokens = _connect(browser, app)
    _mint(tokens)
    DelegatedMint.objects.update(expires_at=timezone.now() - MINT_RETENTION - timedelta(minutes=1))
    _mint(tokens)
    assert DelegatedMint.objects.count() == 1


def test_hostile_exchange_bodies_are_400_not_500(server, browser, app):
    _connect(browser, app)
    for body in (
        b"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=%ED%A0%80"
        b"&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token",
        b"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=%00"
        b"&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&scope=%00",
        b"grant_type=" + b"A" * (1024 * 1024),
    ):
        response = Client().post(
            "/token_exchange/",
            body,
            content_type="application/x-www-form-urlencoded",
            HTTP_AUTHORIZATION=basic(RESOURCE_SERVER_ID, RS_SECRET),
        )
        assert response.status_code == 400, (body[:80], response.status_code)


def test_introspection_carries_the_connection(server, browser, app):
    tokens = _connect(browser, app)
    assert _introspect(tokens["access_token"])["connection_id"] == str(_only_connection().pk)


# ---------------------------------------------------------------- settings


def test_new_settings_defaults_and_bounds():
    from stapel_auth.oauth_server.config import CONFIG_DEFAULTS, lifetime_problems, type_problems

    assert CONFIG_DEFAULTS["CONNECTION_ABSOLUTE_SECONDS"] == 90 * 86400
    assert CONFIG_DEFAULTS["CONNECTION_MAX_PER_USER"] == 20
    assert CONFIG_DEFAULTS["DELEGATION_SCOPES"] == {}
    assert CONFIG_DEFAULTS["DELEGATION_LIFETIME_SECONDS"] == 300
    for key, bad in (
        ("CONNECTION_ABSOLUTE_SECONDS", 3600),
        ("CONNECTION_ABSOLUTE_SECONDS", 367 * 86400),
        ("CONNECTION_MAX_PER_USER", 0),
        ("CONNECTION_MAX_PER_USER", 101),
        ("DELEGATION_LIFETIME_SECONDS", 29),
        ("DELEGATION_LIFETIME_SECONDS", 301),
    ):
        assert any(key in problem for problem in lifetime_problems({**CONFIG, key: bad})), (key, bad)
    for key, bad in (
        ("CONNECTION_ABSOLUTE_SECONDS", True),
        ("CONNECTION_MAX_PER_USER", "20"),
        ("DELEGATION_SCOPES", {"read": 1}),
        ("DELEGATION_LIFETIME_SECONDS", 300.0),
    ):
        assert any(key in problem for problem in type_problems({key: bad})), key


@pytest.mark.parametrize(
    "change, check",
    [
        ({"DELEGATION_SCOPES": {"write": DELEGATED_SCOPE}}, "stapel_auth.E026"),
        ({"DELEGATION_SCOPES": {"read": "two scopes"}}, "stapel_auth.E026"),
        ({"DELEGATION_SCOPES": {"read": DELEGATED_SCOPE}, "RESOURCE_SERVERS": {}}, "stapel_auth.E026"),
        ({"REFRESH_TOKEN_IDLE_SECONDS": 60 * 86400, "CONNECTION_ABSOLUTE_SECONDS": 30 * 86400}, "stapel_auth.E027"),
        ({"CONNECTION_MAX_PER_USER": 0}, "stapel_auth.E017"),
    ],
)
def test_new_checks(settings, change, check):
    from stapel_auth.oauth_server.checks import mount_refusal

    _configure(settings, {**EXCHANGE_CONFIG, **change})
    assert any(f"[{check}]" in line for line in mount_refusal()), mount_refusal()


def test_exchange_config_is_clean(server):
    from stapel_auth.oauth_server.checks import mount_refusal

    assert mount_refusal() == []


# ---------------------------------------------------------------- several scopes


def test_default_scopes_all_with_a_writing_scope_is_refused(settings):
    """``DEFAULT_SCOPES: None`` grants every configured scope to a client
    that asks for none; with a scope outside READ_ONLY_SCOPES configured
    that is a silent grant of more than reading (E029)."""
    from stapel_auth.oauth_server.checks import mount_refusal

    config = {**EXCHANGE_CONFIG, "SCOPES": {"read": "Read", "ask": "Ask"}, "READ_ONLY_SCOPES": ["read"], "DEFAULT_SCOPES": None}
    _configure(settings, config)
    assert any("[stapel_auth.E029]" in line for line in mount_refusal()), mount_refusal()
    _configure(settings, {**config, "DEFAULT_SCOPES": ["read"]})
    assert not any("[stapel_auth.E029]" in line for line in mount_refusal())
    _configure(settings, {**config, "READ_ONLY_SCOPES": ["read", "ask"]})
    assert not any("[stapel_auth.E029]" in line for line in mount_refusal())


TWO_SCOPES = {
    **EXCHANGE_CONFIG,
    "SCOPES": {"read": "Read your data", "ask": "Ask questions"},
    "READ_ONLY_SCOPES": ["read"],
    "DEFAULT_SCOPES": ["read"],
    "DELEGATION_SCOPES": {"read": DELEGATED_SCOPE, "ask": "assistant.ask"},
}


def _two_scope_tokens(browser, app, scope="read ask"):
    verifier, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge, scope=scope))
    code = support.query(support.answered_location(answer(browser, page)))["code"]
    return page, exchange(Client(), app, code, verifier).json()


def test_two_scopes_are_granted_mapped_and_narrowed(server, browser, app, settings):
    from stapel_core.django.jwt.provider import jwt_provider

    _configure(settings, TWO_SCOPES)
    page, tokens = _two_scope_tokens(browser, app)
    assert set(_only_connection().scopes) == {"read", "ask"}
    whole = _exchange(tokens["access_token"]).json()
    assert whole["scope"] == f"assistant.ask {DELEGATED_SCOPE}"
    claims = jwt_provider.validate_delegated_token(whole["access_token"])
    assert set(claims["scope"].split() if isinstance(claims["scope"], str) else claims["scope"]) == {
        "assistant.ask",
        DELEGATED_SCOPE,
    }
    assert _exchange(tokens["access_token"], scope="read").json()["scope"] == DELEGATED_SCOPE
    assert _exchange(tokens["access_token"], scope="ask").json()["scope"] == "assistant.ask"


def test_read_only_only_when_every_granted_scope_is_read_only(server, browser, app, settings):
    from stapel_auth.oauth_server.consent import TEXTS

    _configure(settings, TWO_SCOPES)
    both, _ = _two_scope_tokens(browser, app, "read ask")
    only_read, _ = _two_scope_tokens(browser, app, "read")
    marker = TEXTS["grant.read_only"] if "grant.read_only" in TEXTS else None
    assert marker, sorted(TEXTS)
    assert marker not in both.content.decode()
    assert marker in only_read.content.decode()


# ---------------------------------------------------------------- sweep budget


def _due_connections(user, n, *, status="pending"):
    """*n* connections the sweep must end: pending past the code lifetime,
    or active past their absolute end."""
    from stapel_auth.oauth_server.models import Connection

    long_ago = timezone.now() - timedelta(days=2)
    Connection.objects.bulk_create(
        [
            Connection(
                user=user,
                client_id="sweep-client",
                redirect_uri="https://client.example.com/cb",
                status=status,
                consented_at=long_ago,
                activated_at=long_ago if status == "active" else None,
                last_used_at=timezone.now() if status == "active" else None,
                absolute_expires_at=long_ago + timedelta(hours=1),
            )
            for _ in range(n)
        ]
    )


def test_one_consent_page_ends_only_a_few_connections(server, user):
    """The sweep a consent page runs ends at most SWEEP_ENDS_PER_REQUEST
    connections (pending and active ones share it): a backlog never lands
    on one user's request."""
    from stapel_auth.oauth_server import connections
    from stapel_auth.oauth_server.models import Connection

    assert 1 <= connections.SWEEP_ENDS_PER_REQUEST <= 5
    _due_connections(user, 8)
    _due_connections(user, 8, status="active")
    connections.sweep()
    assert Connection.objects.filter(status="ended").count() == connections.SWEEP_ENDS_PER_REQUEST


def test_the_sweep_command_drains_the_backlog(server, user, monkeypatch):
    from django.core.management import call_command

    from stapel_auth.oauth_server import connections
    from stapel_auth.oauth_server.models import Connection

    monkeypatch.setattr(connections, "SWEEP_LIMIT", 3)
    _due_connections(user, 7)
    _due_connections(user, 7, status="active")
    call_command("oauth_server_sweep")
    assert set(Connection.objects.values_list("status", flat=True)) == {"ended"}
    assert sorted(set(Connection.objects.values_list("end_reason", flat=True))) == ["absolute_expired", "not_redeemed"]
    Connection.objects.update(ended_at=timezone.now() - timedelta(days=400))
    call_command("oauth_server_sweep")
    assert not Connection.objects.exists()


def test_the_sweep_command_refuses_with_the_server_off(settings):
    from django.core.management import CommandError, call_command

    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
    with pytest.raises(CommandError):
        call_command("oauth_server_sweep")
