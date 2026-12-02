"""Authorization server: HTTP-level tests against the mounted URLconf.

Threat-control tests from the design's §5 (redirect, PKCE, resource, iss,
refresh replay, stolen database) plus the authorize view's two changes and
the hook points later slices fill.
"""
from __future__ import annotations

import hashlib
import json
import random

import pytest

pytest.importorskip("oauth2_provider")

from django.db import connection  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    APP_REDIRECT,
    FOREIGN_RESOURCE,
    ISSUER,
    RESOURCE,
    SECOND_RESOURCE,
    approve,
    authorize_params,
    exchange,
    full_flow,
    make_application,
    obtain_code,
    pkce_pair,
    query,
    refresh,
)

# Fixtures shared with the other authorization server tests.
oauth_server = support.oauth_server
signed_in = support.signed_in
user = support.user

pytestmark = pytest.mark.django_db


def _grant_model():
    from oauth2_provider.models import get_grant_model

    return get_grant_model()


def body(response) -> dict:
    """The JSON error body. DOT answers an error raised while the token is
    saved (``invalid_target``) with JSON under ``text/html``, so the body is
    read as JSON whatever the content type."""
    return json.loads(response.content)


def _refused_without_redirect(response, bad_uri):
    """A bad redirect_uri is a fatal client error: an error page, never a redirect."""
    assert response.status_code == 400, (response.status_code, response.content[:300])
    assert "Location" not in response
    assert bad_uri.encode() not in response.get("Location", "").encode()


# --------------------------------------------------------------- redirect


def test_redirect_exact(oauth_server, signed_in):
    app = make_application()
    loopback = make_application(
        client_id="loopback-client",
        redirect_uris=("http://127.0.0.1/callback", "http://localhost/callback"),
    )
    _, challenge = pkce_pair()

    refused = [
        APP_REDIRECT + "?extra=1",
        "https://app.example.org/other",
        "https://evil.example/callback",
        "https://app.example.org.evil.example/callback",
        "https://evil.example@app.example.org/callback",
        "https://app.example.org@evil.example/callback",
    ]
    for bad in refused:
        response = signed_in.get("/authorize/", authorize_params(app, redirect_uri=bad, challenge=challenge))
        _refused_without_redirect(response, bad)

    for bad in (
        "http://localhost.evil.example/callback",
        "http://127.0.0.1.evil.example/callback",
        "http://evil@127.0.0.1/callback",
        "http://127.0.0.1/other",
    ):
        response = signed_in.get("/authorize/", authorize_params(loopback, redirect_uri=bad, challenge=challenge))
        _refused_without_redirect(response, bad)

    port = random.randint(20000, 60000)
    for good in (f"http://127.0.0.1:{port}/callback", f"http://localhost:{port}/callback"):
        response = signed_in.get("/authorize/", authorize_params(loopback, redirect_uri=good, challenge=challenge))
        assert response.status_code == 200, (good, response.content[:300])
        # The https client registered no loopback URI: the same URI is refused.
        response = signed_in.get("/authorize/", authorize_params(app, redirect_uri=good, challenge=challenge))
        _refused_without_redirect(response, good)

    # The exact registered URI works, and a full round trip lands on it.
    response = signed_in.get("/authorize/", authorize_params(app, challenge=challenge))
    assert response.status_code == 200


def test_http_redirect_only_on_loopback(oauth_server, signed_in):
    plain = make_application(client_id="plain-http-client", redirect_uris=("http://app.example.org/callback",))
    _, challenge = pkce_pair()
    response = signed_in.get(
        "/authorize/", authorize_params(plain, redirect_uri="http://app.example.org/callback", challenge=challenge)
    )
    _refused_without_redirect(response, "http://app.example.org/callback")


# --------------------------------------------------------------- PKCE


def test_pkce(oauth_server, signed_in, client):
    app = make_application()
    Grant = _grant_model()

    # No challenge: refused at the authorize step, no code.
    params = authorize_params(app)
    response = signed_in.get("/authorize/", params)
    assert response.status_code == 302
    assert query(response["Location"])["error"] == "invalid_request"
    assert "code" not in query(response["Location"])
    response = approve(signed_in, params)
    assert "code" not in query(response["Location"])
    assert query(response["Location"])["error"] == "invalid_request"

    # plain: refused when the code would be written.
    verifier, _ = pkce_pair()
    params = authorize_params(app, challenge=verifier, method="plain")
    response = approve(signed_in, params)
    assert response.status_code == 302
    assert query(response["Location"])["error"] == "invalid_request"
    assert "code" not in query(response["Location"])
    # A challenge with no method means plain (RFC 7636 §4.3): refused too.
    response = approve(signed_in, authorize_params(app, challenge=verifier, method=None))
    assert "code" not in query(response["Location"])
    assert Grant.objects.count() == 0

    # Wrong verifier: invalid_grant at the token endpoint.
    code, right_verifier = obtain_code(signed_in, app)
    wrong, _ = pkce_pair()
    response = exchange(client, app, code, wrong)
    assert response.status_code == 400
    assert body(response)["error"] == "invalid_grant"

    metadata = client.get("/.well-known/oauth-authorization-server").json()
    assert metadata["code_challenge_methods_supported"] == ["S256"]


# --------------------------------------------------------------- resources


def test_resource_allowlist(oauth_server, signed_in, client):
    from oauth2_provider.models import get_refresh_token_model

    app = make_application()
    Grant = _grant_model()

    # At authorize: a foreign resource gets no code.
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge, resource=FOREIGN_RESOURCE)
    response = approve(signed_in, params)
    assert response.status_code == 302
    answer = query(response["Location"])
    assert answer["error"] == "invalid_target"
    assert "code" not in answer
    assert answer["state"] == "st-1"
    assert Grant.objects.count() == 0

    # A client that names none gets the default, written onto the grant.
    code, verifier = obtain_code(signed_in, app)
    assert Grant.objects.get().resource == [RESOURCE]
    # At token, after a grant without one (a row that predates the default):
    # the client's resource must not be bound.
    Grant.objects.update(resource=[])
    response = exchange(client, app, code, verifier, resource=FOREIGN_RESOURCE)
    assert response.status_code == 400, response.content
    assert body(response)["error"] == "invalid_target"

    # A configured resource is still bindable, and inherited by refresh.
    tokens = full_flow(signed_in, app, resource=SECOND_RESOURCE)
    RefreshToken = get_refresh_token_model()
    checksum = hashlib.sha256(tokens["refresh_token"].encode()).hexdigest()
    assert RefreshToken.objects.get(token_checksum=checksum).resource == [SECOND_RESOURCE]

    # At refresh: a refresh token with no resource (an older row) cannot
    # pick a foreign one.
    RefreshToken.objects.filter(token_checksum=checksum).update(resource=[])
    response = refresh(client, app, tokens["refresh_token"], resource=FOREIGN_RESOURCE)
    assert response.status_code == 400, response.content
    assert body(response)["error"] == "invalid_target"


def test_default_resource_reaches_the_token(oauth_server, signed_in, client):
    from oauth2_provider.models import get_access_token_model

    app = make_application()
    tokens = full_flow(signed_in, app)
    checksum = hashlib.sha256(tokens["access_token"].encode()).hexdigest()
    assert get_access_token_model().objects.get(token_checksum=checksum).resource == [RESOURCE]


# --------------------------------------------------------------- iss / metadata


def test_iss_in_response(oauth_server, signed_in, client):
    app = make_application()
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)

    response = approve(signed_in, params)
    answer = query(response["Location"])
    assert "code" in answer
    assert answer["iss"] == ISSUER
    assert answer["iss"].encode() == ISSUER.encode()

    # Error responses carry it too (the user said no).
    response = approve(signed_in, params, allow=False)
    answer = query(response["Location"])
    assert answer["error"] == "access_denied"
    assert answer["iss"] == ISSUER

    metadata = client.get("/.well-known/oauth-authorization-server").json()
    assert metadata["issuer"] == ISSUER
    assert metadata["authorization_response_iss_parameter_supported"] is True


def test_metadata_advertises_only_what_is_enabled(oauth_server, client):
    response = client.get("/.well-known/oauth-authorization-server", HTTP_HOST="evil.example")
    assert response.status_code == 200
    data = response.json()
    assert data["issuer"] == ISSUER
    assert data["authorization_endpoint"] == ISSUER + "/authorize/"
    assert data["token_endpoint"] == ISSUER + "/token/"
    assert data["revocation_endpoint"] == ISSUER + "/revoke_token/"
    assert data["introspection_endpoint"] == ISSUER + "/introspect/"
    assert "evil.example" not in response.content.decode()
    assert data["response_types_supported"] == ["code"]
    assert data["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert data["code_challenge_methods_supported"] == ["S256"]
    assert data["client_id_metadata_document_supported"] is True
    assert "none" in data["token_endpoint_auth_methods_supported"]
    assert "none" not in data["introspection_endpoint_auth_methods_supported"]
    assert "registration_endpoint" not in data
    assert "jwks_uri" not in data
    assert data["scopes_supported"] == ["read"]


# --------------------------------------------------------------- refresh


def test_refresh_reuse_revokes_family(oauth_server, signed_in, client):
    from oauth2_provider.models import get_access_token_model

    app = make_application()
    first = full_flow(signed_in, app)
    other_connection = full_flow(signed_in, app)

    rotated = refresh(client, app, first["refresh_token"])
    assert rotated.status_code == 200, rotated.content
    current = rotated.json()
    assert current["refresh_token"] != first["refresh_token"]

    replay = refresh(client, app, first["refresh_token"])
    assert replay.status_code == 400
    assert body(replay)["error"] == "invalid_grant"

    # The current pair of that family died with the replay.
    dead = refresh(client, app, current["refresh_token"])
    assert dead.status_code == 400
    assert body(dead)["error"] == "invalid_grant"
    checksum = hashlib.sha256(current["access_token"].encode()).hexdigest()
    assert not get_access_token_model().objects.filter(token_checksum=checksum).exists()

    # Another family of the same user is untouched.
    alive = refresh(client, app, other_connection["refresh_token"])
    assert alive.status_code == 200, alive.content


# --------------------------------------------------------------- storage


def test_tokens_not_in_plaintext(oauth_server, signed_in, client):
    app = make_application()
    first = full_flow(signed_in, app)
    second = refresh(client, app, first["refresh_token"]).json()
    issued = [first["access_token"], first["refresh_token"], second["access_token"], second["refresh_token"]]
    assert all(issued)

    tables = ["oauth2_provider_accesstoken", "oauth2_provider_refreshtoken", "oauth2_provider_grant", "oauth2_provider_idtoken"]
    rows_seen = 0
    with connection.cursor() as cursor:
        for table in tables:
            cursor.execute(f"SELECT * FROM {table}")  # noqa: S608 - fixed table names
            for row in cursor.fetchall():
                rows_seen += 1
                for cell in row:
                    text = str(cell)
                    for token in issued:
                        assert token not in text, f"{table} stores an issued token in plaintext"
    # The tables were not empty: the live access token, both refresh tokens
    # (the first one revoked by the rotation) and nothing else.
    assert rows_seen == 3
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT COUNT(*) FROM oauth2_provider_accesstoken WHERE token_checksum = %s",
            [hashlib.sha256(second["access_token"].encode()).hexdigest()],
        )
        assert cursor.fetchone()[0] == 1


# --------------------------------------------------------------- authorize view


def test_unauthenticated_authorize_redirects_to_login_url(oauth_server, client, settings):
    settings.LOGIN_URL = "/signin/"
    app = make_application()
    _, challenge = pkce_pair()
    response = client.get("/authorize/", authorize_params(app, challenge=challenge))
    assert response.status_code == 302
    location = response["Location"]
    assert location.startswith("/signin/?next=")
    assert query(location)["next"].startswith("/authorize/?")
    assert "code_challenge=" in query(location)["next"]


def test_client_cannot_skip_consent_with_approval_prompt(oauth_server, signed_in):
    app = make_application()
    full_flow(signed_in, app)  # the user now holds a live token for this client
    _, challenge = pkce_pair()
    params = {**authorize_params(app, challenge=challenge), "approval_prompt": "auto"}
    response = signed_in.get("/authorize/", params)
    assert response.status_code == 200, "consent must render, not redirect with a code"


# --------------------------------------------------------------- hook points


def test_hook_points_are_called(oauth_server, signed_in, client, monkeypatch):
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    calls = []

    def record_principal(self, principal, request, *, step):
        calls.append(("principal", step, principal.pk))
        return None

    def record_connection(self, refresh_token, request):
        calls.append(("connection", refresh_token.pk is not None))
        return True

    monkeypatch.setattr(StapelOAuth2Validator, "refuse_principal", record_principal)
    monkeypatch.setattr(StapelOAuth2Validator, "connection_alive", record_connection)

    app = make_application()
    tokens = full_flow(signed_in, app)
    assert refresh(client, app, tokens["refresh_token"]).status_code == 200
    user_pk = signed_in.session["_auth_user_id"]
    calls = [(c[0], c[1], str(c[2])) if c[0] == "principal" else c for c in calls]
    assert calls == [
        ("principal", "code", user_pk),
        ("principal", "refresh", user_pk),
        ("connection", True),
    ]


def refuse_everyone(principal):
    return "refused by test policy"


def test_principal_policy_refuses_at_token(oauth_server, signed_in, client, settings):
    app = make_application()
    code, verifier = obtain_code(signed_in, app)
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **settings.STAPEL_AUTH["OAUTH_SERVER"],
            "PRINCIPAL_POLICY": "stapel_auth.tests.test_oauth_server_flow.refuse_everyone",
        },
    }
    response = exchange(client, app, code, verifier)
    assert response.status_code == 400
    assert body(response)["error"] == "invalid_grant"


def test_connection_hook_refuses_refresh(oauth_server, signed_in, client, monkeypatch):
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    app = make_application()
    tokens = full_flow(signed_in, app)
    monkeypatch.setattr(StapelOAuth2Validator, "connection_alive", lambda self, rt, request: False)
    response = refresh(client, app, tokens["refresh_token"])
    assert response.status_code == 400
    assert body(response)["error"] == "invalid_grant"
