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
    location_of,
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
    RESOURCE_SERVER_ID,
    basic,
    checksum,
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
    assert bad_uri.encode() not in location_of(response, "").encode()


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
    assert query(location_of(response))["error"] == "invalid_request"
    assert "code" not in query(location_of(response))
    response = approve(signed_in, params)
    assert "code" not in query(location_of(response))
    assert query(location_of(response))["error"] == "invalid_request"

    # plain: refused when the code would be written.
    verifier, _ = pkce_pair()
    params = authorize_params(app, challenge=verifier, method="plain")
    response = approve(signed_in, params)
    assert response.status_code == 302
    assert query(location_of(response))["error"] == "invalid_request"
    assert "code" not in query(location_of(response))
    # A challenge with no method means plain (RFC 7636 §4.3): refused too.
    response = approve(signed_in, authorize_params(app, challenge=verifier, method=None))
    assert "code" not in query(location_of(response))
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
    answer = query(location_of(response))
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
    answer = query(location_of(response))
    assert "code" in answer
    assert answer["iss"] == ISSUER
    assert answer["iss"].encode() == ISSUER.encode()

    # Error responses carry it too (the user said no).
    response = approve(signed_in, params, allow=False)
    answer = query(location_of(response))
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


# --------------------------------------------------------------- code replay


def test_code_replay_revokes_what_the_code_minted(oauth_server, signed_in, client):
    """OAuth 2.1 §4.1.3: a second use of a code is refused and the tokens
    issued from its first use are revoked, rotated descendants included."""
    from oauth2_provider.models import get_access_token_model

    AccessToken = get_access_token_model()
    app = make_application()
    code, verifier = obtain_code(signed_in, app)
    first = exchange(client, app, code, verifier)
    assert first.status_code == 200, first.content
    tokens = first.json()
    rotated = refresh(client, app, tokens["refresh_token"])
    assert rotated.status_code == 200
    rotated = rotated.json()

    replay = exchange(client, app, code, verifier)
    assert replay.status_code == 400
    assert body(replay)["error"] == "invalid_grant"

    assert refresh(client, app, rotated["refresh_token"]).status_code == 400
    for access in (tokens["access_token"], rotated["access_token"]):
        assert not AccessToken.objects.filter(token_checksum=checksum(access)).exists()


def test_code_replay_by_another_client_revokes_nothing(oauth_server, signed_in, client):
    """The code leaked to another client: that client is refused, and the
    tokens of the first use stay. Only the application that redeemed the
    code ends them by presenting it again."""
    app = make_application()
    other = make_application(client_id="other-public-client")
    code, verifier = obtain_code(signed_in, app)
    tokens = exchange(client, app, code, verifier).json()
    assert exchange(client, other, code, verifier).status_code == 400
    assert refresh(client, app, tokens["refresh_token"]).status_code == 200


def test_redeemed_codes_are_kept_only_for_the_code_lifetime(oauth_server, signed_in, client):
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.oauth_server.models import RedeemedAuthorizationCode

    app = make_application()
    code, verifier = obtain_code(signed_in, app)
    exchange(client, app, code, verifier)
    (record,) = RedeemedAuthorizationCode.objects.all()
    assert record.code_checksum == checksum(code)
    assert code not in str(record.__dict__)
    lifetime = (record.expires - timezone.now()).total_seconds()
    assert 0 < lifetime <= 60

    # Past its lifetime a record is swept by the next redemption.
    RedeemedAuthorizationCode.objects.update(expires=timezone.now() - timedelta(seconds=1))
    full_flow(signed_in, app)
    assert list(RedeemedAuthorizationCode.objects.values_list("code_checksum", flat=True)) != [checksum(code)]
    assert RedeemedAuthorizationCode.objects.count() == 1


# --------------------------------------------------------------- storage


def test_tokens_not_in_plaintext(oauth_server, signed_in, client):
    app = make_application()
    first = full_flow(signed_in, app)
    second = refresh(client, app, first["refresh_token"]).json()
    issued = [first["access_token"], first["refresh_token"], second["access_token"], second["refresh_token"]]
    assert all(issued)

    # Authorization codes are NOT in this proof: DOT stores a pending code in
    # plaintext for its <= 60 s life (MODULE.md). Pinned below, so a DOT
    # release that hashes codes shows up here.
    tables = ["oauth2_provider_accesstoken", "oauth2_provider_refreshtoken", "oauth2_provider_idtoken"]
    rows_seen = {}
    with connection.cursor() as cursor:
        for table in tables:
            cursor.execute(f"SELECT * FROM {table}")  # noqa: S608 - fixed table names
            rows = cursor.fetchall()
            rows_seen[table] = len(rows)
            for row in rows:
                for cell in row:
                    text = str(cell)
                    for token in issued:
                        assert token not in text, f"{table} stores an issued token in plaintext"
    # The scanned tables were not empty: the live access token, both refresh
    # tokens (the first one revoked by the rotation).
    assert rows_seen == {
        "oauth2_provider_accesstoken": 1,
        "oauth2_provider_refreshtoken": 2,
        "oauth2_provider_idtoken": 0,
    }
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT COUNT(*) FROM oauth2_provider_accesstoken WHERE token_checksum = %s",
            [hashlib.sha256(second["access_token"].encode()).hexdigest()],
        )
        assert cursor.fetchone()[0] == 1

    # The documented limitation: a pending code is the plaintext row, and it
    # is gone once exchanged.
    code, verifier = obtain_code(signed_in, app)
    assert _grant_model().objects.filter(code=code).count() == 1
    assert exchange(client, app, code, verifier).status_code == 200
    assert _grant_model().objects.count() == 0


# --------------------------------------------------------------- authorize view


def test_unauthenticated_authorize_redirects_to_login_url(oauth_server, client, settings):
    settings.LOGIN_URL = "/signin/"
    app = make_application()
    _, challenge = pkce_pair()
    response = client.get("/authorize/", authorize_params(app, challenge=challenge))
    assert response.status_code == 302
    location = location_of(response)
    assert location.startswith("/signin/?next=")
    assert query(location)["next"].startswith("/authorize/?")
    assert "code_challenge=" in query(location)["next"]


def test_no_silent_approval(oauth_server, signed_in, client):
    """GET /authorize/ never answers with a code: consent is an explicit POST."""
    app = make_application()
    full_flow(signed_in, app)  # the user now holds a live token for this client
    _, challenge = pkce_pair()

    # A client asking for approval_prompt=auto.
    params = {**authorize_params(app, challenge=challenge), "approval_prompt": "auto"}
    response = signed_in.get("/authorize/", params)
    assert response.status_code == 200, "consent must render, not redirect with a code"

    # A row flagged skip_authorization (stock DOT: GET -> 302 with a code).
    trusted = make_application(client_id="skip-authorization-client", skip_authorization=True)
    params = authorize_params(trusted, challenge=challenge)
    response = signed_in.get("/authorize/", params)
    assert response.status_code == 200, (response.status_code, location_of(response, ""))
    assert "code" not in query(location_of(response, ""))
    # ... and with a live token for that client, and approval_prompt=auto.
    full_flow(signed_in, trusted)
    response = signed_in.get("/authorize/", {**params, "approval_prompt": "auto"})
    assert response.status_code == 200, (response.status_code, location_of(response, ""))
    # Consent still works by POST.
    response = approve(signed_in, params)
    assert "code" in query(location_of(response))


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
        # Consent: the page (GET) and the answer (POST).
        ("principal", "consent", user_pk),
        ("principal", "consent", user_pk),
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


# --------------------------------------------------------------- refresh race


def test_interleaved_double_refresh_is_reuse(oauth_server, signed_in, client, monkeypatch):
    """Two refreshes with one token, interleaved the way two workers interleave
    under READ COMMITTED: B passes validation, A rotates and commits, then B
    reaches the token-saving step. B is a reuse: 400 invalid_grant, and the
    whole family (A's fresh pair included) dies."""
    from django.test import Client
    from oauth2_provider.models import get_access_token_model

    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    app = make_application()
    first = full_flow(signed_in, app)
    original = StapelOAuth2Validator.validate_refresh_token
    state = {"nested": False, "a": None}

    def interleaved(self, refresh_token, client_, request, *args, **kwargs):
        ok = original(self, refresh_token, client_, request, *args, **kwargs)
        if not state["nested"]:
            state["nested"] = True
            state["a"] = refresh(Client(), app, first["refresh_token"])  # request A, start to finish
        return ok

    monkeypatch.setattr(StapelOAuth2Validator, "validate_refresh_token", interleaved)
    b = refresh(client, app, first["refresh_token"])
    monkeypatch.setattr(StapelOAuth2Validator, "validate_refresh_token", original)

    a = state["a"]
    assert a.status_code == 200, a.content
    assert b.status_code == 400, (b.status_code, b.content)
    assert body(b)["error"] == "invalid_grant"
    winner = a.json()
    assert refresh(Client(), app, winner["refresh_token"]).status_code == 400
    assert not get_access_token_model().objects.filter(token_checksum=checksum(winner["access_token"])).exists()


# The same race with real threads and row locks: test_oauth_server_race_pg.py.


# --------------------------------------------------------------- introspection


def test_introspection_caller_allowlist(oauth_server, signed_in, client, settings):
    from datetime import timedelta

    from django.test import Client
    from django.utils import timezone
    from oauth2_provider.models import get_access_token_model

    AccessToken = get_access_token_model()
    rs_secret = "resource-server-secret-0123456789"
    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret=rs_secret, redirect_uris=())
    make_application(client_id="other-confidential", confidential=True, secret="other-secret-0123456789")
    make_application(client_id="public-empty-secret", secret="")
    app = make_application()

    tokens = full_flow(signed_in, app)  # bound to RESOURCE (the default)
    elsewhere = full_flow(signed_in, app, resource=SECOND_RESOURCE)
    rs = basic(RESOURCE_SERVER_ID, rs_secret)

    def introspect(token, **extra):
        return Client().post("/introspect/", {"token": token, **extra.pop("data", {})}, **extra)

    def inactive(response):
        return response.status_code in (401, 403) or response.json() == {"active": False}

    # Right caller, right audience.
    response = introspect(tokens["access_token"], HTTP_AUTHORIZATION=rs)
    assert response.status_code == 200, response.content
    data = response.json()
    assert data["active"] is True
    assert RESOURCE in data["aud"]
    assert data["client_id"] == app.client_id
    # The same credentials in the body.
    response = introspect(
        tokens["access_token"], data={"client_id": RESOURCE_SERVER_ID, "client_secret": rs_secret}
    )
    assert response.json()["active"] is True

    # Right caller, token bound to another resource.
    response = introspect(elsewhere["access_token"], HTTP_AUTHORIZATION=rs)
    assert response.status_code == 200
    assert response.json() == {"active": False}

    # Callers that are not the listed resource server.
    refused = {
        "other confidential app": introspect(
            tokens["access_token"], HTTP_AUTHORIZATION=basic("other-confidential", "other-secret-0123456789")
        ),
        "empty-secret public app, client_id only": introspect(
            tokens["access_token"], data={"client_id": "public-empty-secret"}
        ),
        "empty-secret public app, empty secret": introspect(
            tokens["access_token"], HTTP_AUTHORIZATION=basic("public-empty-secret", "")
        ),
        "bearer caller": introspect(tokens["access_token"], HTTP_AUTHORIZATION="Bearer " + tokens["access_token"]),
        "wrong secret": introspect(tokens["access_token"], HTTP_AUTHORIZATION=basic(RESOURCE_SERVER_ID, "nope")),
        "no credentials": introspect(tokens["access_token"]),
    }
    for label, response in refused.items():
        assert response.status_code in (401, 403), (label, response.status_code, response.content)
        assert b'"active": true' not in response.content, label

    # GET is not served, credentials or not.
    response = Client().get("/introspect/", {"token": tokens["access_token"]}, HTTP_AUTHORIZATION=rs)
    assert response.status_code == 405
    assert b"active" not in response.content

    # Refresh tokens, garbage, expired and revoked tokens are inactive.
    assert introspect(tokens["refresh_token"], HTTP_AUTHORIZATION=rs).json() == {"active": False}
    assert introspect("not-a-token", HTTP_AUTHORIZATION=rs).json() == {"active": False}
    AccessToken.objects.filter(token_checksum=checksum(tokens["access_token"])).update(
        expires=timezone.now() - timedelta(seconds=1)
    )
    assert introspect(tokens["access_token"], HTTP_AUTHORIZATION=rs).json() == {"active": False}
    fresh = full_flow(signed_in, app)
    assert Client().post("/revoke_token/", {"token": fresh["access_token"], "client_id": app.client_id}).status_code == 200
    assert introspect(fresh["access_token"], HTTP_AUTHORIZATION=rs).json() == {"active": False}

    # No resource servers configured: nobody may introspect.
    live = full_flow(signed_in, app)
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {**settings.STAPEL_AUTH["OAUTH_SERVER"], "RESOURCE_SERVERS": {}},
    }
    response = introspect(live["access_token"], HTTP_AUTHORIZATION=rs)
    assert inactive(response) and response.status_code in (401, 403)


def test_introspection_spends_one_secret_hash_on_every_refusal(oauth_server, signed_in, settings, monkeypatch):
    """An unknown or unlisted client_id costs the same hash verification as a
    listed client with a wrong secret, so the answer time does not tell
    which client ids exist or are listed. Counted, not timed."""
    from django.contrib.auth.hashers import get_hasher
    from django.test import Client

    rs_secret = "resource-server-secret-0123456789"
    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret=rs_secret, redirect_uris=())
    make_application(client_id="other-confidential", confidential=True, secret="other-secret-0123456789")
    make_application(client_id="listed-public", secret="public-secret-0123456789")
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **settings.STAPEL_AUTH["OAUTH_SERVER"],
            "RESOURCE_SERVERS": {
                RESOURCE_SERVER_ID: RESOURCE,
                "listed-public": RESOURCE,
                "listed-but-missing": RESOURCE,
            },
        },
    }
    hasher = type(get_hasher())
    calls = []
    real_verify = hasher.verify
    monkeypatch.setattr(hasher, "verify", lambda self, *a, **k: calls.append(1) or real_verify(self, *a, **k))

    cases = {
        "unknown client id": (basic("nobody-at-all", "guess-0123456789"), 401),
        "existing but unlisted": (basic("other-confidential", "guess-0123456789"), 401),
        "listed, no such row": (basic("listed-but-missing", "guess-0123456789"), 401),
        "listed public client": (basic("listed-public", "guess-0123456789"), 401),
        "listed, wrong secret": (basic(RESOURCE_SERVER_ID, "guess-0123456789"), 401),
        "listed, right secret": (basic(RESOURCE_SERVER_ID, rs_secret), 200),
    }
    spent = {}
    for label, (authorization, status) in cases.items():
        calls.clear()
        response = Client().post("/introspect/", {"token": "t"}, HTTP_AUTHORIZATION=authorization)
        assert response.status_code == status, (label, response.status_code)
        spent[label] = len(calls)
    assert spent == {label: 1 for label in cases}, spent


def test_introspection_shows_only_the_callers_audience(oauth_server, signed_in, settings):
    """A token bound to two resources: each resource server sees the token
    active with its own resource as the only audience."""
    from django.test import Client
    from oauth2_provider.models import get_access_token_model

    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret="rs-one-secret-0123456789", redirect_uris=())
    make_application(client_id="resource-server-two", confidential=True, secret="rs-two-secret-0123456789", redirect_uris=())
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **settings.STAPEL_AUTH["OAUTH_SERVER"],
            "RESOURCE_SERVERS": {RESOURCE_SERVER_ID: RESOURCE, "resource-server-two": SECOND_RESOURCE},
        },
    }
    tokens = full_flow(signed_in, make_application())
    get_access_token_model().objects.filter(token_checksum=checksum(tokens["access_token"])).update(
        resource=[RESOURCE, SECOND_RESOURCE]
    )
    for caller, secret, own in (
        (RESOURCE_SERVER_ID, "rs-one-secret-0123456789", RESOURCE),
        ("resource-server-two", "rs-two-secret-0123456789", SECOND_RESOURCE),
    ):
        data = Client().post(
            "/introspect/", {"token": tokens["access_token"]}, HTTP_AUTHORIZATION=basic(caller, secret)
        ).json()
        assert data["active"] is True
        assert data["aud"] == [own], (caller, data["aud"])


# --------------------------------------------------------------- grants


def test_token_endpoint_only_serves_advertised_grants(oauth_server, signed_in, client, user):
    from django.test import Client
    from oauth2_provider.models import get_access_token_model, get_application_model

    Application = get_application_model()
    make_application(
        client_id="machine",
        confidential=True,
        secret="machine-secret-0123456789",
        grant_type=Application.GRANT_CLIENT_CREDENTIALS,
        redirect_uris=(),
    )
    make_application(
        client_id="password-app",
        confidential=True,
        secret="password-secret-0123456789",
        grant_type=Application.GRANT_PASSWORD,
        redirect_uris=(),
    )
    make_application(client_id="device-app", grant_type=Application.GRANT_DEVICE_CODE, redirect_uris=())
    machine = basic("machine", "machine-secret-0123456789")
    before = get_access_token_model().objects.count()

    cases = {
        "client_credentials": ({"grant_type": "client_credentials"}, machine),
        "password": (
            {"grant_type": "password", "username": user.get_username(), "password": "whatever"},
            basic("password-app", "password-secret-0123456789"),
        ),
        "device_code without device_code": (
            {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "device-app"},
            None,
        ),
        "device_code with device_code": (
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": "device-app",
                "device_code": "bogus",
            },
            None,
        ),
        "jwt-bearer": (
            {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": "a.b.c"},
            machine,
        ),
        "garbage": ({"grant_type": "garbage"}, machine),
        "missing grant_type": ({"client_id": "machine"}, machine),
    }
    for label, (data, authorization) in cases.items():
        extra = {"HTTP_AUTHORIZATION": authorization} if authorization else {}
        response = Client().post("/token/", data, **extra)
        assert response.status_code == 400, (label, response.status_code, response.content)
        assert body(response)["error"] == "unsupported_grant_type", (label, response.content)
    assert get_access_token_model().objects.count() == before


# --------------------------------------------------------------- coverage


def test_code_bound_to_client_and_redirect(oauth_server, signed_in, client):
    app = make_application()
    other = make_application(client_id="other-public-client")
    code, verifier = obtain_code(signed_in, app)

    response = exchange(client, other, code, verifier)
    assert response.status_code == 400
    assert body(response)["error"] == "invalid_grant"
    response = exchange(client, app, code, verifier, redirect_uri="https://app.example.org/other")
    assert response.status_code == 400
    assert _grant_model().objects.count() == 1
    assert exchange(client, app, code, verifier).status_code == 200


def test_revocation_scoped_to_client(oauth_server, signed_in, client):
    from django.test import Client
    from oauth2_provider.models import get_access_token_model, get_refresh_token_model

    app = make_application()
    other = make_application(client_id="other-public-client")
    tokens = full_flow(signed_in, app)
    for token in (tokens["access_token"], tokens["refresh_token"]):
        Client().post("/revoke_token/", {"token": token, "client_id": other.client_id})
    assert get_access_token_model().objects.filter(token_checksum=checksum(tokens["access_token"])).exists()
    assert get_refresh_token_model().objects.get(token_checksum=checksum(tokens["refresh_token"])).revoked is None
    assert refresh(client, app, tokens["refresh_token"]).status_code == 200


def test_consent_post_requires_csrf(oauth_server, user):
    from django.test import Client

    app = make_application()
    browser = Client(enforce_csrf_checks=True)
    support.sign_in(browser, user)
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    page = browser.get("/authorize/", params)
    assert page.status_code == 200
    response = browser.post("/authorize/", {"transaction": support.transaction_of(page), "action": "allow"})
    assert response.status_code == 403
    assert _grant_model().objects.count() == 0


def test_iss_on_prompt_none_redirect(oauth_server, client):
    app = make_application()
    _, challenge = pkce_pair()
    response = client.get("/authorize/", {**authorize_params(app, challenge=challenge), "prompt": "none"})
    assert response.status_code == 302
    answer = query(location_of(response))
    assert answer["error"] == "login_required"
    assert answer["iss"] == ISSUER


def test_resource_allowlist_cases(oauth_server, signed_in, client):
    app = make_application()
    Grant = _grant_model()

    def code_for(resource):
        _, challenge = pkce_pair()
        return approve(signed_in, authorize_params(app, challenge=challenge, resource=resource))

    # Two allowed resources, repeated parameters (RFC 8707).
    response = code_for([RESOURCE, SECOND_RESOURCE])
    assert "code" in query(location_of(response))
    assert Grant.objects.get(code=query(location_of(response))["code"]).resource == [RESOURCE, SECOND_RESOURCE]
    Grant.objects.all().delete()

    for resource in (
        [RESOURCE, FOREIGN_RESOURCE],
        # One parameter is one URI: a space-joined pair is not a resource.
        f"{RESOURCE} {SECOND_RESOURCE}",
        RESOURCE + "/",
        "https://MCP.example.com/mcp",
        "https://mcp.example.com:443/mcp",
        RESOURCE + "?x=1",
        "https://mcp.example.com/./mcp",
    ):
        response = code_for(resource)
        answer = query(location_of(response))
        assert answer.get("error") == "invalid_target", (resource, answer)
        assert "code" not in answer
    assert Grant.objects.count() == 0

    # The two-resource grant narrows to one at the token step.
    _, challenge = pkce_pair()
    verifier, challenge = pkce_pair()
    response = approve(signed_in, authorize_params(app, challenge=challenge, resource=[RESOURCE, SECOND_RESOURCE]))
    code = query(location_of(response))["code"]
    response = exchange(client, app, code, verifier, resource=SECOND_RESOURCE)
    assert response.status_code == 200, response.content


def test_redirect_matching_cases(oauth_server, signed_in):
    app = make_application()
    loopback = make_application(client_id="loopback-client", redirect_uris=("http://127.0.0.1/callback",))
    v6 = make_application(client_id="v6-loopback-client", redirect_uris=("http://[::1]/callback",))
    _, challenge = pkce_pair()

    def status(application, uri):
        return signed_in.get("/authorize/", authorize_params(application, redirect_uri=uri, challenge=challenge))

    for bad in (
        APP_REDIRECT + "#frag",
        "https://app.example.org:8443/callback",
        "https://app.example.org./callback",
        "https://аpp.example.org/callback",  # Cyrillic a
        "https://xn--pp-8cd.example.org/callback",
        APP_REDIRECT + "/",
    ):
        _refused_without_redirect(status(app, bad), bad)

    assert status(loopback, "http://127.0.0.1:51234/callback").status_code == 200
    _refused_without_redirect(status(loopback, "http://[::1]:51234/callback"), "http://[::1]:51234/callback")
    _refused_without_redirect(status(loopback, "http://127.0.0.1:99999/callback"), "http://127.0.0.1:99999/callback")
    assert status(v6, "http://[::1]:51234/callback").status_code == 200
    _refused_without_redirect(status(v6, "http://127.0.0.1:51234/callback"), "http://127.0.0.1:51234/callback")


def test_api_mount_is_refused(oauth_server, user, settings):
    """Mounted under a path containing /api/, stapel-core's
    CsrfExemptAPIMiddleware strips the CSRF cookie and exempts some cookie
    requests from CSRF: the consent POST would issue a code without a token."""
    from django.core.exceptions import ImproperlyConfigured
    from django.test import Client
    from stapel_core.django.jwt.provider import jwt_provider
    from stapel_core.django.jwt.utils import jwt_cookie_names

    from stapel_auth.oauth_server.checks import check_oauth_server

    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_api_urls"
    app = make_application()
    _, challenge = pkce_pair()
    data = {**authorize_params(app, challenge=challenge), "allow": "Authorize"}
    access, _ = jwt_provider.create_tokens(user)
    browser = Client(enforce_csrf_checks=True)
    browser.cookies[jwt_cookie_names()[0]] = access
    with pytest.raises(ImproperlyConfigured, match="/api/"):
        browser.post("/auth/api/o/authorize/", data, HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    assert _grant_model().objects.count() == 0
    assert "stapel_auth.E019" in {m.id for m in check_oauth_server()}


def test_client_endpoints_take_no_csrf_token(oauth_server, signed_in):
    """A client (no cookies, no Origin or Referer, over https) reaches the
    token, revocation and introspection endpoints: CSRF protects the consent
    form only. Django copies ``csrf_exempt`` from the class's own dispatch,
    so a subclass that overrides dispatch loses DOT's exemption."""
    from django.test import Client

    app = make_application()
    code, verifier = obtain_code(signed_in, app)
    machine = Client(enforce_csrf_checks=True)
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": APP_REDIRECT,
        "client_id": app.client_id,
        "code_verifier": verifier,
    }
    response = machine.post("/token/", data, secure=True)
    assert response.status_code == 200, response.content[:200]
    tokens = response.json()
    response = machine.post("/revoke_token/", {"token": tokens["refresh_token"], "client_id": app.client_id}, secure=True)
    assert response.status_code == 200, response.content[:200]
    response = machine.post("/introspect/", {"token": tokens["access_token"]}, secure=True)
    assert response.status_code == 401, response.content[:200]
