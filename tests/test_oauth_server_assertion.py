"""Authorization server: a public metadata-document client identified by a
``client_assertion`` instead of a ``client_id`` body parameter.

Identifying a public client is not authenticating it: the assertion is read
WITHOUT verification, only for its ``iss`` (= ``sub``), and only when that
names an existing public client registered from a metadata document. The
public-client path then runs unchanged (PKCE verifier, exact redirect, code
bound to the client). Everything else is the 401 the endpoint gave before.
"""
from __future__ import annotations

import base64
import json

import pytest

pytest.importorskip("oauth2_provider")

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    APP_REDIRECT,
    CIMD_HOST,
    checksum,
    make_application,
    obtain_code,
)

oauth_server = support.oauth_server
signed_in = support.signed_in
user = support.user

pytestmark = pytest.mark.django_db

JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
DOC_CLIENT = f"https://{CIMD_HOST}/assistant.json"
OTHER_DOC_CLIENT = f"https://{CIMD_HOST}/other.json"


def _b64(data) -> str:
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def assertion(payload, header=None) -> str:
    return ".".join([_b64(header or {"alg": "RS256", "kid": "k1"}), _b64(payload), _b64(b"not-a-signature")])


def naming(client_id) -> str:
    return assertion({"iss": client_id, "sub": client_id, "aud": "https://auth.example.com/token/", "exp": 2**31})


def document_client(client_id=DOC_CLIENT):
    """A public row as a metadata-document fetch leaves it (no refetch due)."""
    from oauth2_provider.models import get_application_model

    return make_application(
        client_id=client_id,
        registration_source=get_application_model().RegistrationSource.CIMD,
    )


def _token(client, data):
    return client.post("/token/", data)


def _code_data(code, verifier, *, client_assertion, client_id=None):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": APP_REDIRECT,
        "code_verifier": verifier,
        "client_assertion_type": JWT_BEARER,
        "client_assertion": client_assertion,
    }
    if client_id is not None:
        data["client_id"] = client_id
    return data


@pytest.fixture
def no_fetch(monkeypatch):
    """Fails the test if anything tries to fetch a metadata document."""
    from oauth2_provider import cimd as dot_cimd

    def refuse(*args, **kwargs):
        raise AssertionError("a metadata document was fetched")

    monkeypatch.setattr(dot_cimd, "_fetch_validate_upsert", refuse)


# ------------------------------------------------------------ happy path


def test_assertion_only_code_exchange_refresh_and_revoke(oauth_server, signed_in, client):
    from django.test import Client
    from oauth2_provider.models import get_access_token_model

    app = document_client()
    code, verifier = obtain_code(signed_in, app)
    response = _token(client, _code_data(code, verifier, client_assertion=naming(DOC_CLIENT)))
    assert response.status_code == 200, response.content
    tokens = response.json()

    response = _token(
        Client(),
        {
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_assertion_type": JWT_BEARER,
            "client_assertion": naming(DOC_CLIENT),
        },
    )
    assert response.status_code == 200, response.content
    rotated = response.json()

    response = Client().post(
        "/revoke_token/",
        {"token": rotated["access_token"], "client_assertion_type": JWT_BEARER, "client_assertion": naming(DOC_CLIENT)},
    )
    assert response.status_code == 200, response.content
    assert not get_access_token_model().objects.filter(token_checksum=checksum(rotated["access_token"])).exists()


def test_assertion_path_keeps_pkce_and_binding(oauth_server, signed_in, client):
    """Nothing but the identifier changes: no verifier, no tokens; a code
    issued to another document client stays bound to it."""
    app = document_client()
    other = document_client(OTHER_DOC_CLIENT)
    code, verifier = obtain_code(signed_in, app)

    data = _code_data(code, verifier, client_assertion=naming(DOC_CLIENT))
    del data["code_verifier"]
    response = _token(client, data)
    assert response.status_code == 400, response.content

    response = _token(client, _code_data(code, verifier, client_assertion=naming(other.client_id)))
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


# ------------------------------------------------------------ refusals


def test_client_id_and_assertion_naming_different_clients(oauth_server, signed_in, client):
    """RFC 6749 §5.2 invalid_request: two client identifications disagree."""
    app = document_client()
    other = document_client(OTHER_DOC_CLIENT)
    code, verifier = obtain_code(signed_in, app)
    response = _token(client, _code_data(code, verifier, client_assertion=naming(other.client_id), client_id=app.client_id))
    assert response.status_code == 400, response.content
    assert response.json()["error"] == "invalid_request"

    response = client.post(
        "/revoke_token/",
        {
            "token": "whatever",
            "client_id": app.client_id,
            "client_assertion_type": JWT_BEARER,
            "client_assertion": naming(other.client_id),
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"

    # Agreeing identifications: client_id wins, the code is exchanged.
    response = _token(client, _code_data(code, verifier, client_assertion=naming(app.client_id), client_id=app.client_id))
    assert response.status_code == 200, response.content


@pytest.mark.parametrize("kind", ["confidential", "public, not from a document", "unknown url"])
def test_assertion_names_a_client_it_may_not(oauth_server, signed_in, client, no_fetch, kind):
    app = document_client()
    code, verifier = obtain_code(signed_in, app)
    named = {
        "confidential": make_application(
            client_id=f"https://{CIMD_HOST}/confidential.json", confidential=True, secret="confidential-secret-0123"
        ).client_id,
        "public, not from a document": make_application(client_id=f"https://{CIMD_HOST}/manual.json").client_id,
        "unknown url": f"https://{CIMD_HOST}/never-registered.json",
    }[kind]
    response = _token(client, _code_data(code, verifier, client_assertion=naming(named)))
    assert response.status_code == 401, (kind, response.status_code, response.content)
    assert response.json()["error"] == "invalid_client"


def _malformed():
    oversized = naming(DOC_CLIENT + "?" + "x" * 9000)
    return {
        "garbage": "garbage",
        "empty": "",
        "two segments": ".".join(naming(DOC_CLIENT).split(".")[:2]),
        "four segments": naming(DOC_CLIENT) + ".x",
        "oversized": oversized,
        "iss differs from sub": assertion({"iss": DOC_CLIENT, "sub": OTHER_DOC_CLIENT}),
        "iss missing": assertion({"sub": DOC_CLIENT}),
        "iss not a string": assertion({"iss": [DOC_CLIENT], "sub": [DOC_CLIENT]}),
        "payload a list": assertion([DOC_CLIENT]),
        "payload not json": ".".join([_b64({"alg": "none"}), _b64(b"{not json"), "sig"]),
        "payload not base64url": ".".join([_b64({"alg": "none"}), "***", "sig"]),
        "payload invalid utf-8": ".".join([_b64({"alg": "none"}), _b64(b"\xff\xfe"), "sig"]),
        "payload deeply nested": ".".join([_b64({"alg": "none"}), _b64(b"[" * 3000 + b"]" * 3000), "sig"]),
    }


@pytest.mark.parametrize("label", list(_malformed()))
def test_malformed_assertion_is_the_old_401(oauth_server, signed_in, client, no_fetch, label):
    document_client()
    response = _token(
        client,
        {
            "grant_type": "refresh_token",
            "refresh_token": "anything",
            "client_assertion_type": JWT_BEARER,
            "client_assertion": _malformed()[label],
        },
    )
    assert response.status_code == 401, (label, response.status_code, response.content)
    assert response.json()["error"] == "invalid_client"


def test_wrong_assertion_type_is_ignored(oauth_server, signed_in, client):
    app = document_client()
    code, verifier = obtain_code(signed_in, app)
    data = _code_data(code, verifier, client_assertion=naming(DOC_CLIENT))
    data["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"
    assert _token(client, data).status_code == 401


def test_switch_off(oauth_server, signed_in, client, settings):
    app = document_client()
    code, verifier = obtain_code(signed_in, app)
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {**settings.STAPEL_AUTH["OAUTH_SERVER"], "CLIENT_ID_FROM_ASSERTION": False},
    }
    response = _token(client, _code_data(code, verifier, client_assertion=naming(DOC_CLIENT)))
    assert response.status_code == 401, response.content
    assert response.json()["error"] == "invalid_client"


# ------------------------------------------- names the database cannot store


def _raw_naming(raw_name: bytes) -> str:
    """An assertion whose iss = sub is *raw_name*, a JSON string body: the
    JSON escapes reach the parser as they are (a lone surrogate, a NUL)."""
    payload = b'{"iss":"' + raw_name + b'","sub":"' + raw_name + b'"}'
    return ".".join([_b64({"alg": "none"}), _b64(payload), "sig"])


UNUSABLE_NAMES = {
    "lone surrogate": b"https://clients.example.com/\\ud800",
    "NUL": b"https://clients.example.com/a\\u0000b",
    "control character": b"https://clients.example.com/a\\u0001b",
    "DEL": b"https://clients.example.com/a\\u007fb",
    "space": b"https://clients.example.com/a b",
    "non-ascii": b"https://clients.example.com/\\u00e9",
    "256 characters": b"https://clients.example.com/" + b"a" * (256 - len("https://clients.example.com/")),
    "not https": b"http://clients.example.com/assistant.json",
    "no scheme": b"clients.example.com/assistant.json",
}

ENDPOINT_BODIES = {
    "/token/": {"grant_type": "refresh_token", "refresh_token": "anything"},
    "/revoke_token/": {"token": "anything"},
}


def test_name_bounds_are_exact():
    from stapel_auth.oauth_server.views import assertion_names

    longest = "https://clients.example.com/" + "a" * (255 - len("https://clients.example.com/"))
    assert assertion_names(_raw_naming(longest.encode())) == longest
    assert assertion_names(_raw_naming(longest.encode() + b"a")) is None


@pytest.mark.parametrize("path", sorted(ENDPOINT_BODIES))
@pytest.mark.parametrize("label", sorted(UNUSABLE_NAMES))
def test_assertion_name_outside_bounds_is_absent(oauth_server, client, no_fetch, path, label):
    """Only a visible-ASCII https URL of at most 255 characters is read as a
    name; anything else is treated as no assertion at all (the 401 the
    endpoint gives without one), never sent to the database."""
    response = client.post(
        path,
        {**ENDPOINT_BODIES[path], "client_assertion_type": JWT_BEARER, "client_assertion": _raw_naming(UNUSABLE_NAMES[label])},
    )
    assert response.status_code == 401, (label, response.status_code, response.content)
    assert response.json()["error"] == "invalid_client"


UNSTORABLE_CLIENT_IDS = {"NUL": "a\x00b", "NUL in a URL": f"https://{CIMD_HOST}/a\x00.json"}


@pytest.mark.parametrize("label", sorted(UNSTORABLE_CLIENT_IDS))
@pytest.mark.parametrize(
    "path,body",
    [
        ("/token/", {"grant_type": "refresh_token", "refresh_token": "anything"}),
        ("/token/", {"grant_type": "authorization_code", "code": "anything", "code_verifier": "v" * 43}),
        ("/revoke_token/", {"token": "anything"}),
    ],
)
def test_client_id_with_nul_is_invalid_client(oauth_server, client, no_fetch, path, body, label):
    """PostgreSQL refuses a NUL in a text column (DataError, a 500); the
    client lookup treats such an id as unknown."""
    response = client.post(path, {**body, "client_id": UNSTORABLE_CLIENT_IDS[label]})
    assert response.status_code == 401, (response.status_code, response.content)
    assert response.json()["error"] == "invalid_client"
    response = client.post(path, body, HTTP_AUTHORIZATION=support.basic(UNSTORABLE_CLIENT_IDS[label], "secret"))
    assert response.status_code == 401, (response.status_code, response.content)


@pytest.mark.parametrize("label", sorted(UNSTORABLE_CLIENT_IDS))
def test_client_id_with_nul_at_authorize_is_an_unknown_client(oauth_server, signed_in, no_fetch, label):
    from stapel_auth.tests.oauth_server_support import authorize_params, pkce_pair

    _, challenge = pkce_pair()
    unknown = signed_in.get("/authorize/", authorize_params("no-such-client", challenge=challenge))
    response = signed_in.get("/authorize/", authorize_params(UNSTORABLE_CLIENT_IDS[label], challenge=challenge))
    assert response.status_code == unknown.status_code, (response.status_code, unknown.status_code)
    assert response.status_code < 500


@pytest.mark.parametrize("label", sorted(UNSTORABLE_CLIENT_IDS))
def test_client_id_with_nul_at_introspection_is_invalid_client(oauth_server, client, label):
    from stapel_auth.tests.oauth_server_support import RESOURCE_SERVER_ID

    oauth_server.STAPEL_AUTH = {
        **oauth_server.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **oauth_server.STAPEL_AUTH["OAUTH_SERVER"],
            "RESOURCE_SERVERS": {RESOURCE_SERVER_ID: support.RESOURCE, UNSTORABLE_CLIENT_IDS[label]: support.RESOURCE},
        },
    }
    for response in (
        client.post("/introspect/", {"token": "t", "client_id": UNSTORABLE_CLIENT_IDS[label], "client_secret": "s"}),
        client.post("/introspect/", {"token": "t"}, HTTP_AUTHORIZATION=support.basic(UNSTORABLE_CLIENT_IDS[label], "s")),
    ):
        assert response.status_code == 401, (response.status_code, response.content)
        assert response.json()["error"] == "invalid_client"


#: Every parameter the endpoints read, each carrying a NUL.
NUL_PARAMETERS = {
    "/token/ code": ("/token/", {"grant_type": "authorization_code", "client_id": "test-public-client", "code": "a\x00b", "code_verifier": "v" * 43, "redirect_uri": support.APP_REDIRECT}),
    "/token/ code_verifier": ("/token/", {"grant_type": "authorization_code", "client_id": "test-public-client", "code": "abc", "code_verifier": "v\x00" * 22, "redirect_uri": support.APP_REDIRECT}),
    "/token/ redirect_uri": ("/token/", {"grant_type": "authorization_code", "client_id": "test-public-client", "code": "abc", "code_verifier": "v" * 43, "redirect_uri": support.APP_REDIRECT + "\x00"}),
    "/token/ refresh_token": ("/token/", {"grant_type": "refresh_token", "client_id": "test-public-client", "refresh_token": "a\x00b"}),
    "/token/ resource": ("/token/", {"grant_type": "refresh_token", "client_id": "test-public-client", "refresh_token": "abc", "resource": "https://mcp.example.com/\x00"}),
    "/token/ scope": ("/token/", {"grant_type": "refresh_token", "client_id": "test-public-client", "refresh_token": "abc", "scope": "read\x00"}),
    "/revoke_token/ token": ("/revoke_token/", {"client_id": "test-public-client", "token": "a\x00b"}),
    "/revoke_token/ hint": ("/revoke_token/", {"client_id": "test-public-client", "token": "abc", "token_type_hint": "refresh_token\x00"}),
    "/introspect/ token": ("/introspect/", {"token": "a\x00b"}),
}


@pytest.mark.parametrize("label", sorted(NUL_PARAMETERS))
def test_nul_in_any_parameter_is_never_a_500(oauth_server, client, no_fetch, label):
    """A NUL is refused or reads as an unknown value; revoking an unknown
    token is 200 (RFC 7009 §2.2)."""
    make_application()
    path, body = NUL_PARAMETERS[label]
    response = client.post(path, body)
    allowed = (200, 400, 401) if path == "/revoke_token/" else (400, 401)
    assert response.status_code in allowed, (response.status_code, response.content)
