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
