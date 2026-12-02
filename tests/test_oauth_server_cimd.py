"""Client ID Metadata Documents: SSRF controls, normalisation, removal trigger.

Documents are served by a real TLS server on 127.0.0.1 with a throwaway CA.
To reach it, the transport tests replace the resolution step
(``oauth2_provider.cimd._resolve_and_validate`` answers 127.0.0.1), the port
the connection pool (``DeadlineConnectionPool``) dials (client ids carry no port, as the fetcher requires,
so 443 is mapped to the server's ephemeral port), and the fetcher's TLS
context trusts the throwaway CA. Everything after that —
the connection, redirects, size cap, deadline, document validation — is the
code under test. The private-address case keeps the real resolution step and
fakes the DNS answer instead.
"""
from __future__ import annotations

import ast
import datetime
import inspect
import json
import logging
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("oauth2_provider")

import urllib3  # noqa: E402
from oauth2_provider import cimd as dot_cimd  # noqa: E402

from stapel_auth.oauth_server import cimd as our_cimd  # noqa: E402
from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.test_oauth_server_connections import RS_SECRET  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    location_of,
    CIMD_HOST,
    CONFIG,
    RESOURCE,
    approve,
    authorize_params,
    checksum,
    exchange,
    pkce_pair,
    provider_settings,
    query,
    refresh,
)

# Fixtures shared with the other authorization server tests.
oauth_server = support.oauth_server
signed_in = support.signed_in
user = support.user
drifted_posture_served = support.drifted_posture_served

pytestmark = pytest.mark.django_db

REDIRECT = "https://assistant.example.org/callback"


# ------------------------------------------------------------ TLS fixture


def _make_certificate(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CIMD_HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(CIMD_HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class DocumentServer:
    """Routes: path -> callable(handler). Records every path requested."""

    def __init__(self, cert_path, key_path):
        self.routes = {}
        self.requested = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                server.requested.append(self.path)
                route = server.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                route(self)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path):
        # No port: the fetcher only fetches from the default https port.
        return f"https://{CIMD_HOST}{path}"

    def json(self, path, document):
        body = json.dumps(document).encode()

        def route(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        self.routes[path] = route
        return self.url(path)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def documents(tmp_path, monkeypatch):
    cert_path, key_path = _make_certificate(tmp_path)
    server = DocumentServer(cert_path, key_path)
    real_context = ssl.create_default_context

    # Trust the throwaway CA, and resolve the allowlisted host to the server.
    monkeypatch.setattr(dot_cimd.ssl, "create_default_context", lambda *a, **k: real_context(cafile=str(cert_path)))
    monkeypatch.setattr(dot_cimd, "_resolve_and_validate", lambda hostname, port: ["127.0.0.1"])
    real_pool = urllib3.HTTPSConnectionPool

    def pool(*args, **kwargs):
        assert kwargs.get("port") == 443, kwargs.get("port")
        return real_pool(*args, **{**kwargs, "port": server.port})

    monkeypatch.setattr(urllib3, "HTTPSConnectionPool", pool)
    real_deadline_pool = our_cimd.DeadlineConnectionPool

    def deadline_pool(*args, **kwargs):
        assert kwargs.get("port") == 443, kwargs.get("port")
        return real_deadline_pool(*args, **{**kwargs, "port": server.port})

    monkeypatch.setattr(our_cimd, "DeadlineConnectionPool", deadline_pool)
    yield server
    server.close()


def public_document(url, **fields):
    document = {
        "client_id": url,
        "client_name": "Example Assistant",
        "client_uri": "https://assistant.example.org",
        "redirect_uris": [REDIRECT],
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "none",
    }
    document.update(fields)
    return document


def authorize(client, client_id):
    _, challenge = pkce_pair()
    return client.get("/authorize/", authorize_params(client_id, redirect_uri=REDIRECT, challenge=challenge))


def registered(client_id):
    from oauth2_provider.models import get_application_model

    return get_application_model().objects.filter(client_id=client_id).first()


def resolution_failures(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "oauth2_provider.cimd"]


# ------------------------------------------------------------ SSRF


def test_cimd_ssrf_private_address(oauth_server, signed_in, caplog, monkeypatch):
    """An allowlisted host that resolves to a private address is never contacted."""
    pools = []
    monkeypatch.setattr(urllib3, "HTTPSConnectionPool", lambda *a, **k: pools.append(a) or pytest.fail("connected"))
    monkeypatch.setattr(our_cimd, "DeadlineConnectionPool", lambda *a, **k: pools.append(a) or pytest.fail("connected"))
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))],
    )
    client_id = f"https://{CIMD_HOST}/private.json"
    with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
        response = authorize(signed_in, client_id)
    assert response.status_code == 400
    assert registered(client_id) is None
    assert pools == []
    assert any("non-public address" in m for m in resolution_failures(caplog))


def test_cimd_ssrf_redirect_not_followed(oauth_server, signed_in, documents, caplog):
    target = documents.json("/elsewhere.json", public_document(documents.url("/elsewhere.json")))

    def redirect(handler):
        handler.send_response(302)
        handler.send_header("Location", target)
        handler.end_headers()

    documents.routes["/moved.json"] = redirect
    client_id = documents.url("/moved.json")
    with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
        response = authorize(signed_in, client_id)
    assert response.status_code == 400
    assert registered(client_id) is None
    assert documents.requested == ["/moved.json"]
    assert any("HTTP 302" in m for m in resolution_failures(caplog))


def test_cimd_ssrf_oversize_body(oauth_server, signed_in, documents, caplog):
    client_id = documents.url("/big.json")
    documents.json("/big.json", public_document(client_id, padding="x" * (17 * 1024)))
    with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
        response = authorize(signed_in, client_id)
    assert response.status_code == 400
    assert registered(client_id) is None
    assert any("maximum allowed size" in m for m in resolution_failures(caplog))


def test_cimd_ssrf_slow_body(oauth_server, drifted_posture_served, signed_in, documents, settings, caplog):
    """A body dripped slower than the fetch deadline is abandoned near the deadline."""
    settings.OAUTH2_PROVIDER = provider_settings(CIMD_FETCH_TIMEOUT_SECONDS=1)
    client_id = documents.url("/slow.json")
    body = b'{"client_id": "x"}'

    def slow(handler):
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        try:
            for byte in body:
                handler.wfile.write(bytes([byte]))
                handler.wfile.flush()
                time.sleep(0.4)  # < the 1 s read timeout, so every read succeeds
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            pass

    documents.routes["/slow.json"] = slow
    started = time.monotonic()
    with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
        response = authorize(signed_in, client_id)
    elapsed = time.monotonic() - started
    assert response.status_code == 400
    assert registered(client_id) is None
    assert resolution_failures(caplog), "the fetch must fail, not complete"
    # 18 bytes at 0.4 s each would take ~7 s; the wall-clock deadline is 1 s.
    assert elapsed < 1.8, f"held the request {elapsed:.1f}s against a 1s deadline"


def test_cimd_ssrf_slow_headers(oauth_server, drifted_posture_served, signed_in, documents, settings, caplog):
    """Response headers dripped slower than the fetch deadline: abandoned
    near the deadline too (the body is not the only seam)."""
    settings.OAUTH2_PROVIDER = provider_settings(CIMD_FETCH_TIMEOUT_SECONDS=1)
    client_id = documents.url("/slow-headers.json")

    def slow_headers(handler):
        try:
            handler.wfile.write(b"HTTP/1.1 200 OK\r\n")
            handler.wfile.flush()
            for byte in b"X-Drip: " + b"d" * 40:
                handler.wfile.write(bytes([byte]))
                handler.wfile.flush()
                time.sleep(0.2)  # < the 1 s read timeout, so every read succeeds
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            pass

    documents.routes["/slow-headers.json"] = slow_headers
    started = time.monotonic()
    with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
        response = authorize(signed_in, client_id)
    elapsed = time.monotonic() - started
    assert response.status_code == 400
    assert registered(client_id) is None
    assert resolution_failures(caplog), "the fetch must fail, not complete"
    # 48 header bytes at 0.2 s each would take ~10 s; the deadline is 1 s.
    assert elapsed < 1.8, f"held the request {elapsed:.1f}s against a 1s deadline"


def test_cimd_silent_server_after_connect(oauth_server, drifted_posture_served, signed_in, documents, settings, caplog):
    """A server that accepts and then says nothing: bounded by the deadline."""
    settings.OAUTH2_PROVIDER = provider_settings(CIMD_FETCH_TIMEOUT_SECONDS=1)
    client_id = documents.url("/silent.json")
    documents.routes["/silent.json"] = lambda handler: time.sleep(3)
    started = time.monotonic()
    with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
        response = authorize(signed_in, client_id)
    elapsed = time.monotonic() - started
    assert response.status_code == 400
    assert registered(client_id) is None
    assert elapsed < 1.8, f"held the request {elapsed:.1f}s against a 1s deadline"


def test_cimd_ssrf_host_not_allowlisted(oauth_server, signed_in, monkeypatch):
    """A host outside the allowlist: no resolution, no socket, no row."""
    touched = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: touched.append(("getaddrinfo", a)) or [])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: touched.append(("create_connection", a)))
    real_connect = socket.socket.connect
    monkeypatch.setattr(
        socket.socket, "connect", lambda self, *a: touched.append(("connect", a)) or real_connect(self, *a)
    )
    monkeypatch.setattr(urllib3, "HTTPSConnectionPool", lambda *a, **k: touched.append(("pool", a)))
    monkeypatch.setattr(our_cimd, "DeadlineConnectionPool", lambda *a, **k: touched.append(("pool", a)))
    client_id = "https://clients.evil.example.net/app.json"
    response = authorize(signed_in, client_id)
    assert response.status_code == 400
    assert registered(client_id) is None
    assert touched == []


def test_fetcher_transport_invariants():
    """The fetcher owns the connection (for the deadline) but not the SSRF
    decisions: AST of the module."""
    tree = ast.parse(inspect.getsource(our_cimd))
    (fetcher,) = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "NormalisingMetadataFetcher"]
    assert [ast.unparse(b) for b in fetcher.bases] == ["SafeMetadataFetcher"]
    methods = {n.name: n for n in fetcher.body if isinstance(n, ast.FunctionDef)}
    assert set(methods) == {"fetch"}, "_read_document stays DOT's"
    fetch = ast.unparse(methods["fetch"])
    # URL checks and resolution are DOT's; the connection goes to a resolved address only.
    assert "cimd_client_id_problem(client_id)" in fetch
    assert "dot_cimd._validate_client_id_url(client_id)" in fetch
    assert "dot_cimd._resolve_and_validate(parsed.hostname, port)" in fetch
    assert "for address in addresses" in fetch and "host=address" in fetch
    assert "server_hostname=parsed.hostname" in fetch
    assert "redirect=False" in fetch and "retries=False" in fetch
    assert "self._read_document(response)" in fetch
    # Nothing in the module resolves names or opens sockets on its own.
    called = {
        (n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None))
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
    }
    assert called.isdisjoint({"getaddrinfo", "gethostbyname", "create_connection", "socket", "PoolManager"}), called
    assert issubclass(our_cimd.NormalisingMetadataFetcher, dot_cimd.SafeMetadataFetcher)
    assert issubclass(our_cimd.DeadlineConnectionPool.ConnectionCls, our_cimd.DeadlineHTTPSConnection)


@pytest.mark.parametrize(
    "client_id",
    [
        f"https://{CIMD_HOST}:8443/app.json",
        f"https://{CIMD_HOST}:22/app.json",
        f"https://{CIMD_HOST}:0/app.json",
        f"https://user@{CIMD_HOST}/app.json",
        f"https://{CIMD_HOST}/app.json#fragment",
        f"https://{CIMD_HOST}",
    ],
)
def test_cimd_url_shape_refused_before_socket(oauth_server, signed_in, monkeypatch, client_id):
    """Only https on the default port, no userinfo, no fragment: refused
    before any resolution or socket."""
    touched = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: touched.append(("getaddrinfo", a)) or [])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: touched.append(("create_connection", a)))
    monkeypatch.setattr(urllib3, "HTTPSConnectionPool", lambda *a, **k: touched.append(("pool", a, k)))
    response = authorize(signed_in, client_id)
    assert response.status_code == 400
    assert registered(client_id) is None
    assert touched == []


# ------------------------------------------------------------ normalisation

#: Neutral fixtures shaped like public-client documents seen in the wild:
#: more grant types than this server implements, or several auth methods.
MULTI_GRANT = {"grant_types": ["authorization_code", "refresh_token", "client_credentials"]}
#: A list of methods under the SINGULAR key (not a shape seen in the wild,
#: kept as its own case).
LIST_UNDER_SINGULAR = {"token_endpoint_auth_method": ["none", "client_secret_basic"]}


def list_offering_document(url):
    """Field names and structure of a real public-client document: a singular
    method this server does not implement next to the RFC-style list of
    supported methods, which offers ``none``. Values are neutral."""
    return {
        "client_id": url,
        "client_uri": "https://assistant.example.org/",
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
        "response_types": ["code"],
        "client_name": "Example Assistant",
        "logo_uri": "https://assistant.example.org/logo.png",
        "token_endpoint_auth_signing_alg": "RS256",
        "jwks_uri": "https://assistant.example.org/jwks.json",
    }


def test_cimd_normalise(oauth_server, signed_in, documents):
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    accepted = {
        "/multi-grant.json": lambda url: public_document(url, **MULTI_GRANT),
        "/list-under-singular.json": lambda url: public_document(url, **LIST_UNDER_SINGULAR),
        "/list-offering.json": list_offering_document,
        "/plural-only.json": lambda url: {
            **{k: v for k, v in public_document(url).items() if k != "token_endpoint_auth_method"},
            "token_endpoint_auth_methods_supported": ["none"],
        },
    }
    for path, build in accepted.items():
        client_id = documents.url(path)
        documents.json(path, build(client_id))
        response = authorize(signed_in, client_id)
        assert response.status_code == 200, (path, response.content[:300])
        app = registered(client_id)
        assert app.client_type == Application.CLIENT_PUBLIC
        assert app.authorization_grant_type == Application.GRANT_AUTHORIZATION_CODE
        assert app.registration_source == Application.RegistrationSource.CIMD

    # The downgrade to public + PKCE stores nothing of the key material the
    # document names: the row carries no trace of jwks_uri or the signing alg.
    app = registered(documents.url("/list-offering.json"))
    stored = " ".join(str(getattr(app, f.attname)) for f in app._meta.concrete_fields)
    assert "jwks" not in stored and "RS256" not in stored, stored
    assert app.client_secret in ("", None) or "private_key_jwt" not in stored

    # authorization_code next to implicit: registered for the code grant only.
    client_id = documents.url("/with-implicit.json")
    documents.json("/with-implicit.json", public_document(client_id, grant_types=["implicit", "authorization_code"]))
    assert authorize(signed_in, client_id).status_code == 200
    assert registered(client_id).authorization_grant_type == Application.GRANT_AUTHORIZATION_CODE

    refused = {
        "/implicit-only.json": {"grant_types": ["implicit"]},
        "/no-code-grant.json": {"grant_types": ["client_credentials", "refresh_token"]},
        "/secret-method.json": {"token_endpoint_auth_method": "client_secret_basic"},
        "/methods-without-none.json": {"token_endpoint_auth_method": ["client_secret_basic", "private_key_jwt"]},
        "/list-without-none.json": {
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
        },
        "/plural-not-a-list.json": {"token_endpoint_auth_methods_supported": "none"},
        "/plural-non-string.json": {"token_endpoint_auth_methods_supported": ["none", 5]},
    }
    for path, fields in refused.items():
        client_id = documents.url(path)
        documents.json(path, public_document(client_id, **fields))
        response = authorize(signed_in, client_id)
        assert response.status_code == 400, path
        assert registered(client_id) is None, path

    # A document that names no auth method claims client_secret_basic (RFC 7591).
    client_id = documents.url("/no-method.json")
    document = public_document(client_id)
    del document["token_endpoint_auth_method"]
    documents.json("/no-method.json", document)
    assert authorize(signed_in, client_id).status_code == 400
    assert registered(client_id) is None


#: label -> (document fields over a minimal document, registers?)
AUTH_METHOD_TABLE = {
    "A hosted: code+refresh+jwt-bearer, none": (
        {
            "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "token_endpoint_auth_method": "none",
        },
        True,
    ),
    "A CLI: loopback redirects, none": (
        {
            "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        },
        True,
    ),
    "B stable: private_key_jwt + supported list with none": ("list-offering", True),
    "list under the singular key": (LIST_UNDER_SINGULAR, True),
    "method omitted": ({}, False),
    "list without none": (
        {"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": ["private_key_jwt"]},
        False,
    ),
    "supported list not a list": ({"token_endpoint_auth_methods_supported": "none"}, False),
    "supported list with a non-string": ({"token_endpoint_auth_methods_supported": ["none", 5]}, False),
}


@pytest.mark.parametrize("label", list(AUTH_METHOD_TABLE))
def test_auth_method_table(label):
    url = "https://clients.example.com/app.json"
    fields, registers = AUTH_METHOD_TABLE[label]
    if fields == "list-offering":
        document = list_offering_document(url)
    else:
        document = {"client_id": url, "redirect_uris": [REDIRECT], **fields}
    if registers:
        normalised = our_cimd.normalise_cimd_document(document)
        assert normalised["token_endpoint_auth_method"] == "none"
        assert normalised["grant_types"] == ["authorization_code", "refresh_token"]
        # What DOT turns into the row: name, redirect URIs, grant type only.
        assert set(dot_cimd._build_application_kwargs(normalised)) == {"name", "redirect_uris", "authorization_grant_type"}
    else:
        with pytest.raises(dot_cimd.CIMDError):
            our_cimd.normalise_cimd_document(document)


def test_normalise_never_keeps_unknown_grant_types():
    url = "https://clients.example.com/app.json"
    document = public_document(url, grant_types=["authorization_code", "implicit", "password", "urn:example:custom"])
    assert our_cimd.normalise_cimd_document(document)["grant_types"] == ["authorization_code", "refresh_token"]
    with pytest.raises(dot_cimd.CIMDError):
        our_cimd.normalise_cimd_document(public_document(url, grant_types=["implicit"]))


def test_stock_dot_still_refuses(oauth_server, drifted_posture_served, signed_in, documents, settings, caplog):
    """The removal trigger: stock DOT 3.4.1 refuses both fixtures.

    When this fails, DOT accepts such documents itself: delete
    stapel_auth/oauth_server/cimd.py and its setting.
    """
    settings.OAUTH2_PROVIDER = provider_settings(CIMD_METADATA_FETCHER="oauth2_provider.cimd.SafeMetadataFetcher")
    expected = {
        "/stock-multi-grant.json": (MULTI_GRANT, "exactly one non-refresh grant type"),
        "/stock-list-under-singular.json": (LIST_UNDER_SINGULAR, "CIMD clients must be public"),
        "/stock-list-offering.json": (None, "CIMD clients must be public"),
    }
    for path, (fields, reason) in expected.items():
        client_id = documents.url(path)
        document = list_offering_document(client_id) if fields is None else public_document(client_id, **fields)
        documents.json(path, document)
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="oauth2_provider.cimd"):
            response = authorize(signed_in, client_id)
        assert response.status_code == 400, path
        assert registered(client_id) is None, path
        assert any(reason in m for m in resolution_failures(caplog)), resolution_failures(caplog)


# ------------------------------------------------------------ redirect URIs in documents


def test_cimd_redirect_uris_refused(oauth_server, signed_in, documents):
    """A document with any non-loopback http redirect, or a loopback redirect
    with an invalid port, is refused as a whole."""
    refused = {
        "/http-elsewhere.json": ["http://evil.example.net/cb"],
        "/mixed.json": ["https://assistant.example.org/callback", "http://assistant.example.org/callback"],
        "/bad-port.json": ["http://127.0.0.1:99999/callback"],
        "/bad-port-https.json": ["https://assistant.example.org:70000/callback"],
    }
    for path, redirect_uris in refused.items():
        client_id = documents.url(path)
        documents.json(path, public_document(client_id, redirect_uris=redirect_uris))
        _, challenge = pkce_pair()
        response = signed_in.get(
            "/authorize/", authorize_params(client_id, redirect_uri=redirect_uris[0], challenge=challenge)
        )
        assert response.status_code == 400, path
        assert registered(client_id) is None, path

    client_id = documents.url("/loopback.json")
    documents.json(
        "/loopback.json",
        public_document(client_id, redirect_uris=["http://localhost/callback", "http://127.0.0.1/callback"]),
    )
    _, challenge = pkce_pair()
    response = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri="http://127.0.0.1:51234/callback", challenge=challenge)
    )
    assert response.status_code == 200
    assert registered(client_id) is not None


# ------------------------------------------------------------ lifecycle


def _issue(signed_in, client, client_id):
    verifier, challenge = pkce_pair()
    params = authorize_params(client_id, redirect_uri=REDIRECT, challenge=challenge)
    assert signed_in.get("/authorize/", params).status_code == 200  # registers on first sight
    response = approve(signed_in, params)
    code = query(location_of(response))["code"]
    return code, verifier


def _reconfigure(settings, **overrides):
    config = {**CONFIG, **overrides}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": config}
    settings.OAUTH2_PROVIDER = provider_settings(config)


def test_deallowlisted_host_is_dead(oauth_server, signed_in, client, documents, settings):
    """A registered metadata-document client is refused everywhere once its
    host leaves the allowlist, or once CIMD is off, without waiting for the
    row's cache to expire: introspection answers inactive and the token
    exchange invalid_grant too. A suspension: nothing is revoked."""
    from django.test import Client

    from stapel_auth.tests.test_oauth_server_connections import _exchange, _introspect

    delegation = {"DELEGATION_SCOPES": {"read": "files.read"}}
    _reconfigure(settings, **delegation)
    support.make_application(client_id=support.RESOURCE_SERVER_ID, confidential=True, secret=RS_SECRET, redirect_uris=())

    client_id = documents.url("/life.json")
    documents.json("/life.json", public_document(client_id))
    code, verifier = _issue(signed_in, client, client_id)
    app = registered(client_id)
    tokens = exchange(client, app, code, verifier, redirect_uri=REDIRECT).json()
    assert _introspect(tokens["access_token"])["active"] is True
    assert _exchange(tokens["access_token"]).status_code == 200
    pending, pending_verifier = _issue(signed_in, client, client_id)

    def all_refused(label):
        fetched = len(documents.requested)
        _, challenge = pkce_pair()
        response = signed_in.get("/authorize/", authorize_params(client_id, redirect_uri=REDIRECT, challenge=challenge))
        assert response.status_code == 400, (label, "authorize", response.status_code)
        response = approve(signed_in, authorize_params(client_id, redirect_uri=REDIRECT, challenge=challenge))
        assert "code" not in query(location_of(response, "")), (label, "consent POST")
        response = refresh(Client(), app, tokens["refresh_token"])
        assert response.status_code in (400, 401), (label, "refresh", response.status_code)
        assert b"access_token" not in response.content
        response = exchange(Client(), app, pending, pending_verifier, redirect_uri=REDIRECT)
        assert response.status_code in (400, 401), (label, "code exchange", response.status_code)
        response = Client().post("/revoke_token/", {"token": tokens["access_token"], "client_id": client_id})
        assert response.status_code == 401, (label, "revoke", response.status_code)
        assert _introspect(tokens["access_token"]) == {"active": False}, (label, "introspection")
        response = _exchange(tokens["access_token"])
        assert response.status_code == 400 and response.json()["error"] == "invalid_grant", (label, "token exchange")
        assert len(documents.requested) == fetched, (label, "a refused client must not trigger a fetch")

    _reconfigure(settings, CIMD_ALLOWED_HOSTS=["other.example.org"], **delegation)
    all_refused("host removed")
    _reconfigure(settings, CIMD_ENABLED=False, **delegation)
    all_refused("CIMD off")

    # The refusal is policy, not data loss: re-allowed, the family works again.
    _reconfigure(settings, **delegation)
    assert _introspect(tokens["access_token"])["active"] is True
    assert _exchange(tokens["access_token"]).status_code == 200
    response = refresh(Client(), app, tokens["refresh_token"])
    assert response.status_code == 200, response.content


def test_refetch_keeps_issued_bindings(oauth_server, signed_in, client, documents):
    """A refetched document may change redirect URIs and name (DOT behaviour,
    kept). Codes and refresh tokens issued before stay bound to what they were
    issued for: the old redirect URI, the same application row, the resource."""
    from django.utils import timezone
    from oauth2_provider.models import get_access_token_model, get_application_model

    Application = get_application_model()
    moved = "https://moved.example.net/cb"
    client_id = documents.url("/rebind.json")
    documents.json("/rebind.json", public_document(client_id))
    code, verifier = _issue(signed_in, client, client_id)
    app = registered(client_id)
    tokens = exchange(client, app, code, verifier, redirect_uri=REDIRECT).json()
    pending, pending_verifier = _issue(signed_in, client, client_id)

    documents.json("/rebind.json", public_document(client_id, redirect_uris=[moved], client_name="Renamed"))
    Application.objects.filter(pk=app.pk).update(cimd_expires_at=timezone.now() - timezone.timedelta(seconds=1))
    _, challenge = pkce_pair()
    assert signed_in.get("/authorize/", authorize_params(client_id, redirect_uri=moved, challenge=challenge)).status_code == 200
    refetched = registered(client_id)
    assert (refetched.pk, refetched.redirect_uris, refetched.name) == (app.pk, moved, "Renamed")

    # The pending code answers only to the redirect URI it was issued for.
    response = exchange(client, refetched, pending, pending_verifier, redirect_uri=moved)
    assert response.status_code == 400, response.content
    response = exchange(client, refetched, pending, pending_verifier, redirect_uri=REDIRECT)
    assert response.status_code == 200, response.content

    # The refresh token stays with its row and its resource.
    response = refresh(client, refetched, tokens["refresh_token"])
    assert response.status_code == 200, response.content
    row = get_access_token_model().objects.get(token_checksum=checksum(response.json()["access_token"]))
    assert (row.application_id, row.resource) == (app.pk, [RESOURCE])
