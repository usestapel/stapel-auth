"""Client ID Metadata Document fetcher (``CIMD_METADATA_FETCHER``).

Delete this module when stock django-oauth-toolkit accepts the documents real
public clients publish (``tests/test_oauth_server_cimd.py::
test_stock_dot_still_refuses`` fails on that day) and bounds the whole fetch
by one deadline (``test_cimd_ssrf_slow_headers``).

Stock DOT 3.4.1 refuses a document that lists more than one non-refresh grant
type and one whose ``token_endpoint_auth_method`` is not exactly ``"none"``,
and bounds its fetch per socket read only. This fetcher keeps DOT's URL
validation and address checks and its document reading, owns the connection
so one deadline bounds all of it, and then rewrites the document so stock
validation sees only what this server implements.

Transport:

- Before any DNS or socket work, the client_id URL must use the default https
  port (no explicit other port), no userinfo, no fragment; then DOT's own
  ``_validate_client_id_url``.
- DNS through DOT's ``_resolve_and_validate``: one resolution, every address
  public or the host is refused. Resolution itself is bounded by the system
  resolver, not by the deadline (bounding it would take a thread per fetch);
  a resolution that ends past the deadline refuses the fetch before any
  connection.
- Connect to the validated address (SNI, certificate and ``Host`` use the
  hostname), no redirects, no retries, DOT's ``_read_document`` (status,
  content type, size cap, JSON object).
- ``CIMD_FETCH_TIMEOUT_SECONDS`` is ONE wall-clock deadline over connect, TLS
  handshake, response headers and body: every socket wait gets only what is
  left of it (:class:`DeadlineHTTPSConnection`). urllib3's own timeouts apply
  per read, so headers or a body dripped one byte per read held a worker for
  as long as the sender liked.

Document rewriting:

- ``grant_types`` becomes ``["authorization_code", "refresh_token"]`` if and
  only if the document allows ``authorization_code`` (RFC 7591 §2: an absent
  ``grant_types`` means ``["authorization_code"]``). Anything else is
  dropped, ``implicit`` included. No ``authorization_code``: refused.
- ``token_endpoint_auth_method`` becomes ``"none"`` only when the document
  itself offers ``"none"``: as the singular value, inside a list under that
  key, or inside ``token_endpoint_auth_methods_supported``. A document whose
  singular value is a method this server does not implement (such as
  ``private_key_jwt``) but whose list offers ``none`` is registered as a
  public client with PKCE: an explicit downgrade, since no other method is
  implemented. ``jwks_uri`` and ``token_endpoint_auth_signing_alg`` are not
  read; DOT's upsert stores only the name, redirect URIs and grant type.
  Neither field offering ``none``, or a malformed list field: refused (an
  absent method means ``client_secret_basic``, RFC 7591 §2).
- Every redirect URI must be acceptable here: ``http`` only on a loopback
  host, a valid port. One bad URI refuses the whole document.
"""
from __future__ import annotations

import io
import ssl
import time
from http.client import HTTPResponse

import urllib3
from oauth2_provider import cimd as dot_cimd
from oauth2_provider.cimd import CIMDError, SafeMetadataFetcher
from oauth2_provider.settings import oauth2_settings
from urllib3.connection import HTTPSConnection

from .config import cimd_client_id_problem
from .validators import redirect_uri_problem

AUTHORIZATION_CODE = "authorization_code"
NORMALISED_GRANT_TYPES = ["authorization_code", "refresh_token"]

SUPPORTED_METHODS_FIELD = "token_endpoint_auth_methods_supported"


def offered_auth_methods(document: dict) -> list[str]:
    """Every client authentication method the document offers.

    The singular ``token_endpoint_auth_method`` (a string, or a list under
    that key), plus the list ``token_endpoint_auth_methods_supported``. A
    malformed list field refuses the document.
    """
    offered = []
    singular = document.get("token_endpoint_auth_method")
    if isinstance(singular, str):
        offered.append(singular)
    elif isinstance(singular, list) and all(isinstance(m, str) for m in singular):
        offered.extend(singular)
    if SUPPORTED_METHODS_FIELD in document:
        supported = document[SUPPORTED_METHODS_FIELD]
        if not isinstance(supported, list) or not all(isinstance(m, str) for m in supported):
            raise CIMDError(f"{SUPPORTED_METHODS_FIELD} must be an array of strings")
        offered.extend(supported)
    return offered


def normalise_cimd_document(metadata: dict) -> dict:
    """Rewrite a fetched document for stock validation, or raise ``CIMDError``."""
    document = dict(metadata)

    grant_types = document.get("grant_types", [AUTHORIZATION_CODE])
    if not isinstance(grant_types, list) or not all(isinstance(g, str) for g in grant_types):
        raise CIMDError("grant_types must be an array of strings")
    if AUTHORIZATION_CODE not in grant_types:
        raise CIMDError("client metadata does not allow the authorization_code grant")
    document["grant_types"] = list(NORMALISED_GRANT_TYPES)

    if "none" not in offered_auth_methods(document):
        raise CIMDError("client metadata does not offer token_endpoint_auth_method 'none'")
    document["token_endpoint_auth_method"] = "none"

    redirect_uris = document.get("redirect_uris")
    if isinstance(redirect_uris, list):
        for uri in redirect_uris:
            problem = redirect_uri_problem(uri) if isinstance(uri, str) else None
            if problem:
                raise CIMDError(problem)

    return document


class _DeadlineSocketReader(io.RawIOBase):
    """Raw reader over a connected socket: each read waits at most what is
    left of the deadline, and none starts after it."""

    def __init__(self, sock, deadline: float, stock_file):
        self._sock = sock
        self._deadline = deadline
        # The file http.client opened holds the socket's io reference: the
        # descriptor stays open until this reader is closed, as with it.
        self._stock_file = stock_file

    def readable(self):
        return True

    def close(self):
        if not self.closed:
            self._stock_file.close()
        super().close()

    def readinto(self, buffer):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("client_id document fetch deadline passed")
        self._sock.settimeout(remaining)
        return self._sock.recv_into(buffer)


class _DeadlineHTTPResponse(HTTPResponse):
    """``http.client`` response that reads status, headers and body through
    :class:`_DeadlineSocketReader`."""

    deadline: float = 0.0

    def __init__(self, sock, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        self.fp = io.BufferedReader(_DeadlineSocketReader(sock, self.deadline, self.fp))


class DeadlineHTTPSConnection(HTTPSConnection):
    """urllib3 connection under one wall-clock deadline (``deadline=``,
    ``time.monotonic()`` based): connect and the TLS handshake get what is
    left of it, and so does every read of the response."""

    def __init__(self, *args, deadline: float, **kwargs):
        super().__init__(*args, **kwargs)
        self._deadline = deadline
        self.response_class = type("BoundResponse", (_DeadlineHTTPResponse,), {"deadline": deadline})

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise urllib3.exceptions.ConnectTimeoutError(self, "client_id document fetch deadline passed")
        return remaining

    def _new_conn(self):
        self.timeout = self._remaining()
        sock = super()._new_conn()
        # The TLS handshake that follows is bounded by this socket timeout.
        sock.settimeout(self._remaining())
        return sock


class DeadlineConnectionPool(urllib3.HTTPSConnectionPool):
    ConnectionCls = DeadlineHTTPSConnection


class NormalisingMetadataFetcher(SafeMetadataFetcher):
    """DOT's URL and address checks and document reading over a connection
    under one wall-clock deadline, then :func:`normalise_cimd_document`."""

    def fetch(self, client_id):
        problem = cimd_client_id_problem(client_id)
        if problem:
            raise CIMDError(problem)
        deadline = time.monotonic() + oauth2_settings.CIMD_FETCH_TIMEOUT_SECONDS
        parsed = dot_cimd._validate_client_id_url(client_id)
        port = parsed.port or 443
        addresses = dot_cimd._resolve_and_validate(parsed.hostname, port)
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        headers = {"Host": parsed.netloc, "Accept": "application/json, application/*+json"}
        ssl_context = ssl.create_default_context()
        last_error = None
        for address in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last_error = last_error or "fetch deadline passed"
                break
            pool = DeadlineConnectionPool(
                host=address,
                port=port,
                timeout=urllib3.Timeout(connect=remaining, read=remaining),
                retries=False,
                maxsize=1,
                ssl_context=ssl_context,
                server_hostname=parsed.hostname,
                deadline=deadline,
            )
            try:
                response = pool.urlopen("GET", path, headers=headers, redirect=False, preload_content=False)
                try:
                    metadata, max_age = self._read_document(response)
                finally:
                    response.release_conn()
            except (urllib3.exceptions.HTTPError, OSError) as exc:
                last_error = exc
                continue
            finally:
                pool.close()
            return normalise_cimd_document(metadata), max_age
        raise CIMDError(f"could not fetch client_id document: {last_error}")
