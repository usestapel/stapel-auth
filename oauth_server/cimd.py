"""Client ID Metadata Document fetcher (``CIMD_METADATA_FETCHER``).

Delete this module when stock django-oauth-toolkit accepts the documents real
public clients publish: ``tests/test_oauth_server_cimd.py::
test_stock_dot_still_refuses`` fails on that day.

Stock DOT 3.4.1 refuses a document that lists more than one non-refresh grant
type and one whose ``token_endpoint_auth_method`` is not exactly ``"none"``.
This fetcher reuses the stock transport (``super().fetch()``: https only, one
resolution with every address public, connect to that address, no redirects,
size cap) with two additions, and then rewrites the document so stock
validation sees only what this server implements.

Transport additions:

- Before any DNS or socket work, the client_id URL must use the default https
  port (no explicit other port), no userinfo, no fragment.
- ``CIMD_FETCH_TIMEOUT_SECONDS`` is a wall-clock deadline on the whole fetch,
  body included. DOT passes it to urllib3, which applies it per socket read,
  so a body dripped one byte per read held a worker for hours. The deadline is
  set in ``fetch()`` and enforced in ``_read_document()``; it is kept per
  thread, so it holds even if a fetcher instance were shared (DOT builds one
  per fetch). Headers are read before that seam and are still bounded per
  read only.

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

import threading
import time

from oauth2_provider.cimd import CIMDError, SafeMetadataFetcher
from oauth2_provider.settings import oauth2_settings

from .config import cimd_client_id_problem
from .validators import redirect_uri_problem

AUTHORIZATION_CODE = "authorization_code"
NORMALISED_GRANT_TYPES = ["authorization_code", "refresh_token"]

#: The wall-clock deadline of the fetch running on this thread.
_fetch_deadline = threading.local()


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


def _deadline_reader(response, deadline: float):
    """``response.read`` that gives every socket read only what is left of
    *deadline* and gives up when it has passed."""
    read1 = response.read1

    def read(amt=None, *args, **kwargs):
        chunks, size = [], 0
        while amt is None or size < amt:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CIMDError("client_id document was not received within the fetch deadline")
            sock = getattr(getattr(response, "connection", None), "sock", None)
            if sock is not None:
                sock.settimeout(remaining)
            try:
                chunk = read1(None if amt is None else amt - size)
            except OSError as exc:
                raise CIMDError(f"client_id document read failed: {exc}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)

    return read


class NormalisingMetadataFetcher(SafeMetadataFetcher):
    """Stock SSRF-hardened fetch under a wall-clock deadline, then
    :func:`normalise_cimd_document`."""

    def fetch(self, client_id):
        problem = cimd_client_id_problem(client_id)
        if problem:
            raise CIMDError(problem)
        previous = getattr(_fetch_deadline, "value", None)
        _fetch_deadline.value = time.monotonic() + oauth2_settings.CIMD_FETCH_TIMEOUT_SECONDS
        try:
            metadata, max_age = super().fetch(client_id)
        finally:
            _fetch_deadline.value = previous
        return normalise_cimd_document(metadata), max_age

    def _read_document(self, response):
        deadline = getattr(_fetch_deadline, "value", None)
        if deadline is not None:
            response.read = _deadline_reader(response, deadline)
        return super()._read_document(response)
