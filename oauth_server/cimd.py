"""Client ID Metadata Document fetcher (``CIMD_METADATA_FETCHER``).

Delete this module when stock django-oauth-toolkit accepts the documents real
public clients publish: ``tests/test_oauth_server_cimd.py::
test_stock_dot_still_refuses`` fails on that day.

Stock DOT 3.4.1 refuses a document that lists more than one non-refresh grant
type and one whose ``token_endpoint_auth_method`` is not exactly ``"none"``.
This fetcher reuses the stock transport unchanged (``super().fetch()``: https
only, one resolution with every address public, connect to that address, no
redirects, one deadline, size cap) and then rewrites the document so stock
validation sees only what this server implements:

- ``grant_types`` becomes ``["authorization_code", "refresh_token"]`` if and
  only if the document allows ``authorization_code`` (RFC 7591 §2: an absent
  ``grant_types`` means ``["authorization_code"]``). Anything else is
  dropped, ``implicit`` included. No ``authorization_code``: refused.
- ``token_endpoint_auth_method`` becomes ``"none"`` only when the document
  itself offers ``"none"`` (a string, or a list containing it). Absent or any
  other value: refused, because an absent value means ``client_secret_basic``
  (RFC 7591 §2) and a metadata-document client has no secret.
"""
from __future__ import annotations

from oauth2_provider.cimd import CIMDError, SafeMetadataFetcher

AUTHORIZATION_CODE = "authorization_code"
NORMALISED_GRANT_TYPES = ["authorization_code", "refresh_token"]


def normalise_cimd_document(metadata: dict) -> dict:
    """Rewrite a fetched document for stock validation, or raise ``CIMDError``."""
    document = dict(metadata)

    grant_types = document.get("grant_types", [AUTHORIZATION_CODE])
    if not isinstance(grant_types, list) or not all(isinstance(g, str) for g in grant_types):
        raise CIMDError("grant_types must be an array of strings")
    if AUTHORIZATION_CODE not in grant_types:
        raise CIMDError("client metadata does not allow the authorization_code grant")
    document["grant_types"] = list(NORMALISED_GRANT_TYPES)

    offered = document.get("token_endpoint_auth_method")
    if isinstance(offered, str):
        offered = [offered]
    if not isinstance(offered, list) or "none" not in offered:
        raise CIMDError("client metadata does not offer token_endpoint_auth_method 'none'")
    document["token_endpoint_auth_method"] = "none"

    return document


class NormalisingMetadataFetcher(SafeMetadataFetcher):
    """Stock SSRF-hardened fetch, then :func:`normalise_cimd_document`."""

    def fetch(self, client_id):
        metadata, max_age = super().fetch(client_id)
        return normalise_cimd_document(metadata), max_age
