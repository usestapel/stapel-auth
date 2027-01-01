"""Operator-scoped client registration (RFC 7591).

A POST to ``register_client/`` creates, or returns, ONE shared public client
per set of redirect addresses the operator listed in
``OAUTH_SERVER["DCR_ALLOWED_REDIRECT_URIS"]`` (an exact address -> name
mapping). Every address in the request must be a key by exact string
equality and all of them must carry the same listed name; the assistant's
own ``client_name`` is ignored on purpose, the consent page shows the
operator's name instead.

The client_id is deterministic -- ``"dcr-"`` + the first 40 hex characters
of sha256 over the sorted distinct addresses joined by ``"\\n"`` -- so a
replayed request gives the same answer, and the number of rows is bounded
by the list: E036 allows ten addresses under one name, at most 1,023 sets.

No management access token, no management URL: RFC 7592 is off, and
django-oauth-toolkit's own DCR views stay disabled (``DCR_ENABLED=False``
in ``FIXED``). Pure functions and one exception type; the HTTP view lives
in :mod:`.views`.
"""
from __future__ import annotations

import hashlib
import json
import logging

from .config import listed_name_for_addresses

log = logging.getLogger(__name__)

#: Longest request body the view reads, in bytes. RFC 7591 bodies are tiny
#: (the example in section 3.1 is a few hundred bytes); 16 KiB is ample and
#: matches the CIMD document cap.
MAX_BODY_BYTES = 16 * 1024
#: Smallest and largest number of distinct redirect addresses one request
#: may carry. Duplicates collapse before the cap is checked.
MIN_REDIRECTS = 1
MAX_REDIRECTS = 10
#: Longest refused address written to the log, in characters: the operator
#: reads the log to learn the address of a new assistant.
MAX_LOG_URI_CHARS = 200
MAX_LOG_URIS_PER_REQUEST = 10


class ClientRegistrationError(Exception):
    """A registration request that could not be honoured.

    ``error`` is the RFC 7591 code (``invalid_client_metadata`` or
    ``invalid_redirect_uri``); ``description`` is an ASCII sentence that
    never echoes input; ``status`` is the HTTP status (400 by default).
    """

    def __init__(self, error: str, description: str, *, status: int = 400):
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status = status


def read_request_body(request) -> bytes:
    """Read at most :data:`MAX_BODY_BYTES` + 1 bytes off *request*, whichever
    comes first; the +1 is so a body EXACTLY at the cap is accepted while
    the first byte past it is caught."""
    try:
        return request.read(MAX_BODY_BYTES + 1)
    except Exception:  # noqa: BLE001 - bounded read; any failure is a refusal
        raise ClientRegistrationError(
            "invalid_client_metadata", "Request body could not be read."
        ) from None


def parse_metadata_body(request) -> dict:
    """The JSON object in the request body, bounded by MAX_BODY_BYTES.

    Refused: a body past the cap; a body that is not UTF-8; a body that is
    not a JSON object (including too-deeply nested JSON that raises
    ``RecursionError``).
    """
    raw = read_request_body(request)
    if len(raw) > MAX_BODY_BYTES:
        raise ClientRegistrationError(
            "invalid_client_metadata", "Request body is too long."
        )
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ClientRegistrationError(
            "invalid_client_metadata", "Request body must be UTF-8 encoded."
        ) from None
    try:
        data = json.loads(decoded)
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise ClientRegistrationError(
            "invalid_client_metadata", "Request body must be a JSON object."
        ) from None
    if not isinstance(data, dict):
        raise ClientRegistrationError(
            "invalid_client_metadata", "Request body must be a JSON object."
        )
    return data


def _check_grant_types(metadata: dict) -> None:
    """RFC 7591 §2: grant_types absent or null means ``["authorization_code"]``.
    When present it must be a list of strings that contains
    ``authorization_code``; other grants are dropped silently, as
    ``cimd.normalise_cimd_document`` does for CIMD."""
    grant_types = metadata.get("grant_types")
    if grant_types is None:
        return
    if not isinstance(grant_types, list) or not all(isinstance(g, str) for g in grant_types):
        raise ClientRegistrationError(
            "invalid_client_metadata", "grant_types must be a list of strings."
        )
    if "authorization_code" not in grant_types:
        raise ClientRegistrationError(
            "invalid_client_metadata", "grant_types must include 'authorization_code'."
        )


def _check_response_types(metadata: dict) -> None:
    """RFC 7591 §2: response_types absent or null means ``["code"]``. When
    present it must be a list of strings that contains ``code``."""
    response_types = metadata.get("response_types")
    if response_types is None:
        return
    if not isinstance(response_types, list) or not all(isinstance(r, str) for r in response_types):
        raise ClientRegistrationError(
            "invalid_client_metadata", "response_types must be a list of strings."
        )
    if "code" not in response_types:
        raise ClientRegistrationError(
            "invalid_client_metadata", "response_types must include 'code'."
        )


def _check_redirect_uris(metadata: dict) -> list[str]:
    """Extract and check the request's ``redirect_uris`` (type, count,
    string shape). Returns the list with duplicates collapsed, kept in
    the order they were presented for the log line."""
    redirect_uris = metadata.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not all(isinstance(uri, str) for uri in redirect_uris):
        raise ClientRegistrationError(
            "invalid_redirect_uri", "redirect_uris must be a list of strings."
        )
    distinct = list(dict.fromkeys(redirect_uris))  # keep first-seen order
    if not (MIN_REDIRECTS <= len(distinct) <= MAX_REDIRECTS):
        raise ClientRegistrationError(
            "invalid_redirect_uri",
            f"redirect_uris must hold between {MIN_REDIRECTS} and {MAX_REDIRECTS} "
            "distinct addresses.",
        )
    return distinct


def validate_metadata(metadata: dict, config: dict) -> tuple[list[str], str]:
    """(sorted distinct addresses, the one listed name) for an acceptable
    request.

    Order of refusal: redirect_uris shape first (an
    ``invalid_redirect_uri`` refusal), then grant_types, then response_types
    (both ``invalid_client_metadata``). One unlisted address refuses the
    whole request. The refused addresses are logged for the operator; what
    a request claims is not proof of whose address it is.
    """
    distinct = _check_redirect_uris(metadata)

    refused = [uri for uri in distinct if uri not in config.get("DCR_ALLOWED_REDIRECT_URIS", {})]
    if refused:
        for uri in refused[:MAX_LOG_URIS_PER_REQUEST]:
            log.info(
                "oauth_server: registration refused for unlisted address %r",
                uri[:MAX_LOG_URI_CHARS],
            )
        raise ClientRegistrationError(
            "invalid_redirect_uri",
            "One or more redirect_uris are not listed here.",
        )

    name = listed_name_for_addresses(config, distinct)
    if name is None:
        # Every address is listed but they carry two or more names.
        log.info(
            "oauth_server: registration refused for listed addresses under different names: %r",
            [uri[:MAX_LOG_URI_CHARS] for uri in distinct],
        )
        raise ClientRegistrationError(
            "invalid_redirect_uri",
            "All redirect_uris must belong to the same listed client.",
        )

    _check_grant_types(metadata)
    _check_response_types(metadata)
    return sorted(distinct), name


def compute_client_id(sorted_addresses: list[str]) -> str:
    """The deterministic client_id for *sorted_addresses*.

    ``"dcr-"`` + sha256 of the addresses joined by ``"\\n"``, truncated to
    40 hex characters. 40 hex = 160 bits: ample for uniqueness of an
    operator-bounded set, and the whole id fits in Application.client_id
    (``max_length=255``) alongside the ``"dcr-"`` prefix.
    """
    digest = hashlib.sha256("\n".join(sorted_addresses).encode("utf-8")).hexdigest()
    return "dcr-" + digest[:40]


def store_addresses_string(sorted_addresses: list[str]) -> str:
    """The value stored in ``Application.redirect_uris`` (space-separated)."""
    return " ".join(sorted_addresses)


def client_row(sorted_addresses: list[str], listed_name: str):
    """Return the shared row for *sorted_addresses*, creating it if none
    exists. The ``get_or_create`` path catches the race where two
    workers race on the same address set: the loser's INSERT raises
    IntegrityError and Django re-reads the row the winner wrote.

    A row found under the computed id that is not ours (source DCR,
    public, authorization-code, the same address set) is a refusal,
    never repaired, never reused: the operator should see it, so the
    log level is error.

    The default ``client_secret`` django-oauth-toolkit generates (random
    and hashed on save) is left in place: an empty stored secret would
    let any caller authenticate as this client, whatever its own type
    says. No ``full_clean()``: every stored value is the operator's and
    E036 judged it at boot (an address past the column length would
    turn ``full_clean`` into a 500 here).
    """
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    client_id = compute_client_id(sorted_addresses)
    stored_uris = store_addresses_string(sorted_addresses)

    application, _created = Application.objects.get_or_create(
        client_id=client_id,
        defaults={
            "client_type": Application.CLIENT_PUBLIC,
            "authorization_grant_type": Application.GRANT_AUTHORIZATION_CODE,
            "redirect_uris": stored_uris,
            "registration_source": Application.RegistrationSource.DCR,
            "name": listed_name,
            "user": None,
        },
    )
    if (
        application.registration_source != Application.RegistrationSource.DCR
        or application.client_type != Application.CLIENT_PUBLIC
        or application.authorization_grant_type != Application.GRANT_AUTHORIZATION_CODE
        or sorted(application.redirect_uris.split()) != sorted_addresses
    ):
        log.error(
            "oauth_server: registration id %r is held by an incompatible row",
            client_id,
        )
        raise ClientRegistrationError(
            "invalid_client_metadata",
            "This client identifier is already held by an incompatible row.",
        )
    return application


def response_payload(application, sorted_addresses: list[str], listed_name: str) -> dict:
    """The RFC 7591 §3.2.1 response body.

    Never a ``client_secret`` (public client; the stored secret is an
    internal mask that stops someone from "authenticating" as this id --
    the client must never see it). Never a registration access token or
    management URL: RFC 7592 is off here.

    ``client_id_issued_at`` uses :meth:`datetime.timestamp`, which is
    correct whether ``USE_TZ`` is on or off: an aware datetime is read
    as UTC, a naive one as local time, both yielding a POSIX second.
    """
    return {
        "client_id": application.client_id,
        "client_id_issued_at": int(application.created.timestamp()),
        "client_name": listed_name,
        "redirect_uris": list(sorted_addresses),
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
