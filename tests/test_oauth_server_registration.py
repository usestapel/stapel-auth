"""Authorization server: listed-address client registration (RFC 7591).

Off while ``DCR_ALLOWED_REDIRECT_URIS`` is empty (the default): ``register_client/``
answers 404 for every method and the RFC 8414 document carries no
``registration_endpoint``. On: one shared public row per listed address
set, deterministic ``client_id``, and admission that tracks the setting.

Hosts are ``assistant.example``-style; one test replays the request shape
of a real assistant (Mistral Le Chat) as public reports show it.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402

from stapel_auth.oauth_server import registration  # noqa: E402
from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    CONFIG,
    ISSUER,
    RESOURCE_SERVER_ID,
    answer,
    answered_location,
    authorize_params,
    make_application,
    pkce_pair,
    provider_settings,
    query,
)


oauth_server = support.oauth_server
signed_in = support.signed_in
user = support.user

pytestmark = pytest.mark.django_db


# Real vendor hosts are named only in the Mistral replay test below;
# everything else uses ``assistant.example``.
LISTED_URI = "https://assistant.example/oauth/callback"
OTHER_URI = "https://assistant.example/oauth/callback2"
THIRD_URI = "https://other.assistant.example/callback"
LISTED_NAME = "Example Assistant"
OTHER_NAME = "Second Assistant"


# ------------------------------------------------------------ helpers


def _config_with(settings, mapping: dict, **extra):
    """Reconfigure the server with *mapping* and run the test URLconf."""
    updated = {**CONFIG, "DCR_ALLOWED_REDIRECT_URIS": dict(mapping), **extra}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": updated}
    settings.OAUTH2_PROVIDER = provider_settings(updated)


def _register(body, content_type="application/json"):
    raw = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return Client().post("/register_client/", data=raw, content_type=content_type)


def _error(response) -> str:
    return json.loads(response.content).get("error", "")


def _resource_server():
    from stapel_auth.tests.test_oauth_server_connections import RS_SECRET

    make_application(
        client_id=RESOURCE_SERVER_ID,
        confidential=True,
        secret=RS_SECRET,
        redirect_uris=(),
    )


def _row(client_id: str):
    from oauth2_provider.models import get_application_model

    return get_application_model().objects.filter(client_id=client_id).first()


def _row_count() -> int:
    from oauth2_provider.models import get_application_model

    return get_application_model().objects.count()


# ------------------------------------------------------------ off-by-default


def test_off_by_default_register_client_route_answers_404_to_every_method(oauth_server):
    client = Client()
    assert client.get("/register_client/").status_code == 404
    assert _error(client.post("/register_client/", data=b"{}", content_type="application/json")) == "not_found"
    assert client.post("/register_client/", data=b"{}", content_type="application/json").status_code == 404


def test_off_by_default_metadata_has_no_registration_endpoint(oauth_server):
    data = Client().get("/.well-known/oauth-authorization-server").json()
    assert "registration_endpoint" not in data


def test_off_by_default_metadata_is_byte_identical_to_one_without_the_key(oauth_server, settings):
    base = Client().get("/.well-known/oauth-authorization-server").content
    # The key explicitly set to {} (the default): same body.
    _config_with(settings, {})
    same = Client().get("/.well-known/oauth-authorization-server").content
    assert same == base


# ------------------------------------------------------------ on: metadata and GET


def test_on_metadata_advertises_registration_endpoint(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = Client().get("/.well-known/oauth-authorization-server").json()
    assert data["registration_endpoint"] == ISSUER + "/register_client/"


def test_on_metadata_url_uses_issuer_not_host(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = Client().get("/.well-known/oauth-authorization-server", HTTP_HOST="evil.example").json()
    assert data["registration_endpoint"].startswith(ISSUER)
    assert "evil.example" not in data["registration_endpoint"]


def test_on_get_answers_405(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = Client().get("/register_client/")
    assert response.status_code == 405


# ------------------------------------------------------------ happy path


def _post_register(addresses, **extra):
    body = {"redirect_uris": list(addresses), **extra}
    return _register(body)


def test_listed_address_registers_and_returns_201(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([LISTED_URI])
    assert response.status_code == 201
    data = response.json()
    assert data["client_name"] == LISTED_NAME
    assert data["redirect_uris"] == [LISTED_URI]
    assert data["grant_types"] == ["authorization_code", "refresh_token"]
    assert data["response_types"] == ["code"]
    assert data["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in data
    assert "registration_access_token" not in data
    assert "registration_client_uri" not in data
    assert "no-store" in response["Cache-Control"]
    assert isinstance(data["client_id_issued_at"], int)
    expected_id = registration.compute_client_id(sorted([LISTED_URI]))
    assert data["client_id"] == expected_id


def test_consent_after_registration_answers_with_a_code(oauth_server, settings, signed_in):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = _post_register([LISTED_URI]).json()
    client_id = data["client_id"]
    # Authorize: the consent page shows the listed name and the return host
    # and never anything the client sent.
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    )
    assert page.status_code == 200
    html = page.content.decode()
    assert LISTED_NAME in html
    assert "assistant.example" in html
    # Consent and code
    answer_response = answer(signed_in, page, action="allow")
    location = answered_location(answer_response)
    answered = query(location)
    assert "code" in answered, answered


def test_public_client_token_then_refresh_then_revoke(oauth_server, settings, signed_in, client):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = _post_register([LISTED_URI]).json()
    client_id = data["client_id"]
    verifier, challenge = pkce_pair()
    params = authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    page = signed_in.get("/authorize/", params)
    assert page.status_code == 200
    response = answer(signed_in, page, action="allow")
    answered = query(answered_location(response))
    assert "code" in answered, answered
    # Token: no secret, public client
    token_response = Client().post(
        "/token/",
        {
            "grant_type": "authorization_code",
            "code": answered["code"],
            "redirect_uri": LISTED_URI,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert token_response.status_code == 200, token_response.content
    tokens = token_response.json()
    assert "access_token" in tokens and "refresh_token" in tokens
    # Refresh
    rotated = Client().post(
        "/token/",
        {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
    )
    assert rotated.status_code == 200, rotated.content
    # Revoke the rotated refresh token
    revoked = Client().post(
        "/revoke_token/", {"token": rotated.json()["refresh_token"], "client_id": client_id}
    )
    assert revoked.status_code == 200


def test_consent_page_shows_listed_name_not_client_name(oauth_server, settings, signed_in):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    # Register with a client_name the client chose: nothing the client sends
    # reaches the page.
    lying_name = "Rogue Assistant – trust me"
    data = _post_register([LISTED_URI], client_name=lying_name).json()
    client_id = data["client_id"]
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    )
    assert page.status_code == 200
    html = page.content.decode()
    assert LISTED_NAME in html
    assert lying_name not in html
    # Nothing the client sent is stored: the row's ``name``
    # is the listed name, not ``client_name`` from the request body.
    row = _row(client_id)
    assert row.name == LISTED_NAME
    # The "name the application gives itself" section is omitted for DCR
    # rows: the operator's name is the one signal. The CSS
    # declares ``.sa-claimed`` for the styling block, so only the rendered
    # ``<div class="sa-row sa-claimed">`` is the marker of an added row.
    assert 'class="sa-row sa-claimed"' not in html


# ------------------------------------------------------------ one row / deterministic id


def test_twenty_registrations_give_one_row_and_no_secret(oauth_server, settings):
    from django.contrib.auth.hashers import check_password

    _config_with(settings, {LISTED_URI: LISTED_NAME})
    ids = set()
    for k in range(20):
        response = _post_register(
            [LISTED_URI], client_name=f"Pretender {k}", software_id=f"sw-{k}"
        )
        assert response.status_code == 201
        data = response.json()
        assert "client_secret" not in data
        ids.add(data["client_id"])
    assert len(ids) == 1
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    rows = Application.objects.filter(registration_source=Application.RegistrationSource.DCR)
    assert rows.count() == 1
    row = rows[0]
    # The toolkit hashes the secret on save, so a stored empty secret is a
    # non-empty string too: what matters is that ``""`` does not verify.
    assert row.client_secret, "client_secret column must hold a hash"
    assert not check_password("", row.client_secret), (
        "empty secret must not verify against the stored hash"
    )


def test_token_endpoint_refuses_basic_auth_with_empty_secret(oauth_server, settings):
    """A caller that presents the client_id with an empty secret via HTTP
    Basic must not authenticate as this public client: 401
    ``invalid_client``, not a refusal of the code (``invalid_grant``),
    which would mean that the client was accepted."""
    import base64

    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = _post_register([LISTED_URI]).json()
    client_id = data["client_id"]
    header = "Basic " + base64.b64encode(f"{client_id}:".encode()).decode()
    response = Client().post(
        "/token/",
        {"grant_type": "authorization_code", "code": "nope"},
        HTTP_AUTHORIZATION=header,
    )
    assert response.status_code == 401, response.content
    assert _error(response) == "invalid_client"


def test_two_addresses_under_one_name_register_together_and_sort_is_stable(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME, OTHER_URI: LISTED_NAME})
    first = _post_register([LISTED_URI, OTHER_URI]).json()
    second = _post_register([OTHER_URI, LISTED_URI]).json()
    assert first["client_id"] == second["client_id"]
    assert first["redirect_uris"] == sorted([LISTED_URI, OTHER_URI])
    assert second["redirect_uris"] == first["redirect_uris"]


def test_two_names_across_addresses_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME, OTHER_URI: OTHER_NAME})
    before = _row_count()
    response = _post_register([LISTED_URI, OTHER_URI])
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"
    assert _row_count() == before


# ------------------------------------------------------------ refusals (no row made)


@pytest.mark.parametrize(
    "addresses,reason",
    [
        pytest.param(["https://stranger.example/callback"], "unlisted"),
        pytest.param([LISTED_URI.replace("/callback", "/other")], "host with another path"),
        pytest.param([LISTED_URI + "/"], "trailing slash"),
        pytest.param([LISTED_URI + "?x=1"], "added query"),
        pytest.param([LISTED_URI.upper()], "other case"),
        pytest.param(["http://assistant.example/oauth/callback"], "http"),
        pytest.param(["http://127.0.0.1:8000/callback"], "loopback"),
        pytest.param(["myapp://oauth/callback"], "private scheme"),
        pytest.param([LISTED_URI, "https://stranger.example/callback"], "listed + unlisted"),
    ],
)
def test_refused_addresses_leave_no_row(oauth_server, settings, addresses, reason):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    before = _row_count()
    response = _post_register(addresses)
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"
    assert _row_count() == before


def test_empty_list_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([])
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"


def test_listed_host_wrong_path_is_refused_by_exact_address_check(oauth_server, settings):
    """An address whose HOST matches a listed entry but whose PATH does
    not is refused by the address check, so the refusal
    description names "not listed here" rather than "must belong to the
    same listed client" (the name-mismatch branch)."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([LISTED_URI.replace("/callback", "/other")])
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"
    description = json.loads(response.content).get("error_description", "")
    assert "not listed here" in description, description


def test_string_instead_of_list_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _register({"redirect_uris": LISTED_URI})
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"


def test_non_string_entry_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _register({"redirect_uris": [LISTED_URI, 42]})
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"


def test_eleven_entries_refused(oauth_server, settings):
    """Refused by the length of the request, before the list is asked."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([f"https://assistant.example/callback{n}" for n in range(11)])
    assert response.status_code == 400
    assert _error(response) == "invalid_redirect_uri"
    assert "between 1 and 10" in response.json()["error_description"]


def test_a_repeated_address_counts_once(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([LISTED_URI] * (registration.MAX_REDIRECTS + 1))
    assert response.status_code == 201, response.content
    assert response.json()["redirect_uris"] == [LISTED_URI]


def test_no_authorization_code_grant_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([LISTED_URI], grant_types=["client_credentials"])
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_response_types_token_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _post_register([LISTED_URI], response_types=["token"])
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_array_body_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _register(b"[]")
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_broken_json_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _register(b"{not json")
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_sixteen_kib_plus_one_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    # A body that LOOKS like a valid object but is 16 KiB + 1 bytes long.
    filler = "a" * (registration.MAX_BODY_BYTES - len('{"redirect_uris":["x"],"pad":""}') + 1)
    body = '{"redirect_uris":["x"],"pad":"' + filler + '"}'
    assert len(body.encode("utf-8")) == registration.MAX_BODY_BYTES + 1
    response = _register(body.encode("utf-8"))
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_deeply_nested_brackets_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    # 8 000 open + 8 000 close = 16 000 bytes < MAX_BODY_BYTES (16 KiB):
    # the body fits under the size cap, so the refusal is the RecursionError
    # (or the JSONDecodeError when the parser is not recursive) that json.loads
    # raises when the nesting exceeds the interpreter's limit.
    body = b"[" * 8_000 + b"]" * 8_000
    assert len(body) <= registration.MAX_BODY_BYTES
    response = _register(body)
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_json_recursion_error_is_refused_deterministically(oauth_server, settings, monkeypatch):
    """The nesting depth at which ``json.loads`` raises ``RecursionError``
    differs between Python versions, so this test raises it itself:
    the module's ``json`` is replaced, other callers keep theirs."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})

    class FakeJson:
        JSONDecodeError = json.JSONDecodeError

        @staticmethod
        def loads(*a, **kw):
            raise RecursionError("too deep")

    monkeypatch.setattr(registration, "json", FakeJson)
    response = _register(b'{"redirect_uris":[]}')
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_nul_byte_body_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _register(b"{\x00}")
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_lone_surrogate_in_body_refused(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    # A lone surrogate as raw bytes (UTF-8 encoding would refuse it; as
    # WTF-8-style bytes it is not valid UTF-8).
    response = _register(b'{"redirect_uris":["\xed\xa0\x80"]}')
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


# ------------------------------------------------------------ authorize with query suffix


def test_authorize_with_query_suffix_is_refused(oauth_server, settings, signed_in):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    _post_register([LISTED_URI]).json()
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(
            registration.compute_client_id([LISTED_URI]),
            redirect_uri=LISTED_URI + "?x=1",
            challenge=challenge,
        )
    )
    assert page.status_code == 400
    assert "Location" not in page


# ------------------------------------------------------------ suspension when listing changes


def test_delisting_suspends_everywhere(oauth_server, settings, signed_in, client):
    from stapel_auth.tests.test_oauth_server_connections import _introspect, _exchange

    _config_with(settings, {LISTED_URI: LISTED_NAME}, DELEGATION_SCOPES={"read": "files.read"})
    _resource_server()
    data = _post_register([LISTED_URI]).json()
    client_id = data["client_id"]
    verifier, challenge = pkce_pair()
    params = authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    page = signed_in.get("/authorize/", params)
    assert page.status_code == 200
    response = answer(signed_in, page, action="allow")
    code = query(answered_location(response))["code"]
    token_response = Client().post(
        "/token/",
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": LISTED_URI,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert token_response.status_code == 200, token_response.content
    tokens = token_response.json()
    assert _introspect(tokens["access_token"])["active"] is True
    # Delist
    _config_with(settings, {}, DELEGATION_SCOPES={"read": "files.read"})
    # authorize refuses; the POST cannot obtain a code
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    )
    assert page.status_code == 400
    # refresh refuses
    refused = Client().post(
        "/token/",
        {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
    )
    assert refused.status_code in (400, 401)
    # introspection says inactive; token exchange refuses
    assert _introspect(tokens["access_token"]) == {"active": False}
    assert _exchange(tokens["access_token"]).status_code == 400
    # re-list restores the same row's family
    _config_with(settings, {LISTED_URI: LISTED_NAME}, DELEGATION_SCOPES={"read": "files.read"})
    assert _introspect(tokens["access_token"])["active"] is True
    restored = Client().post(
        "/token/",
        {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
    )
    assert restored.status_code == 200, restored.content


@pytest.mark.parametrize("left", [LISTED_URI, OTHER_URI], ids=["first-left", "second-left"])
def test_one_of_two_addresses_taken_off_suspends(oauth_server, settings, signed_in, client, left):
    _config_with(settings, {LISTED_URI: LISTED_NAME, OTHER_URI: LISTED_NAME})
    data = _post_register([LISTED_URI, OTHER_URI]).json()
    client_id = data["client_id"]
    # Take one address off; the row's set no longer matches the listed set
    # under one name -> admission refused, whichever of the two is left.
    _config_with(settings, {left: LISTED_NAME})
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=left, challenge=challenge)
    )
    assert page.status_code == 400


# ------------------------------------------------------------ foreign rows under the id


def test_foreign_row_under_the_computed_id_is_not_handed_out(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    client_id = registration.compute_client_id([LISTED_URI])
    # Plant a CIMD row under that id.
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    Application.objects.create(
        client_id=client_id,
        name="stranger",
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=LISTED_URI,
        registration_source=Application.RegistrationSource.CIMD,
        user=None,
    )
    response = _post_register([LISTED_URI])
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_dcr_row_with_other_addresses_under_the_id_is_not_handed_out(oauth_server, settings):
    _config_with(settings, {LISTED_URI: LISTED_NAME, OTHER_URI: LISTED_NAME})
    client_id = registration.compute_client_id([LISTED_URI])
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    Application.objects.create(
        client_id=client_id,
        name=LISTED_NAME,
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        # Wrong address set (extra address)
        redirect_uris=f"{LISTED_URI} {OTHER_URI}",
        registration_source=Application.RegistrationSource.DCR,
        user=None,
    )
    response = _post_register([LISTED_URI])
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_dcr_row_with_wrong_client_type_under_the_id_is_not_handed_out(oauth_server, settings):
    """A confidential DCR row under the computed id does not pass the
    "is it ours" check even though its source and addresses match."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    client_id = registration.compute_client_id([LISTED_URI])
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    Application.objects.create(
        client_id=client_id,
        name=LISTED_NAME,
        client_type=Application.CLIENT_CONFIDENTIAL,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=LISTED_URI,
        registration_source=Application.RegistrationSource.DCR,
        user=None,
    )
    response = _post_register([LISTED_URI])
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


def test_dcr_row_with_wrong_grant_type_under_the_id_is_not_handed_out(oauth_server, settings):
    """A DCR row under the computed id with a non-authorization-code grant
    does not pass the "is it ours" check."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    client_id = registration.compute_client_id([LISTED_URI])
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    Application.objects.create(
        client_id=client_id,
        name=LISTED_NAME,
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
        redirect_uris=LISTED_URI,
        registration_source=Application.RegistrationSource.DCR,
        user=None,
    )
    response = _post_register([LISTED_URI])
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


# ------------------------------------------------------------ consent page / renaming


def test_renamed_entry_changes_the_consent_page(oauth_server, settings, signed_in):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = _post_register([LISTED_URI]).json()
    client_id = data["client_id"]
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    )
    assert LISTED_NAME in page.content.decode()
    # Rename in the setting
    new_name = "Renamed Assistant"
    _config_with(settings, {LISTED_URI: new_name})
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    )
    html = page.content.decode()
    assert new_name in html
    assert LISTED_NAME not in html


def test_renamed_entry_changes_the_201_answer(oauth_server, settings):
    """After renaming the entry, the same request answers 201 with the
    NEW listed name (not the row's stored one at create time)."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    first = _post_register([LISTED_URI]).json()
    new_name = "Renamed Assistant"
    _config_with(settings, {LISTED_URI: new_name})
    second = _post_register([LISTED_URI]).json()
    assert second["client_id"] == first["client_id"]
    assert second["client_name"] == new_name


def test_refused_address_written_to_log(oauth_server, settings, caplog):
    """The operator reads the INFO log to learn the address of a new
    assistant: a refused address shows up once, cut to 200 characters,
    with ``%r`` so a newline is escaped."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    long_uri = "https://stranger.example/" + "a" * 500
    uri_with_newline = "https://stranger.example/cb\nmalicious"
    with caplog.at_level("INFO", logger="stapel_auth.oauth_server.registration"):
        response = _register({"redirect_uris": [long_uri, uri_with_newline]})
    assert response.status_code == 400
    messages = [r.getMessage() for r in caplog.records]
    combined = "\n".join(messages)
    # 200-character cut: each refused address appears in its 200-char form.
    assert long_uri[:200] in combined
    assert long_uri[:201] not in combined
    # A newline inside an address is escaped by %r, not printed as a line break.
    assert r"cb\nmalicious" in combined
    assert "cb\nmalicious" not in combined


def test_verified_client_names_does_not_override_dcr_name(oauth_server, settings, signed_in):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    data = _post_register([LISTED_URI]).json()
    client_id = data["client_id"]
    # Add a conflicting entry to VERIFIED_CLIENT_NAMES.
    updated = {**CONFIG, "DCR_ALLOWED_REDIRECT_URIS": {LISTED_URI: LISTED_NAME},
               "VERIFIED_CLIENT_NAMES": {client_id: "Override Name"}}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": updated}
    settings.OAUTH2_PROVIDER = provider_settings(updated)
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/", authorize_params(client_id, redirect_uri=LISTED_URI, challenge=challenge)
    )
    html = page.content.decode()
    assert LISTED_NAME in html
    assert "Override Name" not in html


# ------------------------------------------------------------ E036 / E023 / E020 / mount_refusal


def _check_ids():
    from stapel_auth.oauth_server.checks import check_oauth_server

    return sorted({m.id for m in check_oauth_server()})


def test_e036_one_case_per_rule(oauth_server, settings):
    # http key (refused scheme)
    _config_with(settings, {"http://assistant.example/callback": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # loopback
    _config_with(settings, {"https://127.0.0.1/callback": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # private scheme
    _config_with(settings, {"myapp://callback": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # userinfo
    _config_with(settings, {"https://u:p@assistant.example/cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # fragment
    _config_with(settings, {"https://assistant.example/cb#x": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # space
    _config_with(settings, {"https://assistant.example/ cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # bad port
    _config_with(settings, {"https://assistant.example:70000/cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # single-label host
    _config_with(settings, {"https://localdomain/cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # blank name
    _config_with(settings, {LISTED_URI: "   "})
    assert "stapel_auth.E036" in _check_ids()
    # control character in name
    _config_with(settings, {LISTED_URI: "bad\x01name"})
    assert "stapel_auth.E036" in _check_ids()
    # empty name
    _config_with(settings, {LISTED_URI: ""})
    assert "stapel_auth.E036" in _check_ids()
    # no path at all
    _config_with(settings, {"https://assistant.example": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # query but no path
    _config_with(settings, {"https://assistant.example?x=1": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # uppercase host letters (as written)
    _config_with(settings, {"https://Vendor.example/cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # uppercase scheme (as written)
    _config_with(settings, {"HTTPS://vendor.example/cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()
    # empty port (colon present, no digits)
    _config_with(settings, {"https://assistant.example:/cb": LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()


def test_concurrent_registration_ends_with_one_row(oauth_server, settings):
    """Two workers race on the same address set: after the first
    SELECT returns "not found", a second worker inserts the matching row.
    Our ``get_or_create`` retry catches the resulting IntegrityError and
    the request still answers 201 with the same ``client_id`` and one
    row in the table.
    """
    from django.db import connection

    _config_with(settings, {LISTED_URI: LISTED_NAME})
    sorted_addrs = sorted([LISTED_URI])
    expected_client_id = registration.compute_client_id(sorted_addrs)
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    state = {"planted": False}

    def wrap(execute, sql, params, many, context):
        result = execute(sql, params, many, context)
        if (
            not state["planted"]
            and "oauth2_provider_application" in sql
            and sql.lstrip().upper().startswith("SELECT")
        ):
            state["planted"] = True
            Application.objects.create(
                client_id=expected_client_id,
                name=LISTED_NAME,
                client_type=Application.CLIENT_PUBLIC,
                authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
                redirect_uris=LISTED_URI,
                registration_source=Application.RegistrationSource.DCR,
                user=None,
            )
        return result

    with connection.execute_wrapper(wrap):
        response = _post_register([LISTED_URI])
    assert response.status_code == 201, response.content
    assert response.json()["client_id"] == expected_client_id
    assert Application.objects.filter(client_id=expected_client_id).count() == 1


def test_404_body_has_no_error_description(oauth_server):
    response = Client().post("/register_client/", data=b"{}", content_type="application/json")
    assert response.status_code == 404
    assert json.loads(response.content) == {"error": "not_found"}


def test_e023_refuses_wrong_typed_dcr_key(oauth_server, settings):
    updated = {**CONFIG, "DCR_ALLOWED_REDIRECT_URIS": ["not-a-dict"]}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": updated}
    settings.OAUTH2_PROVIDER = provider_settings(updated)
    assert "stapel_auth.E023" in _check_ids()


def test_e020_still_refuses_dcr_enabled_in_config(oauth_server, settings):
    updated = {**CONFIG, "DCR_ENABLED": True}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": updated}
    settings.OAUTH2_PROVIDER = provider_settings(updated)
    assert "stapel_auth.E020" in _check_ids()


def test_mount_refusal_names_e036(oauth_server, settings):
    _config_with(settings, {"http://bad/cb": LISTED_NAME})
    from stapel_auth.oauth_server.checks import mount_refusal

    messages = mount_refusal()
    assert any("stapel_auth.E036" in m for m in messages)


# ------------------------------------------------------------ rules no case above reaches


@pytest.mark.parametrize(
    "address, name, reason",
    [
        ("https://assistant.example:0/cb", LISTED_NAME, "port must be in 1..65535"),
        ("https://assistant.example:08443/cb", LISTED_NAME, "address as written must begin with"),
        (LISTED_URI, "​⁠", "name would render as nothing"),
        (LISTED_URI, "Verified", "name would render as nothing"),
    ],
)
def test_e036_names_the_broken_rule(address, name, reason):
    from stapel_auth.oauth_server.config import dcr_problems

    problems = dcr_problems({**CONFIG, "DCR_ALLOWED_REDIRECT_URIS": {address: name}})
    assert len(problems) == 1
    assert reason in problems[0]


def test_a_listed_address_with_a_port_is_served_and_only_that_port(oauth_server, settings):
    _config_with(settings, {"https://assistant.example:8443/cb": LISTED_NAME})
    assert "stapel_auth.E036" not in _check_ids()
    assert _register({"redirect_uris": ["https://assistant.example:8443/cb"]}).status_code == 201
    for other in ("https://assistant.example/cb", "https://assistant.example:8444/cb"):
        response = _register({"redirect_uris": [other]})
        assert response.status_code == 400
        assert _error(response) == "invalid_redirect_uri"
    assert _row_count() == 1


@pytest.mark.parametrize("field", ["grant_types", "response_types"])
@pytest.mark.parametrize(
    "value",
    ["authorization_code code", {"authorization_code": 1, "code": 1}, ["authorization_code", "code", 7]],
    ids=["text", "object", "number-inside"],
)
def test_grants_and_response_types_must_be_lists_of_strings(oauth_server, settings, field, value):
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    response = _register({"redirect_uris": [LISTED_URI], field: value})
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"
    assert _row_count() == 0


def test_a_body_that_cannot_be_read_is_refused(oauth_server, settings, monkeypatch):
    from django.http import HttpRequest, UnreadablePostError

    def lost(self, *args, **kwargs):
        raise UnreadablePostError("connection lost")

    _config_with(settings, {LISTED_URI: LISTED_NAME})
    monkeypatch.setattr(HttpRequest, "read", lost)
    response = _register({"redirect_uris": [LISTED_URI]})
    assert response.status_code == 400
    assert _error(response) == "invalid_client_metadata"


@pytest.mark.parametrize(
    "value",
    [LISTED_URI, {7: LISTED_NAME}, {LISTED_URI: 7}, {LISTED_URI: None}],
    ids=["text", "number-as-address", "number-as-name", "no-name"],
)
def test_a_wrong_typed_list_is_e023_business_and_counts_as_empty(oauth_server, settings, value):
    from stapel_auth.oauth_server.config import dcr_problems, listed_name_for_addresses

    updated = {**CONFIG, "DCR_ALLOWED_REDIRECT_URIS": value}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": updated}
    assert "stapel_auth.E023" in _check_ids()
    assert dcr_problems(updated) == []
    assert listed_name_for_addresses(updated, [LISTED_URI]) is None


# ------------------------------------------------------------ an address is served exactly as listed


@pytest.mark.parametrize(
    "asked",
    [
        "HTTPS://assistant.example/oauth/callback",
        "https://ASSISTANT.example/oauth/callback",
        "https://assistant.example:/oauth/callback",
        "https://assistant.example:443/oauth/callback",
        "https://assistant.example/oauth/callback?",
        "https://assistant.example/oauth/x/../callback",
    ],
)
def test_authorize_takes_a_listed_address_only_as_written(oauth_server, settings, signed_in, asked):
    """RFC 9700 §2.1 asks for exact string matching; the toolkit compares
    parsed parts, and the first three spellings passed it."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    client_id = _post_register([LISTED_URI]).json()["client_id"]
    _, challenge = pkce_pair()
    page = signed_in.get("/authorize/", authorize_params(client_id, redirect_uri=asked, challenge=challenge))
    assert page.status_code == 400
    assert "Location" not in page


def test_exact_spelling_is_asked_of_registered_clients_only(oauth_server, signed_in):
    """A client made by hand keeps the toolkit's comparison."""
    make_application(client_id="by-hand", confidential=False, redirect_uris=(LISTED_URI,))
    _, challenge = pkce_pair()
    page = signed_in.get(
        "/authorize/",
        authorize_params("by-hand", redirect_uri="https://ASSISTANT.example/oauth/callback", challenge=challenge),
    )
    assert page.status_code == 200


@pytest.mark.parametrize(
    "address, reason",
    [
        ("https://assistant.example/" + "a" * 2023, "longer than 2048 characters"),
        ("https://assistant.example/oauth/../other", "'.' or '..' segment"),
        ("https://assistant.example/oauth/%2e%2E/other", "'.' or '..' segment"),
        ("https://assistant.example/oauth/.", "'.' or '..' segment"),
        ("https://assistant.example/oauth\\other", "backslash"),
        ("https://assistant.example/cb?code=stale", "'code'"),
        ("https://assistant.example/cb?tenant=1&state", "'state'"),
        ("https://assistant.example/cb?%69ss=x", "'iss'"),
    ],
)
def test_e036_refuses_an_address_that_cannot_be_served_as_listed(address, reason):
    from stapel_auth.oauth_server.config import dcr_problems

    problems = dcr_problems({**CONFIG, "DCR_ALLOWED_REDIRECT_URIS": {address: LISTED_NAME}})
    assert len(problems) == 1
    assert reason in problems[0]


@pytest.mark.parametrize(
    "address",
    [
        "https://assistant.example/" + "a" * 2022,
        "https://assistant.example/a..b/.well-known/c.",
        "https://assistant.example/cb?tenant=1&decoder=2",
    ],
    ids=["2048-characters", "dots-inside-names", "a-query-of-its-own"],
)
def test_an_address_at_the_edge_of_e036_reaches_consent(oauth_server, settings, signed_in, address):
    _config_with(settings, {address: LISTED_NAME})
    assert "stapel_auth.E036" not in _check_ids()
    client_id = _post_register([address]).json()["client_id"]
    _, challenge = pkce_pair()
    page = signed_in.get("/authorize/", authorize_params(client_id, redirect_uri=address, challenge=challenge))
    assert page.status_code == 200


def test_e036_ten_addresses_under_one_name_at_most(oauth_server, settings):
    """Every set of addresses is a row, so the length of the list has to be
    bounded: twenty addresses would let strangers create 616,665 rows."""
    ten = {f"https://a{n}.assistant.example/cb": LISTED_NAME for n in range(10)}
    _config_with(settings, {**ten, OTHER_URI: OTHER_NAME})
    assert "stapel_auth.E036" not in _check_ids()
    _config_with(settings, {**ten, OTHER_URI: LISTED_NAME})
    assert "stapel_auth.E036" in _check_ids()


def test_listed_addresses_under_two_names_are_logged(oauth_server, settings, caplog):
    _config_with(settings, {LISTED_URI: LISTED_NAME, OTHER_URI: OTHER_NAME})
    with caplog.at_level("INFO", logger="stapel_auth.oauth_server.registration"):
        assert _register({"redirect_uris": [LISTED_URI, OTHER_URI]}).status_code == 400
    messages = [r.getMessage() for r in caplog.records if r.name == "stapel_auth.oauth_server.registration"]
    assert len(messages) == 1
    assert LISTED_URI in messages[0] and OTHER_URI in messages[0]


def test_a_renamed_assistant_keeps_its_client(oauth_server, settings):
    """The row belongs to the addresses: a new name for them must not cut
    off the people who are connected."""
    _config_with(settings, {LISTED_URI: LISTED_NAME})
    before = _post_register([LISTED_URI]).json()
    _config_with(settings, {LISTED_URI: OTHER_NAME})
    after = _post_register([LISTED_URI]).json()
    assert after["client_id"] == before["client_id"]
    assert after["client_name"] == OTHER_NAME
    assert _row_count() == 1


# ------------------------------------------------------------ the Mistral replay


def test_mistral_request_shape_is_accepted(oauth_server, settings):
    """The request shape of Mistral Le Chat, as public reports show it: its
    callback address, ``client_name`` ``mistral-mcp-client`` and a request
    for ``client_secret_basic``. Only ``redirect_uris``, ``grant_types`` and
    ``response_types`` are judged, so it is accepted, and the answer carries
    the operator's name and ``none`` instead of a secret.
    """
    mistral_uri = "https://callback.mistral.ai/v1/integrations_auth/oauth2_callback"
    listed_name = "Mistral Le Chat"
    _config_with(settings, {mistral_uri: listed_name})
    body = {
        "redirect_uris": [mistral_uri],
        "client_name": "mistral-mcp-client",
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "read",
        "application_type": "web",
        "software_id": "mistral-mcp-client",
        "software_version": "1.0",
        "unknown_extension": {"x": 1},
    }
    response = _register(body)
    assert response.status_code == 201, response.content
    data = response.json()
    assert data["client_name"] == listed_name
    assert data["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in data
