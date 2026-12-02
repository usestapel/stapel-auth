"""Authorization server: who may hold a code or a token.

- A deactivated or deleted user is refused at every point that issues or
  honours a credential: consent (authorize), the code exchange, refresh and
  introspection. The floor is built in; ``refuse_principal`` and
  ``PRINCIPAL_POLICY`` add host policy on top and cannot lift it.
- The authorize endpoint knows the resource owner from the session only:
  a first-party JWT in the ``Authorization`` header is not a login there.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("oauth2_provider")

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    location_of,
    RESOURCE_SERVER_ID,
    approve,
    authorize_params,
    basic,
    exchange,
    full_flow,
    make_application,
    obtain_code,
    pkce_pair,
    query,
    refresh,
)

oauth_server = support.oauth_server
signed_in = support.signed_in
user = support.user
drifted_posture_served = support.drifted_posture_served

pytestmark = pytest.mark.django_db

ALLOW_ALL = "django.contrib.auth.backends.AllowAllUsersModelBackend"
RS_SECRET = "resource-server-secret-0123456789"


def _deactivate(user):
    user.is_active = False
    user.save(update_fields=["is_active"])


def _introspect(token):
    from django.test import Client

    return Client().post("/introspect/", {"token": token}, HTTP_AUTHORIZATION=basic(RESOURCE_SERVER_ID, RS_SECRET))


def _resource_server():
    make_application(client_id=RESOURCE_SERVER_ID, confidential=True, secret=RS_SECRET, redirect_uris=())


def _grants():
    from oauth2_provider.models import get_grant_model

    return get_grant_model().objects.count()


@pytest.fixture
def lenient_backend(settings):
    """A session backend that does not drop inactive users (Django's
    ``ModelBackend`` does), so the server's own floor is what is tested."""
    settings.AUTHENTICATION_BACKENDS = [*settings.AUTHENTICATION_BACKENDS, ALLOW_ALL]
    return settings


# ------------------------------------------------------------ the floor


def test_inactive_user_cannot_consent(oauth_server, lenient_backend, client, user):
    app = make_application()
    support.sign_in(client, user, backend=ALLOW_ALL)
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    assert client.get("/authorize/", params).status_code == 200
    _deactivate(user)

    page = client.get("/authorize/", params)
    assert page.status_code == 403, (page.status_code, page.get("Location"))
    response = approve(client, params)
    assert response.status_code == 403, (response.status_code, location_of(response, ""))
    assert "code" not in query(location_of(response, ""))
    assert _grants() == 0


def test_inactive_user_code_exchange_refused(oauth_server, signed_in, client, user):
    app = make_application()
    code, verifier = obtain_code(signed_in, app)
    _deactivate(user)
    response = exchange(client, app, code, verifier)
    assert response.status_code == 400, response.content
    assert json.loads(response.content)["error"] == "invalid_grant"


def test_inactive_user_refresh_refused(oauth_server, signed_in, client, user):
    app = make_application()
    tokens = full_flow(signed_in, app)
    _deactivate(user)
    response = refresh(client, app, tokens["refresh_token"])
    assert response.status_code == 400, response.content
    assert json.loads(response.content)["error"] == "invalid_grant"


def test_inactive_user_token_is_not_active(oauth_server, signed_in, user):
    _resource_server()
    app = make_application()
    tokens = full_flow(signed_in, app)
    assert _introspect(tokens["access_token"]).json()["active"] is True
    _deactivate(user)
    assert _introspect(tokens["access_token"]).json() == {"active": False}


def test_deleted_user_is_refused_everywhere(oauth_server, signed_in, client, user):
    _resource_server()
    app = make_application()
    tokens = full_flow(signed_in, app)
    code, verifier = obtain_code(signed_in, app)
    user.delete()

    assert exchange(client, app, code, verifier).status_code == 400
    assert refresh(client, app, tokens["refresh_token"]).status_code == 400
    assert _introspect(tokens["access_token"]).json() == {"active": False}


def test_hook_cannot_lift_the_floor(oauth_server, signed_in, client, user, monkeypatch, settings):
    """A host hook or policy that allows everyone still meets the floor."""
    from stapel_auth.oauth_server.validators import StapelOAuth2Validator

    monkeypatch.setattr(StapelOAuth2Validator, "refuse_principal", lambda self, user, request, *, step: None)
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {
            **settings.STAPEL_AUTH["OAUTH_SERVER"],
            "PRINCIPAL_POLICY": "stapel_auth.tests.test_oauth_server_principal.allow_everyone",
        },
    }
    app = make_application()
    tokens = full_flow(signed_in, app)
    code, verifier = obtain_code(signed_in, app)
    _deactivate(user)
    assert exchange(client, app, code, verifier).status_code == 400
    assert refresh(client, app, tokens["refresh_token"]).status_code == 400


def allow_everyone(principal):
    return None


def test_active_user_still_served(oauth_server, signed_in, client):
    """Control: the floor refuses nobody active."""
    _resource_server()
    app = make_application()
    tokens = full_flow(signed_in, app)
    assert _introspect(tokens["access_token"]).json()["active"] is True
    assert refresh(client, app, tokens["refresh_token"]).status_code == 200


# ------------------------------------------------------------ session only


def test_authorize_ignores_a_first_party_jwt_header(oauth_server, client, user):
    """A first-party access token in the Authorization header is not a
    login at the authorize endpoint: no consent page, no code."""
    from stapel_core.django.jwt.provider import jwt_provider

    app = make_application()
    access, _ = jwt_provider.create_tokens(user)
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    header = {"HTTP_AUTHORIZATION": f"Bearer {access}"}

    page = client.get("/authorize/", params, **header)
    assert page.status_code != 200, "the consent page rendered for a header-borne identity"
    assert "code" not in query(page.get("Location", ""))
    response = client.post("/authorize/", {**params, "allow": "Authorize"}, **header)
    assert "code" not in query(location_of(response, ""))
    assert _grants() == 0


CORE_EMAIL_BACKEND = "stapel_core.django.jwt.session.EmailAuthBackend"


def _bearer(user) -> dict:
    from stapel_core.django.jwt.provider import jwt_provider

    access, _ = jwt_provider.create_tokens(user)
    return {"HTTP_AUTHORIZATION": f"Bearer {access}"}


def _session_cookie_value(response):
    from django.conf import settings

    morsel = response.cookies.get(settings.SESSION_COOKIE_NAME)
    return morsel.value if morsel is not None else None


@pytest.mark.parametrize("backend_listed", [False, True])
def test_bearer_refusal_hands_out_no_session(oauth_server, drifted_posture_served, user, settings, backend_listed):
    """stapel-core's JWT middleware logs in whoever a bearer header names
    before the view runs. The authorize refusal undoes that login: the 403
    carries no authenticated session, and the same cookie jar without the
    header is not signed in."""
    from django.test import Client

    if backend_listed:
        settings.AUTHENTICATION_BACKENDS = [*settings.AUTHENTICATION_BACKENDS, CORE_EMAIL_BACKEND]
    app = make_application()
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    jar = Client()

    refused = jar.get("/authorize/", params, **_bearer(user))
    assert refused.status_code == 403
    assert not _session_cookie_value(refused), "the 403 set a session cookie"

    page = jar.get("/authorize/", params)
    assert page.status_code == 302, (page.status_code, "consent rendered from the bearer's session")
    response = jar.post("/authorize/", {**params, "allow": "Authorize"})
    assert "code" not in query(location_of(response, ""))
    assert _grants() == 0


def test_bearer_refusal_keeps_the_browser_session_it_found(oauth_server, drifted_posture_served, user, settings):
    """A browser already signed in as the same user keeps its session: only
    a login made within the refused request is undone. (Served despite E024
    so the backend's sessions are usable, the case where it matters.)"""
    from django.test import Client

    settings.AUTHENTICATION_BACKENDS = [*settings.AUTHENTICATION_BACKENDS, CORE_EMAIL_BACKEND]
    # The Django session alone must carry the user (no first-party cookie),
    # so the recent sign-in check, which reads that cookie, is off here.
    settings.STAPEL_AUTH = {
        **settings.STAPEL_AUTH,
        "OAUTH_SERVER": {**settings.STAPEL_AUTH["OAUTH_SERVER"], "CONSENT_FRESH_LOGIN_SECONDS": None},
    }
    app = make_application()
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    browser = Client()
    browser.force_login(user)

    assert browser.get("/authorize/", params, **_bearer(user)).status_code == 403
    assert browser.get("/authorize/", params).status_code == 200


@pytest.mark.parametrize("gate", [False, True])
def test_core_email_backend_on_the_server_origin_is_an_error(oauth_server, settings, gate):
    """Listed, the backend turns stapel-core's per-request login from any
    bearer header (on any path of the origin) into a session that passes
    authorize."""
    from stapel_auth.oauth_server.checks import check_oauth_server

    settings.AUTHENTICATION_BACKENDS = [*settings.AUTHENTICATION_BACKENDS, CORE_EMAIL_BACKEND]
    if not gate:
        settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
        assert check_oauth_server() == []
        return
    errors = check_oauth_server()
    assert [e.id for e in errors] == ["stapel_auth.E024"], errors
    assert CORE_EMAIL_BACKEND in errors[0].msg


def test_core_email_backend_listed_refuses_to_serve(oauth_server, signed_in, settings):
    from django.core.exceptions import ImproperlyConfigured

    settings.AUTHENTICATION_BACKENDS = [*settings.AUTHENTICATION_BACKENDS, CORE_EMAIL_BACKEND]
    with pytest.raises(ImproperlyConfigured, match="stapel_auth.E024"):
        signed_in.get("/.well-known/oauth-authorization-server")
