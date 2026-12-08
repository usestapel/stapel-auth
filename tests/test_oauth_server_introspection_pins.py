"""Two introspection endpoints, two token populations, no overlap.

``POST <auth api>/v1/oauth2/introspect/`` (``AUTH_TOKEN_INTROSPECTION``, a
service API key) answers for this module's first-party JWTs. ``POST
/introspect/`` of the authorization server (``AUTH_OAUTH_SERVER``, a
``RESOURCE_SERVERS`` client) answers for the access tokens the server
issued. Neither answers ``active`` for the other's tokens, nor for a
delegated token minted by the token exchange; both are mounted side by side
on different paths. Each pin has its positive control: the same endpoint does
answer for its own kind, so an inactive answer is the rule and not a broken
endpoint.
"""
from __future__ import annotations

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.urls import resolve  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import full_flow, make_application  # noqa: E402
from stapel_auth.tests.test_oauth_server_connected_apps import _browser, server  # noqa: E402
from stapel_auth.tests.test_oauth_server_connections import _introspect, _mint  # noqa: E402

user = support.user
__all__ = ["server", "user"]

pytestmark = pytest.mark.django_db

FIRST_PARTY_INTROSPECT = "/auth/api/v1/oauth2/introspect/"


@pytest.fixture
def app(db):
    return make_application()


@pytest.fixture
def tokens(server, user, app):
    return full_flow(_browser(user), app)


def _service_key():
    from stapel_auth.models import ServiceAPIKey

    key, _ = ServiceAPIKey.objects.get_or_create(
        key="svc-introspection-pin", defaults={"name": "introspection-pin", "is_active": True}
    )
    return key.key


def _first_party_introspect(token):
    response = Client().post(FIRST_PARTY_INTROSPECT, {"token": token}, HTTP_X_API_KEY=_service_key())
    assert response.status_code == 200, response.content
    return response.json()


def _first_party_access(person):
    from stapel_core.django.jwt.provider import jwt_provider

    access, _ = jwt_provider.create_tokens(person)
    return access


def test_both_are_mounted_on_their_own_paths(server):
    from stapel_auth.oauth_server.views import IntrospectionView
    from stapel_auth.openid.views import TokenIntrospectView

    assert resolve(FIRST_PARTY_INTROSPECT).func.view_class is TokenIntrospectView
    assert resolve("/introspect/").func.view_class is IntrospectionView


def test_first_party_introspection_never_answers_for_this_servers_tokens(tokens, user):
    assert _first_party_introspect(tokens["access_token"]) == {"active": False}
    assert _first_party_introspect(tokens["refresh_token"]) == {"active": False}
    assert _first_party_introspect(_mint(tokens)) == {"active": False}
    # Control: it does answer for a first-party token.
    assert _first_party_introspect(_first_party_access(user))["active"] is True


def test_server_introspection_never_answers_for_first_party_tokens(tokens, user):
    assert _introspect(_first_party_access(user)) == {"active": False}
    assert _introspect(_mint(tokens)) == {"active": False}
    # Control: it does answer for its own access token.
    assert _introspect(tokens["access_token"])["active"] is True
