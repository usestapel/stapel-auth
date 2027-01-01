"""Authorization server: the package's views carry their stock counterparts'
view-function attributes.

Django builds a view's attributes from ``cls.dispatch.__dict__``; the
package overrides ``dispatch`` (the posture refusal), which used to drop
what django-oauth-toolkit's decorators set there (``login_required =
False``): behind Django's ``LoginRequiredMiddleware`` the token endpoint
redirected to the login page. Pinned by a table against the stock views and
by the middleware itself.
"""
from __future__ import annotations

import django
import pytest

pytest.importorskip("oauth2_provider")

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    ISSUER,
    authorize_params,
    make_application,
    pkce_pair,
    query,
)

oauth_server = support.oauth_server

pytestmark = pytest.mark.django_db

#: Documented, deliberate differences: ``{view name: {attribute: our value}}``.
#: Empty: every package view carries exactly its stock counterpart's
#: attributes.
EXPECTED_DIFFERENCES: dict[str, dict] = {}


def _pairs():
    from oauth2_provider import views as dot

    from stapel_auth.oauth_server import views as ours

    return [
        ("AuthorizationView", dot.AuthorizationView, ours.AuthorizationView),
        ("TokenView", dot.TokenView, ours.TokenView),
        ("RevokeTokenView", dot.RevokeTokenView, ours.RevokeTokenView),
        ("ServerMetadataView", dot.OAuthServerMetadataView, ours.ServerMetadataView),
        ("IntrospectionView", dot.IntrospectTokenView, ours.IntrospectionView),
        # No stock token-exchange view: it is a resource-server endpoint like
        # introspection and carries the same attributes.
        ("TokenExchangeView", dot.IntrospectTokenView, ours.TokenExchangeView),
        # The registration view must carry the same view-function attributes
        # as the stock DCR view (``login_required = False``, ``csrf_exempt``,
        # ``never_cache``) so that behind Django's ``LoginRequiredMiddleware``
        # it answers without a redirect to the login page.
        ("ClientRegistrationView", dot.DynamicClientRegistrationView, ours.ClientRegistrationView),
    ]


def _attributes(view_class) -> dict:
    view = view_class.as_view()
    return {key: value for key, value in view.__dict__.items() if not key.startswith("__") and key not in ("view_class", "view_initkwargs")}


def test_every_view_carries_its_stock_counterparts_attributes():
    seen = 0
    for name, stock, ours in _pairs():
        expected = {**_attributes(stock), **EXPECTED_DIFFERENCES.get(name, {})}
        assert _attributes(ours) == expected, name
        seen += 1
    assert seen == 7


def test_the_table_sees_login_not_required_where_django_has_it():
    """The comparison is not vacuous: stock DOT marks these views."""
    if django.VERSION < (5, 1):
        pytest.skip("login_not_required needs Django 5.1")
    for name, stock, _ours in _pairs():
        assert _attributes(stock).get("login_required") is False, name


@pytest.fixture
def login_required_host(oauth_server, settings):
    if django.VERSION < (5, 1):
        pytest.skip("LoginRequiredMiddleware needs Django 5.1")
    settings.LOGIN_URL = "/signin/"
    settings.MIDDLEWARE = [*settings.MIDDLEWARE, "django.contrib.auth.middleware.LoginRequiredMiddleware"]
    return settings


def test_client_endpoints_answer_unauthenticated_behind_login_required(login_required_host, client):
    app = make_application()
    token = client.post("/token/", {"grant_type": "authorization_code", "code": "nope", "client_id": app.client_id})
    assert token.status_code == 400 and token.json()["error"] == "invalid_grant", (token.status_code, token.get("Location"))
    revoke = client.post("/revoke_token/", {"token": "nope", "client_id": app.client_id})
    assert revoke.status_code == 200, (revoke.status_code, revoke.get("Location"))
    introspect = client.post("/introspect/", {"token": "nope"})
    assert introspect.status_code == 401, (introspect.status_code, introspect.get("Location"))
    metadata = client.get("/.well-known/oauth-authorization-server")
    assert metadata.status_code == 200 and metadata.json()["issuer"] == ISSUER


def test_authorize_keeps_its_own_semantics_behind_login_required(login_required_host, client):
    _, challenge = pkce_pair()
    # Validate before redirecting: an unknown client is a page, not the login.
    unknown = client.get("/authorize/", authorize_params("no-such-client", challenge=challenge))
    assert unknown.status_code == 400 and "Location" not in unknown
    params = authorize_params(make_application(), challenge=challenge)
    # prompt=none never shows a page: login_required at the client.
    silent = client.get("/authorize/", {**params, "prompt": "none"})
    assert silent.status_code == 302
    assert query(silent["Location"]) == {"error": "login_required", "state": "st-1", "iss": ISSUER}
    # Otherwise the package's own sign-in redirect, back to this authorize path.
    signed_out = client.get("/authorize/", params)
    assert signed_out.status_code == 302
    assert query(query(signed_out["Location"])["next"])["client_id"] == "test-public-client"
