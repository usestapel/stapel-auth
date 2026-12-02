"""Authorization server: which earlier approval spares a fresh sign-in.

A client the user approved before is exempt from the fresh sign-in, but only
while that approval is still a credential the server would honour: an
unexpired access token, or a refresh token the refresh grant would accept.
A grant that idle expiry already killed is no approval. The exemption can be
switched off (``CONSENT_APPROVED_BEFORE_EXEMPT``), since the attacker picks
the client.
"""
from __future__ import annotations

from datetime import timedelta

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    authorize_params,
    full_flow,
    make_application,
    pkce_pair,
    provider_settings,
    refresh,
    sign_in,
)

oauth_server = support.oauth_server
user = support.user

pytestmark = pytest.mark.django_db


@pytest.fixture
def browser(user, settings):
    settings.LOGIN_URL = "/signin/"
    jar = Client()
    sign_in(jar, user)
    return jar


def _age_sign_in(user, delta=timedelta(days=30)):
    from stapel_auth.models import UserSession

    then = timezone.now() - delta
    UserSession.objects.filter(user=user).update(created_at=then, authenticated_at=then)


def _expire_access_tokens(seconds_ago):
    from oauth2_provider.models import get_access_token_model

    get_access_token_model().objects.update(expires=timezone.now() - timedelta(seconds=seconds_ago))


def _open(jar, app):
    _, challenge = pkce_pair()
    return jar.get("/authorize/", authorize_params(app, challenge=challenge))


def _sent_to_sign_in(response):
    return response.status_code == 302 and response["Location"].startswith("/signin/?next=")


def _approved_before(user, app):
    from stapel_auth.oauth_server.views import AuthorizationView

    return AuthorizationView().approved_before(user, app)


def test_an_idle_expired_grant_is_no_approval(oauth_server, browser, user):
    """The review's case: the refresh token is unrevoked but idle expiry has
    killed it (the refresh grant refuses it); the client is not "approved
    before" and an old sign-in is asked to sign in again."""
    app = make_application()
    tokens = full_flow(browser, app)
    _expire_access_tokens(400 * 86400)
    assert refresh(Client(), app, tokens["refresh_token"]).status_code == 400
    _age_sign_in(user)
    assert _sent_to_sign_in(_open(browser, app))


@pytest.mark.parametrize("margin", [-60, 60])
def test_the_exemption_agrees_with_the_refresh_grant(oauth_server, browser, user, margin):
    """Just inside and just outside the idle window: the exemption holds
    exactly when the token endpoint would refresh."""
    app = make_application()
    tokens = full_flow(browser, app)
    from stapel_auth.oauth_server.config import CONFIG_DEFAULTS

    _expire_access_tokens(CONFIG_DEFAULTS["REFRESH_TOKEN_IDLE_SECONDS"] + margin)
    exempt = _approved_before(user, app)
    honoured = refresh(Client(), app, tokens["refresh_token"]).status_code == 200
    assert exempt is honoured is (margin < 0)


def test_a_refresh_token_without_its_access_token_is_no_approval(oauth_server, browser, user):
    from oauth2_provider.models import get_access_token_model, get_refresh_token_model

    app = make_application()
    full_flow(browser, app)
    get_refresh_token_model().objects.update(access_token=None)
    get_access_token_model().objects.all().delete()
    assert get_refresh_token_model().objects.filter(revoked__isnull=True).count() == 1
    assert _approved_before(user, app) is False


def test_a_live_access_token_is_an_approval(oauth_server, browser, user):
    app = make_application()
    full_flow(browser, app)
    _age_sign_in(user)
    assert _approved_before(user, app) is True
    assert _open(browser, app).status_code == 200


def test_the_exemption_can_be_switched_off(oauth_server, browser, user, settings):
    config = {**settings.STAPEL_AUTH["OAUTH_SERVER"], "CONSENT_APPROVED_BEFORE_EXEMPT": False}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": config}
    settings.OAUTH2_PROVIDER = provider_settings(config)
    app = make_application()
    full_flow(browser, app)
    _age_sign_in(user)
    assert _sent_to_sign_in(_open(browser, app))
    sign_in(browser, user)
    assert _open(browser, app).status_code == 200


def test_the_exemption_defaults_to_on():
    from stapel_auth.oauth_server.config import CONFIG_DEFAULTS

    assert CONFIG_DEFAULTS["CONSENT_APPROVED_BEFORE_EXEMPT"] is True
