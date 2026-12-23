"""The authorization server mints nothing for an inactive account: the
``MINT_PATHS`` entries of ``test_inactive_account_sessions`` that need its
settings. The flag is written with ``QuerySet.update()``, so no connection was
ended for it."""
import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests import test_oauth_server_connections as connections  # noqa: E402
from stapel_auth.tests.oauth_server_support import exchange, full_flow, obtain_code, refresh  # noqa: E402

oauth_server = support.oauth_server
user = support.user
pytestmark = pytest.mark.django_db

server, browser, app = connections.server, connections.browser, connections.app


def test_the_authorization_server_mints_nothing(server, browser, app, user):
    tokens = full_flow(browser, app)
    code, verifier = obtain_code(browser, app)
    assert connections._exchange(tokens["access_token"]).status_code == 200

    type(user).objects.filter(pk=user.pk).update(is_active=False)
    for answer in (
        exchange(Client(), app, code, verifier),  # authorization_code
        connections._exchange(tokens["access_token"]),  # token exchange
        refresh(Client(), app, tokens["refresh_token"]),  # refresh_token
    ):
        assert answer.status_code == 400 and "access_token" not in answer.json(), answer.content
