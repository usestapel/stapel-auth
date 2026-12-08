"""URLconf for the connected-applications API tests: the authorization server
at the root (where a client connects) and the auth API under ``auth/api/v1/``
(where the user lists and disconnects), both built with ``AUTH_OAUTH_SERVER``
on through their factories; next to them the first-party discovery and
introspection block (``AUTH_TOKEN_INTROSPECTION``, ``AUTH_OPENID_DISCOVERY``)
at its own mount, as a host serving both would."""
from django.test import override_settings
from django.urls import include, path

from stapel_auth.tests.oauth_server_support import CONFIG, provider_settings
from stapel_auth.tests.test_oauth_server_connections import EXCHANGE_CONFIG
from stapel_auth.urls import get_oauth_connections_urls, get_oauth_server_urls
from stapel_auth.urls_v1 import get_openid_urls

assert set(CONFIG) <= set(EXCHANGE_CONFIG)

with override_settings(
    STAPEL_AUTH={
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": dict(EXCHANGE_CONFIG),
        "AUTH_TOKEN_INTROSPECTION": True,
        "AUTH_OPENID_DISCOVERY": True,
    },
    OAUTH2_PROVIDER=provider_settings(EXCHANGE_CONFIG),
):
    urlpatterns = [
        *get_oauth_server_urls(),
        path("auth/api/v1/", include(get_oauth_connections_urls())),
        path("auth/api/v1/", include(get_openid_urls())),
    ]
