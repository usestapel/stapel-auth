"""URLconf for tests that cross the first-party session paths (password
login, QR, guest, refresh under ``auth/api/``) and the authorization server
(the factory at the root) in one browser."""
from django.test import override_settings
from django.urls import include, path

from stapel_auth.tests.oauth_server_support import CONFIG, provider_settings
from stapel_auth.urls import get_oauth_server_urls

with override_settings(
    STAPEL_AUTH={"AUTH_OAUTH_SERVER": True, "OAUTH_SERVER": dict(CONFIG)},
    OAUTH2_PROVIDER=provider_settings(),
):
    urlpatterns = [
        *get_oauth_server_urls(enabled=True),
        path("auth/api/", include("stapel_auth.urls")),
    ]
