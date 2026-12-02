"""URLconf mounting the authorization server under a path containing ``/api/``.

stapel-core's ``CsrfExemptAPIMiddleware`` strips the CSRF cookie from every
response under such a path, which breaks the consent form; the server must
refuse to serve there (``test_api_mount_is_refused``).
"""
from django.test import override_settings
from django.urls import include, path

from stapel_auth.tests.oauth_server_support import CONFIG, provider_settings
from stapel_auth.urls import get_oauth_server_urls

with override_settings(
    STAPEL_AUTH={"AUTH_OAUTH_SERVER": True, "OAUTH_SERVER": dict(CONFIG)},
    OAUTH2_PROVIDER=provider_settings(),
):
    urlpatterns = [path("auth/api/o/", include(get_oauth_server_urls(enabled=True)))]
