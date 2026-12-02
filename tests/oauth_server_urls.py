"""URLconf for the authorization server tests: the factory mounted at the root.

The issuer in the tests is a path-less origin, so RFC 8414 puts the metadata
at the root; mounting the whole factory there is what a host does too.

The factory verifies the server's posture when it builds the patterns, and a
URLconf module is imported once per process, by whichever test resolves a URL
first. So the patterns are built under the canonical test configuration here,
whatever that first test has overridden.
"""
from django.test import override_settings

from stapel_auth.tests.oauth_server_support import CONFIG, provider_settings
from stapel_auth.urls import get_oauth_server_urls

with override_settings(
    STAPEL_AUTH={"AUTH_OAUTH_SERVER": True, "OAUTH_SERVER": dict(CONFIG)},
    OAUTH2_PROVIDER=provider_settings(),
):
    urlpatterns = [*get_oauth_server_urls(enabled=True)]
