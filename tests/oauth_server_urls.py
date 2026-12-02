"""URLconf for the authorization server tests: the factory mounted at the root.

The issuer in the tests is a path-less origin, so RFC 8414 puts the metadata
at the root; mounting the whole factory there is what a host does too.
"""
from stapel_auth.urls import get_oauth_server_urls

urlpatterns = [*get_oauth_server_urls(enabled=True)]
