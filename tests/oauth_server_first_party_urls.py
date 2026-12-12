"""URLconf for E021's two directions: the package's first-party API (the
connected applications, a host subclass of it included) next to protocol
views mounted without the factory.

``test_first_party_api_is_not_a_protocol_view`` points ROOT_URLCONF here:
only the protocol views are reported.
"""
from django.urls import include, path
from oauth2_provider.views import TokenView as DotTokenView

from stapel_auth.oauth_server.api import ConnectionViewSet
from stapel_auth.oauth_server.views import IntrospectionView
from stapel_auth.urls_v1 import oauth_connections_patterns


class HostConnectionViewSet(ConnectionViewSet):
    """A host's subclass of the first-party API: still not a protocol view."""


urlpatterns = [
    path("auth/api/v1/", include(oauth_connections_patterns())),
    path("host/connections/", HostConnectionViewSet.as_view({"get": "list_connections"})),
    path("dot/token/", DotTokenView.as_view()),
    path("direct/introspect/", IntrospectionView.as_view()),
]
