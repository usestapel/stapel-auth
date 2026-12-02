"""URLconf mounting every view of the authorization server package directly,
without the factory, at the root and under ``/api/``
(``tests/test_oauth_server_serving_first.py``)."""
from django.urls import path

from stapel_auth.oauth_server.views import (
    AuthorizationView,
    IntrospectionView,
    RevokeTokenView,
    ServerMetadataView,
    TokenView,
)

VIEWS = {
    "authorize": AuthorizationView,
    "token": TokenView,
    "revoke": RevokeTokenView,
    "introspect": IntrospectionView,
    "metadata": ServerMetadataView,
}

urlpatterns = [
    path(f"{prefix}{name}/", view.as_view())
    for prefix in ("direct/", "direct/api/")
    for name, view in VIEWS.items()
]
