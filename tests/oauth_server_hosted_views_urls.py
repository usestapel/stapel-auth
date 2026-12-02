"""URLconf that mounts django-oauth-toolkit's views, and this package's own,
the ways a host might without the factory.

``test_hosted_dot_views_are_an_error`` points ROOT_URLCONF here: a subclass,
a wrapper and a direct mount of the package's views all serve something
other than the posture the factory verifies.
"""
import functools

from django.urls import path
from oauth2_provider.views import AuthorizationView as DotAuthorizationView
from oauth2_provider.views import TokenView as DotTokenView

from stapel_auth.oauth_server.views import IntrospectionView, TokenView


class HostAuthorizationView(DotAuthorizationView):
    """A host's subclass: defined outside oauth2_provider."""


def _closure_wrapper(view):
    def handler(request, *args, **kwargs):
        return view(request, *args, **kwargs)

    return handler


def _decorated(view):
    @functools.wraps(view)
    def handler(request, *args, **kwargs):
        return view(request, *args, **kwargs)

    return handler


urlpatterns = [
    path("subclass/authorize/", HostAuthorizationView.as_view()),
    path("closure/token/", _closure_wrapper(DotTokenView.as_view())),
    path("decorated/token/", _decorated(DotTokenView.as_view())),
    path("direct/token/", TokenView.as_view()),
    path("direct/introspect/", IntrospectionView.as_view()),
]
