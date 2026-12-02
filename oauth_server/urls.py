"""URL patterns of the authorization server (imports django-oauth-toolkit).

Reached through ``stapel_auth.urls.get_oauth_server_urls``, which checks the
gate before importing this module.
"""
from __future__ import annotations

from django.urls import include, path
from oauth2_provider import views as dot_views

from .views import AuthorizationView, IntrospectionView, ServerMetadataView, TokenView

#: DOT reverses its endpoint names inside this namespace when it builds the
#: metadata document, so the namespace is fixed.
NAMESPACE = "oauth2_provider"


def oauth_server_patterns() -> list:
    return [
        path("authorize/", AuthorizationView.as_view(), name="authorize"),
        path("token/", TokenView.as_view(), name="token"),
        path("revoke_token/", dot_views.RevokeTokenView.as_view(), name="revoke-token"),
        path("introspect/", IntrospectionView.as_view(), name="introspect"),
        # RFC 8414 §3: for an issuer with no path the document lives at the
        # origin root, so mount this factory at the root (or route
        # /.well-known/oauth-authorization-server to it at the edge).
        path(
            ".well-known/oauth-authorization-server",
            ServerMetadataView.as_view(),
            name="oauth-server-metadata",
        ),
    ]


def urlpatterns_for_mount() -> list:
    return [path("", include((oauth_server_patterns(), NAMESPACE), namespace=NAMESPACE))]
