"""URL patterns of the authorization server (imports django-oauth-toolkit).

Reached through ``stapel_auth.urls.get_oauth_server_urls``, which checks the
gate before importing this module. The one public way to the patterns here,
:func:`urlpatterns_for_mount`, runs the same posture check, so importing this
module directly does not skip it.
"""
from __future__ import annotations

from django.core.exceptions import ImproperlyConfigured
from django.urls import include, path

from .checks import mount_refusal
from .views import AuthorizationView, IntrospectionView, RevokeTokenView, ServerMetadataView, TokenView

#: DOT reverses its endpoint names inside this namespace when it builds the
#: metadata document, so the namespace is fixed.
NAMESPACE = "oauth2_provider"


def _patterns() -> list:
    return [
        path("authorize/", AuthorizationView.as_view(), name="authorize"),
        path("token/", TokenView.as_view(), name="token"),
        path("revoke_token/", RevokeTokenView.as_view(), name="revoke-token"),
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
    """The namespaced include, or ``ImproperlyConfigured`` unless
    AUTH_OAUTH_SERVER is on and E009-E018, E020 and E022 are clean."""
    refusal = mount_refusal()
    if refusal:
        raise ImproperlyConfigured(
            "get_oauth_server_urls() refuses to mount the authorization server:\n  " + "\n  ".join(refusal)
        )
    return [path("", include((_patterns(), NAMESPACE), namespace=NAMESPACE))]
