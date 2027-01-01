"""URL patterns of the authorization server (imports django-oauth-toolkit).

Reached through ``stapel_auth.urls.get_oauth_server_urls``, which checks the
gate before importing this module. The one public way to the patterns here,
:func:`urlpatterns_for_mount`, runs the same posture check, so importing this
module directly does not skip it.
"""
from __future__ import annotations

from django.core.exceptions import ImproperlyConfigured
from django.urls import include, path

from .checks import FACTORY_MARK, mount_refusal
from .views import (
    AuthorizationView,
    ClientRegistrationView,
    IntrospectionView,
    RevokeTokenView,
    ServerMetadataView,
    TokenExchangeView,
    TokenView,
)

#: DOT reverses its endpoint names inside this namespace when it builds the
#: metadata document, so the namespace is fixed.
NAMESPACE = "oauth2_provider"


def _mounted(view_class):
    view = view_class.as_view()
    # stapel_auth.E021 reports these views anywhere but here.
    setattr(view, FACTORY_MARK, True)
    return view


def _patterns() -> list:
    return [
        path("authorize/", _mounted(AuthorizationView), name="authorize"),
        path("token/", _mounted(TokenView), name="token"),
        path("revoke_token/", _mounted(RevokeTokenView), name="revoke-token"),
        path("introspect/", _mounted(IntrospectionView), name="introspect"),
        # RFC 8693, for the configured resource servers only; not in the
        # metadata document, 404 while DELEGATION_SCOPES is empty.
        path("token_exchange/", _mounted(TokenExchangeView), name="token-exchange"),
        # RFC 7591, for the operator-listed addresses only. 404 (every
        # method, decided in ``serve()``) while DCR_ALLOWED_REDIRECT_URIS
        # is empty; the ``registration_endpoint`` metadata field and this
        # route come and go together with the setting.
        path("register_client/", _mounted(ClientRegistrationView), name="register-client"),
        # RFC 8414 §3: for an issuer with no path the document lives at the
        # origin root, so mount this factory at the root (or route
        # /.well-known/oauth-authorization-server to it at the edge).
        path(
            ".well-known/oauth-authorization-server",
            _mounted(ServerMetadataView),
            name="oauth-server-metadata",
        ),
    ]


def urlpatterns_for_mount() -> list:
    """The namespaced include, or ``ImproperlyConfigured`` unless
    AUTH_OAUTH_SERVER is on and E009-E018, E020, E022-E024, E026-E032 and E036 are clean."""
    refusal = mount_refusal()
    if refusal:
        raise ImproperlyConfigured(
            "get_oauth_server_urls() refuses to mount the authorization server:\n  " + "\n  ".join(refusal)
        )
    return [path("", include((_patterns(), NAMESPACE), namespace=NAMESPACE))]
