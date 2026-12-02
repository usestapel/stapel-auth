"""Authorize view and RFC 8414 metadata of the authorization server.

The authorize view is django-oauth-toolkit's stock view and template with two
changes; the consent page proper is a later slice.

- A client's ``approval_prompt`` parameter is ignored. Stock DOT lets it
  override ``REQUEST_APPROVAL_PROMPT`` (``views/base.py``), and ``auto`` skips
  the consent screen for a user who already holds a token for the client.
- Every redirect back to the client carries the RFC 9207 ``iss`` parameter,
  error redirects included (stock DOT adds it to successful responses only).
"""
from __future__ import annotations

import json

from django.core.exceptions import ImproperlyConfigured
from oauth2_provider.oauth2_backends import _add_iss_to_redirect
from oauth2_provider.settings import oauth2_settings
from oauth2_provider.views import AuthorizationView as DotAuthorizationView
from oauth2_provider.views import OAuthServerMetadataView as DotServerMetadataView


class AuthorizationView(DotAuthorizationView):
    def get(self, request, *args, **kwargs):
        if "approval_prompt" in request.GET:
            request.GET = request.GET.copy()
            request.GET.pop("approval_prompt")
        return super().get(request, *args, **kwargs)

    def redirect(self, redirect_to, application):
        return super().redirect(_add_iss_to_redirect(redirect_to, oauth2_settings.OIDC_ISS_ENDPOINT), application)


class ServerMetadataView(DotServerMetadataView):
    """RFC 8414 document; issuer and endpoint URLs come from ``ISSUER`` only.

    Stock DOT advertises the token endpoint's client authentication methods
    for introspection too; introspection never accepts ``none``.
    """

    def get(self, request, *args, **kwargs):
        if not oauth2_settings.OIDC_ISS_ENDPOINT:
            # Stock DOT would derive the issuer from the Host header.
            raise ImproperlyConfigured("STAPEL_AUTH['OAUTH_SERVER']['ISSUER'] is not set (stapel_auth.E011)")
        response = super().get(request, *args, **kwargs)
        data = json.loads(response.content)
        methods = data.get("introspection_endpoint_auth_methods_supported")
        if methods is not None:
            data["introspection_endpoint_auth_methods_supported"] = [m for m in methods if m != "none"]
        response.content = json.dumps(data).encode()
        return response
