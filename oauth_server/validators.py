"""Request validator of the authorization server (``OAUTH2_VALIDATOR_CLASS``).

On top of django-oauth-toolkit's validator:

- **Resource allowlist** (RFC 8707) at every step that writes a binding: the
  authorization code (``save_authorization_code``), the code exchange and the
  refresh (``_check_and_set_request_resource``). Stock DOT lets a grant that
  carries no resource bind any absolute URI at the token step.
- **Default resource**: a client that names none gets
  ``OAUTH_SERVER["DEFAULT_RESOURCE"]`` written onto the grant, once, before
  the row exists. Every later step inherits it.
- **``http`` redirects only on loopback** (127.0.0.1, ::1, localhost).
- **Hook points** for later slices, called today and doing nothing by default:
  ``refuse_principal`` (token endpoint, code and refresh) and
  ``connection_alive`` (refresh).
"""
from __future__ import annotations

import logging
from urllib.parse import urlsplit

from django.utils.module_loading import import_string
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauthlib.oauth2.rfc6749 import errors

from .config import default_resource, resolve_config

log = logging.getLogger(__name__)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def server_config() -> dict:
    from stapel_auth.conf import auth_settings

    return resolve_config(auth_settings.OAUTH_SERVER)


def redirect_scheme_allowed(uri: str | None) -> bool:
    """``https`` anywhere, ``http`` only on a loopback host (RFC 8252 §7.3)."""
    if not uri:
        return False
    parts = urlsplit(uri)
    if parts.scheme == "http":
        return parts.hostname in LOOPBACK_HOSTS
    return True


class StapelOAuth2Validator(OAuth2Validator):
    # ----------------------------------------------------------- redirects

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        if not redirect_scheme_allowed(redirect_uri):
            return False
        return super().validate_redirect_uri(client_id, redirect_uri, request, *args, **kwargs)

    def get_default_redirect_uri(self, client_id, request, *args, **kwargs):
        # oauthlib does not run validate_redirect_uri on the default it gets
        # here, so the scheme rule is applied to it as well.
        uri = super().get_default_redirect_uri(client_id, request, *args, **kwargs)
        return uri if redirect_scheme_allowed(uri) else None

    # ----------------------------------------------------------- resources

    def resource_allowlist(self) -> list[str]:
        return list(server_config()["RESOURCES"] or [])

    def default_resource(self) -> str | None:
        return default_resource(server_config())

    def enforce_resource_allowlist(self, request, resources) -> None:
        allowed = set(self.resource_allowlist())
        for resource in resources:
            if resource not in allowed:
                raise errors.CustomOAuth2Error(
                    error="invalid_target",
                    description=f"The resource '{resource}' is not served by this authorization server.",
                    state=getattr(request, "state", None),
                    request=request,
                )

    def normalise_grant_resource(self, request) -> list[str]:
        """The resource list a new grant is written with.

        A missing ``resource`` becomes ``[DEFAULT_RESOURCE]`` here and nowhere
        else; the code exchange and every refresh inherit it from the row.
        """
        resource = getattr(request, "resource", None)
        if isinstance(resource, str):
            resource = resource.split()
        resources = [r for r in (resource or []) if r]
        if not resources:
            fallback = self.default_resource()
            resources = [fallback] if fallback else []
        if not resources:
            raise errors.CustomOAuth2Error(
                error="invalid_target",
                description="No resource is configured for this authorization server.",
                state=getattr(request, "state", None),
                request=request,
            )
        self.enforce_resource_allowlist(request, resources)
        return resources

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        request.resource = self.normalise_grant_resource(request)
        return super().save_authorization_code(client_id, code, request, *args, **kwargs)

    def _check_and_set_request_resource(self, request):
        # DOT normalises, narrows to the grant's / refresh token's resources
        # and validates the URI shape. A grant or refresh token that carries no
        # resource leaves the client's value unchecked; the allowlist closes it.
        super()._check_and_set_request_resource(request)
        if not request.resource:
            fallback = self.default_resource()
            request.resource = [fallback] if fallback else []
        self.enforce_resource_allowlist(request, request.resource)

    # ----------------------------------------------------- hooks (later slices)

    def refuse_principal(self, user, request, *, step: str) -> str | None:
        """Reason to refuse *user* at the token endpoint, or None.

        Called from ``validate_code`` (``step="code"``) and
        ``validate_refresh_token`` (``step="refresh"``). Runs
        ``OAUTH_SERVER["PRINCIPAL_POLICY"]`` when one is configured; none is
        configured by default.
        """
        path = server_config()["PRINCIPAL_POLICY"]
        if not path:
            return None
        policy = import_string(path) if isinstance(path, str) else path
        return policy(user)

    def connection_alive(self, refresh_token, request) -> bool:
        """Whether the connection behind *refresh_token* may still refresh.

        Called from ``validate_refresh_token`` after DOT accepted the token.
        Always True until connections exist.
        """
        return True

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            return False
        reason = self.refuse_principal(request.user, request, step="code")
        if reason:
            log.info("oauth_server: code exchange refused for user %s: %s", getattr(request.user, "pk", None), reason)
            return False
        return True

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            return False
        reason = self.refuse_principal(request.user, request, step="refresh")
        if reason:
            log.info("oauth_server: refresh refused for user %s: %s", getattr(request.user, "pk", None), reason)
            return False
        if not self.connection_alive(request.refresh_token_instance, request):
            return False
        return True
