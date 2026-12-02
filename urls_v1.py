"""URL configuration for stapel-auth.

Composable per-feature urlpatterns factories. Hosts can either

    include('stapel_auth.urls')          # everything (legacy behavior)

or assemble their own URLconf from the factories:

    from stapel_auth.urls import get_otp_urls, get_password_urls
    urlpatterns = [*get_otp_urls(), *get_password_urls(enabled=True)]

Each factory is gated by the corresponding AUTH_* feature flags from
stapel_auth.conf (``enabled=None`` — the default — consults the flags,
``enabled=True/False`` overrides them). This module's own ``urlpatterns``
passes ``enabled=True`` everywhere so ``include('stapel_auth.urls')`` keeps
registering the complete, unchanged URL set (paths and names identical to
the pre-factory monolith) — per-request feature gating stays in the views,
exactly as before.
"""
from typing import NamedTuple

from django.urls import path, include
from rest_framework.routers import SimpleRouter
from stapel_auth.sessions.views import CustomTokenObtainPairView, CustomTokenRefreshView, SessionViewSet
from stapel_auth.otp.views import AuthViewSet, AuthenticatorChangeViewSet
from stapel_auth.oauth.views import OAuthLinkViewSet
from stapel_auth.password.views import PasswordViewSet
from stapel_auth.qr.views import QRAuthViewSet
from stapel_auth.mfa.views import MfaEnrollViewSet, TOTPViewSet, PasskeyViewSet
from stapel_auth.security.views import SecurityStatusViewSet, AuditLogViewSet, RevokeSuspiciousView, AdminAuditLogViewSet
from stapel_auth.magic_link.views import MagicLinkViewSet
from stapel_auth.login_grant.views import LoginGrantViewSet
from stapel_auth.verification.views import VerificationPreferenceViewSet, VerificationViewSet
from stapel_auth.openid.views import JWKSView, OpenIDConfigurationView, TokenIntrospectView
from stapel_auth.admin.views import ServiceAPIKeyViewSet, AdminUserViewSet, CapabilitiesView, StaffRoleViewSet
from .sso_views import (
    SSODomainLookupView, SAMLMetadataView, SSOLoginView, SAMLACSView,
    OIDCCallbackView, SSOAdminViewSet,
)

__all__ = [
    'get_otp_urls', 'get_anonymous_urls', 'get_password_urls', 'get_oauth_urls',
    'get_sso_urls', 'get_mfa_urls', 'get_qr_urls', 'get_magic_link_urls',
    'get_login_grant_urls', 'get_sessions_urls', 'get_jwt_status_urls', 'get_admin_api_urls',
    'get_security_urls', 'get_openid_urls', 'get_verification_urls', 'get_oauth_server_urls',
    'get_site_bootstrap_urls', 'urlpatterns',
]


def _gate(enabled, *flags) -> bool:
    """Resolve a factory's on/off state: explicit arg wins, else feature flags."""
    if enabled is not None:
        return bool(enabled)
    if not flags:
        return True
    from .conf import auth_settings
    return any(getattr(auth_settings, flag) for flag in flags)


class GateEntry(NamedTuple):
    """One gated URL block: which flags gate which url patterns.

    ``flags`` compose with OR — the block is mounted while ANY flag is on,
    and disappears only when ALL of them are off. Empty flags = always on.
    """
    name: str
    flags: tuple
    patterns: tuple


#: Gate registry (capability-config.md §2 p.2): every URL factory declares
#: ``(name, gating flags, contributed patterns)`` through ``_gated()`` below —
#: the declaration lives exactly where the gating executes, so there is no
#: second truth to drift. Populated at import time (the module-level
#: ``urlpatterns`` composition runs every factory); the capabilities.json
#: emitter (``stapel_auth._capabilities``) snapshots it and cross-references
#: the patterns with docs/schema.json operationIds.
GATE_REGISTRY: dict = {}


def _gated(name, enabled, flags, patterns):
    """Register a gated URL block and apply its gate in one step.

    Records ``(name, flags, patterns)`` in GATE_REGISTRY unconditionally
    (the registry describes the full surface, not the current config), then
    returns ``patterns`` or ``[]`` per ``_gate`` semantics.
    """
    GATE_REGISTRY[name] = GateEntry(name, tuple(flags), tuple(patterns))
    return list(patterns) if _gate(enabled, *flags) else []


def get_sessions_urls(enabled=None):
    """JWT token refresh + session management (always on) + the legacy
    credential endpoint (gated by AUTH_LEGACY_TOKEN_LOGIN).

    ``POST /token/`` is a login surface, not session plumbing: it trades a
    password for a session exactly like ``/password/login/``. It used to ride
    the always-on 'sessions' entry, which is how it ended up as the one
    password door with no gate at all. It now has its own gate entry; the
    view additionally requires AUTH_PASSWORD_LOGIN per request (this module's
    ``urlpatterns`` mounts every factory with ``enabled=True``, so the URL
    gate alone only serves hosts that assemble their own URLconf).
    """
    return _gated('legacy_token', enabled, ('AUTH_LEGACY_TOKEN_LOGIN',), [
        path('token/', CustomTokenObtainPairView.as_view(), name='token_obtain_pair'),
    ]) + _gated('sessions', enabled, (), [
        path('token/refresh/', CustomTokenRefreshView.as_view({'post': 'refresh_post', 'get': 'refresh_get'}), name='token_refresh'),

        path('sessions/', SessionViewSet.as_view({'get': 'list_sessions', 'delete': 'revoke_all'}), name='sessions'),
        path('sessions/<str:session_id>/', SessionViewSet.as_view({'delete': 'revoke_one'}), name='session_revoke'),
        path('sessions/<str:session_id>/confirm/', SessionViewSet.as_view({'post': 'confirm_session'}), name='session_confirm'),
    ])


def get_jwt_status_urls(enabled=None):
    """Read-only JWT status probe (``GET jwt/status/``). Always on.

    Restores, under the v1 canon, the read-only sibling of the
    unversioned ``api/jwt/{refresh,status}`` mount that a fleet host's
    own ``core/urls.py`` retired (audit tag AUTH-02, 2026-08-24) —
    deliberately narrower than what was retired there.
    ``stapel_core.django.jwt.views.JWTStatusView`` only decodes and
    reports the caller's OWN cookie-borne tokens (no re-mint, no
    ``load_user_by_uid`` trust decision), so it carries none of the risk
    that got ``jwt/refresh/`` retired from that surface — refresh stays
    on the session-tracked ``token/refresh/`` above.

    Reference consumer: stapel-core's admin session-timeout widget
    (``static/admin/js/jwt_session.js``, loaded on every admin page via
    ``base_site.html``), which used to hardcode the pre-v1, now-404
    literal ``/auth/api/jwt/status/`` — this is the path it should poll
    instead.
    """
    from stapel_core.django.jwt.views import JWTStatusView

    return _gated('jwt_status', enabled, (), [
        path('jwt/status/', JWTStatusView.as_view(), name='jwt_status'),
    ])


def get_anonymous_urls(enabled=None):
    """Anonymous (guest) authentication. Gated by AUTH_ANONYMOUS.

    Its own axis, independent of the email/phone method gates — a deployment
    with all OTP methods off can still serve guests (and vice versa). The
    path is unchanged from when it lived inside the otp factory.
    """
    return _gated('anonymous', enabled, ('AUTH_ANONYMOUS',), [
        path('anonymous/', AuthViewSet.as_view({'post': 'anonymous'}), name='anonymous'),
    ])


def get_otp_urls(enabled=None):
    """Email/phone OTP auth, me/logout/verify, authenticator change.

    Gated by the email/phone login+registration flags. Anonymous auth moved
    to its own factory (get_anonymous_urls) — it is a separate axis.
    """
    return _gated('otp', enabled, (
        'AUTH_EMAIL_LOGIN', 'AUTH_EMAIL_REGISTRATION',
        'AUTH_PHONE_LOGIN', 'AUTH_PHONE_REGISTRATION',
    ), [
        # Email authentication (OTP-based)
        path('email/request/', AuthViewSet.as_view({'post': 'email_request'}), name='email_request'),
        path('email/verify/', AuthViewSet.as_view({'post': 'email_verify'}), name='email_verify'),

        # Phone authentication (OTP-based)
        path('phone/request/', AuthViewSet.as_view({'post': 'phone_request'}), name='phone_request'),
        path('phone/verify/', AuthViewSet.as_view({'post': 'phone_verify'}), name='phone_verify'),

        # User info and logout
        path('me/', AuthViewSet.as_view({'get': 'me'}), name='me'),
        # POST only: a state-changing GET is a logout anybody can trigger
        # with a link or an <img> from another site.
        path('logout/', AuthViewSet.as_view({'post': 'logout'}), name='logout'),

        # Token verification
        path('verify/', AuthViewSet.as_view({'post': 'verify_token'}), name='verify_token'),

        # ── Authenticator Change: Phone Instant ──
        path('phone/change/instant/request-old/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_request_old'}), name='phone_instant_request_old'),
        path('phone/change/instant/verify-old/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_verify_old'}), name='phone_instant_verify_old'),
        path('phone/change/instant/request-new/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_request_new'}), name='phone_instant_request_new'),
        path('phone/change/instant/verify-new/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_verify_new'}), name='phone_instant_verify_new'),

        # ── Authenticator Change: Email Instant ──
        path('email/change/instant/request-old/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_request_old'}), name='email_instant_request_old'),
        path('email/change/instant/verify-old/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_verify_old'}), name='email_instant_verify_old'),
        path('email/change/instant/request-new/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_request_new'}), name='email_instant_request_new'),
        path('email/change/instant/verify-new/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_verify_new'}), name='email_instant_verify_new'),

        # ── Authenticator Change: Phone Delayed ──
        path('phone/change/delayed/initiate/', AuthenticatorChangeViewSet.as_view({'post': 'phone_delayed_initiate'}), name='phone_delayed_initiate'),
        path('phone/change/delayed/status/', AuthenticatorChangeViewSet.as_view({'get': 'phone_delayed_status'}), name='phone_delayed_status'),
        path('phone/change/delayed/cancel/', AuthenticatorChangeViewSet.as_view({'post': 'phone_delayed_cancel'}), name='phone_delayed_cancel'),

        # ── Authenticator Change: Email Delayed ──
        path('email/change/delayed/initiate/', AuthenticatorChangeViewSet.as_view({'post': 'email_delayed_initiate'}), name='email_delayed_initiate'),
        path('email/change/delayed/status/', AuthenticatorChangeViewSet.as_view({'get': 'email_delayed_status'}), name='email_delayed_status'),
        path('email/change/delayed/cancel/', AuthenticatorChangeViewSet.as_view({'post': 'email_delayed_cancel'}), name='email_delayed_cancel'),
    ])


def get_oauth_urls(enabled=None):
    """OAuth login + server-side authorize/callback flows + account links
    (security-profile: connect/disconnect additional provider accounts)."""
    return _gated('oauth', enabled, ('AUTH_OAUTH_LOGIN', 'AUTH_OAUTH_REGISTRATION'), [
        path('oauth/login/', AuthViewSet.as_view({'post': 'oauth_login'}), name='oauth_login'),
        path('oauth/<str:provider>/authorize/', AuthViewSet.as_view({'get': 'oauth_authorize'}), name='oauth_authorize'),
        path('oauth/<str:provider>/callback/', AuthViewSet.as_view({'get': 'oauth_callback'}), name='oauth_callback'),
        path('oauth/<str:provider>/callback', AuthViewSet.as_view({'get': 'oauth_callback'}), name='oauth_callback_noslash'),
        path('oauth/links/', OAuthLinkViewSet.as_view({'get': 'list_links', 'post': 'link'}), name='oauth_links'),
        path('oauth/links/<str:provider>/', OAuthLinkViewSet.as_view({'delete': 'unlink'}), name='oauth_link_unlink'),
    ])


def get_password_urls(enabled=None):
    """Password login/change/reset/registration."""
    return _gated('password', enabled, ('AUTH_PASSWORD_LOGIN', 'AUTH_PASSWORD_REGISTRATION'), [
        path('password/login/', PasswordViewSet.as_view({'post': 'login'}), name='password_login'),
        path('password/methods/', PasswordViewSet.as_view({'get': 'methods'}), name='password_methods'),
        path('password/change/', PasswordViewSet.as_view({'post': 'change_direct'}), name='password_change'),
        path('password/change/otp/request/', PasswordViewSet.as_view({'post': 'change_otp_request'}), name='password_change_otp_request'),
        path('password/change/otp/verify/', PasswordViewSet.as_view({'post': 'change_otp_verify'}), name='password_change_otp_verify'),
        path('password/reset/email/request/', PasswordViewSet.as_view({'post': 'reset_email_request'}), name='password_reset_email_request'),
        path('password/reset/email/verify/', PasswordViewSet.as_view({'post': 'reset_email_verify'}), name='password_reset_email_verify'),
        path('password/reset/phone/request/', PasswordViewSet.as_view({'post': 'reset_phone_request'}), name='password_reset_phone_request'),
        path('password/reset/phone/verify/', PasswordViewSet.as_view({'post': 'reset_phone_verify'}), name='password_reset_phone_verify'),
        path('password/register/', PasswordViewSet.as_view({'post': 'register'}), name='password_register'),
        # Forced first-login password change (org-program §C2). No conf flag
        # of its own: the intermediate is driven by USER flags
        # (password_change_required) — without a flagged account the endpoint
        # is unreachable-in-practice and harmless, and it is only ever
        # entered from a password login, so it rides this factory's gate.
        path('password/forced-change/', PasswordViewSet.as_view({'post': 'forced_change'}), name='password_forced_change'),
    ])


def get_qr_urls(enabled=None):
    """QR session-share / login-request auth."""
    return _gated('qr', enabled, ('AUTH_QR_LOGIN',), [
        path('qr/generate/', QRAuthViewSet.as_view({'post': 'generate'}), name='qr_generate'),
        path('qr/<str:key>/status/', QRAuthViewSet.as_view({'get': 'qr_status'}), name='qr_status'),
        path('qr/<str:key>/scan/', QRAuthViewSet.as_view({'get': 'scan'}), name='qr_scan'),
        path('qr/<str:key>/confirm/', QRAuthViewSet.as_view({'post': 'confirm'}), name='qr_confirm'),
        path('qr/<str:key>/reject/', QRAuthViewSet.as_view({'post': 'reject'}), name='qr_reject'),
    ])


def get_mfa_urls(enabled=None):
    """TOTP (gated by AUTH_TOTP) and passkeys (gated by AUTH_PASSKEY_LOGIN)."""
    return _gated('mfa.totp', enabled, ('AUTH_TOTP',), [
        path('totp/setup/', TOTPViewSet.as_view({'post': 'setup'}), name='totp_setup'),
        path('totp/setup/confirm/', TOTPViewSet.as_view({'post': 'confirm_setup'}), name='totp_setup_confirm'),
        path('totp/disable/', TOTPViewSet.as_view({'post': 'disable'}), name='totp_disable'),
        path('totp/disable-otp/request/', TOTPViewSet.as_view({'post': 'disable_request_otp'}), name='totp_disable_otp_request'),
        path('totp/challenge/verify/', TOTPViewSet.as_view({'post': 'challenge_verify'}), name='totp_challenge_verify'),
        # ── TOTP delayed change (lost device, anti-takeover) ──
        path('totp/change/delayed/initiate/', TOTPViewSet.as_view({'post': 'delayed_initiate'}), name='totp_delayed_initiate'),
        path('totp/change/delayed/status/', TOTPViewSet.as_view({'get': 'delayed_status'}), name='totp_delayed_status'),
        path('totp/change/delayed/cancel/', TOTPViewSet.as_view({'post': 'delayed_cancel'}), name='totp_delayed_cancel'),
    ]) + _gated('mfa.passkey', enabled, ('AUTH_PASSKEY_LOGIN',), [
        path('passkey/', PasskeyViewSet.as_view({'get': 'get_list'}), name='passkey_list'),
        path('passkey/register/begin/', PasskeyViewSet.as_view({'post': 'register_begin'}), name='passkey_register_begin'),
        path('passkey/register/complete/', PasskeyViewSet.as_view({'post': 'register_complete'}), name='passkey_register_complete'),
        path('passkey/authenticate/begin/', PasskeyViewSet.as_view({'post': 'auth_begin'}), name='passkey_auth_begin'),
        path('passkey/authenticate/complete/', PasskeyViewSet.as_view({'post': 'auth_complete'}), name='passkey_auth_complete'),
        # One path, two verbs: PATCH renames the credential's label, DELETE
        # retires it. Both are scoped by PasskeyViewSet._own_credential.
        # The route name stays `passkey_destroy` even though it now serves
        # both — a URL name is something host projects reverse(), so renaming
        # it to match the widened surface would break them for cosmetics.
        path('passkey/<str:pk>/', PasskeyViewSet.as_view({'patch': 'rename', 'delete': 'destroy'}), name='passkey_destroy'),
    ]) + _gated('mfa.enroll', enabled, ('AUTH_TOTP', 'AUTH_PASSKEY_LOGIN'), [
        # First-login mfa_enroll exchange (org-program §C2). No conf flag of
        # its own — the flow is driven by the USER flag
        # (mfa_enrollment_required); it needs at least one strong-factor
        # surface to be useful, so it is mounted while either the TOTP or
        # the passkey block is on (OR-composition, same as every GateEntry).
        path('mfa/enroll/exchange/', MfaEnrollViewSet.as_view({'post': 'exchange'}), name='mfa_enroll_exchange'),
    ])


def get_verification_urls(enabled=None):
    """Step-up verification challenge endpoints (stapel_core.verification). Always on."""
    return _gated('verification', enabled, (), [
        # NB: registered before the <str:challenge_id> routes so the literal
        # "preferences" segment is not swallowed by the challenge_id pattern.
        path('verification/preferences/', VerificationPreferenceViewSet.as_view({'get': 'list_preferences', 'put': 'set_preference'}), name='verification_preferences'),
        path('verification/<str:challenge_id>/', VerificationViewSet.as_view({'get': 'info'}), name='verification_info'),
        path('verification/<str:challenge_id>/initiate/', VerificationViewSet.as_view({'post': 'initiate'}), name='verification_initiate'),
        path('verification/<str:challenge_id>/complete/', VerificationViewSet.as_view({'post': 'complete'}), name='verification_complete'),
    ])


def get_magic_link_urls(enabled=None):
    """Magic link request/verify."""
    return _gated('magic_link', enabled, ('AUTH_MAGIC_LINK_LOGIN',), [
        path('magic/request/', MagicLinkViewSet.as_view({'post': 'request_link'}), name='magic_request'),
        path('magic/verify/', MagicLinkViewSet.as_view({'get': 'verify'}), name='magic_verify'),
    ])


def get_login_grant_urls(enabled=None):
    """Login grant exchange (workspaces-org-program §B3). Gated by AUTH_LOGIN_GRANT.

    The issuing side is the ``auth.issue_login_grant`` comm function (no HTTP
    surface); only the exchange endpoint is mounted here.
    """
    return _gated('login_grant', enabled, ('AUTH_LOGIN_GRANT',), [
        path('grant/exchange/', LoginGrantViewSet.as_view({'post': 'exchange'}), name='grant_exchange'),
    ])


def get_oauth_server_urls(enabled=None):
    """OAuth 2.1 authorization server (``stapel_auth.oauth_server``). Gated by
    AUTH_OAUTH_SERVER; needs the ``oauth-server`` extra.

    Returns one namespaced include (``oauth2_provider``) holding
    ``authorize/``, ``token/``, ``revoke_token/``, ``introspect/`` and
    ``.well-known/oauth-authorization-server``. It is a separate mount, not
    part of this module's ``v1/`` set, and never part of ``urlpatterns``:
    django-oauth-toolkit is optional, and nothing here imports it while the
    gate is off. Its views are plain Django views, so the gate entry owns no
    ``docs/schema.json`` operation.

    Building the patterns verifies the posture (Django runs no system checks
    at WSGI/ASGI boot): ``ImproperlyConfigured`` unless AUTH_OAUTH_SERVER is
    on and boot checks E009-E018, E020, E022 and E023 are clean, ``enabled=True``
    included. Mount it under a path without ``/api/`` (stapel_auth.E019), and
    never django-oauth-toolkit's own ``oauth2_provider.urls`` (E021).
    """
    GATE_REGISTRY['oauth_server'] = GateEntry('oauth_server', ('AUTH_OAUTH_SERVER',), ())
    if not _gate(enabled, 'AUTH_OAUTH_SERVER'):
        return []
    from importlib.util import find_spec

    from django.core.exceptions import ImproperlyConfigured

    if find_spec('oauth2_provider') is None:
        raise ImproperlyConfigured(
            "AUTH_OAUTH_SERVER is on but django-oauth-toolkit is not installed: "
            "pip install 'stapel-auth[oauth-server]'"
        )
    # The posture check first: it imports no DOT model, so a server whose
    # oauth2_provider app is not installed is refused with E009 here rather
    # than by a RuntimeError from importing the views.
    from .oauth_server.checks import mount_refusal

    refusal = mount_refusal()
    if refusal:
        raise ImproperlyConfigured(
            "get_oauth_server_urls() refuses to mount the authorization server:\n  " + "\n  ".join(refusal)
        )
    from .oauth_server.urls import urlpatterns_for_mount

    return urlpatterns_for_mount()


# Declared at import like every other entry; the full set below never mounts it.
get_oauth_server_urls(enabled=False)


def get_sso_urls(enabled=None):
    """Enterprise SSO: SAML SP + OIDC RP + org admin CRUD."""
    return _gated('sso', enabled, ('AUTH_SSO_LOGIN', 'AUTH_SSO_REGISTRATION'), [
        path('sso/lookup/', SSODomainLookupView.as_view(), name='sso_lookup'),
        # Unified login entry point (SAML or OIDC, dispatched by org config)
        path('sso/<slug:slug>/login/', SSOLoginView.as_view(), name='sso_login'),
        # SAML ACS + metadata (backend-facing, IdP posts here)
        path('sso/<slug:slug>/saml/metadata/', SAMLMetadataView.as_view(), name='sso_saml_metadata'),
        path('sso/<slug:slug>/saml/acs/', SAMLACSView.as_view(), name='sso_saml_acs'),
        # OIDC callback (backend-facing, IdP redirects here)
        path('sso/<slug:slug>/oidc/callback/', OIDCCallbackView.as_view(), name='sso_oidc_callback'),
        # Admin CRUD
        path('sso/orgs/', SSOAdminViewSet.as_view({'get': 'list_orgs', 'post': 'create_org'}), name='sso_orgs'),
        path('sso/orgs/<slug:slug>/', SSOAdminViewSet.as_view({'get': 'get_org', 'patch': 'update_org', 'delete': 'delete_org'}), name='sso_org'),
        path('sso/orgs/<slug:slug>/config/', SSOAdminViewSet.as_view({'put': 'upsert_config', 'patch': 'upsert_config'}), name='sso_org_config'),
    ])


def get_security_urls(enabled=None):
    """Security status, audit log, suspicious-session revoke. Always on."""
    return _gated('security', enabled, (), [
        path('security/status/', SecurityStatusViewSet.as_view({'get': 'status'}), name='security_status'),
        path('security/audit/', AuditLogViewSet.as_view({'get': 'get_log'}), name='security_audit'),
        path('security/revoke-suspicious/', RevokeSuspiciousView.as_view(), name='revoke_suspicious'),
    ])


def get_openid_urls(enabled=None):
    """JWKS / OpenID discovery / token introspection. Always on."""
    return _gated('openid', enabled, (), [
        path('.well-known/jwks.json', JWKSView.as_view({'get': 'jwks'}), name='jwks'),
        path('.well-known/openid-configuration', OpenIDConfigurationView.as_view({'get': 'openid_configuration'}), name='openid-configuration'),
        path('oauth2/introspect/', TokenIntrospectView.as_view(), name='oauth2_introspect'),
    ])


def get_error_keys_urls(enabled=None):
    """Error-key registry for the stapel-translate collector. Always on.

    ``GET /auth/api/v1/error-keys/`` — service/staff only (see
    ``stapel_core.django.api.errors.ErrorKeysView``). Deliberately out of the
    OpenAPI contract (``schema = None``) and out of the flow gate
    (``/error-keys`` is on the flows allowlist): it is an internal
    infrastructure endpoint, not part of the product surface.
    """
    from stapel_auth.errors import AuthErrorKeysView

    return _gated('error_keys', enabled, (), [
        path('error-keys/', AuthErrorKeysView.as_view(), name='error-keys'),
    ])


def get_site_bootstrap_urls(enabled=None):
    """``GET /auth/api/v1/site/`` — host → brand. Always on, public.

    The route comes from ``stapel_core.django.sites`` rather than from a view
    of our own: the registry it answers from is core's, and the storefront
    needs ONE address that is the same in every deployment. Auth is where it
    is mounted because auth is the one module every fleet installs and the
    only one already public at ``/api/v1/`` before a session exists.

    Deliberately ungated: a storefront asks who it is before its first paint,
    with no cookie and no account, and a feature flag that could hide the
    answer would leave a page with no brand at all.
    """
    from stapel_core.django.sites.urls import get_site_urls

    return _gated('site', enabled, (), list(get_site_urls()))


def get_admin_api_urls(enabled=None):
    """Service keys, capabilities, admin user broker, admin audit. Always on."""
    # SimpleRouter: no API root view, so the bare v1/ prefix stays free for a
    # sibling module mounted under the same prefix.
    router = SimpleRouter(trailing_slash=False)
    router.register(r'service-keys', ServiceAPIKeyViewSet, basename='service-keys')
    return _gated('admin_api', enabled, (), [
        # Router URLs
        path('', include(router.urls)),

        # ── Auth Capabilities ──────────────────────────────────────────────────
        path('capabilities/', CapabilitiesView.as_view(), name='capabilities'),

        # ── Admin User Broker ─────────────────────────────────────────────────
        path('admin-users/', AdminUserViewSet.as_view({'post': 'create_user'}), name='admin-users'),

        # ── Admin Audit Log ───────────────────────────────────────────────────
        path('admin/audit/', AdminAuditLogViewSet.as_view({'get': 'list_logs'}), name='admin-audit'),

        # ── Staff Roles (admin-suite AS-2; auth is the single writer, A2) ────
        path('staff-roles/', StaffRoleViewSet.as_view({'get': 'list_assignments', 'post': 'assign'}), name='staff-roles'),
        path('staff-roles/<uuid:assignment_id>/', StaffRoleViewSet.as_view({'delete': 'revoke'}), name='staff-role-detail'),
    ])


# Full URL set — identical paths and names to the pre-factory monolithic
# urls.py. Feature flags are enforced per-request inside the views (403),
# exactly as before; pass the factories to your own URLconf if you want
# disabled features to 404 instead.
urlpatterns = (
    get_sessions_urls(enabled=True)
    + get_jwt_status_urls(enabled=True)
    + get_otp_urls(enabled=True)
    + get_anonymous_urls(enabled=True)
    + get_oauth_urls(enabled=True)
    + get_admin_api_urls(enabled=True)
    + get_password_urls(enabled=True)
    + get_qr_urls(enabled=True)
    + get_security_urls(enabled=True)
    + get_mfa_urls(enabled=True)
    + get_magic_link_urls(enabled=True)
    + get_login_grant_urls(enabled=True)
    + get_sso_urls(enabled=True)
    + get_openid_urls(enabled=True)
    + get_verification_urls(enabled=True)
    + get_error_keys_urls(enabled=True)
    + get_site_bootstrap_urls(enabled=True)
)
