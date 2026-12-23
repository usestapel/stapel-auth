"""URL configuration for stapel-auth.

Composable per-feature urlpatterns factories. Hosts can either

    include('stapel_auth.urls')          # what the configuration enables

or assemble their own URLconf from the factories:

    from stapel_auth.urls import get_otp_urls, get_password_urls
    urlpatterns = [*get_otp_urls(), *get_password_urls()]

Each factory is gated by the corresponding AUTH_* feature flags from
stapel_auth.conf (``enabled=None`` — the default — consults the flags,
``enabled=True/False`` overrides them). This module's own ``urlpatterns``
consults the flags everywhere, so ``include('stapel_auth.urls')`` mounts what
the configuration enables: a feature the configuration turned off is not
mounted (404, absent from the schema). The view-level check stays as a second
layer.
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
    'get_oauth_connections_urls', 'get_site_bootstrap_urls', 'get_capabilities_urls', 'urlpatterns',
]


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


#: ``{block: (sensitive, why-always-on)}``. Declared beside the gate, not at
#: each call site, so the table of "what is unconditional and why" is one
#: screen. ``sensitive`` blocks are the ones a mount against their own flags
#: turns into an unsilenceable boot error (stapel_core.surface.E001).
_BLOCK_META = {
    'anonymous': (True, ''),
    # Reset verify issues a session: forced open, it is a sign-in by
    # one-time code that the configuration did not ask for.
    'password.reset': (True, ''),
    'sso': (True, ''),
    'service_keys': (True, ''),
    'admin_api': (True, ''),
    'introspect': (True, ''),
    'oauth_server': (True, ''),
    'oauth_server_connections': (True, ''),
    'sessions': (False, "token refresh and the caller's own session list: plumbing of every session this module issues"),
    'jwt_status': (False, "read-only probe of the caller's own cookie tokens; mints nothing"),
    'verification': (False, "step-up challenge endpoints: any gated flow of any module completes through them"),
    'security': (False, "the caller's own security status, audit log and suspicious-session revoke"),
    'capabilities': (False, "the frontend asks which doors exist before it can show any sign-in form"),
    'error_keys': (False, "internal registry read by the translation collector; out of the product contract"),
    'site': (False, "host to brand, asked before the first paint with no cookie and no account"),
    'password.forced_change': (False, "resolves the first-login challenge any sign-in door answers a flagged account with; inert without a challenge token one of them minted"),
}


#: Gates of the single-flag blocks that ``GET capabilities/`` reports beside
#: the sign-in methods. The answer reads these same tuples, so it is what the
#: URLconf mounts.
LEGACY_TOKEN_FLAGS = ('AUTH_LEGACY_TOKEN_LOGIN',)
LOGIN_GRANT_FLAGS = ('AUTH_LOGIN_GRANT',)
SERVICE_API_KEYS_FLAGS = ('AUTH_SERVICE_API_KEYS',)
ADMIN_API_FLAGS = ('AUTH_ADMIN_API',)
OPENID_DISCOVERY_FLAGS = ('AUTH_OPENID_DISCOVERY',)
TOKEN_INTROSPECTION_FLAGS = ('AUTH_TOKEN_INTROSPECTION',)
#: The authorization server and its connected-applications block.
OAUTH_SERVER_FLAGS = ('AUTH_OAUTH_SERVER',)

#: The gates of the sign-in doors: every block below whose views issue a
#: session for a caller who holds none. A channel is open while its login OR
#: its registration axis is on (stapel_auth.W015).
_EMAIL_DOORS = ('AUTH_EMAIL_LOGIN', 'AUTH_EMAIL_REGISTRATION')
_PHONE_DOORS = ('AUTH_PHONE_LOGIN', 'AUTH_PHONE_REGISTRATION')
#: The password doors. Reset rides them: a deployment that signs users in
#: with a password lets them recover it, and only such a deployment does.
_PASSWORD_DOORS = ('AUTH_PASSWORD_LOGIN', 'AUTH_PASSWORD_REGISTRATION')
_OAUTH_DOORS = ('AUTH_OAUTH_LOGIN', 'AUTH_OAUTH_REGISTRATION')
_SSO_DOORS = ('AUTH_SSO_LOGIN', 'AUTH_SSO_REGISTRATION')
_ANONYMOUS_DOORS = ('AUTH_ANONYMOUS',)
_QR_DOORS = ('AUTH_QR_LOGIN',)
_PASSKEY_DOORS = ('AUTH_PASSKEY_LOGIN',)
_MAGIC_LINK_DOORS = ('AUTH_MAGIC_LINK_LOGIN',)

#: The gate of the account plumbing (``me/``, ``logout/``, ``verify/``):
#: whoever holds a session needs it, however the session was issued, so it
#: is mounted while ANY door is on and only then.
#: tests/test_account_plumbing.py fails when a block that issues a session
#: is gated by a flag missing here.
ANY_SIGN_IN_FLAGS = (
    _EMAIL_DOORS + _PHONE_DOORS + _PASSWORD_DOORS + LEGACY_TOKEN_FLAGS
    + _OAUTH_DOORS + _SSO_DOORS + _ANONYMOUS_DOORS + _QR_DOORS
    + _PASSKEY_DOORS + _MAGIC_LINK_DOORS + LOGIN_GRANT_FLAGS
)

#: The doors that can issue a first, non-guest, first-party browser session
#: on their own: what a signed-out user the authorization server sends to
#: ``LOGIN_URL`` can use (stapel_auth.W017).
FIRST_SESSION_FLAGS = (
    _EMAIL_DOORS + _PHONE_DOORS + _PASSWORD_DOORS + _OAUTH_DOORS + _SSO_DOORS + _MAGIC_LINK_DOORS
)
#: The other sign-in doors: a guest session (anonymous), one that needs a
#: device already signed in (QR), a passkey (registered from a session), and
#: credentials another system minted (the legacy token, a login grant).
#: tests/test_oauth_server_config.py pins that the two tuples cover
#: ANY_SIGN_IN_FLAGS.
NOT_A_FIRST_SESSION_FLAGS = (
    _ANONYMOUS_DOORS + _QR_DOORS + _PASSKEY_DOORS + LEGACY_TOKEN_FLAGS + LOGIN_GRANT_FLAGS
)


def _gated(name, enabled, flags, patterns, *, outside_canon=''):
    """Register a gated URL block and apply its gate in one step.

    Records ``(name, flags, patterns)`` in GATE_REGISTRY unconditionally
    (the registry describes the full surface, not the current config), then
    hands the decision to ``stapel_core.django.surface.gated_urls`` — the one
    mechanism every library uses, which also records the block in core's
    SURFACE_REGISTRY and lets the boot checks see a block mounted against its
    own flags. ``enabled=None`` consults the ``AUTH_*`` flags;
    ``enabled=True/False`` overrides them.

    A block with no flags is always on and must have its reason in
    ``_BLOCK_META``. ``outside_canon`` is core's exemption from its
    sub-surface path rule (``stapel_core.mounts.E004``), with the reason; it
    covers every leaf of the block, so only a block whose leaves are all
    protocol routes carries it.
    """
    from stapel_core.django.surface import gated_urls

    from .conf import auth_settings

    sensitive, reason = _BLOCK_META.get(name, (False, ''))
    GATE_REGISTRY[name] = GateEntry(name, tuple(flags), tuple(patterns))
    return gated_urls(
        f"auth.{name}", flags, patterns,
        settings=auth_settings, enabled=enabled, sensitive=sensitive, reason=reason,
        outside_canon=outside_canon,
    )


def get_sessions_urls(enabled=None):
    """JWT token refresh + session management (always on) + the legacy
    credential endpoint (gated by AUTH_LEGACY_TOKEN_LOGIN).

    ``POST /token/`` is a login surface, not session plumbing: it trades a
    password for a session exactly like ``/password/login/``. It used to ride
    the always-on 'sessions' entry, which is how it ended up as the one
    password door with no gate at all. It now has its own gate entry; the
    view additionally requires AUTH_PASSWORD_LOGIN per request.
    """
    return _gated('legacy_token', enabled, LEGACY_TOKEN_FLAGS, [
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
    return _gated('anonymous', enabled, _ANONYMOUS_DOORS, [
        path('anonymous/', AuthViewSet.as_view({'post': 'anonymous'}), name='anonymous'),
    ])


#: Starting a delayed phone/e-mail change; each channel also needs its door.
DELAYED_CONTACT_CHANGE_FLAGS = ('AUTH_DELAYED_CONTACT_CHANGE',)


def _with_door(enabled, door):
    """``enabled`` for a block that mounts only beside a sign-in door: with the
    configuration deciding (``None``) and the door closed, the block is off."""
    from stapel_core.django.surface import flags_on

    from .conf import auth_settings

    if enabled is None and not flags_on(auth_settings, door):
        return False
    return enabled


def get_otp_urls(enabled=None):
    """Email and phone one-time-code auth, authenticator change, me/logout/verify.

    Three blocks, because the flags are three questions: the email routes
    follow ``AUTH_EMAIL_LOGIN``/``AUTH_EMAIL_REGISTRATION``, the phone routes
    ``AUTH_PHONE_LOGIN``/``AUTH_PHONE_REGISTRATION`` (a deployment with only
    email must not carry a phone door), and ``me/``, ``logout/``, ``verify/``
    serve whoever holds a session, however it was issued: mounted while ANY
    sign-in door is on (``ANY_SIGN_IN_FLAGS``), so a password-only or an
    OAuth-only deployment has them too. A host assembling its own URLconf
    gets them from this factory whichever doors it mounts. Anonymous auth is
    its own factory (get_anonymous_urls).

    Starting a delayed change (``request-new/``, ``initiate/``) is two more
    blocks: they need their channel's door and ``AUTH_DELAYED_CONTACT_CHANGE``.
    ``status/`` and ``cancel/`` stay with the channel.
    """
    return _gated('otp_email', enabled, _EMAIL_DOORS, [
        path('email/request/', AuthViewSet.as_view({'post': 'email_request'}), name='email_request'),
        path('email/verify/', AuthViewSet.as_view({'post': 'email_verify'}), name='email_verify'),
        path('email/change/instant/request-old/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_request_old'}), name='email_instant_request_old'),
        path('email/change/instant/verify-old/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_verify_old'}), name='email_instant_verify_old'),
        path('email/change/instant/request-new/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_request_new'}), name='email_instant_request_new'),
        path('email/change/instant/verify-new/', AuthenticatorChangeViewSet.as_view({'post': 'email_instant_verify_new'}), name='email_instant_verify_new'),
        # Not behind AUTH_DELAYED_CONTACT_CHANGE: a request made while it was on
        # stays visible to its owner and can be cancelled.
        path('email/change/delayed/status/', AuthenticatorChangeViewSet.as_view({'get': 'email_delayed_status'}), name='email_delayed_status'),
        path('email/change/delayed/cancel/', AuthenticatorChangeViewSet.as_view({'post': 'email_delayed_cancel'}), name='email_delayed_cancel'),
    ]) + _gated('contact_change.delayed_email', _with_door(enabled, _EMAIL_DOORS), DELAYED_CONTACT_CHANGE_FLAGS, [
        path('email/change/delayed/request-new/', AuthenticatorChangeViewSet.as_view({'post': 'email_delayed_request_new'}), name='email_delayed_request_new'),
        path('email/change/delayed/initiate/', AuthenticatorChangeViewSet.as_view({'post': 'email_delayed_initiate'}), name='email_delayed_initiate'),
    ]) + _gated('otp_phone', enabled, _PHONE_DOORS, [
        path('phone/request/', AuthViewSet.as_view({'post': 'phone_request'}), name='phone_request'),
        path('phone/verify/', AuthViewSet.as_view({'post': 'phone_verify'}), name='phone_verify'),
        path('phone/change/instant/request-old/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_request_old'}), name='phone_instant_request_old'),
        path('phone/change/instant/verify-old/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_verify_old'}), name='phone_instant_verify_old'),
        path('phone/change/instant/request-new/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_request_new'}), name='phone_instant_request_new'),
        path('phone/change/instant/verify-new/', AuthenticatorChangeViewSet.as_view({'post': 'phone_instant_verify_new'}), name='phone_instant_verify_new'),
        # Not behind AUTH_DELAYED_CONTACT_CHANGE: a request made while it was on
        # stays visible to its owner and can be cancelled.
        path('phone/change/delayed/status/', AuthenticatorChangeViewSet.as_view({'get': 'phone_delayed_status'}), name='phone_delayed_status'),
        path('phone/change/delayed/cancel/', AuthenticatorChangeViewSet.as_view({'post': 'phone_delayed_cancel'}), name='phone_delayed_cancel'),
    ]) + _gated('contact_change.delayed_phone', _with_door(enabled, _PHONE_DOORS), DELAYED_CONTACT_CHANGE_FLAGS, [
        path('phone/change/delayed/request-new/', AuthenticatorChangeViewSet.as_view({'post': 'phone_delayed_request_new'}), name='phone_delayed_request_new'),
        path('phone/change/delayed/initiate/', AuthenticatorChangeViewSet.as_view({'post': 'phone_delayed_initiate'}), name='phone_delayed_initiate'),
    ]) + _gated('account', enabled, ANY_SIGN_IN_FLAGS, [
        path('me/', AuthViewSet.as_view({'get': 'me'}), name='me'),
        # POST only: a state-changing GET is a logout anybody can trigger
        # with a link or an <img> from another site.
        path('logout/', AuthViewSet.as_view({'post': 'logout'}), name='logout'),
        # Validates any access token this module issued; no channel in it.
        path('verify/', AuthViewSet.as_view({'post': 'verify_token'}), name='verify_token'),
    ])


def get_oauth_urls(enabled=None):
    """OAuth login + server-side authorize/callback flows + account links
    (security-profile: connect/disconnect additional provider accounts)."""
    return _gated('oauth', enabled, _OAUTH_DOORS, [
        path('oauth/login/', AuthViewSet.as_view({'post': 'oauth_login'}), name='oauth_login'),
        path('oauth/<str:provider>/authorize/', AuthViewSet.as_view({'get': 'oauth_authorize'}), name='oauth_authorize'),
        path('oauth/<str:provider>/callback/', AuthViewSet.as_view({'get': 'oauth_callback'}), name='oauth_callback'),
        path('oauth/<str:provider>/callback', AuthViewSet.as_view({'get': 'oauth_callback'}), name='oauth_callback_noslash'),
        path('oauth/links/', OAuthLinkViewSet.as_view({'get': 'list_links', 'post': 'link'}), name='oauth_links'),
        path('oauth/links/<str:provider>/', OAuthLinkViewSet.as_view({'delete': 'unlink'}), name='oauth_link_unlink'),
    ])


#: The gates of the manage and reset blocks. ``GET capabilities/`` reports
#: them from these same tuples, so the answer is what is mounted.
PASSWORD_MANAGEMENT_FLAGS = ('AUTH_PASSWORD_MANAGEMENT',)
PASSWORD_RESET_FLAGS = _PASSWORD_DOORS


def get_password_urls(enabled=None):
    """Password sign-in, account password management, reset, forced change.

    Four blocks:

    * ``password`` — ``login`` and ``register``, the password doors.
    * ``password.manage`` — ``methods``, ``change``, ``change/otp/*``. Every
      route needs a session, so it serves whoever signed in by any method:
      ``AUTH_PASSWORD_MANAGEMENT``, on by default.
    * ``password.reset`` — public, and ``reset/{email,phone}/verify/`` issue a
      session: a reset is a sign-in by one-time code. Part of password
      authentication: mounted exactly while a password door is on.
      (``/token/`` needs ``AUTH_PASSWORD_LOGIN`` too, so it adds no door.)
    * ``password.forced_change`` — resolves the first-login challenge. Always
      on: every sign-in door, not only the password ones, answers a flagged
      account with a ``requires=password_change`` challenge
      (``sessions.guard.first_login_error``), and this is its only resolver.

    The routes keep their 0.55.0 order.
    """
    doors = _gated('password', enabled, _PASSWORD_DOORS, [
        path('password/login/', PasswordViewSet.as_view({'post': 'login'}), name='password_login'),
        path('password/register/', PasswordViewSet.as_view({'post': 'register'}), name='password_register'),
    ])
    manage = _gated('password.manage', enabled, PASSWORD_MANAGEMENT_FLAGS, [
        path('password/methods/', PasswordViewSet.as_view({'get': 'methods'}), name='password_methods'),
        path('password/change/', PasswordViewSet.as_view({'post': 'change_direct'}), name='password_change'),
        path('password/change/otp/request/', PasswordViewSet.as_view({'post': 'change_otp_request'}), name='password_change_otp_request'),
        path('password/change/otp/verify/', PasswordViewSet.as_view({'post': 'change_otp_verify'}), name='password_change_otp_verify'),
    ])
    reset = _gated('password.reset', enabled, PASSWORD_RESET_FLAGS, [
        path('password/reset/email/request/', PasswordViewSet.as_view({'post': 'reset_email_request'}), name='password_reset_email_request'),
        path('password/reset/email/verify/', PasswordViewSet.as_view({'post': 'reset_email_verify'}), name='password_reset_email_verify'),
        path('password/reset/phone/request/', PasswordViewSet.as_view({'post': 'reset_phone_request'}), name='password_reset_phone_request'),
        path('password/reset/phone/verify/', PasswordViewSet.as_view({'post': 'reset_phone_verify'}), name='password_reset_phone_verify'),
    ])
    forced = _gated('password.forced_change', enabled, (), [
        path('password/forced-change/', PasswordViewSet.as_view({'post': 'forced_change'}), name='password_forced_change'),
    ])
    return doors[:1] + manage + reset + doors[1:] + forced


def get_qr_urls(enabled=None):
    """QR session-share / login-request auth."""
    return _gated('qr', enabled, _QR_DOORS, [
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
    ]) + _gated('mfa.passkey', enabled, _PASSKEY_DOORS, [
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
    return _gated('magic_link', enabled, _MAGIC_LINK_DOORS, [
        path('magic/request/', MagicLinkViewSet.as_view({'post': 'request_link'}), name='magic_request'),
        path('magic/verify/', MagicLinkViewSet.as_view({'get': 'verify'}), name='magic_verify'),
    ])


def get_login_grant_urls(enabled=None):
    """Login grant exchange (workspaces-org-program §B3). Gated by AUTH_LOGIN_GRANT.

    The issuing side is the ``auth.issue_login_grant`` comm function (no HTTP
    surface); only the exchange endpoint is mounted here.
    """
    return _gated('login_grant', enabled, LOGIN_GRANT_FLAGS, [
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
    on and boot checks E009-E018, E020 and E022-E024 are clean, ``enabled=True``
    included. Mount it under a path without ``/api/`` (stapel_auth.E019), and
    never django-oauth-toolkit's own ``oauth2_provider.urls`` (E021).
    """
    from stapel_core.django.surface import flags_on

    from .conf import auth_settings

    on = bool(enabled) if enabled is not None else flags_on(auth_settings, OAUTH_SERVER_FLAGS)
    patterns = _oauth_server_patterns() if on else []
    return _gated('oauth_server', enabled, OAUTH_SERVER_FLAGS, patterns, outside_canon=OAUTH_SERVER_OUTSIDE_CANON)


#: Why the authorization server's routes are not under an ``api/`` path.
OAUTH_SERVER_OUTSIDE_CANON = (
    "OAuth 2.1 authorization server protocol endpoints: RFC 8414 fixes "
    "/.well-known/oauth-authorization-server at the issuer's origin root, and "
    "authorize/ serves a browser consent form that needs Django's CSRF cookie, "
    "which stapel-core's CsrfExemptAPIMiddleware strips under /api/ (stapel_auth.E019)"
)


def _oauth_server_patterns():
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


# Declared at import for the capabilities inventory; the full set below never
# mounts it. Only GATE_REGISTRY: core's SURFACE_REGISTRY entry is written when
# a host calls the factory, and a re-import of this module must not overwrite it.
GATE_REGISTRY['oauth_server'] = GateEntry('oauth_server', OAUTH_SERVER_FLAGS, ())



def oauth_connections_patterns():
    """The connected-applications routes, unregistered (for a test harness
    that mounts them by hand; hosts use :func:`get_oauth_connections_urls`)."""
    from .oauth_server.api import ConnectionActivityViewSet, ConnectionViewSet

    return [
        path('connections/', ConnectionViewSet.as_view({'get': 'list_connections'}), name='oauth_connections'),
        # Before the detail route, which would read "activity" as an id.
        path(
            'connections/activity/',
            ConnectionActivityViewSet.as_view({'get': 'list_activity'}),
            name='oauth_connection_activity',
        ),
        path(
            'connections/<str:connection_id>/',
            ConnectionViewSet.as_view({'delete': 'disconnect'}),
            name='oauth_connection_disconnect',
        ),
    ]


def get_oauth_connections_urls(enabled=None):
    """The signed-in user's connected applications: ``GET connections/``
    lists them, ``DELETE connections/<id>/`` disconnects one,
    ``GET connections/activity/`` reads what they did. Gated by
    AUTH_OAUTH_SERVER with the server itself (off: not mounted, not in the
    schema). Part of this module's ``v1/`` set; DRF views importing neither
    django-oauth-toolkit nor the server's models until a request arrives."""
    from .oauth_server.api import server_installed

    # The server factory's rule: without the server's apps nothing is
    # mounted (stapel_auth.E009 names it).
    patterns = oauth_connections_patterns() if server_installed() else []
    return _gated('oauth_server_connections', enabled, OAUTH_SERVER_FLAGS, patterns)

def get_sso_urls(enabled=None):
    """Enterprise SSO: SAML SP + OIDC RP + org admin CRUD."""
    return _gated('sso', enabled, _SSO_DOORS, [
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
    """JWKS / OpenID discovery (``AUTH_OPENID_DISCOVERY``) and token
    introspection (``AUTH_TOKEN_INTROSPECTION``). Both off by default.

    A monolith verifies its own tokens and publishes neither; the auth
    service of a split deployment turns both on, because its neighbours
    verify through them.
    """
    return _gated('openid', enabled, OPENID_DISCOVERY_FLAGS, [
        path('.well-known/jwks.json', JWKSView.as_view({'get': 'jwks'}), name='jwks'),
        path('.well-known/openid-configuration', OpenIDConfigurationView.as_view({'get': 'openid_configuration'}), name='openid-configuration'),
    ]) + _gated('introspect', enabled, TOKEN_INTROSPECTION_FLAGS, [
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


def get_capabilities_urls(enabled=None):
    """``GET capabilities/`` — which sign-in methods and features exist here.

    Always on and public: the frontend reads it before it can render any
    sign-in form. It is built from the same flags that mount the blocks, so
    what the page shows and what the backend serves are one answer.
    """
    return _gated('capabilities', enabled, (), [
        path('capabilities/', CapabilitiesView.as_view(), name='capabilities'),
    ])


def get_admin_api_urls(enabled=None):
    """Service keys (``AUTH_SERVICE_API_KEYS``) and the admin user broker,
    admin audit and staff roles (``AUTH_ADMIN_API``). Both off by default.

    Two axes, two blocks: a deployment that only mints service keys has not
    thereby opened the admin broker, and the other way round.
    """
    # SimpleRouter: no API root view, so the bare v1/ prefix stays free for a
    # sibling module mounted under the same prefix.
    router = SimpleRouter(trailing_slash=False)
    router.register(r'service-keys', ServiceAPIKeyViewSet, basename='service-keys')
    return _gated('service_keys', enabled, SERVICE_API_KEYS_FLAGS, [
        path('', include(router.urls)),
    ]) + _gated('admin_api', enabled, ADMIN_API_FLAGS, [
        # ── Admin User Broker ─────────────────────────────────────────────────
        path('admin-users/', AdminUserViewSet.as_view({'post': 'create_user'}), name='admin-users'),

        # ── Admin Audit Log ───────────────────────────────────────────────────
        path('admin/audit/', AdminAuditLogViewSet.as_view({'get': 'list_logs'}), name='admin-audit'),

        # ── Staff Roles (admin-suite AS-2; auth is the single writer, A2) ────
        path('staff-roles/', StaffRoleViewSet.as_view({'get': 'list_assignments', 'post': 'assign'}), name='staff-roles'),
        path('staff-roles/<uuid:assignment_id>/', StaffRoleViewSet.as_view({'delete': 'revoke'}), name='staff-role-detail'),
    ])


# Full URL set. The ``AUTH_*`` flags decide what is mounted (``enabled=None``):
# a method or surface that the configuration turned off does not exist — 404,
# and absent from the OpenAPI schema. Until 0.55 this passed ``enabled=True``
# everywhere and left the answer to each view (a 403 that confirmed the route).
# A host that assembles its own URLconf can still pass ``enabled=True/False``.
urlpatterns = (
    get_sessions_urls()
    + get_jwt_status_urls()
    + get_otp_urls()
    + get_anonymous_urls()
    + get_oauth_urls()
    + get_capabilities_urls()
    + get_admin_api_urls()
    + get_password_urls()
    + get_qr_urls()
    + get_security_urls()
    + get_mfa_urls()
    + get_magic_link_urls()
    + get_login_grant_urls()
    + get_oauth_connections_urls()
    + get_sso_urls()
    + get_openid_urls()
    + get_verification_urls()
    + get_error_keys_urls()
    + get_site_bootstrap_urls()
)
