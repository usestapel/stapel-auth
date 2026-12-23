"""Data Transfer Objects for OAuth and authentication capabilities."""
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class OAuthProviderInfo:
    """OAuth provider available for authentication.

    Attributes:
        id: Provider identifier. Example: google
        name: Display name. Example: Google
    """
    id: str
    name: str


@dataclass
class LinkedOAuthAccountDTO:
    """One OAuth provider account connected to the current user.

    ``primary`` distinguishes the account a user originally registered/logged
    in with (``User.oauth_provider``/``oauth_id`` — immutable through this
    endpoint) from a secondary link the user attached later from their
    security settings page (an actual ``LinkedOAuthAccount`` row, removable
    via DELETE /oauth/links/{provider}/).

    Attributes:
        provider: Provider identifier. Example: google
        email: Email reported by the provider, if any. Example: user@example.com
        display_name: Provider display name/username, if any. Example: Jane Doe
        linked_at: When this account was linked. Example: 2026-07-16T12:00:00Z
        primary: Whether this is the account the user originally registered/
            logged in with (not unlinkable here). Example: false
    """
    provider: str
    email: Optional[str]
    display_name: str
    linked_at: Optional[str]
    primary: bool


@dataclass
class OAuthLinksResponse:
    """All OAuth accounts connected to the current user.

    Attributes:
        links: Connected provider accounts (primary first, then secondary
            links ordered most-recently-linked first).
    """
    links: List["LinkedOAuthAccountDTO"]


@dataclass
class RegistrationCapabilities:
    """Available registration methods for this deployment.

    Attributes:
        phone: Phone OTP registration enabled. Example: true
        email: Email OTP registration enabled. Example: true
        password: Password registration enabled. Example: false
        oauth: Enabled OAuth providers. Example: []
        sso: SSO/SAML JIT provisioning enabled (AUTH_SSO_REGISTRATION; a channel stays open while its login OR registration axis is on, see stapel_auth.W015). Example: true
        anonymous: Guest sessions may be minted (POST /anonymous/, AUTH_ANONYMOUS); a guest is not an account until promoted. Example: true
        password_deanonymizes: Setting a password on a guest session registers it as a full account (AUTH_PASSWORD_DEANONYMIZES). Example: false
        closed_behavior: What a stranger sees on the OTP doors when their method's registration is off: silent, request or verify (AUTH_REGISTRATION_CLOSED_BEHAVIOR). Example: silent
        attribution: A registration stores the attribution object the client sends (AUTH_SIGNUP_ATTRIBUTION). Example: true
        email_mock: Email OTP delivery is mocked in this environment (the
            code is written to logs instead of actually sent) — purely
            informational, does not affect ``email`` above: a mocked channel
            is still enabled, just not really delivering. Lets a host
            frontend show a "dev mode" badge. Example: false
        phone_mock: Same as ``email_mock``, for phone/SMS OTP delivery.
            Example: false
    """
    phone: bool
    email: bool
    password: bool
    oauth: List[OAuthProviderInfo]
    sso: bool
    anonymous: bool
    password_deanonymizes: bool
    closed_behavior: str
    attribution: bool
    email_mock: bool = False
    phone_mock: bool = False


@dataclass
class LoginCapabilities:
    """Available login methods for this deployment.

    Attributes:
        phone: Phone OTP login enabled. Example: true
        email: Email OTP login enabled. Example: true
        password: Password login enabled. Example: false
        oauth: Enabled OAuth providers. Example: []
        sso: SSO login enabled. Example: true
        qr: QR code login enabled. Example: true
        passkey: Passkey/WebAuthn login enabled. Example: true
        magic_link: Magic link login enabled. Example: true
        grant: POST /grant/exchange/ is mounted (AUTH_LOGIN_GRANT). Example: false
        grant_existing_accounts: What a login grant does to an address that already has a full account: login, refuse or step_up (AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS). Example: login
        legacy_token: The deprecated POST /token/ signs in: mounted (AUTH_LEGACY_TOKEN_LOGIN) and password login on. Example: false
        email_mock: Email OTP delivery is mocked in this environment (the
            code is written to logs instead of actually sent) — purely
            informational, does not affect ``email`` above: a mocked channel
            is still enabled, just not really delivering. Lets a host
            frontend show a "dev mode" badge. Example: false
        phone_mock: Same as ``email_mock``, for phone/SMS OTP delivery.
            Example: false
    """
    phone: bool
    email: bool
    password: bool
    oauth: List[OAuthProviderInfo]
    sso: bool
    qr: bool
    passkey: bool
    magic_link: bool
    grant: bool
    grant_existing_accounts: str
    legacy_token: bool
    email_mock: bool = False
    phone_mock: bool = False


@dataclass
class MFACapabilities:
    """Available multi-factor methods for this deployment.

    Attributes:
        totp: TOTP (authenticator app) MFA enabled. Example: true
        passkey: Passkey/WebAuthn enabled (also a login method). Example: true
    """
    totp: bool
    passkey: bool


@dataclass
class AuthMethodInfo:
    """Per-method display descriptor for the sign-in panel (owner directive:
    placement is configured on the backend the same way availability is).

    ``placement`` is configured per-method via ``AUTH_<METHOD>_PLACEMENT``
    (conf.py); ``order`` and ``interaction`` are derived server-side so the
    frontend never has to guess: ``interaction`` follows the client rule
    "main -> inline in the tab; overflow/bottom -> modal, except oauth/sso
    which always redirect to the provider".

    Attributes:
        id: Method identifier — one of email, phone, password, passkey, qr,
            magic_link, sso, oauth. Example: email
        enabled: Whether this method is currently available for LOGIN
            (mirrors the corresponding AUTH_*_LOGIN gate / oauth provider
            count — identical to ``can_login`` below; kept for back-compat
            with clients reading this field before ``can_login`` existed).
            Example: true
        can_login: Whether this method can be used to sign in to an EXISTING
            account (mirrors the corresponding ``AUTH_<M>_LOGIN`` setting —
            same value as ``enabled``). Example: true
        can_register: Whether this method can be used to establish a NEW
            identity anchor / complete registration (mirrors the
            corresponding ``AUTH_<M>_REGISTRATION`` setting). Always
            ``false`` for passkey, qr and magic_link — THE IDENTITY MODEL:
            those are credentials/convenience-login methods with no
            registration axis of their own (no ``AUTH_*_REGISTRATION``
            setting exists for them; registering ends with a verified email,
            phone, or federated identity, never a passkey). Example: true
        placement: Where the client renders this method's trigger. One of
            main (inline in the primary tab strip), overflow (behind the
            "more"/three-dot menu) or bottom (bottom row of secondary
            buttons). Example: main
        order: Sort order among methods sharing the same placement (lower
            first). Example: 0
        interaction: How the client should present the method once
            triggered. One of inline (render in place), modal (open a
            dialog) or redirect (navigate away, e.g. to an OAuth/SSO
            provider). Example: inline
        icon_svg: Inline SVG glyph for this method (24x24, currentColor) — a
            host frontend may render its own icon and ignore this field.
            Example: <svg>...</svg>
        mock: Whether this method's OTP delivery is mocked in this
            environment (code goes to logs, not a real email/SMS) rather
            than the channel being disabled — ``enabled`` already reflects
            true availability; this is additional transparency so a host
            frontend can show a "dev mode" badge next to email/phone. Always
            false for methods without an OTP delivery leg (password,
            passkey, qr, magic_link, sso, oauth). Example: false
    """
    id: str
    enabled: bool
    placement: str
    order: int
    interaction: str
    icon_svg: str
    mock: bool = False
    can_login: bool = False
    can_register: bool = False


@dataclass
class OtpMeta:
    """Server-authoritative OTP parameters — the frontend must read these
    instead of guessing (e.g. hardcoding a 6-box code input when the backend
    actually issues 4-digit codes).

    Every value here is sourced from the exact same function/constant the
    backend issues by: the code lengths come from
    ``otp/services.py.issued_code_length(channel)`` — the SAME function
    ``generate_code`` derives its width from, so a mocked channel reports the
    width of MOCK_OTP_CODE and not OTP_LENGTH — and the rest from
    mfa/services.py.TOTPService.CODE_LENGTH, AUTH_OTP_TTL,
    AUTH_OTP_RESEND_COOLDOWN. A guard test asserts the DB/serializer field
    widths agree with the same constants, so this can't silently drift from
    what the server actually accepts.

    Attributes:
        email_code_length: Digits in the email OTP code this deployment issues — the mock code's width on a mocked channel. Example: 6
        phone_code_length: Digits in the phone/SMS OTP code this deployment issues — the mock code's width on a mocked channel. Example: 6
        totp_code_length: Digits in a TOTP authenticator-app code. Example: 6
        ttl_seconds: Seconds an OTP code stays valid after being sent. Example: 600
        resend_cooldown_seconds: Seconds the client must wait before requesting
            a new OTP code. Example: 30
    """
    email_code_length: int
    phone_code_length: int
    totp_code_length: int
    ttl_seconds: int
    resend_cooldown_seconds: int


@dataclass
class PostureInfo:
    """What kind of installation this is, as the deployment declares it.

    The companion of email_mock/phone_mock: those say a channel is stubbed,
    this says whether that is meant. A stand can be production — public host,
    real TLS, real data — and not yet advertised, and it declares that as
    ``stage="prototype"`` on its posture
    (``stapel_core.django.presets``). Read-only transparency: nothing here
    gates anything, and a monitor uses it to tell a prototype from prod.

    Attributes:
        preset: Declared deployment posture, or null when there is none.
            Example: public_space
        stage: "live" or "prototype", or null when no posture is declared.
            A mocked channel is expected in the prototype stage and a
            defect in the live one. Example: live
    """
    preset: Optional[str] = None
    stage: Optional[str] = None


@dataclass
class PasswordCapabilities:
    """What a client may offer around a password, as mounted here.

    Attributes:
        management: True when the account's own password routes are mounted (methods, change, change/otp/*; AUTH_PASSWORD_MANAGEMENT). Example: true
        reset: True when the forgot-password routes are mounted (reset/*; mounted while password sign-in or password registration is on). Example: false
    """
    management: bool
    reset: bool


@dataclass
class ContactChangeCapabilities:
    """How a signed-in account may replace its phone or e-mail here.

    Attributes:
        delayed: True when the delayed (14-day) change is offered, for an account that cannot receive a code at its current contact (AUTH_DELAYED_CONTACT_CHANGE); starting it needs the code sent to the new value. A client that finds no such key treats it as false. Example: false
    """
    delayed: bool


@dataclass
class ContactProofCapabilities:
    """How the contact request and verify routes tell whose account they serve.

    Attributes:
        current_account: The routes read for_current_account. Always true here; an older server has no such key and ignores the field. Example: true
    """
    current_account: bool = True


@dataclass
class StepUpCapabilities:
    """Which first factors are followed by a TOTP challenge for an account
    with an active device.

    Attributes:
        oauth: OAuth sign-in answers TOTP_REQUIRED (OAUTH_STEP_UP). Example: false
        password: Password sign-in answers TOTP_REQUIRED (PASSWORD_LOGIN_STEP_UP). Example: true
        otp: Email/SMS code sign-in answers TOTP_REQUIRED (OTP_LOGIN_STEP_UP). Example: true
    """
    oauth: bool
    password: bool
    otp: bool


@dataclass
class AdminCapabilities:
    """Staff surfaces mounted here. The routes still demand staff or a
    service key; this only says whether they exist.

    Attributes:
        api: admin-users/, admin/audit/ and staff-roles/ are mounted (AUTH_ADMIN_API). Example: false
        service_api_keys: The service-keys CRUD is mounted (AUTH_SERVICE_API_KEYS). Example: false
    """
    api: bool
    service_api_keys: bool


@dataclass
class OpenIDCapabilities:
    """Token verification surfaces for neighbouring services.

    Attributes:
        discovery: .well-known/jwks.json and openid-configuration are mounted (AUTH_OPENID_DISCOVERY). Example: false
        introspection: POST oauth2/introspect/ is mounted (AUTH_TOKEN_INTROSPECTION). Example: false
    """
    discovery: bool
    introspection: bool


@dataclass
class OAuthServerCapabilities:
    """This deployment as an OAuth authorization server for third-party
    applications.

    Attributes:
        connections: The authorization server's axis is on (AUTH_OAUTH_SERVER) and its apps are installed, which is when this library's URL factory mounts connections/ and connections/activity/ (get_oauth_connections_urls()); it does not probe the host's URLconf. Example: false
    """
    connections: bool


@dataclass
class AuthCapabilities:
    """Auth method availability for this deployment.

    Attributes:
        registration: Available registration methods.
        login: Available login methods.
        mfa: Available multi-factor methods.
        methods: Per-method placement/interaction/icon descriptors for every
            login method (email, phone, password, passkey, qr, magic_link,
            sso, oauth) — the shape the sign-in panel is built from.
        otp: Server-authoritative OTP parameters (code lengths, ttl, resend
            cooldown) — see OtpMeta.
        posture: The declared deployment posture and its stage (PostureInfo).
            Says whether a mocked channel here is meant.
        password: Which password routes beside sign-in are mounted (PasswordCapabilities).
        step_up: Which sign-in methods are followed by a TOTP challenge (StepUpCapabilities).
        admin: Which staff surfaces are mounted (AdminCapabilities).
        openid: Which token-verification surfaces are mounted (OpenIDCapabilities).
        contact_change: Which ways of replacing a phone or e-mail are offered (ContactChangeCapabilities).
        contact_proof: What the contact request and verify routes understand (ContactProofCapabilities).
        oauth_server: Whether this deployment serves third-party applications as an OAuth authorization server (OAuthServerCapabilities).
    """
    registration: RegistrationCapabilities
    login: LoginCapabilities
    mfa: MFACapabilities
    methods: List["AuthMethodInfo"]
    otp: "OtpMeta"
    posture: "PostureInfo" = field(default_factory=PostureInfo)
    password: "PasswordCapabilities" = field(
        default_factory=lambda: PasswordCapabilities(management=False, reset=False)
    )
    step_up: "StepUpCapabilities" = field(
        default_factory=lambda: StepUpCapabilities(oauth=False, password=False, otp=False)
    )
    admin: "AdminCapabilities" = field(
        default_factory=lambda: AdminCapabilities(api=False, service_api_keys=False)
    )
    openid: "OpenIDCapabilities" = field(
        default_factory=lambda: OpenIDCapabilities(discovery=False, introspection=False)
    )
    oauth_server: "OAuthServerCapabilities" = field(
        default_factory=lambda: OAuthServerCapabilities(connections=False)
    )
    contact_change: "ContactChangeCapabilities" = field(
        default_factory=lambda: ContactChangeCapabilities(delayed=False)
    )
    contact_proof: "ContactProofCapabilities" = field(default_factory=lambda: ContactProofCapabilities())
