"""OAuth service classes for authentication routing and capabilities."""
import logging

logger = logging.getLogger(__name__)

#: Allowed values for AUTH_<METHOD>_PLACEMENT (conf.py) — anything else falls
#: back to 'main' rather than emitting a value the frontend doesn't know how
#: to render.
_VALID_PLACEMENTS = ('main', 'overflow', 'bottom')

#: method id -> (conf.py placement key, fixed priority order). Order mirrors
#: the house default sign-in priority (most universal first, password last —
#: same ordering the stapel-react default skin ships as DEFAULT_CHANNEL_PRIORITY)
#: so a host that only overrides *_PLACEMENT still gets a sane within-zone order.
_METHOD_ORDER = {
    'email':      ('AUTH_EMAIL_PLACEMENT', 0),
    'phone':      ('AUTH_PHONE_PLACEMENT', 1),
    'passkey':    ('AUTH_PASSKEY_PLACEMENT', 2),
    'oauth':      ('AUTH_OAUTH_PLACEMENT', 3),
    'sso':        ('AUTH_SSO_PLACEMENT', 4),
    'qr':         ('AUTH_QR_PLACEMENT', 5),
    'magic_link': ('AUTH_MAGIC_LINK_PLACEMENT', 6),
    'password':   ('AUTH_PASSWORD_PLACEMENT', 7),
}

#: Methods that always redirect to an external party regardless of placement
#: (owner directive: "overflow/bottom -> modal OR redirect" — oauth/sso are
#: the redirect half of that "or").
_ALWAYS_REDIRECT = frozenset({'oauth', 'sso'})


def _method_info(method_id: str, enabled: bool, *, mock: bool = False, can_register: bool = False):
    """Build one ``AuthMethodInfo`` for a login method (capabilities.py contract).

    ``interaction`` is derived, not configured: 'main' placement renders
    inline in the tab; everything else opens a modal, except oauth/sso which
    always redirect to the provider (client rule from the owner directive).

    ``mock`` is purely informational transparency (see AuthMethodInfo.mock
    docstring) — it never affects ``enabled``. A mock OTP provider still
    delivers the channel (the code goes to logs instead of a real
    email/SMS); only the corresponding AUTH_*_LOGIN axis turns a channel off.

    ``enabled``/``can_login`` are always the same value (``enabled`` kept
    for back-compat — see AuthMethodInfo.enabled). ``can_register`` defaults
    to ``False`` — callers for passkey/qr/magic_link never pass it, matching
    THE IDENTITY MODEL: those methods have no registration axis.
    """
    from stapel_auth.conf import auth_settings
    from stapel_auth.oauth.dto import AuthMethodInfo
    from stapel_auth.oauth.icons import METHOD_ICONS

    conf_key, order = _METHOD_ORDER[method_id]
    placement = getattr(auth_settings, conf_key)
    if placement not in _VALID_PLACEMENTS:
        placement = 'main'

    if method_id in _ALWAYS_REDIRECT:
        interaction = 'redirect'
    elif placement == 'main':
        interaction = 'inline'
    else:
        interaction = 'modal'

    return AuthMethodInfo(
        id=method_id,
        enabled=enabled,
        placement=placement,
        order=order,
        interaction=interaction,
        icon_svg=METHOD_ICONS[method_id],
        mock=mock,
        can_login=enabled,
        can_register=can_register,
    )


class OAuthService:
    """Service for OAuth authentication — routes through provider registry."""

    def client_config(self, provider_id):
        """This deployment's OAuth client for *provider_id*, plus its audience pin."""
        from stapel_core.oauth import OAuthClientConfig

        from stapel_auth.conf import auth_settings
        from stapel_auth.oauth_providers import accepted_audiences

        config = (auth_settings.OAUTH_PROVIDERS or {}).get(provider_id)
        return OAuthClientConfig(
            client_id=str(getattr(config, 'client_id', '') or ''),
            client_secret=str(getattr(config, 'client_secret', '') or ''),
            accepted_audiences=accepted_audiences(provider_id),
        )

    def get_user_data(self, provider, access_token, *, token_is_ours=False):
        """Resolve the identity behind *access_token*, or None.

        This is the ONE boundary every caller-supplied OAuth token crosses
        (`POST /oauth/login/` and `POST /oauth/links/`), so it is where the
        token's audience is checked. An access token is a bearer credential
        scoped to the OAuth client it was minted for: without the check, a
        token issued to somebody ELSE'S app against the victim's provider
        account resolves to the victim here, and we hand out our session for
        it — a login takeover (audit F-OAUTH).

        ``token_is_ours=True`` skips the check, and exactly one caller may
        pass it: the authorization-code callback, whose token came out of our
        own ``client_secret`` exchange and is therefore ours by construction.

        Refusals are logged with the reason and the configured audiences —
        the endpoint answers a flat 400, and `manage.py check` (W007/E008/
        W009/W010) is where a misconfiguration is supposed to be caught.
        """
        from stapel_core.oauth import check_audience, fetch_user_data, get_provider
        p = get_provider(provider)
        if not p:
            logger.error(f"Unsupported OAuth provider: {provider}")
            return None
        config = self.client_config(provider)
        if not token_is_ours:
            reason = check_audience(p, access_token, config)
            if reason:
                logger.error(
                    "Refusing a caller-supplied %s access token: %s. Accepted "
                    "audiences: %s. The token-body endpoint only accepts a "
                    "token minted for one of this deployment's own OAuth "
                    "clients; see STAPEL_AUTH['OAUTH_ACCEPTED_AUDIENCES'].",
                    provider,
                    reason,
                    list(config.accepted_audiences) or 'none configured',
                )
                return None
        try:
            return fetch_user_data(p, access_token, config)
        except Exception as e:
            logger.error(f"Failed to get user data from {provider}: {e}")
            return None


class OAuthLinkService:
    """Manage additional OAuth accounts connected to an existing user
    (security-profile inventory: GET/link/unlink, distinct from the
    login/registration OAuth flow in ``AuthViewSet``).

    ``User.oauth_provider``/``oauth_id`` (the provider a user originally
    registered/logged in with) is reported as the ``primary`` entry but is
    never written/removed here — only ``LinkedOAuthAccount`` rows (secondary
    links) are managed by ``link``/``unlink``.
    """

    @staticmethod
    def list_links(user):
        """Every connected provider account: the primary one (if set) first,
        then secondary links most-recently-linked first."""
        from stapel_auth.models import LinkedOAuthAccount
        from stapel_auth.oauth.dto import LinkedOAuthAccountDTO

        links = []
        if user.oauth_provider:
            links.append(
                LinkedOAuthAccountDTO(
                    provider=user.oauth_provider,
                    email=user.email or None,
                    display_name='',
                    linked_at=user.created_at.isoformat() if getattr(user, 'created_at', None) else None,
                    primary=True,
                )
            )
        for row in LinkedOAuthAccount.objects.filter(user=user).order_by('-linked_at'):
            links.append(
                LinkedOAuthAccountDTO(
                    provider=row.provider,
                    email=row.email,
                    display_name=row.display_name,
                    linked_at=row.linked_at.isoformat(),
                    primary=False,
                )
            )
        return links

    @staticmethod
    def link(user, provider, access_token):
        """Verify *access_token* against *provider* and attach it to *user*.

        Returns ``(LinkedOAuthAccount, error_code)`` — exactly one is not
        ``None``. Error codes: ``already_linked`` (this provider is already
        connected — as primary or secondary), ``linked_elsewhere`` (the
        provider account belongs to a different user), ``failed`` (token
        verification failed).
        """
        from stapel_auth.models import LinkedOAuthAccount

        if user.oauth_provider == provider:
            return None, 'already_linked'
        if LinkedOAuthAccount.objects.filter(user=user, provider=provider).exists():
            return None, 'already_linked'

        user_data = OAuthService().get_user_data(provider, access_token)
        if not user_data:
            return None, 'failed'

        provider_user_id = str(user_data.id)
        # Same provider account already claimed by primary linkage elsewhere,
        # or by another user's secondary link.
        other_user_model = type(user)
        if other_user_model.objects.filter(
            oauth_provider=provider, oauth_id=provider_user_id
        ).exclude(pk=user.pk).exists():
            return None, 'linked_elsewhere'
        if LinkedOAuthAccount.objects.filter(
            provider=provider, provider_user_id=provider_user_id
        ).exclude(user=user).exists():
            return None, 'linked_elsewhere'

        row, _created = LinkedOAuthAccount.objects.update_or_create(
            user=user, provider=provider,
            defaults={
                'provider_user_id': provider_user_id,
                'email': user_data.email or None,
                'display_name': getattr(user_data, 'username', '') or '',
            },
        )
        return row, None

    @staticmethod
    def unlink(user, provider):
        """Remove a secondary link for *provider*.

        Returns one of ``'ok'``, ``'not_found'`` (no such secondary link —
        including when *provider* is only the primary, immutable here) or
        ``'last_method'`` (removing it would leave the account with no way
        to sign in).
        """
        from stapel_auth.models import LinkedOAuthAccount

        try:
            row = LinkedOAuthAccount.objects.get(user=user, provider=provider)
        except LinkedOAuthAccount.DoesNotExist:
            return 'not_found'

        has_password = user.has_usable_password()
        has_primary_oauth = bool(user.oauth_provider)
        other_links = LinkedOAuthAccount.objects.filter(user=user).exclude(pk=row.pk).exists()
        has_passkey = False
        try:
            from stapel_auth.models import PasskeyCredential
            has_passkey = PasskeyCredential.objects.filter(user=user, is_active=True).exists()
        except Exception:
            pass
        if not (has_password or has_primary_oauth or other_links or has_passkey):
            return 'last_method'

        row.delete()
        return 'ok'


def _oauth_connections_mounted(s, gates) -> bool:
    """What get_oauth_connections_urls() mounts: the gate on and the
    server's apps installed. The server package is imported only once the
    gate is on."""
    from stapel_core.django.surface import flags_on

    if not flags_on(s, gates.OAUTH_SERVER_FLAGS):
        return False
    from stapel_auth.oauth_server.api import server_installed

    return server_installed()


class AuthCapabilitiesService:
    """Builds the auth capabilities response based on current settings."""

    @staticmethod
    def get_capabilities():
        from stapel_auth.conf import auth_settings
        from stapel_auth.mfa.services import TOTPService
        from stapel_auth.oauth.dto import (
            AuthCapabilities,
            LoginCapabilities,
            MFACapabilities,
            OAuthProviderInfo,
            AdminCapabilities,
            OAuthServerCapabilities,
            OpenIDCapabilities,
            OtpMeta,
            ContactChangeCapabilities,
            ContactProofCapabilities,
            PasswordCapabilities,
            PostureInfo,
            RegistrationCapabilities,
            StepUpCapabilities,
        )
        from stapel_auth.oauth_providers import get_enabled_providers
        from stapel_auth.otp.services import issued_code_length
        from stapel_core.django.presets import declared_posture, stage
        from stapel_core.django.surface import flags_on
        from stapel_auth import urls_v1 as gates
        from stapel_auth.registration import closed_behavior

        s = auth_settings
        declared = declared_posture()
        preset = (declared[0] if declared else None) or None
        # Mock OTP providers do NOT turn a channel off — they change how the
        # code is delivered (to logs instead of a real SMS/email), which is
        # exactly the point of a mock in dev (.env.local ships mocks on by
        # default so login tabs stay usable without real providers wired
        # up). Availability is gated ONLY by the corresponding AUTH_*_LOGIN/
        # REGISTRATION axis; the mock state is surfaced separately below as
        # additive transparency (email_mock/phone_mock, methods[].mock) so a
        # host frontend can show a "dev mode" badge instead of hiding the tab.
        email_mock = bool(s.USE_MOCK_EMAIL_OTP)
        phone_mock = bool(s.USE_MOCK_SMS_OTP)
        oauth_infos = [
            OAuthProviderInfo(id=p.id, name=p.display_name)
            for p in get_enabled_providers()
        ]
        return AuthCapabilities(
            registration=RegistrationCapabilities(
                phone=s.AUTH_PHONE_REGISTRATION,
                email=s.AUTH_EMAIL_REGISTRATION,
                password=s.AUTH_PASSWORD_REGISTRATION,
                oauth=oauth_infos if s.AUTH_OAUTH_REGISTRATION else [],
                sso=s.AUTH_SSO_REGISTRATION,
                anonymous=s.AUTH_ANONYMOUS,
                password_deanonymizes=bool(s.AUTH_PASSWORD_DEANONYMIZES),
                closed_behavior=closed_behavior(),
                attribution=bool(s.AUTH_SIGNUP_ATTRIBUTION),
                email_mock=email_mock,
                phone_mock=phone_mock,
            ),
            login=LoginCapabilities(
                phone=s.AUTH_PHONE_LOGIN,
                email=s.AUTH_EMAIL_LOGIN,
                password=s.AUTH_PASSWORD_LOGIN,
                oauth=oauth_infos if s.AUTH_OAUTH_LOGIN else [],
                sso=s.AUTH_SSO_LOGIN,
                qr=s.AUTH_QR_LOGIN,
                passkey=s.AUTH_PASSKEY_LOGIN,
                magic_link=s.AUTH_MAGIC_LINK_LOGIN,
                grant=flags_on(s, gates.LOGIN_GRANT_FLAGS),
                grant_existing_accounts=str(s.AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS),
                # Mounted is not enough: the view also requires password login.
                legacy_token=flags_on(s, gates.LEGACY_TOKEN_FLAGS) and bool(s.AUTH_PASSWORD_LOGIN),
                email_mock=email_mock,
                phone_mock=phone_mock,
            ),
            mfa=MFACapabilities(
                totp=s.AUTH_TOTP,
                passkey=s.AUTH_PASSKEY_LOGIN,
            ),
            methods=[
                _method_info('email', s.AUTH_EMAIL_LOGIN, mock=email_mock, can_register=s.AUTH_EMAIL_REGISTRATION),
                _method_info('phone', s.AUTH_PHONE_LOGIN, mock=phone_mock, can_register=s.AUTH_PHONE_REGISTRATION),
                _method_info('password', s.AUTH_PASSWORD_LOGIN, can_register=s.AUTH_PASSWORD_REGISTRATION),
                # passkey/qr/magic_link: login-only, no AUTH_*_REGISTRATION
                # axis exists for them (RegistrationCapabilities has no field
                # for any of the three) — can_register stays the default False.
                _method_info('passkey', s.AUTH_PASSKEY_LOGIN),
                _method_info('qr', s.AUTH_QR_LOGIN),
                _method_info('magic_link', s.AUTH_MAGIC_LINK_LOGIN),
                _method_info('sso', s.AUTH_SSO_LOGIN, can_register=s.AUTH_SSO_REGISTRATION),
                _method_info(
                    'oauth',
                    bool(oauth_infos) and s.AUTH_OAUTH_LOGIN,
                    can_register=bool(oauth_infos) and s.AUTH_OAUTH_REGISTRATION,
                ),
            ],
            otp=OtpMeta(
                # THE SINGLE SOURCE, shared with the generation path: a mocked
                # channel issues MOCK_OTP_CODE, so its width is that string's,
                # not OTP_LENGTH. Reporting OTP_LENGTH here rendered six boxes
                # for a four-digit mock code — a login nobody could complete.
                email_code_length=issued_code_length('email'),
                phone_code_length=issued_code_length('phone'),
                totp_code_length=TOTPService.CODE_LENGTH,
                ttl_seconds=s.OTP_TTL,
                resend_cooldown_seconds=s.OTP_RESEND_COOLDOWN,
            ),
            # The companion of email_mock/phone_mock: those say a channel is
            # stubbed, this says whether that is meant here.
            posture=PostureInfo(preset=preset, stage=stage()),
            # Read through the very tuples that gate the two blocks, so the
            # answer is what the URLconf mounts.
            password=PasswordCapabilities(
                management=flags_on(s, gates.PASSWORD_MANAGEMENT_FLAGS),
                reset=flags_on(s, gates.PASSWORD_RESET_FLAGS),
            ),
            step_up=StepUpCapabilities(
                oauth=bool(s.OAUTH_STEP_UP),
                password=bool(s.PASSWORD_LOGIN_STEP_UP),
                otp=bool(s.OTP_LOGIN_STEP_UP),
            ),
            admin=AdminCapabilities(
                api=flags_on(s, gates.ADMIN_API_FLAGS),
                service_api_keys=flags_on(s, gates.SERVICE_API_KEYS_FLAGS),
            ),
            openid=OpenIDCapabilities(
                discovery=flags_on(s, gates.OPENID_DISCOVERY_FLAGS),
                introspection=flags_on(s, gates.TOKEN_INTROSPECTION_FLAGS),
            ),
            contact_change=ContactChangeCapabilities(
                delayed=flags_on(s, gates.DELAYED_CONTACT_CHANGE_FLAGS),
            ),
            contact_proof=ContactProofCapabilities(current_account=True),
            oauth_server=OAuthServerCapabilities(connections=_oauth_connections_mounted(s, gates)),
        )
