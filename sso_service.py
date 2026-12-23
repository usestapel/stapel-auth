"""SSO service: SAML 2.0 SP and OIDC RP implementations."""
import base64
import hashlib
import logging
import secrets
import uuid
import zlib
from datetime import datetime, timezone
from urllib.parse import urlencode


logger = logging.getLogger(__name__)


class AmbiguousSSOEmail(ValueError):
    """The IdP's address matches more than one account here.

    Email is not unique on the user model (accounts merge, guest rows are
    promoted, two products share a mailbox), so "link this login to the
    existing account with this address" has no answer when there are several.
    Picking one silently is an account takeover with extra steps; this names
    the collision instead, and an administrator resolves it. A ``ValueError``
    so the callback keeps handling it as the refusal it already handles.
    """

_SAML_NS = {
    'saml':  'urn:oasis:names:tc:SAML:2.0:assertion',
    'samlp': 'urn:oasis:names:tc:SAML:2.0:protocol',
    'ds':    'http://www.w3.org/2000/09/xmldsig#',
}


def _get_base_url() -> str:
    """The SP's own base URL — deliberately NOT per-host.

    Everything built on this is a SAML/OIDC *identifier* registered with the
    IdP: the SP entity ID, the ACS URL, the redirect URI. They must be the one
    string both sides agreed on, so a value that varied with the ``Host``
    header would fail the assertion audience check on every host but one.
    A per-brand SP is a per-brand SSOConfig, not a per-request URL.
    """
    from .conf import auth_settings
    return auth_settings.BACKEND_URL or auth_settings.FRONTEND_URL or ''


# =============================================================================
# SAML 2.0 SP
# =============================================================================

class SAMLService:
    @staticmethod
    def sp_entity_id(org_slug: str) -> str:
        return f'{_get_base_url()}/auth/api/v1/sso/{org_slug}/saml/metadata/'

    @staticmethod
    def acs_url(org_slug: str) -> str:
        return f'{_get_base_url()}/auth/api/v1/sso/{org_slug}/saml/acs/'

    @classmethod
    def generate_metadata(cls, org_slug: str) -> str:
        entity_id = cls.sp_entity_id(org_slug)
        acs = cls.acs_url(org_slug)
        return f'''<?xml version="1.0"?>
<md:EntityDescriptor
    xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
    entityID="{entity_id}">
  <md:SPSSODescriptor
      AuthnRequestsSigned="false"
      WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:AssertionConsumerService
        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="{acs}"
        index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>'''

    @classmethod
    def build_authn_request(cls, org_slug: str, config) -> tuple[str, str]:
        """Returns (redirect_url, request_id) — caller should store request_id in Redis."""
        request_id = f'_{uuid.uuid4().hex}'
        issue_instant = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        entity_id = cls.sp_entity_id(org_slug)
        acs = cls.acs_url(org_slug)
        name_id_format = config.saml_name_id_format or 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'

        xml = (
            f'<samlp:AuthnRequest'
            f' xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
            f' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
            f' ID="{request_id}"'
            f' Version="2.0"'
            f' IssueInstant="{issue_instant}"'
            f' AssertionConsumerServiceURL="{acs}"'
            f' ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
            f'<saml:Issuer>{entity_id}</saml:Issuer>'
            f'<samlp:NameIDPolicy Format="{name_id_format}" AllowCreate="true"/>'
            f'</samlp:AuthnRequest>'
        )
        # Deflate (raw) + base64 for HTTP-Redirect binding
        deflated = zlib.compress(xml.encode('utf-8'))[2:-4]
        encoded = base64.b64encode(deflated).decode('ascii')
        params = urlencode({'SAMLRequest': encoded, 'RelayState': org_slug})
        return f'{config.saml_sso_url}?{params}', request_id

    @classmethod
    def parse_response(cls, config, saml_response_b64: str, org_slug: str = None) -> dict:
        """Verify signature and parse assertion. Returns user attributes dict.

        When *org_slug* is given (always the case for the ACS view) the
        assertion is additionally validated against:
          - AudienceRestriction == our SP entityID for this org,
          - InResponseTo == a request id we issued (stored in cache at login,
            consumed here so it can be used exactly once),
          - assertion ID replay (IDs cached until NotOnOrAfter).
        """
        try:
            from lxml import etree
            from signxml import XMLVerifier
        except ImportError:
            raise RuntimeError('lxml and signxml are required for SAML support. Run: pip install lxml signxml')

        raw = base64.b64decode(saml_response_b64)
        # Hardened parsing: attacker-supplied XML is parsed BEFORE signature
        # verification — entity resolution/DTDs here mean XXE (local file
        # disclosure, SSRF). Reject DOCTYPE outright and disable entities.
        import re as _re
        if _re.search(rb'<!DOCTYPE', raw, _re.IGNORECASE):
            raise ValueError('DOCTYPE is not allowed in SAML responses')
        parser = etree.XMLParser(
            resolve_entities=False,
            no_network=True,
            dtd_validation=False,
            load_dtd=False,
        )
        root = etree.fromstring(raw, parser=parser)

        # Normalise certificate
        cert_raw = config.saml_x509_cert.strip()
        if not cert_raw.startswith('-----'):
            # Raw base64 cert — wrap in PEM header
            cert_raw = f'-----BEGIN CERTIFICATE-----\n{cert_raw}\n-----END CERTIFICATE-----'

        verifier = XMLVerifier()
        verified = verifier.verify(root, x509_cert=cert_raw, expect_references=1)
        signed_root = verified.signed_xml

        # Parse assertion (may be the Response root or a nested Assertion element)
        assertion = signed_root.find('.//saml:Assertion', _SAML_NS)
        if assertion is None:
            assertion = signed_root  # signature was on the Assertion itself

        cls._validate_conditions(assertion)
        if org_slug is not None:
            cls._validate_audience(assertion, org_slug)
            cls._validate_in_response_to(assertion, root, org_slug)
            cls._check_assertion_replay(assertion)
        return cls._extract_attributes(assertion, config)

    @classmethod
    def _validate_conditions(cls, assertion):
        """The assertion must carry a validity window, and be inside it.

        ``absent ⇒ accept`` here meant an assertion with no ``Conditions`` (or
        with a ``Conditions`` carrying no ``NotOnOrAfter``) was valid forever:
        one captured assertion stays a working credential past every rotation
        of the account behind it. Every IdP in practice stamps the window, so
        the missing one is the anomaly, not the norm — a deployment whose IdP
        genuinely omits it opts back in with
        ``STAPEL_AUTH['SAML_REQUIRE_CONDITIONS'] = False``.
        """
        from .conf import auth_settings

        conditions = assertion.find('saml:Conditions', _SAML_NS)
        if conditions is None:
            if auth_settings.SAML_REQUIRE_CONDITIONS:
                raise ValueError(
                    'SAML assertion carries no Conditions — no validity window'
                )
            return
        now = datetime.now(timezone.utc)
        not_before_str = conditions.get('NotBefore')
        not_after_str = conditions.get('NotOnOrAfter')
        if not not_after_str and auth_settings.SAML_REQUIRE_CONDITIONS:
            raise ValueError(
                'SAML assertion Conditions carry no NotOnOrAfter — it never expires'
            )
        if not_before_str:
            nb = cls._parse_saml_instant(not_before_str)
            if now < nb:
                raise ValueError(f'SAML assertion not yet valid (NotBefore={not_before_str})')
        if not_after_str:
            na = cls._parse_saml_instant(not_after_str)
            if now > na:
                raise ValueError(f'SAML assertion has expired (NotOnOrAfter={not_after_str})')

    @staticmethod
    def _parse_saml_instant(value: str) -> datetime:
        """Parse a SAML dateTime (with or without fractional seconds)."""
        for fmt in ('%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%dT%H:%M:%S.%fZ'):
            try:
                return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        raise ValueError(f'Invalid SAML timestamp: {value!r}')

    @classmethod
    def _validate_audience(cls, assertion, org_slug: str) -> None:
        """The assertion must name our SP entityID as its audience.

        An assertion issued for a different SP must never be accepted here —
        otherwise any SP the IdP serves could replay its assertions against
        us. ``AudienceRestriction`` is optional per SAML core, but "optional
        in the spec" was read here as "accept an assertion addressed to
        nobody in particular", which is the same hole with extra steps: the
        IdP's answer to a *different* relying party walks straight in.
        Absent now means refuse; ``STAPEL_AUTH['SAML_REQUIRE_AUDIENCE'] =
        False`` re-opens it for an IdP that cannot be made to send one.
        """
        from .conf import auth_settings

        audiences = assertion.findall(
            'saml:Conditions/saml:AudienceRestriction/saml:Audience', _SAML_NS,
        )
        if not audiences:
            if auth_settings.SAML_REQUIRE_AUDIENCE:
                raise ValueError(
                    'SAML assertion carries no AudienceRestriction — it is not '
                    'addressed to this SP'
                )
            return
        expected = cls.sp_entity_id(org_slug)
        values = [(a.text or '').strip() for a in audiences]
        if expected not in values:
            raise ValueError(
                f'SAML assertion audience {values!r} does not include SP entityID {expected!r}'
            )

    @classmethod
    def _validate_in_response_to(cls, assertion, response_root, org_slug: str) -> None:
        """InResponseTo must match a request id WE issued for this org.

        The id is stored in cache by the login view (saml_req:{slug}:{id})
        and consumed here — a response can only answer one outstanding
        AuthnRequest, and only once.

        A response WITHOUT InResponseTo is unsolicited: it correlates to no
        request of ours, so the single-use check has nothing to bite on and
        the assertion may be one the IdP minted at an attacker's prompting
        (the classic IdP-initiated login-CSRF). Treating it as "IdP-initiated
        and therefore fine" was an accept-by-default; it is refused now.
        A deployment that really runs IdP-initiated SSO (a tile in the IdP's
        app dashboard) turns it back on with
        ``STAPEL_AUTH['SAML_ALLOW_IDP_INITIATED'] = True`` — an informed
        choice, with replay capping (``_check_assertion_replay``) as the
        remaining protection.
        """
        from django.core.cache import cache

        from .conf import auth_settings

        in_response_to = None
        # Prefer the signed SubjectConfirmationData inside the assertion.
        scd = assertion.find(
            'saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData', _SAML_NS,
        )
        if scd is not None and scd.get('InResponseTo'):
            in_response_to = scd.get('InResponseTo')
        elif response_root is not None and response_root.get('InResponseTo'):
            in_response_to = response_root.get('InResponseTo')

        if not in_response_to:
            if not auth_settings.SAML_ALLOW_IDP_INITIATED:
                raise ValueError(
                    'SAML response carries no InResponseTo — unsolicited '
                    'IdP-initiated responses are refused'
                )
            logger.info('SAML response without InResponseTo (IdP-initiated) for %s', org_slug)
            return

        key = f'saml_req:{org_slug}:{in_response_to}'
        if not cache.get(key):
            raise ValueError(
                f'SAML InResponseTo {in_response_to!r} does not match an outstanding AuthnRequest'
            )
        cache.delete(key)  # consume: single use

    @classmethod
    def _check_assertion_replay(cls, assertion) -> None:
        """Reject an assertion whose ID was already accepted (replay).

        IDs are cached until the assertion's NotOnOrAfter — after that the
        Conditions check rejects it anyway.
        """
        from django.core.cache import cache

        assertion_id = assertion.get('ID')
        if not assertion_id:
            raise ValueError('SAML assertion has no ID attribute')

        ttl = 300  # fallback when no NotOnOrAfter present
        conditions = assertion.find('saml:Conditions', _SAML_NS)
        not_after_str = conditions.get('NotOnOrAfter') if conditions is not None else None
        if not_after_str:
            na = cls._parse_saml_instant(not_after_str)
            ttl = max(int((na - datetime.now(timezone.utc)).total_seconds()), 1)

        # cache.add is atomic: False means the ID was already stored → replay.
        if not cache.add(f'saml_assertion_seen:{assertion_id}', '1', ttl):
            raise ValueError(f'SAML assertion {assertion_id!r} replayed')

    @staticmethod
    def _extract_attributes(assertion, config) -> dict:
        name_id_el = assertion.find('.//saml:NameID', _SAML_NS)
        subject_id = name_id_el.text.strip() if name_id_el is not None else ''

        attrs: dict[str, str] = {}
        for attr_el in assertion.findall('.//saml:Attribute', _SAML_NS):
            name = attr_el.get('Name', '')
            values = [v.text or '' for v in attr_el.findall('saml:AttributeValue', _SAML_NS)]
            if values:
                attrs[name] = values[0]

        email_key  = config.attr_email or 'email'
        fname_key  = config.attr_first_name or 'firstName'
        lname_key  = config.attr_last_name or 'lastName'

        email      = attrs.get(email_key) or subject_id
        first_name = attrs.get(fname_key, '')
        last_name  = attrs.get(lname_key, '')

        return {
            'subject_id': subject_id,
            'email': email.lower().strip(),
            'first_name': first_name,
            'last_name': last_name,
        }


# =============================================================================
# OIDC RP
# =============================================================================

class OIDCService:
    _discovery_cache: dict[str, dict] = {}

    @classmethod
    def _discover(cls, discovery_url: str) -> dict:
        if discovery_url in cls._discovery_cache:
            return cls._discovery_cache[discovery_url]
        import requests as _req
        resp = _req.get(discovery_url, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        cls._discovery_cache[discovery_url] = data
        return data

    @classmethod
    def authorization_url(cls, org_slug: str, config) -> tuple[str, dict]:
        """Returns (authorize_url, state_data) — caller stores state_data in Redis."""
        meta = cls._discover(config.oidc_discovery_url)
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(16)
        # PKCE
        verifier = secrets.token_urlsafe(43)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()
        ).rstrip(b'=').decode()

        callback = f'{_get_base_url()}/auth/api/v1/sso/{org_slug}/oidc/callback/'
        params = {
            'response_type': 'code',
            'client_id': config.oidc_client_id,
            'redirect_uri': callback,
            'scope': config.oidc_scopes or 'openid email profile',
            'state': state,
            'nonce': nonce,
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
        }
        url = f'{meta["authorization_endpoint"]}?{urlencode(params)}'
        state_data = {
            'state': state,
            'nonce': nonce,
            'verifier': verifier,
            'org_slug': org_slug,
        }
        return url, state_data

    @classmethod
    def exchange_code(cls, org_slug: str, config, code: str, state_data: dict) -> dict:
        """Exchange auth code for user info. Returns {'email', 'first_name', 'last_name', 'subject_id'}."""
        import requests as _req
        meta = cls._discover(config.oidc_discovery_url)
        callback = f'{_get_base_url()}/auth/api/v1/sso/{org_slug}/oidc/callback/'

        token_resp = _req.post(meta['token_endpoint'], data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': callback,
            'client_id': config.oidc_client_id,
            'client_secret': config.oidc_client_secret,
            'code_verifier': state_data.get('verifier', ''),
        }, timeout=15)
        token_resp.raise_for_status()
        tokens = token_resp.json()

        # Prefer userinfo endpoint over parsing id_token for simplicity
        userinfo_url = meta.get('userinfo_endpoint')
        if userinfo_url:
            ui_resp = _req.get(userinfo_url, headers={'Authorization': f'Bearer {tokens["access_token"]}'}, timeout=10)
            ui_resp.raise_for_status()
            info = ui_resp.json()
        else:
            # Fall back to id_token claims (no signature verification needed here —
            # we already trust the token server since we just got this token directly from it)
            import jwt as _jwt
            info = _jwt.decode(tokens['id_token'], options={'verify_signature': False})

        email = (info.get('email') or '').lower().strip()
        name  = info.get('name', '')
        given = info.get('given_name') or (name.split()[0] if name else '')
        family = info.get('family_name') or (name.split()[-1] if ' ' in name else '')

        attrs = {
            'subject_id': info.get('sub', email),
            'email': email,
            'first_name': given,
            'last_name': family,
        }
        # Only a stated "no" is passed on; most IdPs send no claim at all.
        if str(info.get('email_verified')).lower() == 'false':
            attrs['email_verified'] = False
        return attrs


# =============================================================================
# Shared: JIT provisioning + session issue
# =============================================================================

def _may_claim_existing_account(org, user, email: str, *, denied: bool = False) -> bool:
    """May this org's IdP take over an account that already exists here?

    A matching email STRING is not proof that the IdP owns that mailbox. The
    OIDC path never checks ``email_verified``, and an IdP is free to assert
    whatever address it likes — including the deployment's own admin@ — so
    "same email ⇒ same person" handed an account over on the IdP's word
    alone. The answer is yes only when something OUTSIDE the assertion says
    so:

    * the account is already a member of this org — the link exists and this
      is simply a repeat login;
    * the address lives in the org's configured ``domain`` — a staff-only
      field (``SSOAdminViewSet`` is ``IsAdminUser``) and unique across orgs,
      so the org is authoritative for that namespace. Not when its IdP says
      in this very login that the address is not verified (*denied*).

    Otherwise the login is refused and the account is left alone; an
    administrator can create the membership (or set the org domain)
    deliberately. ``STAPEL_AUTH['SSO_LINK_EXISTING_BY_EMAIL'] = True``
    restores the old "any matching email links" behavior wholesale.
    """
    from .accounts import domain_vouches
    from .conf import auth_settings
    from .models import OrgMembership

    if auth_settings.SSO_LINK_EXISTING_BY_EMAIL:
        return True
    if OrgMembership.objects.filter(user=user, org=org).exists():
        return True
    return domain_vouches(org, email) and not denied


def _proves_mailbox(org, attrs: dict) -> bool:
    """Whether this login proves its address. The org speaks for the mailboxes
    of its own domain and for no other, unless its IdP says outright that the
    address is not verified."""
    from .accounts import domain_vouches

    return domain_vouches(org, attrs['email']) and attrs.get('email_verified') is not False


def _single_user_for(email: str, *, proved: bool = False):
    """The one account this address names, or None — never one OF several.

    When the login *proved* the address, a row that
    :func:`~stapel_auth.accounts.yields_to_proof` or was erased is not one.

    Several rows name one account when exactly one of them proved the address:
    the others only typed it.

    ``User.email`` is not unique in this fleet, by design. A lookup that finds
    two rows has no answer to "which account does this login belong to", and
    the old ``get_or_create(email=...)`` answered it twice over: it picked
    whichever row came back first, and — once two existed — raised
    ``MultipleObjectsReturned`` from inside the login, with no name for what
    had happened.
    """
    from stapel_auth.accounts import is_erased, users_by_email, yields_to_proof

    matches = [  # verified first
        user for user in users_by_email(email)
        if not (proved and (is_erased(user) or yields_to_proof(user, 'email')))
    ]
    verified = [user for user in matches if user.is_email_verified]
    if len(verified) == 1:
        return verified[0]
    if len(matches) > 1:
        total = len(matches)
        logger.error(
            "SSO login refused: the asserted address matches %d accounts in "
            "this service, so there is no single account to link to. An "
            "administrator must merge or re-address them.", total,
        )
        raise AmbiguousSSOEmail(
            f'SSO cannot link this login: {total} accounts share the asserted '
            f'address'
        )
    return matches[0] if matches else None


def _sync_names_from_idp(user, attrs: dict) -> None:
    """Fill in a name the IdP knows and this account does not."""
    from django.contrib.auth import get_user_model
    from django.db import router, transaction

    from .accounts import lock_active, save_account

    with transaction.atomic(using=router.db_for_write(get_user_model())):
        lock_active(user)
        missing = [
            name for name in ('first_name', 'last_name')
            if attrs.get(name) and not getattr(user, name)
        ]
        for name in missing:
            setattr(user, name, attrs[name])
        if missing:
            save_account(user, *missing)


def _returning(user, attrs: dict):
    """The answer for an account the identity already names. An inactive one
    is handed back unchanged: the view refuses it."""
    from .sessions.guard import SessionIssuanceDenied

    try:
        _sync_names_from_idp(user, attrs)
    except SessionIssuanceDenied as denied:
        if denied.stale:
            raise
    return user, False


class SSOUserService:
    @staticmethod
    def get_or_create_user(org, attrs: dict, request_user=None):
        """Resolve the SSO identity to an account, provisioning one if needed.

        The identity is the **(org, subject)** pair the IdP asserts — its
        ``NameID``/``sub`` inside one organisation — and that pair is unique
        in the database (``unique_sso_subject_per_org``). Everything else
        follows from having a real unique key:

        * a returning subject is found by that key, whatever address the IdP
          sends this time;
        * a first login creates the account and the identity inside ONE
          transaction whose conflict point is the identity insert. Two first
          logins racing therefore produce one winner and one
          ``IntegrityError``; the loser rolls its own account back, re-reads
          the winner's identity once, and returns that user.

        Email keeps exactly the role the fleet gave it — LINKING a first login
        to an account that already exists here, subject to
        :func:`_may_claim_existing_account` — and nothing more. It is not an
        identity: it is not unique on the user model, so two first logins
        keyed on it both INSERT (Django's own ``get_or_create`` retry has no
        constraint to recover from) and the person ends up with two accounts.

        *request_user* — ``request.user`` from the callback view, when it was
        an anonymous guest session (may be ``None``/absent otherwise). When
        the IdP's email is FRESH (no pre-existing account) and a guest session
        is in progress, the anchor is attached to that SAME row (promote)
        instead of creating a second, orphaning the guest row. An email that
        already belongs to an existing account is a collision/merge case,
        left exactly as before — request_user is intentionally ignored there.
        """
        from django.db import IntegrityError

        from .accounts import contact_transaction
        from .models import OrgMembership
        from .otp.services import promote_anonymous_session
        from .registration import require_registration_open
        from .sessions.guard import SessionIssuanceDenied

        email = attrs['email']
        if not email:
            raise ValueError('SSO assertion missing email')
        subject_id = (attrs.get('subject_id') or '').strip()

        # 1. The identity, by its unique key. A returning subject never
        #    consults the address — the IdP may have changed it.
        if subject_id:
            try:
                known = OrgMembership.objects.get(
                    org=org, sso_subject_id=subject_id,
                )
            except OrgMembership.DoesNotExist:
                known = None
            if known is not None:
                return _returning(known.user, attrs)

        # 2. No identity here yet: link to the one existing account this
        #    address names, if the org may claim it, or provision. Who holds
        #    the address is read and written under its lock.
        try:
            with contact_transaction(('email', email)):
                proved = _proves_mailbox(org, attrs)
                existing = _single_user_for(email, proved=proved)
                if existing is not None and not _may_claim_existing_account(
                    org, existing, email, denied=attrs.get('email_verified') is False
                ):
                    raise ValueError(
                        f'SSO org {org.slug!r} may not claim the existing account for '
                        f'this address: it holds no membership and the address is '
                        f'outside the org domain, or its IdP denies it'
                    )
                if existing is not None and not existing.is_active:
                    return existing, False  # the view refuses it; nothing is written
                if existing is None:
                    # JIT provisioning IS registration (#86) — an employee the IdP
                    # vouches for but who has no account here gets one created.
                    require_registration_open('sso')

                user, created = SSOUserService._provision(
                    org, attrs, existing, request_user,
                    promote_anonymous_session=promote_anonymous_session,
                )
                if not created:
                    _sync_names_from_idp(user, attrs)
                # The conflict point. Everything above rolls back with it, so
                # the loser of a race leaves no half-account behind.
                try:
                    membership = OrgMembership.objects.get(user=user, org=org)
                except OrgMembership.DoesNotExist:
                    OrgMembership.objects.create(
                        user=user, org=org, sso_subject_id=subject_id,
                    )
                else:
                    if membership.sso_subject_id != subject_id:
                        membership.sso_subject_id = subject_id
                        membership.save(update_fields=['sso_subject_id'])
        except SessionIssuanceDenied as denied:
            # Changed since it was read. Everything above is rolled back.
            if denied.stale:
                raise
            return denied.user, False  # inactive: the view refuses it
        except IntegrityError as conflict:
            if not subject_id:
                raise
            # One bounded re-read, never a loop: either the winner's identity
            # is there now — in which case this request is simply the second
            # login — or the constraint that fired was one this seam cannot
            # reason about, and it must surface.
            try:
                winner = OrgMembership.objects.get(
                    org=org, sso_subject_id=subject_id,
                )
            except OrgMembership.DoesNotExist:
                # Not the identity constraint after all — surface the original.
                raise conflict
            logger.info(
                "SSO first-login race on org=%s: the identity was already "
                "committed, returning the winner's account.", org.slug,
            )
            return _returning(winner.user, attrs)

        return user, created

    @staticmethod
    def _provision(org, attrs, existing, request_user, *, promote_anonymous_session):
        """The account this login belongs to: linked, promoted or created."""
        from .registration import require_registration_open

        from stapel_auth.accounts import (
            PROMOTED,
            accepts_proof,
            claim_by_proof,
            lock_active,
            mark_released,
            release_contact,
            save_account,
            yields_to_proof,
        )

        proved = _proves_mailbox(org, attrs)
        if existing is not None:
            lock_active(existing, holds='email')
        if existing is not None and proved and not accepts_proof(existing, 'email', vouched_by=org):
            # That row only claimed the address; this login gets its own.
            require_registration_open('sso')
            existing = None
        if existing is not None:
            if proved:
                release_contact(
                    'email', attrs['email'], keep=existing, only=yields_to_proof
                )
                claim_by_proof(existing, 'is_email_verified', vouched_by=org)
            return existing, False

        if request_user is not None and getattr(
            request_user, 'is_authenticated', False
        ) and request_user.is_anonymous:
            lock_active(request_user)
            if proved:
                release_contact('email', attrs['email'], keep=request_user)
            changed = ['email', 'is_email_verified', *PROMOTED]
            request_user.email = attrs['email']
            # What an organisation without a domain still has: a guest it
            # promotes carries a verified address, unless its IdP denies it.
            org_has_domain = bool((org.domain or '').strip())
            request_user.is_email_verified = proved or (
                not org_has_domain and attrs.get('email_verified') is not False
            )
            if attrs.get('first_name'):
                request_user.first_name = attrs['first_name']
                changed.append('first_name')
            if attrs.get('last_name'):
                request_user.last_name = attrs['last_name']
                changed.append('last_name')
            promote_anonymous_session(request_user, auth_type='sso')
            save_account(request_user, *changed)
            return request_user, True

        from stapel_auth.accounts import create_account

        released = release_contact('email', attrs['email']) if proved else 0
        user = create_account(
            email=attrs['email'],
            is_email_verified=proved,
            is_active=True,
            first_name=attrs.get('first_name', ''),
            last_name=attrs.get('last_name', ''),
        )
        return mark_released(user, released), True

    @staticmethod
    def issue_session_and_redirect(user, org, request):
        """Issue JWT session, set cookies, redirect to frontend.

        This is a FINAL session minter — token pair, ``UserSession`` row,
        audit event, login notification — not an intermediate step, and it
        used to carry a verbatim copy of ``_issue_session_tokens``' body. The
        copy is why the §P13 gate did not reach SSO: both #90 (a first-login
        policy walked around) and #92 (a deactivated account admitted) were
        reproduced here word for word, including the case
        ``_resolve_sso_user``'s ``get_or_create`` hands back — an EXISTING
        deactivated user, since ``defaults={'is_active': True}`` only applies
        on create.

        The duplicate is gone: the shared minter mints exactly one session
        row (the old ``UNIQUE(user_sessions.jti)`` note argued against calling
        it *in addition to* the local mint, not against replacing the local
        mint with it), keeps SSO's own audit verb through ``audit_event``,
        and carries the admission gate for free.
        """
        from django.http import HttpResponseRedirect
        from stapel_core.django.jwt.utils import set_jwt_cookies
        from .hint_cookie import set_auth_hint_cookie
        from .sessions.guard import (
            SessionIssuanceDenied,
            SessionPath,
            denial_redirect_url,
        )
        from .sessions.views import _add_login_hints, _issue_session_tokens

        from .hosts import frontend_url_for
        frontend_url = frontend_url_for(request)

        try:
            access_token, refresh_token = _issue_session_tokens(
                user, request, path=SessionPath.SSO, audit_event='sso_login'
            )
        except SessionIssuanceDenied as denied:
            # The ACS is a browser navigation from the IdP — a denial must
            # land on the front-end challenge screen with its next step, not
            # on a JSON error body.
            return HttpResponseRedirect(
                denial_redirect_url(denied, frontend_url=frontend_url)
            )

        from .accounts import was_released_elsewhere

        redirect_url = f'{frontend_url}/'
        if was_released_elsewhere(user):
            redirect_url += '?contact_released_from_another_account=true'
        response = HttpResponseRedirect(redirect_url)
        set_jwt_cookies(response, access_token, refresh_token)
        set_auth_hint_cookie(response)
        return _add_login_hints(response)
