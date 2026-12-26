"""Magic link services."""
"""
Service classes for authentication operations
"""
import hashlib
import logging
import secrets

from stapel_auth.sessions.services import AuditService

logger = logging.getLogger(__name__)




class MagicLinkService:
    TTL = 15 * 60          # 15 minutes
    #: Fallback when the setting is absent. The live value is
    #: STAPEL_AUTH['MAGIC_LINK_RATE_LIMIT_PER_HOUR'] — which shipped in
    #: conf.py and was read by nobody, so raising it changed nothing.
    RATE_LIMIT = 3         # max sends per hour per email
    RATE_WINDOW = 60 * 60

    @classmethod
    def rate_limit(cls) -> int:
        """Sends per hour per email; ``<= 0`` disables the cap."""
        from stapel_auth.conf import auth_settings

        return int(auth_settings.MAGIC_LINK_RATE_LIMIT_PER_HOUR)

    @classmethod
    def _token_key(cls, token: str) -> str:
        return f'magic_link:{token}'

    @classmethod
    def _rate_key(cls, email: str) -> str:
        from stapel_auth.accounts import fold_address

        return f'magic_link_rate:{fold_address(email)}'

    @classmethod
    def spend_rate(cls, email: str) -> bool:
        """Spend one send for *email*; ``False`` once the hourly cap is reached.

        Spent for EVERY requested address, registered or not: a cap that only
        existed for real accounts answered 429 for them and 200 for strangers,
        which is a membership oracle with extra steps. Atomic (counters.bump).
        """
        from stapel_auth.counters import bump

        limit = cls.rate_limit()
        if limit <= 0:
            return True
        return bump(cls._rate_key(email), cls.RATE_WINDOW) <= limit

    @classmethod
    def create(cls, user, redirect_url: str = '/', *, rate_spent: bool = False) -> str | None:
        """Create a magic link token. Returns None if rate-limited.

        *rate_spent* says the caller already spent this send's slot
        (:meth:`spend_rate`), so it is not spent twice.
        """
        from django.core.cache import cache
        if not rate_spent and not cls.spend_rate(user.email):
            return None
        token = secrets.token_urlsafe(32)
        cache.set(cls._token_key(token), {
            'user_id': str(user.id), 'redirect_url': redirect_url or '/',
            # What following the link proves; the account's e-mail may change
            # before it is followed.
            'email': user.email,
        }, cls.TTL)
        return token

    @classmethod
    def peek(cls, token: str) -> dict | None:
        """Read token without consuming it. Returns data or None."""
        from django.core.cache import cache
        return cache.get(cls._token_key(token))

    @classmethod
    def consume(cls, token: str) -> dict | None:
        """Consume token, returns {'user_id': ..., 'redirect_url': ...} or None."""
        from django.core.cache import cache
        key = cls._token_key(token)
        data = cache.get(key)
        if not data:
            return None
        # delete() reports whether THIS call removed the key: of two parallel
        # consumers exactly one gets True, so a link signs in exactly once.
        if not cache.delete(key):
            return None
        return data

    @classmethod
    def send(cls, user, request=None, redirect_url: str = '/', *, rate_spent: bool = False):
        """Create token, enqueue email send. Returns False if rate-limited."""
        token = cls.create(user, redirect_url=redirect_url, rate_spent=rate_spent)
        if token is None:
            return False
        from stapel_core.notifications import request_notification
        # Link goes directly to the backend verify endpoint — sets cookies and redirects.
        # Backend URL is proxied at the same origin as the frontend under /auth/api/v1/.
        #
        # Minted for the host the person asked from: the cookie this link ends
        # up setting is host-only, so a link to the other brand's domain lands
        # them signed in on a site they did not ask for and signed out on the
        # one they did. No request (a service call) means no host to follow —
        # FRONTEND_URL, the primary site, is then the honest default.
        from stapel_auth.hosts import frontend_url_for
        base_url = frontend_url_for(request)
        link = f'{base_url}/auth/api/v1/magic/verify/?token={token}'
        request_notification(
            notification_type='magic_link_login',
            email=user.email,
            variables={'link': link},
            source_service='auth',
            # A digest: the token itself signs in.
            dedup_key=f'magic_link:{hashlib.sha256(token.encode()).hexdigest()}',
        )
        AuditService.log('magic_link_sent', user=user, request=request)
        return True


# =============================================================================
# LoginNotificationService
# =============================================================================

