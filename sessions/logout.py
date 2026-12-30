"""Which session a logout request names, ending it, and whose cookies are cleared.

The request names one session: by the refresh token in its body, else by the
``Authorization`` header, else by the browser's cookies. A body token that does
not verify is no token. Only the session named is ended, and a browser that holds
the cookies of another keeps them.
"""
import logging

from stapel_core.core.jwt_handler import SESSION_CLAIM

from .services import SessionService, _blacklist_jti, _session_uuid

logger = logging.getLogger(__name__)


class PresentedToken:
    """A token WE signed, with the session it belongs to.

    One past its expiry counts: it proves nothing any more, but it still says
    which session it was of, and all a logout does with that is end it."""

    def __init__(self, claims: dict):
        self.jti = str(claims.get("jti") or "")
        self.user_id = str(claims.get("user_id") or "")
        self.expires_at = claims.get("exp")
        self.session = None
        self.looked_up = True
        try:
            self.session = SessionService.session_of(claims)
        except Exception:
            logger.exception("logout: the session of a token could not be read")
            self.looked_up = False
        #: A delegated token carries a ``sid`` for the record only.
        self.of_a_session = claims.get("token_type") in ("refresh", "access")
        sid = _session_uuid(claims.get(SESSION_CLAIM)) if self.of_a_session else None
        #: Equal for two tokens of one session, whichever pair each is from.
        self.session_id = self.session.pk if self.session is not None else sid

    @classmethod
    def read(cls, token) -> "PresentedToken | None":
        from stapel_core.django.jwt.provider import jwt_provider

        if not token:
            return None
        try:
            claims = jwt_provider.handler.decode_token(token, allow_expired=True)
        except Exception:
            return None  # unreadable names nothing, never an error
        return cls(claims) if claims else None

    def same_session(self, other) -> bool:
        """False once the two are shown to be of different sessions: by their
        session ids, or, where one has none to compare (issued before 0.54.0
        and not found, or a pair without a row), by their accounts."""
        if self.session_id is not None and other.session_id is not None:
            return self.session_id == other.session_id
        if self.jti and self.jti == other.jti:
            return True
        return (
            self.of_a_session and other.of_a_session
            and bool(self.user_id) and self.user_id == other.user_id
        )

    def refuse(self) -> bool:
        """Blacklist this very token; whether the store took it."""
        return not self.expires_at or _blacklist_jti(self.jti, self.expires_at)


def _states_another(body_token, held) -> bool:
    """Whether a body token that does not verify says it is of another session
    than *held*, a token of the browser's cookies: a late logout whose signing
    key is gone. Its claims are nobody's word, so all this may do is leave the
    cookies' session alone."""
    from stapel_core.django.jwt.provider import jwt_provider

    try:
        stated = jwt_provider.handler.decode_token(body_token, verify=False) or {}
    except Exception:
        return False
    sid = _session_uuid(stated.get(SESSION_CLAIM))
    user_id = str(stated.get("user_id") or "")
    if held is None:
        return bool(sid or user_id)
    if sid is not None and held.session_id is not None and sid != held.session_id:
        return True
    return bool(user_id) and user_id != held.user_id


class LogoutRequest:
    """*request* with the refresh token of its body, if any.

    Its caller has applied ``enforce_refresh_cookie_origin``, which asks nothing
    of a request with a body token, one that does not verify included."""

    def __init__(self, request, body_token):
        from stapel_core.django.jwt.authentication import (
            cookie_csrf_enforced,
            cookie_origin_proof_ok,
        )
        from stapel_core.django.jwt.utils import jwt_cookie_names

        self.request = request
        access, refresh = (request.COOKIES.get(name) for name in jwt_cookie_names())
        scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
        read = PresentedToken.read
        self.bearer = read(bearer.strip()) if scheme.lower() == "bearer" else None
        self.access_cookie, self.refresh_cookie = read(access), read(refresh)
        self.refresh_cookie_sent = bool(refresh)

        body = read(body_token)
        bearer_names = self.bearer is not None and self.bearer.session_id is not None
        #: The caller chose the token, the browser did not attach it.
        self.explicit = body is not None or bearer_names
        self.states_another = False
        if self.explicit:
            self.target = body or self.bearer
            return
        held = self.refresh_cookie or self.access_cookie
        if body_token and _states_another(body_token, held):
            self.states_another = True
            self.target = None
            return
        # Without a body token the refresh cookie has been asked for its origin
        # already, and the access cookie by core's authenticator, where the host
        # uses that one.
        proven = not cookie_csrf_enforced() or cookie_origin_proof_ok(request)
        self.target = (held if proven else None) or self.bearer

    def end(self) -> bool:
        """End the session named. False when a store failed, so that something
        of the session may still be accepted; a repeat is safe. True as well
        when there is nothing left to end."""
        target = self.target
        if target is None:
            return True
        done = target.looked_up
        if target.session is not None:
            try:
                # A host's replacement that returns nothing has ended it.
                done = SessionService.revoke_session(target.session) is not False
            except Exception:
                logger.exception("logout: session %s could not be ended", target.session_id)
                done = False
        # By themselves too: a token without a row has only the blacklist, and
        # with the database down it is what stops the renewals.
        for token in (target, self.bearer, self.access_cookie):
            if token is None:
                continue
            if token is target or token.same_session(target) or not self.explicit:
                done = token.refuse() and done
        return done

    def leaves_cookies(self) -> bool:
        """Whether the answer clears no cookie: the browser's are, or may be,
        of a session the request does not name, or
        ``cookie_origin.logout_leaves_cookies``."""
        from stapel_core.django.jwt.utils import jwt_refresh_cookie_path

        from .cookie_origin import logout_leaves_cookies

        if self.explicit or self.states_another:
            held = [each for each in (self.access_cookie, self.refresh_cookie) if each]
            if any(self.states_another or not each.same_session(self.target) for each in held):
                return True
            if not held and not self.refresh_cookie_sent and jwt_refresh_cookie_path() != "/":
                return True  # there may be one this path does not show
        named = self.target is not None and self.target is not self.access_cookie
        return logout_leaves_cookies(self.request, named)


def clear_session_cookies(response) -> None:
    """Delete the token cookies and the hint cookie, each where it was set."""
    from django.conf import settings
    from stapel_core.django.jwt.utils import jwt_cookie_names, jwt_refresh_cookie_path

    from stapel_auth.hint_cookie import clear_auth_hint_cookie

    attributes = {
        "domain": getattr(settings, "JWT_COOKIE_DOMAIN", None),
        "samesite": getattr(settings, "JWT_COOKIE_SAMESITE", "Lax"),
    }
    access, refresh = jwt_cookie_names()
    response.delete_cookie(access, path="/", **attributes)
    response.delete_cookie(refresh, path=jwt_refresh_cookie_path(), **attributes)
    clear_auth_hint_cookie(response)
