"""Service classes for QR auth domain."""
import secrets
import json as _json

from stapel_auth.qr.dto import QRType, QRStatus


class QRAuthService:
    """
    Short-lived QR auth keys stored in Redis.

    Types:
      session_share  – logged-in user shares session with a scanner.
      login_request  – unauth device requests login approval from a logged-in scanner.

    A code leaves PENDING once (:meth:`_end`). Whoever does not win that step
    gets ``False`` and must refuse; the state it ended in stays until the
    record expires.
    """
    PREFIX = "qr_auth"
    TTL = 300  # 5 minutes

    @classmethod
    def _key(cls, key: str) -> str:
        return f"{cls.PREFIX}:{key}"

    @classmethod
    def generate(cls, *, qr_type: QRType, owner_user_id=None, redirect_url: str = None,
                 nonce: str = None, allow_unauthenticated_scanner: bool = False,
                 owner_authenticated_at: str | None = None,
                 owner_session_id=None) -> str:
        """Create a QR record.

        nonce — random secret bound to the generating device via an httponly
        cookie; required to poll a login_request key.
        allow_unauthenticated_scanner — session_share only: explicitly allow
        an unauthenticated scanner to receive the owner's session.
        owner_authenticated_at — session_share only: the generating
        session's ``authenticated_at`` (``Inherited.as_record()``), which the
        session handed to the scanner inherits.
        owner_session_id — session_share only: the generating
        ``UserSession``; the key is honoured while it is live (:meth:`redeemable`).
        """
        from django.core.cache import cache
        key = secrets.token_urlsafe(20)
        cache.set(cls._key(key), _json.dumps({
            "type": qr_type,
            "status": QRStatus.PENDING,
            "owner_user_id": str(owner_user_id) if owner_user_id else None,
            "redirect_url": redirect_url or None,
            "nonce": nonce or None,
            "allow_unauthenticated_scanner": bool(allow_unauthenticated_scanner),
            "owner_authenticated_at": owner_authenticated_at,
            "owner_session_id": str(owner_session_id) if owner_session_id else None,
        }), cls.TTL)
        return key

    @classmethod
    def get(cls, key: str) -> dict | None:
        from django.core.cache import cache
        raw = cache.get(cls._key(key))
        return _json.loads(raw) if raw else None

    @classmethod
    def _update(cls, key: str, data: dict) -> None:
        from django.core.cache import cache
        cache.set(cls._key(key), _json.dumps(data), cls.TTL)

    @classmethod
    def _end(cls, key: str, status: QRStatus, **fields) -> bool:
        """Move *key* from PENDING to *status*, with *fields* written along.

        ``False``, with nothing written, from any other state and for all but
        one of simultaneous callers: the marker is taken with ``cache.add``
        (:func:`stapel_auth.counters.claim`), which only one of them wins, and
        only the winner writes the record.
        """
        from stapel_auth.counters import claim

        data = cls.get(key)
        if not data or data.get("status") != QRStatus.PENDING:
            return False
        if not claim(f"{cls._key(key)}:ended", cls.TTL):
            return False
        cls._update(key, {**data, **fields, "status": status})
        return True

    @classmethod
    def collect(cls, key: str) -> bool:
        """Take the tokens of a fulfilled ``login_request``: ``True`` for one
        caller per key."""
        from stapel_auth.counters import claim

        return claim(f"{cls._key(key)}:collected", cls.TTL)

    @classmethod
    def fulfill_session_share(cls, key: str, *, scanner_user_id) -> bool:
        return cls._end(key, QRStatus.FULFILLED, fulfilled_user_id=str(scanner_user_id))

    @classmethod
    def fulfill_login_request(cls, key: str, *, approver_user_id, access_token: str, refresh_token: str,
                              approver_authenticated_at: str | None = None,
                              approver_session_id=None) -> bool:
        """``approver_authenticated_at``: the confirming session's
        ``authenticated_at`` (``Inherited.as_record()``), which the polling
        device's session inherits. ``approver_session_id``: that session; the
        tokens are released while it is live (:meth:`redeemable`)."""
        return cls._end(
            key,
            QRStatus.FULFILLED,
            fulfilled_user_id=str(approver_user_id),
            access_token=access_token,
            refresh_token=refresh_token,
            approver_authenticated_at=approver_authenticated_at,
            approver_session_id=str(approver_session_id) if approver_session_id else None,
        )

    @staticmethod
    def redeemable(user_id, session_id) -> bool:
        """Whether the session that vouched for a key may still hand one out:
        recorded, the user's own, and not revoked since."""
        from stapel_auth.models import UserSession

        return bool(session_id and user_id) and UserSession.objects.filter(
            pk=session_id, user_id=user_id, is_revoked=False
        ).exists()

    @classmethod
    def reject(cls, key: str) -> bool:
        return cls._end(key, QRStatus.REJECTED)

    @classmethod
    def delete(cls, key: str) -> None:
        from django.core.cache import cache
        cache.delete(cls._key(key))
