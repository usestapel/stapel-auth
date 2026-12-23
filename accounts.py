"""The one place an account is born.

``user.registered`` is what profiles, workspaces and notifications provision
on, so an account created without it has no profile row, no personal
workspace and no welcome mail. The phone-OTP door, the admin broker and SSO
provisioning each created users and never emitted it. Every creation site in
this package goes through :func:`create_account`, which creates the row and
announces it; ``tests/test_account_birth.py`` refuses a bare
``User.objects.create`` anywhere else in the package.

Guest accounts are created by ``User.create_anonymous_user`` and announced at
the mint (``otp/views.py``); promoting a guest keeps its id and is not a
second birth.
"""
from __future__ import annotations

import hashlib
import logging
from contextlib import contextmanager
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

#: contact kind -> the flag that says the account proved it.
VERIFIED_FLAGS = {"email": "is_email_verified", "phone": "is_phone_verified"}


def create_account(
    *,
    request=None,
    language: Optional[str] = None,
    display_name: Optional[str] = None,
    announce: Optional[Callable[[Any], None]] = None,
    **fields: Any,
):
    """Create a user row with *fields* and emit ``user.registered`` for it.

    *announce* replaces the default emitter for a caller that exposes its own
    seam (a view's ``_publish_user_registered``); it is called with the user.
    The emit is best-effort and never fails the creation.
    """
    from django.contrib.auth import get_user_model

    user = get_user_model().objects.create(**fields)
    if announce is not None:
        announce(user)
    else:
        from stapel_auth.otp.views import _notify_user_registered

        _notify_user_registered(
            user, request=request, language=language, display_name=display_name
        )
    return user


def users_by_email(email: str, queryset=None):
    """Accounts whose address is *email*, compared case-insensitively.

    ``Alice@x.com`` and ``alice@x.com`` are one mailbox. Exact matching let
    them become two accounts and made a password login raise
    ``MultipleObjectsReturned``. Ordered verified first, then oldest, so
    ``.first()`` is the same row every time. Duplicates that already exist are
    listed by ``manage.py auth_email_duplicates``.
    """
    from django.contrib.auth import get_user_model

    qs = queryset if queryset is not None else get_user_model().objects.all()
    return qs.filter(email__iexact=(email or "").strip()).order_by(
        "-is_email_verified", "date_joined", "pk"
    )


def users_by_phone(phone: str, queryset=None):
    """Accounts whose number is *phone* (E.164): verified first, then oldest."""
    from django.contrib.auth import get_user_model

    qs = queryset if queryset is not None else get_user_model().objects.all()
    return qs.filter(phone=phone).order_by("-is_phone_verified", "date_joined", "pk")


def users_by_contact(kind: str, value: str, queryset=None):
    """:func:`users_by_phone` or :func:`users_by_email`, by *kind*."""
    lookup = users_by_phone if kind == "phone" else users_by_email
    return lookup(value, queryset)


def find_user_by_email(email: str, queryset=None):
    """The first of :func:`users_by_email`, or ``None``."""
    if not email:
        return None
    return users_by_email(email, queryset).first()


def authenticate_by_email(email: str, password: str):
    """The account at *email* whose password is *password*, or ``None``.

    Tries every case-variant account in lookup order, so duplicates left over
    from case-sensitive matching neither 500 nor lock their owners out.
    """
    if not email or not password:
        return None
    for candidate in users_by_email(email):
        if candidate.check_password(password):
            return candidate
    return None


#: Accounts issued by a trusted party under a username (``provision_user``):
#: their email, if any, was set by the issuer, not claimed by a stranger.
_ISSUED_AUTH_TYPES = frozenset({"login"})


@contextmanager
def contact_transaction(*contacts):
    """A transaction that holds the lock of every ``(kind, value)`` given.

    Who holds a contact is decided by a read followed by a write, and the user
    table has no unique constraint on either column. Every path that decides
    it does so in here: on PostgreSQL an advisory lock per contact, released
    with the transaction, makes the second caller read the first one's result.
    Other databases get the transaction only.
    """
    from django.contrib.auth import get_user_model
    from django.db import connections, router, transaction

    using = router.db_for_write(get_user_model())
    keys = sorted({
        int.from_bytes(
            hashlib.sha256(f"stapel_auth:{kind}:{str(value).strip().lower()}".encode()).digest()[:8],
            "big", signed=True,
        )
        for kind, value in contacts if value
    })
    with transaction.atomic(using=using):
        if connections[using].vendor == "postgresql":
            with connections[using].cursor() as cursor:
                for key in keys:
                    cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
        yield


def _ways_in(user, kind: str) -> set:
    """What signs in to *user* other than a proof of its *kind* contact."""
    from stapel_auth.models import LinkedOAuthAccount, OrgMembership, PasskeyCredential
    from stapel_auth.mfa.services import TOTPService

    ways = set()
    if user.password and user.has_usable_password():
        ways.add("password")
    if TOTPService.is_enabled(user):
        ways.add("totp")
    if PasskeyCredential.objects.filter(user=user).exists():
        ways.add("passkey")
    if (user.oauth_provider and user.oauth_id) or LinkedOAuthAccount.objects.filter(user=user).exists():
        ways.add("oauth")
    other = "email" if kind == "phone" else "phone"
    if getattr(user, other) and getattr(user, VERIFIED_FLAGS[other], False):
        ways.add(other)
    for membership in OrgMembership.objects.filter(user=user).exclude(
        sso_subject_id=""
    ).select_related("org"):
        # An organisation speaks for the mailboxes of its own domain: its
        # sign-in and the mailbox belong to the same person.
        if not (kind == "email" and domain_vouches(membership.org, user.email)):
            ways.add("sso")
    return ways


def domain_vouches(org, email: str | None) -> bool:
    """Whether *email* is in the domain an administrator gave *org*."""
    domain = (getattr(org, "domain", "") or "").strip().lower()
    # Exact match only: a sibling domain is a different namespace, and
    # suffix matching would let "evil-acme.com" pass for "acme.com".
    return bool(domain) and (email or "").rsplit("@", 1)[-1].strip().lower() == domain


def _held_for_its_owner(user, kind: str) -> bool:
    """An unproven contact that is nevertheless not somebody's bare claim:
    a trusted issuer set it, or nobody can sign in to the row (an import)."""
    return user.auth_type in _ISSUED_AUTH_TYPES or not _ways_in(user, kind)


def accepts_proof(user, kind: str) -> bool:
    """Whether proving *user*'s *kind* contact signs in to this very row.

    Yes when the row proved it already, when it is held for its owner, and —
    e-mail only — when a password is the only other way in: the e-mail is the
    row's sign-in name, so :func:`claim_by_proof` hands the row over and drops
    the password. Otherwise the row belongs to whoever holds the other ways
    in, and :func:`release_contact` takes the contact off it instead.
    """
    if getattr(user, VERIFIED_FLAGS[kind], False) or _held_for_its_owner(user, kind):
        return True
    return kind == "email" and _ways_in(user, kind) == {"password"}


def account_for_proof(kind: str, value: str, queryset=None):
    """The account a proof of this contact signs in to, or ``None``.

    ``None`` with rows still carrying the contact means none of them proved
    it: the caller goes on as for an unknown contact and, once it creates or
    promotes an account, calls :func:`release_contact`.
    """
    if not value:
        return None
    for user in users_by_contact(kind, value, queryset):
        if accepts_proof(user, kind):
            return user
    return None


def contact_taken(kind: str, value: str, *, exclude=None) -> bool:
    """Whether another account holds this contact against somebody who proves it.

    An unproven registration does not: :func:`release_contact` removes it.
    """
    holders = users_by_contact(kind, value)
    if exclude is not None:
        holders = holders.exclude(pk=exclude.pk)
    return any(
        getattr(user, VERIFIED_FLAGS[kind], False) or _held_for_its_owner(user, kind)
        for user in holders
    )


def contact_reserved(kind: str, value: str, *, exclude=None) -> bool:
    """Whether a pending delayed change holds this contact.

    Only a change whose new value was proved reserves it, and only while
    delayed changes are on (they are not applied otherwise).
    """
    from stapel_auth.conf import auth_settings
    from stapel_auth.models import AuthenticatorChangeRequest, AuthenticatorChangeStatus

    if not value or not auth_settings.AUTH_DELAYED_CONTACT_CHANGE:
        return False
    lookup = "new_value__iexact" if kind == "email" else "new_value"
    rows = AuthenticatorChangeRequest.objects.filter(
        change_type=kind,
        status=AuthenticatorChangeStatus.PENDING,
        scheduled_at__isnull=False,
        new_value_proved_at__isnull=False,
        **{lookup: value},
    )
    if exclude is not None:
        rows = rows.exclude(user=exclude)
    return rows.exists()


def release_contact(kind: str, value: str, *, keep=None) -> int:
    """Take a just-proven contact off every row that only claimed it.

    Those accounts keep everything else: data, credentials, sessions. One that
    signs in with a password and loses its e-mail gets the e-mail as its
    username when that is free, so the same name and password still open it.
    Returns how many rows were changed.
    """
    from django.contrib.auth import get_user_model

    from stapel_auth.models import AuthEventType
    from stapel_auth.sessions.services import AuditService

    released = 0
    for user in users_by_contact(kind, value):
        if keep is not None and user.pk == keep.pk:
            continue
        if getattr(user, VERIFIED_FLAGS[kind], False) or _held_for_its_owner(user, kind):
            continue
        held = getattr(user, kind)
        setattr(user, kind, None)
        if kind == "email" and user.password and user.has_usable_password():
            longest = user._meta.get_field("username").max_length
            taken = get_user_model().objects.filter(username__iexact=held).exists()
            if len(held) <= longest and not taken:
                user.username = held
        user.save()
        AuditService.log(AuthEventType.CONTACT_RELEASED, user=user, contact=kind)
        released += 1
    return released


def claim_by_proof(user, verified_flag: str, *, save: bool = True) -> bool:
    """An anchor (``is_email_verified`` / ``is_phone_verified``) of an
    EXISTING account was just proven by a code, a link or a provider.

    When the anchor was unproven, whoever put it on the account (a password
    registration typing someone else's address) never showed they hold it.
    The prover does, so the account is theirs, and nothing the other party
    could have set stays a way in: live sessions (and the third-party
    connections that end with them), password, passkeys, TOTP, OAuth links,
    pending contact changes and a second contact that is itself unproven.

    Callers ask :func:`accepts_proof` first (:func:`account_for_proof` does):
    a row with a proven owner or its own strong credential is never handed
    over. Accounts issued under a username by a trusted party keep their
    credentials. Returns True when such a takeover happened; a proven anchor
    is left as it is.
    """
    if getattr(user, verified_flag, False):
        return False
    took_over = getattr(user, "auth_type", "") not in _ISSUED_AUTH_TYPES
    if took_over:
        from django.utils import timezone

        from stapel_auth.mfa.services import TOTPService
        from stapel_auth.models import (
            AuthenticatorChangeRequest,
            AuthenticatorChangeStatus,
            LinkedOAuthAccount,
            PasskeyCredential,
            TOTPDevice,
        )
        from stapel_auth.sessions.services import SessionService

        kind = "phone" if verified_flag == VERIFIED_FLAGS["phone"] else "email"
        other = "email" if kind == "phone" else "phone"
        if _ways_in(user, kind) and not getattr(user, VERIFIED_FLAGS[other], False):
            setattr(user, other, None)
        SessionService.revoke_all(user)
        if user.has_usable_password():
            user.set_unusable_password()
        PasskeyCredential.objects.filter(user=user).delete()
        TOTPService.force_disable(user)
        TOTPDevice.objects.filter(user=user).delete()  # a setup never confirmed
        LinkedOAuthAccount.objects.filter(user=user).delete()
        user.oauth_provider = user.oauth_id = None
        AuthenticatorChangeRequest.objects.filter(
            user=user, status=AuthenticatorChangeStatus.PENDING
        ).update(status=AuthenticatorChangeStatus.CANCELLED, cancelled_at=timezone.now())
    setattr(user, verified_flag, True)
    if save:
        user.save()
    return took_over


__all__ = [
    "VERIFIED_FLAGS",
    "accepts_proof",
    "account_for_proof",
    "authenticate_by_email",
    "claim_by_proof",
    "contact_reserved",
    "contact_taken",
    "contact_transaction",
    "create_account",
    "domain_vouches",
    "find_user_by_email",
    "release_contact",
    "users_by_contact",
    "users_by_email",
    "users_by_phone",
]
