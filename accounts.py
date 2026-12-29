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
import uuid
from contextlib import contextmanager
from copy import copy
from functools import partial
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

    The database narrows the rows and :func:`same_mailbox` decides: what
    ``iexact`` folds together depends on the server and its locale.
    """
    from django.contrib.auth import get_user_model

    qs = queryset if queryset is not None else get_user_model().objects.all()
    return only_mailbox(qs, "email", email).order_by(
        "-is_email_verified", "date_joined", "pk"
    )


def same_mailbox(one: str | None, other: str | None) -> bool:
    """Whether two addresses are one mailbox: equal up to letter case.

    A letter outside ASCII never equals an ASCII one, although Unicode case
    mapping turns a few into each other (dotless i, long s, the Kelvin sign).
    """
    return fold_address(one) == fold_address(other)


def fold_address(value: str | None) -> str:
    """The form in which :func:`same_mailbox` compares two addresses."""
    return "".join(
        low if (low := char.lower()).isascii() == char.isascii() else char
        for char in (value or "").strip()
    )


def only_mailbox(queryset, field: str, address: str | None):
    """*queryset* narrowed to the rows whose *field* is the mailbox *address*."""
    rows = queryset.filter(**{f"{field}__iexact": (address or "").strip()})
    return queryset.filter(pk__in=[
        pk for pk, held in rows.values_list("pk", field) if same_mailbox(held, address)
    ])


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


def password_matches(user, raw: str) -> bool:
    """Whether *raw* is the password of *user*, a stored account.

    Instead of ``user.check_password``: that one, when the hash was made by an
    outdated hasher, saves a new hash without a lock, over a password changed
    or an account erased meanwhile. Here the new hash replaces only the one
    that was checked. *user* carries the hash the row has afterwards, so a
    second sign-in that upgraded the same hash first is not a changed password.
    """
    from django.contrib.auth.hashers import check_password
    from django.db import router, transaction

    checked = user.password

    def upgrade(raw):
        row = copy(user)  # *user* stays as the caller read it
        with transaction.atomic(using=router.db_for_write(type(user))):
            if not lock_row(row) or not row.is_active:
                return
            if row.password == checked:
                row.set_password(raw)
                save_account(row, "password")
                user.password = row.password
                return
        if check_password(raw, row.password):
            user.password = row.password

    return check_password(raw, checked, upgrade)


def authenticate_by_email(email: str, password: str):
    """The account at *email* whose password is *password*, or ``None``.

    Tries every case-variant account in lookup order, so duplicates left over
    from case-sensitive matching neither 500 nor lock their owners out.
    """
    if not email or not password:
        return None
    for candidate in users_by_email(email):
        if password_matches(candidate, password):
            return candidate
    return None


def released_login_digest(value: str) -> str:
    """The keyed digest under which :class:`~stapel_auth.models.ReleasedLogin`
    remembers a sign-in name; the name itself is not stored."""
    from django.utils.crypto import salted_hmac

    return salted_hmac(
        "stapel_auth.released_login", fold_address(str(value)), algorithm="sha256"
    ).hexdigest()


def released_logins_in_force():
    """The rows still inside ``RELEASED_LOGIN_RETENTION_DAYS``."""
    from datetime import timedelta

    from django.utils import timezone

    from stapel_auth.conf import auth_settings
    from stapel_auth.models import ReleasedLogin

    days = int(auth_settings.RELEASED_LOGIN_RETENTION_DAYS)
    return ReleasedLogin.objects.filter(created_at__gt=timezone.now() - timedelta(days=days))


def authenticate_released(login: str, password: str):
    """The account that signed in as *login* before that contact was taken
    off it, when *password* is its password; else ``None``.

    The last resort of a password sign-in, after everybody who holds *login*
    now. One password hash is checked on every call, whether or not a row
    exists, so the answer and its cost do not tell that *login* was once on
    another account. For the same reason only the latest row is tried.
    """
    from django.contrib.auth.hashers import check_password

    from stapel_auth.utils import dummy_password_hash

    row = (
        released_logins_in_force()
        .filter(digest=released_login_digest(login))
        .select_related("user")
        .order_by("-created_at", "-pk")
        .first()
    )
    user = row.user if row is not None else None
    if user is not None and not (user.password and user.has_usable_password()):
        user = None
    matches = check_password(password, user.password if user is not None else dummy_password_hash())
    return user if matches and user is not None else None


def keep_stored_identity(sender, instance, raw=False, using=None, update_fields=None, **kwargs) -> None:
    """``pre_save`` of the user: the stored account decides its own contacts
    and whether it is a guest.

    stapel-core writes the ``email``, ``phone``, ``is_anonymous`` and
    ``auth_type`` claims of a token to the row on every request, with
    ``update_fields``, and a token issued before a change still carries what
    was true then. So, for a save with ``update_fields``:

    - a contact named without its verified flag keeps the stored value: only
      whoever writes both says something about the contact;
    - a registered account does not become a guest, and ``auth_type`` named
      without ``is_anonymous`` keeps the stored value.

    A save of the whole row is not touched. A service that mirrors accounts
    (``JWT_CREATE_USERS_FROM_TOKEN``) does not own them: there the claims are
    the news, and this does nothing."""
    if raw or update_fields is None or instance._state.adding:
        return
    named = set(update_fields)
    keep = {kind for kind, flag in VERIFIED_FLAGS.items() if kind in named and flag not in named}
    guest_fields = named & {"is_anonymous", "auth_type"}
    if not keep and not guest_fields:
        return
    from stapel_core.gdpr.identity import mirrors_identities

    if mirrors_identities():
        return
    from django.db import connections

    db = connections[using]
    rows = sender._base_manager.using(using).filter(pk=instance.pk).order_by()
    if db.in_atomic_block:
        # The lock the UPDATE is about to take: a change that commits between
        # this read and that write is not undone by it.
        rows = rows.select_for_update(no_key=db.features.has_select_for_no_key_update)
    # Only fields the save names, so a user model without one of the four works.
    stored = rows.values(*keep, *guest_fields).first()
    if stored is None:
        return
    if guest_fields and (
        "is_anonymous" not in named or (instance.is_anonymous and not stored["is_anonymous"])
    ):
        keep |= guest_fields
    kept = sorted(name for name in keep if getattr(instance, name) != stored[name])
    for name in kept:
        setattr(instance, name, stored[name])
    if kept:
        logger.info("Kept the stored %s of user %s", ", ".join(kept), instance.pk)


def forget_released_logins(sender, instance, raw=False, update_fields=None, **kwargs) -> None:
    """``pre_save`` of the user: an account that gets a contact of the released
    kind, or another username, has a sign-in name again."""
    from stapel_auth.models import ReleasedLogin

    if raw or instance.pk is None or instance._state.adding:
        return
    if update_fields is not None and not {"username", "email", "phone"} & set(update_fields):
        return
    rows = ReleasedLogin.objects.filter(user_id=instance.pk)
    kinds = set(rows.values_list("kind", flat=True))
    if not kinds or getattr(instance, _RELEASING, False):
        return
    stored = sender._default_manager.filter(pk=instance.pk).values_list("username", flat=True).first()
    if stored != instance.username:
        rows.delete()
    else:
        rows.filter(kind__in=[kind for kind in kinds if getattr(instance, kind, None)]).delete()


#: Set on the instance while :func:`release_contact` saves it: the username it
#: may replace then is not one the holder chose.
_RELEASING = "_stapel_auth_releasing"


#: What handing a row over does with everything bound to its user, by model:
#:
#: * ``"revoke"``: :func:`claim_by_proof` ends or deletes it;
#: * ``"inert"``: a record that opens nothing and grants nothing; it stays;
#: * ``"blocks"``: a row of it means the account is not handed over at all.
#:
#: A model of these apps that is missing here, and any ``@access.secret``
#: model of another app, blocks as well: doubt gives the prover a new account.
#: ``tests/test_account_handover.py`` fails on an unclassified model.
HANDOVER = {
    "authentication.usersession": "revoke",
    "authentication.sessionaccesstoken": "revoke",
    "authentication.passkeycredential": "revoke",
    "authentication.totpdevice": "revoke",
    "authentication.linkedoauthaccount": "revoke",
    "authentication.authenticatorchangerequest": "revoke",
    "authentication.verificationpreference": "revoke",
    "authentication.releasedlogin": "revoke",
    # Written by no code path and read by none.
    "authentication.refreshtokentracker": "inert",
    "authentication.authauditlog": "inert",
    "authentication.signupattribution": "inert",
    "authentication.usersignup": "inert",
    "authentication.staffroleassignment": "blocks",
    # Without an SSO subject: a membership somebody granted by hand. One with
    # a subject is a way in and is judged by _ways_in.
    "authentication.orgmembership": "blocks",
    # Ended by the server's account listener when the sessions are revoked.
    "stapel_auth_oauth_server.connection": "revoke",
    "stapel_auth_oauth_server.delegatedmint": "revoke",
    # Answered only from the session that opened it, which is revoked.
    "stapel_auth_oauth_server.authorizationtransaction": "inert",
    "oauth2_provider.accesstoken": "revoke",
    "oauth2_provider.refreshtoken": "revoke",
    "oauth2_provider.idtoken": "revoke",
    "oauth2_provider.grant": "revoke",
    "oauth2_provider.devicegrant": "revoke",
    "oauth2_provider.application": "blocks",
    "social_django.usersocialauth": "blocks",
}

#: The apps whose every user-bound model must be in :data:`HANDOVER`.
_HANDOVER_APPS = frozenset(label.split(".")[0] for label in HANDOVER)


def contact_lock_key(kind: str, value: str) -> int:
    """The advisory lock of one contact: 64 signed bits, no contact in them."""
    digest = hashlib.sha256(f"stapel_auth:{kind}:{str(value).strip().lower()}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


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
    keys = sorted({contact_lock_key(kind, value) for kind, value in contacts if value})
    with transaction.atomic(using=using):
        if connections[using].vendor == "postgresql":
            with connections[using].cursor() as cursor:
                for key in keys:
                    cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])
        yield


#: Ways in that a handover removes, as :func:`credentials_removed` names them.
CREDENTIALS = {"password": "password", "passkey": "passkeys", "totp": "totp", "oauth": "oauth"}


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
        # Inside the organisation's domain its sign-in and the mailbox belong
        # to one person. An organisation without a domain vouches for nobody.
        if not (kind == "email" and domain_vouches(membership.org, user.email)):
            ways.add("sso")
    return ways


def domain_vouches(org, email: str | None) -> bool:
    """Whether *email* is in the domain an administrator gave *org*."""
    domain = (getattr(org, "domain", "") or "").strip().lower()
    # Exact match only: a sibling domain is a different namespace, and
    # suffix matching would let "evil-acme.com" pass for "acme.com".
    return bool(domain) and (email or "").rsplit("@", 1)[-1].strip().lower() == domain


def _is_privileged(user) -> bool:
    from stapel_auth.models import StaffRoleAssignment

    return bool(
        getattr(user, "is_staff", False)
        or getattr(user, "is_superuser", False)
        or getattr(user, "staff_roles", None)
        or StaffRoleAssignment.objects.filter(user=user).exists()
        or (hasattr(user, "groups") and user.groups.exists())
        or (hasattr(user, "user_permissions") and user.user_permissions.exists())
    )


def has_elevated_rights(user) -> bool:
    """Whether *user* may do more in this deployment than an ordinary account,
    so that only a code that was really sent speaks for it
    (:func:`otp.services.spoken_for <stapel_auth.otp.services.spoken_for>`).

    Yes for ``is_superuser``, ``is_staff``, a staff role
    (``StaffRoleAssignment``, the ``staff_roles`` field, a group named
    ``role:*``), a Django permission of the account's own, and a group that
    carries a permission; whether or not the account is active.

    No for a group without permissions, and for anything the application keeps
    in models of its own: the owner of a workspace or the chair of a meeting is
    an ordinary account here. Permissions a custom authentication backend
    computes are not asked for.
    """
    from django.apps import apps
    from django.db.models import Q

    if user is None or getattr(user, "pk", None) is None:
        return False
    if (
        getattr(user, "is_superuser", False)
        or getattr(user, "is_staff", False)
        or getattr(user, "staff_roles", None)
    ):
        return True
    if hasattr(user, "user_permissions") and user.user_permissions.exists():
        return True
    if hasattr(user, "groups") and user.groups.filter(
        Q(permissions__isnull=False) | Q(name__startswith="role:")
    ).exists():
        return True
    # A service that only runs the code services does not install this app.
    if not apps.is_installed("stapel_auth"):
        return False
    from stapel_auth.models import StaffRoleAssignment

    return StaffRoleAssignment.objects.filter(user=user).exists()


def carried_with_elevated_rights(kind: str, value: str) -> bool:
    """Whether an account with elevated rights has this contact, proved or
    not."""
    from django.contrib.auth import get_user_model

    if not value or kind not in {f.name for f in get_user_model()._meta.get_fields()}:
        return False
    return any(has_elevated_rights(user) for user in users_by_contact(kind, value))


def _handover_relations(user_model):
    """``(label, relation)`` of every model with a relation to the user."""
    for relation in user_model._meta.get_fields(include_hidden=True):
        if relation.auto_created and not relation.concrete and relation.is_relation:
            yield relation.related_model._meta.label_lower, relation


def _handover_blockers(user, vouched_by=None) -> list[str]:
    """What keeps *user* from being handed over: privileges, and rows of a
    model that :data:`HANDOVER` marks ``"blocks"`` or does not know. A
    membership of the organisation *vouched_by* is not one."""
    from stapel_core.access import declared_access

    blockers = ["privileges"] if _is_privileged(user) else []
    for label, relation in _handover_relations(type(user)):
        effect = HANDOVER.get(label)
        if effect is None and (
            label.split(".")[0] in _HANDOVER_APPS
            or declared_access(relation.related_model).category == "secret"
        ):
            effect = "blocks"
        if effect != "blocks" or label in blockers:
            continue
        rows = relation.related_model._base_manager.filter(**{relation.field.name: user})
        if label == "authentication.orgmembership":
            rows = rows.filter(sso_subject_id="").exclude(org=vouched_by)
        if rows.exists():
            blockers.append(label)
    return blockers


def _may_change_hands(user, vouched_by=None) -> bool:
    """Not an account issued under a username (its password was chosen by the
    issuer, its contact typed by them), and nothing blocks it."""
    return getattr(user, "auth_type", "") != "login" and not _handover_blockers(user, vouched_by)


def _held_for_its_owner(user, kind: str) -> bool:
    """An unproven contact that is nevertheless not somebody's bare claim:
    nobody can sign in to the row (an import)."""
    return not _ways_in(user, kind) and _may_change_hands(user)


def accepts_proof(user, kind: str, *, vouched_by=None) -> bool:
    """Whether proving *user*'s *kind* contact signs in to this very row.

    Yes when the row proved it already, when it is held for its owner, and,
    e-mail only, when a password is the only other way in: the e-mail is the
    row's sign-in name, so :func:`claim_by_proof` hands the row over and drops
    the password. Otherwise, and whenever :func:`_handover_blockers` names
    something, the row belongs to whoever holds the other ways in, and
    :func:`release_contact` takes the contact off it instead. *vouched_by* is
    the organisation whose SSO sign-in is the proof: an account it made a member
    before the first sign-in is still that member's.

    Never for an inactive row: a proof does not reactivate it
    (:func:`holder_for_proof` says what happens instead).
    """
    if not user.is_active:
        return False
    if getattr(user, VERIFIED_FLAGS[kind], False):
        return True
    ways = _ways_in(user, kind)
    if ways and not (kind == "email" and ways == {"password"}):
        return False
    return _may_change_hands(user, vouched_by)


def yields_to_proof(user, kind: str) -> bool:
    """An inactive guest row whose *kind* contact nobody proved: it neither
    signs in nor keeps the contact from the person who proves it."""
    return (
        not user.is_active
        and bool(getattr(user, "is_anonymous", False))
        and not getattr(user, VERIFIED_FLAGS[kind], False)
        and not is_erased(user)
    )


def is_erased(user) -> bool:
    """What an erasure left of an account. Its generated address is nobody's:
    no proof reaches the row and nothing is taken off it, whatever its flags.

    Exactly what ``stapel_core.gdpr.identity.anonymize_identity`` writes. A
    username and an address are free text at registration, so one of them
    alone (core's ``is_tombstoned``) does not say that a row was erased."""
    from stapel_core.gdpr.identity import TOMBSTONE_EMAIL_SUFFIX, TOMBSTONE_PREFIX

    username = user.username or ""
    return (
        not user.is_active
        and username.startswith(TOMBSTONE_PREFIX)
        and user.email == f"{username}{TOMBSTONE_EMAIL_SUFFIX}"
        and not getattr(user, "phone", None)
    )


def holder_for_proof(kind: str, value: str):
    """The row a proof of this contact reaches, or ``None``. Writes nothing.

    The first, in lookup order, that signs in (:func:`accepts_proof`) or that
    is inactive and refuses: a registered row, or one that proved the contact.
    Whether it may come back is an operator's decision. Rows that
    :func:`yields_to_proof`, and erased ones, are passed over.
    """
    if not value:
        return None
    for user in users_by_contact(kind, value):
        if user.is_active:
            if accepts_proof(user, kind):
                return user
        elif not (yields_to_proof(user, kind) or is_erased(user)):
            return user
    return None


def account_for_proof(kind: str, value: str):
    """The account a contact just proved signs in to, or ``None``.

    Raises the ``account_disabled`` denial, with nothing written, when
    :func:`holder_for_proof` is an inactive row. ``None`` with rows still
    carrying the contact means none of them proved it: the caller goes on as
    for an unknown contact and, once it creates or promotes an account, calls
    :func:`release_contact`. Beside the account returned here an inactive
    guest row loses the contact now.
    """
    user = holder_for_proof(kind, value)
    if user is not None:
        _refuse_inactive(user)
        release_contact(kind, value, keep=user, only=yields_to_proof)
    return user


def _refuse_inactive(user) -> None:
    from stapel_auth.sessions.guard import account_disabled_error

    denied = account_disabled_error(user)
    if denied is not None:
        raise denied


def lock_row(user) -> bool:
    """Take *user*'s row lock inside the caller's transaction and read the
    whole row into *user* again. False when the row is gone.

    A function that changes a stored account does this first and only then
    changes *user*: what was set on the instance before is read over.
    """
    from stapel_auth.sessions.services import lock_user

    if lock_user(user.pk) is None:
        return False
    _read_again(user)
    return True


def _read_again(user) -> None:
    from django.contrib.auth import get_user_model
    from django.db import router

    user.refresh_from_db(using=router.db_for_write(get_user_model()))


def lock_active(user, *, holds: str | None = None) -> None:
    """:func:`lock_row` for a door a person comes through: refuses an account
    that stopped being what the request was admitted for since it was read.

    Raises the ``account_disabled`` denial for an inactive account, and
    ``invalid_credentials`` for one that is gone, has another password, is no
    guest any more, or whose contact of the kind *holds* (the one a proof
    found the row by) is another.
    """
    from stapel_auth.sessions.guard import stale_credential_error
    from stapel_auth.sessions.services import lock_user

    stored = lock_user(user.pk)
    stale = stale_credential_error(user, None)
    if stored is None:
        raise stale
    stale.user = user
    if stored["is_active"] and stored["password"] != user.password:
        raise stale  # *user* keeps the password it was admitted with
    guest = getattr(user, "is_anonymous", False)
    held = getattr(user, holds) if holds else None
    _read_again(user)
    _refuse_inactive(user)
    if (guest and not user.is_anonymous) or (holds and getattr(user, holds) != held):
        raise stale


def save_account(user, *fields: str) -> None:
    """Save *fields* of a stored account, and ``updated_at``, and no others.

    An empty stored password is the exception. stapel-core's ``save()``
    replaces it on the instance by an unusable one, so it is saved as well:
    else the instance would no longer match the row (:func:`lock_active`)."""
    if not user.password:
        fields = (*fields, "password")
    names = {field.name for field in user._meta.concrete_fields}
    user.save(update_fields=sorted((set(fields) | {"updated_at"}) & names))


#: What ``otp.services.promote_anonymous_session`` sets.
PROMOTED = ("is_anonymous", "auth_type", "username")


def _keeps_against_proof(user, kind: str) -> bool:
    """Whether *user* keeps its *kind* contact when somebody else proves it."""
    if is_erased(user) or getattr(user, VERIFIED_FLAGS[kind], False):
        return True
    if not user.is_active:
        return not yields_to_proof(user, kind)
    return _held_for_its_owner(user, kind)


def contact_taken(kind: str, value: str, *, exclude=None) -> bool:
    """Whether another account holds this contact against somebody who proves it.

    An unproven registration does not: :func:`release_contact` removes it. An
    inactive account does, unless it :func:`yields_to_proof`.
    """
    holders = users_by_contact(kind, value)
    if exclude is not None:
        holders = holders.exclude(pk=exclude.pk)
    return any(_keeps_against_proof(user, kind) for user in holders if not is_erased(user))


def contact_reserved(kind: str, value: str, *, exclude=None) -> bool:
    """Whether a pending delayed change holds this contact.

    Only a change whose new value was proved reserves it, and only while
    delayed changes are on (they are not applied otherwise).
    """
    from stapel_auth.conf import auth_settings
    from stapel_auth.models import AuthenticatorChangeRequest, AuthenticatorChangeStatus

    if not value or not auth_settings.AUTH_DELAYED_CONTACT_CHANGE:
        return False
    rows = AuthenticatorChangeRequest.objects.filter(
        change_type=kind,
        status=AuthenticatorChangeStatus.PENDING,
        scheduled_at__isnull=False,
        new_value_proved_at__isnull=False,
    )
    rows = only_mailbox(rows, "new_value", value) if kind == "email" else rows.filter(new_value=value)
    if exclude is not None:
        rows = rows.exclude(user=exclude)
    return rows.exists()


def release_contact(kind: str, value: str, *, keep=None, only=None) -> int:
    """Take a just-proven contact off every row that only claimed it.

    Those accounts keep everything else: data, credentials, sessions. When the
    contact was the sign-in name of an account with a password, the same name
    and password still open it (:class:`~stapel_auth.models.ReleasedLogin`,
    :func:`authenticate_released`); the value stays in no other field, so a
    username equal to it is replaced by a generated one. Each release writes
    ``user.contact_released`` in the same transaction, and the account is told
    at its other contact. Returns how many rows were changed;
    *keep*, the prover's row, remembers it for its sign-in answer
    (:func:`mark_released`). *only*, a predicate of ``(user, kind)``, narrows
    the rows.
    """
    from django.contrib.auth import get_user_model
    from django.db import router, transaction

    from stapel_core.comm import emit

    from stapel_auth.events import EVENT_USER_CONTACT_RELEASED
    from stapel_auth.models import AuthEventType, ReleasedLogin
    from stapel_auth.sessions.services import AuditService

    using = router.db_for_write(get_user_model())
    released = 0
    for user in users_by_contact(kind, value):
        if keep is not None and user.pk == keep.pk:
            continue
        if _keeps_against_proof(user, kind) or (only is not None and not only(user, kind)):
            continue
        held = getattr(user, kind)
        with transaction.atomic(using=using):
            # The row as it is now: it may have been erased since it was read.
            if not lock_row(user) or getattr(user, kind) != held:
                continue
            # Nor from one that was erased, or proved it, or is no longer what
            # *only* asked for, since it was judged.
            if (
                is_erased(user) or getattr(user, VERIFIED_FLAGS[kind], False)
                or (only is not None and not only(user, kind))
            ):
                continue
            setattr(user, kind, None)
            fields = {kind, VERIFIED_FLAGS[kind]}
            named = is_username_of(user, held)
            if named:
                user.username = f"user_{uuid.uuid4().hex[:12]}"
                fields.add("username")
            setattr(user, _RELEASING, True)
            try:
                save_account(user, *fields)
            finally:
                delattr(user, _RELEASING)
            # An e-mail always signs in; a phone only as the username.
            if (kind == "email" or named) and user.password and user.has_usable_password():
                ReleasedLogin.objects.create(
                    user=user, kind=kind, digest=released_login_digest(held)
                )
            AuditService.log(AuthEventType.CONTACT_RELEASED, user=user, contact=kind)
            event = emit(
                EVENT_USER_CONTACT_RELEASED,
                {"user_id": str(user.pk), "kind": kind},
                key=str(user.pk),
                service="auth",
            )
            transaction.on_commit(partial(_tell_released, user, kind, event.event_id), using=using)
        released += 1
    if keep is not None:
        mark_released(keep, released)
    return released


def is_username_of(user, contact: str | None) -> bool:
    """Whether *user*'s username is its *contact* (a phone-only registration
    makes it so)."""
    return bool(contact) and same_mailbox(user.username, contact)


def contact_held_now(user_pk, *kinds) -> dict:
    """``{kind: value}`` of the first of *kinds* the stored account has proved,
    or ``{}``: where a notice about its contacts may go. An unproven contact
    may be somebody else's, so it is never told.

    Such a notice is sent to this address and without ``user_id``. With an id,
    stapel-notifications fills every channel the caller left out from its own
    copy of the contacts, which may still name one the account has lost."""
    from django.contrib.auth import get_user_model
    from django.db import router

    User = get_user_model()
    rows = User._base_manager.using(router.db_for_write(User)).filter(pk=user_pk)
    user = rows.first()
    return next((
        {kind: getattr(user, kind)} for kind in kinds
        if getattr(user, kind, None) and getattr(user, VERIFIED_FLAGS[kind], False)
    ), {})


def _tell_released(user, kind: str, event_id: str) -> None:
    """``auth_contact_released`` to the other contact, if the account proved it.
    *event_id*: the ``user.contact_released`` event of this release."""
    from stapel_core.notifications import request_notification

    destination = contact_held_now(user.pk, "email" if kind == "phone" else "phone")
    if not destination:
        return
    try:
        request_notification(
            notification_type="auth_contact_released",
            variables={"change_type": kind},
            source_service="auth",
            dedup_key=f"auth_contact_released:{event_id}",
            **destination,
        )
    except Exception:
        logger.exception("Failed to send auth_contact_released for user %s", user.pk)


def mark_released(user, released: int):
    """Remember on this *user* instance that the contact it just proved was
    taken off another account; ``AuthResponse`` reports it. Not stored."""
    user.contact_released_from_another_account = bool(released)
    return user


def was_released_elsewhere(user) -> bool:
    return bool(getattr(user, "contact_released_from_another_account", False))


def credentials_removed(user) -> list[str] | None:
    """What a handover removed from this *user* instance in this request:
    ``password``, ``passkeys``, ``totp``, ``oauth``. None when nothing was, so
    that ``AuthResponse`` leaves the field out. Not stored."""
    return getattr(user, "removed_credentials", None) or None


def proof_params(user) -> dict:
    """The same two facts as query parameters, for a door that redirects."""
    params = {}
    if was_released_elsewhere(user):
        params["contact_released_from_another_account"] = "true"
    if removed := credentials_removed(user):
        params["credentials_removed"] = ",".join(removed)
    return params


def contacts_to_confirm(user) -> list[str]:
    """The kinds of contact taken off *user* by :func:`release_contact` and
    not added again since: an account that shows none of that kind."""
    from stapel_auth.models import AuthAuditLog, AuthEventType

    missing = [kind for kind in VERIFIED_FLAGS if not getattr(user, kind, None)]
    if not missing or getattr(user, "is_anonymous", False):
        return []
    lost = {
        (metadata or {}).get("contact")
        for metadata in AuthAuditLog.objects.filter(
            user_id=user.pk, event_type=AuthEventType.CONTACT_RELEASED
        ).values_list("metadata", flat=True)
    }
    return [kind for kind in missing if kind in lost]


def _drop_third_party_tokens(user) -> None:
    """Delete the django-oauth-toolkit tokens and grants still issued to
    *user*. The connections ended with the sessions; this reaches the rows no
    connection holds, which a host may have issued without this package."""
    from django.apps import apps

    if not apps.is_installed("oauth2_provider"):
        return
    for name in ("Grant", "DeviceGrant", "RefreshToken", "AccessToken", "IDToken"):
        try:
            model = apps.get_model("oauth2_provider", name)
        except LookupError:  # an older toolkit
            continue
        model._base_manager.filter(user=user).delete()


def claim_by_proof(
    user, verified_flag: str, *, request=None, signup_context=None, vouched_by=None
) -> bool:
    """An anchor (``is_email_verified`` / ``is_phone_verified``) of an
    EXISTING account was just proven by a code, a link or a provider.

    When the anchor was unproven, whoever put it on the account (a password
    registration typing someone else's address) never showed they hold it.
    The prover does, so the account is theirs, and nothing the other party
    could have set stays a way in: live sessions (and the third-party
    connections that end with them), password, passkeys, TOTP, OAuth links,
    pending contact changes, step-up preferences and a second contact that is
    itself unproven. :data:`HANDOVER` is the full list.

    Callers ask :func:`accepts_proof` first (:func:`account_for_proof` does):
    a row with a proven owner, its own strong credential or a blocker is never
    handed over. It is asked again here, once the row is locked; when the
    answer became no, the ``invalid_credentials`` denial is raised with nothing
    written, and a second try reaches the right account. *vouched_by* is the
    organisation the caller asked with. Returns True when such a takeover happened, with
    ``user.account_claimed`` and an audit row written in the same transaction.
    A proven anchor is left as it is, and an account whose only way in is an
    organisation with this mailbox in its domain just gets the flag: it is the
    same person.

    A guest row that holds the proven contact becomes a registered account
    here, whichever door the proof came through, and announces
    ``user.signed_up`` (once per row, ``UserSignup``). It signs in to a row
    that exists, so no ``AUTH_*_REGISTRATION`` axis is asked. *request* and
    *signup_context* go into that event.

    An inactive row raises the ``account_disabled`` denial, with nothing
    written.
    """
    from django.contrib.auth import get_user_model
    from django.db import router, transaction

    _refuse_inactive(user)
    proved = getattr(user, verified_flag, False)
    guest = bool(getattr(user, "is_anonymous", False))
    if proved and not guest:
        return False
    kind = "phone" if verified_flag == VERIFIED_FLAGS["phone"] else "email"
    with transaction.atomic(using=router.db_for_write(get_user_model())):
        lock_active(user, holds=kind)
        if not accepts_proof(user, kind, vouched_by=vouched_by):
            from stapel_auth.sessions.guard import stale_credential_error

            raise stale_credential_error(user, None)
        proved = getattr(user, verified_flag, False)
        changed = {verified_flag}
        other = "email" if kind == "phone" else "phone"
        had_other = getattr(user, other)
        took_over = not proved and not _entered_only_by_sso(user, kind)
        if took_over:
            _hand_over(user, kind)
            changed |= {"password", "oauth_provider", "oauth_id"}
            if getattr(user, other) != had_other:
                changed |= {other, VERIFIED_FLAGS[other]}
        setattr(user, verified_flag, True)
        if guest:
            from stapel_auth.otp.services import promote_anonymous_session

            promote_anonymous_session(user, auth_type=kind)
            changed |= set(PROMOTED)
        save_account(user, *changed)
        if guest:
            from stapel_auth.signup import notify_user_signed_up

            notify_user_signed_up(
                user, request=request, was_guest=True, signup_context=signup_context
            )
    return took_over


def _entered_only_by_sso(user, kind: str) -> bool:
    """Whether every way into *user* is an organisation that vouches for the
    contact being proved: :func:`_ways_in` names every other one, one without
    a domain included."""
    from stapel_auth.models import OrgMembership

    return (
        not _ways_in(user, kind)
        and OrgMembership.objects.filter(user=user).exclude(sso_subject_id="").exists()
    )


def _hand_over(user, kind: str) -> None:
    """Remove from *user* everything an earlier party could have set. Inside
    the caller's transaction; the caller saves the row."""
    from django.utils import timezone

    from django.contrib.auth import get_user_model
    from django.db import router, transaction
    from stapel_core.comm import emit
    from stapel_core.verification.policy import invalidate_policy_cache

    from stapel_auth.events import EVENT_USER_ACCOUNT_CLAIMED
    from stapel_auth.mfa.services import TOTPService
    from stapel_auth.models import (
        AuthenticatorChangeRequest,
        AuthenticatorChangeStatus,
        AuthEventType,
        LinkedOAuthAccount,
        PasskeyCredential,
        ReleasedLogin,
        TOTPDevice,
        VerificationPreference,
    )
    from stapel_auth.sessions.services import AuditService, SessionService

    now = timezone.now()
    other = "email" if kind == "phone" else "phone"
    ways = _ways_in(user, kind)
    if ways and not getattr(user, VERIFIED_FLAGS[other], False):
        setattr(user, other, None)
    SessionService.revoke_all(user)
    _drop_third_party_tokens(user)
    # Also when it was unusable already: a new stored value ends the
    # first-login challenges issued before (password/services.py).
    user.set_unusable_password()
    PasskeyCredential.objects.filter(user=user).delete()
    TOTPService.force_disable(user)
    TOTPDevice.objects.filter(user=user).delete()  # a setup never confirmed
    LinkedOAuthAccount.objects.filter(user=user).delete()
    ReleasedLogin.objects.filter(user=user).delete()
    user.oauth_provider = user.oauth_id = None
    AuthenticatorChangeRequest.objects.filter(
        user=user, status=AuthenticatorChangeStatus.PENDING
    ).update(status=AuthenticatorChangeStatus.CANCELLED, cancelled_at=now)
    if VerificationPreference.objects.filter(user=user).delete()[0]:
        transaction.on_commit(
            partial(invalidate_policy_cache, user.pk),
            using=router.db_for_write(get_user_model()),
        )
    user.removed_credentials = [name for way, name in CREDENTIALS.items() if way in ways]
    AuditService.log(AuthEventType.ACCOUNT_CLAIMED, user=user, contact=kind)
    emit(  # emit-check: ok — called only from claim_by_proof, inside its atomic
        EVENT_USER_ACCOUNT_CLAIMED,
        {"user_id": str(user.pk), "kind": kind, "claimed_at": now.isoformat()},
        key=str(user.pk),
        service="auth",
    )


__all__ = [
    "HANDOVER",
    "VERIFIED_FLAGS",
    "accepts_proof",
    "account_for_proof",
    "authenticate_by_email",
    "authenticate_released",
    "carried_with_elevated_rights",
    "claim_by_proof",
    "contact_reserved",
    "contact_taken",
    "contact_transaction",
    "contacts_to_confirm",
    "create_account",
    "credentials_removed",
    "domain_vouches",
    "find_user_by_email",
    "has_elevated_rights",
    "holder_for_proof",
    "is_erased",
    "lock_active",
    "lock_row",
    "save_account",
    "mark_released",
    "proof_params",
    "password_matches",
    "only_mailbox",
    "release_contact",
    "same_mailbox",
    "users_by_contact",
    "users_by_email",
    "users_by_phone",
    "yields_to_proof",
    "was_released_elsewhere",
]
