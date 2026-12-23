"""Registered accounts whose row says "guest": find them and put them right.

A token issued to a guest keeps its ``is_anonymous`` and ``auth_type`` claims
after the guest has registered, and stapel-core writes the claims of a token to
the row. On the issuer ``accounts.keep_stored_identity`` keeps the stored values
now; the rows turned back before that stay as they are until something repairs
them. The issuer's half of ``manage.py reconcile_user_activation
--restore-registered``; the copies are compared by the same command.
"""
from django.contrib.auth import get_user_model
from django.db import router, transaction
from django.db.models import Case, Exists, OuterRef, Q, When

#: What shows that a row marked as a guest is an account, in report order.
EVIDENCE = ("sign_up_record", "verified_contact", "oauth_identity")


def _evidence():
    from stapel_auth.models import LinkedOAuthAccount, UserSignup

    def filled(name):
        return Q(**{f"{name}__isnull": False}) & ~Q(**{name: ""})

    return {
        "sign_up_record": Exists(UserSignup.objects.filter(user=OuterRef("pk"))),
        "verified_contact": (
            filled("email") & Q(is_email_verified=True) | filled("phone") & Q(is_phone_verified=True)
        ),
        "oauth_identity": (
            filled("oauth_provider") & filled("oauth_id")
            | Exists(LinkedOAuthAccount.objects.filter(user=OuterRef("pk")))
        ),
    }


def _auth_type(user) -> str:
    """How the account signs in, for a row whose own answer is "as a guest"."""
    from stapel_auth.models import OrgMembership

    if user.auth_type != "anonymous":
        return user.auth_type
    if user.email and user.is_email_verified:
        return "email"
    if user.phone and user.is_phone_verified:
        return "phone"
    if user.oauth_id or not user.has_usable_password():
        members = OrgMembership.objects.filter(user=user).exclude(sso_subject_id="")
        return "sso" if not user.oauth_id and members.exists() else "oauth"
    return "password"


def _restore(user, candidates) -> bool:
    from stapel_auth.accounts import is_erased, lock_row, save_account

    with transaction.atomic(using=router.db_for_write(type(user))):
        if not lock_row(user) or not user.is_active or is_erased(user) or not candidates.filter(pk=user.pk).exists():
            return False
        user.is_anonymous, user.auth_type = False, _auth_type(user)
        save_account(user, "is_anonymous", "auth_type")
    return True


def restore_registered(*, apply: bool = False) -> dict:
    """Count the rows flagged guest that are accounts, by :data:`EVIDENCE` (a
    row can have several), ``to_restore`` in all; with *apply* clear the flag,
    one row at a time under its lock and through the model, so that
    ``user.updated`` tells the services that hold copies. ``inactive`` rows are
    counted apart and left; erased ones are not counted. No ``user.signed_up``:
    nobody registered now."""
    from stapel_auth.accounts import is_erased

    evidence = _evidence()
    guests = get_user_model()._default_manager.filter(is_anonymous=True)
    candidates = guests.filter(
        evidence["sign_up_record"] | evidence["verified_contact"] | evidence["oauth_identity"]
    )
    counts = dict.fromkeys(("to_restore", *EVIDENCE, "inactive"), 0)
    for user in list(candidates.annotate(
        **{f"by_{name}": Case(When(rule, then=True), default=False) for name, rule in evidence.items()}
    ).order_by("pk")):
        if is_erased(user):
            continue
        if not user.is_active:
            counts["inactive"] += 1
        elif not apply or _restore(user, candidates):
            counts["to_restore"] += 1
            for name in EVIDENCE:
                counts[name] += getattr(user, f"by_{name}")
    return counts


__all__ = ["EVIDENCE", "restore_registered"]
