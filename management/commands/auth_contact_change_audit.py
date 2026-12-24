"""Count the rows each behaviour change of the contact rules touches. Read-only.

Run it on the live database with the new release installed and ``migrate`` done:
it reads columns and a table that this package's migrations add. To have the
numbers before the new release serves anybody, run ``migrate`` and then this
command from the new image while the earlier release goes on serving; the
migrations only add. Before ``migrate`` it says so and exits with code 4.
A number in brackets is the behaviour change in the CHANGELOG entry of 0.58.0
(table "What an existing deployment will see").

Delayed changes written before the new value had to be proved [2]:

* ``pending_unproven`` - rejected, not applied, by the next run of
  ``tasks.execute_pending_changes``;
* ``completed_unproven`` - applied back then: the account shows a verified
  value that was not confirmed. Nothing reverts them; an operator decides.

Accounts that would lose credentials at the first proof [6]:

* ``would_lose_credentials_at_first_proof`` - active accounts whose password
  and sessions end when their unverified e-mail is proved while signed out: by
  a code, a link or a provider, or by the SSO of an organisation that made them
  a member and has the e-mail's domain. Not counted: an account whose e-mail
  another account has proved (it loses the e-mail instead), and one with TOTP,
  a passkey, a linked provider or a verified phone (the same). A proof of a
  phone removes no credentials;

Unverified contacts (phone [5], e-mail [6]):

* ``unverified_{phone,email}_held_by_verified`` / ``..._held_by_unverified`` -
  another account has the same contact, and proved it, or did not;
* ``would_lose_{phone,email}`` - the account loses the contact when it is
  proved signed out: the person gets a new account unless they sign in first.
  This is what the change costs an honest user;
* ``would_be_handed_over_{phone,email}`` - the account passes to whoever proves
  the contact signed out, same row, sessions ended. For an e-mail it is the sum
  of ``..._no_other_way_in`` and ``..._password_only`` (that password ends); an
  account with a password loses a phone instead;
* ``guests_holding_contact`` - guest rows with a phone or an e-mail, proved or
  not. A guest that proves it becomes a registered account on the same row;
* ``would_lose_{phone,email}_inactive`` - inactive guest rows, in the count
  without the suffix as well: released and left. The person who proves the
  contact gets an account of their own, the row stays inactive without it;
* ``refused_{phone,email}_inactive`` - every other inactive account with the
  contact, proved or not: whoever proves it is refused (``account_disabled``)
  until an operator reactivates the account or clears the contact;
* ``guests_holding_contact_inactive`` - the inactive ones among
  ``guests_holding_contact``;
* ``erased_accounts`` - what an erasure left of an account: inactive, with a
  generated ``...@deleted.invalid`` address nobody can prove, whatever its
  verified flag. In no other count;
* ``privileged_with_unverified_contact`` [7], ``memberships_without_sso_subject``
  [8] and ``issued_logins_with_unverified_email`` [9] - the reasons for it that
  an administrator can remove by verifying the contact.

SSO [10] [11]:

* ``organizations_without_domain`` - they vouch for no mailbox;
* ``sso_members_unverified_outside_domain`` - members whose unverified e-mail
  their organisation does not vouch for: an e-mail code used signed out opens a
  separate account.

Sign-in names [13]:

* ``sign_in_names_to_release`` - accounts with a password that would go on
  signing in with a lost contact through a ``ReleasedLogin`` row, for
  ``RELEASED_LOGIN_RETENTION_DAYS``;
* ``usernames_equal_to_unverified_contact`` - their username is replaced by a
  generated one when they lose that contact.

Merge ledger:

* ``self_merged_ledger_rows`` - ``auth_user_merge`` rows whose account is its
  own survivor, written by earlier releases when a guest confirmed the contact
  it already held: that account was deleted.

Prints counts. ``--json`` adds account ids, whether each contact was proved, and
for a self-merge its time and door; never a phone, an e-mail or a username.
Accounts are read in chunks; the ``would_lose_*`` rule asks a few queries per
account with an unverified contact, so on a large table use a replica.
"""
import json
from collections import Counter

from django.core.management.base import BaseCommand

CHUNK = 500

#: Report name -> the key its ids are listed under with ``--json``.
GROUPS = {
    "would_lose_credentials_at_first_proof": "accounts",
    "pending_unproven": "requests",
    "completed_unproven": "requests",
    "unverified_phone_held_by_verified": "accounts",
    "unverified_phone_held_by_unverified": "accounts",
    "would_lose_phone": "accounts",
    "unverified_email_held_by_verified": "accounts",
    "unverified_email_held_by_unverified": "accounts",
    "would_lose_email": "accounts",
    "would_be_handed_over_phone": "accounts",
    "would_be_handed_over_email": "accounts",
    "would_be_handed_over_email_no_other_way_in": "accounts",
    "would_be_handed_over_email_password_only": "accounts",
    "guests_holding_contact": "accounts",
    "would_lose_phone_inactive": "accounts",
    "would_lose_email_inactive": "accounts",
    "refused_phone_inactive": "accounts",
    "refused_email_inactive": "accounts",
    "guests_holding_contact_inactive": "accounts",
    "erased_accounts": "accounts",
    "privileged_with_unverified_contact": "accounts",
    "memberships_without_sso_subject": "members",
    "issued_logins_with_unverified_email": "accounts",
    "organizations_without_domain": "organizations",
    "sso_members_unverified_outside_domain": "members",
    "sign_in_names_to_release": "accounts",
    "usernames_equal_to_unverified_contact": "accounts",
    "self_merged_ledger_rows": "merges",
}


class Command(BaseCommand):
    help = (
        "Count the rows each contact-rule change touches (no writes, no phone or e-mail in the "
        "output). Run it after `migrate` of this release; before it, exit code 4. CHANGELOG numbers: [2] *_unproven; [5] *_phone*; [6] would_lose_credentials_*, *_email*, "
        "guests_*, erased_accounts, self_merged_ledger_rows; *_inactive: would_lose_* released and "
        "left, refused_* refused until an operator acts; [7] privileged_*; [8] memberships_*; [9] issued_logins_*; [10] [11] "
        "organizations_*, sso_members_*; [13] sign_in_names_*, usernames_*."
    )

    def add_arguments(self, parser):
        parser.add_argument("--json", action="store_true", help="Machine output with ids")

    def handle(self, *args, **options):
        from stapel_auth.management.unmigrated import require_migrated

        require_migrated("auth_contact_change_audit")
        self.counts, self.ids = Counter(), {name: [] for name in GROUPS}
        self.keep_ids = options["json"]
        self._change_requests()
        self._organizations()
        self._memberships()
        self._accounts()
        self._guests()
        self._inactive()
        self._ledger()
        if not options["json"]:
            for name in GROUPS:
                self.stdout.write(f"{name}: {self.counts[name]}")
            return
        self.stdout.write(json.dumps({
            name: {"count": self.counts[name], key: self.ids[name]} for name, key in GROUPS.items()
        }, indent=2))

    def _add(self, name, **row):
        self.counts[name] += 1
        if self.keep_ids:
            self.ids[name].append(row)

    def _change_requests(self):
        from stapel_auth.accounts import is_erased
        from stapel_auth.models import AuthenticatorChangeRequest, AuthenticatorChangeStatus

        rows = AuthenticatorChangeRequest.objects.filter(
            change_type__in=("phone", "email"),
            scheduled_at__isnull=False,
            new_value_proved_at__isnull=True,
        ).select_related("user").order_by("created_at", "pk")
        for name, status in (
            ("pending_unproven", AuthenticatorChangeStatus.PENDING),
            ("completed_unproven", AuthenticatorChangeStatus.COMPLETED),
        ):
            for request in rows.filter(status=status).iterator(chunk_size=CHUNK):
                if is_erased(request.user):
                    continue
                self._add(name, **self._request(request))

    def _organizations(self):
        from stapel_auth.models import Organization

        rows = Organization.objects.order_by("pk").values_list("pk", "domain")
        for pk, domain in rows.iterator(chunk_size=CHUNK):
            if not (domain or "").strip():
                self._add("organizations_without_domain", organization_id=str(pk))

    def _memberships(self):
        from stapel_auth.accounts import domain_vouches, is_erased
        from stapel_auth.models import OrgMembership

        rows = (
            OrgMembership.objects.filter(user__is_email_verified=False)
            .exclude(user__email__isnull=True).exclude(user__email="")
            .select_related("user", "org").order_by("pk")
        )
        for member in rows.iterator(chunk_size=CHUNK):
            if is_erased(member.user):
                continue
            row = {"user_id": str(member.user_id), "organization_id": str(member.org_id)}
            if not member.sso_subject_id:
                self._add("memberships_without_sso_subject", **row)
            elif not domain_vouches(member.org, member.user.email):
                self._add("sso_members_unverified_outside_domain", **row)

    def _add_account(self, name, user, **row):
        for listed in (name, *(() if user.is_active else (f"{name}_inactive",))):
            self._add(listed, user_id=str(user.pk), **row)

    def _guests(self):
        from django.contrib.auth import get_user_model
        from django.db.models import Q
        from stapel_auth.accounts import VERIFIED_FLAGS, is_erased

        rows = get_user_model().objects.filter(
            ~Q(email__isnull=True) & ~Q(email="") | ~Q(phone__isnull=True) & ~Q(phone=""),
            is_anonymous=True,
        ).order_by("pk")
        for user in rows.iterator(chunk_size=CHUNK):
            if is_erased(user):
                continue
            self._add_account("guests_holding_contact", user, contacts={
                kind: "verified" if getattr(user, flag) else "unverified"
                for kind, flag in VERIFIED_FLAGS.items() if getattr(user, kind)
            })

    def _inactive(self):
        from django.contrib.auth import get_user_model

        from stapel_auth.accounts import VERIFIED_FLAGS, is_erased, yields_to_proof

        rows = get_user_model().objects.filter(is_active=False).order_by("pk")
        for user in rows.iterator(chunk_size=CHUNK):
            if is_erased(user):
                self._add("erased_accounts", user_id=str(user.pk))
                continue
            for kind in VERIFIED_FLAGS:
                if getattr(user, kind) and not yields_to_proof(user, kind):
                    self._add(f"refused_{kind}_inactive", user_id=str(user.pk))

    def _ledger(self):
        from django.db.models import F

        from stapel_auth.models import UserMerge

        for row in UserMerge.objects.filter(merged_id=F("survivor_id")).order_by("merged_at", "pk"):
            self._add(
                "self_merged_ledger_rows", user_id=str(row.merged_id),
                merged_at=row.merged_at.isoformat(), source=row.source,
            )

    def _accounts(self):
        from django.contrib.auth import get_user_model
        from django.db.models import Q

        from stapel_auth.accounts import (
            VERIFIED_FLAGS,
            _entered_only_by_sso,
            _is_privileged,
            accepts_proof,
            is_erased,
            is_username_of,
            yields_to_proof,
        )

        unverified = {
            kind: ~Q(**{f"{kind}__isnull": True}) & ~Q(**{kind: ""}) & Q(**{flag: False})
            for kind, flag in VERIFIED_FLAGS.items()
        }
        holders = {kind: self._holders(kind, unverified[kind]) for kind in VERIFIED_FLAGS}
        rows = get_user_model().objects.filter(unverified["phone"] | unverified["email"]).order_by("pk")
        for user in rows.iterator(chunk_size=CHUNK):
            row = {"user_id": str(user.pk)}
            if is_erased(user):
                continue
            kinds = [
                kind for kind, flag in VERIFIED_FLAGS.items()
                if getattr(user, kind) and not getattr(user, flag)
            ]
            usable = bool(user.password) and user.has_usable_password()
            named = {kind for kind in kinds if is_username_of(user, getattr(user, kind))}
            lost = set()
            for kind in kinds:
                proved, total = holders[kind][self._key(kind, getattr(user, kind))]
                if proved:
                    self._add(f"unverified_{kind}_held_by_verified", **row)
                elif total > 1:
                    self._add(f"unverified_{kind}_held_by_unverified", **row)
                if not user.is_active and not yields_to_proof(user, kind):
                    continue
                if not accepts_proof(user, kind):
                    lost.add(kind)
                    self._add_account(f"would_lose_{kind}", user)
                elif not _entered_only_by_sso(user, kind):
                    self._add_account(f"would_be_handed_over_{kind}", user)
                    if kind == "email":
                        why = "password_only" if usable else "no_other_way_in"
                        self._add(f"would_be_handed_over_email_{why}", **row)
            if (
                user.is_active and usable and "email" in kinds
                and not holders["email"][self._key("email", user.email)][0]
                and self._changes_hands_by_email(user)
            ):
                self._add("would_lose_credentials_at_first_proof", **row)
            if _is_privileged(user):
                self._add("privileged_with_unverified_contact", **row)
            if user.auth_type == "login" and "email" in kinds:
                self._add("issued_logins_with_unverified_email", **row)
            if usable and ("email" in lost or lost & named):
                self._add("sign_in_names_to_release", **row)
            if named:
                self._add("usernames_equal_to_unverified_contact", **row)

    @staticmethod
    def _changes_hands_by_email(user):
        """By any proof, or by the SSO of an organisation it is a member of."""
        from stapel_auth.accounts import accepts_proof, domain_vouches
        from stapel_auth.models import OrgMembership

        if accepts_proof(user, "email"):
            return True
        members = OrgMembership.objects.filter(user=user, sso_subject_id="").select_related("org")
        return any(
            domain_vouches(member.org, user.email) and accepts_proof(user, "email", vouched_by=member.org)
            for member in members
        )

    @staticmethod
    def _key(kind, value):
        from stapel_auth.accounts import fold_address

        return fold_address(value) if kind == "email" else value

    def _holders(self, kind, unverified):
        """contact -> [accounts that proved it, accounts that have it], for the
        contacts somebody has unverified: two passes over the table instead of
        a lookup per account."""
        from django.contrib.auth import get_user_model

        from stapel_auth.accounts import VERIFIED_FLAGS

        users = get_user_model().objects.order_by("pk")
        found = {
            self._key(kind, value): [0, 0]
            for value in users.filter(unverified).values_list(kind, flat=True).iterator(chunk_size=CHUNK)
        }
        rows = users.exclude(**{f"{kind}__isnull": True}).exclude(**{kind: ""})
        for value, proved in rows.values_list(kind, VERIFIED_FLAGS[kind]).iterator(chunk_size=CHUNK):
            held = found.get(self._key(kind, value))
            if held is not None:
                held[0] += bool(proved)
                held[1] += 1
        return found

    @staticmethod
    def _request(request):
        user, kind = request.user, request.change_type
        current = (getattr(user, kind) or "").lower()
        return {
            "request_id": str(request.pk),
            "user_id": str(request.user_id),
            "change_type": kind,
            "created_at": request.created_at.isoformat(),
            "scheduled_at": request.scheduled_at.isoformat(),
            "completed_at": request.completed_at.isoformat() if request.completed_at else None,
            "still_held": current == request.new_value.lower(),
            "still_verified": bool(getattr(user, f"is_{kind}_verified")),
        }
