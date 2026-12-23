"""List contacts whose proof is missing. Read-only.

Before a delayed change asked for a code sent to the new value, a request held
a value nobody had confirmed. Two groups are left behind by those releases:

* ``pending_unproven`` - still waiting; they are rejected, not applied, by the
  next run of ``tasks.execute_pending_changes``;
* ``completed_unproven`` - applied back then: the account shows a verified
  value that was not confirmed. Nothing reverts them; an operator decides.

And what the SSO domain rule will change once it is strict for organisations
without a domain (a later minor):

* ``organizations_without_domain`` - set their domain before that release;
* ``sso_members_unverified_outside_domain`` - members with an SSO identity
  whose e-mail is unverified and not in their organisation's domain.

Prints counts. ``--json`` adds the ids of the requests, accounts and
organisations and whether the account still holds the value. The values
themselves are never printed.
"""
import json

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Count unproven delayed phone/e-mail changes and SSO e-mails outside a domain (no writes)."

    def add_arguments(self, parser):
        parser.add_argument("--json", action="store_true", help="Machine output with request and account ids")

    def handle(self, *args, **options):
        from stapel_auth.models import AuthenticatorChangeRequest, AuthenticatorChangeStatus

        rows = (
            AuthenticatorChangeRequest.objects.filter(
                change_type__in=("phone", "email"),
                scheduled_at__isnull=False,
                new_value_proved_at__isnull=True,
            )
            .select_related("user")
            .order_by("created_at", "pk")
        )
        groups = {
            "pending_unproven": rows.filter(status=AuthenticatorChangeStatus.PENDING),
            "completed_unproven": rows.filter(status=AuthenticatorChangeStatus.COMPLETED),
        }
        sso = {
            "organizations_without_domain": self._organizations(),
            "sso_members_unverified_outside_domain": self._sso_members(),
        }
        if not options["json"]:
            for name, group in groups.items():
                self.stdout.write(f"{name}: {group.count()}")
            for name, ids in sso.items():
                self.stdout.write(f"{name}: {len(ids)}")
            return
        report = {
            name: {"count": group.count(), "requests": [self._row(r) for r in group.iterator()]}
            for name, group in groups.items()
        }
        report["organizations_without_domain"] = {
            "count": len(sso["organizations_without_domain"]),
            "organizations": sso["organizations_without_domain"],
        }
        report["sso_members_unverified_outside_domain"] = {
            "count": len(sso["sso_members_unverified_outside_domain"]),
            "members": sso["sso_members_unverified_outside_domain"],
        }
        self.stdout.write(json.dumps(report, indent=2))

    @staticmethod
    def _organizations():
        from stapel_auth.models import Organization

        return [
            {"organization_id": str(pk)}
            for pk, domain in Organization.objects.order_by("pk").values_list("pk", "domain")
            if not (domain or "").strip()
        ]

    @staticmethod
    def _sso_members():
        from stapel_auth.accounts import domain_vouches
        from stapel_auth.models import OrgMembership

        members = (
            OrgMembership.objects.filter(user__is_email_verified=False)
            .exclude(sso_subject_id="")
            .exclude(user__email__isnull=True)
            .exclude(user__email="")
            .select_related("user", "org")
            .order_by("pk")
        )
        return [
            {"user_id": str(m.user_id), "organization_id": str(m.org_id)}
            for m in members.iterator()
            if not domain_vouches(m.org, m.user.email)
        ]

    @staticmethod
    def _row(request):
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
