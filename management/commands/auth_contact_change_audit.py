"""List phone/e-mail changes whose new value was never proved. Read-only.

Before a delayed change asked for a code sent to the new value, a request held
a value nobody had confirmed. Two groups are left behind by those releases:

* ``pending_unproven`` - still waiting; they are rejected, not applied, by the
  next run of ``tasks.execute_pending_changes``;
* ``completed_unproven`` - applied back then: the account shows a verified
  value that was not confirmed. Nothing reverts them; an operator decides.

Prints counts. ``--json`` adds the ids of the requests and accounts and whether
the account still holds the value. The values themselves are never printed.
"""
import json

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Count delayed phone/e-mail changes whose new value was never proved (no writes)."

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
        if not options["json"]:
            for name, group in groups.items():
                self.stdout.write(f"{name}: {group.count()}")
            return
        report = {
            name: {"count": group.count(), "requests": [self._row(r) for r in group.iterator()]}
            for name, group in groups.items()
        }
        self.stdout.write(json.dumps(report, indent=2))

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
