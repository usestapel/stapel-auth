"""List the pending delayed (14-day) changes, and cancel the ones you select.

A delayed change is a phone, an e-mail or the removal of an authenticator app
(``totp``) that the account asked for and that ``execute_pending_changes``
applies on its date. Run this before the beat entries are started on a host that
had none, and whenever a schedule stood still::

    python manage.py auth_pending_changes                      # list, exit 3 if any is stale
    python manage.py auth_pending_changes --kind totp --stale
    python manage.py auth_pending_changes --stale --apply      # cancel what this lists

* **stale**: its date has passed and it is still pending;
* **lapses**: past its date by more than ``DELAYED_CHANGE_MAX_OVERDUE_DAYS``. The
  next run of any of the three beat tasks closes it and tells the account;
* **warned**: its last notice (day 13) went out. One without it is not applied:
  it is warned about first and applied a day later at the earliest.

``--apply`` cancels exactly what the same filters list and needs at least one of
them. A cancelled request ends silently: the account is not told, and can ask
again. Prints ids, dates and counts, never a phone or an e-mail.

Exit codes: 0, nothing stale among the selected (or ``--apply`` done); 3, stale
requests exist (dry run only); 4, ``migrate`` has not run; 1, wrong arguments.
"""
import json
import sys
from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError

EXIT_STALE = 3


class Command(BaseCommand):
    help = (
        "List pending delayed phone/e-mail changes and authenticator removals; with --apply, "
        "cancel the selected ones. Ids and counts only. Exit code 3: stale requests exist (dry run)."
    )

    def add_arguments(self, parser):
        from stapel_auth.models import AuthenticatorChangeType

        parser.add_argument("--kind", action="append", choices=AuthenticatorChangeType.values,
                            help="Only this kind; repeat for several")
        parser.add_argument("--older-than", type=int, metavar="DAYS",
                            help="Only requests created more than DAYS days ago")
        parser.add_argument("--user", metavar="ID", help="Only requests of this account id")
        parser.add_argument("--stale", action="store_true",
                            help="Only requests whose date has passed")
        parser.add_argument("--apply", action="store_true",
                            help="Cancel the selected requests (needs a filter)")
        parser.add_argument("--json", action="store_true", help="Machine output")

    def handle(self, *args, **options):
        from stapel_auth.management.unmigrated import require_migrated

        if options["older_than"] is not None and options["older_than"] < 0:
            raise CommandError("--older-than takes a number of days, 0 or more.")
        filtered = options["kind"] or options["user"] or options["stale"] or options["older_than"] is not None
        if options["apply"] and not filtered:
            raise CommandError("--apply needs --kind, --older-than, --user or --stale.")
        require_migrated("auth_pending_changes")

        rows = self._select(options)
        listed = [self._describe(row) for row in rows]
        counts = {
            "pending": len(listed),
            **{name: sum(entry[name] for entry in listed) for name in ("stale", "lapses", "warned")},
        }
        if options["apply"]:
            for row, entry in zip(rows, listed):
                entry["cancelled"] = self._cancel(row)
            counts["cancelled"] = sum(entry["cancelled"] for entry in listed)

        if options["json"]:
            self.stdout.write(json.dumps({"counts": counts, "requests": listed}, indent=2))
        else:
            self._print(listed, counts, options["apply"])
        if counts["stale"] and not options["apply"]:
            self.stdout.flush()
            sys.exit(EXIT_STALE)

    def _select(self, options):
        from django.core.exceptions import ValidationError
        from django.utils import timezone

        from stapel_auth.models import AuthenticatorChangeRequest, AuthenticatorChangeStatus

        self.now = timezone.now()
        rows = AuthenticatorChangeRequest.objects.filter(
            status=AuthenticatorChangeStatus.PENDING, scheduled_at__isnull=False,
        )
        if options["kind"]:
            rows = rows.filter(change_type__in=options["kind"])
        if options["older_than"] is not None:
            rows = rows.filter(created_at__lt=self.now - timedelta(days=options["older_than"]))
        if options["stale"]:
            rows = rows.filter(scheduled_at__lte=self.now)
        if options["user"]:
            try:
                rows = rows.filter(user_id=options["user"])
            except (ValidationError, ValueError) as exc:
                raise CommandError("--user takes an account id.") from exc
        return list(rows.select_related("user").order_by("scheduled_at", "pk"))

    def _describe(self, row):
        from stapel_auth.tasks import overdue_cutoff

        return {
            "request_id": str(row.pk),
            "user_id": str(row.user_id),
            "kind": row.change_type,
            "created_at": row.created_at.isoformat(),
            "scheduled_at": row.scheduled_at.isoformat(),
            "stale": row.scheduled_at <= self.now,
            "lapses": row.scheduled_at < overdue_cutoff(self.now),
            "warned": row.notification_day_13_sent,
        }

    @staticmethod
    def _cancel(row) -> bool:
        from stapel_auth.otp.services import AuthenticatorChangeService

        # False: it was applied, cancelled or closed since it was read.
        return "success" in AuthenticatorChangeService().cancel_pending(row.user, row.change_type, row.pk)

    def _print(self, listed, counts, applied):
        for entry in listed:
            marks = [name for name in ("stale", "lapses", "warned", "cancelled") if entry.get(name)]
            self.stdout.write(
                f"{entry['request_id']} user={entry['user_id']} kind={entry['kind']} "
                f"created={entry['created_at']} scheduled={entry['scheduled_at']} {','.join(marks) or '-'}"
            )
        self.stdout.write(" ".join(f"{name}={count}" for name, count in counts.items()))
        if not applied:
            self.stdout.write("Dry run: nothing was changed. --apply cancels the selected requests.")
