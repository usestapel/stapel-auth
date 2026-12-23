"""Repair ``is_active`` on the user copies other services hold.

On the issuer (``JWT_CREATE_USERS_FROM_TOKEN`` off)::

    manage.py reconcile_user_activation --export users-status.csv
    manage.py reconcile_user_activation --end-inactive-sessions [--apply]

In every service that installs ``stapel_auth.projection``::

    manage.py reconcile_user_activation --status users-status.csv [--apply]
    manage.py reconcile_user_activation --inspect-events parked.jsonl [--status users-status.csv]

Nothing is written to a database without ``--apply``. ``-`` means stdout for
``--export`` and stdin for the other files. An applied run prints and logs one
audit line: who, when, counts.
"""
import getpass
import logging
import os
import sys
from contextlib import contextmanager

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

logger = logging.getLogger("stapel_auth.projection.reconcile")


@contextmanager
def _opened(path: str, mode: str, std):
    if path == "-":
        yield std
        return
    try:
        stream = open(path, mode, encoding="utf-8")
    except OSError as exc:
        raise CommandError(f"cannot open {path}: {exc.strerror}") from None
    with stream:
        yield stream


def _operator() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError, ImportError):
        # A container uid without a passwd entry.
        return f"uid:{os.getuid()}"


class Command(BaseCommand):
    help = "Bring is_active of the local user copies in line with the issuer (dry run unless --apply)."

    def add_arguments(self, parser):
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument(
            "--export", metavar="FILE",
            help="Issuer: write id,is_active,erased of every account to FILE.",
        )
        mode.add_argument(
            "--end-inactive-sessions", action="store_true",
            help="Issuer: revoke the live sessions of accounts that are inactive.",
        )
        mode.add_argument(
            "--inspect-events", metavar="FILE",
            help="Copy: count parked user events (a JSON array, or one JSON event per line) by "
                 "what to do with them. Never writes.",
        )
        parser.add_argument(
            "--status", metavar="FILE",
            help="Copy: the file --export wrote. Alone: compare the copies with it.",
        )
        parser.add_argument("--apply", action="store_true", help="Write the changes. Without it: a dry run.")
        parser.add_argument("--actor", default="", help="Who runs this, for the audit line (default: the OS user).")

    def handle(self, *args, **options):
        from stapel_auth.projection import reconcile

        holds_copies = bool(getattr(settings, "JWT_CREATE_USERS_FROM_TOKEN", True))
        on_issuer = bool(options["export"] or options["end_inactive_sessions"])
        if not on_issuer and not (options["status"] or options["inspect_events"]):
            raise CommandError("Say what to do: --export, --end-inactive-sessions, --status or --inspect-events.")
        if on_issuer and options["status"]:
            raise CommandError("--status is for the services that hold copies.")
        if options["apply"] and (options["export"] or options["inspect_events"]):
            raise CommandError("--apply goes with --status alone or --end-inactive-sessions.")
        if on_issuer and holds_copies:
            raise CommandError(
                "This service holds copies (JWT_CREATE_USERS_FROM_TOKEN is on). Run this on the issuer."
            )
        if not on_issuer and not holds_copies:
            raise CommandError(
                "This service owns its user table (JWT_CREATE_USERS_FROM_TOKEN is off): there are no copies to repair."
            )
        try:
            if options["export"]:
                self._export(reconcile, options)
            elif options["end_inactive_sessions"]:
                self._end_sessions(options)
            else:
                self._copies(reconcile, options)
        except reconcile.StatusFileError as exc:
            raise CommandError(f"{exc}. Nothing was changed.") from None

    # ── the modes ──

    def _export(self, reconcile, options):
        with _opened(options["export"], "w", self.stdout) as stream:
            count = reconcile.export_status(stream)
        # stderr: stdout may be the file.
        self.stderr.write(f"exported {count} account(s)")

    def _end_sessions(self, options):
        from django.apps import apps

        if not apps.is_installed("stapel_auth"):
            raise CommandError("stapel_auth is not installed here: this service has no sessions.")
        from stapel_auth.activation import settle_deactivated

        done = settle_deactivated(dry_run=not options["apply"])
        self._report("inactive accounts with live sessions", done, options)

    def _copies(self, reconcile, options):
        statuses, exported_at = None, ""
        if options["status"]:
            with _opened(options["status"], "r", sys.stdin) as stream:
                statuses, exported_at = reconcile.read_status(stream)
            self.stdout.write(f"status file: {len(statuses)} account(s), exported_at={exported_at or 'not stated'}")
        if options["inspect_events"]:
            with _opened(options["inspect_events"], "r", sys.stdin) as stream:
                events = reconcile.read_events(stream)
            counts = reconcile.inspect_events(events, statuses)
            self.stdout.write(f"parked events: {len(events)}")
            for kind, advice in reconcile.EVENT_KINDS.items():
                self.stdout.write(f"  {kind:<20}: {counts[kind]:<6} {advice}")
            self.stdout.write("Nothing was changed, and no event was moved.")
            return
        counts = reconcile.reconcile(statuses, apply=options["apply"])
        self._report("user copies", counts, options, unlisted=reconcile.copies_not_listed(statuses))

    # ── output ──

    def _report(self, what, counts, options, **notes):
        self.stdout.write(f"{what}:")
        for name, count in {**counts, **notes}.items():
            self.stdout.write(f"  {name:<10}: {count}")
        if not options["apply"]:
            self.stdout.write("DRY RUN: nothing was changed. Run again with --apply to write.")
            return
        audit = "reconcile_user_activation applied: actor={} at={} {}".format(
            options["actor"] or _operator(),
            timezone.now().isoformat(timespec="seconds"),
            " ".join(f"{name}={count}" for name, count in counts.items()),
        )
        # WARNING: a bulk status write must survive a default log level.
        logger.warning(audit)
        self.stdout.write(audit)
