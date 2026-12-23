"""Repair ``is_active``, and on request the guest flag, on the user copies other
services hold.

``JWT_CREATE_USERS_FROM_TOKEN`` must be set in the settings, so that the
command knows which side it is on.

On the issuer (``False``, with ``stapel_auth`` installed)::

    manage.py reconcile_user_activation --export users-status.csv [--guest-flag]
    manage.py reconcile_user_activation --end-inactive-sessions [--apply]
    manage.py reconcile_user_activation --restore-registered [--apply]

In every service that holds copies (``True``, with ``stapel_auth.projection``
and without ``stapel_auth``)::

    manage.py reconcile_user_activation --status users-status.csv [--guest-flag [--confirm-guests]] [--ids] [--apply [--allow-stale] [--confirm-bulk]]
    manage.py reconcile_user_activation --inspect-events parked.jsonl [--status users-status.csv]

Nothing is written to a database without ``--apply``. ``-`` means stdout for
``--export`` and stdin for the other files. An applied run prints and logs one
audit line: who, when, counts. ``--apply`` refuses a status file that is too old
or undated, and a run that would deactivate or erase a large share of the
copies, until told otherwise; the dry run says so in advance.
"""
import getpass
import logging
import os
import sys
from contextlib import contextmanager

from django.apps import apps
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

logger = logging.getLogger("stapel_auth.projection.reconcile")


@contextmanager
def _opened(path: str, mode: str, std):
    if path == "-":
        yield std
        return
    # An error while reading or writing arrives here too, through the yield.
    try:
        with open(path, mode, encoding="utf-8") as stream:
            yield stream
    except OSError as exc:
        raise CommandError(f"cannot use {path}: {exc.strerror or exc}") from None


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
            "--restore-registered", action="store_true",
            help="Issuer: count the accounts marked as guests that registered (a sign-up record, a "
                 "verified contact or an OAuth identity); with --apply clear the mark.",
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
        parser.add_argument(
            "--guest-flag", action="store_true",
            help="With --export: add is_anonymous,auth_type to the file (services before 0.58.0 refuse it). "
                 "With --status: compare them too.",
        )
        parser.add_argument(
            "--confirm-guests", action="store_true",
            help="With --status --guest-flag --apply: also turn copies of registered accounts into guests.",
        )
        parser.add_argument(
            "--ids", action="store_true",
            help="With --status, dry run: also list the id of every copy that differs. No e-mail, no name.",
        )
        parser.add_argument("--apply", action="store_true", help="Write the changes. Without it: a dry run.")
        parser.add_argument(
            "--allow-stale", action="store_true",
            help="With --status --apply: take a file older than 24 hours, or one that does not say when it was exported.",
        )
        parser.add_argument(
            "--confirm-bulk", action="store_true",
            help="With --status --apply: go ahead although more than 10%% of the copies would be deactivated or erased.",
        )
        parser.add_argument("--actor", default="", help="Who runs this, for the audit line (default: the OS user).")

    def handle(self, *args, **options):
        from stapel_auth.projection import copies, reconcile

        if not hasattr(settings, "JWT_CREATE_USERS_FROM_TOKEN"):
            raise CommandError(
                "Set JWT_CREATE_USERS_FROM_TOKEN in the settings first: False on the issuer, True where "
                "the users are copies. This command does not guess which side it is on."
            )
        holds_copies = copies.holds_copies()
        on_issuer = bool(options["export"] or options["end_inactive_sessions"] or options["restore_registered"])
        if not on_issuer and not (options["status"] or options["inspect_events"]):
            raise CommandError("Say what to do: --export, --end-inactive-sessions, --restore-registered, --status or --inspect-events.")
        if on_issuer and options["status"]:
            raise CommandError("--status is for the services that hold copies.")
        if options["apply"] and (options["export"] or options["inspect_events"]):
            raise CommandError("--apply goes with --status alone, --end-inactive-sessions or --restore-registered.")
        if options["guest_flag"] and not (options["export"] or options["status"] and not options["inspect_events"]):
            raise CommandError("--guest-flag goes with --export or --status.")
        if options["ids"] and (not options["status"] or options["inspect_events"] or options["apply"]):
            raise CommandError("--ids goes with a dry run of --status.")
        if options["confirm_guests"] and not (options["guest_flag"] and options["status"]):
            raise CommandError("--confirm-guests goes with --status --guest-flag.")
        if on_issuer and holds_copies:
            raise CommandError(
                "This service holds copies (JWT_CREATE_USERS_FROM_TOKEN is on). Run this on the issuer."
            )
        if not on_issuer and not holds_copies:
            raise CommandError(
                "This service owns its user table (JWT_CREATE_USERS_FROM_TOKEN is off): there are no copies to repair."
            )
        if on_issuer != apps.is_installed("stapel_auth"):
            raise CommandError(
                "stapel_auth is not installed here: this is not the issuer." if on_issuer else
                "stapel_auth is installed here, so this is the issuer: its users are the originals, not copies."
            )
        try:
            if options["export"]:
                self._export(reconcile, options)
            elif options["end_inactive_sessions"]:
                self._end_sessions(options)
            elif options["restore_registered"]:
                self._restore_registered(options)
            else:
                self._copies(reconcile, options)
        except reconcile.StatusFileError as exc:
            raise CommandError(f"{exc}. Nothing was changed.") from None
        except UnicodeDecodeError:
            raise CommandError("The file is not UTF-8 text. Nothing was changed.") from None

    # ── the modes ──

    def _export(self, reconcile, options):
        with _opened(options["export"], "w", self.stdout) as stream:
            count, contradictory = reconcile.export_status(stream, guest_flag=options["guest_flag"])
        # stderr: stdout may be the file.
        self.stderr.write(f"exported {count} account(s)")
        if contradictory:
            self.stderr.write(f"{contradictory} of them look erased but are active: written as active, look at them")

    def _end_sessions(self, options):
        from stapel_auth.activation import settle_deactivated

        done = settle_deactivated(dry_run=not options["apply"])
        self._report("inactive accounts with live sessions", done, options)

    def _restore_registered(self, options):
        from stapel_auth.guest_flag import restore_registered

        self._report("accounts marked as guests", restore_registered(apply=options["apply"]), options)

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
        listed = [] if options["ids"] else None
        planned = reconcile.reconcile(statuses, listed=listed)
        if options["guest_flag"]:
            guests = reconcile.reconcile_guest_flag(statuses, listed=listed)
        unlisted = reconcile.copies_not_listed(statuses)
        refused = reconcile.refusals(
            exported_at, planned, allow_stale=options["allow_stale"], confirm_bulk=options["confirm_bulk"],
        )
        if options["apply"] and refused:
            self._counts("user copies", planned, unlisted=unlisted)
            raise CommandError("; ".join(refused) + ". Nothing was changed.")
        counts = reconcile.reconcile(statuses, apply=True) if options["apply"] else planned
        self._report("user copies", counts, options, unlisted=unlisted)
        if options["guest_flag"]:
            if options["apply"]:
                guests = reconcile.reconcile_guest_flag(
                    statuses, apply=True, confirm_guests=options["confirm_guests"]
                )
            self._report("guest flag of the copies", guests, options)
            if guests["to_guest"] and not options["confirm_guests"]:
                self.stdout.write(
                    f"{guests['to_guest']} registered here and a guest at the issuer: left alone. Look at the "
                    "issuer first (--restore-registered); --confirm-guests if the file is right"
                )
        for outcome, pk in listed or ():
            self.stdout.write(f"{outcome} {pk}")
        for reason in refused:
            self.stdout.write(f"--apply would be refused: {reason}")

    # ── output ──

    def _counts(self, what, counts, **notes):
        self.stdout.write(f"{what}:")
        for name, count in {**counts, **notes}.items():
            self.stdout.write(f"  {name:<16}: {count}")

    def _report(self, what, counts, options, **notes):
        self._counts(what, counts, **notes)
        if not options["apply"]:
            self.stdout.write("DRY RUN: nothing was changed. Run again with --apply to write.")
            return
        audit = "reconcile_user_activation applied: actor={} at={} {}".format(
            options["actor"] or _operator(),
            timezone.now().isoformat(timespec="seconds"),
            " ".join(f"{name}={count}" for name, count in counts.items()),
        )
        for flag in ("allow_stale", "confirm_bulk", "confirm_guests"):
            audit += f" {flag}=yes" if options[flag] else ""
        # WARNING: a bulk status write must survive a default log level.
        logger.warning(audit)
        self.stdout.write(audit)
