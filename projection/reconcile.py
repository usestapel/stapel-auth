"""Bring the copies in this service in line with the issuer's list of accounts.

The library half of ``manage.py reconcile_user_activation``. The issuer writes
a status file (:func:`export_status`); each service that holds copies compares
its rows with it (:func:`reconcile`) and can sort the ``user.*`` events it has
parked (:func:`inspect_events`). Files only: nothing here calls another
service or a broker.

The status file is CSV: a ``# exported_at=...`` line, the header
``id,is_active,erased`` (``erased`` optional), then one account per line. With
``guest_flag`` the header goes on with ``is_anonymous,auth_type``; a release
before 0.58.0 refuses such a file. It holds ids and flags, no contact and no
name.
"""
import csv
import json
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import connections, router, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from . import copies

BATCH = 500

#: The oldest status file ``--apply`` takes.
MAX_AGE = timedelta(hours=24)
#: How far ahead of this host's clock the file may be dated.
CLOCK_SKEW = timedelta(minutes=5)
#: The largest share of the copies one run deactivates or erases unconfirmed.
BULK_SHARE = 0.10

HEADER = ["id", "is_active", "erased"]
GUEST_COLUMNS = ["is_anonymous", "auth_type"]

_TRUE = {"true", "t", "1"}
_FALSE = {"false", "f", "0"}


class StatusFileError(ValueError):
    """The status file cannot be used; nothing was changed."""


# ── the issuer's side ───────────────────────────────────────────────────────


def export_status(stream, *, guest_flag: bool = False) -> tuple[int, int]:
    """Write every account's id and status to *stream*. Returns how many, and
    how many of them have the shape of an erased account but are active: those
    are written as active, not erased, and somebody should look at them.
    *guest_flag* adds what :func:`reconcile_guest_flag` compares."""
    User = get_user_model()
    stream.write(f"# exported_at={timezone.now().isoformat()}\n")
    out = csv.writer(stream, lineterminator="\n")
    out.writerow(HEADER + (GUEST_COLUMNS if guest_flag else []))
    count = contradictory = 0
    rows = User._default_manager.order_by("pk").only(
        "pk", "username", "email", "is_active", *(GUEST_COLUMNS if guest_flag else [])
    )
    for row in rows.iterator(chunk_size=BATCH):
        erased = copies.is_erased_payload({"username": row.username, "email": row.email})
        if erased and row.is_active:
            contradictory += 1
            erased = False
        cells = [row.pk, str(bool(row.is_active)).lower(), str(erased).lower()]
        if guest_flag:
            cells += [str(bool(row.is_anonymous)).lower(), row.auth_type]
        out.writerow(cells)
        count += 1
    return count, contradictory


# ── the status file ─────────────────────────────────────────────────────────


def _flag(raw, line: int, name: str) -> bool:
    value = str(raw or "").strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise StatusFileError(f"line {line}: {name} is {raw!r}, expected true or false")


def read_status(stream) -> tuple[dict, str]:
    """``({id: (is_active, erased)}, exported_at)`` from a status file, with
    ``is_anonymous, auth_type`` after them when the file has them. The whole file is read before anything is compared; one bad line refuses it."""
    to_python = get_user_model()._meta.pk.to_python
    exported_at, header, statuses = "", None, {}
    for number, line in enumerate(stream, start=1):
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        if line.startswith("#"):
            key, _, value = line.lstrip("# ").partition("=")
            if key == "exported_at":
                exported_at = value
            continue
        try:
            cells = [cell.strip() for cell in next(csv.reader([line]))]
        except csv.Error as exc:
            raise StatusFileError(f"line {number}: {exc}") from None
        if header is None:
            header = cells
            if header not in (HEADER[:2], HEADER, HEADER + GUEST_COLUMNS):
                raise StatusFileError(
                    f"line {number}: the header must be id,is_active or id,is_active,erased "
                    "or id,is_active,erased,is_anonymous,auth_type"
                )
            continue
        if len(cells) != len(header):
            raise StatusFileError(f"line {number}: {len(cells)} value(s), expected {len(header)}")
        try:
            pk = to_python(cells[0])
        except (ValueError, ValidationError):
            pk = None
        if pk in (None, ""):
            raise StatusFileError(f"line {number}: {cells[0]!r} is not a user id")
        status = (
            _flag(cells[1], number, "is_active"),
            _flag(cells[2], number, "erased") if len(cells) > 2 else False,
        )
        if status == (True, True):
            raise StatusFileError(f"line {number}: {pk} is listed as active and erased")
        if len(cells) > 3:
            if not cells[4]:
                raise StatusFileError(f"line {number}: auth_type is empty")
            status += (_flag(cells[3], number, "is_anonymous"), cells[4])
        if statuses.setdefault(pk, status) != status:
            raise StatusFileError(f"line {number}: {pk} is listed twice with different values")
    if not statuses:
        raise StatusFileError("the file lists no account")
    return statuses, exported_at


# ── the copies ──────────────────────────────────────────────────────────────

#: What :func:`reconcile` counts, in the order the command prints it.
OUTCOMES = ("activate", "deactivate", "erase", "unchanged", "held", "absent")


def _outcome(copy, active: bool, erased: bool) -> str:
    if erased:
        return "unchanged" if copies.erased_clean(copy) else "erase"
    if copies.is_erased(copy):
        # An erased copy is never switched on.
        return "deactivate" if copy.is_active and not active else "unchanged"
    if bool(copy.is_active) == active:
        return "unchanged"
    if not active:
        return "deactivate"
    # The file is a snapshot: the account may have ended since it was written.
    return "held" if copies.ended_at_issuer(copy.pk) else "activate"


def reconcile(statuses: dict, *, apply: bool = False, listed: list | None = None) -> dict:
    """Compare the copies with *statuses* and return the count per outcome.

    ``held``: the file says active, the issuer's revocation store says ended;
    left alone. ``absent``: no copy here; none is made. With *apply* the
    copies are changed, a batch per transaction, each row locked and decided
    again under the lock. Safe to repeat. *listed* collects ``(outcome, id)`` of
    every copy that differs.
    """
    User = get_user_model()
    using = router.db_for_write(User)
    counts = dict.fromkeys(OUTCOMES, 0)
    ids = list(statuses)
    for start in range(0, len(ids), BATCH):
        batch = ids[start:start + BATCH]
        with transaction.atomic(using=using):
            rows = User._default_manager.using(using).filter(pk__in=batch).order_by("pk")
            if apply:
                rows = rows.select_for_update(
                    no_key=connections[using].features.has_select_for_no_key_update
                )
            found = 0
            for copy in rows:
                found += 1
                active, erased = statuses[copy.pk][:2]
                outcome = _outcome(copy, active, erased)
                counts[outcome] += 1
                if listed is not None and outcome != "unchanged":
                    listed.append((outcome, copy.pk))
                if not apply:
                    continue
                if outcome == "erase":
                    copies.erase(copy)
                elif outcome in ("activate", "deactivate"):
                    copies.set_active(copy, outcome == "activate")
            counts["absent"] += len(batch) - found
    return counts


#: What :func:`reconcile_guest_flag` counts, in the order the command prints it.
GUEST_OUTCOMES = ("to_registered", "to_guest", "auth_type", "unchanged", "skipped", "absent")


def _guest_outcome(copy, status) -> str:
    active, erased, is_anonymous, auth_type = status
    if erased or not active or not copy.is_active or copies.is_erased(copy):
        return "skipped"
    if bool(copy.is_anonymous) != is_anonymous:
        return "to_guest" if is_anonymous else "to_registered"
    return "unchanged" if copy.auth_type == auth_type else "auth_type"


def reconcile_guest_flag(
    statuses: dict, *, apply: bool = False, confirm_guests: bool = False, listed: list | None = None
) -> dict:
    """Compare ``is_anonymous`` and ``auth_type`` of the copies with *statuses*
    and return the count per outcome.

    ``to_registered``: the account is registered, the copy says guest.
    ``to_guest``: the other way round; written only with *confirm_guests*,
    because a guest can be merged away and a registered account cannot, and the
    issuer's own row may be the wrong one. ``auth_type``: only that differs.
    ``skipped``: erased or inactive, here or in the file. Locks and repeats as
    :func:`reconcile` does.
    """
    if any(len(status) != 4 for status in statuses.values()):
        raise StatusFileError("the file has no is_anonymous,auth_type: export it with --guest-flag")
    User = get_user_model()
    using = router.db_for_write(User)
    counts = dict.fromkeys(GUEST_OUTCOMES, 0)
    ids = list(statuses)
    for start in range(0, len(ids), BATCH):
        batch = ids[start:start + BATCH]
        with transaction.atomic(using=using):
            rows = User._default_manager.using(using).filter(pk__in=batch).order_by("pk")
            if apply:
                rows = rows.select_for_update(
                    no_key=connections[using].features.has_select_for_no_key_update
                )
            found = 0
            for copy in rows:
                found += 1
                outcome = _guest_outcome(copy, statuses[copy.pk])
                counts[outcome] += 1
                if listed is not None and outcome not in ("unchanged", "skipped"):
                    listed.append((outcome, copy.pk))
                if apply and (
                    outcome in ("to_registered", "auth_type") or outcome == "to_guest" and confirm_guests
                ):
                    copies.set_guest_flag(copy, *statuses[copy.pk][2:])
            counts["absent"] += len(batch) - found
    return counts


def refusals(exported_at: str, counts: dict, *, allow_stale=False, confirm_bulk=False) -> list[str]:
    """Why an applied run must not go ahead: *counts* is what a dry run of the
    same file returned. What ``erase`` does cannot be undone."""
    found = []
    if not allow_stale:
        try:
            written = parse_datetime(exported_at)
        except ValueError:
            written = None
        now = timezone.now()
        if written is None or timezone.is_naive(written):
            found.append("the file does not say when it was exported (exported_at with a time zone); --allow-stale overrides")
        elif written < now - MAX_AGE:
            found.append(
                f"the file is older than {MAX_AGE // timedelta(hours=1)} hours; export it again (--allow-stale overrides)"
            )
        elif written > now + CLOCK_SKEW:
            found.append("the file is dated in the future; check the clocks (--allow-stale overrides)")
    total = get_user_model()._default_manager.count()
    taken = counts["deactivate"] + counts["erase"]
    if taken > total * BULK_SHARE and not confirm_bulk:
        found.append(
            f"it would deactivate or erase {taken} of {total} copies, more than {BULK_SHARE:.0%}; "
            "--confirm-bulk if that is right"
        )
    return found


def copies_not_listed(statuses: dict) -> int:
    """How many copies here the status file does not name."""
    listed = 0
    ids = list(statuses)
    User = get_user_model()
    for start in range(0, len(ids), BATCH):
        listed += User._default_manager.filter(pk__in=ids[start:start + BATCH]).count()
    return User._default_manager.count() - listed


# ── parked events ───────────────────────────────────────────────────────────

#: What :func:`inspect_events` counts, with what to do about it.
EVENT_KINDS = {
    "erased": "drop: the account is erased",
    "inactive": "drop: the account or the event is inactive",
    "differs": "drop: other values than the copy, older or newer cannot be told",
    "unchanged": "drop: the copy already says this",
    "missing": "drop, then announce from the issuer: no copy here, the status file lists the account as active",
    "missing_unconfirmed": "drop: no copy here, and no status file confirms the account",
    "other": "not the projection's: another event type",
    "unreadable": "look at it: not an event with a user_id",
}

_COMPARED = ("email", "phone", "is_anonymous", "auth_type", "is_staff", "is_superuser", "staff_roles")


def read_events(stream):
    """The objects of an exported queue: a JSON array, or one JSON object per
    line. A line that is not JSON comes back as ``None``."""
    text = stream.read().lstrip("\ufeff")
    if text.lstrip().startswith("["):
        try:
            return json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise StatusFileError(f"the events file is not valid JSON: {exc}") from None
    events = []
    for line in text.splitlines():
        if line.strip():
            try:
                events.append(json.loads(line))
            except (ValueError, RecursionError):
                events.append(None)
    return events


def _event_kind(event, statuses) -> str:
    from stapel_auth.events import EVENT_USER_CREATED, EVENT_USER_UPDATED

    if not isinstance(event, dict) or not isinstance(event.get("event_type"), str):
        return "unreadable"
    if event["event_type"] not in (EVENT_USER_CREATED, EVENT_USER_UPDATED):
        return "other"
    payload = event.get("payload")
    User = get_user_model()
    try:
        pk = User._meta.pk.to_python(payload["user_id"])
    except (KeyError, TypeError, ValueError, ValidationError):
        return "unreadable"
    if pk in (None, ""):
        return "unreadable"
    copy = User._default_manager.filter(pk=pk).first()
    listed = (statuses or {}).get(pk)
    if (
        copies.is_erased_payload(payload) or (copy is not None and copies.is_erased(copy))
        or (listed is not None and listed[1])
    ):
        return "erased"
    if (
        payload.get("is_active") is False or (copy is not None and not copy.is_active)
        or (listed is not None and not listed[0]) or copies.ended_at_issuer(pk)
    ):
        return "inactive"
    if copy is None:
        return "missing" if listed is not None else "missing_unconfirmed"
    for name in _COMPARED:
        said = payload.get(name)
        # Empty and absent write nothing in core's field sync.
        if name in payload and said not in (None, "") and hasattr(copy, name) and getattr(copy, name) != said:
            return "differs"
    return "unchanged"


def inspect_events(events, statuses=None) -> dict:
    """Count parked *events* by :data:`EVENT_KINDS`. Reads only."""
    counts = dict.fromkeys(EVENT_KINDS, 0)
    for event in events:
        counts[_event_kind(event, statuses)] += 1
    return counts
