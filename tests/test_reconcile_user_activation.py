"""``manage.py reconcile_user_activation``: the issuer's export, the repair of
the copies, the sorting of parked events.

One process plays both sides. The suite is the issuer as it stands (the setting
off, ``stapel_auth`` installed); :func:`_consumer` turns it into a service with
copies, by the two facts the command itself decides on.
"""
import io
import json
import uuid
from datetime import timedelta

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import CommandError, call_command, get_commands
from django.utils import timezone
from stapel_core.django.jwt.deactivation import deactivate_user as publish_deactivation
from stapel_core.gdpr.identity import anonymize_identity

from stapel_auth.models import UserSession
from stapel_auth.projection import copies, reconcile
from stapel_auth.sessions.guard import SessionPath
from stapel_auth.sessions.views import _issue_session_tokens
from stapel_auth.user_projection import projection_payload

User = get_user_model()
pytestmark = pytest.mark.django_db

COMMAND = "reconcile_user_activation"


@pytest.fixture(autouse=True)
def _clean():
    cache.clear()


def _without_issuer_app(monkeypatch):
    """The app registry of a service that installs ``stapel_auth.projection``
    and not ``stapel_auth``."""
    installed = apps.is_installed
    monkeypatch.setattr(apps, "is_installed", lambda name: name != "stapel_auth" and installed(name))


def _consumer(settings, monkeypatch):
    """From here on this process is a service that holds copies."""
    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    _without_issuer_app(monkeypatch)


@pytest.fixture
def copies_here(settings, monkeypatch):
    _consumer(settings, monkeypatch)


def _user(**kw):
    name = uuid.uuid4().hex[:12]
    return User.objects.create_user(**{"username": name, "email": f"{name}@example.com", "password": "x", **kw})


def _run(*args, **kw):
    out = io.StringIO()
    call_command(COMMAND, *args, stdout=out, stderr=io.StringIO(), **kw)
    return out.getvalue()


def _refused(*args):
    """``(the reason, what was printed before it)`` of a run that must fail."""
    out = io.StringIO()
    with pytest.raises(CommandError) as refused:
        call_command(COMMAND, *args, stdout=out, stderr=io.StringIO())
    return str(refused.value), out.getvalue()


def _stamp(**ago):
    return f"# exported_at={(timezone.now() - timedelta(**ago)).isoformat()}"


def _file(tmp_path, lines, name="status.csv"):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def _counts(text):
    found = {}
    for line in text.splitlines():
        name, sep, value = line.partition(":")
        if sep and line.startswith("  "):
            found[name.strip()] = int(value.split()[0])
    return found


@pytest.fixture
def diverged(tmp_path, copies_here):
    """One copy per outcome, and the status file they are compared with."""
    rows = {
        "activate": _user(is_active=False),
        "deactivate": _user(),
        "erase": _user(),
        "unchanged": _user(),
        "held": _user(is_active=False),
        "unlisted": _user(),
    }
    publish_deactivation(rows["held"].pk)
    status = _file(tmp_path, [
        _stamp(minutes=1),
        "id,is_active,erased",
        f"{rows['activate'].pk},true,false",
        f"{rows['deactivate'].pk},false,false",
        f"{rows['erase'].pk},false,true",
        f"{rows['unchanged'].pk},true,false",
        f"{rows['held'].pk},true,false",
        f"{uuid.uuid4()},true,false",
    ])
    return rows, status


EXPECTED = {"activate": 1, "deactivate": 1, "erase": 1, "unchanged": 1, "held": 1, "absent": 1, "unlisted": 1}


def _snapshot():
    return list(User.objects.order_by("pk").values("pk", "username", "email", "is_active"))


def test_without_apply_nothing_changes(diverged):
    _, status = diverged
    before = _snapshot()
    text = _run("--status", status)
    assert _counts(text) == EXPECTED
    assert open(status).readline().strip("# \n") in text and "DRY RUN" in text
    assert _snapshot() == before


def test_apply_repairs_both_ways_and_can_be_repeated(diverged, caplog):
    rows, status = diverged
    untouched = User.objects.count()
    text = _run("--status", status, "--apply", "--confirm-bulk", "--actor", "ops@host")
    assert _counts(text) == EXPECTED
    active = dict(User.objects.values_list("pk", "is_active"))
    assert active[rows["activate"].pk] and not active[rows["deactivate"].pk]
    assert not active[rows["held"].pk] and active[rows["unlisted"].pk]
    assert copies.is_erased(User.objects.get(pk=rows["erase"].pk))
    assert User.objects.count() == untouched  # no row is made for an absent one

    (audit,) = [r.getMessage() for r in caplog.records if r.name == "stapel_auth.projection.reconcile"]
    assert audit in text
    assert "actor=ops@host at=" in audit and "activate=1 deactivate=1 erase=1" in audit

    after = _snapshot()
    again = _counts(_run("--status", status, "--apply"))
    assert (again["activate"], again["deactivate"], again["erase"], again["unchanged"]) == (0, 0, 0, 4)
    assert _snapshot() == after


def test_an_erased_copy_is_never_switched_on(tmp_path, copies_here):
    user = _user()
    anonymize_identity(user)
    status = _file(tmp_path, [_stamp(), "id,is_active", f"{user.pk},true"])
    assert _counts(_run("--status", status, "--apply"))["unchanged"] == 1
    user.refresh_from_db()
    assert user.is_active is False


def test_an_erased_copy_that_was_refilled_is_erased_again(tmp_path, copies_here):
    """The name says erased; the address, the phone and a privilege came back."""
    user = _user()
    anonymize_identity(user)
    User.objects.filter(pk=user.pk).update(email="person@example.org", phone="+12025550143", is_staff=True)
    status = _file(tmp_path, [_stamp(), "id,is_active,erased", f"{user.pk},false,true"])

    assert _counts(_run("--status", status))["erase"] == 1
    assert _counts(_run("--status", status, "--apply", "--confirm-bulk"))["erase"] == 1
    row = User.objects.get(pk=user.pk)
    assert copies.erased_clean(row)
    assert (row.phone, row.is_staff, row.is_active) == (None, False, False) and "person" not in row.email

    before = _snapshot()
    again = _counts(_run("--status", status, "--apply"))
    assert (again["erase"], again["unchanged"]) == (0, 1)
    assert _snapshot() == before


@pytest.mark.parametrize("left", [
    {"username": "person"}, {"email": "person@example.org"}, {"phone": "+12025550143"}, {"first_name": "Real"},
    {"bio": "about me"}, {"oauth_id": "1234"}, {"last_login_ip": "192.0.2.1"}, {"is_staff": True},
    {"is_superuser": True}, {"staff_roles": ["support"]}, {"is_active": True},
], ids=lambda left: next(iter(left)))
def test_anything_left_on_an_erased_copy_is_found(tmp_path, copies_here, left):
    user = _user()
    anonymize_identity(user)
    status = _file(tmp_path, [_stamp(), "id,is_active,erased", f"{user.pk},false,true"])
    assert _counts(_run("--status", status))["unchanged"] == 1
    User.objects.filter(pk=user.pk).update(**left)

    assert _counts(_run("--status", status, "--apply", "--confirm-bulk"))["erase"] == 1
    assert _counts(_run("--status", status))["unchanged"] == 1
    ((name, value),) = left.items()
    assert getattr(User.objects.get(pk=user.pk), name) != value


@pytest.mark.parametrize("listed, outcome", [("true", "unchanged"), ("false", "deactivate")])
def test_a_name_that_looks_erased_does_not_decide_the_status(tmp_path, copies_here, listed, outcome):
    user = _user(username=f"deleted-{uuid.uuid4().hex}")
    assert copies.is_erased(user)
    status = _file(tmp_path, [_stamp(), "id,is_active,erased", f"{user.pk},{listed},false"])
    assert _counts(_run("--status", status, "--apply", "--confirm-bulk"))[outcome] == 1
    row = User.objects.get(pk=user.pk)
    assert row.is_active is (listed == "true")
    assert (row.username, row.email) == (user.username, user.email)


def test_more_accounts_than_one_batch(tmp_path, copies_here, monkeypatch):
    monkeypatch.setattr(reconcile, "BATCH", 2)
    users = [_user() for _ in range(5)]
    status = _file(tmp_path, [_stamp(), "id,is_active", *(f"{u.pk},f" for u in users)])
    assert _counts(_run("--status", status, "--apply", "--confirm-bulk"))["deactivate"] == 5
    assert not User.objects.filter(is_active=True).exists()


def test_the_export_is_what_the_other_side_reads(tmp_path, settings, monkeypatch):
    active, inactive, erased = _user(), _user(is_active=False), _user()
    anonymize_identity(erased)
    path = str(tmp_path / "export.csv")
    _run("--export", path)
    text = open(path).read()
    assert text.splitlines()[1] == "id,is_active,erased"
    assert active.email not in text and active.username not in text
    assert _run("--export", "-").splitlines()[1:] == text.splitlines()[1:]

    _consumer(settings, monkeypatch)
    User.objects.filter(pk=active.pk).update(is_active=False)
    User.objects.filter(pk=inactive.pk).update(is_active=True)
    # No --allow-stale: the export dates itself the way --apply reads it.
    counts = _counts(_run("--status", path, "--apply", "--confirm-bulk"))
    assert (counts["activate"], counts["deactivate"], counts["unchanged"]) == (1, 1, 1)


def test_the_export_never_lists_an_active_account_as_erased(tmp_path):
    """Such a row would make the other side refuse the whole file."""
    name = f"deleted-{uuid.uuid4().hex}"
    user = _user(username=name, email=f"{name}@deleted.invalid")
    path, err = tmp_path / "export.csv", io.StringIO()
    call_command(COMMAND, "--export", str(path), stdout=io.StringIO(), stderr=err)
    assert path.read_text().splitlines()[2] == f"{user.pk},true,false"
    assert "1 of them look erased but are active" in err.getvalue()


@pytest.mark.parametrize("lines, says", [
    (["{pk},true"], "header"),
    (["id,is_active", "{pk},maybe"], "line 2"),
    (["id,is_active", "{pk},false", "17,true"], "line 3"),
    (["id,is_active", "{pk},false", "{pk},true"], "listed twice"),
    (["id,is_active", "{pk}"], "line 2"),
    (["id,is_active"], "no account"),
    (["id,is_active,erased", "{pk},false,false", f"{uuid.uuid4()},true,true"], "line 3: .* active and erased"),
])
def test_a_bad_file_changes_nothing(tmp_path, copies_here, lines, says):
    user = _user()
    status = _file(tmp_path, [line.format(pk=user.pk) for line in lines])
    with pytest.raises(CommandError, match=says):
        _run("--status", status, "--apply", "--allow-stale", "--confirm-bulk")
    user.refresh_from_db()
    assert user.is_active is True


@pytest.mark.parametrize("mode", ["--status", "--inspect-events"])
def test_a_file_that_cannot_be_read_is_refused(tmp_path, copies_here, mode):
    path = tmp_path / "status.csv"
    path.write_bytes(b"id,is_active\n\xff\xfe,false\n")
    assert "not UTF-8" in _refused(mode, str(path))[0]
    assert "cannot use" in _refused(mode, str(tmp_path))[0]  # a directory
    assert "cannot use" in _refused(mode, str(tmp_path / "missing"))[0]


# ── which side this is ──


@pytest.mark.parametrize("on_issuer, args, says", [
    (True, ["--status", "x"], "no copies to repair"),
    (True, ["--inspect-events", "x"], "no copies to repair"),
    (False, ["--export", "x"], "Run this on the issuer"),
    (False, ["--end-inactive-sessions"], "Run this on the issuer"),
    (False, [], "Say what to do"),
    (False, ["--inspect-events", "x", "--apply"], "--apply goes with"),
    (True, ["--export", "x", "--apply"], "--apply goes with"),
    (True, ["--export", "x", "--status", "y"], "hold copies"),
])
def test_a_mode_runs_only_where_it_belongs(settings, tmp_path, monkeypatch, on_issuer, args, says):
    monkeypatch.chdir(tmp_path)
    if not on_issuer:
        _consumer(settings, monkeypatch)
    assert says in _refused(*args)[0]
    assert list(tmp_path.iterdir()) == []


MODES = [["--export", "x"], ["--end-inactive-sessions"], ["--status", "x"], ["--inspect-events", "x"]]


@pytest.mark.parametrize("args", MODES)
@pytest.mark.parametrize("issuer_app", [True, False])
def test_the_setting_must_be_declared(settings, tmp_path, monkeypatch, issuer_app, args):
    monkeypatch.chdir(tmp_path)
    del settings.JWT_CREATE_USERS_FROM_TOKEN
    if not issuer_app:
        _without_issuer_app(monkeypatch)
    assert "Set JWT_CREATE_USERS_FROM_TOKEN" in _refused(*args)[0]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("args", MODES)
def test_the_installed_apps_must_agree_with_the_setting(settings, tmp_path, monkeypatch, args):
    """Each mode with the setting it wants, on the side it is not for."""
    monkeypatch.chdir(tmp_path)
    for_issuer = args in MODES[:2]
    settings.JWT_CREATE_USERS_FROM_TOKEN = not for_issuer
    if for_issuer:
        _without_issuer_app(monkeypatch)
    says = "this is not the issuer" if for_issuer else "so this is the issuer"
    assert says in _refused(*args)[0]
    assert list(tmp_path.iterdir()) == []


# ── what --apply refuses ──


def _fleet_of(total, tmp_path, *, off=0, erased=0, head=None):
    """*total* copies, and a file that switches *off* and erases some."""
    users = [_user() for _ in range(total)]
    status = ["false,false"] * off + ["false,true"] * erased
    status += ["true,false"] * (total - len(status))
    lines = [head] if head else []
    return _file(tmp_path, [*lines, "id,is_active,erased", *(f"{u.pk},{s}" for u, s in zip(users, status))])


@pytest.mark.parametrize("head, says", [
    (None, "does not say when"),
    ("# exported_at=", "does not say when"),
    ("# exported_at=yesterday", "does not say when"),
    ("# exported_at=2026-13-45T00:00:00+00:00", "does not say when"),
    ("no zone", "does not say when"),
    ({"hours": 24, "minutes": 1}, "older than 24 hours"),
    ({"minutes": -6}, "dated in the future"),
])
def test_apply_wants_a_file_dated_today(tmp_path, copies_here, head, says):
    if head == "no zone":
        head = f"# exported_at={timezone.now().replace(tzinfo=None).isoformat()}"
    elif isinstance(head, dict):
        head = _stamp(**head)
    status = _fleet_of(10, tmp_path, off=1, head=head)
    before = _snapshot()

    reason, printed = _refused("--status", status, "--apply")
    assert says in reason and "--allow-stale overrides" in reason and "Nothing was changed" in reason
    assert _counts(printed)["deactivate"] == 1  # the counts are shown all the same
    assert says in _refused("--status", status, "--apply", "--confirm-bulk")[0]  # the other override is not enough
    dry = _run("--status", status)
    (warned,) = [line for line in dry.splitlines() if line.startswith("--apply would be refused: ")]
    assert says in warned
    assert _snapshot() == before

    text = _run("--status", status, "--apply", "--allow-stale")
    assert " allow_stale=yes" in text and "confirm_bulk" not in text
    assert User.objects.filter(is_active=False).count() == 1


@pytest.mark.parametrize("ago", [{"hours": 23, "minutes": 59}, {"minutes": -4}])
def test_apply_takes_a_file_inside_the_bounds(tmp_path, copies_here, ago):
    status = _fleet_of(10, tmp_path, off=1, head=_stamp(**ago))
    assert "would be refused" not in _run("--status", status)
    text = _run("--status", status, "--apply")
    assert "deactivate=1" in text and "=yes" not in text


@pytest.mark.parametrize("off, erased", [(2, 0), (1, 1), (0, 2)])
def test_a_tenth_of_the_copies_goes_unconfirmed(tmp_path, copies_here, off, erased):
    status = _fleet_of(20, tmp_path, off=off, erased=erased, head=_stamp())
    assert "would be refused" not in _run("--status", status)
    _run("--status", status, "--apply")
    assert User.objects.filter(is_active=False).count() == 2


@pytest.mark.parametrize("off, erased", [(3, 0), (2, 1), (0, 3)])
def test_more_than_a_tenth_must_be_confirmed(tmp_path, copies_here, caplog, off, erased):
    status = _fleet_of(20, tmp_path, off=off, erased=erased, head=_stamp())
    before = _snapshot()
    says = "it would deactivate or erase 3 of 20 copies, more than 10%"

    reason, printed = _refused("--status", status, "--apply", "--allow-stale")
    assert says in reason and "--confirm-bulk" in reason and "Nothing was changed" in reason
    assert (_counts(printed)["deactivate"], _counts(printed)["erase"]) == (off, erased)
    assert f"--apply would be refused: {says}" in _run("--status", status)
    assert _snapshot() == before
    assert not [r for r in caplog.records if r.name == "stapel_auth.projection.reconcile"]

    _run("--status", status, "--apply", "--confirm-bulk")
    (audit,) = [r.getMessage() for r in caplog.records if r.name == "stapel_auth.projection.reconcile"]
    assert " confirm_bulk=yes" in audit and "allow_stale" not in audit
    assert User.objects.filter(is_active=False).count() == 3


def test_every_reason_is_given_at_once(tmp_path, copies_here):
    status = _fleet_of(2, tmp_path, off=2)
    reason, _ = _refused("--status", status, "--apply")
    assert "--allow-stale" in reason and "--confirm-bulk" in reason
    assert _run("--status", status).count("--apply would be refused: ") == 2
    assert " allow_stale=yes confirm_bulk=yes" in _run(
        "--status", status, "--apply", "--allow-stale", "--confirm-bulk",
    )


def test_the_issuer_ends_the_sessions_left_over_from_before():
    user = _user()
    _issue_session_tokens(user, None, path=SessionPath.PASSWORD)
    User.objects.filter(pk=user.pk).update(is_active=False)
    assert _counts(_run("--end-inactive-sessions")) == {"accounts": 1, "sessions": 1}
    assert UserSession.objects.filter(is_revoked=False).count() == 1
    assert _counts(_run("--end-inactive-sessions", "--apply")) == {"accounts": 1, "sessions": 1}
    assert not UserSession.objects.filter(is_revoked=False).exists()


# ── parked events ──


def _event(payload, event_type="user.updated"):
    return {"event_type": event_type, "service": "auth", "payload": payload}


def test_parked_events_are_counted_by_what_to_do(tmp_path, copies_here):
    same, moved, inactive, erased, gone = _user(), _user(), _user(), _user(), _user()
    events = [_event(projection_payload(u)) for u in (same, moved, inactive, erased, gone)]
    events[0]["event_type"] = "user.created"
    stranger = {**projection_payload(same), "user_id": str(uuid.uuid4())}
    events += [
        _event(stranger),
        _event({**projection_payload(same), "is_active": False}),
        _event({"user_id": str(same.pk)}, "user.deactivated"),
        _event({}),
    ]
    User.objects.filter(pk=moved.pk).update(email="moved@example.com")
    User.objects.filter(pk=inactive.pk).update(is_active=False)
    anonymize_identity(erased)
    User.objects.filter(pk=gone.pk).delete()
    cache.clear()
    before = _snapshot()

    lines = _file(tmp_path, [*(json.dumps(e) for e in events), "not json"], "parked.jsonl")
    text = _run("--inspect-events", lines)
    assert "parked events: 10" in text and "Nothing was changed" in text
    assert _counts(text) == {
        "erased": 1, "inactive": 2, "differs": 1, "unchanged": 1,
        "missing": 0, "missing_unconfirmed": 2, "other": 1, "unreadable": 2,
    }
    # With the issuer's list the missing ones are told apart.
    status = _file(tmp_path, ["id,is_active,erased", f"{gone.pk},true,false", f"{stranger['user_id']},false,true"])
    array = tmp_path / "parked.json"
    array.write_text(json.dumps(events))
    text = _run("--inspect-events", str(array), "--status", status)
    assert "replay" not in text and "announce from the issuer" in text  # the CHANGELOG says: never replay
    counted = _counts(text)
    assert (counted["missing"], counted["missing_unconfirmed"], counted["erased"]) == (1, 0, 2)
    assert _snapshot() == before


# ── packaging ──


def test_both_sides_find_the_command():
    """The issuer installs ``stapel_auth``, the others only its projection app."""
    from django.core.management import find_commands
    from stapel_auth import management, projection

    assert get_commands()[COMMAND] == "stapel_auth"
    for package in (management.__path__[0], f"{projection.__path__[0]}/management"):
        assert COMMAND in find_commands(package)
