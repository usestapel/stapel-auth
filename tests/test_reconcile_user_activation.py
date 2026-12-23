"""``manage.py reconcile_user_activation``: the issuer's export, the repair of
the copies, the sorting of parked events."""
import io
import json
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import CommandError, call_command, get_commands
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


@pytest.fixture
def copies_here(settings):
    settings.JWT_CREATE_USERS_FROM_TOKEN = True


def _user(**kw):
    name = uuid.uuid4().hex[:12]
    return User.objects.create_user(**{"username": name, "email": f"{name}@example.com", "password": "x", **kw})


def _run(*args, **kw):
    out = io.StringIO()
    call_command(COMMAND, *args, stdout=out, stderr=io.StringIO(), **kw)
    return out.getvalue()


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
        "# exported_at=2026-01-02T03:04:05+00:00",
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
    assert "exported_at=2026-01-02T03:04:05+00:00" in text and "DRY RUN" in text
    assert _snapshot() == before


def test_apply_repairs_both_ways_and_can_be_repeated(diverged, caplog):
    rows, status = diverged
    untouched = User.objects.count()
    text = _run("--status", status, "--apply", "--actor", "ops@host")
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
    status = _file(tmp_path, ["id,is_active", f"{user.pk},true"])
    assert _counts(_run("--status", status, "--apply"))["unchanged"] == 1
    user.refresh_from_db()
    assert user.is_active is False


def test_more_accounts_than_one_batch(tmp_path, copies_here, monkeypatch):
    monkeypatch.setattr(reconcile, "BATCH", 2)
    users = [_user() for _ in range(5)]
    status = _file(tmp_path, ["id,is_active", *(f"{u.pk},f" for u in users)])
    assert _counts(_run("--status", status, "--apply"))["deactivate"] == 5
    assert not User.objects.filter(is_active=True).exists()


def test_the_export_is_what_the_other_side_reads(tmp_path, settings):
    active, inactive, erased = _user(), _user(is_active=False), _user()
    anonymize_identity(erased)
    path = str(tmp_path / "export.csv")
    _run("--export", path)
    text = open(path).read()
    assert text.splitlines()[1] == "id,is_active,erased"
    assert active.email not in text and active.username not in text
    assert _run("--export", "-").splitlines()[1:] == text.splitlines()[1:]

    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    User.objects.filter(pk=active.pk).update(is_active=False)
    User.objects.filter(pk=inactive.pk).update(is_active=True)
    counts = _counts(_run("--status", path, "--apply"))
    assert (counts["activate"], counts["deactivate"], counts["unchanged"]) == (1, 1, 1)


@pytest.mark.parametrize("lines, says", [
    (["{pk},true"], "header"),
    (["id,is_active", "{pk},maybe"], "line 2"),
    (["id,is_active", "{pk},false", "17,true"], "line 3"),
    (["id,is_active", "{pk},false", "{pk},true"], "listed twice"),
    (["id,is_active", "{pk}"], "line 2"),
    (["id,is_active"], "no account"),
])
def test_a_bad_file_changes_nothing(tmp_path, copies_here, lines, says):
    user = _user()
    status = _file(tmp_path, [line.format(pk=user.pk) for line in lines])
    with pytest.raises(CommandError, match=says):
        _run("--status", status, "--apply")
    user.refresh_from_db()
    assert user.is_active is True


@pytest.mark.parametrize("on_issuer, args", [
    (True, ["--status", "x"]),
    (True, ["--inspect-events", "x"]),
    (False, ["--export", "x"]),
    (False, ["--end-inactive-sessions"]),
    (False, []),
    (False, ["--inspect-events", "x", "--apply"]),
    (True, ["--export", "x", "--apply"]),
    (False, ["--status", "/nonexistent/file"]),
])
def test_a_mode_runs_only_where_it_belongs(settings, tmp_path, monkeypatch, on_issuer, args):
    monkeypatch.chdir(tmp_path)
    settings.JWT_CREATE_USERS_FROM_TOKEN = not on_issuer
    with pytest.raises(CommandError):
        _run(*args)
    assert list(tmp_path.iterdir()) == []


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
    counted = _counts(_run("--inspect-events", str(array), "--status", status))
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
