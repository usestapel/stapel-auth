"""``manage.py auth_pending_changes``, and what a command says before ``migrate``."""
import json
import subprocess
import sys
import uuid
from datetime import timedelta
from io import StringIO
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.utils import timezone

from stapel_auth.models import AuthenticatorChangeRequest

User = get_user_model()
pytestmark = pytest.mark.django_db

EMAIL, PHONE = "holder@example.com", "+13125550142"


def _request(kind="totp", *, age, **fields):
    name = uuid.uuid4().hex[:8]
    user = User.objects.create_user(username=f"u_{name}", email=f"{name}.{EMAIL}")
    values = {"totp": ("", f"totp:{name}"), "email": (user.email, f"new.{name}.{EMAIL}"), "phone": (PHONE, f"+1312555{name[:4]}")}
    old, new = values[kind]
    now = timezone.now()
    fields.setdefault("scheduled_at", now + timedelta(days=14) - age)
    row = AuthenticatorChangeRequest.objects.create(
        user=user, change_type=kind, old_value=old, new_value=new, **fields,
    )
    AuthenticatorChangeRequest.objects.filter(pk=row.pk).update(created_at=now - age)
    return row


def _run(*args):
    """(exit code, output)"""
    out = StringIO()
    try:
        call_command("auth_pending_changes", *args, stdout=out)
    except SystemExit as stop:
        return stop.code, out.getvalue()
    return 0, out.getvalue()


def _listed(*args):
    code, out = _run("--json", *args)
    return code, {entry["request_id"]: entry for entry in json.loads(out)["requests"]}


@pytest.fixture
def rows():
    return {
        "fresh": _request(age=timedelta(days=2)),
        "due": _request("email", age=timedelta(days=15), notification_day_13_sent=True),
        "old": _request(age=timedelta(days=90)),
        "phone": _request("phone", age=timedelta(days=30)),
    }


def _statuses(rows):
    for row in rows.values():
        row.refresh_from_db()
    return {name: row.status for name, row in rows.items()}


def test_the_dry_run_lists_everything_changes_nothing_and_exits_3(rows):
    code, listed = _listed()
    assert code == 3
    marks = {name: tuple(listed[str(row.pk)][m] for m in ("stale", "lapses", "warned")) for name, row in rows.items()}
    assert marks == {
        "fresh": (False, False, False), "due": (True, False, True),
        "old": (True, True, False), "phone": (True, True, False),
    }
    assert set(_statuses(rows).values()) == {"pending"}


def test_nothing_stale_exits_0():
    _request(age=timedelta(days=2))
    assert _run()[0] == 0


@pytest.mark.parametrize("filters,names", [
    (["--kind", "totp"], {"fresh", "old"}),
    (["--kind", "totp", "--kind", "phone"], {"fresh", "old", "phone"}),
    (["--older-than", "20"], {"old", "phone"}),
    (["--stale"], {"due", "old", "phone"}),
    (["--stale", "--kind", "totp"], {"old"}),
])
def test_apply_cancels_what_the_same_filters_list(filters, names, rows):
    _, listed = _listed(*filters)
    assert set(listed) == {str(rows[name].pk) for name in names}
    code, out = _run("--apply", *filters)
    assert code == 0 and f"cancelled={len(names)}" in out
    assert _statuses(rows) == {name: "cancelled" if name in names else "pending" for name in rows}


def test_the_user_filter(rows):
    code, listed = _listed("--user", str(rows["fresh"].user_id))
    assert code == 0 and list(listed) == [str(rows["fresh"].pk)]
    with pytest.raises(CommandError):
        _run("--user", "not-an-id")


def test_apply_without_a_filter_is_refused(rows):
    with pytest.raises(CommandError):
        _run("--apply")
    assert set(_statuses(rows).values()) == {"pending"}


def test_requests_of_the_instant_flow_are_not_listed():
    _request("email", age=timedelta(days=90), scheduled_at=None)
    assert _listed() == (0, {})


@pytest.mark.parametrize("args", [[], ["--json"], ["--apply", "--stale"]])
def test_the_output_names_no_contact(args, rows):
    out = _run(*args)[1]
    assert "@" not in out and "+1312" not in out


@pytest.mark.parametrize("command", ["auth_pending_changes", "auth_contact_change_audit"])
def test_before_migrate_the_command_says_so_and_exits_4(command):
    from django.db.migrations import Migration

    waiting = [(Migration("0032_later", "authentication"), False)]
    with patch("django.db.migrations.executor.MigrationExecutor.migration_plan", return_value=waiting):
        with pytest.raises(CommandError, match="migrate") as stop:
            call_command(command, stdout=StringIO())
    assert stop.value.returncode == 4
    assert "authentication.0032_later" in str(stop.value)


#: A database of its own, built by the migrations: the suite's SQLite schema is not.
_OLD_SCHEMA = """
import sys
from django.conf import settings
from stapel_auth._codegen_settings import settings_kwargs
settings.configure(**{**settings_kwargs(root_urlconf="stapel_auth.tests.conftest_urls"),
    "MIGRATION_MODULES": {}, "DATABASES": {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": sys.argv[1]}}})
import django
django.setup()
from django.core.management import CommandError, call_command
def code(name):
    try:
        call_command(name, stdout=sys.stderr)
    except CommandError as exc:
        return exc.returncode
    return 0
COMMANDS = ("auth_pending_changes", "auth_contact_change_audit")
call_command("migrate", "authentication", "0031", verbosity=0)
before = [code(name) for name in COMMANDS]
call_command("migrate", verbosity=0)
print(before, [code(name) for name in COMMANDS])
"""


def test_an_older_schema_is_recognised_and_the_current_one_is_not(tmp_path):
    done = subprocess.run(
        [sys.executable, "-c", _OLD_SCHEMA, str(tmp_path / "old.sqlite3")],
        capture_output=True, text=True, cwd=tmp_path,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().endswith("[4, 4] [0, 0]")
