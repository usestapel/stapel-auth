"""Whether an account is a guest: the issuer's row, and the copies of it.

A token issued to a guest says "guest" for as long as it is valid, and
stapel-core writes the claims of a token to the row. The issuer keeps what it
stored; rows and copies turned back earlier are found and repaired.
"""
import io
import json
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.django.outbox.models import OutboxEvent

from stapel_auth.models import LinkedOAuthAccount, UserSignup
from stapel_auth.tests.test_inactive_accounts import (
    CODE,
    CONTACT,
    _config,  # noqa: F401  (the fixture that switches the doors on)
)
from stapel_auth.tests.test_reconcile_user_activation import (
    _consumer,
    _counts,
    _file,
    _refused,
    _run,
    _stamp,
)

User = get_user_model()
pytestmark = pytest.mark.django_db
GUEST = {"is_anonymous": True, "auth_type": "anonymous"}


def _said(name="user.updated"):
    return [json.loads(row.event_json)["payload"] for row in OutboxEvent.objects.filter(topic=name)]


def _stored(user):
    row = User.objects.get(pk=user.pk)
    return row.is_anonymous, row.auth_type


# ── the issuer, with real tokens ─────────────────────────────────────────────


@pytest.fixture(params=["email", "phone"])
def upgraded(request):
    """A guest that registered, and the access token it had as a guest."""
    kind, client = request.param, APIClient()
    token = client.post(reverse("anonymous"), {}, format="json").data["tokens"]["access"]
    body = {kind: CONTACT[kind]}
    client.post(reverse(f"{kind}_request"), body, format="json")
    done = client.post(reverse(f"{kind}_verify"), {**body, "code": CODE}, format="json")
    assert done.data["status"] == "REGISTERED", done.content
    user = User.objects.get()
    assert _stored(user) == (False, kind)
    OutboxEvent.objects.all().delete()
    return user, token, kind


@pytest.mark.parametrize("carried", ["header", "cookie"])
def test_a_token_of_the_guest_does_not_turn_the_account_back(upgraded, carried):
    user, token, kind = upgraded
    client = APIClient()
    if carried == "header":
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    else:
        client.cookies["stapel_jwt"] = token
    for _ in range(2):
        resp = client.get(reverse("me"))
        assert resp.status_code == 200, resp.content
        assert (resp.json()["is_anonymous"], resp.json()["auth_type"]) == (False, kind)
    assert _stored(user) == (False, kind)
    assert not [said for said in _said() if said["is_anonymous"] or said["auth_type"] == "anonymous"]


# ── the issuer's rows that were turned back ──────────────────────────────────


def _user(name, **fields):
    return User.objects.create(username=name, password="!", **{**GUEST, **fields})


def _turned_back():
    rows = {
        "signed up": _user("signed-up"),
        "email": _user("email", email="e@example.com", is_email_verified=True),
        "phone": _user("phone", phone="+13125550131", is_phone_verified=True),
        "oauth": _user("oauth", oauth_provider="google", oauth_id="1"),
        "linked": _user("linked"),
        "flag only": _user("flag-only", email="f@example.com", is_email_verified=True, auth_type="password"),
        "inactive": _user("inactive", email="i@example.com", is_email_verified=True, is_active=False),
        "guest": _user("guest"),
        "typed": _user("typed", email="t@example.com"),
        "no contact": _user("no-contact", is_email_verified=True),
        "registered": _user("registered", email="r@example.com", is_anonymous=False, auth_type="email"),
    }
    from django.utils import timezone

    User.objects.filter(pk=rows["signed up"].pk).update(password="pbkdf2_sha256$1$a$b")
    for name in ("signed up", "email"):
        UserSignup.objects.create(user=rows[name], registered_at=timezone.now(), was_guest=True)
    LinkedOAuthAccount.objects.create(user=rows["linked"], provider="google", provider_user_id="2")
    name = f"deleted-{uuid.uuid4().hex}"
    _user(name, email=f"{name}@deleted.invalid", is_email_verified=True, is_active=False)
    OutboxEvent.objects.all().delete()
    return rows


FOUND = {
    "to_restore": 6, "sign_up_record": 2, "verified_contact": 3, "oauth_identity": 2, "inactive": 1,
}


def test_the_issuer_counts_its_reverted_rows_and_writes_nothing():
    _turned_back()
    before = list(User.objects.order_by("pk").values())
    text = _run("--restore-registered")
    assert _counts(text) == FOUND and "DRY RUN" in text
    assert "@" not in text and "+1312" not in text
    assert list(User.objects.order_by("pk").values()) == before and not _said()


def test_the_repair_restores_each_row_and_announces_it():
    rows = _turned_back()
    assert _counts(_run("--restore-registered", "--apply")) == FOUND
    assert {name: _stored(row) for name, row in rows.items()} == {
        "signed up": (False, "password"),
        "email": (False, "email"),
        "phone": (False, "phone"),
        "oauth": (False, "oauth"),
        "linked": (False, "oauth"),
        "flag only": (False, "password"),
        "inactive": (True, "anonymous"),
        "guest": (True, "anonymous"),
        "typed": (True, "anonymous"),
        "no contact": (True, "anonymous"),
        "registered": (False, "email"),
    }
    said = _said()
    restored = ("signed up", "email", "phone", "oauth", "linked", "flag only")
    assert {e["user_id"] for e in said} == {str(rows[name].pk) for name in restored}
    assert len(said) == 6 and not any(e["is_anonymous"] for e in said)
    assert not _said("user.signed_up")
    assert not any(_counts(_run("--restore-registered", "--apply"))[name] for name in FOUND if name != "inactive")


def test_the_repair_is_the_issuers(settings, monkeypatch):
    _consumer(settings, monkeypatch)
    assert "on the issuer" in _refused("--restore-registered")[0]


# ── the copies ───────────────────────────────────────────────────────────────

FULL = "id,is_active,erased,is_anonymous,auth_type"


def _pair(name, copy, listed, *, active=True, copy_active=True):
    row = _user(name, is_anonymous=copy[0], auth_type=copy[1], is_active=copy_active)
    flags = (active, False, listed[0])
    return row, ",".join([str(row.pk), *(str(f).lower() for f in flags), listed[1]])


@pytest.fixture
def diverged(tmp_path, settings, monkeypatch):
    guest, account = (True, "anonymous"), (False, "email")
    pairs = {
        "to_registered": _pair("a", guest, account),
        "to_guest": _pair("b", account, guest),
        "auth_type": _pair("c", (False, "phone"), account),
        "unchanged": _pair("d", account, account),
        "inactive here and there": _pair("e", guest, account, active=False, copy_active=False),
    }
    _consumer(settings, monkeypatch)
    erased = uuid.uuid4().hex
    gone = _user(f"deleted-{erased}", email=f"deleted-{erased}@deleted.invalid", is_active=False)
    lines = [line for _, line in pairs.values()] + [
        f"{gone.pk},false,true,false,email", f"{uuid.uuid4()},true,false,false,email",
    ]
    return {name: row for name, (row, _) in pairs.items()}, _file(tmp_path, [_stamp(minutes=1), FULL, *lines])


COMPARED = {
    "to_registered": 1, "to_guest": 1, "auth_type": 1, "unchanged": 1, "skipped": 2, "absent": 1,
}


def _guest_counts(text):
    return _counts(text[text.index("guest flag of the copies"):])


def test_the_comparison_is_off_unless_asked_for(diverged):
    rows, status = diverged
    before = {name: _stored(row) for name, row in rows.items()}
    text = _run("--status", status, "--apply", "--confirm-bulk")
    assert "guest flag" not in text
    assert {name: _stored(row) for name, row in rows.items()} == before


def test_a_dry_run_counts_and_writes_nothing(diverged):
    rows, status = diverged
    before = {name: _stored(row) for name, row in rows.items()}
    text = _run("--status", status, "--guest-flag")
    assert _guest_counts(text) == COMPARED
    assert str(rows["to_guest"].pk) not in text and "DRY RUN" in text
    assert {name: _stored(row) for name, row in rows.items()} == before


def test_a_dry_run_lists_ids_when_asked(diverged):
    rows, status = diverged
    text = _run("--status", status, "--guest-flag", "--ids")
    lines = set(text.splitlines())
    assert {f"{name} {rows[name].pk}" for name in ("to_registered", "to_guest", "auth_type")} <= lines
    assert str(rows["unchanged"].pk) not in text and "@" not in text
    assert "dry run" in _refused("--status", status, "--ids", "--apply")[0]


@pytest.mark.parametrize("confirmed", [False, True])
def test_a_copy_becomes_a_guest_only_when_confirmed(diverged, confirmed):
    rows, status = diverged
    args = ["--status", status, "--guest-flag", "--apply", "--confirm-bulk"]
    text = _run(*args, *(["--confirm-guests"] if confirmed else []))
    assert _guest_counts(text) == COMPARED
    assert ("left alone. Look at the issuer first" in text) is not confirmed
    assert {name: _stored(row) for name, row in rows.items()} == {
        "to_registered": (False, "email"),
        "to_guest": (True, "anonymous") if confirmed else (False, "email"),
        "auth_type": (False, "email"),
        "unchanged": (False, "email"),
        "inactive here and there": (True, "anonymous"),
    }
    again = _guest_counts(_run(*args))
    assert again["to_registered"] == again["auth_type"] == 0
    assert again["to_guest"] == (0 if confirmed else 1)


def test_the_export_of_the_issuer_is_what_the_copies_compare(tmp_path, settings, monkeypatch):
    account = _user("a", email="a@example.com", is_anonymous=False, auth_type="email")
    plain, full = str(tmp_path / "plain.csv"), str(tmp_path / "full.csv")
    _run("--export", plain)
    _run("--export", full, "--guest-flag")
    assert open(plain).read().splitlines()[1] == "id,is_active,erased"
    assert open(full).read().splitlines()[1:] == [FULL, f"{account.pk},true,false,false,email"]
    User.objects.filter(pk=account.pk).update(**GUEST)
    _consumer(settings, monkeypatch)
    # An older file is still read, and cannot answer the new question.
    assert _counts(_run("--status", plain))["unchanged"] == 1
    assert "export it with --guest-flag" in _refused("--status", plain, "--guest-flag")[0]
    assert _guest_counts(_run("--status", full, "--guest-flag", "--apply"))["to_registered"] == 1
    assert _stored(account) == (False, "email")


@pytest.mark.parametrize("cells, says", [
    ("true,false,maybe,email", "is_anonymous is 'maybe'"),
    ("true,false,false,", "auth_type is empty"),
])
def test_a_bad_flag_refuses_the_file(tmp_path, settings, monkeypatch, cells, says):
    _consumer(settings, monkeypatch)
    status = _file(tmp_path, [_stamp(), FULL, f"{uuid.uuid4()},{cells}"])
    assert says in _refused("--status", status, "--guest-flag")[0]


@pytest.mark.parametrize("args", [
    ("--end-inactive-sessions", "--guest-flag"), ("--restore-registered", "--guest-flag"),
    ("--export", "-", "--confirm-guests"), ("--export", "-", "--guest-flag", "--confirm-guests"),
])
def test_a_flag_without_its_mode_is_refused(args):
    with pytest.raises(CommandError, match="goes with"):
        call_command("reconcile_user_activation", *args, stdout=io.StringIO(), stderr=io.StringIO())
