"""The account store decides an account's own contacts and whether it is a
guest: a token issued earlier does not write its claims over them. And every
notice about a contact is a request of its own, to a destination the account
holds."""
import json
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from stapel_auth import tasks
from stapel_auth.models import AuthenticatorChangeRequest
from stapel_auth.tests.test_account_handover import (
    AUTH, CONTACT, EMAIL, OTHER, PASSWORD, PHONE, _otp, _register,
)

User = get_user_model()
pytestmark = pytest.mark.django_db

KINDS = pytest.mark.parametrize("kind", ["email", "phone"])
ACCESS = "stapel_jwt"


@pytest.fixture(autouse=True)
def _config():
    cache.clear()
    with override_settings(URL_PREFIX="", STAPEL_AUTH={**AUTH, "AUTH_ANONYMOUS_REGISTRATION": True}):
        yield
    cache.clear()


def _with_the_token_of(client):
    """Another client holding the access token *client* has now."""
    earlier = APIClient()
    earlier.credentials(HTTP_AUTHORIZATION=f"Bearer {client.cookies[ACCESS].value}")
    return earlier


def _guest():
    client = APIClient()
    resp = client.post(reverse("anonymous"), {})
    assert resp.status_code == 201, resp.content
    return client, User.objects.get(pk=resp.data["user"]["id"])


# ── contacts ─────────────────────────────────────────────────────────────────


@KINDS
def test_an_earlier_token_does_not_bring_an_earlier_contact_back(kind):
    client, user = _register(**{kind: CONTACT[kind]})
    earlier = _with_the_token_of(client)
    assert _otp(kind, OTHER[kind], client=client, for_current_account=True).data["status"] == "MODIFIED"

    resp = earlier.get(reverse("me"))
    assert resp.status_code == 200 and resp.json()[kind] == OTHER[kind]
    user.refresh_from_db()
    assert getattr(user, kind) == OTHER[kind] and getattr(user, f"is_{kind}_verified")


@KINDS
def test_an_earlier_token_does_not_bring_a_removed_contact_back(kind):
    client, user = _register(username="earlier", **{kind: CONTACT[kind]})
    User.objects.filter(pk=user.pk).update(**{kind: None})
    assert client.get(reverse("me")).json()[kind] is None
    user.refresh_from_db()
    assert getattr(user, kind) is None


@KINDS
def test_a_contact_saved_without_its_flag_is_not_written(kind):
    flag = f"is_{kind}_verified"
    user = User.objects.create(username="held", **{kind: CONTACT[kind], flag: True})
    setattr(user, kind, OTHER[kind])
    user.save(update_fields=[kind])
    assert getattr(user, kind) == CONTACT[kind]
    user.refresh_from_db()
    assert getattr(user, kind) == CONTACT[kind] and getattr(user, flag)


@KINDS
def test_a_full_save_and_a_save_with_the_flag_write_the_contact(kind):
    """The admin, createsuperuser and this package save the whole row."""
    flag = f"is_{kind}_verified"
    user = User.objects.create(username="held", **{kind: CONTACT[kind], flag: True})
    for value, how in ((OTHER[kind], {}), (CONTACT[kind], {"update_fields": [kind, flag]})):
        setattr(user, kind, value)
        setattr(user, flag, False)
        user.save(**how)
        stored = User.objects.get(pk=user.pk)
        assert getattr(stored, kind) == value and not getattr(stored, flag)


@KINDS
@pytest.mark.parametrize("verified", [True, None])
def test_a_new_row_is_stored_as_given(kind, verified):
    flag = f"is_{kind}_verified"
    user = User(username="seeded", **{kind: CONTACT[kind]}, **({flag: True} if verified else {}))
    user.save()
    stored = User.objects.get(pk=user.pk)
    assert getattr(stored, kind) == CONTACT[kind] and getattr(stored, flag) is bool(verified)


@KINDS
@pytest.mark.parametrize("verified", [False, True])
@pytest.mark.parametrize("changed", [False, True])
def test_a_full_save_by_the_host_stores_the_row_as_it_is(kind, verified, changed):
    """A profile view loads the user and saves it; the flag is the host's too."""
    flag = f"is_{kind}_verified"
    pk = User.objects.create(username="held", **{kind: CONTACT[kind], flag: verified}).pk
    user = User.objects.get(pk=pk)
    user.first_name = "New"
    if changed:
        setattr(user, kind, OTHER[kind])
    user.save()
    stored = User.objects.get(pk=pk)
    assert stored.first_name == "New"
    assert getattr(stored, kind) == (OTHER if changed else CONTACT)[kind]
    assert getattr(stored, flag) is verified


@pytest.mark.parametrize("make", ["create_user", "create_superuser"])
@pytest.mark.parametrize("flags", [{}, {"is_email_verified": True, "is_phone_verified": True}])
def test_the_managers_store_a_contact_as_given(make, flags):
    user = getattr(User.objects, make)("made", EMAIL, PASSWORD, phone=PHONE, **flags)
    stored = User.objects.get(pk=user.pk)
    assert (stored.email, stored.phone) == (EMAIL, PHONE)
    assert stored.is_email_verified == stored.is_phone_verified == bool(flags)


@pytest.mark.parametrize("required", [[], ["email"]])
def test_createsuperuser_makes_an_account_that_signs_in(monkeypatch, required):
    """Django's command reads the fields of ``REQUIRED_FIELDS`` alone; the
    stock user model has none, so there the e-mail variable is not read."""
    from django.core.management import call_command

    monkeypatch.setattr(User, "REQUIRED_FIELDS", required)
    for name, value in (("USERNAME", "root"), ("EMAIL", EMAIL), ("PASSWORD", PASSWORD)):
        monkeypatch.setenv(f"DJANGO_SUPERUSER_{name}", value)
    call_command("createsuperuser", interactive=False, verbosity=0)
    stored = User.objects.get(username="root")
    assert stored.is_superuser and not stored.is_email_verified
    assert stored.email == (EMAIL if required else None)
    resp = APIClient().post(reverse("password_login"), {"login": "root", "password": PASSWORD})
    assert resp.status_code == 200, resp.content
    stored.refresh_from_db()
    assert stored.email == (EMAIL if required else None)


@KINDS
def test_only_the_fields_a_save_names_are_read(kind):
    """A host's user model may lack a contact or a flag."""
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    user = User.objects.create(username="held", **{kind: CONTACT[kind]})
    setattr(user, kind, OTHER[kind])
    with CaptureQueriesContext(connection) as queries:
        user.save(update_fields=[kind])
    table = User._meta.db_table
    selects = [q["sql"].split(" FROM ")[0] for q in queries if q["sql"].startswith("SELECT")]
    assert f'SELECT "{table}"."{kind}" AS "{kind}"' in selects or f'SELECT "{table}"."{kind}"' in selects


def test_an_owner_set_to_mirror_accounts_does_not_start(settings):
    from stapel_auth.checks import check_the_owner_does_not_mirror_accounts as check

    settings.JWT_CREATE_USERS_FROM_TOKEN = False
    assert check() == []
    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    [error] = check()
    assert error.id == "stapel_auth.E034" and error.is_serious()
    assert "set JWT_CREATE_USERS_FROM_TOKEN to False" in error.msg
    with patch("django.apps.apps.is_installed", lambda name: name == "stapel_auth.projection"):
        assert check() == []


def test_a_service_that_only_mirrors_accounts_starts(tmp_path):
    """A fresh process with the projection app alone and the setting on."""
    import subprocess
    import sys

    from stapel_auth.tests.test_projection_registers_the_namespace import BOOT

    boot = BOOT.replace("    USE_TZ=True,\n", "    USE_TZ=True,\n    JWT_CREATE_USERS_FROM_TOKEN=True,\n")
    assert boot != BOOT
    done = subprocess.run([sys.executable, "-c", boot], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert "stapel_auth.E034" not in json.loads(done.stdout.strip().splitlines()[-1])["findings"]


def test_a_service_that_mirrors_accounts_goes_on_syncing(settings):
    from stapel_core.django.jwt.utils import get_or_create_user_from_jwt

    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    row = User.objects.create(username="mirrored", email=EMAIL, phone=PHONE, auth_type="email")
    claims = {"user_id": str(row.pk), "username": row.username, "is_anonymous": False, "auth_type": "phone", **OTHER}
    assert get_or_create_user_from_jwt(claims).pk == row.pk
    row.refresh_from_db()
    assert (row.email, row.phone, row.auth_type) == (OTHER["email"], OTHER["phone"], "phone")


# Not (None, False): this process has stapel_auth, whose own receiver keeps a
# registered account; a service with copies does not install it.
@pytest.mark.parametrize("declared, copy_is_guest", [(True, True), (True, False), (None, True)])
def test_an_event_decides_whether_a_copy_is_a_guest(settings, declared, copy_is_guest):
    """Both ways, and also in a service that does not say it mirrors accounts:
    an event is the issuer's word, unlike a token."""
    from stapel_auth.projection import copies, handlers

    if declared is None:
        del settings.JWT_CREATE_USERS_FROM_TOKEN
    else:
        settings.JWT_CREATE_USERS_FROM_TOKEN = declared
    states = {True: "anonymous", False: "email"}
    row = User.objects.create(
        username="mirrored", is_anonymous=copy_is_guest, auth_type=states[copy_is_guest]
    )
    told = not copy_is_guest
    payload = {
        "user_id": str(row.pk), "username": row.username, "is_active": True,
        "is_anonymous": told, "auth_type": states[told],
    }
    with patch.object(copies, "holds_copies", return_value=True):
        handlers.apply_user_projection(payload)
    row.refresh_from_db()
    assert (row.is_anonymous, row.auth_type) == (told, states[told])


def test_an_event_raises_privileges_where_a_token_may_not(settings):
    from stapel_auth.projection import handlers

    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    settings.STAPEL_JWT_TOKEN_MAY_RAISE_PRIVILEGES = False
    row = User.objects.create(username="mirrored", auth_type="email")
    handlers.apply_user_projection({
        "user_id": str(row.pk), "username": row.username, "is_active": True,
        "is_staff": True, "is_superuser": False,
    })
    row.refresh_from_db()
    assert row.is_staff


# ── guests ───────────────────────────────────────────────────────────────────


@KINDS
def test_a_registered_account_is_not_turned_back_into_a_guest(kind):
    client, user = _guest()
    earlier = _with_the_token_of(client)
    assert _otp(kind, CONTACT[kind], client=client).data["status"] == "REGISTERED"

    resp = earlier.get(reverse("me"))
    assert resp.status_code == 200 and resp.json()["is_anonymous"] is False
    user.refresh_from_db()
    assert not user.is_anonymous and user.auth_type == kind

    other = {"email": "phone", "phone": "email"}[kind]
    holder = User.objects.create(
        username="elsewhere", **{other: CONTACT[other], f"is_{other}_verified": True}
    )
    APIClient().post(reverse(f"{other}_request"), {other: CONTACT[other]})
    resp = earlier.post(reverse(f"{other}_verify"), {other: CONTACT[other], "code": "0000", "for_current_account": True})
    assert resp.status_code == 409, resp.content
    assert User.objects.filter(pk__in=[user.pk, holder.pk]).count() == 2


def test_a_guest_still_becomes_a_registered_account():
    _, user = _guest()
    user.is_anonymous, user.auth_type = False, "email"
    user.save(update_fields=["is_anonymous", "auth_type"])
    user.refresh_from_db()
    assert not user.is_anonymous and user.auth_type == "email"


# ── notices ──────────────────────────────────────────────────────────────────


@pytest.fixture
def published():
    events = []
    with patch("stapel_core.notifications.publish.publish", lambda topic, event, **kw: events.append(event)):
        yield events


def _change(user, kind, age, **extra):
    row = AuthenticatorChangeRequest.objects.create(
        user=user, change_type=kind, old_value=getattr(user, kind), new_value=OTHER[kind],
        new_value_proved_at=timezone.now(), scheduled_at=timezone.now() + timedelta(days=14) - age, **extra,
    )
    AuthenticatorChangeRequest.objects.filter(pk=row.pk).update(created_at=timezone.now() - age)
    return row


def _own_events(published, *types):
    assert sorted(e.payload["notification_type"] for e in published) == sorted(types)
    assert len({e.event_id for e in published}) == len(types)


def _holder():
    return User.objects.create(username="holder", **CONTACT, is_email_verified=True, is_phone_verified=True)


def test_the_notices_of_one_late_run_are_events_of_their_own(published):
    _change(_holder(), "email", timedelta(days=13, hours=1))
    tasks.send_change_notifications()
    _own_events(published, "auth_change_requested", "auth_change_reminder", "auth_change_urgent")


def test_a_rejected_and_an_applied_change_of_one_account_are_events_of_their_own(published):
    user = _holder()
    sent = {f"notification_day_{n}_sent": True for n in (1, 7, 13)}
    _change(user, "phone", timedelta(days=15), **sent)
    late = _change(user, "email", timedelta(days=30), **sent)
    tasks.execute_pending_changes()
    late.refresh_from_db()
    assert late.status != "pending"
    _own_events(published, "auth_change_rejected", "auth_change_completed", "auth_change_completed")
    assert json.dumps([e.payload for e in published]).count(OTHER["email"]) == 0
