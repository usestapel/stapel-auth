"""The code asked for right after a password registration: the account that
typed the contact confirms it in the same session, with
``for_current_account: true``, and stays whole."""
import json

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.django.outbox.models import OutboxEvent

from stapel_auth.models import AuthAuditLog, ReleasedLogin, UserSession
from stapel_auth.tests.test_account_handover import AUTH, CODE, EMAIL, PASSWORD, PHONE

User = get_user_model()
pytestmark = pytest.mark.django_db

ACCESS, REFRESH = "stapel_jwt", "stapel_refresh_jwt"
VALUE = {"email": EMAIL, "phone": PHONE}
FLAG = {"for_current_account": True}
MATRIX = [
    pytest.mark.parametrize("kind", ["email", "phone"]),
    pytest.mark.parametrize("by", ["cookie", "bearer"]),
    pytest.mark.parametrize("was_guest", [False, True], ids=["new", "guest"]),
]


def matrix(test):
    for mark in MATRIX:
        test = mark(test)
    return test


@pytest.fixture(autouse=True)
def _config():
    cache.clear()
    with override_settings(URL_PREFIX="", STAPEL_AUTH={**AUTH, "AUTH_ANONYMOUS": True}):
        yield
    cache.clear()


def _post(client, name, **body):
    return client.post(reverse(name), body, format="json")


def _signed_in(resp, by):
    """A client that holds the session of *resp* the way *by* says."""
    client = APIClient()
    client.refresh = resp.cookies[REFRESH].value if by == "cookie" else resp.data["tokens"]["refresh"]
    if by == "cookie":
        client.cookies[ACCESS] = resp.cookies[ACCESS].value
        client.cookies[REFRESH] = client.refresh
    else:
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {resp.data['tokens']['access']}")
    return client


def _register(kind, by, was_guest):
    """The client right after the registration, and its account."""
    start, guest_id = APIClient(), None
    if was_guest:
        guest = _post(start, "anonymous", device_id="d" * 20)
        assert guest.status_code in (200, 201), guest.content
        guest_id, start = guest.data["user"]["id"], _signed_in(guest, by)
    resp = _post(start, "password_register", **{kind: VALUE[kind]}, password=PASSWORD)
    assert resp.status_code == 200, resp.content
    if was_guest:
        assert resp.data["user"]["id"] == guest_id
    user = User.objects.get(pk=resp.data["user"]["id"])
    assert getattr(user, kind) == VALUE[kind] and not getattr(user, f"is_{kind}_verified")
    assert not user.is_anonymous
    return _signed_in(resp, by), user


def _password_login(kind, user, was_guest):
    """With the contact, or with the username where the contact is not a login:
    see :func:`test_the_registered_contact_and_the_password_sign_in`."""
    login = user.username if was_guest and kind == "phone" else VALUE[kind]
    return _post(APIClient(), "password_login", login=login, password=PASSWORD)


def _confirm(client, kind, **extra):
    asked = _post(client, f"{kind}_request", **{kind: VALUE[kind]}, **extra)
    return asked, _post(client, f"{kind}_verify", **{kind: VALUE[kind], "code": CODE}, **extra)


def _live(user):
    return set(UserSession.objects.filter(user=user, is_revoked=False).values_list("pk", flat=True))


def _refreshes(client, by):
    if by == "cookie":
        del client.cookies[ACCESS]
        resp = _post(client, "token_refresh")
    else:
        resp = _post(APIClient(), "token_refresh", refresh=client.refresh)
    assert resp.status_code == 200, resp.content


def _events_since(pk):
    rows = OutboxEvent.objects.exclude(pk__in=pk).order_by("created_at")
    return {row.topic: json.loads(row.event_json)["payload"] for row in rows}


def _events():
    return set(OutboxEvent.objects.values_list("pk", flat=True))


@matrix
def test_confirming_the_registered_contact_keeps_the_account_whole(kind, by, was_guest):
    client, user = _register(kind, by, was_guest)
    second = _signed_in(_password_login(kind, user, was_guest), by)
    live, before = _live(user), _events()

    asked, resp = _confirm(client, kind, **FLAG)
    assert asked.status_code == 200, asked.content
    assert resp.status_code == 200, resp.content
    assert (resp.data["status"], resp.data["user"]["id"]) == ("MODIFIED", str(user.pk))
    assert "credentials_removed" not in resp.json()

    stored = User.objects.get(pk=user.pk)
    assert getattr(stored, kind) == VALUE[kind] and getattr(stored, f"is_{kind}_verified")
    assert User.objects.count() == 1
    # Both sessions are open: access, then refresh.
    assert live <= _live(user)
    for session in (client, second):
        assert session.get(reverse("me")).json()["id"] == str(user.pk)
        _refreshes(session, by)
    # The password was not touched.
    assert stored.password == user.password
    login = _password_login(kind, user, was_guest)
    assert login.status_code == 200 and login.data["user"]["id"] == str(user.pk)
    assert not ReleasedLogin.objects.exists()
    assert not AuthAuditLog.objects.filter(event_type="account_claimed").exists()
    assert before <= _events()


@matrix
def test_the_events_of_that_confirmation(kind, by, was_guest):
    client, user = _register(kind, by, was_guest)
    before = _events()
    assert _confirm(client, kind, **FLAG)[1].status_code == 200
    events = _events_since(before)
    # A verified code always answers with a session of its own; the one it was
    # sent from stays open beside it.
    assert set(events) == {"user.contact.changed", "user.session_created"}
    assert events["user.contact.changed"]["user_id"] == str(user.pk)


@matrix
def test_without_the_flag_the_confirmation_is_refused_and_nothing_changes(kind, by, was_guest):
    client, user = _register(kind, by, was_guest)
    live, before = _live(user), _events()
    for resp in _confirm(client, kind):
        assert resp.status_code == 409
        assert resp.json()["localizable_error"] == "error.409.already_signed_in"
    stored = User.objects.get(pk=user.pk)
    assert not getattr(stored, f"is_{kind}_verified") and stored.password == user.password
    assert _live(user) == live and _events() == before
    assert client.get(reverse("me")).json()["id"] == str(user.pk)
    # The same form with the flag goes on from here.
    assert _confirm(client, kind, **FLAG)[1].status_code == 200


@matrix
def test_repeating_the_confirmation_changes_nothing(kind, by, was_guest):
    client, user = _register(kind, by, was_guest)
    assert _confirm(client, kind, **FLAG)[1].status_code == 200
    live, before = _live(user), _events()

    spent = _post(client, f"{kind}_verify", **{kind: VALUE[kind], "code": CODE}, **FLAG)
    assert spent.status_code == 400
    asked, resp = _confirm(client, kind, **FLAG)
    assert (asked.status_code, resp.status_code) == (200, 200), resp.content
    assert (resp.data["status"], resp.data["user"]["id"]) == ("MODIFIED", str(user.pk))
    stored = User.objects.get(pk=user.pk)
    assert getattr(stored, f"is_{kind}_verified") and stored.password == user.password
    assert live < _live(user) and set(_events_since(before)) == {"user.session_created"}
    assert client.get(reverse("me")).json()["id"] == str(user.pk)
    assert _password_login(kind, user, was_guest).status_code == 200


@pytest.mark.parametrize("confirmed", [False, True], ids=["unconfirmed", "confirmed"])
@pytest.mark.parametrize("kind,was_guest", [
    ("email", False), ("email", True), ("phone", False),
    pytest.param("phone", True, marks=pytest.mark.xfail(
        strict=True, raises=AssertionError,
        reason="a guest that registers with a phone keeps its generated username",
    )),
])
def test_the_registered_contact_and_the_password_sign_in(kind, was_guest, confirmed):
    client, user = _register(kind, "cookie", was_guest)
    if confirmed and _confirm(client, kind, **FLAG)[1].status_code != 200:
        pytest.fail("not confirmed", pytrace=False)
    login = _post(APIClient(), "password_login", login=VALUE[kind], password=PASSWORD)
    assert login.status_code == 200 and login.data["user"]["id"] == str(user.pk)
