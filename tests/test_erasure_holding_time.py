"""A sign-in belongs to an account for a contact only while the account held it.

Everything goes through the HTTP doors. X is on one device, the subject S on
another; what is left after S is erased, and what S's export lists, is told
apart by the address.
"""
import contextlib

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import transaction
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth import erasure
from stapel_auth.erasure import erase_subject
from stapel_auth.gdpr import AuthGDPRProvider
from stapel_auth.models import AuthAuditLog, LoginAttempt
from stapel_auth.tests.test_inactive_accounts import CODE, _config  # noqa: F401  (switches the doors on)

pytestmark = pytest.mark.django_db

User = get_user_model()
X_IP, S_IP = "192.0.2.55", "203.0.113.7"
SHARED = {"email": "shared@example.com", "phone": "+13125550142"}
OTHER = {"email": "other@example.com", "phone": "+13125550199"}
NEXT = {"email": "next@example.com", "phone": "+13125550143"}
ELSE = {"email": "phone", "phone": "email"}
PASSWORD = "Holder-pass-123!"

KINDS = pytest.mark.parametrize("kind", ["email", "phone"])


def _client(ip):
    return APIClient(REMOTE_ADDR=ip, HTTP_USER_AGENT=f"Agent/{ip}")


def _post(client, route, ok=200, **body):
    answer = client.post(reverse(route), body, format="json")
    assert answer.status_code == ok, (route, answer.status_code, answer.content[:300])
    return answer


def _by_code(client, kind, value, **more):
    cache.clear()  # the resend cooldown
    _post(client, f"{kind}_request", **{kind: value}, **more)
    return _post(client, f"{kind}_verify", **{kind: value}, code=CODE, **more)


def _refused(ip, login):
    _post(_client(ip), "password_login", ok=401, login=login, password="wrong-Pass-1!")


def _change(client, kind, new):
    cache.clear()
    _post(client, f"{kind}_instant_request_old")
    token = _post(client, f"{kind}_instant_verify_old", code=CODE).data["change_token"]
    _post(client, f"{kind}_instant_request_new", **{kind: new}, change_token=token)
    _post(client, f"{kind}_instant_verify_new", **{kind: new}, change_token=token, code=CODE)


def _rows(ip):
    return (
        LoginAttempt.objects.filter(ip_address=ip).count(),
        AuthAuditLog.objects.filter(ip_address=ip, user=None).count(),
    )


def _exported(user, ip):
    return sum(row["ip_address"] == ip for row in AuthGDPRProvider().export(user.pk)["login_attempts"])


def _signed_in(ip, kind, value):
    client = _client(ip)
    _by_code(client, kind, value)
    return client, User.objects.get(**{kind: value})


def _erase_and_compare(subject, own_exported):
    before = _rows(X_IP)
    assert all(before)
    assert (_exported(subject, X_IP), _exported(subject, S_IP)) == (0, own_exported)
    erase_subject("account", str(subject.pk))
    assert _rows(X_IP) == before
    assert _rows(S_IP) == (0, 0)
    # The erasure is repeated: two paths lead to it. It knows less by then.
    erase_subject("account", str(subject.pk))
    assert _rows(X_IP) == before
    assert _exported(subject, X_IP) == 0


@KINDS
@pytest.mark.parametrize("gives_up", [False, True], ids=["S holds it", "S gave it up"])
def test_the_rows_of_an_earlier_holder_stay(kind, gives_up):
    x, _ = _signed_in(X_IP, kind, SHARED[kind])
    _refused(X_IP, SHARED[kind])
    _change(x, kind, OTHER[kind])

    s, subject = _signed_in(S_IP, kind, SHARED[kind])
    _refused(S_IP, SHARED[kind])
    if gives_up:
        _change(s, kind, NEXT[kind])
        _refused(S_IP, NEXT[kind])
    _erase_and_compare(subject, own_exported=1)


@KINDS
def test_an_earlier_holder_of_a_contact_that_came_by_a_change(kind):
    x, _ = _signed_in(X_IP, kind, SHARED[kind])
    _refused(X_IP, SHARED[kind])
    s, subject = _signed_in(S_IP, kind, NEXT[kind])  # S is there while X still holds it
    _change(x, kind, OTHER[kind])
    _change(s, kind, SHARED[kind])
    _refused(S_IP, SHARED[kind])
    _erase_and_compare(subject, own_exported=1)


@KINDS
def test_the_rows_of_a_later_holder_stay(kind):
    s, subject = _signed_in(S_IP, kind, SHARED[kind])
    _refused(S_IP, SHARED[kind])
    _change(s, kind, NEXT[kind])
    _signed_in(X_IP, kind, SHARED[kind])
    _refused(X_IP, SHARED[kind])
    _erase_and_compare(subject, own_exported=1)


@KINDS
def test_a_contact_that_left_its_holder_without_a_change(kind):
    """X only typed the contact at a registration. S, an account by then, proves it."""
    s, subject = _signed_in(S_IP, ELSE[kind], NEXT[ELSE[kind]])
    x = _client(X_IP)
    _post(x, "password_register", **{kind: SHARED[kind], ELSE[kind]: OTHER[ELSE[kind]]}, password=PASSWORD)
    _by_code(_client(X_IP), ELSE[kind], OTHER[ELSE[kind]])
    _refused(X_IP, SHARED[kind])
    _by_code(s, kind, SHARED[kind], for_current_account=True)
    _refused(S_IP, SHARED[kind])
    _erase_and_compare(subject, own_exported=2)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("outer", [False, True], ids=["on its own", "in a transaction"])
@KINDS
def test_an_erasure_interrupted_between_the_two_tables_is_repeated(kind, outer, monkeypatch):
    s, subject = _signed_in(S_IP, ELSE[kind], NEXT[ELSE[kind]])
    x = _client(X_IP)
    _post(x, "password_register", **{kind: SHARED[kind], ELSE[kind]: OTHER[ELSE[kind]]}, password=PASSWORD)
    _by_code(_client(X_IP), ELSE[kind], OTHER[ELSE[kind]])
    _refused(X_IP, SHARED[kind])
    _by_code(s, kind, SHARED[kind], for_current_account=True)
    _refused(S_IP, SHARED[kind])
    before = _rows(S_IP), _rows(X_IP)
    delete, done = erasure._delete_rows, []

    def interrupted(rows):
        if rows.model is AuthAuditLog:
            raise ConnectionError("interrupted")
        done.append(delete(rows))
        return done[-1]

    with transaction.atomic() if outer else contextlib.nullcontext():
        with monkeypatch.context() as patched:
            patched.setattr(erasure, "_delete_rows", interrupted)
            with pytest.raises(ConnectionError):
                AuthGDPRProvider().delete(subject.pk)
    assert done == [2]  # the first table was emptied, and is not any more
    assert (_rows(S_IP), _rows(X_IP)) == before

    AuthGDPRProvider().delete(subject.pk)
    assert (_rows(S_IP), _rows(X_IP)) == ((0, 0), before[1])


@KINDS
def test_a_contact_held_twice(kind):
    """S had it, X had it, S has it again: both of S's times, not X's."""
    s, subject = _signed_in(S_IP, kind, SHARED[kind])
    _refused(S_IP, SHARED[kind])
    _change(s, kind, NEXT[kind])
    x, _ = _signed_in(X_IP, kind, SHARED[kind])
    _refused(X_IP, SHARED[kind])
    _change(x, kind, OTHER[kind])
    s, _ = _signed_in(S_IP, kind, NEXT[kind])
    _change(s, kind, SHARED[kind])
    _refused(S_IP, SHARED[kind])
    _erase_and_compare(subject, own_exported=2)


@KINDS
def test_a_contact_typed_at_a_registration_is_held_from_there(kind):
    _post(_client(S_IP), "password_register", **{kind: SHARED[kind]}, password=PASSWORD)
    subject = User.objects.get(**{kind: SHARED[kind]})
    _refused(S_IP, SHARED[kind])
    erase_subject("account", str(subject.pk))
    assert _rows(S_IP) == (0, 0)


def _registered(ip, **fields):
    _post(_client(ip), "password_register", **fields, password=PASSWORD)
    return User.objects.latest("date_joined")


def test_a_username_that_differs_in_case_is_another_accounts():
    subject = _registered(S_IP, email="john@one.example")
    other = _registered(X_IP, email="John@two.example")
    assert (subject.username, other.username) == ("john", "John")
    _refused(X_IP, "John")
    erase_subject("account", str(subject.pk))
    assert _rows(X_IP) == (0, 1)


def test_a_username_that_is_another_persons_email():
    subject = _registered(S_IP, username=SHARED["email"])
    _signed_in(X_IP, "email", SHARED["email"])
    _refused(X_IP, SHARED["email"])
    erase_subject("account", str(subject.pk))
    assert _rows(X_IP) == (1, 1)
