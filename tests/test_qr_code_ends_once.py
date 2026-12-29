"""A QR code leaves ``pending`` once, whichever request gets there first.

The overlap tests need no threads and no timing: a second request runs to its
end inside the first one, right after the n-th time the first one read the
code, so the first goes on with what it read before.
"""
import json

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth.models import UserSession
from stapel_auth.qr.services import QRAuthService

User = get_user_model()
PASSWORD = "Correct-horse-1"
AUTH = {
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_PASSWORD_REGISTRATION": True,
    "AUTH_QR_LOGIN": True,
}
ENDED = "error.400.qr_fulfilled"

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _config():
    with override_settings(URL_PREFIX="", STAPEL_AUTH=AUTH):
        yield


def signed_in(email):
    client = APIClient()
    resp = client.post(reverse("password_register"), {"email": email, "password": PASSWORD})
    assert resp.status_code == 200, resp.content
    client.user = User.objects.get(pk=resp.data["user"]["id"])
    return client


@pytest.fixture
def owner():
    return signed_in("owner@example.com")


def share(client):
    """What the panel of auth-react 0.37 sends."""
    resp = client.post(
        reverse("qr_generate"),
        {"type": "session_share", "redirect_url": "/", "allow_unauthenticated_scanner": True},
        format="json",
    )
    assert resp.status_code == 201, resp.content
    return resp.data["key"]


def ask(device):
    resp = device.post(reverse("qr_generate"), {"type": "login_request", "redirect_url": "/"}, format="json")
    assert resp.status_code == 201, resp.content
    return resp.data["key"]


def url(name, key):
    return reverse(f"qr_{name}", kwargs={"key": key})


def scan(client, key):
    return client.get(url("scan", key))


def state(client, key):
    return client.get(url("status", key)).data["status"]


def assert_refused(resp):
    assert resp.status_code == 400
    assert json.loads(resp.content)["localizable_error"] == ENDED
    assert "stapel_jwt" not in resp.cookies


def sessions(user):
    return UserSession.objects.filter(user=user).count()


# ── one after another ────────────────────────────────────────────────────────


def test_a_rejected_share_code_stays_rejected(owner):
    key = share(owner)
    assert owner.post(url("reject", key)).status_code == 200
    before = sessions(owner.user)

    other = signed_in("other@example.com")
    for scanner in (APIClient(), APIClient(), other, owner):
        assert_refused(scan(scanner, key))
        assert state(owner, key) == "rejected"
    assert sessions(owner.user) == before


def test_a_share_code_scanned_by_another_account_ends_for_everybody(owner):
    key = share(owner)
    before = sessions(owner.user)
    conflict = scan(signed_in("other@example.com"), key)
    assert conflict.status_code == 302 and "error=account_conflict" in conflict["Location"]
    for _ in range(3):
        assert_refused(scan(APIClient(), key))
    assert state(owner, key) == "rejected"
    assert sessions(owner.user) == before


def test_a_share_code_is_scanned_once(owner):
    key = share(owner)
    first = scan(APIClient(), key)
    assert first.status_code == 302 and first["Location"] == "/"
    assert "stapel_jwt" in first.cookies
    assert_refused(scan(APIClient(), key))
    assert state(owner, key) == "fulfilled"


def test_a_rejected_login_request_is_neither_opened_nor_confirmed(owner):
    device = APIClient()
    key = ask(device)
    assert owner.post(url("reject", key)).status_code == 200
    assert_refused(scan(owner, key))
    assert_refused(scan(APIClient(), key))
    assert_refused(owner.post(url("confirm", key)))
    assert state(device, key) == "rejected"


def test_a_rejection_after_the_end_changes_nothing(owner):
    device = APIClient()
    key = ask(device)
    assert owner.post(url("confirm", key)).status_code == 200
    assert owner.post(url("reject", key)).status_code == 200
    polled = device.get(url("status", key))
    assert polled.data["status"] == "fulfilled" and polled.data["access_token"]


@pytest.mark.parametrize("value", ["scanned", "", None])
def test_a_state_this_version_does_not_know_is_not_pending(owner, value):
    device = APIClient()
    for made_by, key in ((owner, share(owner)), (device, ask(device))):
        QRAuthService._update(key, {**QRAuthService.get(key), "status": value})
        assert_refused(scan(APIClient(), key))
        assert_refused(owner.post(url("confirm", key)))
        assert QRAuthService.reject(key) is False
        assert state(made_by, key) == "expired"


# ── at once ──────────────────────────────────────────────────────────────────


def overlap(monkeypatch, after_read, first, second):
    """``(first's answer, second's)`` when *second* runs from start to end
    after *first* read the code for the *after_read*-th time."""
    real = QRAuthService.get.__func__
    seen = {"reads": 0, "second": None}

    def get(cls, key):
        data = real(cls, key)
        if seen["second"] is None:
            seen["reads"] += 1
            if seen["reads"] == after_read:
                seen["second"] = "running"
                seen["second"] = second()
        return data

    with monkeypatch.context() as patch:
        patch.setattr(QRAuthService, "get", classmethod(get))
        answer = first()
    assert seen["second"] is not None, f"the code was read {seen['reads']} times only"
    return answer, seen["second"]


both_reads = pytest.mark.parametrize("after_read", [1, 2])


@both_reads
def test_two_scans_at_once_sign_in_one_device(owner, monkeypatch, after_read):
    key = share(owner)
    before = sessions(owner.user)
    late, won = overlap(
        monkeypatch, after_read, lambda: scan(APIClient(), key), lambda: scan(APIClient(), key)
    )
    assert won.status_code == 302 and "stapel_jwt" in won.cookies
    assert_refused(late)
    assert sessions(owner.user) == before + 1


@both_reads
def test_a_rejection_during_a_scan_wins(owner, monkeypatch, after_read):
    key = share(owner)
    before = sessions(owner.user)
    late, won = overlap(
        monkeypatch, after_read, lambda: scan(APIClient(), key), lambda: owner.post(url("reject", key))
    )
    assert won.status_code == 200
    assert_refused(late)
    assert sessions(owner.user) == before
    assert state(owner, key) == "rejected"


@both_reads
def test_a_scan_during_a_rejection_wins(owner, monkeypatch, after_read):
    key = share(owner)
    _, won = overlap(
        monkeypatch, after_read, lambda: owner.post(url("reject", key)), lambda: scan(APIClient(), key)
    )
    assert won.status_code == 302
    assert state(owner, key) == "fulfilled"


@both_reads
def test_a_rejection_during_a_scan_of_the_same_account_wins(owner, monkeypatch, after_read):
    key = share(owner)
    late, won = overlap(
        monkeypatch, after_read, lambda: scan(owner, key), lambda: owner.post(url("reject", key))
    )
    assert won.status_code == 200
    assert_refused(late)
    assert state(owner, key) == "rejected"


@both_reads
def test_the_tokens_of_a_confirmation_that_came_second_are_revoked(owner, monkeypatch, after_read):
    from stapel_core.django.jwt.provider import jwt_provider

    from stapel_auth import staff_roles

    device, other = APIClient(), signed_in("other@example.com")
    key = ask(device)
    made = {}
    real = staff_roles.create_tokens_for_user

    def create(user, **kwargs):
        pair = real(user, **kwargs)
        made[user.pk] = pair
        return pair

    monkeypatch.setattr(staff_roles, "create_tokens_for_user", create)
    late, _ = overlap(
        monkeypatch, after_read,
        lambda: owner.post(url("confirm", key)), lambda: other.post(url("confirm", key)),
    )
    assert_refused(late)
    revoked = [jwt_provider.is_blacklisted(token) for token in made.get(owner.user.pk, ())]
    assert revoked == [True, True]
    assert not any(jwt_provider.is_blacklisted(token) for token in made[other.user.pk])


@both_reads
def test_two_confirmations_at_once_let_the_device_into_one_account(owner, monkeypatch, after_read):
    device, other = APIClient(), signed_in("other@example.com")
    key = ask(device)
    late, won = overlap(
        monkeypatch, after_read,
        lambda: owner.post(url("confirm", key)), lambda: other.post(url("confirm", key)),
    )
    assert won.status_code == 200
    assert_refused(late)
    assert device.get(url("status", key)).data["status"] == "fulfilled"
    assert device.get(reverse("me")).data["id"] == str(other.user.pk)


@both_reads
def test_a_rejection_during_a_confirmation_wins(owner, monkeypatch, after_read):
    device = APIClient()
    key = ask(device)
    late, won = overlap(
        monkeypatch, after_read,
        lambda: owner.post(url("confirm", key)), lambda: owner.post(url("reject", key)),
    )
    assert won.status_code == 200
    assert_refused(late)
    assert state(device, key) == "rejected"


@both_reads
def test_a_confirmation_during_a_rejection_wins(owner, monkeypatch, after_read):
    device = APIClient()
    key = ask(device)
    _, won = overlap(
        monkeypatch, after_read,
        lambda: owner.post(url("reject", key)), lambda: owner.post(url("confirm", key)),
    )
    assert won.status_code == 200
    assert state(device, key) == "fulfilled"


def test_two_polls_at_once_deliver_one_working_session(owner, monkeypatch):
    device = APIClient()
    key = ask(device)
    assert owner.post(url("confirm", key)).status_code == 200
    before = sessions(owner.user)
    twin = APIClient()
    twin.cookies = device.cookies.copy()

    late, won = overlap(
        monkeypatch, 1, lambda: twin.get(url("status", key)), lambda: device.get(url("status", key))
    )
    assert won.data["status"] == "fulfilled"
    assert late.data["status"] == "pending" and not late.data.get("access_token")
    assert "stapel_jwt" not in late.cookies
    assert sessions(owner.user) == before + 1
    assert device.get(reverse("me")).data["id"] == str(owner.user.pk)


def test_the_end_of_a_code_is_taken_with_cache_add(owner, monkeypatch):
    """The step two processes meet at: one ``cache.add`` on one key."""
    key = share(owner)
    taken = []
    real = cache.add

    def add(name, *args, **kwargs):
        taken.append(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(cache, "add", add)
    assert QRAuthService.fulfill_session_share(key, scanner_user_id=1) is True
    assert taken == [f"qr_auth:{key}:ended"]
