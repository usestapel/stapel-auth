"""A broker that is down does not cost anybody their sign-up.

Events are rows of the outbox and leave after the commit. A publish that fails
there stays in the outbox for the relay. This is about a publish that fails, not
about an outbox row that cannot be written.
"""
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.core.cache.backends.locmem import LocMemCache
from django.db import connection
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.core.revocation_store import reset_revocation_cache
from stapel_core.django.jwt.deactivation import lift_deactivation
from stapel_core.django.outbox.models import OutboxEvent

from stapel_auth.tests.test_inactive_accounts import (
    CODE,
    EMAIL,
    PASSWORD,
    PHONE,
    _config,  # noqa: F401  (the fixture that switches the doors on)
)

User = get_user_model()

pytestmark = pytest.mark.django_db(transaction=True)


def _by_code(kind, value):
    client = APIClient()
    assert client.post(reverse(f"{kind}_request"), {kind: value}, format="json").status_code == 200
    return client.post(reverse(f"{kind}_verify"), {kind: value, "code": CODE}, format="json")


DOORS = pytest.mark.parametrize("door", [
    pytest.param(lambda: _by_code("email", EMAIL), id="email code"),
    pytest.param(lambda: _by_code("phone", PHONE), id="phone code"),
    pytest.param(
        lambda: APIClient().post(
            reverse("password_register"), {"email": EMAIL, "password": PASSWORD}, format="json"
        ), id="password",
    ),
    pytest.param(lambda: APIClient().post(reverse("anonymous"), {}, format="json"), id="guest"),
])


@DOORS
def test_a_sign_up_succeeds_when_every_publish_fails(door):
    inside = []

    def down(topic, event):
        inside.append(connection.in_atomic_block)
        raise ConnectionError("the broker is down")

    with override_settings(STAPEL_COMM={"OUTBOX_ENABLED": True, "ACTION_TRANSPORT": "bus"}), \
         patch("stapel_core.bus.publish", side_effect=down):
        answer = door()

    assert answer.status_code in (200, 201), answer.content
    user = User.objects.get()
    assert answer.data["user"]["id"] == str(user.pk)
    # The broker was asked, and never while the account's transaction was open.
    assert inside and not any(inside)
    # No written event is lost: the relay sends what the first attempt could not.
    waiting = OutboxEvent.objects.filter(dispatched_at__isnull=True).values_list("topic", flat=True)
    assert {"user.created", "user.registered"} <= set(waiting)


class ReadOnlyCache(LocMemCache):
    """A store that answers reads and refuses writes."""

    def _refuse(self, *args, **kwargs):
        raise ConnectionError("the store refuses writes")

    set = add = delete = _refuse


@pytest.fixture
def read_only_revocation_store(settings):
    settings.CACHES = {
        **settings.CACHES,
        "revocation": {"BACKEND": f"{__name__}.ReadOnlyCache", "LOCATION": "revocation"},
    }
    settings.STAPEL_JWT_REVOCATION_CACHE = "revocation"
    reset_revocation_cache()
    yield
    reset_revocation_cache()


@DOORS
def test_a_sign_up_succeeds_when_the_revocation_store_refuses_writes(door, read_only_revocation_store):
    """Whether or not stapel-core writes to that store for a new user."""
    assert lift_deactivation("probe") is False  # the store in use is the read-only one
    answer = door()
    assert answer.status_code in (200, 201), answer.content
    user = User.objects.get()
    assert answer.data["user"]["id"] == str(user.pk)
    assert user.sessions.count() == 1
