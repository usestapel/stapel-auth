"""The consumer half of the projection and the account's status.

Payloads are the ones the issuer's observer really wrote to its outbox, and
they reach the copy through the handlers registered for the two topics
(``deliver_to_subscribers``, the bus consumer's own call), which reports a
handler that would be retried. One database plays both services: the issuer's
row is deleted between "emit" and "deliver" and the copy put in its place.
"""
import json
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from stapel_core.bus import Event
from stapel_core.comm.actions import deliver_to_subscribers
from stapel_core.comm.registry import action_registry
from stapel_core.django.jwt import deactivation, tombstone
from stapel_core.django.outbox.models import OutboxEvent
from stapel_core.gdpr.identity import anonymize_identity

from stapel_auth.activation import deactivate_user, reactivate_user
from stapel_auth.events import EVENT_USER_CREATED, EVENT_USER_UPDATED
from stapel_auth.projection import copies, handlers

User = get_user_model()
pytestmark = pytest.mark.django_db

REAL = {"email": "person@example.org", "phone": "+12025550143"}


@pytest.fixture(autouse=True)
def _clean():
    cache.clear()


class Fleet:
    """One account at the issuer, and its copy here."""

    def __init__(self, settings):
        self.settings = settings
        self.name = f"person_{uuid.uuid4().hex[:8]}"
        self.user = User.objects.create_user(username=self.name, password="x-password-1", **REAL)
        self.pk = self.user.pk
        self.sent = self._drain()

    def _drain(self):
        rows = OutboxEvent.objects.filter(topic__in=[EVENT_USER_CREATED, EVENT_USER_UPDATED]).order_by("pk")
        events = [json.loads(row.event_json) for row in rows]
        OutboxEvent.objects.all().delete()
        return events

    def issuer(self, act):
        """Run *act* on the issuer's row and return the one event it sent."""
        act(self.user)
        (event,) = self._drain()
        return event

    def copy(self, **fields):
        """Replace the issuer's row with the copy; None: no copy here."""
        with tombstone.shadow_rekey(self.pk):
            User.objects.filter(pk=self.pk).delete()
        if fields.get("absent"):
            return
        # In the consumer's mode: an issuer publishes what it saves.
        self.settings.JWT_CREATE_USERS_FROM_TOKEN = True
        User.objects.create_user(pk=self.pk, **{"username": self.name, **REAL, **fields})
        self.settings.JWT_CREATE_USERS_FROM_TOKEN = False
        OutboxEvent.objects.all().delete()

    def deliver(self, event):
        self.settings.JWT_CREATE_USERS_FROM_TOKEN = True
        try:
            envelope = Event.from_json(json.dumps(event))
            handled = action_registry.handlers(envelope.event_type)
            assert any(h.__module__ == handlers.__name__ for h in handled)
            return deliver_to_subscribers(envelope, handled)
        finally:
            self.settings.JWT_CREATE_USERS_FROM_TOKEN = False

    @property
    def row(self):
        return User.objects.filter(pk=self.pk).first()

    def identity(self):
        row = self.row
        return (row.username, row.email, row.phone)

    @property
    def real(self):
        return (self.name, REAL["email"], REAL["phone"])


@pytest.fixture
def fleet(settings):
    return Fleet(settings)


def _off(user):
    deactivate_user(user)


def _on(user):
    reactivate_user(user)


def _erase(user):
    anonymize_identity(user)


# ── the status, both ways ──


def test_the_status_follows_the_issuer_both_ways(fleet):
    off = fleet.issuer(_off)
    on = fleet.issuer(_on)
    fleet.copy()
    assert fleet.deliver(off) == []
    assert fleet.row.is_active is False
    assert fleet.deliver(off) == []  # a redelivery
    assert fleet.deliver(on) == []
    assert fleet.row.is_active is True
    assert fleet.identity() == fleet.real


@pytest.mark.parametrize("event_type", [EVENT_USER_CREATED, EVENT_USER_UPDATED])
def test_an_inactive_payload_makes_no_copy_and_raises_nothing(fleet, event_type):
    off = {**fleet.issuer(_off), "event_type": event_type}
    on = fleet.issuer(_on)
    fleet.copy(absent=True)
    assert fleet.deliver(off) == []
    assert fleet.row is None
    # The person comes back: the next event makes the copy.
    assert fleet.deliver(on) == []
    assert fleet.row.is_active is True and fleet.identity() == fleet.real


def test_an_inactive_payload_with_an_unusable_id_raises_nothing(fleet):
    off = fleet.issuer(_off)
    off["payload"]["user_id"] = "not-a-uuid"
    assert fleet.deliver(off) == []


def test_only_the_status_column_is_written(fleet):
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    off = fleet.issuer(_off)
    fleet.copy()
    with CaptureQueriesContext(connection) as seen:
        fleet.deliver(off)
    (write,) = [q["sql"] for q in seen if q["sql"].startswith("UPDATE")]
    assert "is_active" in write and "email" not in write and "username" not in write


# ── an event older than the copy ──


def test_no_identity_is_written_onto_an_inactive_copy(fleet):
    """An event from before the person removed the phone and changed the
    address, delivered to a copy that is inactive now."""
    old = fleet.sent[0]
    fleet.copy(email="new@example.org", phone=None, is_active=False)
    assert fleet.deliver(old) == []
    row = fleet.row
    assert (row.email, row.phone) == ("new@example.org", None)
    assert row.is_active is True  # its status is taken: the issuer's word


def test_an_inactive_copy_loses_privileges_and_gains_none(fleet):
    old = fleet.sent[0]
    fleet.copy(is_active=False, is_staff=True)
    fleet.deliver(old)
    assert fleet.row.is_staff is False

    old["payload"].update(is_staff=True, is_superuser=True)
    User.objects.filter(pk=fleet.pk).update(is_active=False)
    fleet.deliver(old)
    row = fleet.row
    assert (row.is_active, row.is_staff, row.is_superuser) == (True, False, False)


@pytest.mark.parametrize("publish", [deactivation.deactivate_user, tombstone.tombstone_user])
@pytest.mark.parametrize("copy", [{"is_active": False}, {"email": "new@example.org"}, {"absent": True}])
def test_an_active_event_older_than_the_published_end_is_ignored(fleet, publish, copy):
    old = fleet.sent[0]
    fleet.copy(**copy)
    before = User.objects.filter(pk=fleet.pk).values().first()
    publish(fleet.pk)
    assert fleet.deliver(old) == []
    assert User.objects.filter(pk=fleet.pk).values().first() == before


def test_an_unreadable_revocation_store_is_retried_not_dropped(fleet, monkeypatch):
    from stapel_core.core import revocation_store

    def down():
        raise ConnectionError("store down")

    created = fleet.sent[0]
    fleet.copy(absent=True)
    monkeypatch.setattr(revocation_store, "revocation_cache", down)
    assert [type(e) for e in fleet.deliver(created)] == [ConnectionError]


# ── erased accounts ──


def test_no_event_writes_identity_back_onto_an_erased_copy(fleet):
    created, off, on = fleet.sent[0], fleet.issuer(_off), fleet.issuer(_on)
    fleet.copy()
    anonymize_identity(fleet.row)
    cache.clear()  # the published markers have aged out
    erased = fleet.identity()
    for event in (created, off, on, {**created, "event_type": EVENT_USER_UPDATED}):
        assert fleet.deliver(event) == []
        assert fleet.identity() == erased
        assert fleet.row.is_active is False


def test_an_erased_payload_anonymises_the_copy_once(fleet):
    erased = fleet.issuer(_erase)
    assert copies.is_erased_payload(erased["payload"])
    fleet.copy(first_name="Real")
    assert fleet.deliver(erased) == []
    row, first = fleet.row, fleet.identity()
    assert copies.is_erased(row) and row.phone is None and row.first_name == "" and not row.is_active
    assert fleet.deliver(erased) == []
    assert fleet.identity() == first


def test_an_erased_payload_makes_no_copy(fleet):
    erased = fleet.issuer(_erase)
    fleet.copy(absent=True)
    assert fleet.deliver(erased) == []
    assert fleet.row is None


@pytest.mark.parametrize("claimed", [
    {"username": "deleted-by-mistake"},
    {"email": "x@deleted.invalid"},
])
def test_a_name_that_looks_erased_does_not_erase_a_copy(fleet, claimed):
    event = fleet.sent[0]
    event["payload"].update(claimed)
    fleet.copy()
    assert fleet.deliver(event) == []
    assert fleet.row.username == fleet.name and fleet.row.phone == REAL["phone"]


# ── what did not change ──


def test_an_active_event_still_syncs_an_active_copy(fleet):
    created = fleet.sent[0]
    fleet.copy(email="old@example.org")
    assert fleet.deliver(created) == []
    assert fleet.identity() == fleet.real


def test_a_status_that_is_no_boolean_is_refused(fleet):
    event = fleet.sent[0]
    event["payload"]["is_active"] = "false"
    fleet.copy()
    assert [type(e) for e in fleet.deliver(event)] == [ValueError]
    assert fleet.row.is_active is True


def test_the_issuer_ignores_its_own_events(fleet):
    off = fleet.issuer(_off)
    User.objects.filter(pk=fleet.pk).update(is_active=True)
    assert handlers.apply_user_projection(off["payload"]) is None
    assert fleet.row.is_active is True
