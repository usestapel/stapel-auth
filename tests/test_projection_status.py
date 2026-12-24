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
from django.core.management import call_command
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

    def deliver(self, event, declared=True):
        """*declared*: the consumer's JWT_CREATE_USERS_FROM_TOKEN; None: not
        in its settings."""
        if declared is None:
            del self.settings.JWT_CREATE_USERS_FROM_TOKEN
        else:
            self.settings.JWT_CREATE_USERS_FROM_TOKEN = declared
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


@pytest.fixture
def unapplied(caplog):
    """What an operator sees: ``([(metric, labels)], [warning])`` so far, the
    metric under the name its backend gets."""
    from stapel_core.observability import metrics
    from stapel_core.observability.backends import NoopMetricsBackend

    counted = []

    class Recorder(NoopMetricsBackend):
        def counter(self, name, value=1.0, labels=None, **kwargs):
            if "user_projection" in name:
                counted.append((name, dict(labels or {}), value))

    metrics.set_backend(Recorder())
    yield lambda: (
        counted,
        [r.getMessage() for r in caplog.records if r.name == handlers.__name__ and r.levelname == "WARNING"],
    )
    metrics.set_backend(None)


def _values(fleet):
    return User.objects.filter(pk=fleet.pk).values().first()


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


# ── what an operator sees ──

METRIC = "stapel_auth_user_projection_unapplied_total"


@pytest.mark.parametrize("copy", [{"is_active": False}, {}, {"absent": True}])
def test_an_ignored_event_is_reported(fleet, unapplied, copy):
    old = fleet.sent[0]
    fleet.copy(**copy)
    deactivation.deactivate_user(fleet.pk)
    assert fleet.deliver(old) == []
    key = "user_projection_event_ignored"
    counted, (warning,) = unapplied()
    assert counted == [(METRIC, {"reason": key}, 1)]
    assert warning.startswith(f"{key} user={fleet.pk}")
    assert REAL["email"] not in warning and REAL["phone"] not in warning


def test_an_unreadable_store_is_reported(fleet, unapplied, monkeypatch):
    from stapel_core.core import revocation_store

    def down():
        raise ConnectionError("store down")

    created = fleet.sent[0]
    fleet.copy(email="old@example.org")
    before = _values(fleet)
    monkeypatch.setattr(revocation_store, "revocation_cache", down)
    assert [type(e) for e in fleet.deliver(created)] == [ConnectionError]
    assert _values(fleet) == before
    key = "user_projection_store_unreadable"
    counted, (warning,) = unapplied()
    assert counted == [(METRIC, {"reason": key}, 1)]
    assert warning.startswith(f"{key} user={fleet.pk}")


def test_an_applied_event_reports_nothing(fleet, unapplied):
    created, off, on = fleet.sent[0], fleet.issuer(_off), fleet.issuer(_on)
    fleet.copy()
    for event in (created, off, on):
        assert fleet.deliver(event) == []
    # The issuer has ended the account and the event says so too: not a loss.
    deactivation.deactivate_user(fleet.pk)
    assert fleet.deliver(off) == []
    assert unapplied() == ([], [])


# ── a payload that does not say ──


@pytest.fixture
def silent(fleet):
    """An event of an issuer that does not send ``is_active``: it says nothing
    about the status, so it never moves it. An active or missing copy is
    synced as from a token; an inactive one is left exactly as it is."""
    event = fleet.sent[0]
    del event["payload"]["is_active"]
    return event


def test_without_a_status_an_active_copy_is_synced(fleet, silent):
    fleet.copy(email="old@example.org")
    assert fleet.deliver(silent) == []
    assert fleet.identity() == fleet.real and fleet.row.is_active is True


def test_without_a_status_a_missing_copy_is_made(fleet, silent):
    fleet.copy(absent=True)
    assert fleet.deliver(silent) == []
    assert fleet.identity() == fleet.real and fleet.row.is_active is True


def test_without_a_status_an_inactive_copy_is_left_alone(fleet, silent):
    fleet.copy(email="old@example.org", is_active=False, is_staff=True)
    before = _values(fleet)
    assert fleet.deliver(silent) == []
    assert _values(fleet) == before


def test_without_a_status_a_published_end_still_counts(fleet, silent, unapplied):
    fleet.copy(email="old@example.org")
    before = _values(fleet)
    deactivation.deactivate_user(fleet.pk)
    assert fleet.deliver(silent) == []
    assert _values(fleet) == before
    assert [labels["reason"] for _, labels, _ in unapplied()[0]] == ["user_projection_event_ignored"]


# ── a reactivation that never arrived ──


def test_a_lost_reactivation_is_announced_again(fleet):
    """The remedy MODULE.md gives: save the account with its flag, then
    announce it. The save has to lift the published end although the flag does
    not change, or the copy would ignore the announcement."""
    off = fleet.issuer(_off)
    fleet.issuer(_on)  # lost
    deactivation.deactivate_user(fleet.pk)  # and the store still says ended

    fleet.user.is_active = True
    fleet.user.save(update_fields=["is_active"])
    assert not deactivation.is_user_deactivated(fleet.pk)
    fleet._drain()
    call_command("emit_user_projection", verbosity=0)
    (again,) = fleet._drain()

    fleet.copy()
    assert fleet.deliver(off) == []
    assert fleet.row.is_active is False
    assert fleet.deliver(again) == []
    assert fleet.row.is_active is True and fleet.identity() == fleet.real


# ── erased accounts ──


def _refill(fleet):
    """An erased copy whose other columns an earlier release wrote back."""
    anonymize_identity(fleet.row)
    User.objects.filter(pk=fleet.pk).update(**REAL, is_staff=True, is_superuser=True)
    cache.clear()
    assert copies.is_erased(fleet.row) and not copies.erased_clean(fleet.row)


def test_the_erased_event_repairs_a_refilled_copy(fleet):
    erased = fleet.issuer(_erase)
    fleet.copy()
    _refill(fleet)
    assert fleet.deliver(erased) == []
    row = fleet.row
    assert copies.erased_clean(row)
    assert (row.phone, row.is_active, row.is_staff, row.is_superuser) == (None, False, False, False)
    assert row.email != REAL["email"]
    # Clean now: a redelivery changes no column.
    before = _values(fleet)
    assert fleet.deliver(erased) == []
    assert _values(fleet) == before


def test_no_event_touches_a_clean_erased_copy(fleet):
    created, off, on, erased = fleet.sent[0], fleet.issuer(_off), fleet.issuer(_on), fleet.issuer(_erase)
    created["payload"].update(is_staff=True, is_superuser=True)
    fleet.copy()
    anonymize_identity(fleet.row)
    cache.clear()
    before = _values(fleet)
    for event in (created, off, on, erased):
        assert fleet.deliver(event) == []
        assert _values(fleet) == before


def test_a_refilled_copy_only_loses_with_any_other_event(fleet):
    """An event that is not in erased shape cannot say the account is erased:
    privileges and status go down, the rest waits for one that can."""
    off = fleet.issuer(_off)
    fleet.copy()
    _refill(fleet)
    User.objects.filter(pk=fleet.pk).update(is_active=True)
    name = fleet.row.username
    assert fleet.deliver(off) == []
    row = fleet.row
    assert (row.is_active, row.is_staff, row.is_superuser) == (False, False, False)
    assert (row.username, row.email) == (name, REAL["email"])


def test_an_active_account_with_an_erased_looking_name_is_demoted(fleet):
    demoted = fleet.sent[0]
    name = f"deleted-{uuid.uuid4().hex}"
    demoted["payload"].update(username=name, is_staff=False, is_superuser=False)
    fleet.copy(username=name, is_staff=True, is_superuser=True)
    assert fleet.deliver(demoted) == []
    row = fleet.row
    assert (row.is_active, row.is_staff, row.is_superuser) == (True, False, False)
    assert fleet.identity() == (name, REAL["email"], REAL["phone"])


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


# ── guest status and privileges ──


# Not (None, False): this process has stapel_auth, whose own receiver keeps a
# registered account; a service with copies does not install it.
@pytest.mark.parametrize("declared, copy_is_guest", [(True, True), (True, False), (None, True)])
def test_an_event_decides_whether_a_copy_is_a_guest(settings, monkeypatch, declared, copy_is_guest):
    """Both ways, and also in a service that does not say it mirrors accounts:
    an event is the issuer's word, unlike a token."""
    if declared is None:
        del settings.JWT_CREATE_USERS_FROM_TOKEN
    else:
        settings.JWT_CREATE_USERS_FROM_TOKEN = declared
    states = {True: "anonymous", False: "email"}
    row = User.objects.create(
        username="mirrored", is_anonymous=copy_is_guest, auth_type=states[copy_is_guest]
    )
    told = not copy_is_guest
    monkeypatch.setattr(copies, "holds_copies", lambda: True)
    handlers.apply_user_projection({
        "user_id": str(row.pk), "username": row.username, "is_active": True,
        "is_anonymous": told, "auth_type": states[told],
    })
    row.refresh_from_db()
    assert (row.is_anonymous, row.auth_type) == (told, states[told])


def test_an_event_raises_privileges_where_a_token_may_not(settings):
    settings.JWT_CREATE_USERS_FROM_TOKEN = True
    settings.STAPEL_JWT_TOKEN_MAY_RAISE_PRIVILEGES = False
    row = User.objects.create(username="mirrored", auth_type="email")
    handlers.apply_user_projection({
        "user_id": str(row.pk), "username": row.username, "is_active": True,
        "is_staff": True, "is_superuser": False,
    })
    row.refresh_from_db()
    assert row.is_staff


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


# ── copies or originals ──


def test_an_undeclared_setting_leaves_the_issuers_rows_alone(fleet):
    """Both apps in one process: queued events that describe an earlier state
    reach the original row after the person has signed in again."""
    from stapel_auth.models import UserSession
    from stapel_auth.sessions.guard import SessionPath
    from stapel_auth.sessions.views import _issue_session_tokens

    created, off, on = fleet.sent[0], fleet.issuer(_off), fleet.issuer(_on)
    tombstoned = f"deleted-{uuid.uuid4().hex}"
    erased = json.loads(json.dumps(off))
    erased["payload"].update(username=tombstoned, email=f"{tombstoned}@deleted.invalid", phone=None)
    assert copies.is_erased_payload(erased["payload"])
    _issue_session_tokens(fleet.row, None, path=SessionPath.PASSWORD)
    OutboxEvent.objects.all().delete()

    def state():
        return (
            _values(fleet), list(UserSession.objects.order_by("pk").values()),
            deactivation.is_user_deactivated(fleet.pk), tombstone.is_user_tombstoned(fleet.pk),
            OutboxEvent.objects.count(),
        )

    before = state()
    assert before[0]["is_active"] is True and before[1][0]["is_revoked"] is False and before[2:] == (False, False, 0)
    for event in (off, erased, on, created):
        assert fleet.deliver(event, declared=None) == []
        assert state() == before


@pytest.mark.parametrize("declared, issuer_app, applied", [
    (None, True, False), (None, False, True), (True, True, True), (True, False, True), (False, False, False),
])
def test_the_setting_decides_and_then_the_installed_apps(fleet, monkeypatch, declared, issuer_app, applied):
    from django.apps import apps

    off = fleet.issuer(_off)
    fleet.copy()
    installed = apps.is_installed
    monkeypatch.setattr(apps, "is_installed", lambda name: issuer_app if name == "stapel_auth" else installed(name))
    assert fleet.deliver(off, declared=declared) == []
    assert fleet.row.is_active is not applied


def test_the_issuer_ignores_its_own_events(fleet):
    off = fleet.issuer(_off)
    User.objects.filter(pk=fleet.pk).update(is_active=True)
    assert handlers.apply_user_projection(off["payload"]) is None
    assert fleet.row.is_active is True
