"""The cross-code lockout is configured, and the OTP 400 never contradicts it.

Two independent counters answer wrong codes: the code's own budget
(``OTP_MAX_ATTEMPTS``, 422) and ``LockoutService`` (423). The lockout's tiers
used to be class constants, so a host that raised ``OTP_MAX_ATTEMPTS`` was told
``attempts_remaining: 99999`` and locked on the fifth wrong code. Pinned here:

* the defaults equal the old constants;
* custom tiers and a disabled lockout are honoured by every caller;
* ``attempts_remaining`` is the smaller of the two distances;
* ``stapel_auth.E033`` rejects malformed settings.
"""
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth.checks import (
    E033_LOCKOUT_SETTINGS_INVALID,
    W018_PASSWORD_DOORS_WITHOUT_LOCKOUT,
    check_lockout_settings,
    check_password_doors_have_a_lockout,
)
from stapel_auth.conf import DEFAULTS, auth_settings
from stapel_auth.security.services import FailureOutcome, LockoutService

pytestmark = pytest.mark.django_db

User = get_user_model()

#: The class constants this module shipped before the settings existed.
OLD_THRESHOLDS = [(5, 15 * 60), (10, 60 * 60), (20, 24 * 60 * 60)]
OLD_WINDOW = 60 * 60

_PW = "lockout-settings-pass-9"


@pytest.fixture(autouse=True)
def _reload():
    auth_settings.reload()
    yield
    auth_settings.reload()


def _email():
    return f"lock_{uuid.uuid4().hex[:10]}@example.com"


def _wrong_email_codes(client, email, n):
    return [
        client.post(reverse("email_verify"), {"email": email, "code": "9999"})
        for _ in range(n)
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Defaults
# ─────────────────────────────────────────────────────────────────────────────


def test_defaults_equal_the_old_constants():
    assert [tuple(t) for t in DEFAULTS["LOCKOUT_THRESHOLDS"]] == OLD_THRESHOLDS
    assert DEFAULTS["LOCKOUT_WINDOW"] == OLD_WINDOW
    assert [tuple(t) for t in LockoutService.thresholds()] == OLD_THRESHOLDS
    assert LockoutService.window() == OLD_WINDOW


def test_default_tiers_lock_at_5_10_20_with_the_old_durations():
    ident = _email()
    durations = {}
    for n in range(1, 22):
        outcome = LockoutService.register_failure(ident)
        if outcome.lockout_seconds:
            durations[n] = outcome.lockout_seconds
    assert durations == {5: 900, 6: 900, 7: 900, 8: 900, 9: 900,
                         10: 3600, 11: 3600, 12: 3600, 13: 3600, 14: 3600,
                         15: 3600, 16: 3600, 17: 3600, 18: 3600, 19: 3600,
                         20: 86400, 21: 86400}


def test_default_counter_window_is_an_hour():
    from django.core.cache import cache

    ident = _email()
    LockoutService.record_failure(ident)
    key, _ = LockoutService._keys(ident)
    ttl = cache.ttl(key) if hasattr(cache, "ttl") else None
    if ttl is None:  # LocMemCache has no ttl(); read the expiry directly
        import time

        expiry = cache._expire_info[cache.make_and_validate_key(key)]
        ttl = expiry - time.time()
    assert OLD_WINDOW - 5 <= ttl <= OLD_WINDOW


def test_lockout_thresholds_never_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("LOCKOUT_THRESHOLDS", "")
    auth_settings.reload()
    assert [tuple(t) for t in LockoutService.thresholds()] == OLD_THRESHOLDS


def test_lockout_window_never_comes_from_the_environment(monkeypatch):
    """LOCKOUT_WINDOW=1 in a pod would forget every failure after a second."""
    monkeypatch.setenv("LOCKOUT_WINDOW", "1")
    auth_settings.reload()
    assert LockoutService.window() == OLD_WINDOW


class _Clock:
    """The cache's clock (both where expiries are set and where they are
    checked), moved forward on demand."""

    def __init__(self):
        import time as real

        self._real = real
        self.offset = 0

    def time(self):
        return self._real.time() + self.offset


@pytest.mark.parametrize("window,locked_after_61s", [(60, False), (600, True)])
def test_lockout_window_decides_when_the_count_resets(window, locked_after_61s, monkeypatch):
    from django.core.cache.backends import base, locmem

    clock = _Clock()
    monkeypatch.setattr(locmem, "time", clock)
    monkeypatch.setattr(base, "time", clock)
    with override_settings(
        STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ((2, 30),), "LOCKOUT_WINDOW": window}
    ):
        ident = _email()
        assert LockoutService.register_failure(ident).lockout_seconds is None
        clock.offset = 61
        second = LockoutService.register_failure(ident)
        assert (second.lockout_seconds is not None) is locked_after_61s
        if not locked_after_61s:
            assert second.attempts_before_lock == 1  # count restarted at 1


# ─────────────────────────────────────────────────────────────────────────────
# Deprecated class attributes
# ─────────────────────────────────────────────────────────────────────────────


def test_class_attributes_are_gone():
    assert not hasattr(LockoutService, "THRESHOLDS")
    assert not hasattr(LockoutService, "WINDOW")


def test_assigned_thresholds_attribute_is_honoured_with_a_warning(monkeypatch):
    monkeypatch.setattr(LockoutService, "THRESHOLDS", [(2, 60)], raising=False)
    with pytest.warns(DeprecationWarning, match="LOCKOUT_THRESHOLDS"):
        assert LockoutService.thresholds() == ((2, 60),)
    ident = _email()
    with pytest.warns(DeprecationWarning):
        assert LockoutService.register_failure(ident).lockout_seconds is None
        assert LockoutService.register_failure(ident).lockout_seconds == 60


def test_assigned_window_attribute_is_honoured_with_a_warning(monkeypatch):
    monkeypatch.setattr(LockoutService, "WINDOW", 120, raising=False)
    with pytest.warns(DeprecationWarning, match="LOCKOUT_WINDOW"):
        assert LockoutService.window() == 120


def test_attribute_equal_to_the_old_default_is_silent(monkeypatch, recwarn):
    monkeypatch.setattr(LockoutService, "THRESHOLDS", list(OLD_THRESHOLDS), raising=False)
    monkeypatch.setattr(LockoutService, "WINDOW", OLD_WINDOW, raising=False)
    with override_settings(STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ((2, 60),), "LOCKOUT_WINDOW": 99}):
        assert LockoutService.thresholds() == ((2, 60),)
        assert LockoutService.window() == 99
    assert not [w for w in recwarn if issubclass(w.category, DeprecationWarning)]


# ─────────────────────────────────────────────────────────────────────────────
# attempts_before_lock / clamp_remaining
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "count,expected", [(0, 5), (1, 4), (4, 1), (5, 1), (6, 1), (9, 1), (10, 1), (19, 1), (20, 1), (50, 1)]
)
def test_attempts_before_lock_on_defaults(count, expected):
    assert LockoutService.attempts_before_lock(count) == expected


@override_settings(STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ((3, 60), (6, 600))})
def test_every_failure_past_the_first_tier_locks_and_says_so():
    """attempts_before_lock must match what apply_lockout actually does."""
    ident = _email()
    outcomes = [LockoutService.register_failure(ident) for _ in range(7)]
    assert [o.lockout_seconds for o in outcomes] == [None, None, 60, 60, 60, 600, 600]
    for o in outcomes:
        if o.attempts_before_lock == 1:
            continue
        assert o.lockout_seconds is None
    # Whenever it says 1, the very next failure locks.
    for count in range(0, 7):
        if LockoutService.attempts_before_lock(count) == 1:
            assert LockoutService.apply_lockout(_email(), count + 1) is not None


@override_settings(STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ()})
def test_attempts_before_lock_is_none_when_disabled():
    assert LockoutService.attempts_before_lock(3) is None


def test_disabling_releases_a_lock_taken_before():
    ident = _email()
    for _ in range(5):
        LockoutService.register_failure(ident)
    assert LockoutService.check(ident)[0] is True
    with override_settings(STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ()}):
        assert LockoutService.check(ident) == (False, 0)


def test_clamp_remaining_takes_the_smaller():
    assert LockoutService.clamp_remaining(99999, FailureOutcome(None, 4)) == 4
    assert LockoutService.clamp_remaining(2, FailureOutcome(None, 4)) == 2
    assert LockoutService.clamp_remaining(7, FailureOutcome(None, None)) == 7
    assert LockoutService.clamp_remaining(None, FailureOutcome(None, 4)) is None


# ─────────────────────────────────────────────────────────────────────────────
# Email and phone verify
# ─────────────────────────────────────────────────────────────────────────────


class TestEmailVerify:
    def test_defaults_single_code_reports_the_same_numbers_as_before(self):
        client = APIClient()
        email = _email()
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        resps = _wrong_email_codes(client, email, 4)
        assert [r.data["params"]["attempts_remaining"] for r in resps] == [4, 3, 2, 1]

    @override_settings(STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 100000})
    def test_budget_far_above_the_lockout_reports_the_lockout(self):
        """The reported defect: 99999 promised, 423 on the fifth."""
        client = APIClient()
        email = _email()
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        resps = _wrong_email_codes(client, email, 5)
        assert [r.status_code for r in resps] == [400, 400, 400, 400, 423]
        assert [r.data["params"]["attempts_remaining"] for r in resps[:4]] == [4, 3, 2, 1]

    @override_settings(STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 3})
    def test_budget_nearer_than_the_lockout_reports_the_budget(self):
        client = APIClient()
        email = _email()
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        resps = _wrong_email_codes(client, email, 3)
        assert [r.status_code for r in resps] == [400, 400, 422]
        assert [r.data["params"]["attempts_remaining"] for r in resps[:2]] == [2, 1]

    @override_settings(STAPEL_AUTH={"OTP_RESEND_COOLDOWN": 0})
    def test_re_requested_code_reports_the_nearer_lockout(self):
        client = APIClient()
        email = _email()
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        _wrong_email_codes(client, email, 3)
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        resp = _wrong_email_codes(client, email, 1)[0]
        # A fresh code has 4 left, the lockout only 1.
        assert resp.status_code == 400
        assert resp.data["params"]["attempts_remaining"] == 1
        assert _wrong_email_codes(client, email, 1)[0].status_code == 423

    @override_settings(
        STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 1000, "LOCKOUT_THRESHOLDS": ((2, 120),)}
    )
    def test_custom_thresholds_are_honoured(self):
        client = APIClient()
        email = _email()
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        first, second = _wrong_email_codes(client, email, 2)
        assert first.status_code == 400
        assert first.data["params"]["attempts_remaining"] == 1
        assert second.status_code == 423
        assert second.data["params"]["retry_after_minutes"] == 2

    @override_settings(
        STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 1000, "LOCKOUT_THRESHOLDS": ()}
    )
    def test_disabled_lockout_never_locks_and_reports_the_budget(self):
        client = APIClient()
        email = _email()
        assert client.post(reverse("email_request"), {"email": email}).status_code == 200
        resps = _wrong_email_codes(client, email, 25)
        assert {r.status_code for r in resps} == {400}
        assert resps[-1].data["params"]["attempts_remaining"] == 1000 - 25
        key, lock = LockoutService._keys(email)
        from django.core.cache import cache

        assert cache.get(key) is None and cache.get(lock) is None
        # The right code still works.
        ok = client.post(reverse("email_verify"), {"email": email, "code": "0000"})
        assert ok.status_code == 200, ok.content


class TestPhoneVerify:
    def _wrong(self, client, phone, n):
        return [
            client.post(reverse("phone_verify"), {"phone": phone, "code": "9999"})
            for _ in range(n)
        ]

    @override_settings(STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 100000})
    def test_budget_far_above_the_lockout_reports_the_lockout(self):
        client = APIClient()
        phone = "+12025550141"
        assert client.post(reverse("phone_request"), {"phone": phone}).status_code == 200
        resps = self._wrong(client, phone, 5)
        assert [r.status_code for r in resps] == [400, 400, 400, 400, 423]
        assert [r.data["params"]["attempts_remaining"] for r in resps[:4]] == [4, 3, 2, 1]

    @override_settings(STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 2})
    def test_budget_nearer_than_the_lockout_reports_the_budget(self):
        client = APIClient()
        phone = "+12025550142"
        assert client.post(reverse("phone_request"), {"phone": phone}).status_code == 200
        resps = self._wrong(client, phone, 2)
        assert [r.status_code for r in resps] == [400, 422]
        assert resps[0].data["params"]["attempts_remaining"] == 1

    @override_settings(
        STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 1000, "LOCKOUT_THRESHOLDS": ((3, 60), (6, 600))}
    )
    def test_custom_thresholds_are_honoured(self):
        client = APIClient()
        phone = "+12025550143"
        assert client.post(reverse("phone_request"), {"phone": phone}).status_code == 200
        resps = self._wrong(client, phone, 3)
        assert [r.status_code for r in resps] == [400, 400, 423]
        assert [r.data["params"]["attempts_remaining"] for r in resps[:2]] == [2, 1]
        assert resps[2].data["params"]["retry_after_minutes"] == 1

    @override_settings(
        STAPEL_AUTH={"OTP_MAX_ATTEMPTS": 1000, "LOCKOUT_THRESHOLDS": []}
    )
    def test_disabled_lockout_never_locks(self):
        client = APIClient()
        phone = "+12025550144"
        assert client.post(reverse("phone_request"), {"phone": phone}).status_code == 200
        resps = self._wrong(client, phone, 25)
        assert {r.status_code for r in resps} == {400}
        assert resps[-1].data["params"]["attempts_remaining"] == 975


# ─────────────────────────────────────────────────────────────────────────────
# The other callers: /password/login/, legacy /token/, /totp/challenge/verify/
# ─────────────────────────────────────────────────────────────────────────────


def _user():
    return User.objects.create_user(
        email=_email(),
        username=f"lock_{uuid.uuid4().hex[:10]}",
        password=_PW,
        is_email_verified=True,
        auth_type="email",
    )


def _password_login(client, user, password):
    return client.post(
        reverse("password_login"),
        {"login": user.username, "password": password},
        format="json",
    )


def _legacy_token(client, user, password):
    return client.post(
        reverse("token_obtain_pair"),
        {"username": user.username, "password": password},
        format="json",
    )


_PASSWORD_DOORS = [_password_login, _legacy_token]
_OPEN = {"AUTH_PASSWORD_LOGIN": True, "AUTH_LEGACY_TOKEN_LOGIN": True}


@pytest.mark.parametrize("door", _PASSWORD_DOORS)
def test_password_doors_honour_custom_thresholds(door, settings):
    settings.URL_PREFIX = ""
    with override_settings(STAPEL_AUTH={**_OPEN, "LOCKOUT_THRESHOLDS": ((2, 60),)}):
        client, user = APIClient(), _user()
        assert door(client, user, "wrong").status_code == 401
        assert door(client, user, "wrong").status_code == 423
        assert door(client, user, _PW).status_code == 423


@pytest.mark.parametrize("door", _PASSWORD_DOORS)
def test_password_doors_with_lockout_disabled(door, settings):
    settings.URL_PREFIX = ""
    with override_settings(STAPEL_AUTH={**_OPEN, "LOCKOUT_THRESHOLDS": ()}):
        client, user = APIClient(), _user()
        for _ in range(25):
            assert door(client, user, "wrong").status_code == 401
        assert door(client, user, _PW).status_code == 200


@pytest.mark.parametrize("door", _PASSWORD_DOORS)
def test_password_doors_keep_the_default_fifth_failure_lock(door, settings):
    settings.URL_PREFIX = ""
    with override_settings(STAPEL_AUTH=_OPEN):
        client, user = APIClient(), _user()
        codes = [door(client, user, "wrong").status_code for _ in range(5)]
        assert codes == [401, 401, 401, 401, 423]


class TestTotpChallenge:
    def _setup(self):
        import pyotp

        from stapel_auth.mfa.services import TOTPService

        user = _user()
        secret = TOTPService.setup(user)["secret"]
        TOTPService.confirm(user, pyotp.TOTP(secret).now())
        good = pyotp.TOTP(secret).now()
        wrong = str((int(good) + 1) % 1000000).zfill(6)
        return TOTPService.create_challenge(str(user.id)), wrong

    def _post(self, client, token, code):
        return client.post(
            reverse("totp_challenge_verify"), {"challenge_token": token, "code": code}
        )

    @override_settings(STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ((2, 60),)})
    def test_custom_thresholds_are_honoured(self):
        client = APIClient()
        token, wrong = self._setup()
        assert self._post(client, token, wrong).status_code == 400
        assert self._post(client, token, wrong).status_code == 423

    @override_settings(STAPEL_AUTH={"LOCKOUT_THRESHOLDS": ()})
    def test_disabled_lockout_never_answers_423(self):
        client = APIClient()
        token, wrong = self._setup()
        codes = {self._post(client, token, wrong).status_code for _ in range(6)}
        assert 423 not in codes


# ─────────────────────────────────────────────────────────────────────────────
# System check E033
# ─────────────────────────────────────────────────────────────────────────────


def _e033(**overrides):
    with override_settings(STAPEL_AUTH=overrides):
        auth_settings.reload()
        return [e for e in check_lockout_settings() if e.id == E033_LOCKOUT_SETTINGS_INVALID]


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"LOCKOUT_THRESHOLDS": ()},
        {"LOCKOUT_THRESHOLDS": []},
        {"LOCKOUT_THRESHOLDS": [[3, 60], [7, 600]]},
        {"LOCKOUT_WINDOW": 1},
    ],
)
def test_e033_accepts_valid_settings(overrides):
    assert _e033(**overrides) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"LOCKOUT_THRESHOLDS": ((10, 60), (5, 600))},
        {"LOCKOUT_THRESHOLDS": ((5, 60), (5, 600))},
        {"LOCKOUT_THRESHOLDS": ((0, 60),)},
        {"LOCKOUT_THRESHOLDS": ((5, 0),)},
        {"LOCKOUT_THRESHOLDS": ((5, -1),)},
        {"LOCKOUT_THRESHOLDS": ((5, "60"),)},
        {"LOCKOUT_THRESHOLDS": ((True, 60),)},
        {"LOCKOUT_THRESHOLDS": ((5, 60, 1),)},
        {"LOCKOUT_THRESHOLDS": (5, 60)},
        {"LOCKOUT_THRESHOLDS": "5:60"},
        {"LOCKOUT_THRESHOLDS": None},
        {"LOCKOUT_THRESHOLDS": {(5, 60)}},
        {"LOCKOUT_THRESHOLDS": frozenset({(5, 60)})},
        {"LOCKOUT_THRESHOLDS": ((n, 60) for n in (5, 10))},
        {"LOCKOUT_WINDOW": 0},
        {"LOCKOUT_WINDOW": -5},
        {"LOCKOUT_WINDOW": "3600"},
    ],
)
def test_e033_rejects_malformed_settings(overrides):
    errors = _e033(**overrides)
    assert len(errors) == 1, errors


# ─────────────────────────────────────────────────────────────────────────────
# System check W018
# ─────────────────────────────────────────────────────────────────────────────


def _w018(**overrides):
    with override_settings(STAPEL_AUTH=overrides):
        auth_settings.reload()
        return [
            w for w in check_password_doors_have_a_lockout()
            if w.id == W018_PASSWORD_DOORS_WITHOUT_LOCKOUT
        ]


_DOORS_OFF = {"AUTH_PASSWORD_LOGIN": False, "AUTH_LEGACY_TOKEN_LOGIN": False}


@pytest.mark.parametrize(
    "overrides",
    [
        {**_DOORS_OFF, "LOCKOUT_THRESHOLDS": (), "AUTH_PASSWORD_LOGIN": True},
        {**_DOORS_OFF, "LOCKOUT_THRESHOLDS": [], "AUTH_LEGACY_TOKEN_LOGIN": True},
        {"LOCKOUT_THRESHOLDS": (), "AUTH_PASSWORD_LOGIN": True, "AUTH_LEGACY_TOKEN_LOGIN": True},
    ],
)
def test_w018_fires_when_a_password_door_has_no_lockout(overrides):
    assert len(_w018(**overrides)) == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {**_DOORS_OFF, "LOCKOUT_THRESHOLDS": ()},
        {**_DOORS_OFF, "AUTH_PASSWORD_LOGIN": True},
        {**_DOORS_OFF, "AUTH_PASSWORD_LOGIN": True, "LOCKOUT_THRESHOLDS": ((2, 60),)},
    ],
)
def test_w018_quiet_otherwise(overrides):
    assert _w018(**overrides) == []
