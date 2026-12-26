"""The limits on an e-mail address are counted per mailbox: letter case and
surrounding whitespace make no difference, as in the account lookup
(``accounts.fold_address``). A code answers to the spelling it was asked with."""

from unittest.mock import patch

import pytest
from django.urls import reverse
from rest_framework.test import APIClient

from stapel_auth.accounts import fold_address
from stapel_auth.magic_link.services import MagicLinkService
from stapel_auth.otp.services import (
    EmailVerificationService,
    PhoneVerificationService,
    email_code_store,
)
from stapel_auth.security.services import LockoutService

pytestmark = pytest.mark.django_db

SPELLINGS = [
    "someone@example.com",
    "Someone@Example.com",
    "SOMEONE@EXAMPLE.COM",
    " someone@example.com ",
    "someone@EXAMPLE.com",
]
OTHERS = ["someone+tag@example.com", "some.one@example.com", "someone@example.org"]


def ask(route, email, **more):
    return APIClient().post(reverse(route), {"email": email, **more}, format="json")


def key(answer):
    return answer.json().get("localizable_error")


@pytest.fixture
def options(settings):
    def set_options(**values):
        settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, **values}

    return set_options


def test_the_spellings_share_one_cooldown(options):
    options(OTP_RESEND_COOLDOWN=600, OTP_RATE_LIMIT_PER_HOUR=0)
    assert ask("email_request", SPELLINGS[1]).status_code == 200
    for email in SPELLINGS:
        assert key(ask("email_request", email)) == "error.429.rate_limit", email
    for email in OTHERS:
        assert ask("email_request", email).status_code == 200, email


def test_the_spellings_share_one_hourly_budget(options):
    options(OTP_RESEND_COOLDOWN=0, OTP_RATE_LIMIT_PER_HOUR=3)
    answers = [ask("email_request", email).status_code for email in SPELLINGS]
    assert answers == [200, 200, 200, 429, 429]
    for email in OTHERS:
        assert ask("email_request", email).status_code == 200, email


def test_the_claim_of_a_send_is_per_mailbox(options):
    """The atomic half of the cooldown, with the read half blind."""
    options(OTP_RESEND_COOLDOWN=600, OTP_RATE_LIMIT_PER_HOUR=0)
    with patch.object(type(email_code_store), "send_wait", return_value=0):
        assert ask("email_request", SPELLINGS[0]).status_code == 200
        assert key(ask("email_request", SPELLINGS[1])) == "error.429.rate_limit"


def test_the_spellings_share_one_guess_budget_and_one_block(options):
    options(LOCKOUT_THRESHOLDS=[], OTP_MAX_ATTEMPTS=3)
    service = EmailVerificationService()
    assert service.send_verification_code(SPELLINGS[0])
    for email in SPELLINGS[1:4]:
        service.verify_code(email, "999999")
    assert service.verify_code(SPELLINGS[0], "999999")["error"] == "blocked"
    for email in SPELLINGS:
        assert email_code_store.blocked_for(email) > 0, email
        assert service.verify_code(email, "999999")["error"] == "blocked", email
    for email in OTHERS:
        assert not email_code_store.blocked_for(email), email


def test_the_spellings_share_one_lockout_counter(options):
    options(LOCKOUT_THRESHOLDS=[(3, 600)])
    for email in SPELLINGS[:3]:
        LockoutService.register_failure(email)
    for email in SPELLINGS:
        assert LockoutService.check(email)[0], email
    for email in OTHERS:
        assert not LockoutService.check(email)[0], email
    LockoutService.clear(SPELLINGS[1])
    assert not LockoutService.check(SPELLINGS[0])[0]


def test_a_username_keeps_its_letter_case_in_the_lockout(options):
    options(LOCKOUT_THRESHOLDS=[(1, 600)])
    LockoutService.register_failure("Someone")
    assert LockoutService.check("Someone")[0]
    assert not LockoutService.check("someone")[0]


def test_the_spellings_share_one_magic_link_budget(options):
    options(MAGIC_LINK_RATE_LIMIT_PER_HOUR=2)
    assert [MagicLinkService.spend_rate(email) for email in SPELLINGS[:4]] == [
        True, True, False, False,
    ]


def test_a_code_answers_to_the_spelling_it_was_asked_with(options):
    options(OTP_RESEND_COOLDOWN=0, OTP_RATE_LIMIT_PER_HOUR=0)
    assert ask("email_request", "Someone@Example.com").status_code == 200
    other = ask("email_verify", "someone@example.com", code="0000")
    assert key(other) == "error.400.code_expired"
    same = ask("email_verify", "Someone@Example.com", code="0000")
    assert same.status_code == 200, same.content


def test_two_live_codes_of_one_mailbox_are_spent_separately(options):
    options(OTP_RESEND_COOLDOWN=0, OTP_RATE_LIMIT_PER_HOUR=0)
    service = EmailVerificationService()
    for email in SPELLINGS[:2]:
        assert service.send_verification_code(email)
    for email in SPELLINGS[:2]:
        assert service.verify_code(email, "0000") == {"success": True}
        assert service.verify_code(email, "0000") == {"error": "expired"}


def test_the_keys_of_a_folded_address_are_the_ones_of_before():
    """What counts for such an address at the upgrade keeps counting."""
    from stapel_core.verification.codes import OneTimeCodeStore

    plain, email = OneTimeCodeStore("otp_email"), SPELLINGS[0]
    for name in ("_code_key", "_block_key", "_cooldown_key", "_sends_key"):
        assert getattr(email_code_store, name)(email) == getattr(plain, name)(email)
    service = EmailVerificationService()
    assert service._guess_key(email) == f"stapel_auth:otp_guesses:email:{email}"
    assert service._send_claim_key(email) == f"stapel_auth:otp_send_claim:email:{email}"
    assert LockoutService._keys(email) == (f"lockout_attempts:{email}", f"lockout_lock:{email}")


def test_every_key_goes_through_the_function_of_the_lookup():
    """One function, not a copy of it: what it answers is what the keys hold."""
    service = EmailVerificationService()
    with patch("stapel_auth.accounts.fold_address", return_value="folded") as fold:
        assert service._guess_key("A@b.c").endswith(":folded")
        assert service._send_claim_key("A@b.c").endswith(":folded")
        assert MagicLinkService._rate_key("A@b.c").endswith(":folded")
        assert LockoutService._keys("A@b.c")[0].endswith(":folded")
        for name in ("_block_key", "_cooldown_key", "_sends_key"):
            make = getattr(email_code_store, name)
            assert make("A@b.c") == make("other@b.c"), name
    assert fold.call_count == 10
    assert fold_address(" A@B.c ") == "a@b.c"


def test_a_phone_is_counted_as_typed():
    service = PhoneVerificationService()
    assert service._guess_key(" +1 2") == "stapel_auth:otp_guesses:phone: +1 2"
    assert service._send_claim_key(" +1 2") == "stapel_auth:otp_send_claim:phone: +1 2"
