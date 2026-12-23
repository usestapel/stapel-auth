"""A host that signs people in through python-social-auth's standard pipeline.

This package ships no step for it. The real backend, strategy, storage and
default pipeline run here (``authenticate``, what ``do_complete`` calls); only
the provider's answer is given instead of fetched."""
import json
from io import StringIO

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.db.models.signals import pre_save
from django.test import RequestFactory, override_settings

from stapel_auth.tests.test_account_handover import AUTH, EMAIL, _otp

pytest.importorskip("social_django")

User = get_user_model()
pytestmark = pytest.mark.django_db

NEW = "new@example.com"
OPT_OUT = "SOCIAL_AUTH_NO_DEFAULT_PROTECTED_USER_FIELDS"


@pytest.fixture(autouse=True)
def _config():
    cache.clear()
    with override_settings(
        URL_PREFIX="", STAPEL_AUTH=AUTH, SOCIAL_AUTH_GOOGLE_OAUTH2_USE_UNIQUE_USER_ID=True
    ):
        yield
    cache.clear()


def _sign_in(email=EMAIL, name="Ann"):
    from django.contrib.sessions.backends.db import SessionStore
    from social_core.backends.google import GoogleOAuth2
    from social_django.models import DjangoStorage
    from social_django.strategy import DjangoStrategy

    request = RequestFactory().get("/")
    request.session = SessionStore()
    strategy = DjangoStrategy(DjangoStorage, request)
    backend = GoogleOAuth2(strategy)
    user = backend.authenticate(request, strategy=strategy, backend=backend, response={
        "sub": "google-1", "email": email, "email_verified": True,
        "given_name": name, "family_name": "Lee", "name": f"{name} Lee",
    })
    return User.objects.get(pk=user.pk)


def test_a_new_account_has_the_providers_email_unverified():
    user = _sign_in()
    assert user.email == EMAIL and not user.is_email_verified
    assert not user.has_usable_password()


@pytest.mark.parametrize("verified", [True, False])
@pytest.mark.parametrize("given", [EMAIL, NEW])
def test_signing_in_again_leaves_the_email_alone(verified, given):
    pk = _sign_in().pk
    User.objects.filter(pk=pk).update(is_email_verified=verified)
    user = _sign_in(given, name="Anna")
    assert (user.pk, user.first_name) == (pk, "Anna")
    assert (user.email, user.is_email_verified) == (EMAIL, verified)


def test_an_empty_email_stays_empty():
    """``email`` is one of the pipeline's protected fields, empty or not."""
    pk = _sign_in().pk
    User.objects.filter(pk=pk).update(email=None)
    user = _sign_in(name="Anna")
    assert (user.pk, user.first_name, user.email) == (pk, "Anna", None)


@pytest.mark.parametrize("stored", [EMAIL, None])
def test_a_host_that_unprotects_the_email(stored):
    """It is written if the installed release saves the whole row, and not if
    it names the changed fields (social-auth-app-django 8.3 does)."""
    pk = _sign_in().pk
    User.objects.filter(pk=pk).update(email=stored)
    named = []

    def saving(sender, update_fields=None, **kwargs):
        named.append("email" in (update_fields or ()))

    pre_save.connect(saving, sender=User)
    try:
        with override_settings(**{OPT_OUT: True}):
            user = _sign_in(NEW, name="Anna")
    finally:
        pre_save.disconnect(saving, sender=User)
    assert (user.pk, user.first_name, user.is_email_verified) == (pk, "Anna", False)
    assert user.email == (stored if any(named) else NEW)


def test_a_later_email_code_opens_an_account_of_its_own():
    """Change 6 of the changelog, and the counter that sizes it."""
    earlier = _sign_in()
    out = StringIO()
    call_command("auth_contact_change_audit", "--json", stdout=out)
    lost = json.loads(out.getvalue())["would_lose_email"]
    assert lost["count"] == 1 and str(earlier.pk) in json.dumps(lost)

    resp = _otp("email", EMAIL)
    assert resp.data["status"] == "REGISTERED" and resp.data["user"]["id"] != str(earlier.pk)
    assert resp.data["contact_released_from_another_account"] is True
    again = _sign_in(name="Anna")
    assert (again.pk, again.email) == (earlier.pk, None)
