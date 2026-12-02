"""Authorization server: a flood of consent pages cannot push out the one the
user is looking at.

Pending pages per user are capped (``TRANSACTIONS_PER_USER``). At the cap a
new page takes the place of the oldest page only if that page is older than
``TRANSACTION_EVICT_AFTER_SECONDS``; otherwise the new request is refused
with a "too many pending requests" page and every open page still answers.
"""
from __future__ import annotations

from datetime import timedelta

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    answer,
    answered_location,
    authorize_params,
    make_application,
    pkce_pair,
    sign_in,
)

oauth_server = support.oauth_server
user = support.user

pytestmark = pytest.mark.django_db


@pytest.fixture
def browser(user, settings):
    settings.LOGIN_URL = "/signin/"
    jar = Client()
    sign_in(jar, user)
    return jar


def _transactions():
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    return AuthorizationTransaction.objects


def _open(jar, app):
    _, challenge = pkce_pair()
    return jar.get("/authorize/", authorize_params(app, challenge=challenge))


def test_a_flood_does_not_evict_the_users_page(oauth_server, browser):
    """The review's case: the user's page is open, an attacker-driven loop
    of authorize requests fills the cap within seconds. The user's page
    still answers; the flood beyond the cap is refused."""
    from stapel_auth.oauth_server.consent import TRANSACTIONS_PER_USER

    app = make_application()
    mine = _open(browser, app)
    assert mine.status_code == 200
    answers = [_open(browser, app).status_code for _ in range(TRANSACTIONS_PER_USER + 5)]
    assert answers.count(200) == TRANSACTIONS_PER_USER - 1
    assert answers[TRANSACTIONS_PER_USER - 1 :] == [429] * 6
    assert _transactions().count() == TRANSACTIONS_PER_USER
    location = answered_location(answer(browser, mine))
    assert "code=" in location


def test_the_refusal_page(oauth_server, browser):
    from stapel_auth.oauth_server.consent import TRANSACTIONS_PER_USER

    app = make_application()
    for _ in range(TRANSACTIONS_PER_USER):
        assert _open(browser, app).status_code == 200
    refused = _open(browser, app)
    assert refused.status_code == 429
    assert "Too many requests are waiting for your answer" in refused.content.decode()
    assert refused["Retry-After"].isdigit()
    assert "no-store" in refused["Cache-Control"]


def test_an_old_page_makes_room(oauth_server, browser):
    from stapel_auth.oauth_server.consent import TRANSACTION_EVICT_AFTER_SECONDS, TRANSACTIONS_PER_USER

    app = make_application()
    for _ in range(TRANSACTIONS_PER_USER):
        assert _open(browser, app).status_code == 200
    old = list(_transactions().order_by("created", "pk").values_list("pk", flat=True)[:2])
    then = timezone.now() - timedelta(seconds=TRANSACTION_EVICT_AFTER_SECONDS + 1)
    _transactions().filter(pk=old[0]).update(created=then - timedelta(seconds=5))
    _transactions().filter(pk=old[1]).update(created=then)
    assert _open(browser, app).status_code == 200
    assert _transactions().count() == TRANSACTIONS_PER_USER
    assert not _transactions().filter(pk=old[0]).exists()
    assert _transactions().filter(pk=old[1]).exists()
    assert _open(browser, app).status_code == 200
    assert not _transactions().filter(pk=old[1]).exists()
    assert _open(browser, app).status_code == 429


def test_the_cap_is_per_user(oauth_server, browser, django_user_model):
    from stapel_auth.oauth_server.consent import TRANSACTIONS_PER_USER

    app = make_application()
    for _ in range(TRANSACTIONS_PER_USER):
        _open(browser, app)
    other = django_user_model.objects.create_user(
        username="other-owner", email="other-owner@example.com", password="Ex4mple-unused-pass"
    )
    jar = Client()
    sign_in(jar, other)
    assert _open(jar, app).status_code == 200


def test_the_refusal_is_localised(oauth_server, browser):
    from stapel_auth.oauth_server.consent import TRANSACTIONS_PER_USER, Texts

    app = make_application()
    for _ in range(TRANSACTIONS_PER_USER):
        _open(browser, app)
    _, challenge = pkce_pair()
    refused = browser.get("/authorize/", authorize_params(app, challenge=challenge), HTTP_ACCEPT_LANGUAGE="ru")
    assert refused.status_code == 429
    from django.utils.html import escape

    busy = Texts("ru")["error.busy"]
    assert busy != Texts("en")["error.busy"]
    assert escape(busy) in refused.content.decode()
