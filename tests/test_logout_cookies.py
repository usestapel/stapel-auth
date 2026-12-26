"""Which logout clears the browser's cookies under ``STAPEL_JWT_COOKIE_CSRF``:
one that ended a session, or one sent with a token cookie from an accepted
origin. The status is 200 either way."""

import pytest
from stapel_core.django.jwt.utils import jwt_cookie_names

from stapel_auth.hint_cookie import HINT_COOKIE_NAME
from stapel_auth.tests.test_refresh_cookie_origin import OTHER, OWN, TRUSTED, Caller

pytestmark = pytest.mark.django_db

ACCESS, REFRESH = jwt_cookie_names()
CLEARED = {ACCESS, REFRESH, HINT_COOKIE_NAME}
UNPROVEN = [{}, {"HTTP_ORIGIN": OTHER}]
PROVEN = [
    {"HTTP_ORIGIN": OWN},
    {"HTTP_ORIGIN": TRUSTED},
    {"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"},
]
#: Requests with no token that verifies: body, headers.
NO_USABLE_TOKEN = [
    ({}, {}),
    ({"refresh_token": "unusable"}, {}),
    ({"refresh_token": 5}, {}),
    ({}, {"HTTP_AUTHORIZATION": "Bearer unusable"}),
    ({"refresh_token": "unusable"}, {"HTTP_AUTHORIZATION": "Bearer unusable"}),
]


@pytest.fixture(autouse=True)
def _host(settings):
    settings.STAPEL_JWT_COOKIE_CSRF = True
    settings.CSRF_TRUSTED_ORIGINS = [TRUSTED]


@pytest.fixture
def caller():
    return Caller()


def cleared(answer):
    assert answer.status_code == 200, answer.content
    assert answer.json() == {"message": "Successfully logged out"}
    assert all(morsel["max-age"] == 0 for morsel in answer.cookies.values())
    return set(answer.cookies)


@pytest.mark.parametrize("origin", UNPROVEN + PROVEN, ids=str)
@pytest.mark.parametrize("body, headers", NO_USABLE_TOKEN, ids=str)
def test_a_request_without_a_token_clears_nothing(caller, body, headers, origin):
    assert cleared(caller.post("logout", body, **headers, **origin)) == set()
    caller.assert_untouched()


def test_the_hint_cookie_alone_is_not_a_token(caller):
    caller.client.cookies[HINT_COOKIE_NAME] = "1"
    assert cleared(caller.post("logout", HTTP_ORIGIN=OWN)) == set()


@pytest.mark.parametrize("origin", UNPROVEN, ids=str)
@pytest.mark.parametrize("cookie", ["live", "unusable"])
def test_an_unusable_body_token_without_an_accepted_origin_clears_nothing(caller, cookie, origin):
    caller.client.cookies[REFRESH] = caller.refresh if cookie == "live" else cookie
    answer = caller.post("logout", {"refresh_token": "unusable"}, **origin)
    assert cleared(answer) == set()
    caller.assert_untouched()


@pytest.mark.parametrize("origin", PROVEN, ids=str)
@pytest.mark.parametrize("body", [{}, {"refresh_token": "unusable"}], ids=str)
@pytest.mark.parametrize("cookie", [ACCESS, REFRESH])
def test_a_dead_token_cookie_is_cleared_for_an_accepted_origin(caller, cookie, body, origin):
    caller.client.cookies[cookie] = "unusable"
    assert cleared(caller.post("logout", body, **origin)) == CLEARED


@pytest.mark.parametrize("origin", UNPROVEN + PROVEN, ids=str)
def test_a_logout_that_ends_a_session_clears_the_cookies(caller, origin):
    assert cleared(caller.post("logout", {"refresh_token": caller.refresh}, **origin)) == CLEARED
    caller.assert_acted("logout")


def test_a_bearer_logout_clears_the_cookies(caller):
    answer = caller.post("logout", HTTP_AUTHORIZATION=f"Bearer {caller.access}")
    assert cleared(answer) == CLEARED


@pytest.mark.parametrize("origin", UNPROVEN + PROVEN, ids=str)
@pytest.mark.parametrize("body, headers", NO_USABLE_TOKEN, ids=str)
def test_with_the_setting_off_every_logout_clears_them(caller, settings, body, headers, origin):
    settings.STAPEL_JWT_COOKIE_CSRF = False
    assert cleared(caller.post("logout", body, **headers, **origin)) == CLEARED
