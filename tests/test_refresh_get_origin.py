"""``GET token/refresh/`` with the token of the cookie, under
``STAPEL_JWT_COOKIE_CSRF``: which requests are served, which are answered 403.

``Sec-Fetch-Site`` decides where a browser sends it. ``same-site`` and
``cross-site`` need the proof stapel-core accepts on a write.
"""

import itertools

import pytest
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.django.jwt.provider import jwt_provider
from stapel_core.django.jwt.utils import jwt_cookie_names

from stapel_auth.errors import AUTH_ERRORS, ERR_403_REFRESH_ORIGIN_UNPROVEN
from stapel_auth.hint_cookie import HINT_COOKIE_NAME
from stapel_auth.tests.test_refresh_cookie_origin import OTHER, OWN, TRUSTED, Caller

pytestmark = pytest.mark.django_db

SITES = [None, "same-origin", "same-site", "cross-site", "none"]
ORIGINS = [None, OWN, TRUSTED, OTHER, "null"]
REFERERS = [None, f"{OWN}/account/", f"{TRUSTED}/account/", f"{OTHER}/page/"]
REQUESTED_WITH = [None, "XMLHttpRequest", "other"]
TOKEN_COOKIES = {*jwt_cookie_names(), HINT_COOKIE_NAME}


def headers(site=None, origin=None, referer=None, requested_with=None):
    given = {
        "HTTP_SEC_FETCH_SITE": site,
        "HTTP_ORIGIN": origin,
        "HTTP_REFERER": referer,
        "HTTP_X_REQUESTED_WITH": requested_with,
    }
    return {name: value for name, value in given.items() if value is not None}


def is_served(site, origin, referer, requested_with):
    """The rule, written out independently of the code under test."""
    if site in ("same-origin", "none"):
        return True
    if (site, origin, referer, requested_with) == (None, None, None, None):
        return True
    if requested_with == "XMLHttpRequest":
        return True
    if origin is not None:
        return origin in (OWN, TRUSTED)
    return referer is not None and referer.startswith((f"{OWN}/", f"{TRUSTED}/"))


@pytest.fixture(autouse=True)
def _host(settings):
    settings.STAPEL_JWT_COOKIE_CSRF = True
    settings.CSRF_TRUSTED_ORIGINS = [TRUSTED]
    # Callers are created by the hundred here and no password is checked.
    settings.PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]


@pytest.fixture
def caller():
    return Caller().with_cookie()


def get(caller, method="get", **given):
    return getattr(caller.client, method)(reverse("token_refresh"), **headers(**given))


def assert_refused(caller, answer):
    assert answer.status_code == 403, answer.content
    assert not set(answer.cookies) & TOKEN_COOKIES
    caller.assert_untouched()


@pytest.mark.parametrize("site", SITES)
def test_every_combination_of_the_four_headers(site):
    for origin, referer, requested_with in itertools.product(ORIGINS, REFERERS, REQUESTED_WITH):
        caller = Caller().with_cookie()
        answer = get(
            caller, site=site, origin=origin, referer=referer, requested_with=requested_with
        )
        cell = (site, origin, referer, requested_with)
        if is_served(*cell):
            assert answer.status_code == 200, cell
            caller.assert_acted("token_refresh")
        else:
            assert answer.json()["localizable_error"] == ERR_403_REFRESH_ORIGIN_UNPROVEN, cell
            assert_refused(caller, answer)


@pytest.mark.parametrize("site", SITES)
@pytest.mark.parametrize("origin", ORIGINS)
def test_with_the_setting_off_every_request_is_served(caller, settings, site, origin):
    settings.STAPEL_JWT_COOKIE_CSRF = False
    assert get(caller, site=site, origin=origin).status_code == 200
    caller.assert_acted("token_refresh")


def test_head_follows_the_same_rule(caller):
    assert_refused(caller, get(caller, "head", site="cross-site"))
    assert get(caller, "head", site="same-origin").status_code == 200
    caller.assert_acted("token_refresh")


def test_an_unknown_value_of_the_header_needs_the_proof(caller):
    assert_refused(caller, get(caller, site="elsewhere"))
    assert get(caller, site="elsewhere", origin=OWN).status_code == 200


def test_the_error_key_is_registered():
    assert ERR_403_REFRESH_ORIGIN_UNPROVEN == "error.403.refresh_origin_unproven"
    assert ERR_403_REFRESH_ORIGIN_UNPROVEN in AUTH_ERRORS


def test_without_the_cookie_the_answer_is_as_before():
    answer = APIClient().get(reverse("token_refresh"), HTTP_SEC_FETCH_SITE="cross-site")
    assert answer.status_code == 401
    assert answer.json()["localizable_error"] == "error.401.refresh_not_provided"


def test_a_refused_request_does_not_remove_the_cookies_of_an_ended_session(caller):
    jwt_provider.blacklist_token(caller.refresh)
    answer = get(caller, site="cross-site")
    assert answer.status_code == 403
    assert not set(answer.cookies) & TOKEN_COOKIES


def test_a_refused_request_carries_no_renewed_access_cookie(caller):
    caller.client.cookies[jwt_cookie_names()[0]] = "expired"
    answer = get(caller, site="cross-site")
    assert_refused(caller, answer)


# The request shapes of @stapel/auth-react, cookie only.


@pytest.mark.parametrize("origin, site", [
    (OWN, "same-origin"), (TRUSTED, "same-site"), (TRUSTED, "cross-site"), (None, None),
])
def test_auth_react_0_37_3_renews_with_post_from_any_page(caller, origin, site):
    answer = caller.post(
        "token_refresh", **headers(site=site, origin=origin, requested_with="XMLHttpRequest")
    )
    assert answer.status_code == 200, answer.content
    caller.assert_acted("token_refresh")


@pytest.mark.parametrize("referer", [None, f"{OWN}/"])
def test_auth_react_0_37_2_renews_with_get_from_a_page_of_the_host(caller, referer):
    assert get(caller, site="same-origin", referer=referer).status_code == 200
    caller.assert_acted("token_refresh")


# From another origin a browser sends the Origin of the page on this request,
# with or without a Referer.
@pytest.mark.parametrize("referer", [None, f"{TRUSTED}/"])
@pytest.mark.parametrize("site", ["same-site", "cross-site"])
def test_auth_react_0_37_2_renews_with_get_from_a_trusted_page(caller, site, referer):
    assert get(caller, site=site, origin=TRUSTED, referer=referer).status_code == 200
    caller.assert_acted("token_refresh")


@pytest.mark.parametrize("referer", [None, f"{OTHER}/"])
@pytest.mark.parametrize("site", ["same-site", "cross-site"])
def test_auth_react_0_37_2_get_from_an_unlisted_page_is_refused(caller, site, referer):
    assert_refused(caller, get(caller, site=site, origin=OTHER, referer=referer))
    # The session is still there for a client that renews with POST.
    assert caller.post("token_refresh", HTTP_X_REQUESTED_WITH="XMLHttpRequest").status_code == 200
