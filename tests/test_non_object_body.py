"""A JSON body that is not an object is a 400 on token refresh and logout, with
the error a serializer gives for it, whatever ``STAPEL_JWT_COOKIE_CSRF`` says."""

import pytest
from django.urls import reverse
from stapel_core.django.jwt.utils import jwt_cookie_names

from stapel_auth.tests.test_refresh_cookie_origin import OWN, Caller

pytestmark = pytest.mark.django_db

BODIES = ["[]", "[1]", '[{"refresh": "x"}]', "0", "5", '"x"', "true", "null"]


@pytest.mark.parametrize("check", [False, True], ids=["check-off", "check-on"])
@pytest.mark.parametrize("cookie", [False, True], ids=["no-cookie", "cookie"])
@pytest.mark.parametrize("route", ["token_refresh", "logout"])
def test_a_body_that_is_not_an_object_is_a_400(settings, route, cookie, check):
    settings.STAPEL_JWT_COOKIE_CSRF = check
    caller = Caller()
    if cookie:
        caller.with_cookie()
    for body in BODIES:
        answer = caller.client.post(
            reverse(route), body, content_type="application/json", HTTP_ORIGIN=OWN
        )
        assert answer.status_code == 400, (body, answer.content)
        assert answer.json()["localizable_error"] == "error.400.validation_error"
        assert _sets_no_refresh_cookie(answer)
        caller.assert_untouched()


def _sets_no_refresh_cookie(answer):
    return jwt_cookie_names()[1] not in answer.cookies


@pytest.mark.parametrize("route", ["token_refresh", "logout"])
def test_a_form_body_and_an_empty_body_are_objects(route):
    caller = Caller().with_cookie()
    field = {"token_refresh": "refresh", "logout": "refresh_token"}[route]
    assert caller.client.post(reverse(route)).status_code == 200
    caller = Caller()
    assert caller.client.post(
        reverse(route), {field: caller.refresh}, format="multipart"
    ).status_code == 200
    caller.assert_acted(route)
