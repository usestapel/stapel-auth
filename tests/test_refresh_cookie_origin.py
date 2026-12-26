"""Token refresh and logout apply stapel-core's cookie-session Origin check
(``STAPEL_JWT_COOKIE_CSRF``) when the refresh token came from a cookie."""

import uuid

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse
from rest_framework.test import APIClient
from stapel_core.django.jwt.provider import jwt_provider
from stapel_core.django.jwt.utils import jwt_cookie_names

from stapel_auth.hint_cookie import HINT_COOKIE_NAME
from stapel_auth.models import UserSession
from stapel_auth.sessions.guard import SessionPath
from stapel_auth.sessions.views import _issue_session_tokens

pytestmark = pytest.mark.django_db

ROUTES = ["token_refresh", "logout"]
BODY_FIELD = {"token_refresh": "refresh", "logout": "refresh_token"}
OTHER = "https://other.example"
OWN = "http://testserver"
TRUSTED = "https://app.example.com"

#: Headers of a request -> whether core's check accepts it.
ACCEPTED = [
    {"HTTP_ORIGIN": OWN},
    {"HTTP_ORIGIN": TRUSTED},
    {"HTTP_REFERER": f"{OWN}/account/"},
    {"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"},
]
REFUSED = [
    {"HTTP_ORIGIN": OTHER},
    {"HTTP_ORIGIN": "null"},
    {"HTTP_ORIGIN": OTHER, "HTTP_REFERER": f"{OWN}/account/"},
    {"HTTP_REFERER": f"{OTHER}/page/"},
    {},
]


@pytest.fixture(autouse=True)
def _host(settings):
    settings.STAPEL_JWT_COOKIE_CSRF = True
    settings.CSRF_TRUSTED_ORIGINS = [TRUSTED]


class Caller:
    def __init__(self):
        self.user = get_user_model().objects.create_user(
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            username=uuid.uuid4().hex[:12],
            password="testpass123",
        )
        self.access, self.refresh = _issue_session_tokens(
            self.user, None, path=SessionPath.PASSWORD
        )
        self.jti = jwt_provider.handler.decode_token(self.refresh)["jti"]
        self.client = APIClient()

    def with_cookie(self):
        self.client.cookies[jwt_cookie_names()[1]] = self.refresh
        return self

    def post(self, route, body=None, **headers):
        return self.client.post(reverse(route), body or {}, format="json", **headers)

    def assert_untouched(self):
        session = UserSession.objects.get(user=self.user)
        assert session.jti == self.jti
        assert session.previous_jti in ("", None)
        assert not session.is_revoked
        assert not jwt_provider.is_blacklisted(self.refresh)
        assert not jwt_provider.is_blacklisted(self.access)

    def assert_acted(self, route):
        session = UserSession.objects.get(user=self.user)
        if route == "logout":
            assert session.is_revoked
            assert jwt_provider.is_blacklisted(self.refresh)
        else:
            assert not session.is_revoked
            assert session.jti != self.jti


@pytest.fixture
def caller():
    return Caller()


JWT_MIDDLEWARE = "stapel_core.django.jwt.middleware.JWTAuthMiddleware"


@pytest.fixture(params=["middleware-off", "middleware-on"])
def jwt_middleware(request, settings, monkeypatch):
    """core's JWT middleware out of the stack, or in it with the renewal of
    the access cookie allowed. Yields the requests it processed, in order, or
    ``None`` when it is out."""
    from stapel_core.django.jwt.middleware import JWTAuthMiddleware

    stack = [entry for entry in settings.MIDDLEWARE if entry != JWT_MIDDLEWARE]
    if request.param == "middleware-off":
        settings.MIDDLEWARE = stack
        return None
    after = stack.index("django.contrib.auth.middleware.AuthenticationMiddleware") + 1
    settings.MIDDLEWARE = [*stack[:after], JWT_MIDDLEWARE, *stack[after:]]
    settings.JWT_REFRESH_ALLOWED = True

    processed = []
    process_request = JWTAuthMiddleware.process_request

    def recorded(self, django_request):
        answer = process_request(self, django_request)
        processed.append(django_request)
        return answer

    monkeypatch.setattr(JWTAuthMiddleware, "process_request", recorded)
    return processed


@pytest.mark.parametrize("headers", REFUSED, ids=str)
@pytest.mark.parametrize("route", ROUTES)
def test_a_cookie_without_an_allowed_origin_is_refused(caller, jwt_middleware, route, headers):
    answer = caller.with_cookie().post(route, **headers)
    assert answer.status_code == 403, answer.content
    assert not set(answer.cookies) & {*jwt_cookie_names(), HINT_COOKIE_NAME}
    assert "access" not in answer.json()
    caller.assert_untouched()
    # The same token still works for an accepted request.
    assert caller.post(route, HTTP_ORIGIN=OWN).status_code == 200
    caller.assert_acted(route)
    if jwt_middleware is not None:
        # It saw both requests and renewed the access token of the accepted
        # one only. It leaves logout paths alone.
        renewed = [getattr(seen, "_jwt_refreshed", False) for seen in jwt_middleware]
        assert renewed == [False, route == "token_refresh"]


@pytest.mark.parametrize("headers", ACCEPTED, ids=str)
@pytest.mark.parametrize("route", ROUTES)
def test_a_cookie_with_an_allowed_origin_is_served(caller, route, headers):
    answer = caller.with_cookie().post(route, **headers)
    assert answer.status_code == 200, answer.content
    caller.assert_acted(route)


@pytest.mark.parametrize("headers", ACCEPTED + REFUSED, ids=str)
def test_the_refresh_cookie_follows_the_rule_of_the_access_cookie(caller, headers):
    access = APIClient()
    access.cookies[jwt_cookie_names()[0]] = caller.access
    by_access = access.post(reverse("verify_token"), {"token": caller.access}, format="json", **headers)
    by_refresh = caller.with_cookie().post("token_refresh", **headers)
    assert (by_access.status_code == 403) == (by_refresh.status_code == 403)


@pytest.mark.parametrize("cookie_too", [False, True], ids=["body", "body-and-cookie"])
@pytest.mark.parametrize("route", ROUTES)
def test_a_token_in_the_body_needs_no_origin(caller, route, cookie_too):
    if cookie_too:
        caller.with_cookie()
    answer = caller.post(route, {BODY_FIELD[route]: caller.refresh}, HTTP_ORIGIN=OTHER)
    assert answer.status_code == 200, answer.content
    caller.assert_acted(route)


def test_a_bearer_logout_needs_no_origin(caller):
    answer = caller.post(
        "logout", HTTP_AUTHORIZATION=f"Bearer {caller.access}", HTTP_ORIGIN=OTHER
    )
    assert answer.status_code == 200, answer.content
    assert UserSession.objects.get(user=caller.user).is_revoked


@pytest.mark.parametrize("route, status", [("token_refresh", 401), ("logout", 200)])
def test_without_a_token_the_answer_is_as_before(route, status):
    answer = APIClient().post(reverse(route), {}, format="json", HTTP_ORIGIN=OTHER)
    assert answer.status_code == status


@pytest.mark.parametrize("headers", ACCEPTED + REFUSED, ids=str)
@pytest.mark.parametrize("route", ROUTES)
def test_with_the_setting_off_no_origin_is_asked_for(caller, settings, route, headers):
    settings.STAPEL_JWT_COOKIE_CSRF = False
    answer = caller.with_cookie().post(route, **headers)
    assert answer.status_code == 200, answer.content
    caller.assert_acted(route)
