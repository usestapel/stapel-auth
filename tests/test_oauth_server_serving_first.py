"""Authorization server: the serving refusal comes before anything a view does.

A view of this package mounted without the factory, or with the gate off,
refuses every request before any of its own handling runs: no bearer page, no
``/api/`` mount error, no principal check, no session logout. The refusal is
the one answer whatever the request carries.
"""
from __future__ import annotations

import pytest

pytest.importorskip("oauth2_provider")

from django.core.exceptions import ImproperlyConfigured  # noqa: E402
from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_direct_urls import VIEWS  # noqa: E402

user = support.user

pytestmark = pytest.mark.django_db

ROUTES = [f"/{prefix}{name}/" for prefix in ("direct/", "direct/api/") for name in VIEWS]

#: name -> extra request headers
CARRYING = {
    "nothing": {},
    "a bearer token": {"HTTP_AUTHORIZATION": "Bearer abc"},
    "basic credentials": {"HTTP_AUTHORIZATION": "Basic YTpi"},
}


@pytest.fixture
def gate_off(settings):
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_direct_urls"
    settings.STAPEL_AUTH = {**(getattr(settings, "STAPEL_AUTH", None) or {}), "AUTH_OAUTH_SERVER": False}
    settings.OAUTH2_PROVIDER = {}


@pytest.mark.parametrize("method", ["get", "post"])
@pytest.mark.parametrize("carrying", sorted(CARRYING))
@pytest.mark.parametrize("route", ROUTES)
def test_gate_off_refuses_first(gate_off, route, carrying, method):
    jar = Client()
    with pytest.raises(ImproperlyConfigured, match="refuses to serve"):
        getattr(jar, method)(route, **CARRYING[carrying])


@pytest.mark.parametrize("route", ROUTES)
def test_a_signed_in_browser_keeps_its_session(gate_off, user, route):
    """The bearer branch used to log the request's session out before the
    refusal; with the refusal first, nothing touches the session."""
    from stapel_auth.tests.oauth_server_support import sign_in

    jar = Client()
    sign_in(jar, user)
    before = dict(jar.cookies.items())
    with pytest.raises(ImproperlyConfigured, match="refuses to serve"):
        jar.get(route, HTTP_AUTHORIZATION="Bearer abc")
    assert {k: v.value for k, v in jar.cookies.items()} == {k: v.value for k, v in before.items()}


def test_no_view_overrides_the_refusal():
    """A view's handling goes in ``serve``: a ``dispatch`` of its own is only
    a ``method_decorator`` wrapper around the refusing one."""
    import inspect

    from stapel_auth.oauth_server import views

    classes = [
        obj
        for obj in vars(views).values()
        if inspect.isclass(obj) and issubclass(obj, views.ServedByPosture) and obj is not views.ServedByPosture
    ]
    assert {c.__name__ for c in classes} >= {v.__name__ for v in VIEWS.values()}
    for klass in classes:
        for base in klass.__mro__:
            if base is views.ServedByPosture:
                break
            own = base.__dict__.get("dispatch")
            if own is None:
                continue
            wrapped = own
            while hasattr(wrapped, "__wrapped__"):
                wrapped = wrapped.__wrapped__
            assert own is not wrapped, f"{base.__name__}.dispatch overrides the refusal"
