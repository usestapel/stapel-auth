"""Shared fixtures and helpers for the authorization server tests.

Imported only by test modules that already required django-oauth-toolkit.
Hosts are example.com-style; nothing here names a real client.
"""
from __future__ import annotations

import base64
import hashlib
import importlib
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest

from stapel_auth.oauth_server.config import build_oauth2_provider_settings

ISSUER = "https://auth.example.com"
RESOURCE = "https://mcp.example.com/mcp"
SECOND_RESOURCE = "https://api.example.com/v2"
FOREIGN_RESOURCE = "https://foreign.example.net/api"
CIMD_HOST = "clients.example.com"
APP_REDIRECT = "https://app.example.org/callback"
#: The confidential client a resource server introspects with.
RESOURCE_SERVER_ID = "resource-server-mcp"

CONFIG = {
    "ISSUER": ISSUER,
    "RESOURCES": [RESOURCE, SECOND_RESOURCE],
    "CIMD_ALLOWED_HOSTS": [CIMD_HOST],
    "SCOPES": {"read": "Read your data"},
    "DEFAULT_SCOPES": ["read"],
    "RESOURCE_SERVERS": {RESOURCE_SERVER_ID: RESOURCE},
}


def provider_settings(config=None, **overrides) -> dict:
    built = build_oauth2_provider_settings(config or CONFIG)
    # Test isolation only: DOT caches its oauthlib server per view class.
    built["ALWAYS_RELOAD_OAUTHLIB_CORE"] = True
    built.update(overrides)
    return built


@pytest.fixture
def oauth_server(settings):
    """The server switched on, configured from CONFIG, mounted at the root."""
    settings.STAPEL_AUTH = {
        **(getattr(settings, "STAPEL_AUTH", None) or {}),
        "AUTH_OAUTH_SERVER": True,
        "OAUTH_SERVER": dict(CONFIG),
    }
    settings.OAUTH2_PROVIDER = provider_settings()
    settings.ROOT_URLCONF = "stapel_auth.tests.oauth_server_urls"
    # The test URLconf mounts once per process, when first imported: build it
    # here, under the posture it is meant for, not under the settings a test
    # departs to later (which would make it refuse to mount for that test and
    # pass for any test that happens to run after another on the worker).
    importlib.import_module(settings.ROOT_URLCONF)
    return settings


@pytest.fixture
def drifted_posture_served(monkeypatch):
    """For a test that departs from the posture on purpose (a shorter fetch
    deadline, DOT's stock fetcher, core's login backend listed): the views
    serve although the mount-time verdict would refuse them."""
    from stapel_auth.oauth_server import views

    monkeypatch.setattr(views, "serving_refusal", lambda: [])


@pytest.fixture
def user(db):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.create_user(
        username=f"resource-owner-{secrets.token_hex(4)}",
        email=f"owner-{secrets.token_hex(4)}@example.com",
        password=secrets.token_urlsafe(16),
    )


def sign_in(client, user, *, backend=None):
    """Sign *user* in with a Django session (``force_login``) plus the
    first-party access cookie of a stapel-auth session created now (the
    consent step's recent sign-in signal).

    Not what the product does: the session row's ``jti`` is no refresh
    token's, no refresh cookie is set, the access jti is not in the ledger
    and the Django session exists without the JWT middleware's ``login()``.
    Tests of what ends a session (sign out everywhere, password change,
    refresh reuse) use :func:`sign_in_tracked`."""
    from datetime import timedelta

    from django.utils import timezone
    from stapel_core.django.jwt.utils import jwt_cookie_names

    from stapel_auth.models import UserSession
    from stapel_auth.staff_roles import create_tokens_for_user

    client.force_login(user, **({"backend": backend} if backend else {}))
    session = UserSession.objects.create(
        user=user,
        jti=secrets.token_hex(16),
        expires_at=timezone.now() + timedelta(days=1),
        authenticated_at=timezone.now(),
    )
    access, _ = create_tokens_for_user(user, session_id=session.id)
    client.cookies[jwt_cookie_names()[0]] = access
    return session


def sign_in_tracked(client, user):
    """Sign *user* in the way the product does after an interactive sign-in:
    a tracked ``UserSession`` whose id is the tokens' ``sid``, whose ``jti``
    is the refresh token's and whose access jti is recorded, and both
    first-party cookies. No ``force_login``: the Django session is the one
    stapel-core's JWT middleware creates on the first request."""
    from datetime import timedelta

    from django.utils import timezone
    from stapel_core.django.jwt.provider import jwt_provider
    from stapel_core.django.jwt.utils import jwt_cookie_names

    from stapel_auth.sessions.services import INTERACTIVE_NOW, SessionService, new_session_id
    from stapel_auth.staff_roles import create_tokens_for_user

    sid = new_session_id()
    access, refresh_token = create_tokens_for_user(user, session_id=sid)
    claims = jwt_provider.handler.decode_token(refresh_token, verify=False)
    session = SessionService.create(
        user,
        claims["jti"],
        timezone.now() + timedelta(days=7),
        access_token=access,
        session_id=sid,
        authenticated_at=INTERACTIVE_NOW,
    )
    access_name, refresh_name = jwt_cookie_names()[:2]
    client.cookies[access_name] = access
    client.cookies[refresh_name] = refresh_token
    return session


@pytest.fixture
def signed_in(client, user):
    sign_in(client, user)
    return client


def make_application(
    *,
    client_id="test-public-client",
    redirect_uris=(APP_REDIRECT,),
    confidential=False,
    secret=None,
    grant_type=None,
    name="Example client",
    **fields,
):
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    kwargs = dict(fields)
    if secret is not None:
        kwargs["client_secret"] = secret
    return Application.objects.create(
        client_id=client_id,
        name=name,
        client_type=Application.CLIENT_CONFIDENTIAL if confidential else Application.CLIENT_PUBLIC,
        authorization_grant_type=grant_type or Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=" ".join(redirect_uris),
        user=None,
        **kwargs,
    )


def basic(client_id: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()


def checksum(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorize_params(app, *, redirect_uri=APP_REDIRECT, challenge=None, method="S256", resource=None, state="st-1", scope="read"):
    params = {
        "response_type": "code",
        "client_id": app if isinstance(app, str) else app.client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "scope": scope,
    }
    if challenge is not None:
        params["code_challenge"] = challenge
        if method is not None:
            params["code_challenge_method"] = method
    if resource is not None:
        params["resource"] = resource
    return params


TRANSACTION_INPUT = re.compile(r'name="transaction" value="([^"]+)"')
CSRF_INPUT = re.compile(r'name="csrfmiddlewaretoken" value="([^"]+)"')


def transaction_of(page) -> str:
    """The opaque transaction id a consent page carries."""
    (token,) = TRANSACTION_INPUT.findall(page.content.decode())
    return token


def answer(client, page, action="allow", **extra):
    """POST the consent form of *page* the way a browser submits it."""
    html = page.content.decode()
    data = {"transaction": transaction_of(page), "action": action}
    csrf = CSRF_INPUT.findall(html)
    if csrf:
        data["csrfmiddlewaretoken"] = csrf[0]
    data.update(extra)
    return client.post("/authorize/", data)


CONTINUE_TARGET = re.compile(r'<meta http-equiv="refresh" content="0;url=([^"]+)">')


def answered_location(response) -> str:
    """Where the answer to a consent POST sends the browser: the redirect's
    ``Location``, or the target of the continue page."""
    import html

    if response.status_code == 302:
        return response["Location"]
    assert response.status_code == 200, (response.status_code, response.content[:300])
    (target,) = CONTINUE_TARGET.findall(response.content.decode())
    return html.unescape(target)


def location_of(response, default=None) -> str:
    """Where *response* sends the browser: a redirect's ``Location`` or a
    continue page's target; *default* (when given) for anything else."""
    if response.status_code == 302:
        return response["Location"]
    if response.status_code == 200 and CONTINUE_TARGET.search(response.content.decode()):
        return answered_location(response)
    if default is not None:
        return default
    raise KeyError(f"no location in a {response.status_code} answer")


def approve(client, params, *, allow=True):
    """Open the consent page for *params* and answer it. A request the GET
    refuses returns that refusal (no page, nothing to answer)."""
    page = client.get("/authorize/", params)
    if page.status_code != 200:
        return page
    return answer(client, page, "allow" if allow else "deny")


def query(location: str) -> dict:
    return {key: values[0] for key, values in parse_qs(urlsplit(location).query, keep_blank_values=True).items()}


def obtain_code(client, app, *, resource=None, redirect_uri=APP_REDIRECT):
    verifier, challenge = pkce_pair()
    params = authorize_params(app, redirect_uri=redirect_uri, challenge=challenge, resource=resource)
    page = client.get("/authorize/", params)
    assert page.status_code == 200, page.content[:400]
    response = answer(client, page)
    location = answered_location(response)
    answered = query(location)
    assert "code" in answered, location
    return answered["code"], verifier


def exchange(client, app, code, verifier, *, redirect_uri=APP_REDIRECT, resource=None):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": app.client_id,
        "code_verifier": verifier,
    }
    if resource is not None:
        data["resource"] = resource
    return client.post("/token/", data)


def refresh(client, app, refresh_token, *, resource=None):
    data = {"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": app.client_id}
    if resource is not None:
        data["resource"] = resource
    return client.post("/token/", data)


def full_flow(client, app, **kwargs) -> dict:
    code, verifier = obtain_code(client, app, **kwargs)
    response = exchange(client, app, code, verifier)
    assert response.status_code == 200, response.content
    return response.json()
