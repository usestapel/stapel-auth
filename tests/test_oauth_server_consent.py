"""Authorization server: the consent step.

HTTP-level, through the mounted URLconf, with CSRF enforced. What the page
shows (verified hosts first, the client's own name marked unverified), what
the POST may change (nothing but Allow or Deny), the headers, ``prompt``,
the sign-in it asks for, and the refusals.
"""
from __future__ import annotations

import os
import re
from datetime import timedelta
from pathlib import Path

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    APP_REDIRECT,
    CIMD_HOST,
    CONFIG,
    FOREIGN_RESOURCE,
    ISSUER,
    RESOURCE,
    SECOND_RESOURCE,
    answer,
    authorize_params,
    exchange,
    full_flow,
    make_application,
    pkce_pair,
    provider_settings,
    query,
    sign_in,
    transaction_of,
)

oauth_server = support.oauth_server
user = support.user

pytestmark = pytest.mark.django_db

GOLDEN = Path(__file__).resolve().parent / "oauth_server_golden"
REGEN = os.environ.get("STAPEL_REGEN_CONSENT_GOLDEN") == "1"
DOCUMENT_CLIENT = f"https://{CIMD_HOST}/assistant.json"
DOCUMENT_REDIRECT = "https://assistant.example.org/callback"
HOSTILE_NAME = "<script>alert(1)</script>Ev\u202eil\u200b\u2066 Na\u00a0\u3000me" + "x" * 10_000


@pytest.fixture
def browser(user):
    jar = Client(enforce_csrf_checks=True)
    sign_in(jar, user)
    return jar


def _grants():
    from oauth2_provider.models import get_grant_model

    return get_grant_model().objects


def _transactions():
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    return AuthorizationTransaction.objects


def _reconfigure(settings, **overrides):
    config = {**settings.STAPEL_AUTH["OAUTH_SERVER"], **overrides}
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "OAUTH_SERVER": config}
    settings.OAUTH2_PROVIDER = provider_settings(config)


def document_client(*, name="Example Assistant", redirect_uris=(DOCUMENT_REDIRECT,)):
    """A client registered from a metadata document whose cache is fresh
    (no fetch happens)."""
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    return Application.objects.create(
        client_id=DOCUMENT_CLIENT,
        name=name,
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=" ".join(redirect_uris),
        registration_source=Application.RegistrationSource.CIMD,
        cimd_expires_at=timezone.now() + timedelta(hours=1),
        client_secret="",
    )


def open_page(jar, app, **kwargs):
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge, **kwargs)
    return jar.get("/authorize/", params), params


def text(page) -> str:
    return page.content.decode()


def section(page, element_id: str) -> str:
    html = text(page)
    start = html.index(f'id="{element_id}"')
    tag = "</section>" if "identity" in element_id else "</form>"
    return html[start : html.index(tag, start)]


def csp_of(page) -> str:
    return page["Content-Security-Policy"]


def nonce_of(page) -> str:
    (nonce,) = re.findall(r'<style nonce="([^"]+)">', text(page))
    return nonce


# ------------------------------------------------------------ 1. who is asking


def test_consent_names_the_document_host_and_the_redirect_host(oauth_server, browser):
    document_client()
    page, _ = open_page(browser, DOCUMENT_CLIENT, redirect_uri=DOCUMENT_REDIRECT)
    assert page.status_code == 200, text(page)[:400]
    identity = section(page, "stapel-consent-identity")
    assert "Application address (verified)" in identity
    assert f'<dd class="sa-host">{CIMD_HOST}</dd>' in identity
    assert '<dd class="sa-host">assistant.example.org</dd>' in identity
    assert "provided by the application, not verified" in identity
    assert "Example Assistant" in identity
    # The verified host comes first; the self-declared name last.
    assert identity.index(CIMD_HOST) < identity.index("assistant.example.org") < identity.index("Example Assistant")


def test_loopback_redirect_is_an_application_on_this_device(oauth_server, browser):
    app = make_application(client_id="loopback-client", redirect_uris=("http://127.0.0.1/callback",))
    page, _ = open_page(browser, app, redirect_uri="http://127.0.0.1:51234/callback")
    assert page.status_code == 200
    identity = section(page, "stapel-consent-identity")
    assert "an application on this device" in identity
    assert "127.0.0.1" not in identity


def test_hostile_client_name_is_escaped_stripped_and_capped(oauth_server, browser):
    document_client(name=HOSTILE_NAME[:255])
    page, _ = open_page(browser, DOCUMENT_CLIENT, redirect_uri=DOCUMENT_REDIRECT)
    html = text(page)
    assert "<script" not in html
    # "<" and ">" are symbols (Sm): removed before the template escapes.
    assert "scriptalert(1)/scriptEvil Na me" in html
    for invisible in ("\u202e", "\u200b", "\u2066", "\u00a0", "\u3000"):
        assert invisible not in html, repr(invisible)
    (claimed,) = re.findall(r'<div class="sa-row sa-claimed"><dt>[^<]*</dt><dd>([^<]*)</dd>', html)
    import html as html_module

    assert len(html_module.unescape(claimed)) <= 64
    assert claimed.endswith("\u2026")


def test_display_name_rules():
    from stapel_auth.oauth_server.consent import display_name

    assert display_name("A\u202eB\u2066C\u200bD\ufeffE") == "ABCDE"
    assert display_name("  a\t\n\u00a0\u2003b  ") == "a b"
    assert display_name("x" * 10_000) == "x" * 63 + "\u2026"
    assert display_name("\uff21\uff42\uff43") == "Abc"  # fullwidth folded by NFKC
    assert display_name("x" + "\u0301" * 50) == "x\u0301\u0301"
    assert display_name(None) == ""
    assert display_name("\x00\x07ok\x1b") == "ok"


def test_no_logo_link_or_image_from_the_document(oauth_server, browser):
    document_client()
    page, _ = open_page(browser, DOCUMENT_CLIENT, redirect_uri=DOCUMENT_REDIRECT)
    html = text(page)
    assert "<img" not in html
    assert "<a " not in html
    assert "src=" not in html


def test_registered_client_shows_the_operator_name_as_verified(oauth_server, browser, settings):
    app = make_application(name="Name from the row")
    document_client()
    _reconfigure(
        settings,
        VERIFIED_CLIENT_NAMES={app.client_id: "Example Integration", DOCUMENT_CLIENT: "Must not be shown"},
    )
    page, _ = open_page(browser, app)
    identity = section(page, "stapel-consent-identity")
    assert "Registered application (verified)" in identity
    assert '<dd class="sa-host">Example Integration</dd>' in identity
    assert "Name from the row" in identity and "not verified" in identity

    page, _ = open_page(browser, DOCUMENT_CLIENT, redirect_uri=DOCUMENT_REDIRECT)
    assert "Must not be shown" not in text(page)

    unnamed = make_application(client_id="unnamed-client")
    page, _ = open_page(browser, unnamed)
    assert "An application registered with this service" in section(page, "stapel-consent-identity")


# ------------------------------------------------------------ 2. what is granted


def test_grant_shows_account_resource_scopes_and_lifetime(oauth_server, browser, user, settings):
    _reconfigure(
        settings,
        SCOPES={"read": "Read your notes", "write": "Change your notes"},
        RESOURCE_LABELS={RESOURCE: "Example notes"},
    )
    app = make_application()
    page, _ = open_page(browser, app, resource=[RESOURCE, SECOND_RESOURCE], scope="read write")
    html = text(page)
    local, domain = user.email.split("@")
    assert f"{local[0]}***@{domain}" in html
    assert user.email not in html
    assert "<li>Example notes</li>" in html
    assert "<li>api.example.com</li>" in html
    assert "Read your notes" in html and "Change your notes" in html
    assert "Read-only" not in html, "read-only claimed with no READ_ONLY_SCOPES"
    assert "ends after 30 days without use" in html
    assert "You can revoke this access at any time." in html

    _reconfigure(settings, READ_ONLY_SCOPES=["read"])
    page, _ = open_page(browser, app, scope="read write")
    assert "Read-only" not in text(page), "read-only claimed with a write scope granted"
    page, _ = open_page(browser, app, scope="read")
    assert "Read-only: the application can read your data" in text(page)


def test_duration_wording():
    from stapel_auth.oauth_server.consent import Texts, duration

    english, russian = Texts("en"), Texts("ru")
    assert duration(86400, english) == "1 day"
    assert duration(30 * 86400, english) == "30 days"
    assert duration(7200, english) == "2 hours"
    assert duration(3660, english) == "61 minutes"
    assert duration(86400, russian) == "1 день"
    assert duration(2 * 86400, russian) == "2 дня"
    assert duration(30 * 86400, russian) == "30 дней"
    assert duration(21 * 86400, russian) == "21 день"
    assert duration(12 * 3600, russian) == "12 часов"


# ------------------------------------------------------------ 3. bound to what the user saw


def test_page_carries_only_the_transaction_and_csrf(oauth_server, browser):
    page, params = open_page(browser, make_application())
    form = section(page, "stapel-consent-decision")
    hidden = re.findall(r'<input type="hidden" name="([^"]+)"', form)
    assert sorted(hidden) == ["csrfmiddlewaretoken", "transaction"]
    for value in (params["code_challenge"], params["state"], APP_REDIRECT, params["client_id"]):
        assert value not in form


def test_transaction_is_stored_hashed_short_lived_and_bound(oauth_server, browser, user):
    page, params = open_page(browser, make_application())
    token = transaction_of(page)
    (row,) = _transactions().all()
    assert token not in str(row.__dict__)
    assert row.user_id == user.pk
    assert 0 < (row.expires - timezone.now()).total_seconds() <= 600
    assert row.request["code_challenge"] == params["code_challenge"]
    assert row.request["resources"] == [RESOURCE]
    assert row.request["scopes"] == ["read"]


TAMPERING = {
    "client_id": "other-public-client",
    "redirect_uri": "https://evil.example/callback",
    "scope": "read write admin",
    "resource": FOREIGN_RESOURCE,
    "code_challenge": "A" * 43,
    "code_challenge_method": "plain",
    "state": "attacker-state",
    "nonce": "attacker-nonce",
    "response_type": "token",
    "response_mode": "fragment",
    "allow": "Authorize",
}


@pytest.mark.parametrize("field", sorted(TAMPERING))
def test_tampered_post_fields_have_no_effect(oauth_server, browser, field):
    make_application(client_id="other-public-client", redirect_uris=("https://evil.example/callback",))
    app = make_application()
    verifier, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    page = browser.get("/authorize/", params)
    response = answer(browser, page, "allow", **{field: TAMPERING[field]})
    location = support.answered_location(response)
    assert location.startswith(APP_REDIRECT + "?")
    answered = query(location)
    assert answered["state"] == "st-1"
    grant = _grants().get(code=answered["code"])
    assert (grant.application_id, grant.redirect_uri, grant.scope, grant.resource) == (
        app.pk,
        APP_REDIRECT,
        "read",
        [RESOURCE],
    )
    assert (grant.code_challenge, grant.code_challenge_method) == (challenge, "S256")
    assert exchange(Client(), app, answered["code"], verifier).status_code == 200


def test_query_on_the_consent_post_has_no_effect(oauth_server, browser):
    app = make_application()
    page, _ = open_page(browser, app)
    html = text(page)
    data = {
        "transaction": transaction_of(page),
        "action": "allow",
        "csrfmiddlewaretoken": re.findall(r'name="csrfmiddlewaretoken" value="([^"]+)"', html)[0],
    }
    hostile = (
        "redirect_uri=https%3A%2F%2Fevil.example%2Fcallback&scope=admin&response_mode=fragment&resource="
        + FOREIGN_RESOURCE
    )
    response = browser.post("/authorize/?" + hostile, data)
    location = support.answered_location(response)
    grant = _grants().get(code=query(location)["code"])
    assert (grant.redirect_uri, grant.scope, grant.resource) == (APP_REDIRECT, "read", [RESOURCE])
    assert "#" not in location


def test_replayed_transaction_is_refused(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    assert "code" in query(support.answered_location(answer(browser, page)))
    replay = answer(browser, page)
    assert replay.status_code == 400
    assert "Location" not in replay
    assert "expired or has already been answered" in text(replay)
    assert _grants().count() == 1


def test_transaction_of_another_user_is_refused(oauth_server, browser, django_user_model):
    page, _ = open_page(browser, make_application())
    intruder = Client(enforce_csrf_checks=True)
    sign_in(intruder, django_user_model.objects.create_user(username="intruder", email="intruder@example.com"))
    intruder.get("/authorize/", authorize_params(make_application(client_id="c2"), challenge=pkce_pair()[1]))
    response = answer(intruder, page, csrfmiddlewaretoken=intruder.cookies["csrftoken"].value)
    assert response.status_code == 403
    assert "Location" not in response
    assert _grants().count() == 0
    # Not consumed by the refusal: the owner can still answer.
    assert "code" in query(support.answered_location(answer(browser, page)))


def test_transaction_of_another_session_is_refused(oauth_server, browser, user):
    page, _ = open_page(browser, make_application())
    other_session = Client(enforce_csrf_checks=True)
    sign_in(other_session, user)
    other_session.get("/authorize/", authorize_params(make_application(client_id="c2"), challenge=pkce_pair()[1]))
    response = answer(other_session, page, csrfmiddlewaretoken=other_session.cookies["csrftoken"].value)
    assert response.status_code == 403
    assert _grants().count() == 0


def test_expired_transaction_offers_a_restart(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    _transactions().update(expires=timezone.now() - timedelta(seconds=1))
    response = answer(browser, page)
    assert response.status_code == 400
    assert "Go back to the application and start again" in text(response)
    assert _transactions().count() == 0
    assert _grants().count() == 0


def test_expired_rows_are_purged_and_pending_pages_are_capped(oauth_server, browser):
    from stapel_auth.oauth_server.consent import TRANSACTIONS_PER_USER

    app = make_application()
    open_page(browser, app)
    _transactions().update(expires=timezone.now() - timedelta(seconds=1))
    open_page(browser, app)
    assert _transactions().filter(expires__lt=timezone.now()).count() == 0
    for _ in range(TRANSACTIONS_PER_USER + 5):
        open_page(browser, app)
    assert _transactions().count() == TRANSACTIONS_PER_USER


# ------------------------------------------------------------ 4. explicit decisions


def test_deny_returns_access_denied_with_state_and_iss(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    response = answer(browser, page, "deny")
    location = support.answered_location(response)
    answered = query(location)
    assert answered == {"error": "access_denied", "state": "st-1", "iss": ISSUER}
    assert location.startswith(APP_REDIRECT + "?")
    assert _transactions().count() == 0
    assert answer(browser, page, "allow").status_code == 400
    assert _grants().count() == 0


@pytest.mark.parametrize("action", [None, "", "Allow", "yes", "allow deny"])
def test_anything_but_allow_or_deny_shows_the_page_again(oauth_server, browser, action):
    page, _ = open_page(browser, make_application())
    extra = {} if action is None else {"action": action}
    data = {"transaction": transaction_of(page), **extra}
    data["csrfmiddlewaretoken"] = re.findall(r'name="csrfmiddlewaretoken" value="([^"]+)"', text(page))[0]
    response = browser.post("/authorize/", data)
    assert response.status_code == 400
    assert "Location" not in response
    assert "Choose Allow or Deny." in text(response)
    assert transaction_of(response) == transaction_of(page)
    assert _grants().count() == 0
    assert "code" in query(support.answered_location(answer(browser, page)))


# ------------------------------------------------------------ 5. headers


def _expected_csp(nonce):
    return (
        f"default-src 'none'; style-src 'nonce-{nonce}'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )


SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def _assert_headers(response):
    """The page's headers; ``form-action`` is this origin only, so no client
    origin appears in the policy."""
    assert csp_of(response) == _expected_csp(nonce_of(response))
    for header, value in SECURITY_HEADERS.items():
        assert response[header] == value, header
    assert "<script" not in text(response)
    assert "style=" not in text(response)


def test_consent_headers(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    _assert_headers(page)
    assert "app.example.org" not in csp_of(page)
    # Two pages, two nonces.
    again, _ = open_page(browser, make_application(client_id="c2"))
    assert nonce_of(again) != nonce_of(page)


CONTINUE_CASES = {
    "https": ("https://app.example.org/callback", "https://app.example.org/callback"),
    "loopback-v4": ("http://127.0.0.1/callback", "http://127.0.0.1:51234/callback"),
    "loopback-name": ("http://localhost/callback", "http://localhost:8765/callback"),
    "loopback-v6": ("http://[::1]/callback", "http://[::1]:51234/callback"),
}


def _continue_target(response) -> str:
    """The continue page's target, after checking the page: 200, no
    ``Location``, the headers, an immediate refresh and a link to the same
    target, no script and no form."""
    import html as html_module

    assert response.status_code == 200, (response.status_code, response.get("Location"))
    assert "Location" not in response
    _assert_headers(response)
    body = text(response)
    assert "<form" not in body
    (target,) = re.findall(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', body)
    (link,) = re.findall(r'<a class="sa-link" href="([^"]+)">([^<]+)</a>', body)
    assert link[0] == target
    assert link[1].strip()
    return html_module.unescape(target)


@pytest.mark.parametrize("case", sorted(CONTINUE_CASES))
@pytest.mark.parametrize("action", ["allow", "deny"])
def test_every_answer_is_the_continue_page(oauth_server, browser, case, action):
    """The answer to the consent POST is never a redirect: Chromium applies
    ``form-action`` to the whole redirect chain after a form POST, so a
    client callback that redirects on to another origin would be blocked.
    The page moves on by ``<meta http-equiv="refresh">`` and a link."""
    registered, used = CONTINUE_CASES[case]
    app = make_application(client_id=f"continue-{case}", redirect_uris=(registered,))
    page, _ = open_page(browser, app, redirect_uri=used)
    _assert_headers(page)
    target = _continue_target(answer(browser, page, action))
    assert target.startswith(used + "?")
    answered = query(target)
    assert answered["iss"] == ISSUER and answered["state"] == "st-1"
    assert ("code" in answered) is (action == "allow")
    assert answered.get("error") == (None if action == "allow" else "access_denied")


def test_continue_target_is_escaped(oauth_server, browser):
    registered = "https://app.example.org/callback?tenant=a&b=it's"
    app = make_application(client_id="escaped", redirect_uris=(registered,))
    page, _ = open_page(browser, app, redirect_uri=registered)
    response = answer(browser, page)
    (raw,) = re.findall(r'<meta http-equiv="refresh" content="0;url=([^"]+)">', text(response))
    assert "tenant=a&amp;b=" in raw and "&amp;code=" in raw
    assert re.search(r"&(?!amp;)", raw) is None and "'" not in raw and "<" not in raw
    target = _continue_target(response)
    assert query(target)["b"] == "it's" and query(target)["tenant"] == "a" and "code" in query(target)


def test_continue_page_is_localised(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    data = {
        "transaction": transaction_of(page),
        "action": "allow",
        "csrfmiddlewaretoken": support.CSRF_INPUT.findall(text(page))[0],
    }
    response = browser.post("/authorize/", data, HTTP_ACCEPT_LANGUAGE="ru")
    _continue_target(response)
    assert response["Content-Language"] == "ru"
    assert "Перейти в приложение" in text(response)


@pytest.mark.parametrize("target", ["javascript:alert(1)", "data:text/html,x", "ftp://app.example.org/", "//app.example.org/"])
def test_continue_page_only_ever_targets_http_or_https(oauth_server, rf, target):
    from django.core.exceptions import SuspiciousOperation

    from stapel_auth.oauth_server import consent

    request = rf.post("/authorize/")
    with pytest.raises(SuspiciousOperation):
        consent.continue_page(request, target, consent.texts_for(request))


def test_error_pages_carry_the_headers(oauth_server, browser, client):
    _, challenge = pkce_pair()
    unknown = browser.get("/authorize/", authorize_params("no-such-client", challenge=challenge))
    assert unknown.status_code == 400
    _assert_headers(unknown)
    page, _ = open_page(browser, make_application())
    answer(browser, page)
    replay = answer(browser, page)
    _assert_headers(replay)


def test_headers_do_not_depend_on_the_hosts_middleware(oauth_server, browser, settings):
    settings.MIDDLEWARE = [
        m for m in settings.MIDDLEWARE if not m.endswith(("XFrameOptionsMiddleware", "SecurityMiddleware"))
    ]
    page, _ = open_page(browser, make_application())
    _assert_headers(page)
    _continue_target(answer(browser, page))
    _assert_headers(answer(browser, page))


# ------------------------------------------------------------ 6. prompt


def test_prompt_none_never_shows_a_page(oauth_server, browser, client):
    app = make_application()
    _, challenge = pkce_pair()
    params = authorize_params(app, challenge=challenge)
    response = browser.get("/authorize/", {**params, "prompt": "none"})
    assert response.status_code == 302
    assert query(response["Location"]) == {"error": "interaction_required", "state": "st-1", "iss": ISSUER}
    response = client.get("/authorize/", {**params, "prompt": "none"})
    assert query(response["Location"]) == {"error": "login_required", "state": "st-1", "iss": ISSUER}
    # A bad redirect is an error page, signed in or not: never a redirect.
    for jar in (browser, client):
        bad = jar.get("/authorize/", {**params, "prompt": "none", "redirect_uri": "https://evil.example/cb"})
        assert bad.status_code == 400 and "Location" not in bad
    assert _transactions().count() == 0
    assert _grants().count() == 0


@pytest.mark.parametrize("prompt", ["select_account", "create", "none login", "none consent", "consent bogus"])
def test_unknown_or_conflicting_prompt_is_invalid_request(oauth_server, browser, client, prompt):
    app = make_application()
    _, challenge = pkce_pair()
    params = {**authorize_params(app, challenge=challenge), "prompt": prompt}
    for jar in (browser, client):
        response = jar.get("/authorize/", params)
        assert response.status_code == 302, (prompt, response.status_code)
        answered = query(response["Location"])
        assert answered["error"] == "invalid_request" and answered["state"] == "st-1" and answered["iss"] == ISSUER


def test_repeated_prompt_parameter_is_invalid_request(oauth_server, browser):
    app = make_application()
    _, challenge = pkce_pair()
    params = {**authorize_params(app, challenge=challenge), "prompt": ["consent", "login"]}
    response = browser.get("/authorize/", params)
    assert query(response["Location"])["error"] == "invalid_request"


def test_prompt_consent_shows_the_page(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    _, challenge = pkce_pair()
    page = browser.get(
        "/authorize/", {**authorize_params(make_application(client_id="c2"), challenge=challenge), "prompt": "consent"}
    )
    assert page.status_code == 200 and transaction_of(page)


def _follow_next(jar, location):
    return jar.get(query(location)["next"])


def test_prompt_login_asks_for_a_new_sign_in(oauth_server, browser, user, settings):
    settings.LOGIN_URL = "/signin/"
    app = make_application()
    full_flow(browser, app)  # approved before: only prompt=login asks
    _, challenge = pkce_pair()
    params = {**authorize_params(app, challenge=challenge), "prompt": "login"}
    response = browser.get("/authorize/", params)
    assert response.status_code == 302
    assert response["Location"].startswith("/signin/?next=")
    next_url = query(response["Location"])["next"]
    assert next_url.startswith("/authorize/?")
    assert "prompt=login" in next_url and "stapel_login_after=" in next_url
    # Back without signing in again: a page that offers the sign-in, no loop.
    again = _follow_next(browser, response["Location"])
    assert again.status_code == 403
    assert "sign in again" in text(again)
    assert 'href="/signin/?next=' in text(again)
    # Signed in again (a new session): the consent page.
    sign_in(browser, user)
    page = _follow_next(browser, response["Location"])
    assert page.status_code == 200 and transaction_of(page)


def test_anonymous_prompt_login_signs_in_once(oauth_server, client, settings):
    settings.LOGIN_URL = "/signin/"
    app = make_application()
    _, challenge = pkce_pair()
    response = client.get("/authorize/", {**authorize_params(app, challenge=challenge), "prompt": "login consent"})
    next_url = query(response["Location"])["next"]
    assert "prompt=consent" in next_url
    assert "login" not in next_url.split("prompt=")[1].split("&")[0]


def test_metadata_does_not_advertise_prompt(oauth_server, client):
    data = client.get("/.well-known/oauth-authorization-server").json()
    assert "prompt_values_supported" not in data


# ------------------------------------------------------------ 7. sign-in redirect


def test_signed_out_user_returns_to_this_authorize_path_only(oauth_server, client, settings):
    settings.LOGIN_URL = "/signin/"
    app = make_application()
    _, challenge = pkce_pair()
    params = {**authorize_params(app, challenge=challenge), "next": "https://evil.example/", "approval_prompt": "auto"}
    response = client.get("/authorize/", params)
    assert response.status_code == 302
    location = response["Location"]
    assert location.startswith("/signin/?next=")
    next_url = query(location)["next"]
    assert next_url.startswith("/authorize/?")
    assert "approval_prompt" not in next_url
    assert set(query(next_url)) >= {"client_id", "redirect_uri", "code_challenge", "state", "next"}


def test_signed_out_user_with_an_unknown_client_gets_a_page(oauth_server, client, settings):
    settings.LOGIN_URL = "/signin/"
    _, challenge = pkce_pair()
    response = client.get("/authorize/", authorize_params("no-such-client", challenge=challenge))
    assert response.status_code == 400 and "Location" not in response


LOGIN_URLS = {
    "/signin/": None,
    "https://auth.example.com/signin/": None,
    "https://auth.example.com:443/signin/": None,
    "https://login.example.net/signin/": "stapel_auth.E025",
    "http://auth.example.com/signin/": "stapel_auth.E025",
    "https://auth.example.com:8443/signin/": "stapel_auth.E025",
    "//evil.example/signin/": "stapel_auth.E025",
    "/\\evil.example/signin/": "stapel_auth.E025",
    "signin/": "stapel_auth.E025",
}


@pytest.mark.parametrize("login_url", sorted(LOGIN_URLS))
def test_login_url_must_be_on_the_issuer_origin(oauth_server, settings, login_url):
    from stapel_auth.oauth_server.checks import check_oauth_server

    settings.LOGIN_URL = login_url
    ids = [m.id for m in check_oauth_server()]
    expected = LOGIN_URLS[login_url]
    assert ids == ([expected] if expected else []), ids


def test_login_url_elsewhere_is_refused_at_request_time(oauth_server, client, settings):
    from django.core.exceptions import ImproperlyConfigured

    from stapel_auth.oauth_server.checks import check_oauth_server

    settings.LOGIN_URL = "https://login.example.net/signin/"
    _, challenge = pkce_pair()
    with pytest.raises(ImproperlyConfigured, match="E025"):
        client.get("/authorize/", authorize_params(make_application(), challenge=challenge))
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "AUTH_OAUTH_SERVER": False}
    assert check_oauth_server() == []


# ------------------------------------------------------------ 8. recent sign-in before a first consent


def _age_sessions(user, seconds):
    from stapel_auth.models import UserSession

    then = timezone.now() - timedelta(seconds=seconds)
    UserSession.objects.filter(user=user).update(created_at=then, authenticated_at=then)


def test_first_consent_needs_a_recent_sign_in(oauth_server, browser, user, settings):
    settings.LOGIN_URL = "/signin/"
    app = make_application()
    _age_sessions(user, 16 * 60)
    response, _ = open_page(browser, app)
    assert response.status_code == 302
    assert response["Location"].startswith("/signin/?next=")
    assert _transactions().count() == 0
    stale = _follow_next(browser, response["Location"])
    assert stale.status_code == 403 and "sign in again" in text(stale)
    sign_in(browser, user)
    page = _follow_next(browser, response["Location"])
    assert page.status_code == 200


def test_recent_enough_sign_in_is_accepted(oauth_server, browser, user):
    _age_sessions(user, 14 * 60)
    page, _ = open_page(browser, make_application())
    assert page.status_code == 200


def test_client_approved_before_needs_no_new_sign_in(oauth_server, browser, user):
    app = make_application()
    full_flow(browser, app)
    _age_sessions(user, 24 * 3600)
    page, _ = open_page(browser, app)
    assert page.status_code == 200
    page, _ = open_page(browser, make_application(client_id="never-approved"))
    assert page.status_code == 302


def test_fresh_sign_in_window_can_be_switched_off(oauth_server, browser, user, settings):
    _reconfigure(settings, CONSENT_FRESH_LOGIN_SECONDS=None)
    _age_sessions(user, 24 * 3600)
    page, _ = open_page(browser, make_application())
    assert page.status_code == 200


def test_session_without_a_first_party_token_has_no_sign_in_time(oauth_server, client, user, settings):
    """A Django session alone says nothing about when the user signed in
    (``last_login`` is also written by the JWT middleware's per-request
    login), so the built-in signal answers None and a first consent asks."""
    settings.LOGIN_URL = "/signin/"
    client.force_login(user)
    response, _ = open_page(client, make_application())
    assert response.status_code == 302 and response["Location"].startswith("/signin/")


def test_stolen_old_token_reaching_a_new_client_is_sent_to_sign_in(oauth_server, user, settings):
    """A first-party token of a session signed in long ago, presented as the
    cookie by a new browser: the middleware logs it in, but the session it
    names is old, so a client never approved asks for a sign-in."""
    from stapel_core.django.jwt.utils import jwt_cookie_names

    settings.LOGIN_URL = "/signin/"
    victim = Client()
    sign_in(victim, user)
    _age_sessions(user, 3 * 3600)
    attacker = Client()
    attacker.cookies[jwt_cookie_names()[0]] = victim.cookies[jwt_cookie_names()[0]].value
    response, _ = open_page(attacker, make_application())
    assert response.status_code == 302 and response["Location"].startswith("/signin/")
    assert _transactions().count() == 0


def signed_in_now(request):
    return timezone.now()


def test_authenticated_at_hook_replaces_the_signal(oauth_server, client, user, settings):
    _reconfigure(settings, AUTHENTICATED_AT="stapel_auth.tests.test_oauth_server_consent.signed_in_now")
    client.force_login(user)
    page, _ = open_page(client, make_application())
    assert page.status_code == 200


# ------------------------------------------------------------ 9. refusals


def test_resource_outside_the_list_is_never_shown(oauth_server, browser):
    page, _ = open_page(browser, make_application(), resource=[RESOURCE, FOREIGN_RESOURCE])
    assert page.status_code == 302
    assert query(page["Location"]) == {"error": "invalid_target", "state": "st-1", "iss": ISSUER}
    assert _transactions().count() == 0


def refuse_everyone(user):
    return "secret policy reason 7f3a"


def test_principal_refused_by_host_policy_gets_a_page(oauth_server, browser, settings):
    _reconfigure(settings, PRINCIPAL_POLICY="stapel_auth.tests.test_oauth_server_consent.refuse_everyone")
    page, _ = open_page(browser, make_application())
    assert page.status_code == 403
    assert "This account cannot connect applications." in text(page)
    assert "7f3a" not in text(page)
    _assert_headers(page)


def test_policy_change_between_page_and_answer_is_refused(oauth_server, browser, settings):
    page, _ = open_page(browser, make_application())
    _reconfigure(settings, PRINCIPAL_POLICY="stapel_auth.tests.test_oauth_server_consent.refuse_everyone")
    response = answer(browser, page)
    assert response.status_code == 403 and "Location" not in response
    assert _grants().count() == 0


def test_inactive_user_between_page_and_answer_is_refused(oauth_server, browser, user, settings):
    settings.AUTHENTICATION_BACKENDS = [
        *settings.AUTHENTICATION_BACKENDS,
        "django.contrib.auth.backends.AllowAllUsersModelBackend",
    ]
    jar = Client(enforce_csrf_checks=True)
    sign_in(jar, user, backend="django.contrib.auth.backends.AllowAllUsersModelBackend")
    page, _ = open_page(jar, make_application())
    user.is_active = False
    user.save(update_fields=["is_active"])
    response = answer(jar, page)
    assert response.status_code == 403 and "Location" not in response
    assert _grants().count() == 0


def test_client_no_longer_allowed_between_page_and_answer(oauth_server, browser, settings):
    document_client()
    page, _ = open_page(browser, DOCUMENT_CLIENT, redirect_uri=DOCUMENT_REDIRECT)
    assert page.status_code == 200
    _reconfigure(settings, CIMD_ALLOWED_HOSTS=["other.example.org"])
    for action in ("allow", "deny"):
        response = answer(browser, page, action)
        assert response.status_code == 400 and "Location" not in response, action
    assert _grants().count() == 0


def test_deleted_client_between_page_and_answer(oauth_server, browser):
    app = make_application()
    page, _ = open_page(browser, app)
    app.delete()
    response = answer(browser, page)
    assert response.status_code == 400
    assert "no longer allowed" in text(response)


def test_resource_removed_between_page_and_answer(oauth_server, browser, settings):
    page, _ = open_page(browser, make_application(), resource=SECOND_RESOURCE)
    _reconfigure(settings, RESOURCES=[RESOURCE], RESOURCE_SERVERS={})
    response = answer(browser, page)
    assert response.status_code == 400 and "Location" not in response
    assert _grants().count() == 0


def test_signed_out_post_answers_nothing(oauth_server, browser, client):
    page, _ = open_page(browser, make_application())
    response = client.post("/authorize/", {"transaction": transaction_of(page), "action": "allow"})
    assert response.status_code == 400 and "Location" not in response
    assert _grants().count() == 0


# ------------------------------------------------------------ 10. accessibility, i18n, host seams


def test_deny_is_the_default_button_and_first_in_focus_order(oauth_server, browser):
    page, _ = open_page(browser, make_application())
    form = section(page, "stapel-consent-decision")
    buttons = re.findall(r"<button ([^>]*)>([^<]+)</button>", form)
    assert [(re.search(r'value="(\w+)"', attrs).group(1), label) for attrs, label in buttons] == [
        ("deny", "Deny"),
        ("allow", "Allow"),
    ]
    assert all('type="submit"' in attrs for attrs, _ in buttons)
    assert "autofocus" not in text(page)
    assert "tabindex" not in text(page)
    html = text(page)
    assert '<html lang="en">' in html
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in html
    assert re.search(r"<h1>[^<]+</h1>", html)


def test_texts_follow_the_language(oauth_server, browser):
    _, challenge = pkce_pair()
    page = browser.get(
        "/authorize/", authorize_params(make_application(), challenge=challenge), HTTP_ACCEPT_LANGUAGE="ru"
    )
    html = text(page)
    assert '<html lang="ru">' in html
    assert page["Content-Language"] == "ru"
    assert ">Отказать</button>" in html and ">Разрешить</button>" in html
    assert "30 дней" in html


def test_unknown_language_falls_back_without_reading_files(oauth_server, browser):
    _, challenge = pkce_pair()
    page = browser.get(
        "/authorize/",
        authorize_params(make_application(), challenge=challenge),
        HTTP_X_APP_LANGUAGE="../../../etc/passwd",
    )
    assert page.status_code == 200
    assert '<html lang="en">' in text(page)


def test_catalogs_cover_the_canon():
    import json

    from stapel_auth.oauth_server.consent import TEXTS

    folder = Path(__file__).resolve().parent.parent / "oauth_server" / "translations"
    english = json.loads((folder / "oauth_consent.en.json").read_text())
    russian = json.loads((folder / "oauth_consent.ru.json").read_text())
    assert english == TEXTS
    assert set(TEXTS) <= set(russian)
    slot = re.compile(r"\{(\w+)\}")
    for key, value in TEXTS.items():
        assert set(slot.findall(russian[key])) == set(slot.findall(value)), key


def test_host_catalog_overrides_a_text(oauth_server, browser, settings, tmp_path):
    (tmp_path / "translations").mkdir()
    (tmp_path / "translations" / "oauth_consent.en.json").write_text('{"decision.allow": "Connect"}')
    settings.STAPEL_I18N = {**(getattr(settings, "STAPEL_I18N", None) or {}), "EXTRA_CATALOG_DIRS": [str(tmp_path)]}
    page, _ = open_page(browser, make_application())
    assert ">Connect</button>" in text(page)


def _host_template(settings, tmp_path, body):
    folder = tmp_path / "stapel_auth_oauth_server"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "consent.html").write_text(body)
    engines = [dict(engine) for engine in settings.TEMPLATES]
    engines[0] = {**engines[0], "DIRS": [str(tmp_path)]}
    settings.TEMPLATES = engines


def extra_context(request, context):
    return {"brand": "Example Brand", "identity_block": "<p>forged</p>", "csp_nonce": "forged"}


def test_host_template_restyles_but_keeps_the_security_blocks(oauth_server, browser, settings, tmp_path):
    _host_template(
        settings,
        tmp_path,
        '{% extends "stapel_auth_oauth_server/consent.html" %}'
        "{% block stylesheet %}body{color:#123}{% endblock %}"
        "{% block content %}<p>{{ brand }}</p>{{ block.super }}{% endblock %}",
    )
    _reconfigure(settings, CONSENT_CONTEXT="stapel_auth.tests.test_oauth_server_consent.extra_context")
    page, _ = open_page(browser, make_application())
    html = text(page)
    assert page.status_code == 200
    assert "<p>Example Brand</p>" in html and "body{color:#123}" in html
    assert "forged" not in html
    assert html.count('id="stapel-consent-identity"') == 1
    _assert_headers(page)


@pytest.mark.parametrize(
    "body",
    [
        "<html><body>{{ grant_block }}{{ decision_block }}</body></html>",
        "<html><body>{{ identity_block }}<form method=post><button>Allow</button></form></body></html>",
        "<html><body>{{ identity_block }}{{ identity_block }}{{ decision_block }}</body></html>",
    ],
)
def test_host_template_cannot_drop_the_security_blocks(oauth_server, browser, settings, tmp_path, body):
    from django.core.exceptions import ImproperlyConfigured

    _host_template(settings, tmp_path, body)
    with pytest.raises(ImproperlyConfigured, match="security block"):
        open_page(browser, make_application())


def test_pages_render_without_the_hosts_template_dirs(oauth_server, browser, settings):
    settings.TEMPLATES = [{**settings.TEMPLATES[0], "APP_DIRS": False, "DIRS": []}]
    page, _ = open_page(browser, make_application())
    assert page.status_code == 200
    assert "Allow access to your account" in text(page)
    _assert_headers(page)


# ------------------------------------------------------------ golden pages


def _normalised(page) -> str:
    html = text(page)
    html = re.sub(r'nonce="[^"]+"', 'nonce="NONCE"', html)
    html = re.sub(r'name="csrfmiddlewaretoken" value="[^"]+"', 'name="csrfmiddlewaretoken" value="CSRF"', html)
    html = re.sub(r'name="transaction" value="[^"]+"', 'name="transaction" value="TRANSACTION"', html)
    return html


def _golden(name, page):
    path = GOLDEN / name
    rendered = _normalised(page)
    if REGEN:
        GOLDEN.mkdir(exist_ok=True)
        path.write_text(rendered)
    assert rendered == path.read_text(), f"{name} drifted; regenerate with STAPEL_REGEN_CONSENT_GOLDEN=1"


@pytest.fixture
def owner(django_user_model):
    return django_user_model.objects.create_user(username="golden-owner", email="owner@example.com")


def test_golden_document_client(oauth_server, owner, settings):
    _reconfigure(settings, RESOURCE_LABELS={RESOURCE: "Example notes"}, READ_ONLY_SCOPES=["read"])
    jar = Client(enforce_csrf_checks=True)
    sign_in(jar, owner)
    document_client()
    page, _ = open_page(jar, DOCUMENT_CLIENT, redirect_uri=DOCUMENT_REDIRECT)
    _golden("consent_document_client.html", page)
    out = os.environ.get("STAPEL_CONSENT_PAGE_OUT")
    if out:
        Path(out).write_bytes(page.content)


def test_golden_loopback_client(oauth_server, owner):
    jar = Client(enforce_csrf_checks=True)
    sign_in(jar, owner)
    app = make_application(client_id="loopback-client", redirect_uris=("http://127.0.0.1/callback",), name="CLI tool")
    page, _ = open_page(jar, app, redirect_uri="http://127.0.0.1:51234/callback")
    _golden("consent_loopback_client.html", page)


# ------------------------------------------------------------ posture


def test_config_checks_cover_the_consent_keys(oauth_server, settings):
    from stapel_auth.oauth_server.checks import check_oauth_server

    cases = {
        "RESOURCE_LABELS": ({FOREIGN_RESOURCE: "x"}, "stapel_auth.E013"),
        "READ_ONLY_SCOPES": (["write"], "stapel_auth.E014"),
        "AUTHENTICATED_AT": ("stapel_auth.does_not_exist.hook", "stapel_auth.E015"),
        "CONSENT_CONTEXT": ("stapel_auth.does_not_exist.hook", "stapel_auth.E015"),
    }
    for key, (value, check_id) in cases.items():
        _reconfigure(settings, **{key: value})
        assert [m.id for m in check_oauth_server()] == [check_id], key
        _reconfigure(settings, **{key: CONFIG.get(key, {"RESOURCE_LABELS": {}, "READ_ONLY_SCOPES": []}.get(key))})
    for seconds in (59, 86401):
        _reconfigure(settings, CONSENT_FRESH_LOGIN_SECONDS=seconds)
        assert [m.id for m in check_oauth_server()] == ["stapel_auth.E017"], seconds
    _reconfigure(settings, CONSENT_FRESH_LOGIN_SECONDS=None)
    assert check_oauth_server() == []
