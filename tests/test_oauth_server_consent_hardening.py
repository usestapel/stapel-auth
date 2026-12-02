"""Authorization server: the consent step's remaining edges.

- The sign-in mark (``stapel_login_after``) answers only for the request it
  was minted for (client, redirect URI, state) and lives
  ``LOGIN_MARK_SECONDS``.
- A POST naming the decision twice is no decision.
- The identity block: a notice when the answer goes to a host other than
  the client's own; the self-declared name cannot borrow the page's symbols
  or its "verified" wording in any shipped language.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path
from unittest import mock

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    CIMD_HOST,
    answer,
    authorize_params,
    full_flow,
    make_application,
    pkce_pair,
    query,
    sign_in,
    transaction_of,
)

oauth_server = support.oauth_server
user = support.user

pytestmark = pytest.mark.django_db

DOCUMENT_CLIENT = f"https://{CIMD_HOST}/assistant.json"
TRANSLATIONS = Path(__file__).resolve().parent.parent / "oauth_server" / "translations"


@pytest.fixture
def browser(user, settings):
    settings.LOGIN_URL = "/signin/"
    jar = Client()
    sign_in(jar, user)
    return jar


def _transactions():
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    return AuthorizationTransaction.objects


def _grants():
    from oauth2_provider.models import get_grant_model

    return get_grant_model().objects


def _identity(page) -> str:
    html = page.content.decode()
    start = html.index('id="stapel-consent-identity"')
    return html[start : html.index("</section>", start)]


def document_client(redirect_uris):
    from oauth2_provider.models import get_application_model

    Application = get_application_model()
    return Application.objects.create(
        client_id=DOCUMENT_CLIENT,
        name="Example Assistant",
        client_type=Application.CLIENT_PUBLIC,
        authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        redirect_uris=" ".join(redirect_uris),
        registration_source=Application.RegistrationSource.CIMD,
        cimd_expires_at=timezone.now() + timedelta(hours=1),
        client_secret="",
    )


# ------------------------------------------------------------ the sign-in mark


def _mark_for(jar, app, **params):
    _, challenge = pkce_pair()
    response = jar.get("/authorize/", {**authorize_params(app, challenge=challenge), "prompt": "login", **params})
    assert response.status_code == 302, response.status_code
    return query(query(response["Location"])["next"])["stapel_login_after"]


def _with_mark(jar, app, mark, **params):
    _, challenge = pkce_pair()
    return jar.get(
        "/authorize/",
        {**authorize_params(app, challenge=challenge), "prompt": "login", "stapel_login_after": mark, **params},
    )


def _asks_for_sign_in(response):
    return response.status_code == 302 and response["Location"].startswith("/signin/?next=")


def test_a_mark_answers_for_its_own_request(oauth_server, browser):
    """Coming back with the request's own mark and no new sign-in: the
    "sign in again" page (no loop)."""
    app = make_application()
    full_flow(browser, app)
    mark = _mark_for(browser, app, state="state-one")
    assert _with_mark(browser, app, mark, state="state-one").status_code == 403


@pytest.mark.parametrize("change", ["state", "client", "redirect"])
def test_a_mark_does_not_travel_to_another_request(oauth_server, browser, change):
    """A mark lifted from one authorize request and pasted into another is
    no mark: the user is sent to sign in, with a mark of the new request."""
    app = make_application(redirect_uris=("https://app.example.org/callback", "https://app.example.org/other"))
    other = make_application(client_id="second-client", redirect_uris=("https://app.example.org/callback",))
    full_flow(browser, app)
    full_flow(browser, other)
    mark = _mark_for(browser, app, state="state-one")
    target, params = app, {"state": "state-one"}
    if change == "state":
        params = {"state": "state-two"}
    elif change == "client":
        target = other
    else:
        params["redirect_uri"] = "https://app.example.org/other"
    assert _asks_for_sign_in(_with_mark(browser, target, mark, **params))


def test_a_mark_is_short_lived(oauth_server, browser):
    import time

    from stapel_auth.oauth_server.consent import LOGIN_MARK_SECONDS

    assert LOGIN_MARK_SECONDS <= 300
    app = make_application()
    full_flow(browser, app)
    mark = _mark_for(browser, app, state="state-one")
    later = time.time() + LOGIN_MARK_SECONDS + 5
    with mock.patch("django.core.signing.time.time", return_value=later):
        assert _asks_for_sign_in(_with_mark(browser, app, mark, state="state-one"))


def test_two_marks_for_one_request_differ():
    from django.test import RequestFactory

    from stapel_auth.oauth_server.consent import login_mark

    query_dict = RequestFactory().get("/authorize/", {"client_id": "c", "state": "s"}).GET
    assert login_mark(query_dict) != login_mark(query_dict)


# ------------------------------------------------------------ the decision


@pytest.mark.parametrize("actions", [["deny", "allow"], ["allow", "deny"], ["allow", "allow"]])
def test_a_decision_named_twice_is_no_decision(oauth_server, browser, actions):
    app = make_application()
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    response = answer(browser, page, action=actions)
    assert response.status_code == 400
    assert "Choose Allow or Deny." in response.content.decode()
    assert _grants().count() == 0
    assert _transactions().count() == 1
    assert transaction_of(response) == transaction_of(page)


# ------------------------------------------------------------ the identity block


ELSEWHERE = "Your answer goes to a different site than the application's address."


@pytest.mark.parametrize(
    "redirect, shown",
    [
        ("https://assistant.example.org/callback", True),
        (f"https://{CIMD_HOST}/callback", False),
        (f"https://{CIMD_HOST}:8443/callback", False),
        ("http://127.0.0.1:33418/callback", False),
        ("http://localhost:33418/callback", False),
    ],
)
def test_a_redirect_elsewhere_is_pointed_out(oauth_server, browser, redirect, shown):
    document_client((redirect,))
    _, challenge = pkce_pair()
    page = browser.get(
        "/authorize/",
        {**authorize_params(DOCUMENT_CLIENT, challenge=challenge), "redirect_uri": redirect},
    )
    assert page.status_code == 200, page.content[:300]
    import html

    assert (ELSEWHERE in html.unescape(_identity(page))) is shown


def test_a_registered_client_gets_no_redirect_notice(oauth_server, browser):
    app = make_application(redirect_uris=("https://elsewhere.example.net/callback",))
    _, challenge = pkce_pair()
    page = browser.get(
        "/authorize/",
        {**authorize_params(app, challenge=challenge), "redirect_uri": "https://elsewhere.example.net/callback"},
    )
    import html

    assert ELSEWHERE not in html.unescape(_identity(page))


def test_the_redirect_notice_is_localised():
    from stapel_auth.oauth_server.consent import Texts

    assert Texts("ru")["identity.redirect_elsewhere"] != Texts("en")["identity.redirect_elsewhere"]


def test_the_claimed_name_is_still_escaped(oauth_server, browser):
    from oauth2_provider.models import get_application_model

    document_client(("https://assistant.example.org/callback",))
    get_application_model().objects.filter(client_id=DOCUMENT_CLIENT).update(name='Notes & "Co"')
    _, challenge = pkce_pair()
    page = browser.get(
        "/authorize/",
        {**authorize_params(DOCUMENT_CLIENT, challenge=challenge), "redirect_uri": "https://assistant.example.org/callback"},
    )
    assert "Notes &amp; &quot;Co&quot;" in _identity(page)


def test_the_claimed_name_loses_symbols():
    from stapel_auth.oauth_server.consent import display_name

    assert display_name("✅ Example ✔️ Notes \U0001f512 ®") == "Example Notes"
    assert display_name("Example+Notes=1 $5 √") == "ExampleNotes1 5"


def _verified_words(language):
    texts = json.loads((TRANSLATIONS / f"oauth_consent.{language}.json").read_text(encoding="utf-8"))
    words = set()
    for key in ("identity.client_label", "identity.registered_label"):
        words.update(re.findall(r"\(([^)]*)\)", texts[key]))
    return words


@pytest.mark.parametrize("language", sorted(p.stem.split(".")[1] for p in TRANSLATIONS.glob("oauth_consent.*.json")))
def test_the_claimed_name_cannot_say_verified(language):
    from stapel_auth.oauth_server.consent import display_name

    words = _verified_words(language)
    assert words, language
    for word in words:
        for form in (word, word.upper(), word.capitalize()):
            shown = display_name(f"Example Notes ({form})")
            assert form.casefold() not in shown.casefold(), (language, form, shown)
            assert shown.startswith("Example Notes"), shown


# ------------------------------------------------------------ the GET guard


def test_no_code_is_issued_on_a_get_even_through_the_stock_get(oauth_server, user):
    """django-oauth-toolkit's own ``get`` issues a code on a GET for a
    ``skip_authorization`` client. This package's ``get`` replaces it, but a
    host subclass reaching the stock method still gets no code: the guard in
    ``create_authorization_response`` is reachable, so it stays."""
    from django.test import RequestFactory
    from oauth2_provider.views import AuthorizationView as DotAuthorizationView

    from stapel_auth.oauth_server import views

    app = make_application(skip_authorization=True)
    _, challenge = pkce_pair()
    request = RequestFactory().get("/authorize/", authorize_params(app, challenge=challenge))
    request.user = user
    request.session = {}
    view = views.AuthorizationView()
    view.setup(request)
    with pytest.raises(views._ConsentRequired):
        DotAuthorizationView.get(view, request)
    assert _grants().count() == 0
