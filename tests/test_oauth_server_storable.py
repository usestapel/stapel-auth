"""Authorization server: every value the code issuance writes fits its column.

The authorize GET stores the validated request in the transaction row (a
JSON column) and the POST writes the grant (``code_challenge`` is a
``varchar(128)``). PostgreSQL refuses a NUL in text and a value past a
column's width; SQLite accepts both. So these run everywhere and matter on
PostgreSQL: CI's ``concurrency`` job collects this module with
``STAPEL_TEST_DATABASE_URL`` set.

The rule pinned: nothing is stored, and the transaction is never consumed,
before every value the code issuance will write has been validated to fit
(``views.stored_request_problem``); a violation is ``invalid_request`` at the
validated redirect, never a 500.
"""
from __future__ import annotations

from urllib.parse import urlencode

import pytest

pytest.importorskip("oauth2_provider")

from django.db import transaction  # noqa: E402
from django.test import Client  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    APP_REDIRECT,
    ISSUER,
    RESOURCE,
    answer,
    authorize_params,
    make_application,
    pkce_pair,
    query,
    sign_in,
    transaction_of,
)

oauth_server = support.oauth_server
user = support.user

pytestmark = pytest.mark.django_db

MEGABYTE = "A" * (1024 * 1024)


@pytest.fixture
def browser(user):
    jar = Client(enforce_csrf_checks=True)
    sign_in(jar, user)
    return jar


def _transactions():
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    return AuthorizationTransaction.objects


def _grants():
    from oauth2_provider.models import get_grant_model

    return get_grant_model().objects


def _guarded(call):
    """*call*'s response, or the exception it raised, inside a savepoint so a
    database error does not poison the test's transaction."""
    try:
        with transaction.atomic():
            return call()
    except Exception as error:  # noqa: BLE001 - the finding is any exception
        return error


def _assert_invalid_request(response, *, state_echoed):
    assert not isinstance(response, Exception), repr(response)
    assert response.status_code == 302, (response.status_code, response.content[:200])
    location = response["Location"]
    assert location.startswith(APP_REDIRECT + "?"), location[:200]
    answered = query(location)
    assert answered["error"] == "invalid_request" and answered["iss"] == ISSUER
    assert ("state" in answered) is state_echoed
    assert len(location) < 4096


# ------------------------------------------------------------ the review's cases


@pytest.mark.parametrize(
    "field, value, state_echoed",
    [
        ("state", "a\x00b", False),
        ("state", "s" * 2049, False),
        ("code_challenge", "a\x00b", True),
        ("code_challenge", MEGABYTE, True),
        ("code_challenge", "x" * 42, True),
        ("code_challenge", "x" * 129, True),
        ("code_challenge", "plus+is/not=allowed" * 3, True),
    ],
)
def test_unstorable_or_oversized_values_are_invalid_request(oauth_server, browser, field, value, state_echoed):
    app = make_application()
    _, challenge = pkce_pair()
    params = {**authorize_params(app, challenge=challenge), field: value}
    _assert_invalid_request(_guarded(lambda: browser.get("/authorize/", params)), state_echoed=state_echoed)
    assert _transactions().count() == 0


@pytest.mark.parametrize("raw", ["%00", "x%00y"])
@pytest.mark.parametrize("field", ["state", "code_challenge"])
def test_raw_nul_in_the_query_is_invalid_request(oauth_server, browser, field, raw):
    app = make_application()
    _, challenge = pkce_pair()
    base = {k: v for k, v in authorize_params(app, challenge=challenge).items() if k != field}
    response = _guarded(lambda: browser.get(f"/authorize/?{urlencode(base)}&{field}={raw}"))
    _assert_invalid_request(response, state_echoed=field != "state")


def test_signed_out_request_is_validated_before_the_sign_in_redirect(oauth_server, client, settings):
    """A megabyte of state never rides into LOGIN_URL's ``next``."""
    settings.LOGIN_URL = "/signin/"
    _, challenge = pkce_pair()
    params = {**authorize_params(make_application(), challenge=challenge), "state": MEGABYTE}
    _assert_invalid_request(_guarded(lambda: client.get("/authorize/", params)), state_echoed=False)


def test_a_limit_state_still_works_end_to_end(oauth_server, browser):
    from stapel_auth.oauth_server.views import STATE_MAX_LENGTH

    app = make_application()
    _, challenge = pkce_pair()
    state = "s" * STATE_MAX_LENGTH
    page = browser.get("/authorize/", {**authorize_params(app, challenge=challenge), "state": state})
    assert page.status_code == 200
    response = answer(browser, page)
    target = support.answered_location(response)
    assert query(target)["state"] == state and "code" in query(target)


def test_a_stored_value_that_does_not_fit_is_refused_before_the_code_is_written(oauth_server, browser):
    """A row stored by an older release (or edited) with a value the grant
    column cannot take: the POST answers a page, writes no grant, no 500."""
    app = make_application()
    _, challenge = pkce_pair()
    page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
    row = _transactions().get()
    row.request = {**row.request, "code_challenge": "c" * 300}
    row.save(update_fields=["request"])
    response = _guarded(lambda: answer(browser, page))
    assert not isinstance(response, Exception), repr(response)
    assert response.status_code == 400
    assert _grants().count() == 0
    assert _transactions().count() == 0


def test_bounds_fit_the_grant_columns():
    from oauth2_provider.models import get_grant_model

    from stapel_auth.oauth_server.views import CODE_CHALLENGE

    Grant = get_grant_model()
    assert CODE_CHALLENGE.pattern.endswith("{43,128}")
    assert Grant._meta.get_field("code_challenge").max_length >= 128
    assert Grant._meta.get_field("code_challenge_method").max_length >= len("S256")


# ------------------------------------------------------------ fuzz


#: Every parameter the authorize endpoint reads.
PARAMETERS = (
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "prompt",
    "stapel_login_after",
    "nonce",
    "approval_prompt",
    "response_mode",
    "request",
    "request_uri",
)
VALUES = {
    "nul": "a\x00b",
    "megabyte": MEGABYTE,
    "rtl-emoji-nonchar": "\U0001f600‮￾￿́́́",
    "replacement": "�",
}
#: Percent-encoded byte sequences no str value can express (a lone
#: surrogate's UTF-8 encoding, an invalid byte).
RAW = ("%00", "x%00y", "%ED%A0%80", "%FF", "%C0%80")


def _attempt(jar, call):
    """GET, and when the GET renders a consent page, Allow on it. A finding
    is any exception or any 5xx."""
    response = _guarded(call)
    if isinstance(response, Exception):
        return f"GET raised {type(response).__name__}: {str(response)[:120]}"
    if response.status_code >= 500:
        return f"GET {response.status_code}"
    if response.status_code == 200 and b'name="transaction"' in response.content:
        allowed = _guarded(lambda: answer(jar, response))
        if isinstance(allowed, Exception):
            return f"POST raised {type(allowed).__name__}: {str(allowed)[:120]}"
        if allowed.status_code >= 500:
            return f"POST {allowed.status_code}"
    return None


def test_fuzz_every_authorize_parameter(oauth_server, browser, client):
    from django.db import connection

    app = make_application()
    _, challenge = pkce_pair()
    base = {**authorize_params(app, challenge=challenge), "resource": RESOURCE}
    findings, tried = [], 0
    for jar in (browser, client):
        for name in PARAMETERS:
            for label, value in VALUES.items():
                params = {**base, name: value}
                tried += 1
                finding = _attempt(jar, lambda: jar.get("/authorize/", params))
                if finding:
                    findings.append((name, label, finding))
            for raw in RAW:
                rest = urlencode({k: v for k, v in base.items() if k != name})
                tried += 1
                finding = _attempt(jar, lambda: jar.get(f"/authorize/?{rest}&{name}={raw}"))
                if finding:
                    findings.append((name, raw, finding))
    assert tried == 2 * len(PARAMETERS) * (len(VALUES) + len(RAW))
    assert findings == [], (connection.vendor, findings)


def test_fuzz_the_consent_post(oauth_server, browser):
    from django.db import connection

    app = make_application()
    findings = []
    for field in ("transaction", "action", "csrfmiddlewaretoken"):
        for label, value in VALUES.items():
            _, challenge = pkce_pair()
            page = browser.get("/authorize/", authorize_params(app, challenge=challenge))
            data = {
                "transaction": transaction_of(page),
                "action": "allow",
                "csrfmiddlewaretoken": support.CSRF_INPUT.findall(page.content.decode())[0],
                field: value,
            }
            response = _guarded(lambda: browser.post("/authorize/", data))
            if isinstance(response, Exception) or response.status_code >= 500:
                findings.append((field, label, repr(response)[:160]))
    assert findings == [], (connection.vendor, findings)
