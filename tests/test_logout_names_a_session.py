"""A logout ends the session its token names, and no other.

The token is the body's ``refresh_token``, else the ``Authorization`` header's,
else the cookies'. Any token of a session names it, an earlier or an expired one
included. "Logged out" is answered once the session is over, and the browser's
cookies are cleared unless they are of another session.
"""
import json
import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.db import OperationalError
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient
from stapel_core.core.jwt_handler import SESSION_CLAIM
from stapel_core.django.jwt.provider import jwt_provider
from stapel_core.django.jwt.utils import jwt_cookie_names
from stapel_core.django.outbox.models import OutboxEvent

from stapel_auth.hint_cookie import HINT_COOKIE_NAME
from stapel_auth.models import UserSession
from stapel_auth.sessions.guard import SessionPath
from stapel_auth.sessions.services import SessionService
from stapel_auth.sessions.views import _issue_session_tokens

pytestmark = pytest.mark.django_db

ACCESS, REFRESH = jwt_cookie_names()
COOKIES = {ACCESS, REFRESH, HINT_COOKIE_NAME}
DONE = {"message": "Successfully logged out"}
INCOMPLETE = "error.503.logout_incomplete"
STORE = "stapel_core.core.token_blacklist.TokenBlacklist.blacklist_token"
UNTRACKED = {"ALLOW_UNTRACKED_REFRESH": True}


def make_user():
    name = uuid.uuid4().hex[:12]
    return get_user_model().objects.create_user(
        email=f"{name}@example.com", username=name, password="testpass123"
    )


def claims(token):
    return jwt_provider.handler.decode_token(token, verify=False)


def signed(payload, *, without=(), **changes):
    """*payload* signed by us again, with *changes* and without some claims."""
    import jwt

    config = jwt_provider.config
    body = {k: v for k, v in {**payload, **changes}.items() if k not in without}
    return jwt.encode(body, config.get_signing_key(), algorithm=config.algorithm)


def expired(token, **kwargs):
    return signed(claims(token), exp=timezone.now() - timedelta(minutes=5), **kwargs)


def refresh(token):
    return APIClient().post(reverse("token_refresh"), {"refresh": token}, format="json")


def logout(client=None, body=None, **headers):
    payload = {} if body is None else {"refresh_token": body}
    return (client or APIClient()).post(reverse("logout"), payload, format="json", **headers)


def bearer(token):
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


def usable(access):
    return APIClient().get(reverse("me"), **bearer(access)).status_code == 200


def revocations(pk):
    rows = OutboxEvent.objects.filter(topic="user.session_revoked")
    sent = [json.loads(row.event_json)["payload"]["session_id"] for row in rows]
    return [each for each in sent if each == str(pk)]


class Signed:
    """A signed-in session, and a browser that holds its cookies."""

    def __init__(self, user=None):
        self.user = user or make_user()
        self.access, self.refresh = _issue_session_tokens(
            self.user, None, path=SessionPath.PASSWORD
        )
        self.pk = UserSession.objects.get(jti=claims(self.refresh)["jti"]).pk
        self.browser = APIClient()
        self.browser.cookies[ACCESS] = self.access
        self.browser.cookies[REFRESH] = self.refresh
        self.browser.cookies[HINT_COOKIE_NAME] = "1"

    def rotated(self, times=1):
        """The pairs of the next *times* renewals, oldest first."""
        pairs, token = [], self.refresh
        for _ in range(times):
            answer = refresh(token)
            assert answer.status_code == 200, answer.content
            token = answer.data["refresh"]
            pairs.append((answer.data["access"], token))
        return pairs

    def without_sid(self):
        """As issued before tokens named their session."""
        return signed(claims(self.refresh), without=(SESSION_CLAIM,))

    def assert_over(self):
        assert UserSession.objects.get(pk=self.pk).is_revoked
        assert len(revocations(self.pk)) == 1

    def assert_live(self, access=None, token=None):
        assert not UserSession.objects.get(pk=self.pk).is_revoked
        assert revocations(self.pk) == []
        assert usable(access or self.access)
        assert SessionService.is_live_refresh(token or self.refresh)


def assert_cleared(answer):
    assert set(answer.cookies) == COOKIES
    assert all(morsel["max-age"] == 0 for morsel in answer.cookies.values())


def assert_done(answer):
    assert (answer.status_code, answer.json()) == (200, DONE)


# -- a renewal and a logout ---------------------------------------------------


@pytest.mark.parametrize("renewals", [1, 2, 5])
@pytest.mark.parametrize("transport", ["body", "cookie"])
def test_an_earlier_token_ends_its_session(renewals, transport):
    session = Signed()
    pairs = session.rotated(renewals)
    if transport == "body":
        assert_done(logout(body=session.refresh))
    else:
        answer = logout(session.browser)
        assert_done(answer)
        assert_cleared(answer)
    session.assert_over()
    access, token = pairs[-1]
    assert refresh(token).status_code == 401
    assert not any(usable(each) for each, _ in pairs)
    assert not usable(session.access)


def test_an_earlier_token_without_the_session_claim_ends_its_session():
    session = Signed()
    old = session.without_sid()
    [(access, token)] = session.rotated()
    assert_done(logout(body=old))
    session.assert_over()
    assert refresh(token).status_code == 401 and not usable(access)


def test_the_window_for_overlapping_renewals_is_closed_by_a_logout():
    session = Signed()
    session.rotated()
    assert refresh(session.refresh).status_code == 200
    logout(body=session.refresh)
    assert refresh(session.refresh).status_code == 401


def test_the_cookies_of_a_renewal_answered_after_the_logout_are_dead():
    session = Signed()
    late = session.browser.post(reverse("token_refresh"), {}, format="json")
    assert late.status_code == 200
    logout(body=session.refresh)
    session.browser.cookies = late.cookies
    assert session.browser.get(reverse("me")).status_code == 401
    assert session.browser.post(reverse("token_refresh"), {}, format="json").status_code == 401


def test_an_expired_token_ends_its_session():
    session = Signed()
    [(access, token)] = session.rotated()
    assert_done(logout(body=expired(session.refresh)))
    session.assert_over()
    assert refresh(token).status_code == 401 and not usable(access)


@pytest.mark.parametrize("is_expired", [False, True])
def test_a_bearer_ends_its_session(is_expired):
    session = Signed()
    [(access, token)] = session.rotated()
    presented = expired(session.access) if is_expired else session.access
    assert_done(logout(**bearer(presented)))
    session.assert_over()
    assert refresh(token).status_code == 401 and not usable(access)


def test_a_session_announced_as_expired_is_not_announced_again():
    session = Signed()
    UserSession.objects.filter(pk=session.pk).update(expires_at=timezone.now() - timedelta(minutes=1))
    assert SessionService.announce_expired() == 1
    assert_done(logout(body=expired(session.refresh)))
    assert UserSession.objects.get(pk=session.pk).is_revoked
    assert revocations(session.pk) == []


def test_a_session_renewed_after_the_announcement_is_announced_as_revoked_once():
    session = Signed()
    UserSession.objects.filter(pk=session.pk).update(expiry_announced_at=timezone.now())
    renewed = refresh(session.refresh)
    assert renewed.status_code == 200
    for _ in range(2):
        assert_done(logout(body=session.refresh))
    assert len(revocations(session.pk)) == 1


def test_a_replaced_revoke_session_that_returns_nothing_has_ended_it(monkeypatch):
    real = SessionService.revoke_session

    def replaced(session):
        real(session)

    monkeypatch.setattr(SessionService, "revoke_session", staticmethod(replaced))
    session = Signed()
    assert_done(logout(body=session.refresh))
    session.assert_over()


def test_a_second_logout_is_harmless():
    session = Signed()
    for _ in range(3):
        assert_done(logout(body=session.refresh))
        assert_done(logout(**bearer(session.access)))
    session.assert_over()


def test_the_other_sessions_of_the_account_go_on():
    session = Signed()
    other = Signed(session.user)
    session.rotated(2)
    logout(body=session.refresh)
    session.assert_over()
    other.assert_live()


# -- what a token that is not ours, or not a session's, does --------------------


def forged(session, how):
    good = claims(session.refresh)
    if how == "unsigned":
        import jwt

        return jwt.encode(good, "some-other-key-of-enough-length-000", algorithm="HS256")
    if how == "another account's claim":
        return signed(good, user_id=str(make_user().pk))
    if how == "without a user":
        return signed(good, without=("user_id",))
    if how == "delegated":
        return signed(good, token_type="delegated", jti=uuid.uuid4().hex)
    return signed(good, jti=uuid.uuid4().hex, without=(SESSION_CLAIM,))


@pytest.mark.parametrize("how", [
    "unsigned", "another account's claim", "without a user", "delegated", "another jti",
])
def test_a_token_that_names_no_session_ends_none(how):
    session = Signed()
    if how in ("another account's claim", "without a user"):
        # The jti alone is of the chain; it is refused, the session is not over.
        session.rotated()
        token = forged(session, how)
        assert_done(logout(body=token))
        assert not UserSession.objects.get(pk=session.pk).is_revoked
        assert revocations(session.pk) == []
        return
    assert_done(logout(body=forged(session, how)))
    session.assert_live()


def test_a_delegated_token_does_not_stand_for_the_session_it_was_approved_in():
    session = Signed()
    answer = logout(session.browser, forged(session, "delegated"))
    assert_done(answer)
    assert_browser_untouched(answer, session)


def test_an_access_token_that_does_not_verify_revokes_nothing():
    import jwt

    session = Signed()
    unsigned = jwt.encode(claims(session.access), "some-other-key-of-enough-length-000", algorithm="HS256")
    assert_done(logout(**bearer(unsigned)))
    session.assert_live()


# -- a token without a session row ----------------------------------------------


@pytest.mark.parametrize("allowed", [False, True])
def test_a_token_without_a_row_is_refused_after_the_logout(settings, allowed):
    settings.STAPEL_AUTH = {"ALLOW_UNTRACKED_REFRESH": allowed}
    _, token = jwt_provider.create_tokens(make_user())
    assert_done(logout(body=token))
    assert refresh(token).status_code == 401
    assert jwt_provider.is_blacklisted(token)


def test_a_token_without_a_row_and_no_store_is_not_logged_out():
    _, token = jwt_provider.create_tokens(make_user())
    with patch(STORE, return_value=False):
        assert_incomplete(logout(body=token))
    assert_done(logout(body=token))


@pytest.mark.parametrize("back", [0, 1, 2])
def test_no_token_of_an_ended_session_counts_as_untracked(settings, back):
    settings.STAPEL_AUTH = UNTRACKED
    session = Signed()
    tokens = [session.refresh, *(token for _, token in session.rotated(2))]
    logout(body=tokens[-1])
    assert refresh(tokens[-1 - back]).status_code == 401
    assert not SessionService.is_live_refresh(tokens[-1 - back])
    assert jwt_provider.refresh_access_token(tokens[-1 - back]) is None


# -- a store that does not answer -------------------------------------------------


def assert_incomplete(answer):
    assert answer.status_code == 503, answer.content
    assert INCOMPLETE in answer.content.decode()
    assert_cleared(answer)


@pytest.mark.parametrize("transport", ["body", "cookie", "bearer"])
def test_without_the_revocation_store_the_logout_is_incomplete(transport):
    session = Signed()

    def go():
        if transport == "body":
            return logout(body=session.refresh)
        if transport == "bearer":
            return logout(**bearer(session.access))
        return logout(session.browser)

    with patch(STORE, return_value=False):
        assert_incomplete(go())
    # The renewals are stopped already; the repeat reaches the access tokens.
    session.assert_over()
    assert refresh(session.refresh).status_code == 401
    assert_done(logout(body=session.refresh))
    session.assert_over()
    assert not usable(session.access)


def test_a_store_that_takes_only_the_presented_token_is_a_failure():
    session = Signed()
    session.rotated()
    presented = claims(session.refresh)["jti"]
    with patch(STORE, side_effect=lambda jti, ttl: jti == presented):
        assert_incomplete(logout(body=session.refresh))


@pytest.mark.parametrize("failing", ["the read", "the write"])
@pytest.mark.parametrize("transport", ["body", "cookie"])
def test_without_the_database_the_presented_tokens_are_refused_and_the_logout_is_incomplete(
    transport, failing
):
    session = Signed()
    down = OperationalError("down")
    broken = (
        patch.object(UserSession.objects, "filter", side_effect=down) if failing == "the read"
        else patch("stapel_auth.sessions.services._emit_session_revoked", side_effect=down)
    )
    with broken:
        if transport == "body":
            assert_incomplete(logout(body=session.refresh, **bearer(session.access)))
        else:
            assert_incomplete(logout(session.browser))
    assert not UserSession.objects.get(pk=session.pk).is_revoked
    assert refresh(session.refresh).status_code == 401
    assert not usable(session.access)
    assert_done(logout(body=session.refresh))
    session.assert_over()


# -- cookies of another session ---------------------------------------------------


def assert_browser_untouched(answer, session, access=None, token=None):
    assert not answer.cookies
    session.assert_live(access, token)


@pytest.mark.parametrize("csrf", [False, True])
@pytest.mark.parametrize("same_account", [False, True])
@pytest.mark.parametrize("proof", ["live", "earlier", "expired", "without-sid", "over"])
def test_a_body_of_one_session_leaves_the_cookies_of_another(settings, csrf, same_account, proof):
    settings.STAPEL_JWT_COOKIE_CSRF = csrf
    first = Signed()
    second = Signed(first.user if same_account else None)
    body = first.refresh
    if proof == "earlier":
        first.rotated(2)
    elif proof == "expired":
        body = expired(body)
    elif proof == "without-sid":
        body = first.without_sid()
    elif proof == "over":
        logout(body=body)
    answer = logout(second.browser, body, HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    assert_done(answer)
    first.assert_over()
    assert_browser_untouched(answer, second)


def test_the_reverse_order_ends_only_the_other_one():
    first, second = Signed(), Signed()
    answer = logout(first.browser, second.refresh)
    assert_done(answer)
    second.assert_over()
    assert_browser_untouched(answer, first)


def test_a_late_logout_between_a_sign_in_and_its_first_renewal():
    first, second = Signed(), Signed()
    first.rotated()
    answer = logout(second.browser, first.refresh)
    assert_browser_untouched(answer, second)
    renewed = second.browser.post(reverse("token_refresh"), {}, format="json")
    assert renewed.status_code == 200
    answer = logout(second.browser, first.refresh)
    assert_browser_untouched(answer, second, renewed.data["access"], renewed.data["refresh"])
    first.assert_over()


def test_a_bearer_of_one_session_leaves_the_cookies_of_another():
    first, second = Signed(), Signed()
    answer = logout(second.browser, **bearer(first.access))
    assert_done(answer)
    first.assert_over()
    assert_browser_untouched(answer, second)


def test_a_body_of_one_session_leaves_the_bearer_of_another():
    first, second = Signed(), Signed()
    assert_done(logout(None, first.refresh, **bearer(second.access)))
    first.assert_over()
    second.assert_live()


@pytest.mark.parametrize("failure", ["store", "database"])
def test_an_incomplete_logout_leaves_the_cookies_of_another(failure):
    first, second = Signed(), Signed()
    broken = (
        patch(STORE, return_value=False) if failure == "store"
        else patch.object(UserSession.objects, "filter", side_effect=OperationalError("down"))
    )
    with broken:
        answer = logout(second.browser, first.refresh)
    assert answer.status_code == 503
    assert_browser_untouched(answer, second)


@pytest.mark.parametrize("cookies_with_sid", [True, False])
def test_cookies_not_shown_to_be_of_another_session_are_cleared(cookies_with_sid):
    session = Signed()
    body = session.without_sid()
    if not cookies_with_sid:
        session.browser.cookies[REFRESH] = body
        session.browser.cookies[ACCESS] = signed(claims(session.access), without=(SESSION_CLAIM,))
    with patch.object(UserSession.objects, "filter", side_effect=OperationalError("down")):
        assert_incomplete(logout(session.browser, body))
    assert not usable(session.access) and refresh(session.refresh).status_code == 401
    assert_done(logout(body=body))
    session.assert_over()


@pytest.mark.parametrize("cookies", ["same", "renewed", "earlier"])
def test_a_body_of_the_browsers_own_session_clears_its_cookies(cookies):
    session = Signed()
    body = session.refresh
    if cookies != "same":
        [(access, token)] = session.rotated()
        if cookies == "renewed":
            session.browser.cookies[ACCESS], session.browser.cookies[REFRESH] = access, token
        else:
            body = token
    answer = logout(session.browser, body)
    assert_done(answer)
    assert_cleared(answer)
    session.assert_over()


def resigned(token, *, without=(), **changes):
    """*token* under a key that is not ours, or not any more."""
    import jwt

    body = {k: v for k, v in {**claims(token), **changes}.items() if k not in without}
    return jwt.encode(body, "some-other-key-of-enough-length-000", algorithm="HS256")


@pytest.mark.parametrize("csrf", [False, True])
@pytest.mark.parametrize("how", ["unusable", 5, "a.b.c", "own", "own without sid"])
def test_a_body_that_does_not_verify_is_as_no_body(settings, csrf, how):
    settings.STAPEL_JWT_COOKIE_CSRF = csrf
    session = Signed()
    body = {
        "own": resigned(session.refresh),
        "own without sid": resigned(session.refresh, without=(SESSION_CLAIM,)),
    }.get(how, how)
    proof = {"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"} if csrf else {}
    answer = logout(session.browser, body, **proof)
    assert_done(answer)
    assert_cleared(answer)
    session.assert_over()
    assert not usable(session.access) and refresh(session.refresh).status_code == 401


@pytest.mark.parametrize("cookies", [(ACCESS, REFRESH), (REFRESH,), (ACCESS,)], ids=str)
@pytest.mark.parametrize("headers, accepted", [
    ({"HTTP_ORIGIN": "http://testserver"}, True),
    ({"HTTP_ORIGIN": "https://app.example.com"}, True),
    ({"HTTP_ORIGIN": "https://other.example"}, False),
    ({"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"}, True),
    ({"HTTP_REFERER": "http://testserver/account/"}, True),
    ({}, False),
], ids=["same origin", "allowed origin", "foreign origin", "no Origin, own header",
        "no Origin, own Referer", "no Origin, nothing"])
def test_the_cookies_need_an_accepted_origin_next_to_a_body_that_does_not_verify(
    settings, monkeypatch, headers, accepted, cookies
):
    from stapel_auth.otp.views import AuthViewSet

    settings.STAPEL_JWT_COOKIE_CSRF = True
    settings.CSRF_TRUSTED_ORIGINS = ["https://app.example.com"]
    session = Signed()
    for name in {ACCESS, REFRESH} - set(cookies):
        del session.browser.cookies[name]
    with monkeypatch.context() as host:
        # The rule is the view's own, whatever authenticates before it.
        host.setattr(AuthViewSet, "authentication_classes", [])
        answer = logout(session.browser, "unusable", **headers)
    assert_done(answer)
    if accepted:
        assert_cleared(answer)
        session.assert_over()
    else:
        assert_browser_untouched(answer, session)


@pytest.mark.parametrize("headers", [{}, {"HTTP_ORIGIN": "https://other.example"}], ids=["none", "foreign"])
@pytest.mark.parametrize("cookies, status", [((ACCESS, REFRESH), 403), ((ACCESS,), 403), ((REFRESH,), 200)], ids=str)
def test_the_authenticator_asks_the_access_cookie_for_its_origin_first(settings, headers, cookies, status):
    settings.STAPEL_JWT_COOKIE_CSRF = True
    session = Signed()
    for name in {ACCESS, REFRESH} - set(cookies):
        del session.browser.cookies[name]
    answer = logout(session.browser, "unusable", **headers)
    assert answer.status_code == status
    assert_browser_untouched(answer, session)


@pytest.mark.parametrize("same_account, without", [(False, ()), (True, ()), (False, (SESSION_CLAIM,))])
def test_a_body_that_does_not_verify_but_states_another_session_ends_nothing(same_account, without):
    first = Signed()
    second = Signed(first.user if same_account else None)
    answer = logout(second.browser, resigned(first.refresh, without=without))
    assert_done(answer)
    assert_browser_untouched(answer, second)
    first.assert_live()


@pytest.mark.parametrize("stated", ["sid", "user", "both", "jti"])
@pytest.mark.parametrize("sender", ["own cookies", "no cookies", "own bearer"])
def test_unverified_claims_never_end_or_clear_more_than_no_body_does(stated, sender):
    other, mine = Signed(), Signed()
    theirs = claims(other.refresh)
    changes = {
        "sid": {SESSION_CLAIM: theirs[SESSION_CLAIM]},
        "user": {"user_id": theirs["user_id"]},
        "both": {SESSION_CLAIM: theirs[SESSION_CLAIM], "user_id": theirs["user_id"]},
        "jti": {"jti": theirs["jti"]},
    }[stated]
    client = mine.browser if sender == "own cookies" else APIClient()
    headers = bearer(mine.access) if sender == "own bearer" else {}
    answer = logout(client, resigned(mine.refresh, **changes), **headers)
    assert_done(answer)
    other.assert_live()
    if sender == "own bearer" or (sender, stated) == ("own cookies", "jti"):
        mine.assert_over()  # as without a body
    else:
        mine.assert_live()


def test_a_narrower_refresh_path_hides_a_cookie_the_body_may_not_be_of(settings):
    settings.JWT_REFRESH_COOKIE_PATH = "/auth/api/v1/token/"
    assert not logout(body=resigned(Signed().refresh)).cookies


def test_with_an_unreadable_body_the_bearer_names_the_session():
    first, second = Signed(), Signed()
    answer = logout(second.browser, "unusable", **bearer(first.access))
    assert_done(answer)
    first.assert_over()
    assert_browser_untouched(answer, second)


def test_a_pair_without_a_row_is_refused_whole_and_its_cookies_cleared():
    access, token = jwt_provider.create_tokens(make_user())
    browser = APIClient()
    browser.cookies[ACCESS], browser.cookies[REFRESH] = access, token
    answer = logout(browser, token)
    assert_done(answer)
    assert_cleared(answer)
    assert not usable(access) and refresh(token).status_code == 401


@pytest.mark.parametrize("proof, status", [({}, 403), ({"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"}, 200)])
def test_the_cookies_name_a_session_with_an_accepted_origin_only(settings, proof, status):
    settings.STAPEL_JWT_COOKIE_CSRF = True
    session = Signed()
    answer = logout(session.browser, **proof)
    assert answer.status_code == status
    if status == 403:
        assert_browser_untouched(answer, session)
    else:
        session.assert_over()


def test_an_access_cookie_the_authenticator_did_not_ask_for_its_origin_names_nothing(
    settings, monkeypatch
):
    """A host whose authentication classes are not stapel-core's."""
    from stapel_auth.otp.views import AuthViewSet

    settings.STAPEL_JWT_COOKIE_CSRF = True
    session = Signed()
    del session.browser.cookies[REFRESH]
    with monkeypatch.context() as host:
        host.setattr(AuthViewSet, "authentication_classes", [])
        answer = logout(session.browser)
    assert_done(answer)
    assert_browser_untouched(answer, session)
    logout(session.browser, HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    session.assert_over()


@pytest.mark.parametrize("body", ["", None])
def test_an_empty_body_token_is_no_body_token(body):
    session = Signed()
    answer = session.browser.post(reverse("logout"), {"refresh_token": body}, format="json")
    assert_done(answer)
    assert_cleared(answer)
    session.assert_over()


# -- the cookies' attributes --------------------------------------------------------


def test_the_cookies_are_cleared_where_they_were_set(settings):
    settings.JWT_REFRESH_COOKIE_PATH = "/auth/api/v1/"
    settings.JWT_COOKIE_SAMESITE = "None"
    settings.JWT_COOKIE_DOMAIN = "example.com"
    signed_in = Signed()
    given = signed_in.browser.post(reverse("token_refresh"), {}, format="json").cookies
    taken = logout(signed_in.browser).cookies
    assert COOKIES <= set(given) and COOKIES == set(taken)
    for name in COOKIES:
        for attribute in ("path", "domain", "samesite", "secure"):
            assert taken[name][attribute] == given[name][attribute], (name, attribute)


def test_a_browser_that_shows_no_cookie_of_a_narrower_path_keeps_it(settings):
    settings.JWT_REFRESH_COOKIE_PATH = "/auth/api/v1/token/"
    answer = logout(body=Signed().refresh)
    assert_done(answer)
    assert not answer.cookies


# -- nothing of a token is logged ------------------------------------------------------


def test_the_log_has_no_token(caplog):
    caplog.set_level("DEBUG", logger="stapel_auth")
    session = Signed()
    session.rotated()
    logout(session.browser, session.refresh)
    with patch(STORE, return_value=False):
        logout(body=session.refresh)
    text = caplog.text
    for token in (session.access, session.refresh):
        assert token not in text and claims(token)["jti"][:8] not in text
