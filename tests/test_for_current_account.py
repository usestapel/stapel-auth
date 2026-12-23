"""Whose account a contact is confirmed for, on the four routes that prove one
(``{email,phone}/{request,verify}/``): ``for_current_account``, a bearer that
does not authenticate, and a refresh cookie whose access has expired."""
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from stapel_auth.models import UserSession
from stapel_auth.sessions.services import SessionService
from stapel_auth.tests.test_account_handover import AUTH, CODE, EMAIL, PASSWORD, PHONE

User = get_user_model()
pytestmark = pytest.mark.django_db

ACCESS, REFRESH = "stapel_jwt", "stapel_refresh_jwt"
VALUE = {"email": EMAIL, "phone": PHONE}
KINDS = pytest.mark.parametrize("kind", ["email", "phone"])
SIGN_IN = "error.401.sign_in_required"
UNAUTHORIZED = "error.401.unauthorized"
FLAG = {"for_current_account": True}
SIGNED_IN = "error.409.already_signed_in"
SIGN_IN_SCREEN = {"for_current_account": False}


@pytest.fixture(autouse=True)
def _config():
    cache.clear()
    with override_settings(STAPEL_AUTH={**AUTH, "AUTH_ANONYMOUS_REGISTRATION": True}):
        yield
    cache.clear()


@pytest.fixture
def me():
    client = APIClient()
    resp = client.post(reverse("password_register"), {"username": "me", "password": PASSWORD})
    assert resp.status_code == 200, resp.content
    client.user = User.objects.get(pk=resp.data["user"]["id"])
    return client


def _send(kind):
    """A code for the contact is waiting."""
    assert APIClient().post(reverse(f"{kind}_request"), {kind: VALUE[kind]}).status_code == 200


def _verify(client, kind, **extra):
    return client.post(
        reverse(f"{kind}_verify"), {kind: VALUE[kind], "code": CODE, **extra}, format="json"
    )


def _elsewhere(kind):
    return User.objects.create(
        username="elsewhere", **{kind: VALUE[kind], f"is_{kind}_verified": True}
    )


def _rows():
    fields = ("pk", "email", "phone", "is_email_verified", "is_phone_verified", "is_anonymous")
    return sorted(User.objects.values_list(*fields), key=str), UserSession.objects.count()


def _bearer(token):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


def _lapsed(client):
    """The same browser once its access cookie has expired."""
    del client.cookies[ACCESS]
    assert client.cookies[REFRESH].value
    return client


def _owner_of(token):
    from stapel_core.django.jwt.provider import jwt_provider

    return str(jwt_provider.handler.decode_token(token, verify=False)["user_id"])


def _tokens_set(resp):
    """Token cookies the answer sets. stapel-core's middleware deletes dead
    ones on any route, and its Django session is of the caller itself."""
    return [n for n in (ACCESS, REFRESH, "stapel_auth_hint") if n in resp.cookies and resp.cookies[n].value]


def _refused(client, kind, key, status=401, **extra):
    """Both routes answer *status* *key* and do nothing; the code stays valid."""
    _send(kind)
    before = _rows()
    for route, body in (("request", {}), ("verify", {"code": CODE})):
        resp = client.post(reverse(f"{kind}_{route}"), {kind: VALUE[kind], **body, **extra}, format="json")
        assert resp.status_code == status and resp.json()["localizable_error"] == key
        assert not _tokens_set(resp)
    assert _rows() == before


def _code_still_works(kind):
    assert _verify(APIClient(), kind).status_code == 200


# ── a signed-in caller ───────────────────────────────────────────────────────


@KINDS
@pytest.mark.parametrize("extra", [{}, SIGN_IN_SCREEN], ids=["plain", "sign_in"])
@pytest.mark.parametrize("by", ["cookie", "bearer"])
@pytest.mark.parametrize("held", [False, True])
def test_a_sign_in_form_over_a_live_session_adds_nothing_to_its_account(me, kind, extra, by, held):
    if held:
        _elsewhere(kind)
    client = me if by == "cookie" else _bearer(me.cookies[ACCESS].value)
    _refused(client, kind, SIGNED_IN, status=409, **extra)
    me.user.refresh_from_db()
    assert getattr(me.user, kind) is None
    resp = client.post(reverse(f"{kind}_verify"), {kind: VALUE[kind], "code": CODE, **extra}, format="json")
    assert set(resp.json()) == {"localizable_error", "error", "params", "error_language"}
    assert resp.json()["params"] == {}
    assert me.get(reverse("me")).json()["id"] == str(me.user.pk)
    # The code was not spent: signed out, it opens the caller's own account.
    assert me.post(reverse("logout")).status_code == 200
    resp = _verify(APIClient(), kind)
    assert resp.status_code == 200 and resp.data["user"]["id"] != str(me.user.pk)


@KINDS
@pytest.mark.parametrize("extra", [FLAG], ids=["flag"])
@pytest.mark.parametrize("by", ["cookie", "bearer"])
def test_a_signed_in_caller_confirms_for_the_same_account(me, kind, extra, by):
    client = me if by == "cookie" else _bearer(me.cookies[ACCESS].value)
    assert client.post(reverse(f"{kind}_request"), {kind: VALUE[kind], **extra}, format="json").status_code == 200
    resp = _verify(client, kind, **extra)
    assert resp.status_code == 200, resp.content
    assert (resp.data["status"], resp.data["user"]["id"]) == ("MODIFIED", str(me.user.pk))


@KINDS
@pytest.mark.parametrize("extra", [FLAG], ids=["flag"])
def test_a_contact_proved_elsewhere_is_409_and_the_session_stays(me, kind, extra):
    _elsewhere(kind)
    _send(kind)
    before = _rows()
    for route in ("request", "verify"):
        resp = me.post(
            reverse(f"{kind}_{route}"), {kind: VALUE[kind], "code": CODE, **extra}, format="json"
        )
        assert resp.status_code == 409 and not _tokens_set(resp)
    assert _rows() == before
    assert me.get(reverse("me")).json()["id"] == str(me.user.pk)


@KINDS
@pytest.mark.parametrize("extra", [FLAG], ids=["flag"])
def test_a_proved_contact_is_changed_by_the_change_flow(me, kind, extra):
    held = {"email": "held@example.com", "phone": "+13125550188"}[kind]
    User.objects.filter(pk=me.user.pk).update(**{kind: held, f"is_{kind}_verified": True})
    _send(kind)
    resp = _verify(me, kind, **extra)
    assert resp.status_code == 403 and not _tokens_set(resp)
    me.user.refresh_from_db()
    assert getattr(me.user, kind) == held


# ── a guest ──────────────────────────────────────────────────────────────────


def _guest():
    client = APIClient()
    resp = client.post(reverse("anonymous"), {})
    assert resp.status_code == 201, resp.content
    client.user = User.objects.get(pk=resp.data["user"]["id"])
    return client


@KINDS
@pytest.mark.parametrize("lapsed", [False, True])
def test_a_guest_client_sends_no_field_and_keeps_its_account(kind, lapsed):
    guest = _guest()
    _send(kind)
    if lapsed:
        resp = _verify(_lapsed(guest), kind)
        assert resp.status_code == 401 and resp.json()["localizable_error"] == UNAUTHORIZED
        assert guest.post(reverse("token_refresh")).status_code == 200
    resp = _verify(guest, kind)
    assert (resp.data["status"], resp.data["user"]["id"]) == ("REGISTERED", str(guest.user.pk))
    guest.user.refresh_from_db()
    assert not guest.user.is_anonymous and getattr(guest.user, kind) == VALUE[kind]


@KINDS
def test_false_from_a_lapsed_guest_opens_another_account(kind):
    guest = _guest()
    _send(kind)
    resp = _verify(_lapsed(guest), kind, **SIGN_IN_SCREEN)
    assert resp.data["status"] == "REGISTERED" and resp.data["user"]["id"] != str(guest.user.pk)
    guest.user.refresh_from_db()
    assert guest.user.is_anonymous and getattr(guest.user, kind) is None


# ── the flag ─────────────────────────────────────────────────────────────────


@KINDS
@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("caller", ["signed_out", "guest", "lapsed", "bad_bearer"])
def test_with_the_flag_anybody_else_is_asked_to_sign_in(me, kind, held, caller):
    client = APIClient()
    if caller == "guest":
        assert client.post(reverse("anonymous"), {}).status_code == 201
    elif caller == "lapsed":
        client = _lapsed(me)
    elif caller == "bad_bearer":
        client = _bearer("not.a.token")
    if held:
        _elsewhere(kind)
    _refused(client, kind, SIGN_IN, **FLAG)
    _code_still_works(kind)


@KINDS
@pytest.mark.parametrize("value,fmt", [
    *((value, fmt) for value in [True, "true", "True", "TRUE", "tRuE", "yes", "On", "t", "1", 1]
      for fmt in ("json", "multipart")),
    (1.0, "json"),
])
def test_every_spelling_of_true_is_the_flag(kind, value, fmt):
    _elsewhere(kind)
    _send(kind)
    before = _rows()
    for route in ("request", "verify"):
        body = {kind: VALUE[kind], "code": CODE, "for_current_account": value}
        resp = APIClient().post(reverse(f"{kind}_{route}"), body, format=fmt)
        assert resp.status_code == 401 and resp.json()["localizable_error"] == SIGN_IN
        assert not _tokens_set(resp)
    assert _rows() == before


@KINDS
@pytest.mark.parametrize("value,fmt", [
    *((value, fmt) for value in [False, "False", "fAlSe", "no", "OFF", "0", 0]
      for fmt in ("json", "multipart")),
    (0.0, "json"),
])
def test_every_spelling_of_false_is_a_sign_in(me, kind, value, fmt):
    client = _lapsed(me)
    _send(kind)
    body = {kind: VALUE[kind], "code": CODE, "for_current_account": value}
    assert client.post(reverse(f"{kind}_verify"), body, format=fmt).data["status"] == "REGISTERED"


@KINDS
@pytest.mark.parametrize("value,fmt", [("", "multipart"), ("maybe", "multipart"), ("maybe", "json"), (None, "json")])
def test_a_flag_that_says_nothing_does_not_switch_the_default_off(me, kind, value, fmt):
    _send(kind)
    body = {kind: VALUE[kind], "code": CODE, "for_current_account": value}
    resp = _lapsed(me).post(reverse(f"{kind}_verify"), body, format=fmt)
    assert resp.status_code == 401 and resp.json()["localizable_error"] == UNAUTHORIZED


@KINDS
@pytest.mark.parametrize("value", ["maybe", [], None])
def test_a_flag_that_is_not_a_boolean_is_400(kind, value):
    _send(kind)
    before = _rows()
    assert _verify(APIClient(), kind, for_current_account=value).status_code == 400
    assert _rows() == before


@KINDS
@pytest.mark.parametrize("route", [
    "instant_request_old", "instant_verify_old", "instant_request_new", "instant_verify_new",
])
def test_the_change_flow_needs_no_flag_it_always_requires_an_account(kind, route):
    assert APIClient().post(reverse(f"{kind}_{route}"), {}, format="json").status_code in (401, 403)


# ── without the flag: a bearer ───────────────────────────────────────────────


@KINDS
@pytest.mark.parametrize("extra", [{}, {"for_current_account": False}], ids=["plain", "sign_in"])
@pytest.mark.parametrize("token", ["malformed", "revoked"])
def test_a_bearer_that_does_not_authenticate_is_401(me, kind, extra, token):
    client = _bearer("not.a.token" if token == "malformed" else me.cookies[ACCESS].value)
    if token == "revoked":
        SessionService.revoke_all(me.user)
    _refused(client, kind, UNAUTHORIZED, **extra)
    _code_still_works(kind)


@KINDS
def test_another_authorization_scheme_is_not_a_credential_of_ours(kind):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Basic c3RhZ2U6c3RhZ2U=")
    _send(kind)
    assert _verify(client, kind).data["status"] == "REGISTERED"


# ── without the flag: a refresh cookie ───────────────────────────────────────


@KINDS
@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("access", ["absent", "expired"])
def test_a_lapsed_session_refreshes_and_goes_on_as_itself(me, kind, held, access):
    client = _lapsed(me)
    if access == "expired":
        client.cookies[ACCESS] = "not.a.token"
    if held:
        _elsewhere(kind)
    _refused(client, kind, UNAUTHORIZED)

    assert client.post(reverse("token_refresh")).status_code == 200
    assert _verify(client, kind).json()["localizable_error"] == SIGNED_IN
    resp = _verify(client, kind, **FLAG)
    if held:
        assert resp.status_code == 409
    else:
        assert (resp.data["status"], resp.data["user"]["id"]) == ("MODIFIED", str(me.user.pk))
    assert client.get(reverse("me")).json()["id"] == str(me.user.pk)


@KINDS
@pytest.mark.parametrize("extra,key", [({}, UNAUTHORIZED), (FLAG, SIGN_IN)], ids=["plain", "flag"])
@pytest.mark.parametrize("live", [True, False])
def test_a_401_deletes_no_live_refresh_cookie(me, kind, extra, key, live):
    """The access cookie is of a session that ended, the refresh cookie of
    another one."""
    ended = APIClient()
    ended.post(reverse("password_login"), {"login": "me", "password": PASSWORD})
    me.cookies[ACCESS] = ended.cookies[ACCESS].value
    assert ended.post(reverse("logout")).status_code == 200
    if not live:
        SessionService.revoke_all(me.user)
    _send(kind)
    resp = _verify(me, kind, **extra)
    if live or extra:
        assert resp.status_code == 401 and resp.json()["localizable_error"] == key
    deleted = REFRESH in resp.cookies and not resp.cookies[REFRESH].value
    if live:
        assert not deleted
        assert me.post(reverse("token_refresh")).status_code == 200
        assert _verify(me, kind, **FLAG).data["user"]["id"] == str(me.user.pk)
    elif extra:
        assert deleted


@KINDS
@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("cookie", [
    "none", "malformed", "foreign", "access_token", "revoked", "expired", "superseded", "deactivated",
])
def test_a_dead_refresh_cookie_leaves_the_caller_signed_out(me, kind, held, cookie):
    holder = _elsewhere(kind) if held else None
    client = _lapsed(me)
    sessions = UserSession.objects.filter(user=me.user)
    if cookie == "none":
        client = APIClient()
    elif cookie == "malformed":
        client.cookies[REFRESH] = "not.a.token"
    elif cookie == "foreign":
        import jwt

        claims = jwt.decode(client.cookies[REFRESH].value, options={"verify_signature": False})
        client.cookies[REFRESH] = jwt.encode(claims, "k" * 32, algorithm="HS256")
    elif cookie == "access_token":
        fresh = APIClient()
        login = fresh.post(reverse("password_login"), {"login": "me", "password": PASSWORD})
        client.cookies[REFRESH] = login.cookies[ACCESS].value
    elif cookie == "revoked":
        sessions.update(is_revoked=True)
    elif cookie == "expired":
        sessions.update(expires_at=timezone.now() - timedelta(seconds=1))
    elif cookie == "superseded":
        sessions.update(jti="rotated", previous_jti="", rotated_at=None)
    elif cookie == "deactivated":
        User.objects.filter(pk=me.user.pk).update(is_active=False)
    _send(kind)
    resp = _verify(client, kind)
    assert resp.status_code == 200, resp.content
    assert resp.data["status"] == ("LOGGED_IN" if held else "REGISTERED")
    assert not held or resp.data["user"]["id"] == str(holder.pk)
    assert not UserSession.objects.filter(user=me.user, is_revoked=False).exclude(
        pk__in=sessions.values("pk")
    ).exists()


@KINDS
@pytest.mark.parametrize("held", [False, True])
def test_a_sign_in_screen_can_say_so_and_opens_the_other_account(me, kind, held):
    if held:
        _elsewhere(kind)
    client = _lapsed(me)
    body = {"for_current_account": False}
    assert client.post(reverse(f"{kind}_request"), {kind: VALUE[kind], **body}, format="json").status_code == 200
    resp = _verify(client, kind, **body)
    assert resp.data["status"] == ("LOGGED_IN" if held else "REGISTERED")
    opened = resp.data["user"]["id"]
    assert opened != str(me.user.pk)
    # Both cookies are of the account that was opened.
    assert {_owner_of(resp.cookies[name].value) for name in (ACCESS, REFRESH)} == {opened}


# ── the cookies of a sign-in ─────────────────────────────────────────────────


@pytest.fixture
def other():
    user = User.objects.create(username="other", email=EMAIL, is_email_verified=True)
    user.set_password(PASSWORD)
    user.save()
    return user


def _reset(client):
    return client.post(
        reverse("password_reset_email_verify"),
        {"email": EMAIL, "code": CODE, "new_password": "Fresh-pass-123!"},
    )


def _poll(client):
    approver = APIClient()
    assert approver.post(reverse("password_login"), {"login": "other", "password": PASSWORD}).status_code == 200
    held = {name: client.cookies[name].value for name in (ACCESS, REFRESH) if name in client.cookies}
    key = client.post(reverse("qr_generate"), {"type": "login_request"}, format="json").data["key"]
    for name in (ACCESS, REFRESH):
        client.cookies[name] = held.get(name, "")
    assert approver.post(reverse("qr_confirm", kwargs={"key": key})).status_code == 200
    return client.get(reverse("qr_status", kwargs={"key": key}))


def _code(client):
    return _verify(client, "email", for_current_account=False)


@pytest.mark.parametrize("sign_in", [_code, _reset, _poll])
@pytest.mark.parametrize("before", ["lapsed", "revoked"])
def test_both_cookies_are_of_the_account_that_signed_in(me, other, before, sign_in):
    if before == "lapsed":
        _lapsed(me)
    else:
        SessionService.revoke_all(me.user)
    _send("email")
    resp = sign_in(me)
    assert resp.status_code == 200, resp.content
    assert {_owner_of(resp.cookies[name].value) for name in (ACCESS, REFRESH)} == {str(other.pk)}
    assert me.get(reverse("me")).json()["id"] == str(other.pk)


@pytest.mark.parametrize("ended", [False, True])
def test_a_guest_promoted_by_a_password_gets_a_session_under_the_users_lock(ended):
    from unittest.mock import patch

    from stapel_auth.password.services import PasswordService

    guest = APIClient()
    user_id = guest.post(reverse("anonymous"), {}).data["user"]["id"]
    User.objects.filter(pk=user_id).update(email=EMAIL, is_email_verified=True)
    change = PasswordService.change_via_otp

    def change_then_end(*args, **kwargs):
        user = change(*args, **kwargs)
        if ended:
            User.objects.filter(pk=user.pk).update(password="!")
        return user

    body = {"method": "email", "code": CODE, "new_password": PASSWORD}
    assert guest.post(reverse("password_change_otp_request"), {"method": "email"}).status_code == 200
    with patch.object(PasswordService, "change_via_otp", side_effect=change_then_end):
        resp = guest.post(reverse("password_change_otp_verify"), body)
    live = UserSession.objects.filter(user_id=user_id, is_revoked=False).count()
    if ended:
        assert resp.status_code == 401 and not _tokens_set(resp) and live == 0
    else:
        assert resp.data["status"] == "REGISTERED" and live == 1
        assert resp.wsgi_request._jwt_skip_cookie_update


# ── what a client and an operator are told ───────────────────────────────────


@pytest.mark.parametrize("doors", [{}, {k: False for k in AUTH if k.startswith("AUTH_")}])
def test_capabilities_always_say_that_the_field_is_read(doors):
    with override_settings(STAPEL_AUTH={**AUTH, **doors}):
        body = APIClient().get(reverse("capabilities")).json()
    assert body["contact_proof"] == {"current_account": True}


ROUTE = "/auth/api/v1/"


@pytest.mark.parametrize("path,missed", [
    (None, 0), ("/", 0), ("/auth/", 0), ("/auth/api/v1", 0),
    ("/auth/api/v1/token/refresh/", 4), ("/auth/api/v1/email/", 2), ("/auth/api/v1/ema", 4),
])
def test_w020_speaks_when_the_refresh_cookie_misses_the_routes(settings, path, missed):
    from stapel_auth.checks import check_refresh_cookie_reaches_the_contact_proof_routes as check

    assert reverse("email_verify").startswith(ROUTE)
    if path is not None:
        settings.JWT_REFRESH_COOKIE_PATH = path
    found = check()
    assert len(found) == bool(missed)
    if missed:
        assert found[0].id == "stapel_auth.W020"
        assert "for_current_account=true" in found[0].msg
        assert found[0].msg.split("outside it: ")[1].count(ROUTE) == missed


# ── a sign-in link, opened by a browser whose access has expired ─────────────


def _link(user):
    from stapel_auth.magic_link.services import MagicLinkService

    return MagicLinkService.create(user, redirect_url="/in")


def _follow(client, token):
    return client.get(reverse("magic_verify"), {"token": token})


@pytest.mark.parametrize("renewal", [True, False])
@pytest.mark.parametrize("access", ["absent", "dead"])
def test_a_link_followed_in_a_lapsed_session_keeps_the_account_whole(me, settings, renewal, access):
    settings.JWT_REFRESH_ALLOWED = renewal
    User.objects.filter(pk=me.user.pk).update(email=EMAIL)
    before = User.objects.get(pk=me.user.pk)
    token = _link(before)
    _lapsed(me)
    if access == "dead":
        me.cookies[ACCESS] = "not.a.token"
    resp = _follow(me, token)
    assert resp.status_code == 302 and resp["Location"] == "/in"
    after = User.objects.get(pk=me.user.pk)
    assert (after.password, after.is_email_verified) == (before.password, False)
    assert UserSession.objects.filter(user=me.user, is_revoked=False).count() == 1
    # Not taken along with the dead access cookie: the session goes on.
    assert REFRESH not in resp.cookies or resp.cookies[REFRESH].value
    assert me.post(reverse("token_refresh"), {}, format="json").status_code == 200
    # The link is spent, as for a browser with a valid access cookie.
    assert "error=invalid_link" in _follow(APIClient(), token)["Location"]


@pytest.mark.parametrize("renewal", [True, False])
def test_a_link_of_another_account_does_not_replace_a_lapsed_session(me, settings, renewal):
    settings.JWT_REFRESH_ALLOWED = renewal
    owner = User(username="elsewhere", email=EMAIL)
    owner.set_password(PASSWORD)
    owner.save()
    token = _link(owner)
    resp = _follow(_lapsed(me), token)
    assert "error=account_conflict" in resp["Location"]
    after = User.objects.get(pk=owner.pk)
    assert after.password == owner.password and not after.is_email_verified
    assert UserSession.objects.count() == 1
    # Not spent: signed out, the same link signs in.
    assert _follow(APIClient(), token)["Location"] == "/in?credentials_removed=password"


def test_a_link_beside_a_dead_refresh_cookie_signs_in(me):
    User.objects.filter(pk=me.user.pk).update(email=EMAIL, is_email_verified=True)
    token = _link(User.objects.get(pk=me.user.pk))
    UserSession.objects.update(is_revoked=True)
    resp = _follow(_lapsed(me), token)
    assert resp["Location"] == "/in" and _tokens_set(resp)
    assert UserSession.objects.filter(is_revoked=False).count() == 1
