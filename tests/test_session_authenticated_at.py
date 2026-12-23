"""``UserSession.authenticated_at``: when an interactive credential was last
verified for a session's lineage.

The consent step's fresh-sign-in requirement reads it, so a session row that
was minted WITHOUT a credential (a QR session share scanned by anyone, a QR
login request confirmed by a token holder, a guest) must not look like a new
sign-in. Pinned here:

- the stolen-token routes through QR and the guest re-mint, run end to end
  against the authorize endpoint;
- every interactive path writes "now", every derived path its parent's value,
  a guest None; refresh keeps the value;
- the structure: ``SessionService.create`` has no default, the session paths
  are partitioned, and every call site that creates a session row is on a
  roster with the value it writes.
"""
from __future__ import annotations

import ast
from datetime import timedelta
from pathlib import Path

import pytest

pytest.importorskip("oauth2_provider")

from django.test import Client  # noqa: E402
from django.urls import reverse  # noqa: E402
from django.utils import timezone  # noqa: E402

from stapel_auth.tests import oauth_server_support as support  # noqa: E402
from stapel_auth.tests.oauth_server_support import (  # noqa: E402
    authorize_params,
    make_application,
    pkce_pair,
    sign_in,
)

oauth_server = support.oauth_server
user = support.user

pytestmark = pytest.mark.django_db

_REPO_ROOT = Path(__file__).resolve().parent.parent
URLCONF = "stapel_auth.tests.oauth_server_session_urls"
LONG_AGO = timedelta(hours=5)


@pytest.fixture
def server(oauth_server, settings):
    from django.core.cache import cache

    cache.clear()
    settings.ROOT_URLCONF = URLCONF
    settings.LOGIN_URL = "/signin/"
    settings.STAPEL_AUTH = {**settings.STAPEL_AUTH, "ANONYMOUS_RATE_LIMIT_PER_HOUR": 0}
    return settings


def _age(user, delta=LONG_AGO):
    """Make every session of *user* look signed in *delta* ago."""
    from stapel_auth.models import UserSession

    fields = {f.name for f in UserSession._meta.get_fields()}
    then = timezone.now() - delta
    values = {"created_at": then}
    if "authenticated_at" in fields:
        values["authenticated_at"] = then
    UserSession.objects.filter(user=user).update(**values)


def _authorize(jar, client_id="never-approved"):
    from oauth2_provider.models import get_application_model

    app = get_application_model().objects.filter(client_id=client_id).first() or make_application(client_id=client_id)
    _, challenge = pkce_pair()
    return jar.get("/authorize/", authorize_params(app, challenge=challenge))


def _assert_sent_to_sign_in(response):
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    assert response.status_code == 302, (response.status_code, response.content[:300])
    assert response["Location"].startswith("/signin/?next="), response["Location"]
    assert AuthorizationTransaction.objects.count() == 0


def _stolen_old_token(user):
    """A first-party access token of a session signed in long ago."""
    from stapel_core.django.jwt.utils import jwt_cookie_names

    victim = Client()
    sign_in(victim, user)
    _age(user)
    return victim.cookies[jwt_cookie_names()[0]].value


# ------------------------------------------------------------ the routes the review found


def test_qr_session_share_of_a_stolen_token_is_not_a_fresh_sign_in(server, user):
    """Stolen old token -> QR session share -> anonymous scan: the scanner's
    new session must not satisfy the fresh sign-in before a first consent."""
    from stapel_auth.models import UserSession

    stolen = _stolen_old_token(user)
    _assert_sent_to_sign_in(_authorize(_bearer_cookie_jar(stolen)))

    generated = Client().post(
        reverse("qr_generate"),
        {"type": "session_share", "allow_unauthenticated_scanner": True},
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {stolen}",
    )
    assert generated.status_code == 201, generated.content
    scanner = Client()
    scanned = scanner.get(reverse("qr_scan", kwargs={"key": generated.json()["key"]}))
    assert scanned.status_code == 302
    assert UserSession.objects.filter(user=user).count() == 2

    _assert_sent_to_sign_in(_authorize(scanner))


def test_qr_login_request_confirmed_by_a_stolen_token_is_not_fresh(server, user):
    """A new device asks to sign in by QR, the holder of a stolen old token
    confirms it: the device's session is as old as the confirming one."""
    stolen = _stolen_old_token(user)
    device = Client()
    generated = device.post(reverse("qr_generate"), {"type": "login_request"}, content_type="application/json")
    assert generated.status_code == 201, generated.content
    key = generated.json()["key"]
    confirmed = Client().post(reverse("qr_confirm", kwargs={"key": key}), HTTP_AUTHORIZATION=f"Bearer {stolen}")
    assert confirmed.status_code == 200, confirmed.content
    polled = device.get(reverse("qr_status", kwargs={"key": key}))
    assert polled.status_code == 200 and polled.json()["status"] == "fulfilled", polled.content

    _assert_sent_to_sign_in(_authorize(device))


def test_qr_share_of_a_fresh_session_stays_fresh(server, user):
    """The inheritance is a copy, not a downgrade: a share of a session
    signed in just now reaches the consent page."""
    from stapel_core.django.jwt.utils import jwt_cookie_names

    owner = Client()
    sign_in(owner, user)
    token = owner.cookies[jwt_cookie_names()[0]].value
    generated = Client().post(
        reverse("qr_generate"),
        {"type": "session_share", "allow_unauthenticated_scanner": True},
        content_type="application/json",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    scanner = Client()
    scanner.get(reverse("qr_scan", kwargs={"key": generated.json()["key"]}))
    page = _authorize(scanner)
    assert page.status_code == 200, page.content[:300]


GUEST_DEVICE = "9f2c41a7be5d4e08b1c73a6d5e0f8241"


def test_guest_mint_and_re_mint_are_never_a_sign_in(server):
    """POST /anonymous/ twice with the same device: the second call re-mints
    a session for the same guest. Neither is a sign-in."""
    from stapel_auth.models import UserSession

    first = Client()
    minted = first.post(reverse("anonymous"), {"device_id": GUEST_DEVICE}, content_type="application/json")
    assert minted.status_code == 201, minted.content
    again = Client()
    reminted = again.post(reverse("anonymous"), {"device_id": GUEST_DEVICE}, content_type="application/json")
    assert reminted.status_code == 201
    assert reminted.json()["user"]["id"] == minted.json()["user"]["id"]
    # A guest account is below the authorization server's principal floor:
    # refused outright, no consent page and no transaction.
    from stapel_auth.oauth_server.models import AuthorizationTransaction

    refused = _authorize(again)
    assert refused.status_code == 403, refused.content[:300]
    assert AuthorizationTransaction.objects.count() == 0
    rows = UserSession.objects.filter(user_id=minted.json()["user"]["id"])
    assert rows.count() == 2
    assert list(rows.values_list("authenticated_at", flat=True)) == [None, None]


def _bearer_cookie_jar(token):
    from stapel_core.django.jwt.utils import jwt_cookie_names

    jar = Client()
    jar.cookies[jwt_cookie_names()[0]] = token
    return jar


# ------------------------------------------------------------ what each path writes


def test_password_login_over_http_is_a_fresh_sign_in(server, django_user_model):
    from stapel_auth.models import UserSession

    server.STAPEL_AUTH = {**server.STAPEL_AUTH, "AUTH_PASSWORD_LOGIN": True}
    account = django_user_model.objects.create_user(
        username="fresh-login",
        email="fresh-login@example.com",
        password="correct horse battery",
        is_email_verified=True,
    )
    before = timezone.now()
    browser = Client()
    response = browser.post(
        reverse("password_login"),
        {"login": "fresh-login@example.com", "password": "correct horse battery"},
        content_type="application/json",
    )
    assert response.status_code == 200, response.content
    (row,) = UserSession.objects.filter(user=account)
    assert row.authenticated_at is not None and before <= row.authenticated_at <= timezone.now()
    browser.force_login(account)
    assert _authorize(browser).status_code == 200


def test_every_interactive_path_writes_now(user):
    from stapel_auth.models import UserSession
    from stapel_auth.sessions.guard import SessionPath
    from stapel_auth.sessions.views import _issue_session_tokens

    assert len(SessionPath.INTERACTIVE) == 15
    for path in sorted(SessionPath.INTERACTIVE):
        before = timezone.now()
        _issue_session_tokens(user, None, path=path)
        row = UserSession.objects.filter(user=user).order_by("-created_at").first()
        assert row.authenticated_at is not None, path
        assert before <= row.authenticated_at <= timezone.now(), path


@pytest.mark.parametrize("parent_value", [None, "old"])
def test_every_derived_path_writes_its_parents_value(user, parent_value):
    from stapel_auth.models import UserSession
    from stapel_auth.sessions.guard import SessionPath
    from stapel_auth.sessions.services import inherit
    from stapel_auth.sessions.views import _issue_session_tokens

    value = None if parent_value is None else timezone.now() - LONG_AGO
    parent = UserSession(authenticated_at=value)
    for path in sorted(SessionPath.DERIVED):
        _issue_session_tokens(user, None, path=path, authenticated_at=inherit(parent))
    assert set(UserSession.objects.filter(user=user).values_list("authenticated_at", flat=True)) == {value}


def test_guest_and_undeclared_paths_write_none(user):
    from stapel_auth.models import UserSession
    from stapel_auth.sessions.guard import SessionPath
    from stapel_auth.sessions.views import _issue_session_tokens

    _issue_session_tokens(user, None, path=SessionPath.ANONYMOUS)
    _issue_session_tokens(user, None)
    assert list(UserSession.objects.filter(user=user).values_list("authenticated_at", flat=True)) == [None, None]


def test_refresh_keeps_the_value(server, user):
    from stapel_auth.models import UserSession
    from stapel_auth.sessions.guard import SessionPath
    from stapel_auth.sessions.views import _issue_session_tokens

    _, refresh = _issue_session_tokens(user, None, path=SessionPath.PASSWORD)
    then = timezone.now() - LONG_AGO
    UserSession.objects.filter(user=user).update(authenticated_at=then)
    for _ in range(2):
        response = Client().post(reverse("token_refresh"), {"refresh": refresh}, content_type="application/json")
        assert response.status_code == 200, response.content
        refresh = response.json()["refresh"]
    (row,) = UserSession.objects.filter(user=user)
    assert row.rotated_at is not None
    assert row.authenticated_at == then


def test_consent_reads_the_column_not_the_creation_time(server, user):
    """A row created a second ago with no credential (an existing row after
    the migration, a guest) is not a recent sign-in."""
    from stapel_auth.models import UserSession

    browser = Client()
    sign_in(browser, user)
    UserSession.objects.filter(user=user).update(authenticated_at=None, created_at=timezone.now())
    _assert_sent_to_sign_in(_authorize(browser))


# ------------------------------------------------------------ structure


def test_session_paths_are_partitioned():
    from stapel_auth.sessions.guard import SessionPath

    groups = (SessionPath.INTERACTIVE, SessionPath.DERIVED, SessionPath.UNAUTHENTICATED)
    assert frozenset().union(*groups) == SessionPath.ALL
    assert sum(len(group) for group in groups) == len(SessionPath.ALL)


def test_create_has_no_default_and_takes_only_the_three_forms(user):
    from stapel_auth.sessions.guard import SessionPath
    from stapel_auth.sessions.services import INTERACTIVE_NOW, SessionService
    from stapel_auth.sessions.views import _issue_session_tokens

    expires = timezone.now() + timedelta(days=1)
    with pytest.raises(TypeError, match="authenticated_at"):
        SessionService.create(user, "jti-none", expires)
    with pytest.raises(TypeError, match="authenticated_at"):
        SessionService.create(user, "jti-bare", expires, authenticated_at=timezone.now())
    with pytest.raises(TypeError, match="authenticated_at"):
        SessionService.create_for_pair(user, "a", "b")
    with pytest.raises(TypeError, match="inherit"):
        _issue_session_tokens(user, None, path=SessionPath.QR_SESSION_SHARE)
    with pytest.raises(TypeError, match="do not pass"):
        _issue_session_tokens(user, None, path=SessionPath.PASSWORD, authenticated_at=INTERACTIVE_NOW)
    assert not user.sessions.exists()


#: Every place in this package's source that creates a ``UserSession`` row,
#: ``file::enclosing function`` -> the ``authenticated_at`` it writes.
SESSION_CREATORS = {
    "sessions/services.py::create": "the one ORM writer: resolve_authenticated_at(the required keyword)",
    "sessions/services.py::create_for_pair": "passes its own required keyword on",
    "sessions/views.py::_issue_session_tokens": "from the declared SessionPath (INTERACTIVE / DERIVED / none)",
    "qr/views.py::_create_polled_session": "inherited from the session that confirmed the login request",
    "password/views.py::change_otp_verify": "INTERACTIVE_NOW: the OTP code verified in this request",
}

#: Calls that create a ``UserSession`` row.
_ROW_WRITERS = {"create", "bulk_create", "get_or_create", "update_or_create"}


def _session_creation_sites():
    sites = []
    for path in sorted(_REPO_ROOT.rglob("*.py")):
        rel = path.relative_to(_REPO_ROOT)
        if rel.parts[0] in {"tests", "build", ".venv", "docs", "migrations"}:
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        enclosing = {}
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.walk(fn):
                    enclosing[child] = fn.name
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            target = ast.unparse(func)
            service_call = isinstance(func, ast.Attribute) and func.attr in {"create", "create_for_pair"} and (
                target.split(".")[-2] in {"SessionService", "_SS"}
            )
            orm_call = isinstance(func, ast.Attribute) and func.attr in _ROW_WRITERS and "UserSession" in target
            constructed = isinstance(func, ast.Name) and func.id == "UserSession"
            if service_call or orm_call or constructed:
                keywords = {kw.arg for kw in node.keywords}
                sites.append((f"{rel}::{enclosing.get(node, '<module>')}", node.lineno, service_call, keywords))
    return sites


def test_every_session_creator_takes_the_users_lock():
    """And before the row. The two service methods are called by the others."""
    unlocked = []
    for site in SESSION_CREATORS:
        path, name = site.split("::")
        if path == "sessions/services.py":
            continue
        [fn] = [
            node for node in ast.walk(ast.parse((_REPO_ROOT / path).read_text()))
            if isinstance(node, ast.FunctionDef) and node.name == name
        ]
        calls = [
            (ast.unparse(node.func), node.lineno) for node in ast.walk(fn) if isinstance(node, ast.Call)
        ]
        locked = [line for name, line in calls if name == "lock_user"]
        created = [line for name, line in calls if name.startswith("SessionService.create")]
        assert created
        if not locked or min(locked) > min(created):
            unlocked.append(site)
    assert unlocked == []


def test_every_session_creator_is_on_the_roster():
    sites = _session_creation_sites()
    found = {key for key, *_ in sites}
    assert "sessions/services.py::create" in found
    assert sorted(found - set(SESSION_CREATORS)) == [], (
        "a new place creates UserSession rows: decide its authenticated_at "
        "(INTERACTIVE_NOW / inherit(parent) / None) and add it to SESSION_CREATORS"
    )
    assert sorted(set(SESSION_CREATORS) - found) == []
    orm = [key for key, _line, service, _kw in sites if not service]
    assert orm == ["sessions/services.py::create"], orm
    for key, line, service, keywords in sites:
        if service:
            assert "authenticated_at" in keywords, f"{key} (line {line}) creates a session without authenticated_at="


def _issue_calls():
    calls = []
    for path in sorted(_REPO_ROOT.rglob("*.py")):
        rel = path.relative_to(_REPO_ROOT)
        if rel.parts[0] in {"tests", "build", ".venv", "docs", "migrations"}:
            continue
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if isinstance(node, ast.Call) and ast.unparse(node.func).endswith("_issue_session_tokens"):
                keywords = {kw.arg: ast.unparse(kw.value) for kw in node.keywords}
                calls.append((f"{rel}:{node.lineno}", keywords))
    return calls


def test_derived_paths_pass_their_parent_and_no_other_path_does():
    from stapel_auth.sessions.guard import SessionPath

    by_name = {name: value for name, value in vars(SessionPath).items() if isinstance(value, str)}
    calls = _issue_calls()
    assert len(calls) >= 20, calls
    for where, keywords in calls:
        label = by_name[keywords["path"].split(".")[-1]]
        if label in SessionPath.DERIVED:
            assert "authenticated_at" in keywords, where
        else:
            assert "authenticated_at" not in keywords, where
