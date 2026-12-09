"""``me/``, ``logout/`` and ``verify/`` follow ANY sign-in door.

0.55.0 and 0.55.1 mounted them only while e-mail or phone sign-in was on. A
deployment whose only door was a password (or OAuth, SSO, a passkey, a magic
link, a guest session, a login grant) issued sessions and then had no
``/me/`` to read the account and no ``/logout/`` to end the session on the
server: account panels and sign-out got 404.

The gate is now ``urls_v1.ANY_SIGN_IN_FLAGS``, assembled from the door
tuples. The list of doors is not kept by eye: :func:`_issuing_handlers`
walks the source for every view that mints a session (the choke point
``sessions.views._issue_session_tokens`` and the direct primitive
``create_tokens_for_user``), and every URL block whose views do so for a
caller without a session must be gated by flags inside that tuple.

:func:`test_every_single_door_deployment_walks_the_whole_journey` walks, for
each door alone, the routes its users need from sign-in to sign-out.
"""
import ast
import contextlib
import importlib
import inspect
import pathlib
import sys
import types
import uuid
from collections import Counter
from functools import lru_cache

import pytest
from django.contrib.auth import get_user_model
from django.test import override_settings
from django.urls import (
    Resolver404,
    URLPattern,
    URLResolver,
    clear_url_caches,
    include,
    path,
    resolve,
)
from rest_framework.test import APIClient

from stapel_auth import urls as auth_urls
from stapel_auth import urls_v1

MOUNT = "/auth/api/v1/"
PLUMBING = ["me/", "logout/", "verify/"]
_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_MINT_PRIMITIVES = {"_issue_session_tokens", "create_tokens_for_user"}

#: Needed whatever the door: read the account, refresh, list and end
#: sessions, sign out, resolve a first-login challenge, step-up.
COMMON_JOURNEY = [
    "me/", "logout/", "verify/", "token/refresh/", "sessions/",
    "sessions/s1/", "jwt/status/", "security/status/",
    "password/forced-change/", "verification/preferences/",
    "verification/c1/complete/", "capabilities/",
    # AUTH_TOTP is on by default: enrolment and the second factor are there.
    "totp/setup/", "totp/challenge/verify/", "mfa/enroll/exchange/",
    # AUTH_PASSWORD_MANAGEMENT is on by default.
    "password/methods/", "password/change/",
]
_EMAIL = [
    "email/request/", "email/verify/",
    "email/change/instant/request-old/", "email/change/instant/verify-old/",
    "email/change/instant/request-new/", "email/change/instant/verify-new/",
    "email/change/delayed/initiate/", "email/change/delayed/status/",
    "email/change/delayed/cancel/",
]
_PHONE = [r.replace("email", "phone") for r in _EMAIL]
_PASSWORD = [
    "password/reset/email/request/", "password/reset/email/verify/",
    "password/reset/phone/request/", "password/reset/phone/verify/",
]
_OAUTH = [
    "oauth/login/", "oauth/google/authorize/", "oauth/google/callback/",
    "oauth/links/", "oauth/links/google/",
]
_SSO = ["sso/lookup/", "sso/acme/login/", "sso/acme/saml/acs/", "sso/acme/oidc/callback/"]

#: Door flag -> the routes of its own sign-in and account management.
DOOR_JOURNEY = {
    "AUTH_EMAIL_LOGIN": _EMAIL,
    "AUTH_EMAIL_REGISTRATION": _EMAIL,
    "AUTH_PHONE_LOGIN": _PHONE,
    "AUTH_PHONE_REGISTRATION": _PHONE,
    "AUTH_PASSWORD_LOGIN": ["password/login/", *_PASSWORD],
    "AUTH_PASSWORD_REGISTRATION": ["password/register/", *_PASSWORD],
    "AUTH_LEGACY_TOKEN_LOGIN": ["token/"],
    "AUTH_OAUTH_LOGIN": _OAUTH,
    "AUTH_OAUTH_REGISTRATION": _OAUTH,
    "AUTH_SSO_LOGIN": _SSO,
    "AUTH_SSO_REGISTRATION": _SSO,
    "AUTH_ANONYMOUS": ["anonymous/"],
    "AUTH_QR_LOGIN": ["qr/generate/", "qr/k1/status/", "qr/k1/scan/", "qr/k1/confirm/", "qr/k1/reject/"],
    "AUTH_PASSKEY_LOGIN": [
        "passkey/authenticate/begin/", "passkey/authenticate/complete/",
        "passkey/", "passkey/register/begin/", "passkey/register/complete/", "passkey/p1/",
    ],
    "AUTH_MAGIC_LINK_LOGIN": ["magic/request/", "magic/verify/"],
    "AUTH_LOGIN_GRANT": ["grant/exchange/"],
}

#: Every door closed: DOOR_JOURNEY's keys are ANY_SIGN_IN_FLAGS
#: (test_every_door_has_a_journey).
NO_DOOR = {flag: False for flag in DOOR_JOURNEY}


def _build(config):
    with override_settings(STAPEL_AUTH=config):
        importlib.reload(urls_v1)
        importlib.reload(auth_urls)
        module = types.ModuleType(f"_account_plumbing_urls_{uuid.uuid4().hex}")
        module.urlpatterns = [path("auth/api/", include(auth_urls))]
    return module


def _resolves(urlconf, relative):
    try:
        resolve(f"{MOUNT}{relative}", urlconf=urlconf)
        return True
    except Resolver404:
        return False


def _single_door(flag):
    """Exactly one door open; every other setting at its shipped default."""
    return {**NO_DOOR, flag: True}


@pytest.fixture(autouse=True)
def _product_defaults_then_restore_full_surface():
    """Read the shipped defaults (the suite overlays open ones), restore after."""
    from stapel_auth.conf import DEFAULTS, auth_settings

    saved = dict(auth_settings.defaults)
    auth_settings.defaults.clear()
    auth_settings.defaults.update(DEFAULTS)
    yield
    auth_settings.defaults.clear()
    auth_settings.defaults.update(saved)
    importlib.reload(urls_v1)
    importlib.reload(auth_urls)
    clear_url_caches()


# ── The reported case: password is the only door ───────────────────────────

PASSWORD_ONLY = {
    "AUTH_PASSWORD_LOGIN": True,
    "AUTH_EMAIL_LOGIN": False,
    "AUTH_EMAIL_REGISTRATION": False,
}


@contextlib.contextmanager
def _serving(config):
    module = _build(config)
    sys.modules[module.__name__] = module
    try:
        with override_settings(STAPEL_AUTH=config, ROOT_URLCONF=module.__name__, URL_PREFIX=""):
            clear_url_caches()
            yield module
    finally:
        sys.modules.pop(module.__name__, None)
        clear_url_caches()


@pytest.mark.parametrize("route", PLUMBING)
def test_a_password_only_deployment_mounts_the_account_plumbing(route):
    assert _resolves(_build(PASSWORD_ONLY), route)


@pytest.mark.django_db
def test_a_password_only_user_reads_the_account_and_signs_out():
    user = get_user_model().objects.create_user(
        email=f"pw-{uuid.uuid4().hex[:8]}@example.com",
        username=f"pw_{uuid.uuid4().hex[:8]}",
        password="correct-horse-battery-9",
        is_email_verified=True,
    )
    with _serving(PASSWORD_ONLY) as module:
        assert not _resolves(module, "email/request/")
        client = APIClient()
        login = client.post(
            f"{MOUNT}password/login/",
            {"login": user.email, "password": "correct-horse-battery-9"},
            format="json",
        )
        assert login.status_code == 200, login.content
        access = login.data["tokens"]["access"]

        me = client.get(f"{MOUNT}me/")
        assert me.status_code == 200, me.content
        assert me.data["email"] == user.email

        bearer = APIClient()
        bearer.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
        assert bearer.get(f"{MOUNT}me/").status_code == 200

        out = client.post(f"{MOUNT}logout/", {}, format="json")
        assert out.status_code == 200, out.content

        assert client.get(f"{MOUNT}me/").status_code == 401
        assert bearer.get(f"{MOUNT}me/").status_code == 401


# ── The gate: ANY door, and nothing without one ─────────────────────────────


@pytest.mark.parametrize("flag", sorted(DOOR_JOURNEY))
def test_each_door_alone_mounts_the_account_plumbing(flag):
    urlconf = _build(_single_door(flag))
    assert [r for r in PLUMBING if not _resolves(urlconf, r)] == []


def test_no_door_mounts_no_account_plumbing():
    """With nothing that issues a session there is no session to read or end."""
    urlconf = _build(NO_DOOR)
    assert [r for r in PLUMBING if _resolves(urlconf, r)] == []


def test_the_plumbing_block_is_gated_by_the_named_tuple():
    assert urls_v1.GATE_REGISTRY["account"].flags == urls_v1.ANY_SIGN_IN_FLAGS
    assert len(set(urls_v1.ANY_SIGN_IN_FLAGS)) == len(urls_v1.ANY_SIGN_IN_FLAGS)


def test_the_plumbing_answers_no_session_on_its_own():
    """``account`` mints nothing: it may follow the doors, never be one."""
    block = urls_v1.GATE_REGISTRY["account"]
    assert not _issuing_handlers(block), "me/logout/verify must not mint a session"


def test_forcing_the_plumbing_on_without_a_door_is_not_a_boot_error():
    """Not sensitive: it reads and ends sessions, it issues none."""
    from stapel_core.django import surface

    with override_settings(STAPEL_AUTH=NO_DOOR):
        surface.SURFACE_REGISTRY.clear()
        urls_v1.get_otp_urls(enabled=True)
        assert not surface.SURFACE_REGISTRY["auth.account"].sensitive


# ── Derived: every block that admits a caller joins ANY_SIGN_IN_FLAGS ───────

#: Handlers that mint a session only for a caller who already holds one, or
#: holds a challenge token a door minted: they complete a sign-in, they do
#: not start one. ``Class.method`` -> why.
_CONTINUATIONS = {
    "PasswordViewSet.forced_change": "resolves the first-login challenge another door minted",
    "PasswordViewSet.change_otp_verify": "re-mints for the signed-in caller whose sessions the change revoked",
    "TOTPViewSet.challenge_verify": "second factor of a sign-in a door started",
    "TOTPViewSet.confirm_setup": "upgrades an enrol-only session a door minted",
    "PasskeyViewSet.register_complete": "upgrades an enrol-only session a door minted",
    "AuthenticatorChangeViewSet.email_instant_verify_new": "re-mints for the signed-in caller after the change",
    "AuthenticatorChangeViewSet.phone_instant_verify_new": "re-mints for the signed-in caller after the change",
    "QRAuthViewSet.confirm": "mints for the already signed-in scanner",
}


@lru_cache(maxsize=1)
def _minting_functions():
    """``(file, class, function)`` of every function that mints a session.

    Seeds: the functions that call a mint primitive. Propagation: a caller of
    a minter is a minter when the callee's name is unambiguous (defined once)
    and is not itself a view action, so ``self._oauth_callback`` and
    ``SSOUserService.issue_session_and_redirect`` carry the mint to their
    views without every ``.register()`` or ``.get()`` doing so too.
    """
    funcs = {}
    for src in sorted(_REPO_ROOT.rglob("*.py")):
        rel = src.relative_to(_REPO_ROOT)
        if rel.parts[0] in {"tests", "build", ".venv", "docs", "migrations"}:
            continue
        tree = ast.parse(src.read_text(), filename=str(src))

        def visit(node, cls, rel=rel):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.ClassDef):
                    visit(child, child.name)
                elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    calls = set()
                    for n in ast.walk(child):
                        if isinstance(n, ast.Call):
                            f = n.func
                            name = f.id if isinstance(f, ast.Name) else getattr(f, "attr", None)
                            if name:
                                calls.add(name)
                    funcs[(str(rel), cls, child.name)] = calls
                    visit(child, cls)
                else:
                    visit(child, cls)

        visit(tree, None)

    defined = Counter(name for _, _, name in funcs)
    minters = {key for key, calls in funcs.items() if calls & _MINT_PRIMITIVES}
    while True:
        carriers = {
            name for _, cls, name in minters
            if defined[name] == 1
            and (name.startswith("_") or not (cls or "").endswith(("ViewSet", "View")))
        }
        grown = {key for key, calls in funcs.items() if calls & carriers} - minters
        if not grown:
            return minters
        minters |= grown


def _handlers(patterns):
    """``(view class, method name)`` for every handler a block routes to."""
    for p in patterns:
        if isinstance(p, URLResolver):
            yield from _handlers(p.url_patterns)
        elif isinstance(p, URLPattern):
            cb = p.callback
            cls = getattr(cb, "cls", None) or getattr(cb, "view_class", None)
            actions = getattr(cb, "actions", None)
            if actions:
                yield from ((cls, a) for a in actions.values())
            else:
                yield from ((cls, m) for m in cls.http_method_names if hasattr(cls, m))


def _issuing_handlers(entry):
    minters = _minting_functions()
    found = set()
    for cls, method in _handlers(entry.patterns):
        for klass in cls.__mro__:
            try:
                rel = str(pathlib.Path(inspect.getsourcefile(klass)).resolve().relative_to(_REPO_ROOT))
            except (TypeError, ValueError):
                continue
            if (rel, klass.__name__, method) in minters:
                found.add(f"{cls.__name__}.{method}")
                break
    return found


def _door_blocks():
    """Block name -> the handlers in it that admit a caller with no session."""
    importlib.reload(urls_v1)
    doors = {}
    for name, entry in urls_v1.GATE_REGISTRY.items():
        admitting = _issuing_handlers(entry) - set(_CONTINUATIONS)
        if admitting:
            doors[name] = admitting
    return doors


def test_the_scan_finds_the_known_doors():
    """A scan that finds nothing proves nothing."""
    assert set(_door_blocks()) >= {
        "legacy_token", "otp_email", "otp_phone", "anonymous", "oauth",
        "password", "password.reset", "qr", "mfa.passkey", "magic_link",
        "login_grant", "sso",
    }


def test_every_block_that_admits_a_caller_is_gated_inside_any_sign_in_flags():
    outside = {
        name: sorted(set(urls_v1.GATE_REGISTRY[name].flags) - set(urls_v1.ANY_SIGN_IN_FLAGS)) or "ungated"
        for name in _door_blocks()
        if not urls_v1.GATE_REGISTRY[name].flags
        or not set(urls_v1.GATE_REGISTRY[name].flags) <= set(urls_v1.ANY_SIGN_IN_FLAGS)
    }
    assert outside == {}, (
        "a block issues a session to a caller who holds none, and its gate is "
        "not part of urls_v1.ANY_SIGN_IN_FLAGS: add its door tuple there, or, "
        "if it only completes a sign-in another door started, list the "
        "handler in _CONTINUATIONS with the reason"
    )


def test_every_flag_in_any_sign_in_flags_gates_a_door():
    gating = {f for name in _door_blocks() for f in urls_v1.GATE_REGISTRY[name].flags}
    assert set(urls_v1.ANY_SIGN_IN_FLAGS) - gating == set()


def test_every_continuation_is_a_live_minter():
    importlib.reload(urls_v1)
    issuing = set().union(*(_issuing_handlers(e) for e in urls_v1.GATE_REGISTRY.values()))
    assert sorted(set(_CONTINUATIONS) - issuing) == []


def test_blocks_that_only_continue_a_sign_in_are_not_doors():
    importlib.reload(urls_v1)
    continuing = {
        name for name, entry in urls_v1.GATE_REGISTRY.items()
        if _issuing_handlers(entry) and not (_issuing_handlers(entry) - set(_CONTINUATIONS))
    }
    assert continuing == {"password.manage", "password.forced_change", "mfa.totp"}


# ── Every single-door deployment: sign in, read, refresh, sign out ──────────

def test_every_door_has_a_journey():
    assert set(DOOR_JOURNEY) == set(urls_v1.ANY_SIGN_IN_FLAGS)


@pytest.mark.parametrize("flag", sorted(DOOR_JOURNEY))
def test_every_single_door_deployment_walks_the_whole_journey(flag):
    urlconf = _build(_single_door(flag))
    dead = [r for r in DOOR_JOURNEY[flag] + COMMON_JOURNEY if not _resolves(urlconf, r)]
    assert dead == [], f"{flag} alone: the journey hits 404 at {dead}"


@pytest.mark.parametrize("flag", sorted(DOOR_JOURNEY))
def test_a_single_door_opens_no_other_door(flag):
    urlconf = _build(_single_door(flag))
    # Login and registration of one channel share their blocks.
    siblings = {f for e in urls_v1.GATE_REGISTRY.values() if flag in e.flags for f in e.flags}
    own = {r for f in siblings & set(DOOR_JOURNEY) for r in DOOR_JOURNEY[f]}
    foreign = sorted({
        r for other, routes in DOOR_JOURNEY.items() if other != flag
        for r in routes if r not in own and _resolves(urlconf, r)
    })
    assert foreign == []


def test_mfa_enrolment_is_not_mounted_without_a_strong_factor():
    """Known and documented (MODULE.md): a provisioned account flagged for MFA
    enrolment cannot finish signing in while both TOTP and passkeys are off."""
    urlconf = _build({**_single_door("AUTH_PASSWORD_LOGIN"), "AUTH_TOTP": False})
    assert not _resolves(urlconf, "mfa/enroll/exchange/")
