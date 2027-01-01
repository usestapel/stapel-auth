"""The authorization server in a host-shaped project: every system check.

The rest of the suite runs one library's checks against its own harness
URLconf. A host runs every registered check (this library's, stapel-core's,
Django's) against a URLconf that mounts what MODULE.md tells it to mount, and
``migrate`` refuses to start on any Error. So each case here writes a small
project (stapel-core's settings preset, the settings MODULE.md prescribes,
one documented mount shape), runs ``run_checks()`` and ``migrate --plan`` in
a fresh interpreter, and reads the findings.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from importlib.util import find_spec

import pytest

pytestmark = pytest.mark.skipif(find_spec("oauth2_provider") is None, reason="needs the oauth-server extra")

ISSUER = "https://auth.example.com"

SETTINGS = textwrap.dedent(
    f'''
    import os
    from pathlib import Path

    from stapel_core.django.settings import *  # noqa: F401,F403
    from stapel_core.django.settings import COMMON_INSTALLED_APPS, COMMON_MIDDLEWARE, get_common_templates

    BASE_DIR = Path(__file__).resolve().parent
    ON = os.environ["HOST_ON"] == "1"
    SECRET_KEY = "host-shaped-test-" + "k" * 48
    DEBUG = False
    ALLOWED_HOSTS = ["auth.example.com"]
    ROOT_URLCONF = "host_urls"
    DATABASES = {{"default": {{"ENGINE": "django.db.backends.sqlite3", "NAME": str(BASE_DIR / "db.sqlite3")}}}}
    CACHES = {{"default": {{"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}}}
    INSTALLED_APPS = COMMON_INSTALLED_APPS + ["stapel_auth"]
    if os.environ["HOST_APPS"] == "1":
        INSTALLED_APPS += ["oauth2_provider", "stapel_auth.oauth_server"]
    MIDDLEWARE = list(COMMON_MIDDLEWARE)
    TEMPLATES = get_common_templates(BASE_DIR)
    STATIC_URL = "/static/"
    LOGIN_URL = os.environ["HOST_LOGIN_URL"]
    LOGIN_REDIRECT_URL = "{ISSUER}/"
    SILENCED_SYSTEM_CHECKS = [c for c in os.environ["HOST_SILENCE"].split(",") if c]
    STAPEL_AUTH = {{
        "FRONTEND_URL": "{ISSUER}",
        "AUTH_EMAIL_LOGIN": True,
        "AUTH_OAUTH_SERVER": ON,
        "OAUTH_SERVER": {{
            "ISSUER": "{ISSUER}",
            "RESOURCES": ["https://mcp.example.com/mcp"],
            "CIMD_ALLOWED_HOSTS": ["clients.example.com"],
            "SCOPES": {{"read": "Read your data"}},
            "READ_ONLY_SCOPES": ["read"],
            "RESOURCE_SERVERS": {{"mcp-server": "https://mcp.example.com/mcp"}},
            "DELEGATION_SCOPES": {{"read": "files.read"}},
            "CONNECTIONS_URL": "/account/connections/",
        }},
    }}
    if ON:
        from stapel_auth.oauth_server.config import build_oauth2_provider_settings

        OAUTH2_PROVIDER = build_oauth2_provider_settings(STAPEL_AUTH["OAUTH_SERVER"])
    '''
)

URLS = textwrap.dedent(
    '''
    import os

    from django.contrib import admin
    from django.http import HttpResponse
    from django.urls import include, path

    from stapel_auth import urls as auth_urls

    SHAPE = os.environ["HOST_SHAPE"]
    urlpatterns = [path("auth/admin/", admin.site.urls)]
    if SHAPE == "split":
        # A host composing its auth API from the factories.
        urlpatterns += [path("auth/api/v1/", include(
            auth_urls.get_sessions_urls() + auth_urls.get_otp_urls() + auth_urls.get_oauth_connections_urls()
        ))]
    else:
        urlpatterns += [path("auth/api/", include("stapel_auth.urls"))]
    if SHAPE == "twice":
        urlpatterns += [path("api/auth/", include("stapel_auth.urls"))]
    if SHAPE == "connections-outside":
        # Not a documented shape: the connections API outside an api/ segment.
        urlpatterns += [path("account/", include(auth_urls.get_oauth_connections_urls()))]
    if SHAPE == "login-served":
        urlpatterns += [path("signin/", lambda request: HttpResponse("sign in"), name="signin")]
    if os.environ["HOST_ON"] == "1":
        if SHAPE == "prefix":
            urlpatterns += [path("auth/o/", include(auth_urls.get_oauth_server_urls()))]
        else:
            # MODULE.md: at the root, where RFC 8414 puts a path-less issuer's metadata.
            urlpatterns += auth_urls.get_oauth_server_urls()
    '''
)

RUNNER = textwrap.dedent(
    '''
    import json
    import django
    from django.core import checks
    from django.core.management import call_command
    from django.core.management.base import SystemCheckError

    django.setup()
    findings = [
        {"id": m.id, "level": m.level, "msg": m.msg}
        for m in checks.run_checks(include_deployment_checks=False)
        if not m.is_silenced()
    ]
    try:
        call_command("migrate", plan=True, verbosity=0)
        migrate = "ok"
    except SystemCheckError as exc:
        migrate = "SystemCheckError: " + str(exc).splitlines()[0]
    print("RESULT " + json.dumps({"findings": findings, "migrate": migrate}))
    '''
)

#: Mount shapes MODULE.md documents, with the server on: the factory at the
#: root, under a prefix (metadata routed there at the edge), next to a split
#: auth API built from the get_*_urls() factories, next to the library
#: URLconf included twice, and with a sign-in page this URLconf serves.
ON_SHAPES = ["root", "prefix", "split", "twice", "login-served"]

#: What a host turning the server on writes for LOGIN_URL (MODULE.md): an
#: https URL on the issuer's origin, unless this URLconf serves the sign-in.
LOGIN_URLS = {"login-served": "/signin/"}


def _host(tmp_path, *, shape, on=True, apps=None, login_url=None, silence=()):
    (tmp_path / "host_settings.py").write_text(SETTINGS)
    (tmp_path / "host_urls.py").write_text(URLS)
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "host_settings",
        "HOST_SHAPE": shape,
        "HOST_ON": "1" if on else "0",
        "HOST_APPS": "1" if (on if apps is None else apps) else "0",
        "HOST_LOGIN_URL": login_url or LOGIN_URLS.get(shape, f"{ISSUER}/signin/"),
        "HOST_SILENCE": ",".join(silence),
    }
    result = subprocess.run(
        [sys.executable, "-c", RUNNER], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=300
    )
    lines = [line for line in result.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, result.stdout + result.stderr
    return json.loads(lines[-1][len("RESULT "):])


def _errors(result):
    from django.core.checks import ERROR

    return [f"{f['id']}: {f['msg']}" for f in result["findings"] if f["level"] >= ERROR]


#: stapel-core's rule that a module's views live under an
#: api/swagger/schema/admin segment. The server's block declares itself
#: outside it (``outside_canon``, the reason in urls_v1); nothing else does.
CORE_E004 = "stapel_core.mounts.E004"
CORE_I001 = "stapel_core.mounts.I001"

#: The server's seven routes, each named once by I001 per mount.
SERVER_ROUTES = ["authorize/", "token/", "revoke_token/", "introspect/", "token_exchange/",
                 "register_client/", ".well-known/oauth-authorization-server"]


@pytest.mark.parametrize("shape", ON_SHAPES)
def test_server_on_host_checks_clean(tmp_path, shape):
    """Nothing silenced: no Error from any registered check, and
    ``migrate`` runs. The exemption stays visible: one I001 per server route."""
    result = _host(tmp_path, shape=shape)
    assert _errors(result) == []
    assert result["migrate"] == "ok", result["migrate"]
    exempt = [f["msg"] for f in result["findings"] if f["id"] == CORE_I001]
    assert len(exempt) == len(SERVER_ROUTES), exempt
    for route in SERVER_ROUTES:
        assert [msg for msg in exempt if route in msg], (route, exempt)
    assert all("auth.oauth_server" in msg for msg in exempt), exempt


def test_the_connections_api_outside_api_is_still_e004(tmp_path):
    """The exemption is the server block's only: the connected-applications
    API mounted by a host outside an api/ segment is still reported."""
    result = _host(tmp_path, shape="connections-outside")
    e004 = [e for e in _errors(result) if e.startswith(CORE_E004)]
    assert e004 and all("connections/" in e for e in e004), _errors(result)
    assert not [f for f in result["findings"] if f["id"] == CORE_I001 and "connections/" in f["msg"]]


@pytest.mark.parametrize("shape", ["root", "split", "twice"])
@pytest.mark.parametrize("apps", [False, True], ids=["apps-absent", "apps-installed"])
def test_server_off_host_checks_clean(tmp_path, shape, apps):
    """The axis off: no Error, and no finding of the server at all."""
    result = _host(tmp_path, shape=shape, on=False, apps=apps)
    assert _errors(result) == []
    assert result["migrate"] == "ok", result["migrate"]
    from stapel_auth.oauth_server import checks as server_checks

    server_ids = {line.split("``")[1] for line in server_checks.__doc__.splitlines() if line.startswith("- ``stapel_auth.")}
    assert server_ids, "the check module's docstring lists no check ids"
    assert [f["id"] for f in result["findings"] if f["id"] in server_ids] == []


def test_login_url_path_must_be_served(tmp_path):
    """A LOGIN_URL path passes E025 but this URLconf must serve it: stapel-core
    resolves it (mounts.E001). A sign-in page served elsewhere on the issuer's
    origin is written as an https URL."""
    result = _host(tmp_path, shape="root", login_url="/signin/")
    errors = _errors(result)
    assert [e for e in errors if e.startswith("stapel_core.mounts.E001")], errors
    assert not [e for e in errors if e.startswith("stapel_auth.E025")], errors
