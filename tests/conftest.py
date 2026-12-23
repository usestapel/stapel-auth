"""The suite's harness — settings, and the isolation every test relies on.

This file, not the repo-root ``conftest.py``, is the one that must hold
everything: it is the only conftest loaded under *both* invocation styles —
path-based from the repo root (``pytest tests/``) and ``--pyargs
stapel_auth.tests`` from any cwd, which is what CI runs and where the repo root
sits outside the rootdir entirely. ``tests/test_harness_isolation.py`` holds
that line.
"""

import os as _os
import sys as _sys


def _unshadow():
    """Drop the repo root from sys.path — it shadows installed packages.

    Flat package layout (package-dir={"stapel_auth":"."}) puts subdirs like
    openid/ at the repo root, so a repo root on sys.path makes `import openid`
    find that instead of the installed python3-openid, and social_core dies on
    `openid.association`. pytest keeps putting it back: tests/ is a package, so
    importing tests.conftest inserts its basedir — the repo root — again. Hence
    a callable, run at import and again before django.setup(), rather than a
    one-shot line at the top of a conftest.
    """
    root = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    _sys.path = [p for p in _sys.path if _os.path.abspath(p or _os.getcwd()) != root]


_unshadow()


def pytest_configure(config):
    _unshadow()

    # Bootstrap a minimal Celery app so shared_task decorators have a configured
    # app with ALWAYS_EAGER=True before Django settings are loaded.
    from celery import Celery

    _celery = Celery("stapel_auth_test")
    _celery.config_from_object(
        {
            "task_always_eager": True,
            "task_eager_propagates": True,
            "broker_url": "memory://",
            "result_backend": "cache+memory://",
        }
    )
    _celery.set_default()

    from django.conf import settings

    if settings.configured:
        return

    # Single source of truth for this block lives in _codegen_settings.py so the
    # test harness and the contract-emission harness (make contract) can never
    # drift (contract-pipeline.md §3).
    #
    # The MOUNTED urlconf (auth/api/ + v1/), not the bare inner set — see
    # tests/conftest_urls.py for the 2026-07 discovery-404 incident that the old
    # "ROOT_URLCONF=stapel_auth.urls" shortcut hid.
    from stapel_auth._codegen_settings import settings_kwargs

    settings.configure(**settings_kwargs(root_urlconf="stapel_auth.tests.conftest_urls"))
    import django

    _unshadow()
    django.setup()

    # The suite is written against the whole surface: a test that overrides
    # STAPEL_AUTH with a partial dict keeps reading every door as open, as it
    # did before 0.55 flipped the defaults closed. The product defaults are
    # untouched (``stapel_auth.conf.DEFAULTS``; tests/test_surface_by_config.py
    # and test_conf_defaults read them) — only this process's settings object
    # is overlaid.
    from stapel_auth._codegen_settings import SUITE_OPEN_DEFAULTS
    from stapel_auth.conf import auth_settings

    auth_settings.defaults.update(SUITE_OPEN_DEFAULTS)


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_cache():
    """Empty the cache around every test.

    The database rolls back between tests; the cache does not, and since the
    OTP codes, their attempt budgets and the lockout counters all live there
    now, one test's block would otherwise decide the next test's verdict.
    """
    from django.apps import apps
    from django.core.cache import cache

    local_marks = {}
    if apps.is_installed("stapel_auth.oauth_server"):
        from stapel_auth.oauth_server.connections import _local_marks as local_marks

    cache.clear()
    local_marks.clear()
    yield
    cache.clear()
    local_marks.clear()


@pytest.fixture(autouse=True)
def _isolate_surface_registries():
    """Restore stapel-core's ``SURFACE_REGISTRY`` and this package's
    ``GATE_REGISTRY`` after every test.

    Both record the blocks a URLconf build mounted, and the boot checks read
    them. A test URLconf that mounts a block with ``enabled=True`` (the
    authorization server's, imported once per process) would otherwise leave
    it "mounted while off" for whichever test runs next on that worker.
    """
    from stapel_core.django import surface

    from stapel_auth import urls_v1

    registries = [surface.SURFACE_REGISTRY, urls_v1.GATE_REGISTRY]
    saved = [dict(registry) for registry in registries]
    gate_registry = urls_v1.GATE_REGISTRY
    yield
    urls_v1.GATE_REGISTRY = gate_registry
    for registry, content in zip(registries, saved):
        registry.clear()
        registry.update(content)


@pytest.fixture(scope="session")
def django_db_setup(django_test_environment, django_db_blocker):
    from django.test.utils import setup_databases

    with django_db_blocker.unblock():
        setup_databases(verbosity=0, interactive=False)


#: How the skip reason of every PostgreSQL-only test starts. CI's
#: ``concurrency`` job sets STAPEL_TEST_DATABASE_URL and runs them;
#: tests/test_postgres_job_selection.py checks that the job lists every file.
POSTGRES_ONLY_REASON = "needs a real Postgre"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """With STAPEL_TEST_DATABASE_URL set, a PostgreSQL-only test that skips is
    an error: the PostgreSQL job cannot go green by not running them."""
    outcome = yield
    report = outcome.get_result()
    if not report.skipped or not _os.environ.get("STAPEL_TEST_DATABASE_URL"):
        return
    longrepr = report.longrepr
    reason = longrepr[2] if isinstance(longrepr, tuple) and len(longrepr) == 3 else str(longrepr)
    if POSTGRES_ONLY_REASON in str(reason):
        report.outcome = "failed"
        report.longrepr = (
            "a PostgreSQL-only test was skipped although STAPEL_TEST_DATABASE_URL "
            f"is set: {reason}"
        )
