"""stapel-auth contract-emission harness (contract-pipeline.md §2-3, ETALON).

Emits the module's own contract triad into ``docs/`` from a single-module
``{auth + gdpr + core}`` Django instance mounted at the canonical ``auth/api/``
prefix:

  docs/schema.json   drf-spectacular OpenAPI, this module only, canonical prefix
  docs/schema.v2.json  the same surface in contract profile 2 (stapel_tools.codegen):
                     bearer scheme, public operations from the running gate,
                     wire-value discriminators, x-stapel-errors per response,
                     flows/verification/captcha/pagination extensions
  docs/flows.json    generate_flow_docs machine artifact, canonical-prefix paths
  docs/errors.json   generate_error_keys registry (already the etalon)

This is the reference implementation the other four pair-backends copy. The
*mechanism* is stapel_tools.codegen (unchanged, shared); this file is the thin
per-module *config* that wires the module's settings + canonical mount into it.

Usage:
    python -m stapel_auth._codegen --out docs        # `make contract`
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def _configure(surface_off: tuple = ()) -> None:
    """Configure + boot the single-module Django instance for emission."""
    # Flat package layout (package-dir={"stapel_auth":"."}) puts subdirs like
    # openid/ at the repo root; `python -m` prepends cwd to sys.path, so a repo-root
    # entry would shadow python3-openid with the local openid/ dir. Strip it, the
    # same guard conftest.py applies for the test run.
    repo_root = os.path.dirname(os.path.abspath(__file__))
    sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) != repo_root]

    # Bootstrap an eager Celery app before Django setup so shared_task decorators
    # bind to a configured app (mirrors conftest.pytest_configure). Celery is an
    # optional extra; without it the tasks are plain functions and need no app.
    try:
        from celery import Celery
    except ImportError:
        Celery = None

    if Celery is not None:
        celery = Celery("stapel_auth_codegen")
        celery.config_from_object(
            {
                "task_always_eager": True,
                "task_eager_propagates": True,
                "broker_url": "memory://",
                "result_backend": "cache+memory://",
            }
        )
        celery.set_default()

    from django.conf import settings

    if not settings.configured:
        from stapel_auth._codegen_settings import settings_kwargs

        settings.configure(
            **settings_kwargs(root_urlconf="stapel_auth.codegen_urls", contract=True, surface_off=surface_off)
        )

    import django

    django.setup()

    # drf-spectacular froze its settings singleton at import time (before this
    # harness ran configure()), so it is on drf defaults — the same state the
    # monolith emits under. The one knob to force is SCHEMA_PATH_PREFIX: left None,
    # drf derives the operationId prefix from the common path of all endpoints —
    # "/" across the multi-module monolith (operationIds keep the mount segment,
    # auth_api_*), but "/auth/api" in a single-module harness (which would strip it
    # to bare anonymous_create). Pin it to the monolith's common prefix so the
    # operationIds are byte-identical; SCHEMA_PATH_PREFIX_TRIM stays False (default)
    # so the path *keys* keep /auth/api/ on both sides.
    from drf_spectacular.settings import spectacular_settings

    from stapel_auth._codegen_settings import CODEGEN_SCHEMA_PATH_PREFIX

    spectacular_settings.SCHEMA_PATH_PREFIX = CODEGEN_SCHEMA_PATH_PREFIX

    # Stable enum component names (stapel-schema-lint SCH004).
    from drf_spectacular.plumbing import _load_enum_name_overrides

    from stapel_auth._codegen_settings import enum_name_overrides

    spectacular_settings.ENUM_NAME_OVERRIDES = enum_name_overrides()
    _load_enum_name_overrides.cache_clear()

    # SERVE_PERMISSIONS is the second knob, and unlike the rest of
    # SPECTACULAR_SETTINGS it is NOT frozen at import: drf-spectacular reads it
    # when `SpectacularAPIView.as_view()` runs, i.e. when the urlconf loads,
    # which is after this harness has configured Django. The monolith inherits
    # `stapel_core.django.settings.SPECTACULAR_SETTINGS` and therefore mounts
    # the schema endpoints under IsStaffUserForSwagger; this harness sets no
    # SPECTACULAR_SETTINGS at all and got drf's AllowAny default, so the ONE
    # path both sides mount through that helper — /auth/api/v1/gdpr/schema/ —
    # rendered a different `**Permissions:**` line and a different `security`
    # block, and the monolith-identity gate failed on it for reasons that had
    # nothing to do with auth's own surface.
    #
    # Pinned here rather than by setting Django's SPECTACULAR_SETTINGS,
    # deliberately: the rest of that dict IS frozen at import time on both
    # sides, so populating it would start honouring keys (TITLE, SECURITY,
    # x-stapel extensions) that the monolith emits *without* — trading one
    # divergence for several.
    # Assigned as the CLASS, not the dotted path: APISettings resolves dotted
    # strings only when it reads them out of Django settings, and this writes
    # past that step.
    from stapel_core.django.openapi.swagger import IsStaffUserForSwagger

    spectacular_settings.SERVE_PERMISSIONS = [IsStaffUserForSwagger]


def _require_python_312() -> None:
    """Abort emission if not running the pinned 3.12 interpreter.

    drf-spectacular's rendering of component descriptions (``Optional[X]`` vs
    ``X | None``) depends on the Python **minor** version — contracts emitted
    on anything other than 3.12 (the CI/monolith pin) produce false diffs
    against the committed docs/*.json. Emission must never proceed on the
    wrong minor.
    """
    if sys.version_info[:2] != (3, 12):
        got = f"{sys.version_info.major}.{sys.version_info.minor}"
        raise SystemExit(
            f"stapel-auth contract emission ABORTED: running Python {got}, "
            "but contracts must be emitted on Python 3.12 (the CI/monolith "
            "pin). drf-spectacular renders component descriptions "
            "(Optional[X] vs X | None) differently across Python minor "
            "versions, so emitting on any other minor produces false diffs "
            "against the committed docs/*.json. Re-run under a 3.12 "
            "interpreter."
        )


def main(argv: list[str] | None = None) -> int:
    _require_python_312()

    parser = argparse.ArgumentParser(
        prog="stapel-auth-contract",
        description="Emit this module's contract triad (schema.json + flows.json "
        "+ errors.json) into --out, canonical /auth/api/ prefix.",
    )
    parser.add_argument(
        "--out",
        default="docs",
        help="Output directory for the triad (default: docs).",
    )
    parser.add_argument(
        "--off",
        action="append",
        default=[],
        metavar="AXIS",
        help="Emit with this STAPEL_AUTH axis off (repeatable): what the contract "
        "of a deployment without it looks like. Never for docs/.",
    )
    args = parser.parse_args(argv)

    _configure(tuple(args.off))

    # Reuse the shared mechanism's byte-stable emitters (contract-pipeline.md §2:
    # "the single-module harness already exists"). We call the three triad
    # emitters directly rather than generate(), which would also emit the
    # features/ Gherkin bundle — a separate concern auth ships via docs/flows/.
    from stapel_tools.codegen import emit_errors, emit_flows, emit_schema

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    paths = emit_schema(out / "schema.json")
    # Profile 2 goes to its own file: docs/schema.json is what stapel-react's
    # generators and the monolith-identity gate read, and stays profile 1.
    emit_schema(out / "schema.v2.json", contract_profile=2)
    flows = emit_flows(out / "flows.json")
    errors = emit_errors(out / "errors.json")

    print(
        f"stapel-auth contract: {paths} paths, {flows} flows, {errors} error keys "
        f"→ {out}/",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
