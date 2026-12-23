"""Per-module contract triad + drift gate (contract-pipeline.md §2-3, ETALON).

stapel-auth is the reference module for the per-module contract pipeline: it emits
its **own** contract triad — ``docs/schema.json`` (drf-spectacular OpenAPI),
``docs/flows.json`` (generate_flow_docs machine artifact) and ``docs/errors.json``
(generate_error_keys registry) — from a single-module ``{auth + gdpr + core}``
Django instance mounted at the canonical ``/auth/api/`` prefix. The frontend
codegen consumes these committed artifacts instead of the monolith aggregate.

The emitted schema/flows are **byte-identical to the monolith aggregate's auth
slice** (paths under ``/auth/api/`` + their transitive component closure); see
``test_matches_monolith_auth_slice`` — the guarantee the whole repoint rests on.

Regenerate after any change to a serializer / view / url / flow / error key:

    make contract        # or: python -m stapel_auth._codegen --out docs

then commit ``docs/{schema,flows,errors}.json``. Without regenerating, the drift
gate below fails — the same byte-stable regenerate-and-diff discipline as
``test_error_keys`` and ``test_flow_docs``.

The harness runs in a **subprocess**: this test process already configured Django
(via conftest, on the bare test urlconf), and the harness needs its own
canonical-prefix urlconf + drf-spectacular singleton — a clean interpreter is the
honest way to exercise exactly what ``make contract`` runs.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_PY = sys.version_info[:2]
if _PY != (3, 12):
    _GOT = f"{_PY[0]}.{_PY[1]}"
    _PY312_MSG = (
        "stapel-auth contract tests require Python 3.12 (the CI/monolith "
        f"pin) — running {_GOT}. drf-spectacular renders component "
        "descriptions (Optional[X] vs X | None) differently across Python "
        "minor versions, so drift/identity checks emitted+compared under any "
        "other minor produce false diffs."
    )
    pytest.skip(
        _PY312_MSG + " Skipping on any non-3.12 interpreter (CI or local) — "
        "the contract canon is only defined on Python 3.12.",
        allow_module_level=True,
    )

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
TRIAD = ("schema.json", "flows.json", "errors.json")
# The fourth artifact (capability-config.md §2): config axes over STAPEL_AUTH,
# emitted from conf.py DEFAULTS + the urls.py gate registry + schema.json +
# the curated docs/capabilities.meta.json. Same emit/drift discipline.
#
# The fifth artifact (stapel_tools.llms_txt): stapel-auth is the one module in
# the fleet whose llms.txt does not fit the generator's default 4000-token
# budget (~7261 tokens, all real surface — 28 axes, 53 error codes). The
# owner's call: raise the ceiling to 8000 for this module, do not shorten
# intent/summary lines to fit. The budget stays enforced (8200 since 0.48.0:
# the OTP_LOGIN_STEP_UP security axis; 10200 with the authorization server).
# schema.v2.json: the same surface in contract profile 2 (stapel-tools
# codegen), next to the profile-1 schema.json existing consumers pin.
ARTIFACTS = TRIAD + ("schema.v2.json", "capabilities.json", "llms.txt")
LLMS_TXT_BUDGET = "10400"


def _emit(out_dir: Path) -> None:
    for module in ("stapel_auth._codegen", "stapel_auth._capabilities"):
        subprocess.run(
            [sys.executable, "-m", module, "--out", str(out_dir)],
            cwd=str(REPO),
            check=True,
            capture_output=True,
        )
    subprocess.run(
        [
            sys.executable, "-m", "stapel_tools.llms_txt", ".",
            "--out", str(out_dir), "--budget", LLMS_TXT_BUDGET,
        ],
        cwd=str(REPO),
        check=True,
        capture_output=True,
    )


def test_contract_artifacts_committed():
    for name in ARTIFACTS:
        assert (DOCS / name).is_file(), f"missing docs/{name} — run `make contract`"
    assert (DOCS / "capabilities.meta.json").is_file(), (
        "missing docs/capabilities.meta.json — the curated layer is "
        "hand-written and committed, not generated"
    )


def test_contract_has_no_drift(tmp_path):
    """Regenerate into a temp dir; committed artifacts must match byte-for-byte."""
    _emit(tmp_path)
    for name in ARTIFACTS:
        committed = (DOCS / name).read_bytes()
        regenerated = (tmp_path / name).read_bytes()
        assert committed == regenerated, (
            f"docs/{name} drifted — run `make contract` and commit docs/{name}"
        )


def test_emission_is_deterministic(tmp_path):
    """Two independent emissions are byte-identical (drift gate is meaningful)."""
    a, b = tmp_path / "a", tmp_path / "b"
    _emit(a)
    _emit(b)
    for name in ARTIFACTS:
        assert (a / name).read_bytes() == (b / name).read_bytes()


#: What AUTH_OAUTH_SERVER adds to the contract: the connected-applications
#: API and its components. Nothing else of the module moves with the axis.
OAUTH_SERVER_PATHS = {
    "/auth/api/v1/connections/",
    "/auth/api/v1/connections/activity/",
    "/auth/api/v1/connections/{connection_id}/",
}
OAUTH_SERVER_COMPONENTS = {
    "ConnectedApplication",
    "ConnectedApplicationList",
    "ConnectionActivityItem",
    "ConnectionActivityPage",
    "ConnectionActivityTrimmed",
    "ConnectionResource",
    "ConnectionScope",
}


def test_oauth_server_axis_off_is_absent_from_the_contract(tmp_path):
    """Emitted with AUTH_OAUTH_SERVER off, the schema names none of the
    server's operations and is otherwise the committed one (which is
    emitted with every axis on): the axis adds exactly its own surface."""
    subprocess.run(
        [sys.executable, "-m", "stapel_auth._codegen", "--out", str(tmp_path), "--off", "AUTH_OAUTH_SERVER"],
        cwd=str(REPO),
        check=True,
        capture_output=True,
    )
    for name in ("schema.json", "schema.v2.json"):
        on = json.loads((DOCS / name).read_text())
        off = json.loads((tmp_path / name).read_text())
        assert OAUTH_SERVER_PATHS <= set(on["paths"]), name
        assert not {p for p in off["paths"] if "connections" in p}, name
        assert set(on["paths"]) - set(off["paths"]) == OAUTH_SERVER_PATHS, name
        assert set(on["components"]["schemas"]) - set(off["components"]["schemas"]) == OAUTH_SERVER_COMPONENTS, name
        for path in off["paths"]:
            assert off["paths"][path] == on["paths"][path], (name, path)
        for component, body in off["components"]["schemas"].items():
            assert body == on["components"]["schemas"][component], (name, component)


def test_paths_carry_canonical_prefix():
    """The mount-prefix fix: schema paths + flow endpoints are /auth/api/*, not bare."""
    schema = json.loads((DOCS / "schema.json").read_text())
    assert schema["paths"], "schema has no paths"
    assert all(p.startswith("/auth/api/") for p in schema["paths"]), (
        "schema paths are not mounted at the canonical /auth/api/ prefix"
    )
    flows = json.loads((DOCS / "flows.json").read_text())
    for flow in flows:
        for step in flow.get("steps", []):
            for ep in step.get("endpoints", []):
                assert ep["path"].startswith("/auth/api/"), (
                    f"flow endpoint {ep['path']} is not canonically prefixed"
                )


# --- Byte-identity regression vs the monolith aggregate's auth slice ----------
# Only runs in the workspace (the monolith is a sibling repo, absent in module CI).

_MONO = REPO.parent / "stapel-example-monolith" / "codegen" / "generated" / "schema.json"


def _closure(schema: dict, seeds: set[str]) -> set[str]:
    import re

    comps = schema["components"]["schemas"]
    seen: set[str] = set()
    stack = list(seeds)
    while stack:
        name = stack.pop()
        if name in seen or name not in comps:
            continue
        seen.add(name)
        for ref in re.findall(r'"#/components/schemas/([^"]+)"', json.dumps(comps[name])):
            stack.append(ref)
    return seen


def _refs(obj) -> set[str]:
    import re

    return set(re.findall(r'"#/components/schemas/([^"]+)"', json.dumps(obj)))


@pytest.mark.skipif(
    not _MONO.exists() or os.environ.get("STAPEL_SKIP_MONOLITH_IDENTITY"),
    reason="monolith aggregate not present (module CI checks out only this repo)",
)
def test_matches_monolith_auth_slice():
    """docs/schema.json == the monolith aggregate's /auth/api/ slice, byte-for-byte.

    Compares path objects and the transitive component closure — the envelope
    (info/servers) is intentionally not compared (it names auth, not the monolith).
    """
    mine = json.loads((DOCS / "schema.json").read_text())
    mono = json.loads(_MONO.read_text())

    mono_paths = {p: v for p, v in mono["paths"].items() if p.startswith("/auth/api/")}
    assert set(mine["paths"]) == set(mono_paths), "path set differs from monolith slice"
    for p in mono_paths:
        assert json.dumps(mine["paths"][p], sort_keys=True) == json.dumps(
            mono_paths[p], sort_keys=True
        ), f"path object {p} differs from monolith slice"

    seeds: set[str] = set()
    for v in mono_paths.values():
        seeds |= _refs(v)
    mono_cl = _closure(mono, seeds)
    my_seeds: set[str] = set()
    for v in mine["paths"].values():
        my_seeds |= _refs(v)
    my_cl = _closure(mine, my_seeds)
    assert mono_cl == my_cl, "component closure differs from monolith slice"
    for c in mono_cl:
        assert json.dumps(mine["components"]["schemas"][c], sort_keys=True) == json.dumps(
            mono["components"]["schemas"][c], sort_keys=True
        ), f"component {c} differs from monolith slice"


# --- capabilities.json content sanity (capability-config.md §2, the etalon) ----

_EXPECTED_AXES = {
    # auth.registration
    "AUTH_PHONE_REGISTRATION", "AUTH_EMAIL_REGISTRATION", "AUTH_OAUTH_REGISTRATION",
    "AUTH_SSO_REGISTRATION", "AUTH_PASSWORD_REGISTRATION", "AUTH_PASSWORD_DEANONYMIZES",
    "AUTH_REGISTRATION_CLOSED_BEHAVIOR",
    # Whether a registration may store the advertising click that produced
    # the account (attribution.py) — a registration-policy axis with no
    # *_REGISTRATION suffix to ride.
    "AUTH_SIGNUP_ATTRIBUTION",
    # auth.login
    "AUTH_PHONE_LOGIN", "AUTH_EMAIL_LOGIN", "AUTH_OAUTH_LOGIN", "AUTH_SSO_LOGIN",
    "AUTH_PASSWORD_LOGIN", "AUTH_QR_LOGIN", "AUTH_PASSKEY_LOGIN",
    "AUTH_MAGIC_LINK_LOGIN", "AUTH_LOGIN_GRANT",
    # What a grant may do to an address that already has a full account
    # (security audit 2026-09-11, M-4): login | refuse | step_up.
    "AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS",
    # The deprecated POST /token/ alias, off by default (0.21) — a login
    # surface of its own, so it is an axis like every other door.
    "AUTH_LEGACY_TOKEN_LOGIN",
    # auth.anonymous / auth.mfa / auth.stepup
    "AUTH_ANONYMOUS", "AUTH_TOTP", "OAUTH_STEP_UP", "PASSWORD_LOGIN_STEP_UP", "OTP_LOGIN_STEP_UP",
    # auth.placement (§60-follow-up: per-method UI placement, sibling axis to
    # the *_LOGIN gates above — presentational, enum-kind, gates no operations)
    "AUTH_EMAIL_PLACEMENT", "AUTH_PHONE_PLACEMENT", "AUTH_PASSWORD_PLACEMENT",
    "AUTH_MAGIC_LINK_PLACEMENT", "AUTH_SSO_PLACEMENT", "AUTH_OAUTH_PLACEMENT",
    "AUTH_QR_PLACEMENT", "AUTH_PASSKEY_PLACEMENT",
    # Doors of their own, closed by default (0.55): service API keys, the
    # staff admin API, RFC 7662 introspection, OpenID discovery.
    "AUTH_SERVICE_API_KEYS", "AUTH_ADMIN_API", "AUTH_TOKEN_INTROSPECTION",
    "AUTH_OPENID_DISCOVERY",
    # A signed-in account's own password routes, beside the password doors
    # (0.55.1, on by default).
    "AUTH_PASSWORD_MANAGEMENT",
    # auth.oauth_server — this deployment as an OAuth authorization server
    # (oauth_server/, extra `oauth-server`), closed by default.
    "AUTH_OAUTH_SERVER",
    # The delayed phone/e-mail change, closed by default.
    "AUTH_DELAYED_CONTACT_CHANGE",
}

#: Placement axes are enum-kind (string default) and gate no operations —
#: so is the closed-registration behavior knob (#86). Everything else in
#: _EXPECTED_AXES is a bool gate.
_ENUM_AXES = {k for k in _EXPECTED_AXES if k.endswith("_PLACEMENT")} | {
    "AUTH_REGISTRATION_CLOSED_BEHAVIOR",
    "AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS",
}


def _capabilities() -> dict:
    return json.loads((DOCS / "capabilities.json").read_text())


def test_capabilities_axes_inventory():
    """13 method gates + anonymous + totp + 3 step-up + 8 placement +
    password-deanonymizes, closed-registration-behavior and
    login-grant-existing-accounts policy + four surface doors + password
    management + the authorization server + the delayed contact change, all grouped."""
    doc = _capabilities()
    assert {a["key"] for a in doc["axes"]} == _EXPECTED_AXES
    assert len(doc["axes"]) == 39
    for axis in doc["axes"]:
        expected_kind = "enum" if axis["key"] in _ENUM_AXES else "bool"
        assert axis["kind"] == expected_kind, axis["key"]
        assert axis["group"].startswith("auth."), axis["key"]


def test_capabilities_every_axis_curated():
    """Every axis carries non-empty curated business semantics."""
    for axis in _capabilities()["axes"]:
        assert axis["curated"]["summary"], axis["key"]
        assert axis["curated"]["business_label"], axis["key"]


#: me/, logout/, verify/: mounted while any sign-in door is on, so every
#: door axis lists them, co-gated by every other door.
_ACCOUNT_OPS = [
    "auth_api_v1_logout_create",
    "auth_api_v1_me_retrieve",
    "auth_api_v1_verify_create",
]


def _other_doors(key, *also):
    from stapel_auth.urls_v1 import ANY_SIGN_IN_FLAGS

    return sorted((set(ANY_SIGN_IN_FLAGS) | set(also)) - {key})


def test_capabilities_password_axis_gates_password_operations():
    doc = _capabilities()
    axis = next(a for a in doc["axes"] if a["key"] == "AUTH_PASSWORD_LOGIN")
    ops = axis["gates"]["operations"]
    # The two password doors plus reset, which they open, plus the account
    # plumbing every door opens.
    assert ops == sorted(_ACCOUNT_OPS + [
        "auth_api_v1_password_login_create",
        "auth_api_v1_password_register_create",
        "auth_api_v1_password_reset_email_request_create",
        "auth_api_v1_password_reset_email_verify_create",
        "auth_api_v1_password_reset_phone_request_create",
        "auth_api_v1_password_reset_phone_verify_create",
    ])
    # Co-gated with registration in both password blocks (reset has no flag
    # of its own), and with every other door through the account block.
    assert axis["gates"]["co_gates"] == _other_doors("AUTH_PASSWORD_LOGIN")


def test_capabilities_password_management_and_reset_axes():
    doc = _capabilities()
    manage = next(a for a in doc["axes"] if a["key"] == "AUTH_PASSWORD_MANAGEMENT")
    assert manage["default"] is True
    assert manage["gates"]["operations"] == [
        "auth_api_v1_password_change_create",
        "auth_api_v1_password_change_otp_request_create",
        "auth_api_v1_password_change_otp_verify_create",
        "auth_api_v1_password_methods_retrieve",
    ]
    assert manage["gates"]["co_gates"] == []
    # Reset is part of password authentication: no axis of its own.
    assert "AUTH_PASSWORD_RESET" not in {a["key"] for a in doc["axes"]}
    # The first-login challenge resolver is always on: no axis gates it.
    for axis in doc["axes"]:
        assert "auth_api_v1_password_forced_change_create" not in axis["gates"].get("operations", [])


def test_capabilities_anonymous_and_totp_axes():
    doc = _capabilities()
    anon = next(a for a in doc["axes"] if a["key"] == "AUTH_ANONYMOUS")
    assert anon["gates"]["operations"] == sorted(["auth_api_v1_anonymous_create", *_ACCOUNT_OPS])
    # Its own factory (the A1 fix): co-gated only through the account block.
    assert anon["gates"]["co_gates"] == _other_doors("AUTH_ANONYMOUS")
    totp = next(a for a in doc["axes"] if a["key"] == "AUTH_TOTP")
    assert totp["gates"]["operations"], "AUTH_TOTP gates no operations"
    # The totp block itself, plus the shared mfa.enroll block (org-program
    # §C2): the enroll exchange rides while EITHER strong-factor surface is
    # on, so it appears on both axes with the sibling as co_gate.
    non_totp = [
        op for op in totp["gates"]["operations"]
        if not op.startswith("auth_api_v1_totp_")
    ]
    assert non_totp == ["auth_api_v1_mfa_enroll_exchange_create"]
    assert totp["gates"]["co_gates"] == ["AUTH_PASSKEY_LOGIN"]
    passkey = next(a for a in doc["axes"] if a["key"] == "AUTH_PASSKEY_LOGIN")
    assert "auth_api_v1_mfa_enroll_exchange_create" in passkey["gates"]["operations"]
    assert passkey["gates"]["co_gates"] == _other_doors("AUTH_PASSKEY_LOGIN", "AUTH_TOTP")


def test_capabilities_stepup_axes_are_behavioral():
    """The step-up axes gate behavior, not endpoints."""
    doc = _capabilities()
    for key in ("OAUTH_STEP_UP", "PASSWORD_LOGIN_STEP_UP"):
        axis = next(a for a in doc["axes"] if a["key"] == key)
        assert axis["gates"]["operations"] == []
        assert axis["gates"]["behavior"], key


def test_capabilities_operations_total_matches_schema():
    schema = json.loads((DOCS / "schema.json").read_text())
    methods = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
    total = sum(
        1 for item in schema["paths"].values() for m in item if m in methods
    )
    assert _capabilities()["operations_total"] == total


def test_capabilities_envelope():
    doc = _capabilities()
    import tomllib

    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text())
    assert doc["module"] == pyproject["project"]["name"]
    assert doc["version"] == pyproject["project"]["version"]
    assert doc["provides"]
    assert doc["extension_points"]
    assert doc["requires"]


def test_capabilities_meta_out_of_sync_fails_loudly():
    """A curated-layer gap must be an emission ERROR, never a silent skip."""
    from stapel_tools.capabilities import build_capabilities

    # The emitter's OWN rules, not a copy of them: a second copy meant a new
    # axis could pass the emitter and fail the test meant to be checking it.
    from stapel_auth._capabilities import AXIS_GROUP, IS_AXIS
    from stapel_auth.conf import DEFAULTS
    from stapel_auth.urls import GATE_REGISTRY

    schema = json.loads((DOCS / "schema.json").read_text())
    meta = json.loads((DOCS / "capabilities.meta.json").read_text())

    def _build(broken_meta):
        return build_capabilities(
            module="stapel-auth",
            version="0.0.0",
            defaults=DEFAULTS,
            registry=GATE_REGISTRY,
            schema=schema,
            meta=broken_meta,
            is_axis=IS_AXIS,
            axis_group=AXIS_GROUP,
            canonical_prefix="/auth/api",
        )

    # Baseline: intact meta builds.
    assert _build(json.loads(json.dumps(meta)))["axes"]

    # Missing axis entry → loud failure.
    broken = json.loads(json.dumps(meta))
    del broken["axes"]["AUTH_ANONYMOUS"]
    with pytest.raises(SystemExit, match="AUTH_ANONYMOUS"):
        _build(broken)

    # Stale (unknown) axis entry → loud failure.
    broken = json.loads(json.dumps(meta))
    broken["axes"]["AUTH_NO_SUCH_AXIS"] = {"summary": "x", "business_label": "x"}
    with pytest.raises(SystemExit, match="AUTH_NO_SUCH_AXIS"):
        _build(broken)

    # Empty business_label → loud failure.
    broken = json.loads(json.dumps(meta))
    broken["axes"]["AUTH_TOTP"]["business_label"] = ""
    with pytest.raises(SystemExit, match="business_label"):
        _build(broken)


# --- README.md — the sixth artifact (tracker #257) ---------------------------
#
# README.md is assembled by ``stapel_tools.readme`` from docs/readme.md (the
# human half: what this module is and how to think about it) plus the contract
# documents above (badges, version, surface counts, doc links, the flow index
# in every language it ships). Everything a hand-written README used to
# restate — and therefore used to get wrong one release later — is generated
# and gated here.

def test_readme_is_assembled_and_has_no_drift():
    from stapel_tools.readme import load_inputs, render, static_languages

    inputs = load_inputs(REPO)
    languages = static_languages(REPO)
    assert languages == ["en"], "expected exactly the English static body docs/readme.md"
    committed = (REPO / "README.md").read_text()
    assert committed == render(REPO, inputs, "en", languages), (
        "README.md drifted — run `make contract` and commit README.md "
        "(edit prose in docs/readme.md, never README.md itself)"
    )


def test_readme_version_matches_the_package():
    """The #226 gate, at the point where the number is published."""
    import tomllib

    from stapel_tools.readme import load_inputs, resolve_version

    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text())
    assert resolve_version(load_inputs(REPO)) == pyproject["project"]["version"]


def test_readme_links_the_flow_index_in_every_language():
    """R100 (i18n-shipping §4) holds by construction, not by hand."""
    readme = (REPO / "README.md").read_text()
    for lang in ("en", "ru"):
        assert f"docs/flows/{lang}/README.md" in readme
        assert f"docs/errors.{lang}.md" in readme
