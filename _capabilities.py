"""stapel-auth capabilities.json emitter — thin shim over stapel_tools.capabilities.

The axis rules below are module-level on purpose. ``tests/test_contract.py``
re-runs the emitter with deliberately broken curated metadata to prove the
gap fails loudly, and it used to carry its own copy of these rules — which
meant a new axis passed the emitter and failed the test that was supposed to
be checking the emitter. A second copy of a rule is a second answer to the
same question; the test imports this one now.
"""
from pathlib import Path

from stapel_tools.capabilities import axis_group_rules, run_capabilities_cli

#: ``AUTH_*`` keys that are code seams (dotted paths), not configuration
#: axes: they are listed under ``extension_points`` in the curated layer.
NOT_AXES = frozenset({"AUTH_SIGNUP_CONSENT_RESOLVER"})


#: Which settings keys are configuration AXES at all (vs plain values).
def IS_AXIS(key):  # noqa: N802 - a rule, exported under the name it is used by
    if key in NOT_AXES:
        return False
    return key.startswith("AUTH_") or key.endswith("_STEP_UP")


#: Axis -> capability group. Suffix rules cover the families; the exact map
#: is for the axes that have no suffix to ride.
AXIS_GROUP = axis_group_rules(
    exact={
        "AUTH_ANONYMOUS": "auth.anonymous",
        "AUTH_TOTP": "auth.mfa",
        # Surface axes that are not sign-in methods: which service-to-service
        # and administrative routes this deployment mounts at all.
        "AUTH_SERVICE_API_KEYS": "auth.service_keys",
        "AUTH_ADMIN_API": "auth.admin",
        "AUTH_TOKEN_INTROSPECTION": "auth.openid",
        "AUTH_OPENID_DISCOVERY": "auth.openid",
        # Login-surface axis without the *_LOGIN suffix to ride:
        # gates the grant-exchange endpoint (workspaces §B3).
        "AUTH_LOGIN_GRANT": "auth.login",
        # Same group, same reason: what a grant may do to an address that
        # already has a full account (security audit 2026-09-11, M-4).
        "AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS": "auth.login",
        # What a signed-in account may do to its own password.
        "AUTH_PASSWORD_MANAGEMENT": "auth.account",
        # How a signed-in account may replace its phone or e-mail.
        "AUTH_DELAYED_CONTACT_CHANGE": "auth.account",
        # Registration-policy axis (no *_REGISTRATION suffix to ride):
        # governs whether a password-only sign-up deanonymizes.
        "AUTH_PASSWORD_DEANONYMIZES": "auth.registration",
        # Same group, also without the suffix to ride: how a CLOSED
        # registration answers a stranger (#86, registration.py).
        "AUTH_REGISTRATION_CLOSED_BEHAVIOR": "auth.registration",
        # Same group, also without the suffix to ride: whether a
        # registration may store the ad click that produced the
        # account (attribution.py).
        "AUTH_SIGNUP_ATTRIBUTION": "auth.registration",
        # Not a sign-in method: this deployment acting as an OAuth
        # authorization server for third-party clients (oauth_server/).
        "AUTH_OAUTH_SERVER": "auth.oauth_server",
    },
    suffix={
        "_REGISTRATION": "auth.registration",
        "_LOGIN": "auth.login",
        "_STEP_UP": "auth.stepup",
        "_PLACEMENT": "auth.placement",
    },
)


def main(argv=None):
    from stapel_auth._codegen import _configure

    _configure()
    from stapel_auth.conf import DEFAULTS
    from stapel_auth.urls import GATE_REGISTRY

    return run_capabilities_cli(
        argv,
        repo=Path(__file__).resolve().parent,
        canonical_prefix="/auth/api/v1",
        defaults=DEFAULTS,
        registry=GATE_REGISTRY,
        is_axis=IS_AXIS,
        axis_group=AXIS_GROUP,
        prog="stapel-auth-capabilities",
    )


if __name__ == "__main__":
    raise SystemExit(main())
