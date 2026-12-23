"""comm Function providers of the auth service.

Registered from ``StapelAuthConfig.ready()`` (importing this module is
enough: re-imports are no-ops and re-registering the same handler object is
idempotent). Other modules call these by name via ``stapel_core.comm.call``
— no import of this package needed:

    from stapel_core.comm import call

    call("auth.verification.policy", {"user_id": "42"})
"""
import logging

from stapel_core.comm import function

logger = logging.getLogger(__name__)

RESOLVE_MERGED_USER_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": (
                "A user id a consumer still holds. May or may not have been "
                "merged away."
            ),
        },
    },
    "required": ["user_id"],
    "additionalProperties": False,
}


CONTACTS_PAGE_SCHEMA = {
    "type": "object",
    "properties": {
        "after": {
            "type": ["string", "null"],
            "description": (
                "Keyset cursor: the last user id of the previous page. Omit "
                "or send null for the first page."
            ),
        },
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": 1000,
            "description": "Page size; defaults to 200, capped at 1000.",
        },
        "since": {
            "type": ["string", "null"],
            "description": (
                "ISO-8601 instant. Restricts the page to accounts modified "
                "at or after it, when the user model records a modification "
                "time; ignored on a model that does not."
            ),
        },
        "addressable_only": {
            "type": "boolean",
            "description": (
                "Default true: skip accounts with neither e-mail nor phone "
                "(guests). Send false to enumerate every account, which is "
                "what a caller repairing deletions needs."
            ),
        },
    },
    "additionalProperties": False,
}


SIGNUP_ATTRIBUTION_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": (
                "Primary key of the account whose signup attribution is read."
            ),
        },
    },
    "required": ["user_id"],
    "additionalProperties": False,
}


VERIFICATION_POLICY_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": "Primary key of the user whose policy is resolved.",
        },
    },
    "required": ["user_id"],
    "additionalProperties": False,
}


ISSUE_LOGIN_GRANT_SCHEMA = {
    "type": "object",
    "properties": {
        "email": {
            "type": "string",
            "description": "Email address the grant is bound to (case-insensitive).",
        },
        "verified_email": {
            "type": "boolean",
            "description": "Whether the issuer has proven mailbox ownership "
            "(e.g. the invite email was delivered there). Sets "
            "is_email_verified on a created account. Default true.",
        },
        "create_if_missing": {
            "type": "boolean",
            "description": "Create a user (auth_type=email, unusable password) "
            "on exchange when no account exists for the email. Default false.",
        },
        "language": {
            "type": ["string", "null"],
            "description": "Optional UI language hint for a created account, "
            "forwarded on the user.registered event for downstream consumers "
            "(e.g. profiles).",
        },
    },
    "required": ["email"],
    "additionalProperties": False,
}


PROVISION_USER_SCHEMA = {
    "type": "object",
    "properties": {
        "username": {
            "type": "string",
            "description": "Full namespaced login 'org_slug/local' — exactly "
            "one '/', both sides in the stock username alphabet.",
        },
        "password": {
            "type": ["string", "null"],
            "description": "Initial password chosen by the provisioning "
            "admin. Omitted/null: the server generates a crypto-strong "
            "password and returns it once as generated_password.",
        },
        "email": {
            "type": ["string", "null"],
            "description": "Normally null — org-provisioned accounts have no "
            "email anchor (spec C1). A non-null value is stored UNVERIFIED and "
            "does not lead to this account: the person who proves that mailbox "
            "gets an account of their own, and this one loses the address. An "
            "address already in use here is not stored; the call succeeds and "
            "the answer does not say so.",
        },
        "display_name": {
            "type": ["string", "null"],
            "description": "Display-name hint: mirrored into first_name and "
            "forwarded on the user.registered event for downstream consumers "
            "(e.g. profiles).",
        },
        "first_login_policies": {
            "type": "array",
            "items": {"type": "string", "enum": ["password_change", "mfa_enroll"]},
            "uniqueItems": True,
            "description": "Which first-login steps the org demands before "
            "this account gets a session. INDEPENDENT, not alternatives "
            "(#90): password_change raises password_change_required, "
            "mfa_enroll raises mfa_enrollment_required, and both together "
            "are a legal and common ask. [] means no first-login step.",
        },
        "first_login_policy": {
            "type": "string",
            "enum": ["password_change", "mfa_enroll"],
            "description": "DEPRECATED (#90) — the single-policy spelling, "
            "kept so callers pinned to stapel-workspaces < 0.13 keep "
            "working. Read only when first_login_policies is absent, and "
            "then as a one-element set. Use first_login_policies.",
        },
    },
    "required": ["username"],
    "additionalProperties": False,
}


APPLY_FIRST_LOGIN_POLICIES_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": "Primary key of the account to raise the policies on.",
        },
        "policies": {
            "type": "array",
            "items": {"type": "string", "enum": ["password_change", "mfa_enroll"]},
            "uniqueItems": True,
            "description": "First-login steps to demand. ADDITIVE — a "
            "policy already outstanding stays outstanding, and a policy "
            "NOT listed is never lowered.",
        },
    },
    "required": ["user_id", "policies"],
    "additionalProperties": False,
}


ADMIN_RESET_PASSWORD_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": "Primary key of the account whose password is reset.",
        },
        "password": {
            "type": ["string", "null"],
            "description": "New password chosen by the administrator. "
            "Omitted/null: the server generates a crypto-strong one and "
            "returns it ONCE as generated_password.",
        },
        "first_login_policies": {
            "type": "array",
            "items": {"type": "string", "enum": ["password_change", "mfa_enroll"]},
            "uniqueItems": True,
            "description": "First-login steps to raise after the reset. "
            "Defaults to ['password_change'] when omitted — a password "
            "somebody else chose must stop working at the first use. Pass "
            "[] to suppress that, deliberately.",
        },
        "actor_id": {
            "type": ["string", "null"],
            "description": "Who ordered the reset. Recorded on the audit row; "
            "the point of the whole call being here rather than a bare "
            "set_password by the caller.",
        },
        "reason": {
            "type": ["string", "null"],
            "description": "Free-text note for the audit row (e.g. the ticket "
            "the request came in on).",
        },
    },
    "required": ["user_id"],
    "additionalProperties": False,
}


MFA_STATUS_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": "Primary key of the user whose MFA status is resolved.",
        },
    },
    "required": ["user_id"],
    "additionalProperties": False,
}


USER_PROJECTION_SCHEMA = {
    "type": "object",
    "properties": {
        "user_id": {
            "type": "string",
            "description": "Primary key of the user whose projection is read.",
        },
    },
    "required": ["user_id"],
    "additionalProperties": False,
}


def _resolve_first_login_policies(payload: dict) -> list[str] | None:
    """The policy set a provisioning payload asks for, or ``None`` if invalid.

    Reads the plural key; falls back to the deprecated singular one as a
    one-element set. Neither key present is invalid rather than empty —
    "no first-login step" is a decision an org makes by sending
    ``"first_login_policies": []``, not something a mistyped key should
    arrive at by accident.
    """
    from stapel_auth.password.services import FirstLoginPolicyService

    if "first_login_policies" in payload:
        return FirstLoginPolicyService.normalize_policies(
            payload["first_login_policies"]
        )
    legacy = payload.get("first_login_policy")
    if legacy is None:
        return None
    return FirstLoginPolicyService.normalize_policies([legacy])


@function("auth.provision_user", schema=PROVISION_USER_SCHEMA)
def provision_user(payload: dict) -> dict:
    """Create an org-provisioned login/password user (org-program §C1).

    Payload: ``{"username", "password"?, "email"?, "display_name"?,
    "first_login_policies"}``. Success: ``{"user_id",
    "generated_password"?}`` — ``generated_password`` is present only when
    the caller omitted ``password`` and is returned exactly ONCE; it is
    never logged and never rides any event/outbox payload (privacy canon of
    login grants applies: credential material never reaches log lines).

    **The policies are a SET, and the members are independent (#90).** This
    function used to take one ``first_login_policy`` string, and the
    creation spelled it ``password_change_required=(policy ==
    "password_change"), mfa_enrollment_required=(policy == "mfa_enroll")``
    — so asking for either demand actively cleared the other. An org could
    not require a password rotation AND a second factor, although the user
    row has carried two independent booleans since Wave 0 and the login
    flow has always chained them (forced change → mfa enrol). The
    limitation lived entirely in this payload; the checkboxes in the invite
    modal were inert because of this line.

    ``first_login_policy`` (singular) is still read when
    ``first_login_policies`` is absent, as a one-element set, so a caller
    pinned to stapel-workspaces < 0.13 keeps working. Neither key present
    is a **failure**, not a silently empty set: omitting the policies by
    typo must not quietly provision an account with no first-login step at
    all. ``"first_login_policies": []`` is how a caller says "none" on
    purpose.

    Structured failures (canonical error keys, so the HTTP caller can pass
    them straight to a StapelErrorResponse) instead of raising:

    * ``{"error": "error.400.username_namespace_invalid"}`` — username is
      not a valid ``org_slug/local`` namespaced login;
    * ``{"error": "error.409.username_taken"}`` — the full username exists;
    * ``{"error": "error.400.bad_request"}`` — a caller-provided password
      fails the deployment's password canon (Django validators), or the
      policy set is missing/malformed. The server-generated password path
      cannot fail this way.

    The created account: ``auth_type="login"``, no email anchor by default
    (and none when the given address is already in use),
    every demanded first-login flag raised (a session on ANY of the 19
    issuance paths then returns the forced-change / mfa-enrol intermediate
    instead — ``sessions/guard.py``, 0.15.0), and a ``user.registered``
    emit for downstream consumers (profiles et al.) carrying the
    ``display_name`` hint.
    """
    import secrets

    from django.contrib.auth import get_user_model
    from django.contrib.auth.password_validation import validate_password
    from django.core.exceptions import ValidationError
    from django.db import IntegrityError

    from stapel_auth.errors import (
        ERR_400_USERNAME_NAMESPACE_INVALID,
        ERR_409_USERNAME_TAKEN,
    )
    from django.contrib.auth.hashers import make_password

    from stapel_auth.accounts import (
        contact_reserved,
        contact_transaction,
        create_account,
        users_by_contact,
    )
    from stapel_auth.password.services import FirstLoginPolicyService
    from stapel_auth.utils import parse_namespaced_login, validate_local_username

    policies = _resolve_first_login_policies(payload)
    if policies is None:
        from stapel_core.django.api.errors import ERR_400_BAD_REQUEST

        return {"error": ERR_400_BAD_REQUEST}

    username = payload["username"]
    try:
        org_slug, local = parse_namespaced_login(username)
    except ValueError:
        return {"error": ERR_400_USERNAME_NAMESPACE_INVALID}
    if org_slug is None or not validate_local_username(local) \
            or not validate_local_username(org_slug):
        # Provisioned logins are ALWAYS namespaced — a bare username would
        # let an org squat the global username space (spec C1).
        return {"error": ERR_400_USERNAME_NAMESPACE_INVALID}

    User = get_user_model()
    if User.objects.filter(username=username).exists():
        return {"error": ERR_409_USERNAME_TAKEN}

    password = payload.get("password") or None
    generated = None
    if password is None:
        # Crypto-strong server-side password (~128 bits). Returned once in
        # the result below and NEVER logged.
        generated = secrets.token_urlsafe(16)
        password = generated
    else:
        try:
            validate_password(password)
        except ValidationError:
            from stapel_core.django.api.errors import ERR_400_BAD_REQUEST

            return {"error": ERR_400_BAD_REQUEST}

    display_name = payload.get("display_name") or None
    email = payload.get("email") or None
    try:
        with contact_transaction(("email", email)):
            if email and (
                users_by_contact("email", email).exists() or contact_reserved("email", email)
            ):
                # Not an error: it would tell the caller that the address has
                # an account here.
                logger.info("provision_user: the e-mail is in use, the login is created without it")
                email = None
            user = create_account(
                display_name=display_name,
                username=username,
                email=email,
                auth_type="login",
                first_name=(display_name or "")[:150],
                # Every flag named, raised or not: listing only the True
                # ones would leave the rest at whatever the model default
                # happens to be, which is how "setting one clears the
                # other" survives a refactor unnoticed.
                **FirstLoginPolicyService.flag_kwargs(policies),
                password=make_password(password),
            )
    except IntegrityError:
        # Lost the race on the unique username — same structured failure.
        return {"error": ERR_409_USERNAME_TAKEN}

    result = {"user_id": str(user.pk)}
    if generated is not None:
        result["generated_password"] = generated
    return result


@function(
    "auth.apply_first_login_policies", schema=APPLY_FIRST_LOGIN_POLICIES_SCHEMA
)
def apply_first_login_policies(payload: dict) -> dict:
    """Raise first-login policies on an existing account (#90).

    Payload: ``{"user_id", "policies": [...]}``. Returns
    ``{"applied": [...]}`` — the policies this call actually raised, which
    is a subset of what was asked: one already outstanding is not raised
    twice, and ``mfa_enroll`` against an account that already carries a
    strong factor is a demand with nothing left to do.

    **Additive, never subtractive.** A policy not in the list is left
    exactly as it was. The flags are per-ACCOUNT while the callers are
    per-ORG (workspaces applies its ``provisioned_user_policies`` when an
    invitation is accepted), so a subtractive contract would let one tenant
    lower another tenant's bar — or lower a bar the user's own security
    settings put up. Only completing the step clears a flag.

    The other side of that coin is a real, deliberate limitation worth
    naming: the flags live on the user, not on the membership. An account
    that joins org A with ``mfa_enroll`` is blocked from EVERY login,
    including into org B, until it enrols. That is the honest reading of a
    per-account credential precondition, and it is why this seam is called
    only when an org has actually configured a policy.

    Unknown user → ``{"error": "error.404.not_found"}`` (the core generic
    key): this function is only ever called by a service that already
    resolved the account, so an unknown id is a wiring bug and must be
    loud, not a silent no-op that leaves the caller believing the policy
    landed. Deliberately NOT the "absence means defaults" contract of
    ``auth.verification.policy`` / ``auth.mfa_status``, which answer
    questions; this one makes a change and must say whether it happened.
    """
    from django.contrib.auth import get_user_model
    from django.core.exceptions import ValidationError
    from stapel_core.django.api.errors import ERR_404_NOT_FOUND

    from stapel_auth.password.services import FirstLoginPolicyService

    policies = FirstLoginPolicyService.normalize_policies(payload["policies"])
    if policies is None:
        from stapel_core.django.api.errors import ERR_400_BAD_REQUEST

        return {"error": ERR_400_BAD_REQUEST}

    User = get_user_model()
    try:
        user = User.objects.filter(pk=payload["user_id"]).first()
    except (ValidationError, ValueError):
        user = None
    if user is None:
        return {"error": ERR_404_NOT_FOUND}

    return {"applied": FirstLoginPolicyService.apply(user, policies)}


@function("auth.admin_reset_password", schema=ADMIN_RESET_PASSWORD_SCHEMA)
def admin_reset_password(payload: dict) -> dict:
    """Reset an account's password on an administrator's order (#110).

    Payload: ``{"user_id", "password"?, "first_login_policies"?,
    "actor_id"?, "reason"?}``. Success:
    ``{"generated_password"?, "sessions_revoked": int,
    "first_login_policies_applied": [...]}``.

    This is a *credential* operation, and everything that makes it safe
    lives here rather than in the caller, because a caller that merely
    called ``user.set_password()`` would get none of it:

    * **the old sessions die.** A password reset that leaves live sessions
      standing does not recover an account — the attacker's session
      outlives the recovery. ``SessionService.revoke_all`` blacklists the
      JTIs and emits ``user.session_revoked`` per session.
    * **the new password is temporary by construction.** ``password_change``
      is always demanded: a password somebody other than the account owner
      chose must stop working at its first use. An org may add
      ``mfa_enroll`` (independent since #90); a payload that leaves
      ``password_change`` out gets it anyway.
    * **the actor is on the audit row.** ``AuthAuditLog`` gets a
      ``password_reset`` entry carrying ``actor_id`` and ``via:
      admin_reset``. "Who reset this password" must be answerable from
      auth's own journal, not only from the calling service's events.

    Refusals (structured, never raised):

    * ``{"error": "error.404.not_found"}`` — no such account. The CALLER
      is responsible for not turning that into an existence oracle; the
      workspaces endpoint answers an identical 404 for every target it
      will not act on.
    * ``{"error": "error.403.privileged_account"}`` — the target is staff
      or a superuser. An organization administrator resetting a
      deployment-wide account would cross the tenancy boundary upward: org
      admin is a role inside one workspace, staff is a role over the whole
      deployment, and the first must never be a route to the second. The
      deployment operator does this through the admin suite.
    * ``{"error": "error.400.bad_request"}`` — an administrator-chosen
      password fails the deployment's password canon, or the policy set is
      malformed. The generated-password path cannot fail this way.

    The generated password is returned exactly ONCE, is never logged, and
    never rides an event payload — the login-grant privacy canon.
    """
    import secrets

    from django.contrib.auth import get_user_model
    from django.contrib.auth.password_validation import validate_password
    from django.core.exceptions import ValidationError
    from stapel_core.django.api.errors import ERR_400_BAD_REQUEST, ERR_404_NOT_FOUND

    from django.db import router, transaction

    from stapel_auth.accounts import is_erased, lock_row, save_account
    from stapel_auth.errors import ERR_403_PRIVILEGED_ACCOUNT
    from stapel_auth.models import AuthEventType
    from stapel_auth.password.services import FirstLoginPolicyService, PasswordService
    from stapel_auth.sessions.services import AuditService, SessionService

    policies = FirstLoginPolicyService.normalize_policies(
        payload.get(
            "first_login_policies",
            [FirstLoginPolicyService.REQUIRES_PASSWORD_CHANGE],
        )
    )
    if policies is None:
        return {"error": ERR_400_BAD_REQUEST}
    # A password somebody other than the owner chose stops working at its
    # first use — not negotiable by the caller. An org may ADD mfa_enroll; it
    # can no longer subtract the forced change.
    if FirstLoginPolicyService.REQUIRES_PASSWORD_CHANGE not in policies:
        policies = [FirstLoginPolicyService.REQUIRES_PASSWORD_CHANGE, *policies]

    User = get_user_model()
    try:
        user = User.objects.filter(pk=payload["user_id"]).first()
    except (ValidationError, ValueError):
        user = None
    if user is None:
        return {"error": ERR_404_NOT_FOUND}
    if getattr(user, "is_staff", False) or getattr(user, "is_superuser", False):
        return {"error": ERR_403_PRIVILEGED_ACCOUNT}

    password = payload.get("password") or None
    generated = None
    if password is None:
        # Crypto-strong server-side password (~128 bits), returned once.
        generated = secrets.token_urlsafe(16)
        password = generated
    else:
        try:
            validate_password(password, user=user)
        except ValidationError:
            return {"error": ERR_400_BAD_REQUEST}

    revoked = SessionService.get_active(user).count()
    with transaction.atomic(using=router.db_for_write(User)):
        # An operator may reset an inactive account, not what an erasure left.
        if not lock_row(user) or is_erased(user):
            return {"error": ERR_404_NOT_FOUND}
        if user.is_staff or user.is_superuser:
            return {"error": ERR_403_PRIVILEGED_ACCOUNT}
        user.set_password(password)
        save_account(user, "password")
        applied = FirstLoginPolicyService.apply(user, policies)
    PasswordService._revoke_all_sessions(user)
    AuditService.log(
        AuthEventType.PASSWORD_RESET,
        user=user,
        via="admin_reset",
        actor_id=str(payload.get("actor_id") or "") or None,
        reason=payload.get("reason") or None,
        first_login_policies=applied,
        sessions_revoked=revoked,
    )
    result = {
        "sessions_revoked": revoked,
        "first_login_policies_applied": applied,
    }
    if generated is not None:
        result["generated_password"] = generated
    return result


@function("auth.mfa_status", schema=MFA_STATUS_SCHEMA)
def mfa_status(payload: dict) -> dict:
    """Per-user MFA status (org-program §C2/C3).

    Payload: ``{"user_id": "<pk>"}``. Returns ``{"has_strong_mfa": bool,
    "factors": [{"id", "strength"}, ...]}`` — the registered verification
    factors the user can actually complete, annotated with the strength
    canon (totp/passkey/otp_phone strong; a bare email code is weak and
    never counts as 2FA). Unknown users get ``{False, []}`` — same
    "absence means defaults" contract as ``auth.verification.policy``.

    Consumed by workspaces' require_mfa enforcement (sync sweep when the
    policy flips on) alongside the ``user.mfa_enabled|disabled`` events.
    """
    from django.contrib.auth import get_user_model
    from django.core.exceptions import ValidationError

    from stapel_core.verification import factor_registry, strong_factors

    User = get_user_model()
    try:
        user = User.objects.filter(pk=payload["user_id"]).first()
    except (ValidationError, ValueError):
        user = None
    if user is None:
        return {"has_strong_mfa": False, "factors": []}

    factors = [
        entry for entry in factor_registry.describe()
        if factor_registry.get(entry["id"]).available_for(user)
    ]
    return {
        "has_strong_mfa": bool(strong_factors(user)),
        "factors": factors,
    }


@function("auth.issue_login_grant", schema=ISSUE_LOGIN_GRANT_SCHEMA)
def issue_login_grant(payload: dict) -> dict:
    """Mint a single-use login grant token (workspaces-org-program §B3).

    Payload: ``{"email", "verified_email"?, "create_if_missing"?,
    "language"?}``. Returns ``{"grant_token": "<token>"}`` — a cache-stored,
    15-minute, single-use token the holder exchanges for a JWT session at
    ``POST /grant/exchange/`` (mounted only when ``AUTH_LOGIN_GRANT`` is on).

    The user is resolved/created on EXCHANGE, not here — see
    ``stapel_auth.login_grant.services.LoginGrantService.exchange``.

    Canonical caller: the workspaces invitation claim endpoint
    (``POST invitations/<token>/claim``) for not-yet-registered emails.

    Privacy: the returned token is a credential — callers must never log it,
    and especially never together with the email.
    """
    from .login_grant.services import LoginGrantService

    token = LoginGrantService.issue(
        email=payload["email"],
        verified_email=payload.get("verified_email", True),
        create_if_missing=payload.get("create_if_missing", False),
        language=payload.get("language"),
    )
    return {"grant_token": token}


@function("auth.verification.policy", schema=VERIFICATION_POLICY_SCHEMA)
def verification_policy(payload: dict) -> dict:
    """Per-user step-up verification policy.

    Payload: ``{"user_id": "<pk>"}``. Returns
    ``{"disabled_scopes": [...], "enabled_scopes": [...]}`` — the scopes the
    user explicitly turned off (``default_on`` endpoints) or on (``opt_in``
    endpoints). Unknown users simply have empty lists: absence of
    preferences means framework defaults apply.

    Consumed by ``stapel_core.verification.policy.get_user_policy`` (cached
    core-side for ``POLICY_CACHE_TTL`` seconds).
    """
    from .models import VerificationPreference

    disabled: list[str] = []
    enabled: list[str] = []
    rows = VerificationPreference.objects.filter(
        user_id=payload["user_id"]
    ).values_list("scope", "enabled")
    for scope, is_enabled in rows:
        (enabled if is_enabled else disabled).append(scope)
    return {"disabled_scopes": sorted(disabled), "enabled_scopes": sorted(enabled)}


@function("auth.resolve_merged_user", schema=RESOLVE_MERGED_USER_SCHEMA)
def resolve_merged_user(payload: dict) -> dict:
    """Where did this user id go? — the reconciliation read of the merge ledger.

    Payload: ``{"user_id": "<id a consumer still holds>"}``. Returns
    ``{"user_id": <the id that signs in today>, "merged": <bool>,
    "merged_at": <ISO or null>, "source": <str or null>}``.

    ``user.merged`` is the instruction and this is the record. A consumer
    that was deployed after the merge, or whose handler was broken while the
    event aged out of the stream, has no other way to learn that a row it
    owns points at an account that no longer exists — the guest row was
    deleted in the merge's own transaction, so the mapping lives here and
    nowhere else in this service.

    Follows the whole chain, not one hop: a guest merged into an account that
    was itself later merged returns the END of that chain. One hop would hand
    the caller another dead id and expect it to know to ask again.

    An id that was never merged comes back unchanged with ``merged: false``,
    so a reconciliation job can call this on every id it holds rather than
    only on ones it already suspects.
    """
    from .models import UserMerge

    user_id = payload["user_id"]
    resolved = UserMerge.resolve(user_id)
    if str(resolved) == str(user_id):
        return {
            "user_id": str(user_id),
            "merged": False,
            "merged_at": None,
            "source": None,
        }
    # The last hop is the one that explains the current owner.
    last = (
        UserMerge.objects.filter(survivor_id=resolved)
        .order_by("-merged_at")
        .first()
    )
    return {
        "user_id": str(resolved),
        "merged": True,
        "merged_at": last.merged_at.isoformat() if last else None,
        "source": last.source if last else None,
    }


@function("auth.signup_attribution", schema=SIGNUP_ATTRIBUTION_SCHEMA)
def signup_attribution(payload: dict) -> dict | None:
    """The ad click an account was born from — or ``None``.

    Payload: ``{"user_id"}``. Answer: ``{"user_id", "click_id",
    "click_id_type", "captured_at", "utm": {...}, "landing_ref",
    "created_at", "updated_at"}`` or ``None``. ``click_id``/``click_id_type`` are both
    blank on a record whose landing carried only campaign tags — there is
    nothing to upload offline for it, and ``utm`` is the whole answer.

    This is the read side of ``stapel_auth.attribution``. It is a Function
    rather than an endpoint because the caller is a *service*, not a
    browser: whatever knows that an account became a paying one — billing,
    a subscription service, a nightly job — needs the click identifier to
    report that conversion offline, weeks after the browser that produced
    it is gone. Exposing the same over HTTP would hand the identifier to
    the front end, which has no use for it and every reason not to hold it.

    ``None`` is the ordinary answer, not an error: most accounts have no
    attribution, either because they arrived without an ad click or because
    the deployment never enabled the field. Callers must treat "no row" as
    "nothing to upload", never as "look it up somewhere else".

    An unparseable ``user_id`` answers ``None`` for the same reason a
    missing one does — there is no row, and a raised exception would make
    an unknown id look like an outage.
    """
    from django.core.exceptions import ValidationError

    from .attribution import attribution_as_dict
    from .models import SignupAttribution

    try:
        row = SignupAttribution.objects.filter(user_id=payload["user_id"]).first()
    except (ValidationError, ValueError):
        return None
    return attribution_as_dict(row)


@function("auth.user_projection", schema=USER_PROJECTION_SCHEMA)
def user_projection(payload: dict) -> dict:
    """Answer a user's projection by id — the pull half of the projection pair.

    Payload: ``{"user_id"}``. Returns ``{"found": bool, "user"?: {...}}`` —
    when ``found`` is true, ``user`` is exactly
    ``stapel_auth.user_projection.projection_payload(user)``, i.e.
    ``serialize_user_to_jwt_data(user)`` verbatim: the same claim payload
    ``user.created``/``user.updated`` carry, applied on the consuming side
    through ``stapel_core.django.jwt.utils.get_or_create_user_from_jwt`` —
    the very function a token materialises a shadow row with.

    **Why this exists next to the push side.** ``user.created`` covers a
    consumer that is already subscribed when an account is born. A flow
    that *names* a second user a service has never met — an assignee, a
    participant, a recipient — has no event to wait for: the account may
    predate the consumer, or the consumer's handler may have been down
    while the fact aged out of the stream. This Function is the on-demand
    read such a first-contact path uses to mirror the row synchronously,
    through the same materialiser the event and the token already share
    (filed by stapel-video, MODULE.md §4e).

    ``found: false`` names both an id nobody ever issued and one that named
    somebody once but no longer does — ``erase_subject`` deletes the row on
    GDPR erasure, so an erased account and an unheard-of one are, correctly,
    indistinguishable from here: there is nothing left to project either
    way. A **deactivated** account is not erased — administrative
    deactivation (``is_active=False``) is reversible and leaves the row in
    place — so it comes back ``found: true`` with ``is_active: false`` in
    the payload, exactly as a token's own claim would carry it. This
    function never applies that flag itself; it reports it and leaves the
    admission decision to the caller's own gate, the same division of
    labour ``get_or_create_user_from_jwt`` already holds for a token's
    ``is_active`` claim.

    Never raises on a malformed id — unparseable is just another way of
    naming nobody, so it answers ``{"found": False}`` rather than turning an
    ordinary "no such user" lookup into a 500 for the caller.
    """
    from django.contrib.auth import get_user_model
    from django.core.exceptions import ValidationError

    from .user_projection import projection_payload

    User = get_user_model()
    try:
        user = User.objects.filter(pk=payload["user_id"]).first()
    except (ValidationError, ValueError):
        user = None
    if user is None:
        return {"found": False}
    return {"found": True, "user": projection_payload(user)}


@function("auth.contacts_page", schema=CONTACTS_PAGE_SCHEMA)
def contacts_page(payload: dict) -> dict:
    """One keyset page of "where can this person be written to".

    Payload: ``{"after"?, "limit"?, "since"?, "addressable_only"?}``.
    Returns ``{"contacts": [{"user_id", "email", "phone", "email_verified",
    "phone_verified", "language"}, ...], "next": <cursor or null>}``.

    **Why a pull exists next to the push.**
    ``user.contact.changed`` (:mod:`stapel_auth.contact_projection`) is the
    stream, and it is enough right up to the moment it is not: a consumer
    deployed after the accounts were created, a handler that was down while
    the facts aged out of the topic, a bulk ``QuerySet.update()`` the model
    observer cannot see, or — the case that produced this function — a fleet
    where the events were never emitted at all, so a contact mirror holding
    41 rows sat next to an auth database holding 192 verified addresses and
    transactional mail was journalled "skipped: no email address" for
    months. A projection that can only be fed forward has no repair; this is
    the repair, and ``manage.py notifications_reconcile_contacts`` is its
    caller.

    **Keyset, not offset.** Paging by ``id > after`` over a table that is
    being written to while the page walk runs cannot skip or duplicate a row
    the way ``OFFSET`` does, and it costs one index seek per page rather
    than a growing scan. ``next`` is the last id of the page, or null when
    the page was the last one; a caller feeds it straight back as ``after``.

    **Service-only by construction.** A comm Function is name-addressed on
    the fleet's internal transport — there is no URL, no session and no
    browser that can reach it — which is the same reason
    ``auth.signup_attribution`` is one. This page is a bulk read of personal
    contact data and must never be given an HTTP surface: the answer is a
    list of addresses, and the only legitimate caller is the service that
    already has to know them in order to write to people.

    ``language`` is always null today and is in the shape on purpose: auth
    stores no language field (``user.registered`` carries a registration
    *hint* it does not keep). A recipient's language is asked of profiles by
    name; the key is here so a host whose ``AUTH_USER_MODEL`` does define
    one has somewhere to put it, and so a consumer does not have to change
    shape if that day comes.

    ``addressable_only`` defaults to true: an account with neither address —
    every anonymous guest — is not a contact, and a mirror row for one is
    indistinguishable from a real address nobody has heard about yet.
    """
    from django.contrib.auth import get_user_model
    from django.core.exceptions import ValidationError
    from django.db.models import Q

    User = get_user_model()
    limit = int(payload.get("limit") or 200)
    limit = max(1, min(limit, 1000))

    qs = User._default_manager.all().order_by("pk")

    after = payload.get("after")
    if after:
        try:
            qs = qs.filter(pk__gt=after)
        except (ValidationError, ValueError):
            # An unparseable cursor names no row; an empty page is the
            # honest answer and stops the walk, where a raise would make a
            # typo look like auth being down.
            return {"contacts": [], "next": None}

    since = payload.get("since")
    concrete = {f.attname for f in User._meta.concrete_fields}
    if since and "updated_at" in concrete:
        from django.utils.dateparse import parse_datetime

        moment = parse_datetime(since)
        if moment is not None:
            qs = qs.filter(updated_at__gte=moment)

    if payload.get("addressable_only", True):
        has_address = Q(email__isnull=False) & ~Q(email="")
        if "phone" in concrete:
            has_address |= Q(phone__isnull=False) & ~Q(phone="")
        qs = qs.filter(has_address)

    rows = list(qs[: limit + 1])
    has_more = len(rows) > limit
    rows = rows[:limit]

    contacts = [
        {
            "user_id": str(user.pk),
            "email": (getattr(user, "email", "") or ""),
            "phone": (getattr(user, "phone", "") or ""),
            "email_verified": bool(getattr(user, "is_email_verified", False)),
            "phone_verified": bool(getattr(user, "is_phone_verified", False)),
            "language": (getattr(user, "language", None) or None),
        }
        for user in rows
    ]
    return {
        "contacts": contacts,
        "next": str(rows[-1].pk) if (has_more and rows) else None,
    }
