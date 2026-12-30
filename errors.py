"""Custom error keys for the auth service."""

from stapel_core.django.api.errors import (
    RETRY_PARAM_TYPES,
    ErrorKeysView,
    format_duration,
    register_service_errors,
)

ERR_401_INVALID_CREDENTIALS = 'error.401.invalid_credentials'
ERR_401_ACCOUNT_DISABLED = 'error.401.account_disabled'
ERR_422_BLOCKED = 'error.422.blocked'
ERR_400_CODE_EXPIRED = 'error.400.code_expired'
ERR_503_VERIFICATION_UNAVAILABLE = 'error.503.verification_unavailable'
ERR_400_INVALID_CODE = 'error.400.invalid_code'
ERR_400_INVALID_CODE_ATTEMPTS = 'error.400.invalid_code_attempts'
ERR_500_SEND_FAILED = 'error.500.send_failed'
ERR_409_EMAIL_TAKEN = 'error.409.email_taken'
ERR_409_EMAIL_RESERVED = 'error.409.email_reserved'
ERR_409_PHONE_TAKEN = 'error.409.phone_taken'
ERR_409_PHONE_RESERVED = 'error.409.phone_reserved'
ERR_409_USERNAME_TAKEN = 'error.409.username_taken'
ERR_400_TOKEN_REQUIRED = 'error.400.token_required'
ERR_401_TOKEN_REVOKED = 'error.401.token_revoked'
ERR_401_TOKEN_INVALID = 'error.401.token_invalid'
ERR_400_OAUTH_FAILED = 'error.400.oauth_failed'
ERR_400_OAUTH_FIELDS_REQUIRED = 'error.400.oauth_fields_required'
ERR_400_CREDENTIALS_REQUIRED = 'error.400.credentials_required'
ERR_401_REFRESH_INVALID = 'error.401.refresh_invalid'
ERR_401_REFRESH_NOT_PROVIDED = 'error.401.refresh_not_provided'
ERR_401_REFRESH_REVOKED = 'error.401.refresh_revoked'
ERR_401_USER_NOT_FOUND = 'error.401.user_not_found'
# POST logout/: a store failed, the session may not be over (sessions/logout.py)
ERR_503_LOGOUT_INCOMPLETE = 'error.503.logout_incomplete'
ERR_400_NOT_AVAILABLE = 'error.400.not_available'
ERR_400_NO_CURRENT_VALUE = 'error.400.no_current_value'
ERR_400_INVALID_CHANGE_TOKEN = 'error.400.invalid_change_token'
ERR_404_CHANGE_NOT_FOUND = 'error.404.change_not_found'
ERR_400_NEW_VALUE_PROOF_REQUIRED = 'error.400.new_value_proof_required'
ERR_403_DELAYED_CHANGE_DISABLED = 'error.403.delayed_change_disabled'
ERR_400_PHONE_REQUIRED = 'error.400.phone_required'
ERR_400_EMAIL_REQUIRED = 'error.400.email_required'
ERR_400_INVALID_PHONE_FORMAT = 'error.400.invalid_phone_format'
ERR_400_INVALID_PHONE = 'error.400.invalid_phone'
ERR_400_PHONE_TOO_LONG = 'error.400.phone_too_long'
ERR_400_PASSWORDS_DONT_MATCH = 'error.400.passwords_dont_match'
ERR_400_EMAIL_OR_PHONE_REQUIRED = 'error.400.email_or_phone_required'
ERR_400_EMAIL_OR_PHONE_NOT_BOTH = 'error.400.email_or_phone_not_both'
# A device_id short enough to guess (POST /anonymous/ dedup)
ERR_400_DEVICE_ID_WEAK = 'error.400.device_id_weak'
# Password
ERR_400_WRONG_PASSWORD = 'error.400.wrong_password'
ERR_400_PASSWORD_ALREADY_SET = 'error.400.password_already_set'
ERR_400_NO_PASSWORD = 'error.400.no_password'
ERR_400_NO_VERIFIED_CONTACT = 'error.400.no_verified_contact'
ERR_400_INVALID_METHOD = 'error.400.invalid_method'
ERR_404_USER_FOR_RESET = 'error.404.user_for_reset'
ERR_403_MOCK_OTP_ADMIN = 'error.403.mock_otp_admin'
# QR auth
ERR_404_QR_NOT_FOUND = 'error.404.qr_not_found'
ERR_400_QR_EXPIRED = 'error.400.qr_expired'
ERR_400_QR_FULFILLED = 'error.400.qr_fulfilled'
ERR_400_QR_TYPE_REQUIRED = 'error.400.qr_type_required'
ERR_401_QR_AUTH_REQUIRED = 'error.401.qr_auth_required'
ERR_401_SIGN_IN_REQUIRED = 'error.401.sign_in_required'
ERR_409_ALREADY_SIGNED_IN = 'error.409.already_signed_in'
ERR_409_QR_ACCOUNT_CONFLICT = 'error.409.qr_account_conflict'
ERR_403_QR_DEVICE_MISMATCH = 'error.403.qr_device_mismatch'
ERR_403_QR_UNAUTH_SCAN = 'error.403.qr_unauth_scan'
# Sessions
ERR_404_NOT_FOUND = 'error.404.not_found'
# TOTP
ERR_400_CODE_REQUIRED = 'error.400.code_required'
ERR_400_TOTP_NOT_PENDING = 'error.400.totp_not_pending'
ERR_400_TOTP_PROOF_REQUIRED = 'error.400.totp_proof_required'
ERR_400_TOTP_NOT_ENABLED = 'error.400.totp_not_enabled'
# Lockout
ERR_423_ACCOUNT_LOCKED = 'error.423.account_locked'
# Magic links
ERR_400_INVALID_REDIRECT_URL = 'error.400.invalid_redirect_url'
ERR_400_MAGIC_LINK_INVALID = 'error.400.magic_link_invalid'
ERR_429_MAGIC_LINK_RATE = 'error.429.magic_link_rate'
# Login grant (workspaces-org-program §B3)
ERR_400_GRANT_INVALID = 'error.400.grant_invalid'
# The grant was valid and the ADDRESS already has an account this deployment
# will not hand over to a grant (AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS='refuse').
ERR_403_GRANT_EXISTING_ACCOUNT = 'error.403.grant_existing_account'
# Passkeys
ERR_400_PASSKEY_INVALID = 'error.400.passkey_invalid'
ERR_400_PASSKEY_CHALLENGE_EXPIRED = 'error.400.passkey_challenge_expired'
ERR_409_PASSKEY_ALREADY_REGISTERED = 'error.409.passkey_already_registered'
ERR_400_LAST_AUTH_METHOD = 'error.400.last_auth_method'
ERR_404_PASSKEY_NOT_FOUND = 'error.404.passkey_not_found'
# OAuth account links (security-profile inventory)
ERR_409_OAUTH_ALREADY_LINKED = 'error.409.oauth_already_linked'
ERR_409_OAUTH_ACCOUNT_LINKED_ELSEWHERE = 'error.409.oauth_account_linked_elsewhere'
ERR_404_OAUTH_LINK_NOT_FOUND = 'error.404.oauth_link_not_found'
# SSO
ERR_404_SSO_ORG_NOT_FOUND = 'error.404.sso_org_not_found'
ERR_400_SSO_NOT_CONFIGURED = 'error.400.sso_not_configured'
ERR_400_SSO_INVALID_RESPONSE = 'error.400.sso_invalid_response'
ERR_403_SSO_REQUIRED = 'error.403.sso_required'
ERR_409_SSO_ORG_SLUG_TAKEN = 'error.409.sso_org_slug_taken'
# Captcha
ERR_400_CAPTCHA_INVALID  = 'error.400.captcha_invalid'
ERR_400_CAPTCHA_REQUIRED = 'error.400.captcha_required'
# Staff roles (admin-suite AS-2)
ERR_400_UNKNOWN_STAFF_ROLE = 'error.400.unknown_staff_role'
ERR_400_STAFF_ROLE_TARGET_NOT_STAFF = 'error.400.staff_role_target_not_staff'
# First-login policy / org provisioning (workspaces-org-program §C1-C2)
ERR_403_PASSWORD_CHANGE_REQUIRED = 'error.403.password_change_required'
ERR_403_MFA_ENROLLMENT_REQUIRED = 'error.403.mfa_enrollment_required'
ERR_400_USERNAME_NAMESPACE_INVALID = 'error.400.username_namespace_invalid'
ERR_400_FIRST_LOGIN_CHALLENGE_INVALID = 'error.400.first_login_challenge_invalid'
# Administrative password reset (#110)
ERR_403_PRIVILEGED_ACCOUNT = 'error.403.privileged_account'
# Closed registration (#86)
ERR_403_REGISTRATION_CLOSED = 'error.403.registration_closed'
# Authenticator rewrite without proof of the current authenticator (audit F4)
ERR_403_CHANGE_REQUIRES_CURRENT = 'error.403.change_requires_current'
# An attribution mapping is malformed. Raised by
# `attribution.parse_signup_attribution` for a direct caller; a request field
# drops the object with a warning instead, so no endpoint answers it.
ERR_400_ATTRIBUTION_INVALID = 'error.400.attribution_invalid'
# The opaque signup_context object breaks its bounds (signup_context.py).
ERR_400_SIGNUP_CONTEXT_INVALID = 'error.400.signup_context_invalid'
# Connected applications (oauth_server/api.py)
ERR_403_FIRST_PARTY_SESSION_REQUIRED = 'error.403.first_party_session_required'
# GET token/refresh/ with the cookie's token and no accepted origin, while
# STAPEL_JWT_COOKIE_CSRF is on (sessions/cookie_origin.py)
ERR_403_REFRESH_ORIGIN_UNPROVEN = 'error.403.refresh_origin_unproven'

AUTH_ERRORS = {
    ERR_401_INVALID_CREDENTIALS: 'Invalid credentials',
    ERR_401_ACCOUNT_DISABLED: 'User account is disabled',
    ERR_422_BLOCKED: 'Account temporarily blocked. Try again in {retry_after_display} ({retry_after} s, about {retry_after_minutes} min).',
    # Absence, not wrongness: nothing is waiting for this code — it aged out,
    # it was already spent, or the store restarted. The answer is an invitation
    # to start over, never an accusation that the user mistyped.
    ERR_400_CODE_EXPIRED: 'The wait for your code expired. Please sign in again.',
    ERR_503_VERIFICATION_UNAVAILABLE: 'We could not complete the check right now. Please try again in a moment.',
    ERR_400_INVALID_CODE: 'Invalid verification code',
    ERR_400_INVALID_CODE_ATTEMPTS: 'Invalid verification code. {attempts_remaining} attempts remaining.',
    ERR_500_SEND_FAILED: 'Failed to send verification code',
    ERR_409_EMAIL_TAKEN: 'This email is already registered to another account.',
    ERR_409_EMAIL_RESERVED: 'This email is reserved by another pending change request.',
    ERR_409_PHONE_TAKEN: 'This phone number is already registered to another account.',
    ERR_409_PHONE_RESERVED: 'This phone number is reserved by another pending change request.',
    ERR_409_USERNAME_TAKEN: 'This username is already taken.',
    ERR_400_TOKEN_REQUIRED: 'Token is required',
    ERR_401_TOKEN_REVOKED: 'Token has been revoked',
    ERR_401_TOKEN_INVALID: 'Invalid token',
    ERR_400_OAUTH_FAILED: 'Failed to authenticate with OAuth provider',
    ERR_400_OAUTH_FIELDS_REQUIRED: 'Provider and access_token are required',
    ERR_400_CREDENTIALS_REQUIRED: 'Username/email and password are required',
    ERR_401_REFRESH_INVALID: 'Invalid or expired refresh token',
    ERR_401_REFRESH_NOT_PROVIDED: 'Refresh token not provided',
    ERR_401_REFRESH_REVOKED: 'Token has been revoked',
    ERR_401_USER_NOT_FOUND: 'User not found',
    ERR_503_LOGOUT_INCOMPLETE: 'The sign-out is not confirmed yet. Please try again in a moment.',
    ERR_400_NOT_AVAILABLE: 'This value is already registered or reserved.',
    ERR_400_NO_CURRENT_VALUE: 'No current value on this account.',
    ERR_400_INVALID_CHANGE_TOKEN: 'Invalid or expired change token.',
    ERR_404_CHANGE_NOT_FOUND: 'Change request not found.',
    ERR_400_NEW_VALUE_PROOF_REQUIRED: 'Confirm the new phone number or email with the code we sent to it.',
    ERR_403_DELAYED_CHANGE_DISABLED: 'Changing a phone number or email without access to the current one is not available here.',
    ERR_400_PHONE_REQUIRED: 'Phone number is required.',
    ERR_400_EMAIL_REQUIRED: 'Email is required.',
    ERR_400_INVALID_PHONE_FORMAT: 'Invalid phone number format',
    ERR_400_INVALID_PHONE: 'Invalid phone number',
    ERR_400_PHONE_TOO_LONG: 'Phone number is too long',
    ERR_400_PASSWORDS_DONT_MATCH: "Password fields didn't match",
    ERR_400_EMAIL_OR_PHONE_REQUIRED: 'Either email or phone is required',
    ERR_400_EMAIL_OR_PHONE_NOT_BOTH: 'Provide either email or phone, not both',
    ERR_400_DEVICE_ID_WEAK: 'device_id must be an opaque random token of at least 16 characters (letters, digits and - . _ ~ : + / =) — send a UUID or a random hex/base64 value generated once per install, never a readable name.',
    # Password
    ERR_400_WRONG_PASSWORD: 'Wrong password.',
    ERR_400_PASSWORD_ALREADY_SET: 'Password is already set. Use the change password flow.',
    ERR_400_NO_PASSWORD: 'No password is set. Use set password first.',
    ERR_400_NO_VERIFIED_CONTACT: 'No verified email or phone on this account.',
    ERR_400_INVALID_METHOD: 'Invalid or unavailable method for this account.',
    ERR_404_USER_FOR_RESET: 'No account found with this email or phone.',
    ERR_403_MOCK_OTP_ADMIN: 'OTP-based auth is disabled for admin accounts in mock mode.',
    # QR auth
    ERR_404_QR_NOT_FOUND: 'QR code not found or expired.',
    ERR_400_QR_EXPIRED: 'QR code has expired.',
    ERR_400_QR_FULFILLED: 'QR code has already been used.',
    ERR_400_QR_TYPE_REQUIRED: 'QR type is required (session_share or login_request).',
    ERR_401_QR_AUTH_REQUIRED: 'Authentication required to generate a session_share QR code.',
    ERR_401_SIGN_IN_REQUIRED: 'Sign in to continue.',
    ERR_409_ALREADY_SIGNED_IN: 'You are already signed in. Sign out to use another account.',
    ERR_409_QR_ACCOUNT_CONFLICT: 'A different account is already signed in on this device.',
    ERR_403_QR_DEVICE_MISMATCH: 'This QR code belongs to another device.',
    ERR_403_QR_UNAUTH_SCAN: 'This QR code cannot be scanned by an unauthenticated device.',
    # TOTP
    ERR_400_CODE_REQUIRED: 'A verification code is required.',
    ERR_400_TOTP_NOT_PENDING: 'No pending TOTP setup. Call /totp/setup/ first.',
    ERR_400_TOTP_PROOF_REQUIRED: (
        'A TOTP already exists on this account. Provide the current code or a '
        'backup code to replace it, or use the delayed change flow if you lost '
        'your authenticator.'
    ),
    ERR_400_TOTP_NOT_ENABLED: 'TOTP is not enabled on this account.',
    # Lockout
    ERR_423_ACCOUNT_LOCKED: 'Account temporarily locked due to too many failed attempts. Try again in {retry_after_display} ({retry_after} s, about {retry_after_minutes} min).',
    ERR_400_INVALID_REDIRECT_URL: 'redirect_url must be a relative path starting with /  — absolute URLs are not allowed.',
    # Magic links
    ERR_400_MAGIC_LINK_INVALID: 'Magic link is invalid or has expired.',
    ERR_429_MAGIC_LINK_RATE: 'Too many magic link requests. Please try again later.',
    # Login grant
    ERR_400_GRANT_INVALID: 'Login grant is invalid, already used, or has expired.',
    ERR_403_GRANT_EXISTING_ACCOUNT: 'This address already has an account. Sign in with it instead of using this link.',
    # Passkeys
    ERR_400_PASSKEY_INVALID: 'Passkey verification failed.',
    ERR_400_PASSKEY_CHALLENGE_EXPIRED: 'Passkey challenge has expired. Please try again.',
    ERR_409_PASSKEY_ALREADY_REGISTERED: 'This passkey is already registered.',
    ERR_400_LAST_AUTH_METHOD: 'Cannot remove the last authentication method.',
    ERR_404_PASSKEY_NOT_FOUND: 'Passkey not found.',
    # OAuth account links
    ERR_409_OAUTH_ALREADY_LINKED: 'This provider is already linked to your account.',
    ERR_409_OAUTH_ACCOUNT_LINKED_ELSEWHERE: 'This provider account is already linked to a different user.',
    ERR_404_OAUTH_LINK_NOT_FOUND: 'No linked account found for this provider.',
    # SSO
    ERR_404_SSO_ORG_NOT_FOUND: 'Organization not found.',
    ERR_400_SSO_NOT_CONFIGURED: 'SSO is not configured for this organization.',
    ERR_400_SSO_INVALID_RESPONSE: 'Invalid SSO response from identity provider.',
    ERR_403_SSO_REQUIRED: 'This account must sign in via SSO. Use your organization SSO link.',
    ERR_409_SSO_ORG_SLUG_TAKEN: 'An organization with this slug already exists.',
    # Captcha
    ERR_400_CAPTCHA_INVALID:  'Captcha verification failed. Please try again.',
    ERR_400_CAPTCHA_REQUIRED: 'Captcha token is required.',
    # Staff roles
    ERR_400_UNKNOWN_STAFF_ROLE: 'Unknown staff role. Define it in the STAPEL_ACCESS["ROLES"] deploy config first.',
    ERR_400_STAFF_ROLE_TARGET_NOT_STAFF: 'Staff roles can only be assigned to staff accounts. Make the user staff first.',
    # First-login policy / org provisioning
    ERR_403_PASSWORD_CHANGE_REQUIRED: 'A password change is required before this account can sign in. Complete the forced password change first.',
    ERR_403_MFA_ENROLLMENT_REQUIRED: 'Two-factor enrollment is required before this account can be used. Set up an authenticator app or a passkey first.',
    ERR_400_USERNAME_NAMESPACE_INVALID: "Invalid namespaced login. Use 'org_slug/username' with exactly one '/' and valid characters on both sides.",
    ERR_400_FIRST_LOGIN_CHALLENGE_INVALID: 'First-login challenge is invalid or has expired. Sign in again to restart.',
    # Administrative password reset
    ERR_403_PRIVILEGED_ACCOUNT: 'This account holds deployment-wide privileges. Its password cannot be reset from an organization surface.',
    # Closed registration
    ERR_403_REGISTRATION_CLOSED: 'New accounts are not open for sign-up here. Ask an administrator to create one for you.',
    # Authenticator rewrite without proof of the current authenticator
    ERR_403_CHANGE_REQUIRES_CURRENT: 'Changing a verified email or phone needs a code sent to the current one. Start the change flow instead.',
    ERR_400_ATTRIBUTION_INVALID: 'The attribution object is malformed. Expected {captured_at} plus either a click_id with its click_id_type (gclid|gbraid|wbraid|yclid|fbclid|ttclid) or a utm object naming a source.',
    ERR_400_SIGNUP_CONTEXT_INVALID: 'The signup_context object is malformed. Expected at most 16 keys of letters, digits and _ . : -, each with a short text, number, true/false or null value, at most 2048 bytes in all.',
    ERR_403_FIRST_PARTY_SESSION_REQUIRED: 'Connected applications can be managed only from your own signed-in session, not by a connected application.',
    ERR_403_REFRESH_ORIGIN_UNPROVEN: 'The session could not be renewed from this page. Sign in to continue.',
}

# Machine-readable recovery hints (remediation) — the canonical "what to do"
# for each key, emitted into the errors.json codegen artifact and consumed by the
# frontend/LLM (frontend-core-architecture §2.5). Vocabulary: retry |
# wait_and_retry | reauthenticate | verify | fix_input | contact_support | bug.
# Declared here (backend = canon) rather than left to the status+name heuristic —
# several keys need intent the heuristic gets wrong (oauth/captcha/passkey
# ceremonies are retryable, not fix_input; a disabled account or unconfigured SSO
# needs support, not a re-login).
AUTH_REMEDIATION = {
    # Credentials / login
    ERR_401_INVALID_CREDENTIALS: 'reauthenticate',
    ERR_401_ACCOUNT_DISABLED: 'contact_support',
    ERR_422_BLOCKED: 'wait_and_retry',
    ERR_423_ACCOUNT_LOCKED: 'wait_and_retry',
    ERR_400_CREDENTIALS_REQUIRED: 'fix_input',
    ERR_400_WRONG_PASSWORD: 'fix_input',
    # OTP / verification codes
    ERR_400_CODE_EXPIRED: 'retry',
    # An outage is a wait, never a verdict on the code the user typed.
    ERR_503_VERIFICATION_UNAVAILABLE: 'wait_and_retry',
    ERR_400_INVALID_CODE: 'fix_input',
    ERR_400_INVALID_CODE_ATTEMPTS: 'fix_input',
    ERR_400_CODE_REQUIRED: 'fix_input',
    ERR_500_SEND_FAILED: 'retry',
    # OAuth
    ERR_400_OAUTH_FAILED: 'retry',
    ERR_400_OAUTH_FIELDS_REQUIRED: 'fix_input',
    # Tokens / refresh — session is gone, re-login
    ERR_400_TOKEN_REQUIRED: 'fix_input',
    ERR_401_TOKEN_REVOKED: 'reauthenticate',
    ERR_401_TOKEN_INVALID: 'reauthenticate',
    ERR_401_REFRESH_INVALID: 'reauthenticate',
    ERR_401_REFRESH_NOT_PROVIDED: 'reauthenticate',
    ERR_401_REFRESH_REVOKED: 'reauthenticate',
    ERR_401_USER_NOT_FOUND: 'reauthenticate',
    ERR_503_LOGOUT_INCOMPLETE: 'retry',
    # Contact/username conflicts — pick a different value
    ERR_409_EMAIL_TAKEN: 'fix_input',
    ERR_409_EMAIL_RESERVED: 'fix_input',
    ERR_409_PHONE_TAKEN: 'fix_input',
    ERR_409_PHONE_RESERVED: 'fix_input',
    ERR_409_USERNAME_TAKEN: 'fix_input',
    # Contact change flow
    ERR_400_NOT_AVAILABLE: 'fix_input',
    ERR_400_NO_CURRENT_VALUE: 'fix_input',
    ERR_400_INVALID_CHANGE_TOKEN: 'retry',
    ERR_404_CHANGE_NOT_FOUND: 'retry',
    ERR_400_PHONE_REQUIRED: 'fix_input',
    ERR_400_EMAIL_REQUIRED: 'fix_input',
    ERR_400_INVALID_PHONE_FORMAT: 'fix_input',
    ERR_400_INVALID_PHONE: 'fix_input',
    ERR_400_PHONE_TOO_LONG: 'fix_input',
    ERR_400_PASSWORDS_DONT_MATCH: 'fix_input',
    ERR_400_EMAIL_OR_PHONE_REQUIRED: 'fix_input',
    ERR_400_EMAIL_OR_PHONE_NOT_BOTH: 'fix_input',
    # The client generates the device_id, so the fix is a better value
    ERR_400_DEVICE_ID_WEAK: 'fix_input',
    # Password management
    ERR_400_PASSWORD_ALREADY_SET: 'fix_input',
    ERR_400_NO_PASSWORD: 'fix_input',
    ERR_400_NO_VERIFIED_CONTACT: 'verify',
    ERR_400_INVALID_METHOD: 'fix_input',
    ERR_404_USER_FOR_RESET: 'fix_input',
    ERR_403_MOCK_OTP_ADMIN: 'contact_support',
    # QR auth
    ERR_404_QR_NOT_FOUND: 'retry',
    ERR_400_QR_EXPIRED: 'retry',
    ERR_400_QR_FULFILLED: 'retry',
    ERR_400_QR_TYPE_REQUIRED: 'fix_input',
    ERR_401_QR_AUTH_REQUIRED: 'reauthenticate',
    ERR_401_SIGN_IN_REQUIRED: 'reauthenticate',
    ERR_409_ALREADY_SIGNED_IN: 'reauthenticate',
    ERR_409_QR_ACCOUNT_CONFLICT: 'reauthenticate',
    ERR_403_QR_DEVICE_MISMATCH: 'retry',
    ERR_403_QR_UNAUTH_SCAN: 'reauthenticate',
    # Sessions
    ERR_404_NOT_FOUND: 'retry',
    # TOTP
    ERR_400_TOTP_NOT_PENDING: 'retry',
    ERR_400_TOTP_PROOF_REQUIRED: 'verify',
    ERR_400_TOTP_NOT_ENABLED: 'fix_input',
    # Magic links
    ERR_400_INVALID_REDIRECT_URL: 'fix_input',
    ERR_400_MAGIC_LINK_INVALID: 'retry',
    ERR_429_MAGIC_LINK_RATE: 'wait_and_retry',
    # Login grant — the grant is single-use/short-TTL; the fix is to restart
    # the issuing flow (e.g. reopen the invite link), i.e. retry, not re-login
    ERR_400_GRANT_INVALID: 'retry',
    # The account exists and is the point: the holder signs in with it. No
    # input fix and no retry of the grant changes that.
    ERR_403_GRANT_EXISTING_ACCOUNT: 'reauthenticate',
    # Passkeys — WebAuthn ceremonies are retryable
    ERR_400_PASSKEY_INVALID: 'retry',
    ERR_400_PASSKEY_CHALLENGE_EXPIRED: 'retry',
    ERR_409_PASSKEY_ALREADY_REGISTERED: 'fix_input',
    ERR_400_LAST_AUTH_METHOD: 'fix_input',
    ERR_404_PASSKEY_NOT_FOUND: 'retry',
    # OAuth account links
    ERR_409_OAUTH_ALREADY_LINKED: 'fix_input',
    ERR_409_OAUTH_ACCOUNT_LINKED_ELSEWHERE: 'fix_input',
    ERR_404_OAUTH_LINK_NOT_FOUND: 'retry',
    # SSO
    ERR_404_SSO_ORG_NOT_FOUND: 'fix_input',
    ERR_400_SSO_NOT_CONFIGURED: 'contact_support',
    ERR_400_SSO_INVALID_RESPONSE: 'retry',
    ERR_403_SSO_REQUIRED: 'reauthenticate',
    ERR_409_SSO_ORG_SLUG_TAKEN: 'fix_input',
    # Captcha — re-solve, not a form field to fix
    ERR_400_CAPTCHA_INVALID: 'retry',
    ERR_400_CAPTCHA_REQUIRED: 'retry',
    # Staff roles — an unknown role means the deploy config lacks it, an
    # operator input problem in both cases
    ERR_400_UNKNOWN_STAFF_ROLE: 'fix_input',
    ERR_400_STAFF_ROLE_TARGET_NOT_STAFF: 'fix_input',
    # First-login policy — the fix is completing the respective first-login
    # flow: forced change goes through the login intermediate (re-login),
    # enrollment goes through the verification/enroll surface
    ERR_403_PASSWORD_CHANGE_REQUIRED: 'reauthenticate',
    ERR_403_MFA_ENROLLMENT_REQUIRED: 'verify',
    ERR_400_USERNAME_NAMESPACE_INVALID: 'fix_input',
    # Challenge tokens are short-TTL/single-use — restart the login
    ERR_400_FIRST_LOGIN_CHALLENGE_INVALID: 'reauthenticate',
    # A staff/superuser account is refused on purpose: an organization
    # administrator resetting a deployment-wide account would cross the
    # tenancy boundary upward. No request field changes that and no retry
    # helps — the deployment operator does it through the admin suite.
    ERR_403_PRIVILEGED_ACCOUNT: 'contact_support',
    # Registration is closed by deployment policy: no input fix and no retry
    # opens it — an administrator has to create the account.
    ERR_403_REGISTRATION_CLOSED: 'contact_support',
    # The caller holds a session but has not proven the CURRENT authenticator.
    # The fix is a code sent to the address already on the account — i.e. the
    # change flow's request-old/verify-old pair, which is a verification step.
    ERR_403_CHANGE_REQUIRES_CURRENT: 'verify',
    # A malformed attribution mapping is the caller's own bug to fix.
    ERR_400_ATTRIBUTION_INVALID: 'fix_input',
    ERR_400_SIGNUP_CONTEXT_INVALID: 'fix_input',
    # A connected application (delegated or OAuth-issued token) asked; only
    # the user's own sign-in can manage connections.
    ERR_403_FIRST_PARTY_SESSION_REQUIRED: 'reauthenticate',
    ERR_403_REFRESH_ORIGIN_UNPROVEN: 'reauthenticate',
    # The revocation store refused a write; nothing ended. Retrying is the fix.
}

#: Every answer built by :func:`retry_params` (and core's
#: ``error_429_rate_limit``, which builds the same three) carries these params.
RETRY_PARAMS = tuple(RETRY_PARAM_TYPES)

# error.404.not_found is core's key (its text and catalogs); only the hint is
# declared here. error.429.rate_limit is core's too, params declared by core.
register_service_errors(
    AUTH_ERRORS,
    remediation=AUTH_REMEDIATION,
    param_types={
        ERR_422_BLOCKED: dict(RETRY_PARAM_TYPES),
        ERR_423_ACCOUNT_LOCKED: dict(RETRY_PARAM_TYPES),
    },
)


def retry_params(retry_after):
    """The :data:`RETRY_PARAMS` of a wait: ``retry_after`` in whole seconds,
    ``retry_after_minutes`` rounded UP (30 s -> 1, never 0) and
    ``retry_after_display`` as ``M:SS`` / ``H:MM:SS``."""
    import math
    seconds = int(retry_after or 0)
    minutes = max(1, math.ceil(seconds / 60))
    return {'retry_after': seconds, 'retry_after_minutes': minutes, 'retry_after_display': format_duration(seconds)}


class AuthErrorKeysView(ErrorKeysView):
    def get_service_errors(self):
        return AUTH_ERRORS
