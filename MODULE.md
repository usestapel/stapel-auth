# stapel-auth — MODULE.md

Agent-facing map of this module: what it provides, its fork-free extension points, and anti-patterns. Use it to classify a desired change as **app-layer override via an extension point** vs **upstream contribution** (see `docs/stdlib-contribution-pipeline.md` and system-design §8.6 in the stapel workspace). Stapel modules never import each other; all integration goes through `stapel_core` (comm, signals, registries) and Django settings. Everything below is verifiable against the code — file references are relative to this repo.

## What this module provides

Full-featured authentication as a single pip-installable Django app (`stapel_auth`, app label `authentication`):

- **Login/registration methods** (each gated by an `AUTH_*` flag): email/phone OTP, anonymous, password (+ optional TOTP step-up), OAuth2 (9 built-in providers), enterprise SSO (SAML SP + OIDC RP, per-org DB config), email link, QR login, passkeys (WebAuthn), TOTP. Each method's UI placement (`main`/`overflow`/`bottom`) is a sibling `AUTH_*_PLACEMENT` axis; `GET /capabilities/` emits both availability and placement/interaction/icon per method, plus OTP metadata (code length, ttl, resend cooldown) so a frontend never hardcodes these. Every configuration axis has exactly one key there (`tests/test_capabilities_axes.py` fails otherwise): sign-in and registration doors under `login`/`registration`, `registration.{password_deanonymizes,closed_behavior,attribution}`, `login.{grant,grant_existing_accounts,legacy_token}`, `mfa.totp`, `step_up.{oauth,password,otp}`, `methods[].placement`, `password.{management,reset}` (reset is on exactly while password sign-in or registration is), `admin.{api,service_api_keys}`, `openid.{discovery,introspection}` and `oauth_server.connections` (the authorization server on and its apps installed, which is when `connections/` is mounted). Keys that report a mounted block read the same flag tuple that gates it. The answer is public and authenticates nobody: for a route it reveals only what an anonymous caller already learns from a 404 against a 401; the policy keys describe behaviour any client meets at the door.
- **Sessions**: JWT (cookie + token pair), `UserSession` tracking, revoke one/all, suspicious-session detection and revocation, login notifications (new device / suspicious IP). Every access token minted for a session is recorded on it (`SessionAccessToken`, written only by `SessionService.record_access` — login, rotation, grace answer, `create_for_pair`, and stapel-core's mint-from-refresh through `register_access_observer`); revoking a session (one, all, reuse detection) blacklists its refresh jti and every recorded access token that has not expired (`revoke_session_tokens`), and `tests/test_access_token_recording.py` fails on a mint call site that is not on its roster. Both tokens of a session's pair carry its id as the `sid` claim (stapel-core `SESSION_CLAIM`): the id is generated before the mint (`sessions.services.new_session_id`) and passed to `create_tokens_for_user(user, session_id=...)` and `SessionService.create(..., session_id=...)`; rotation re-stamps it from the row (a pair from before the claim gains it on its first rotation) and core's mint-from-refresh copies it from the refresh token. Any service reads it with `stapel_core.django.jwt.claims.request_session_id(request)`; `current_session(request)` reads it first and falls back to the access-token ledger for older tokens. `tests/test_session_claim.py` fails on a `create_tokens_for_user` call that names no session and is not on its roster. Refresh rotation is a compare-and-swap under a row lock, with a short grace window for the one jti it just superseded (`REFRESH_ROTATION_GRACE_SECONDS`, below) so a browser racing its own refresh is not mistaken for a replay. OAuth account links (`/oauth/links/`): connect/disconnect additional provider accounts beyond the one a user registered/logged in with.
- **Step-up verification factors** (`otp_email`, `otp_phone`, `totp`, `passkey`) registered into the `stapel_core.verification` factor registry, plus the challenge endpoints (`/verification/...`) and per-user preferences backing the `auth.verification.policy` comm function.
- **Security surface**: audit log (`AuthAuditLog`), login attempt lockout, authenticator (email/phone/TOTP) change flows — instant and delayed with day-1/7/13 notifications. TOTP instant replace (`POST /totp/setup/` with `code`/`backup_code`, proof-gated once a device is active) and delayed removal (`/totp/change/delayed/{initiate,status,cancel}/`, for a lost device — requires a verified email or phone) share the exact same `AuthenticatorChangeRequest` model and Celery tasks as phone/email; every TOTP change (instant or delayed) notifies the verified contact (`mfa.services.notify_totp_change`).
- **Passkey credential management** (`/passkey/`): list, register (begin/complete), authenticate (begin/complete), `PATCH /passkey/{id}/` to rename and `DELETE /passkey/{id}/` to retire. Both per-credential routes resolve the row through one predicate — `PasskeyViewSet._own_credential`, which filters on `(id, user=request.user, is_active=True)` — so a credential belonging to somebody else is a **404**, indistinguishable from an id that never existed (a 403 would confirm the id is real and whose it is not). Only `device_name` is writable; `aaguid`, `transports`, `created_at`, `last_used_at` and `sign_count` are what the authenticator attested or the server observed, and a rename body that names them is ignored. Renaming is management, not enrollment: an enroll-only session is refused by `DenyEnrollOnly` (only `register_complete` is on its allowlist). Every rename writes a `passkey_renamed` audit row carrying both labels.
- **Admin/service API**: service API keys, capabilities, admin user broker, admin audit log; OpenID discovery + JWKS + token introspection; nginx `auth_request` monitoring proxy (`monitoring_proxy.py`).
- **GDPR data owner** (section/owner name `auth`): the Art. 15 export lives in `gdpr.py: AuthGDPRProvider`, the Art. 17 erasure in `erasure.py: erase_subject` — one function reached both by the in-process provider (monolith registry, or `manage.py consume_gdpr` in microservices mode) and by the erasure-protocol subscribers `apps.py ready()` registers through `stapel_core.gdpr.register_gdpr_owner` (`gdpr.erasure.requested` → `gdpr.section.erased`, `gdpr.owner.probe` → `gdpr.owner.alive`, claiming subject type `account`). Auth also **hosts** stapel-gdpr, so both receipt paths run in one process for one account and exactly one receipt is written — the orchestrator's local receipt skips a part that is already done (`tests/test_gdpr_owner.py`). What it does to each table: *Erasure, table by table*. Beside stapel-gdpr older than 0.8.1 a closure cannot erase the e-mail and phone (`stapel_auth.E035`; `W021` when its version cannot be read).
- **Signup attribution** (`attribution.py`, `models.SignupAttribution`, axis `AUTH_SIGNUP_ATTRIBUTION`): every door that answers `REGISTERED` accepts an optional `attribution` object (`{click_id?, click_id_type?: gclid|gbraid|wbraid|yclid|fbclid|ttclid, captured_at, utm?, landing_ref?}`) and stores it once against the new account — the OTP verifiers, `POST /oauth/login/` and the guest mint `POST /anonymous/` in the body, `GET /oauth/{provider}/authorize/` as flat query parameters parked in the flow state the callback already reads (the redirect flow has no body, and the identifier never travels through the provider). The query reader is tolerant because a navigation cannot be corrected: tags as `utm_<key>` or bare `<key>` (`utm_<key>` wins), `ref` as `landing_ref`, and a missing `captured_at` is the moment of the navigation. Stored **only when the call registers** (a reused guest session registers nothing); a login carries no new attribution, and an older `captured_at` never overwrites a newer one. A guest's row follows it: promotion keeps it (same row), and `merge_anonymous_into` moves it onto the surviving account under the same newer-capture rule (`attribution.carry_over_on_merge`). The identifier is optional as long as `utm.source` or `landing_ref` names the channel — an email campaign or an aggregator puts no click id on the landing URL, and a click-id-only record would report every one of those accounts as direct traffic; malformed is an identifier with no type (an offline upload names the field it posts to), a type naming no identifier, and a record carrying none of the three. `landing_ref` is at most 64 characters of `[a-z0-9_]` (the landing surface, e.g. `transcribe_hero`); an invalid one is dropped on its own with a WARNING. **A malformed object never refuses a request**: as a request field it is dropped with a WARNING and the account is created without it (`parse_signup_attribution`, called directly, still raises `error.400.attribution_invalid`). Read back through `auth.signup_attribution`. Exists because browser-side conversion reporting depends on a session tie that a webmail tab, an OAuth round trip, thirty minutes or an unanswered consent banner each break silently — offline conversion import is the only channel that needs no cookie at conversion time, and the only one that can report a conversion the browser never witnessed. Storing it can never refuse an account: every write is wrapped and a failure logs instead of 500ing a sign-up.
- **Sign-up milestone** (`signup.py`, `models.UserSignup`, event `user.signed_up`, seam `AUTH_SIGNUP_CONSENT_RESOLVER`): one event per account, ever, at every self-serve door that leaves the account holding a sign-in identity — fresh or a guest promoted on the same row. See *The sign-up milestone* below.
- **Signup context** (`signup_context.py`): every sign-up door accepts an optional opaque `signup_context` object and copies it verbatim into `user.signed_up` — how another module (a referral code) learns about the visit without a second client call. Auth never reads it. See *The sign-up milestone* below.
- **Flow registry** (`flows.py`): documented business flows consumed by `stapel_core.flows` tooling.

Public package API (`stapel_auth/__init__.py`, lazy `__all__`): `auth_settings`, `PROVIDER_REGISTRY`, `BEAT_SCHEDULE` (Celery beat schedule for the delayed-change tasks, see below), the staff-role assignment services `assign_staff_role`, `revoke_staff_role`, `staff_roles_for` (admin-suite AS-2, see below), `fictional_phone(rng=None)` (a valid E.164 number from the reserved NANP 555-0100..0199 range; no pytest, no Django at import — for runtime seeders; `stapel_auth.testing.unique_phone` walks the same pool), and the per-feature URL factories `get_admin_api_urls`, `get_anonymous_urls`, `get_magic_link_urls`, `get_mfa_urls`, `get_oauth_server_urls` (optional extra, see *OAuth authorization server*), `get_oauth_urls`, `get_openid_urls`, `get_otp_urls`, `get_password_urls`, `get_qr_urls`, `get_security_urls`, `get_sessions_urls`, `get_sso_urls`, `get_verification_urls`.

## Extension points (fork-free)

### Settings (`conf.py` — `STAPEL_AUTH = {...}` dict)

`auth_settings` is a `stapel_core.conf.AppSettings` namespace (the shared per-app settings pattern). Resolution order per key: `STAPEL_AUTH['KEY']` → flat Django setting of the same name → env var → built-in default. Env fallback is disabled (`no_env`) for secrets/trust anchors (`INTERNAL_SERVICE_KEY`, `OAUTH_PROVIDERS`), dotted-path seams (`OAUTH_PROVIDER_CLASSES`, `REREGISTRATION_MODEL`), `LEGACY_STEP_UP_GRANT_SCOPES`, `MOCK_OTP_CODE` and **every boolean gate** — env vars are strings and any non-empty string is truthy, so a stray `AUTH_PASSWORD_LOGIN=false` env var must not silently enable password login. All keys below exist in `conf.py: DEFAULTS`.

| Key | Default | What it customizes |
|---|---|---|
| `FRONTEND_URL` | `None` (env `FRONTEND_URL`) | The **primary** site's SPA base. Redirect base for SSO / magic link / QR login and the OAuth step-up `/totp-challenge` redirect; one of the `redirect_after` allowlist origins. Unset ⇒ same-origin-relative redirects. With a site registry (`STAPEL_SITES`) it is the fallback, not the answer — see *Per-host links and redirects* below |
| `BACKEND_URL` | `None` (env `BACKEND_URL`) | Absolute backend URL for SAML/OIDC endpoints and revoke-suspicious links |
| `USE_MOCK_SMS_OTP` / `USE_MOCK_EMAIL_OTP` | **derived** — `True` under a posture declaring `stage="prototype"`, `False` under `live` and with no posture (0.38.0) | Mock OTP delivery. The only keys in this namespace whose default is not a literal: a mock channel is a property of the DEPLOYMENT, not of each service that happens to run this module's OTP services, so the posture owns it. A per-service value still wins and is reported — `stapel_auth.W013` for an explicit `False` under `prototype`, `E001`/`E004` for a `True` under `live` |
| `MOCK_OTP_CODE` | `'0000'` | The accepted code in mock mode — and, on a mocked channel, the width the capabilities contract reports (see `OTP_LENGTH`) |
| `OTP_TTL` | `600` | OTP code lifetime, seconds — the single source for both the stored entry's TTL (`otp/services.py` over `stapel_core.verification.codes`) and the `capabilities.otp.ttl_seconds` contract value |
| `OTP_MAX_ATTEMPTS` | `5` | Wrong-code attempts before block. The budget lives inside the code's own store entry, so a fresh code always arrives with a fresh budget |
| `LOCKOUT_THRESHOLDS` | `((5, 900), (10, 3600), (20, 86400))` | The lockout (`security.services.LockoutService`): `(failures, lock_seconds)` tiers. Every door keeps its **own** counter under its own key: the email or phone string on `/{email,phone}/verify/` (one counter across every code issued to that address), the submitted login on `/password/login/` and the legacy `/token/` (the two share it), `totp_challenge:<token>` on `/totp/challenge/verify/`. Reaching a tier answers `423 error.423.account_locked` for its duration, and every further failure inside `LOCKOUT_WINDOW` locks again. A second, independent limit next to `OTP_MAX_ATTEMPTS` — raising one does not raise the other; see *Wrong OTP codes* below. Must be a list or tuple of pairs of positive ints with strictly ascending counts (`stapel_auth.E033`). `()` disables the lockout: nothing is counted or locked — and the password doors then have no throttle at all (`stapel_auth.W018` while `AUTH_PASSWORD_LOGIN` or `AUTH_LEGACY_TOKEN_LOGIN` is on). Never read from the environment |
| `LOCKOUT_WINDOW` | `3600` | Seconds a lockout failure counter lives, from the first failure it counts; later failures do not extend it (`stapel_auth.E033`: positive int). Never read from the environment: `LOCKOUT_WINDOW=1` in a pod would forget every failure after a second |
| `OTP_LENGTH` | `6` | Digits in a generated code (storage cap 8). Was `4` before 0.21 — a 10⁴ space that the attempt/rate caps narrow but do not enlarge. Not read directly by either consumer: `otp.services.issued_code_length(channel)` is the single source both the generation path and `capabilities.otp.{email,phone}_code_length` go through, so a mocked channel reports the width of `MOCK_OTP_CODE` instead (0.25.2) |
| `OTP_RATE_LIMIT_PER_HOUR` | `3` | OTP sends per hour per phone/email, on top of the per-send cooldown. An e-mail counts per mailbox: letter case and surrounding whitespace make no difference (`accounts.fold_address`, the form the account lookup compares; the same for the cooldown, the wrong-code budget, the block and magic links; the sign-in lockout counts the identifier as typed). A code answers only to the spelling it was requested with. `0` disables. Enforced since 0.21 — before that it was configured and read by nobody |
| `OTP_RESEND_COOLDOWN` | `30` | Seconds between OTP sends per phone/email/device — single source for both the rate-limit window and `capabilities.otp.resend_cooldown_seconds` |
| `MAGIC_LINK_TTL` | `900` | Magic link lifetime, seconds |
| `MAGIC_LINK_RATE_LIMIT_PER_HOUR` | `3` | Magic link sends per hour per email (per mailbox, as `OTP_RATE_LIMIT_PER_HOUR`). `0` disables. Enforced since 0.21 — `MagicLinkService` used to carry a hardcoded 3 and ignore this key |
| `QR_TOKEN_TTL` | `300` | QR login token lifetime, seconds |
| `SESSION_TTL_DAYS` | `30` | `UserSession` expiry |
| `REFRESH_ROTATION_GRACE_SECONDS` | `10` | How long after a rotation the session's **immediately previous** refresh jti is still answerable — with the pair that rotation produced, not with a new one. Rotation is a compare-and-swap, so a page that boots while a refresh is in flight presents the superseded jti seconds later and used to be revoked as a replay, logging a legitimate user out for good (D413). Inside the window the session is neither rotated again nor revoked and the response repeats the current pair, so a racing tab converges on the winner's tokens instead of holding a doomed one; the window is measured from the rotation, never from the reuse, so replaying cannot walk it forward. Exactly one previous jti is covered: a jti two rotations back, the previous one after the window, a revoked session and a blacklisted token are all still `error.401.refresh_revoked`. `0` restores the pre-0.33 behaviour (every replay revokes). Needs a cache shared by every process serving `/token/refresh/` — the current pair lives there, keyed by the jti it replaced, for exactly this many seconds (the session row stores jtis, never tokens); with no shared cache the window degrades to the old revocation and says so at WARNING. |
| `ALLOW_UNTRACKED_REFRESH` | `False` | Whether `POST /token/refresh/` accepts a validly signed refresh token that no `UserSession` row tracks. Off: such a token is refused, so a refresh can only ever rotate a session the server knows about. On, it is a **migration aid only** — a deployment holding tokens minted before session tracking existed keeps them working until they expire, at the price of accepting any token whose jti the session table has never seen. |
| `ANONYMOUS_USER_LIFETIME_DAYS` | `30` | Anonymous account lifetime |
| `SMS_BUDGET_PER_IP_PER_HOUR` / `SMS_BUDGET_GLOBAL_PER_HOUR` | `10` / `300` | SMS pumping ceiling: real SMS sends per client address and per deployment per fixed hour, counted atomically (`otp.services.sms_budget_allows`). Over budget the caller gets the ordinary "code sent" answer and nothing is sent. `0` disables either. The per-address budget applies on the unauthenticated doors (`/phone/request/`, `/password/reset/phone/request/`) |
| `ANONYMOUS_RATE_LIMIT_PER_HOUR` | `20` | New guests one client may mint per hour at `POST /anonymous/` (`429` beyond it, `0` disables). Reusing a guest session — same `device_id` from the same client address, or the anonymous JWT already held — costs nothing |
| `AUTH_ANONYMOUS` | `True` | Anonymous (guest) auth axis: gates `POST /anonymous/` (own URL factory `get_anonymous_urls`, independent of the email/phone gates) and the `anonymous` capability |
| `AUTH_TOTP` | `True` | TOTP axis: gates the `/totp/*` endpoints in `get_mfa_urls` (passkey-style) and the `mfa.totp` capability. Step-up rides `/totp/challenge/verify/` — keep it on where step-up is on |
| `JWT_COOKIE_DOMAIN` | `None` (env) | JWT cookie domain override |
| `TOTP_ISSUER` | `'Stapel'` (env) | Issuer shown in authenticator apps |
| `WEBAUTHN_RP_ID` | `None` (env; falls back to request host) | Passkey relying-party ID |
| `WEBAUTHN_RP_NAME` | `'Stapel'` | Passkey relying-party display name |
| `WEBAUTHN_ORIGIN` | `None` (env; falls back to `FRONTEND_URL`) | Expected WebAuthn origin |
| `SSO_ENFORCED_REDIRECT_PATH` | `'/login'` | Redirect path when SSO is enforced for a domain |
| `SAML_REQUIRE_CONDITIONS` | `True` | Refuse a SAML assertion with no `Conditions`/`NotOnOrAfter` — i.e. no validity window, so it never expires |
| `SAML_REQUIRE_AUDIENCE` | `True` | Refuse a SAML assertion with no `AudienceRestriction` — one addressed to nobody in particular is one the IdP may have minted for a different SP |
| `SAML_ALLOW_IDP_INITIATED` | `False` | Accept a SAML response with no `InResponseTo`. Off: unsolicited responses correlate to no request of ours, so the single-use request-id check has nothing to bite on. Turn on only if you really run IdP-initiated SSO |
| `SSO_LINK_EXISTING_BY_EMAIL` | `False` | Let an SSO assertion claim an account that already exists here purely because the email string matches. Off: the account is claimed only through an existing `OrgMembership` or the org's configured `domain` |
| `LOGIN_NOTIFICATION_ENABLED` | `False` | New-device / suspicious-IP login alert emails |
| `REREGISTRATION_MODEL` | `'stapel_gdpr.models.ReRegistrationHash'` | **Dotted path**, resolved lazily in `gdpr.py` — stapel-gdpr is not a hard dependency; point at your own model |
| `INTERNAL_SERVICE_KEY` | `None` | Service-to-service auth key (`no_env` — set via `STAPEL_AUTH` or a flat setting, never picked up from the environment) |
| `OAUTH_PROVIDERS` | `{}` | Per-provider credentials: `{'google': {'client_id': ..., 'client_secret': ...}}` (parsed into `OAuthProviderConfig`) |
| `OAUTH_PROVIDER_CLASSES` | 9 built-ins (see below) | **Dotted-path list** of `OAuthProvider` subclasses registered at startup — append your own class to add a provider without touching this repo |
| `AUTH_PHONE_REGISTRATION` / `AUTH_EMAIL_REGISTRATION` / `AUTH_OAUTH_REGISTRATION` / `AUTH_SSO_REGISTRATION` | `True` | Registration method gates — enforced at the **account-creation site**, not at the request-a-code step, so login keeps working with registration off (see "Closing registration" below) |
| `AUTH_PASSWORD_REGISTRATION` | `False` | Password registration gate |
| `AUTH_SIGNUP_CONSENT_RESOLVER` | `None` | **Dotted path** (or a callable) to the host's advertising-consent reader for `user.signed_up`; `no_env`. Contract under *The sign-up milestone* below. Not a config axis: listed under `extension_points` in `capabilities.json` |
| `AUTH_REGISTRATION_CLOSED_BEHAVIOR` | `'silent'` | What a stranger sees on the OTP surfaces when their method's registration axis is off: `silent` (identical answer for everyone, the stranger's code is simply never delivered — no existence oracle), `request` (403 `error.403.registration_closed` at `*/request/`), `verify` (code sent, 403 at `*/verify/`). Unknown values degrade to `silent`. `no_env` |
| `AUTH_PHONE_LOGIN` / `AUTH_EMAIL_LOGIN` / `AUTH_SSO_LOGIN` / `AUTH_QR_LOGIN` / `AUTH_PASSKEY_LOGIN` / `AUTH_MAGIC_LINK_LOGIN` | `True` | Login method gates |
| `AUTH_OAUTH_LOGIN` | `True` | Gates both OAuth doors. The redirect flow (`/oauth/{provider}/authorize/` → `/callback/`) is safe by construction. **`POST /oauth/login/` — the token-body endpoint — is only safe once `OAUTH_ACCEPTED_AUDIENCES` pins which client IDs may vouch for an identity**; unpinned or unverifiable it refuses. See "The token-body OAuth endpoint" below |
| `OAUTH_ACCEPTED_AUDIENCES` | `{}` | `{provider_id: [client_id, ...]}` — the OAuth client IDs a caller-supplied access token may have been issued to. A **list**, because one project legitimately has separate client IDs per platform (Google issues distinct Web / iOS / Android IDs). Unset for a provider = its own `client_id` from `OAUTH_PROVIDERS`. `no_env` — it is the trust anchor of the token-body endpoint |
| `AUTH_PASSWORD_LOGIN` | `False` | Password login gate. With `AUTH_PASSWORD_REGISTRATION` it also mounts `password/reset/*`: reset is part of password authentication and has no flag of its own. **`reset/{email,phone}/verify/` issue a session** to whoever proves the e-mail or phone (see "The password routes" below) |
| `AUTH_PASSWORD_MANAGEMENT` | `True` | `GET password/methods/`, `password/change/`, `password/change/otp/{request,verify}/` — a signed-in account's own password, whatever method it signed in by. Every route needs a session |
| `AUTH_DELAYED_CONTACT_CHANGE` | `False` | The delayed (14-day) phone/e-mail change, `{email,phone}/change/delayed/{request-new,initiate}/`. Off: these two are not mounted (404 `error.404.not_found`, as for every closed door; 403 `error.403.delayed_change_disabled` where a host mounts them itself) and no pending phone/e-mail change is applied. `status/` and `cancel/` stay with the channel, so a request made while the axis was on can still be seen and cancelled; one with a proved value waits: not applied, no notices, reserving nothing, until it is cancelled, the axis is on again, or it is rejected as overdue (`DELAYED_CHANGE_MAX_OVERDUE_DAYS`) with a notice; one without is rejected at once. On: also needs the channel's own door, and the beat entries below. Reported as `contact_change.delayed` in `GET capabilities/`; a client that finds no such key treats it as off, and one that finds it knows the code step is required. The delayed TOTP removal does not read it (`AUTH_TOTP`). `no_env`, like every boolean gate |
| `DELAYED_CHANGE_MAX_OVERDUE_DAYS` | `7` | A due delayed change (phone, e-mail or TOTP removal) still pending this many days after `scheduled_at` is rejected with a notice, not applied. `no_env` |
| `RELEASED_LOGIN_RETENTION_DAYS` | `180` | How long an account that lost an unproven contact can still be opened with that contact as the name and its old password (*Anchors and proof*). `no_env` |
| `AUTH_OAUTH_SERVER` | `False` | This deployment as an OAuth 2.1 authorization server for third-party clients (extra `oauth-server`). See *OAuth authorization server* below |
| `OAUTH_SERVER` | `{}` | That server's configuration (`oauth_server/config.py: CONFIG_DEFAULTS`). `no_env` |
| `AUTH_LEGACY_TOKEN_LOGIN` | `False` | The deprecated `POST /token/` alias of `/password/login/`. Off: the route answers 403 (and is not mounted at all by `get_sessions_urls()`). When on it also requires `AUTH_PASSWORD_LOGIN`, and applies the same lockout and the same `PASSWORD_LOGIN_STEP_UP` challenge as the dedicated path |
| `OAUTH_STEP_UP` | `False` | TOTP challenge after OAuth login |
| `PASSWORD_LOGIN_STEP_UP` | `True` | TOTP challenge after password login |
| `OTP_LOGIN_STEP_UP` | `True` | TOTP challenge after email/SMS code login (`LOGGED_IN`/`MERGED` into an account with an active device, staff included): `/email/verify/` and `/phone/verify/` answer `TOTP_REQUIRED` + `challenge_token` instead of a session |
| `FIRST_LOGIN_GATE_PATHS` | `'*'` | Which session-issuance paths the **first-login policy flags** (`password_change_required` / `mfa_enrollment_required`) block — see "The session-issuance gate" below. `'*'` = every path; or a list of `sessions.guard.SessionPath` labels (`['password', 'legacy_token']` is the narrow "password admission only" reading). `no_env` — a stray env var must not be able to narrow a security scope, and a list cannot survive the string round-trip. **`is_active=False` is refused on every path unconditionally and is not covered by this key.** |
| `AUTH_EMAIL_PLACEMENT` / `AUTH_PHONE_PLACEMENT` | `'main'` | Where the sign-in panel renders this method: `main` (inline tab) / `overflow` (behind "more") / `bottom` (bottom button row). Presentational only — never gates availability |
| `AUTH_PASSWORD_PLACEMENT` / `AUTH_MAGIC_LINK_PLACEMENT` | `'overflow'` | Same axis as above |
| `AUTH_SSO_PLACEMENT` / `AUTH_OAUTH_PLACEMENT` / `AUTH_QR_PLACEMENT` / `AUTH_PASSKEY_PLACEMENT` | `'bottom'` | Same axis as above |

The `AUTH_*` gates also drive the URL factories in `urls.py`: `include('stapel_auth.urls')` mounts everything (per-request 403 gating), or compose your own URLconf from `get_*_urls()` factories so disabled features 404.

The boolean gates above are this module's **config axes** (capability-config.md §1 in the stapel workspace root): machine-readable metadata over `STAPEL_AUTH`, published as the fourth contract artifact `docs/capabilities.json` (see below). Each factory declares its gating flags and contributed URL patterns in `urls.py: GATE_REGISTRY` via the `_gated()` helper — the declaration lives where the gating executes, so the artifact cannot drift from the code.

### The password routes — four blocks

| Route | Block | Axis | Default | Issues a session? |
|---|---|---|---|---|
| `password/login/` | `password` | `AUTH_PASSWORD_LOGIN` or `AUTH_PASSWORD_REGISTRATION` | off | yes |
| `password/register/` | `password` | same | off | yes |
| `password/methods/` | `password.manage` | `AUTH_PASSWORD_MANAGEMENT` | **on** | no (session required) |
| `password/change/` | `password.manage` | same | on | no (session required; keeps the caller's own session) |
| `password/change/otp/request/` | `password.manage` | same | on | no (session required) |
| `password/change/otp/verify/` | `password.manage` | same | on | re-mints a pair for the caller who already holds a session (a guest is promoted); never without one |
| `password/reset/{email,phone}/request/` | `password.reset` | `AUTH_PASSWORD_LOGIN` or `AUTH_PASSWORD_REGISTRATION` (as 0.55.0) | off | no |
| `password/reset/{email,phone}/verify/` | `password.reset` | same | off | **yes**, public, on `SessionPath.PASSWORD_RESET` |
| `password/forced-change/` | `password.forced_change` | none (always on) | on | yes, only for a valid first-login `challenge_token` |

`password/forced-change/` is always on because every sign-in door — OTP,
magic link, OAuth, SSO, QR, passkey, login grant, guest, not only the password
ones — answers a flagged account with a `requires=password_change` challenge,
and this route is its only resolver. Without a challenge token minted by one of
those doors it refuses.

### A QR code ends once

A code leaves `pending` in one step, `qr.services.QRAuthService._end`, for `fulfilled` or
`rejected`; `scan`, `confirm` and `reject` go through it and act only when it says so.
Any other state, one this version does not know included, refuses. The step is a
`cache.add` on the default cache, so it is as atomic as the backend's `add`:

| Backend | Simultaneous requests for one code |
|---|---|
| Redis (`SET NX`), Memcached (`add`) | one wins, across processes and hosts |
| Database | one wins: the key is the table's primary key |
| Local memory | one wins inside a process. Another process does not have the code at all and answers `404` / `expired`, so more than one worker needs a shared cache |
| File based | not atomic: Django checks and writes in two steps. Not for more than one worker or thread |
| Dummy | stores nothing: no code works |

### Session plumbing follows any sign-in door — `ANY_SIGN_IN_FLAGS`

`me/`, `logout/` and `verify/` (block `account`) serve whoever holds a session,
however it was issued. They are mounted while **any** sign-in door is on:
`urls_v1.ANY_SIGN_IN_FLAGS`, the union of the door tuples (e-mail, phone,
password, legacy `/token/`, OAuth, SSO, guest, QR, passkey, magic link, login
grant). With no door on there is no session to read or end, and the block is
not mounted. There is no axis of its own and so no key in `GET capabilities/`:
a front end that sees any sign-in method there can count on `me/` and
`logout/`. A host composing its own URLconf gets the block from
`get_otp_urls()`, whichever doors it mounts.

Always on, whatever the doors: `token/refresh/`, `sessions/*`, `jwt/status/`,
`security/*`, `verification/*`, `password/forced-change/`, `capabilities/`,
`site/`.

**What a logout ends.** `POST logout/` (`sessions/logout.py`) ends one session: that of
the body's `refresh_token`, else of the `Authorization` header, else of the cookies.
`SessionService.session_of(claims)` finds it from the claims of any verified refresh or
access token: by `sid`, by the refresh jti or the one before it, by the access-token
ledger, and only among the sessions of the token's user. A replaced or an expired token
names its session too; all it can do is end it. A refresh token issued before 0.54.0 (no
`sid`) that has been replaced twice or more finds none. A body token that does not verify
counts as not given.

| Request | Answer | Cookies |
|---|---|---|
| The session was ended, or was over already | 200 | cleared |
| The token verifies and has no session row | 200, once its jti is blacklisted | cleared |
| The body's token verifies and is no session token (a delegated one) | 200, once its jti is blacklisted; no session is ended | those sent are left |
| The request names no session (no token, or none that verifies) | 200; it confirms nothing | cleared; none with `STAPEL_JWT_COOKIE_CSRF` on, unless a token cookie is sent from an accepted origin |
| The body or the header names another session than the cookies sent are of | as above, for the session named | left, and that session goes on |
| The body's token does not verify, and no `Authorization` header names a session | as without a body: the cookies' session | cleared |
| The same, and that token states another `sid` than the cookies' session, or another account | 200; nothing is ended: the session it states was not found by its token, and this browser's own is left alone | left |
| The same, with `STAPEL_JWT_COOKIE_CSRF` on and no accepted origin | 403 from core's authenticator when the access cookie is sent, 200 otherwise; nothing is ended | left |
| The database or the revocation store failed | 503 `error.503.logout_incomplete`; a request that names the session by its body or header is sent again until it is answered 200 | as in the rows above |

What is still accepted after a 503, until a repeat succeeds:

| Store that failed | Refresh | Access tokens |
|---|---|---|
| Revocation store | refused: the session row is revoked | refused while the store is down (`STAPEL_BLACKLIST_FAIL_OPEN` off), then accepted until they expire (`JWT_ACCESS_TOKEN_LIFETIME`) |
| Database, a refresh token presented | that token is refused; one that a refresh has replaced it with is accepted | the one presented with it is refused, others of the session until they expire |
| Database, only an access token presented | accepted | the one presented is refused, others of the session until they expire |

A cookie client cannot repeat: the 503 cleared its cookies, and a request without them
names no session, is answered 200 and confirms nothing. A cache backend configured to swallow
its errors reports no failure, so the answer is 200 there.

Cookies are left on the evidence of the request alone: when it sends cookies shown to be
of another session. Those a browser holds back (`SameSite` on a cross-site request) are
not seen, and the answer clears them; with a `JWT_REFRESH_COOKIE_PATH` other than `/` it
clears none for a request that sends no cookies. A token that does not verify is read for what it
states only to leave a session alone, never to end one.

Set-Cookie works by the name of the cookie: a logout answered after somebody else signed
in in the same browser takes their cookies if it was sent before that sign-in. A client
waits for the answer, for a bounded time, before it signs anybody in, in every tab.

**The refresh cookie and `STAPEL_JWT_COOKIE_CSRF`.** With that stapel-core setting
on, `POST token/refresh/` and `POST logout/` apply core's cookie-session `Origin`
check (`enforce_cookie_csrf`, 403) when the refresh token they act on came from the
cookie, as `JWTCookieAuthentication` does for the access cookie
(`sessions/cookie_origin.py`). Accepted: an `Origin`, or without one a `Referer`,
of the host itself or of `CSRF_TRUSTED_ORIGINS`; or
`X-Requested-With: XMLHttpRequest`. With none of them the answer is 403. A token
in the body is not subject to this check; an access cookie sent with it still is, by the
authenticator. A view of a host that acts on the refresh
cookie calls `enforce_refresh_cookie_origin(request, token_from_body)` the same way.

`GET token/refresh/` (and `HEAD`) with the token of the cookie follows
`Sec-Fetch-Site`, which browsers send by themselves (`refresh_read_refused`):

| `Sec-Fetch-Site` | Answer while the setting is on |
|---|---|
| `same-origin`, `none` | served |
| `same-site`, `cross-site`, any other value | served with an accepted `Origin` or `Referer`, or `X-Requested-With: XMLHttpRequest`; otherwise 403 |
| absent, with an `Origin`, a `Referer` or an `X-Requested-With` | the same: served when they are accepted, otherwise 403 |
| absent, with none of these headers (a client that sends none of them) | served |

The 403 is `error.403.refresh_origin_unproven`. A refused request rotates and revokes
nothing and sets or clears no token cookie. What runs before the view is unchanged:
core's middleware may record an access token that is not sent, update the session's
last-use fields and the account's last login, and open a Django session.
On this 403 a client shows sign-in, or renews with `POST` and
`X-Requested-With: XMLHttpRequest`, as `@stapel/auth-react` does from 0.37.3. A page
whose origin is in `CSRF_TRUSTED_ORIGINS` is served with `GET` too: browsers send its
`Origin` on a request to another origin.

With the setting on, `POST logout/` clears the token cookies and the hint cookie (when
they are not of another session, above) in two cases (`logout_leaves_cookies`): the
request carried a token that verifies (in the body, the cookie or the `Authorization`
header), or the browser sent a token cookie and the request has an accepted origin.
Otherwise no cookie changes. With the setting off every logout clears them, with the
exceptions above.

Stays with its channel: `email/change/*` and `phone/change/*` (they prove and
rewrite the e-mail or phone a channel signs in with, by that channel's
one-time codes), `oauth/links/*` (provider accounts), `passkey/*` management,
`totp/*`. A password-only deployment therefore has no route to change the
account's e-mail address.

**Adding a sign-in door:** put its flags in a door tuple and add the tuple to
`ANY_SIGN_IN_FLAGS`. `tests/test_account_plumbing.py` walks the source for every
view that mints a session (`_issue_session_tokens`, `create_tokens_for_user`)
and fails when such a view sits in a block gated outside the tuple, unless the
handler only completes a sign-in another door started (its `_CONTINUATIONS`,
each with the reason). It also walks each door alone from sign-in to sign-out.

**MFA enrolment needs a strong factor.** `mfa/enroll/exchange/` is mounted
while `AUTH_TOTP` or `AUTH_PASSKEY_LOGIN` is on. With both off, an account
flagged `mfa_enrollment_required` (`auth.provision_user` /
`auth.apply_first_login_policies` with `mfa_enroll`) gets a
`requires=mfa_enroll` challenge from every door and has no route to resolve
it: it cannot sign in. Do not demand `mfa_enroll` from such a deployment.

### The token-body OAuth endpoint — `OAUTH_ACCEPTED_AUDIENCES`

There are two OAuth login doors and they are not equally safe by construction:

| Door | Where the access token comes from | Audience |
|---|---|---|
| `/oauth/{provider}/authorize/` → `/callback/` | our own `client_secret` code exchange | ours by construction — nothing to check |
| `POST /oauth/login/` | **the request body** | whatever the caller's token was minted for |

An OAuth access token is a bearer credential scoped to the OAuth **client** it was issued to. It is not a statement about who the holder is *to us*. So the second door, left unpinned, accepts a token minted for **somebody else's app** against a victim's provider account and issues our session for the victim — a login takeover, reachable by anyone (audit F-OAUTH).

Pin the audiences, per provider, as a **list**:

```python
STAPEL_AUTH = {
    "OAUTH_PROVIDERS": {"google": {"client_id": "<web>", "client_secret": "..."}},
    "OAUTH_ACCEPTED_AUDIENCES": {
        "google": [
            "<web>.apps.googleusercontent.com",
            "<ios>.apps.googleusercontent.com",      # Google issues one client ID PER PLATFORM
            "<android>.apps.googleusercontent.com",
        ],
    },
}
```

A list, not a value, because one project legitimately owns several clients — a single-value check would refuse every native sign-in. Unset for a provider = its own `client_id`, the only audience that can be inferred.

**Which providers can actually prove it** (`OAuthProvider.verifies_audience`):

| Provider | Mechanism | Honours a multi-ID list? |
|---|---|---|
| `google` | `GET oauth2.googleapis.com/tokeninfo` → `aud` | yes — reports the owning client for any token |
| `facebook` | `GET graph.facebook.com/debug_token` → `data.app_id` (inspected with the `{app-id}\|{app-secret}` app token) | yes |
| `github` | `POST api.github.com/applications/{client_id}/token`, HTTP Basic as the app | **no** — the check authenticates *as* the app, so it only answers "is this token mine". Extra audiences need their own secrets and are refused, never silently honoured (`W010`) |
| `zoom` | none — Zoom publishes no introspection endpoint (verified 2026-08-24: `/oauth/token` and `/oauth/revoke` route, `/oauth/introspect` 404s), no third-party token verification keys, and `/users/me` proves liveness, not provenance | refuses the token-body door; redirect flow unaffected |
| `apple`, `twitter`, `yandex`, `vk`, `sber` | none — no profile call either (`get_user_data` raises `NotImplementedError`) | refuse both doors, as before |

`stapel_core.oauth.check_audience` is the gate and **every** non-proof is a refusal: no mechanism, nothing pinned, a mismatch, or an exception inside the verifier. A verification step that fails open is not a verification step.

**Boot checks** (`checks.py`), all gated on `AUTH_OAUTH_LOGIN`:

- **`W009`** — the provider cannot verify at all, so the token-body endpoint refuses it. Its redirect flow still works.
- **`E008`** — the provider *can* verify but nothing is configured to compare against, so every token is refused. An outage, and named as one.
- **`W007`** — audiences were inherited from `client_id` rather than declared. Right for one client, silently wrong the moment a second exists.
- **`W010`** — audiences are declared that this provider cannot check (the GitHub case).

### Per-host links and redirects — `stapel_auth.hosts` (0.31.0)

One image, N hosts. When the deployment declares a site registry (`STAPEL_SITES` / `STAPEL_SITES_FILE`, `stapel_core.sites`), `FRONTEND_URL` stops being the answer to "where does this link go?" — it becomes the primary site's base and the fallback. Two functions are the whole vocabulary, and they are the seam to override if a host wants different behaviour:

| Helper | Answers | Used by |
|---|---|---|
| `stapel_auth.hosts.frontend_url_for(request)` | `https://<site host>` when the request arrived on a registered host or alias, otherwise `FRONTEND_URL` | every link/redirect minted **while holding a request** |
| `stapel_auth.hosts.allowed_return_origins()` | `frozenset` of exact origins: `FRONTEND_URL`'s own origin ∪ `registry.origins()` | `redirect_after` / `return_to` validation |

Rules this module holds itself to, and that an extension must too:

- **Holding a request ⇒ `frontend_url_for(request)`.** Reading `FRONTEND_URL` there mails a person of the second brand a link to the first brand's domain — a host whose cookie jar their session does not live in.
- **No request ⇒ `FRONTEND_URL`, and say so.** Celery tasks, beat jobs and signal handlers have no `Host` header; the primary site is the deployment's default face by design. Where a task mints a *user-visible* link, resolve the base **in the view** and pass it as a task argument — `LoginNotificationService.check_and_notify(user, session, request=…)` → `evaluate_login_notification(..., frontend_url=…)` is the pattern.
- **An unmatched host keeps `FRONTEND_URL`, it is not promoted to the primary.** `site_for_request` falls back to the primary because a page needs a brand; a *link* does not, and minting one for a host the registry does not recognise is how a probe's `Host:` header ends up in an email.
- **Allowlists compare parsed origins, never prefixes.** `https://<registered>.attacker.test/` starts with a registered host and is somebody else's site. `https` only, with exactly one exception: `FRONTEND_URL`'s own scheme, so `http://localhost:3000` keeps working in development without opening `http://<registered host>/`.
- **Fleet-wide values stay fleet-wide.** `JWT_ISSUER`, `JWT_SECRET_KEY` and the session table are one per deployment, not one per brand — one account signs in on every host. The SAML/OIDC SP base (`BACKEND_URL`) is an identifier registered with the IdP and must not vary with `Host`. WebAuthn RP ID / origin still follow `FRONTEND_URL` (a per-host RP is a separate step).

`GET /<auth-prefix>/api/v1/site/` is mounted here (`get_site_bootstrap_urls`, always on, `AllowAny`, `Cache-Control: public, max-age=300`) from `stapel_core.django.sites.urls.get_site_urls()` — auth owns the mount, core owns the view, and the address is identical in every fleet so a storefront can hardcode one relative URL.

Every redirect target this module honours goes through `hosts.safe_return_target` (absolute or relative) or `hosts.safe_relative_path` (paths only): tabs/newlines are deleted the way browsers delete them, then control characters, backslashes, scheme-relative `//`, userinfo and non-https schemes are refused.

**Redirect flows are bound to the browser (`flow_binding`).** The OAuth authorize and OIDC SSO starts set an HttpOnly, SameSite=Lax cookie `stapel_flow_<flow>` (Secure per `JWT_COOKIE_SECURE`, domain per `JWT_COOKIE_DOMAIN`) holding a nonce whose SHA-256 is parked with the state; the callback refuses a browser without it before any code exchange (login CSRF). A host that serves the callback on another host than the start must share `JWT_COOKIE_DOMAIN` across both. SAML (IdP POSTs cross-site, so a Lax cookie never arrives) keeps its single-use `InResponseTo` check instead.

**Counters are atomic (`counters.bump` / `counters.claim`)**: wrong-code guesses per issued code, lockout tiers, guest mints, magic-link sends, concurrent OTP sends and the SMS budget. A superseded refresh token presented outside the grace window revokes its session (`SessionService.revoke_on_reuse`).

`stapel_core.sites.W001` fires when `FRONTEND_URL`'s host is not one of the registered hosts: the fallback would then point at a domain the deployment does not serve.

### Mock OTP on a real host — the posture stage decides, not a per-service line (0.36.0, 0.38.0)

`USE_MOCK_SMS_OTP` / `USE_MOCK_EMAIL_OTP` accept a fixed code for ANY address, so two checks report them: `stapel_auth.E001` (mock on with `DEBUG=False`) and `stapel_auth.E004` (mock on while `ALLOWED_HOSTS` reaches a host that is not obviously local — the case a stand on dev settings escapes).

A stand can be production — public host, real TLS, real data — and not yet advertised, and there a mock channel is a decision. The way to say so is the deployment posture's **stage**, not `SILENCED_SYSTEM_CHECKS`:

```python
from stapel_core.django.presets import public_space

_preset = public_space(stage="prototype")   # or private_space(door=..., stage="prototype")
STAPEL_POSTURE = _preset["STAPEL_POSTURE"]
STAPEL_AUTH = {**STAPEL_AUTH, **_preset["STAPEL_AUTH"]}
```

| declared stage | `USE_MOCK_*_OTP` default | E001 | E004 | key pinned `False` |
|---|---|---|---|---|
| `live`, or no posture declared | `False` | error, unchanged | error, unchanged | nothing — that IS the default |
| `prototype` | `True` (0.38.0) | `stapel_auth.W011` | `stapel_auth.W012` | `stapel_auth.W013` |

The warning carries the error's own message plus one sentence: *"Declared posture stage is prototype: this is expected until launch. Flip the posture to stage="live" before the deployment is advertised; the same finding is then an error."* Silencing an id erases the finding and records no intent — it silences the day the stand IS advertised exactly as thoroughly as the day before — so it is no longer the documented escape for either check. The `prototype` spread also leaves the mock keys OUT of the posture, so `stapel_core.presets.E001` has nothing to compare and the deployment sets them itself; `stapel_core.presets.W003` reports a prototype stage nothing prototypical is running under.

**Since 0.38.0 the stage is also the DEFAULT, not only the excuse.** Under `stage="prototype"` a service that has not set `USE_MOCK_SMS_OTP`/`USE_MOCK_EMAIL_OTP` itself resolves both to `True` and accepts `MOCK_OTP_CODE`; `live` and "no posture at all" are unchanged at `False`. The reason is a fleet, not a preference: this module's OTP services run inside every service that verifies a phone or an email, and only the one that MOUNTS the auth module tends to carry a `STAPEL_AUTH` block. On a client fleet the auth service mocked and the profiles service — which runs `PhoneVerificationService` for contact verification — did not, so contact verification issued real codes into an unconfigured SMS provider and no phone could ever be verified. One deployment now has one answer. A service that really does have a provider for one channel still pins it off, and that departure is reported as `stapel_auth.W013` (a Warning: allowed, written down) instead of being inherited silently. The resolution is read at consumption, never captured at import, so a settings module that spreads the preset after this package is first imported still gets the right answer.

#### Who the mock code does not speak for (0.58.5)

`accounts.has_elevated_rights(user)` is true for:

| Has | Example |
|---|---|
| `is_superuser` or `is_staff` | the first account of a deployment |
| a staff role: `StaffRoleAssignment`, the `staff_roles` field, a group named `role:*` | `editor` |
| a Django permission of its own | `user.user_permissions` |
| a Django group that carries a permission | `moderators` |

Active or not. It is false for a group without permissions and for a role the application
keeps in its own models (the owner of a workspace, the chair of a meeting, the admin of an
`Organization`). A custom authentication backend's computed permissions are not asked for.

On a mocked channel a contact such an account has, confirmed or not, is sent a real code
(`otp.services.needs_real_code`), and `MOCK_OTP_CODE` is a wrong code for it, whichever
endpoint asks. Code of a host that verifies a code and then writes to a signed-in account
passes it through `otp.services.spoken_for(channel, code, account)` first: the service
knows whose contact the code went to, not who is acting. Without a mocked channel nothing
is looked up.

A service that mirrors accounts (`stapel_auth.projection`, or rows made from the token)
knows `is_superuser`, `is_staff` and the `staff_roles` of staff, and no Django permissions
or groups: those are not in the token or the events. If it verifies codes on a mocked
channel, an account that is elevated by a permission or a group alone counts as ordinary
there. Give such an account `is_staff` or keep the mocked channel off in that service.

`GET /<auth>/api/v1/capabilities/` carries the same fact as `posture.stage` (`"live"` / `"prototype"` / `null`) next to `posture.preset`, so a monitor can tell an unlaunched stand from production without reading its settings.

### Deployment requirement — the client IP behind a proxy (`STAPEL_SECURITY['TRUSTED_PROXY_HEADER']`)

Everything this module rate-limits, locks out or writes to an audit row is keyed on the caller's IP: the guest-mint budget (`ANONYMOUS_RATE_LIMIT_PER_HOUR`), the progressive OTP lockout, and the `LoginAttempt` / `AuthAuditLog` / `UserSession` rows the user's own security screen shows. **There is exactly one place that value comes from — `stapel_core.security.client_ip`** (`otp/views.py: AuthViewSet.get_client_ip`, `sessions/services.py: _get_client_ip`, `mfa/views.py`, the delayed-change initiators). It trusts `REMOTE_ADDR` and nothing else until the deployment says otherwise:

```python
# settings.py — ONLY when the edge proxy overwrites this header on every request
STAPEL_SECURITY = {"TRUSTED_PROXY_HEADER": "HTTP_X_REAL_IP"}
# (the pre-0.98 core home, STAPEL_NETINTEL, is still honoured; stapel_core.security.W001 asks to move it)
```

```nginx
# nginx — the header must be REPLACED, not appended to
proxy_set_header X-Real-IP $remote_addr;
```

Two rules, both load-bearing:

- **Declare the header, or every caller shares one bucket.** Behind a proxy with nothing declared, `REMOTE_ADDR` is the proxy: one rate-limit budget and one lockout counter for the whole internet, and one address in every audit row. `stapel_auth.W005` fires when the deployment has already declared it is behind a proxy (`SECURE_PROXY_SSL_HEADER`, `USE_X_FORWARDED_HOST`, `USE_X_FORWARDED_PORT`) without naming a client-IP header.
- **Never point it at a header your edge only appends to.** `client_ip` takes the FIRST element of the trusted header, which is correct only under an overwriting proxy. The common nginx recipe `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for` **appends**, so behind it the first element is client-supplied text and every IP-keyed limit, lockout and audit IP becomes forgeable by rotating one header. `stapel_auth.W006` warns whenever `TRUSTED_PROXY_HEADER` names `HTTP_X_FORWARDED_FOR`; silence it via `SILENCED_SYSTEM_CHECKS` only once you have confirmed the edge replaces the header and no later hop can prepend to it. Depth-counting (trust the Nth element from the right) is deliberately not offered — a wrong depth fails silently and open, whereas an overwritten header cannot.

Pre-0.26 this module read `X-Forwarded-For` by hand and used its leftmost element, which is the spoofable form of exactly this decision. If you extend auth, do not reintroduce it: **read the client IP through `stapel_core.security.client_ip`, never from `request.META` / `request.headers` directly.**

### Changing a verified email or phone requires proving the current one

`POST /email/verify/` and `POST /phone/verify/` **set** an authenticator; they do not **replace** one. With an authenticated non-anonymous session:

| Account state | `*/request/` + `*/verify/` for a new value |
|---|---|
| No verified value on that channel (or the same value) | Works, single step → `MODIFIED` |
| A different value, and the channel is verified | `403 error.403.change_requires_current` at **both** steps (no OTP is spent) |

Replacing a verified value goes through the change flow that already proves the current authenticator — `{email,phone}/change/instant/{request-old,verify-old,request-new,verify-new}/` (or the delayed 14-day strategy for a lost channel, below). A single OTP to the *new* address proves control of the new address only; accepting it as authority over the old one turns any live session — a stolen JWT, an unlocked phone, an XSS — into a permanent account takeover, because the attacker rewrites the recovery address without ever touching the one the owner still holds. **This has no configuration axis on purpose**: there is no deployment for which "one code to an address you chose rewrites the address you didn't" is the intended contract.

### The delayed change proves the new value first

For an account that can no longer receive a code at its current phone or e-mail. Off by default (`AUTH_DELAYED_CONTACT_CHANGE`).

1. `POST {phone,email}/change/delayed/request-new/` `{phone|email, device_id?}` sends a code to the **new** value. 200 `{message}`; creates no request.
2. `POST {phone,email}/change/delayed/initiate/` `{phone|email, code, device_id?}` creates the request. 201 as before. Without `code`: 400 `error.400.new_value_proof_required`, nothing written; a wrong or expired code answers as in the instant change.
3. The current contact is told on day 1, 7 and 13, and `cancel/` ends the request until it is applied on day 14. It is not applied before the day-13 warning was sent, nor within 24 hours of the latest notice: one that goes out late moves `scheduled_at`.

The code protects whoever holds the new value; the delay and the notices protect whoever holds the current one. When a change is applied — delayed or instant — its new value is looked up again in the same transaction (`accounts.contact_transaction`: an advisory lock per contact on PostgreSQL). If the account itself is inactive by then, the request (a TOTP removal too) becomes `failed` with an audit row (`contact_change_rejected`) and no notification. If another account holds it by then, the request becomes `failed`, nothing is written, and a verified contact of the account gets `auth_change_rejected`. The same notification (variables `change_type`, `masked_new_value`, `reason`: `unproven`, `overdue` or `not_available`) goes out for a request that was rejected rather than applied. stapel-notifications has to know this type to deliver it.

`AuthenticatorChangeRequest.new_value_proved_at` is when the code was accepted. A pending phone/e-mail request without it (written before the column existed) reserves nothing and is rejected, never applied. `manage.py auth_contact_change_audit [--json]` (after `migrate`; before it, exit code 4) counts those, and the requests that were **completed** without it: re-confirm these contacts. Nothing reverts them. For each one `still_held` and `still_verified`, ask the account to confirm the value, or clear its verified flag so the next code settles it. The command prints counts and no phone or e-mail; `--json` adds account ids, whether each contact was proved, and for a self-merge its time and door. Its other counts size the contact rules (*Anchors and proof*); the number is the behaviour change in the CHANGELOG entry:

| Count | Change | What it counts |
|---|---|---|
| `would_lose_credentials_at_first_proof` | 6 | active accounts whose password and sessions end when their unverified e-mail is proved while signed out |
| `pending_unproven`, `completed_unproven` | 2 | delayed changes without a proved new value |
| `unverified_phone_held_by_verified`, `..._by_unverified` | 5 | unverified phones another account has too, proved there or not |
| `would_lose_phone` | 5 | accounts that lose the phone when it is proved signed out |
| `unverified_email_held_by_verified`, `..._by_unverified` | 6 | the same for e-mails |
| `would_lose_email` | 6 | the same for e-mails |
| `would_be_handed_over_phone` | 5 | accounts nobody can sign in to, which pass to whoever proves the phone |
| `would_be_handed_over_email` | 6 | accounts that pass to whoever proves the e-mail: `..._no_other_way_in` plus `..._password_only` |
| `guests_holding_contact` | 6 | guest rows with a contact; `--json` says verified or not |
| `would_lose_phone_inactive`, `would_lose_email_inactive` | 5, 6 | inactive guest rows with an unverified contact, also in the count without the suffix: released and left |
| `refused_phone_inactive`, `refused_email_inactive` | 5, 6 | every other inactive account with the contact, proved or not: its proof is refused until an operator acts |
| `guests_holding_contact_inactive` | 6 | the inactive ones among `guests_holding_contact` |
| `erased_accounts` | 6 | rows an erasure left (inactive, `deleted-<id>` with the address `deleted-<id>@deleted.invalid` and no phone), whatever their verified flag: in no other count, nothing to do |
| `self_merged_ledger_rows` | 6 | `UserMerge` rows with one id on both sides: accounts removed by earlier releases |
| `privileged_with_unverified_contact` | 7 | administrators to verify before they sign in by code |
| `memberships_without_sso_subject` | 8 | members never seen by SSO, with an unverified e-mail |
| `issued_logins_with_unverified_email` | 9 | issued accounts with an unverified e-mail |
| `organizations_without_domain` | 11 | organisations that vouch for no mailbox |
| `sso_members_unverified_outside_domain` | 10, 11 | SSO members their organisation does not vouch for |
| `sign_in_names_to_release` | 13 | accounts that would sign in through a `ReleasedLogin` |
| `usernames_equal_to_unverified_contact` | 13 | usernames that would be replaced |

### Wrong OTP codes — 400, then 422 **or** 423, and which one is not a coin flip

Two independent limits guard `POST /{email,phone}/verify/`. They have different keys, different counters and different durations, and the one a caller meets is decided by **how the guesses were spread**, not by how many there were. Consumer docs that listed `error.422.blocked` and `error.423.account_locked` side by side as alternatives for "too many wrong codes" left clients with no rule to render; this is the rule.

| Answer | Limit | When | Duration |
|---|---|---|---|
| `400 error.400.invalid_code_attempts` (`params.attempts_remaining`) | — | the code in hand still has budget; `attempts_remaining` = min(the code's remaining budget, failures left before the next lockout tier) | — |
| `422 error.422.blocked` (`params.retry_after_minutes`) | the code's **own** attempt budget, stored inside the code entry | the `OTP_MAX_ATTEMPTS`-th wrong guess (default 5) against a **single** code: the code is destroyed and the identifier blocked | `OTP_BLOCK_DURATION`, default 600 s |
| `423 error.423.account_locked` (`params.retry_after_minutes`) | the **cross-code** failure counter (`security.services.LockoutService`, `LOCKOUT_WINDOW`, default 1 h from the first failure) | a `LOCKOUT_THRESHOLDS` tier (default 5 / 10 / 20 failures) reached over **re-requested** codes | the tier's duration (default 15 min / 1 h / 24 h) |
| `503 error.503.verification_unavailable` | either store | the store could not answer — nothing was checked | — |

**The two counters are separate settings and the 400 reports the nearer one.** `OTP_MAX_ATTEMPTS` bounds one code; `LOCKOUT_THRESHOLDS` bounds an identifier across codes. A host that raises only `OTP_MAX_ATTEMPTS` still meets 423 at the first lockout tier, so `attempts_remaining` is the smaller of the two (`LockoutService.clamp_remaining`): with `OTP_MAX_ATTEMPTS=100000` and default tiers the first wrong code reports 4, not 99999. To really widen the budget, raise the `LOCKOUT_THRESHOLDS` tiers as well. Emptying them is a deliberate choice for a deployment whose password doors are off: the lockout is the only throttle `/password/login/` and `/token/` have (`stapel_auth.W018`). On defaults and a single code the two numbers coincide, so the answer is unchanged.

With the defaults, why burning one code's budget lands on 422 and never on 423: the cross-code counter only advances on guesses that were actually *checked*, and the guess that spends the budget comes back `BLOCKED` instead — so a single code's five wrong guesses leave the counter at four, one short of its first tier. Reaching 423 takes a fresh code (a new budget, the same counter). Defaults make the two limits five apiece, which is why production could answer either.

While a 423 lock stands it is checked **before** the code, so the endpoint answers 423 without looking at the code at all; a 422 block is checked inside the code store, and also refuses new sends — as `429 error.429.rate_limit` while the 30-second resend cooldown is still running, and as `422` once it is clear. A successful verification clears both the counter and the lock.

Pinned end to end by `tests/test_otp_wrong_code_ladder.py`, which asserts the behaviour *and* that `docs/schema.json` declares every one of these statuses on the operation.

### `OtpSentResponse.target` is masked, always

The 200 body of `POST /{email,phone}/request/` carries `target` so a client can render "code sent to `u***@example.com`" — it is a **reminder of which contact was used, never an echo of the contact**. Masking lives in `otp.serializers.OtpSentResponseSerializer.to_representation` (via `utils.mask_target`), not only in the views: six views across four modules build this DTO, and a promise kept by whichever call sites remembered is not a promise. The mask is idempotent, so a producer that masks with its own renderer keeps it. E-mail → first character + `***` + `@domain`; phone → country code + `*** ***` + the last four digits in pairs.

### Erasure, table by table

`erasure.erase_subject`, for one account. After a completed closure no row names the person's e-mail or phone (exceptions below the table), and none holds their id beside an IP address or a user agent (`tests/test_erasure_leaves_no_trace.py` reads every model of the package).

| Table | What the erasure does |
|---|---|
| `user_sessions`, `user_session_access_tokens` (cascade), `refresh_token_tracker` | deleted |
| `login_attempts` | deleted: rows under the account's id, the ids of guests merged into it, its e-mail (any letter case), its phone (by its digits), and a contact it had before a completed change; for a contact only the rows of the time the account held it (below). The data export lists the same rows. Nothing in this package limits sign-ins by this table (the lockout keeps its own counters in the cache), so no blanked row is kept |
| `auth_audit_log` | deleted: the account's rows, and rows of no account that belong to one of its sessions or carry one of the same contacts, within the same time, as the name typed at a refused sign-in. A row with the exact username of another account stays, even when that username reads like the phone |
| `authenticator_change_requests`, `totp_devices`, `passkey_credentials`, `linked_oauth_accounts`, `verification_preferences`, `auth_released_logins`, `auth_signup_attribution`, `sso_org_memberships`, `staff_role_assignments` (held roles) | deleted |
| authorization server: connections with their mints and activity, open consent pages | connections are ended (what they minted is revoked), then deleted; pages deleted |
| `staff_role_assignments.assigned_by` | kept: the role is another person's; an id, no contact, no device |
| `auth_user_merge` | kept: two ids, a time and a door; other services resolve ids by it |
| `auth_user_signup` | kept: the id and the sign-up time, so that `user.signed_up` is not sent twice |
| pending revocations of the authorization server | kept until written or expired: a token id, no user |
| `sso_organizations`, `sso_configs`, `service_api_keys`, redeemed codes, consumed access records | no person in them |
| rows of another account that mention the same contact (its own changes, links, audit) | kept: they are that account's, and go with it |
| the user row | not this package's: stapel-gdpr anonymizes it (`PRIMARY_IDENTITY_ERASURE`) |

**Since when an account held a contact.** The completed change that gave it; without one, the first sign-in or confirmation by a code sent to it; without that, the sign-up (a contact that came with a password, a provider or an operator). In any case after the last completed change in which another account gave the contact up. It ends with the completed change that gave it up. Rows from outside that time may be another person's: they are neither deleted nor exported.

Not found by an erasure:

- a refused sign-in from before the first recorded use of the contact by the account: before the code that signed it up or confirmed the contact was accepted, wrong codes included. An account registered with a password that confirmed the contact by a code later counts from the code;
- a refused sign-in typed with the username. A username is free text and may be another person's name or contact;
- a refused sign-in under a contact the account lost without a completed change, because somebody else proved it;
- an audit row of a guest that was merged away. The merge removed its user id, and nothing in the row says whose it was;
- a refused sign-in under a phone that was typed without its country code (`312 555 0142`, `8 912 …`), with an extension, with a bracketed trunk zero (`+44 (0)20 …`), with letters or with digits other than 0-9. The password doors record the name as it was typed, and such a spelling does not say whose number it is. Found are the digits with the country code, in any usual punctuation, after `+`, `00` or nothing.

`erase_subject` is not one transaction by itself. The subscribers of `gdpr.erasure.requested` and `user.deleted` run it in one; the in-process provider (`AuthGDPRProvider.delete`) does not. `login_attempts` and `auth_audit_log` are emptied together in either case, because each says since when a contact was held; the other tables follow one by one. After an interruption a repeat deletes what is left.

### Celery beat schedule

`tasks.py` defines `sweep_expired_sessions` (announces `user.session_expired`, above) and three periodic tasks the **delayed** (14-day, no-old-channel-proof) authenticator-change strategy depends on end-to-end — `send_change_notifications` (day-1/7/13 emails/SMS to the old contact — or, for `change_type='totp'`, the user's current verified contact, since TOTP has no "old address"), `execute_pending_changes` (flips the email/phone, or force-disables the TOTP device, once `scheduled_at` is reached), `cleanup_expired_requests` (closes delayed changes past their limit with a notice, and marks >30-day abandoned requests `EXPIRED`). No new beat entry was needed for TOTP — it reuses these same three tasks by `change_type`. Installing this app does **not** wire a host's `celery.py` — with no beat entry, a `PENDING` delayed change just sits there: no notifications, and it never applies. This is a fork-free extension point the same way OAuth providers and verification factors are: a **discoverability + documentation** contract, not auto-wiring (auto-editing a host's celery config is a scaffold concern, out of scope for a library).

`stapel_auth.BEAT_SCHEDULE` (also importable as `stapel_auth.tasks.BEAT_SCHEDULE`) is the single source of truth for the four task names + intervals — merge it into your own `CELERY_BEAT_SCHEDULE`:

```python
# celery.py (or wherever your project defines CELERY_BEAT_SCHEDULE)
from stapel_auth import BEAT_SCHEDULE as AUTH_BEAT_SCHEDULE

app.conf.beat_schedule = {
    **app.conf.beat_schedule,  # your own project's periodic tasks, if any
    **AUTH_BEAT_SCHEDULE,
}
```

| Task | Interval | Why |
|---|---|---|
| `send_change_notifications` | hourly | Needed while a delayed change is offered (TOTP removal, or `AUTH_DELAYED_CONTACT_CHANGE`). Cheap query; keeps day-1/7/13 notifications from lagging a full day behind the actual threshold |
| `execute_pending_changes` | every 5 min | Needed with the row above, never without it: the notices are what lets an owner cancel. This is what applies the change at `scheduled_at` — a coarser interval leaves it applied-but-not-yet-executed for longer |
| `cleanup_expired_requests` | daily | **Required.** Without it an abandoned request stays `PENDING`, and expired `ReleasedLogin` rows are kept (they stop working either way) |
| `sweep_expired_sessions` | every 10 min | **Required.** Bounds how long per-session state elsewhere (push device rows) outlives an expired session; one bounded, idempotent batch per run |

Required means: whenever a sign-in door is open, whatever else is configured (`stapel_auth.W019` warns when one of the two is in neither `CELERY_BEAT_SCHEDULE` nor the celery app's `beat_schedule`; it matches the task name and stays silent under django-celery-beat or another scheduler). The scaffold does not wire any of them.

`execute_pending_changes` and `send_change_notifications` first reject phone/e-mail requests without a proved new value, then requests of any kind overdue by more than `DELAYED_CHANGE_MAX_OVERDUE_DAYS`, and only then apply or announce anything. What is left is applied only after its day-13 warning, so a schedule wired late warns first and applies a day later, whether or not `cleanup_expired_requests` ever ran. `cleanup_expired_requests` starts with the same rejection, so it does not matter which task runs first. A TOTP removal follows the same rules since 0.58.1; only the proof rule and the axis are not about it. Its notices go to the account's verified e-mail, else its verified phone; without one nothing counts as sent, and the removal lapses at the limit.

**Before the beat entries are started on a host that had none**, and after a schedule stood still, look at what is waiting: `manage.py auth_pending_changes [--kind phone|email|totp] [--older-than DAYS] [--user ID] [--stale] [--json]` lists the pending delayed changes (ids, dates, counts; no phone or e-mail) and changes nothing; `--apply` cancels what the same filters list and needs at least one of them. The account is not told of a cancellation; it is told when the tasks close a request. Exit codes: 0; 3 when a listed request is past its date (dry run only); 4 before `migrate`; 1 for wrong arguments.

The **instant** strategy (old-channel OTP proof, applied synchronously in the request) does not depend on beat at all — only the delayed strategy does.

**Celery is optional** (`pip install 'stapel-auth[celery]'`, included in `all`). Without it the four functions in `tasks.py` are plain callables (schedule the three above with whatever scheduler you run) and the login alert is evaluated inside the sign-in request; `stapel_auth.W014` says so at `manage.py check`. With it, a broker that refuses the enqueue (down, unreachable, an unconfigured default app on a non-main thread) degrades to the same in-request evaluation. Either way a sign-in never fails because of the alert.

### Swappable models

| Model | Mechanism | Notes |
|---|---|---|
| User | Django's standard `AUTH_USER_MODEL` | stapel-auth references the user only via `settings.AUTH_USER_MODEL` / `get_user_model()`. Subclass `AbstractStapelUser` (stapel-core, `django/users/models.py`) in your app and point `AUTH_USER_MODEL` at it — expected fields: `email`, `phone`, `is_email_verified`, `is_phone_verified`, `auth_type`, `oauth_provider`, `oauth_id`, ... |
| Re-registration hash | `STAPEL_AUTH['REREGISTRATION_MODEL']` dotted path | Lazy import in `gdpr.py`; default targets stapel-gdpr but any model with a compatible interface works |

There are no `STAPEL_AUTH_*` swappable-model settings — all other models (`UserSession`, `TOTPDevice`, `PasskeyCredential`, `AuthAuditLog`, `Organization`, `SSOConfig`, `VerificationPreference`, ...) are concrete (`models.py`).

### OAuth providers (dotted paths)

Base class + registry live in `stapel_core.oauth` (`OAuthProvider`, `register_provider`, `_registry` re-exported here as `PROVIDER_REGISTRY`). Built-ins (`oauth_providers.py`, registered from `apps.py ready()` per `OAUTH_PROVIDER_CLASSES`): `google`, `github`, `zoom`, `facebook`, `apple`, `twitter`, `yandex`, `vk`, `sber` (+ `test` in `DEBUG`).

Add a provider without forking — subclass in your app and either append its dotted path to `STAPEL_AUTH['OAUTH_PROVIDER_CLASSES']` or call `register_provider(MyProvider())` from your own `AppConfig.ready()`. Credentials go in `STAPEL_AUTH['OAUTH_PROVIDERS'][<id>]`.

Enterprise SSO (SAML/OIDC) is configured **per organization in the database** (`Organization` / `SSOConfig` models, admin CRUD at `/sso/orgs/...`) — no code change or setting needed to onboard an IdP.

### Serializer seams

Every user-facing API view mixes in `SerializerSeamsMixin` (`utils.py`) and declares `<purpose>_request_serializer_class` / `<purpose>_response_serializer_class` class attributes; handler bodies only instantiate via the generated `get_<purpose>_serializer_class()` getters. To change a payload shape (extra fields, branding, validation), subclass the view, override the attribute (or getter), and mount your subclass via the URL factories:

```python
class MyMagicLinkViewSet(MagicLinkViewSet):
    response_serializer_class = MyResponseSerializer
```

Coverage: `otp/views.py` (AuthViewSet, AuthenticatorChangeViewSet), `password/views.py`, `mfa/views.py` (TOTPViewSet, PasskeyViewSet), `sessions/views.py`, `qr/views.py`, `magic_link/views.py`, `verification/views.py`, `security/views.py`, `admin/views.py`, `openid/views.py`. (Not yet seamed: `sso_views.py` — see anti-patterns / upstream.)

#### The seam is also what answers `OPTIONS`

Every viewset here is a `GenericViewSet` whose serializers are per-action seams, so none of them set `serializer_class` — and `GenericAPIView.get_serializer_class` answers a missing one with `AssertionError`, which is not an `APIException` and so escapes `stapel_exception_handler`. DRF's `SimpleMetadata` builds its `actions` block by instantiating the view's serializer, so until 0.35.0 **`OPTIONS` on every route this package mounts was a 500 with a traceback** — visible on the two pre-auth routes (`anonymous/`, `token/refresh/`, which are also what a cross-origin client's CORS preflight hits before it can sign in) and hidden behind a 401 everywhere else.

`SerializerSeamsMixin.get_serializer_class()` derives the answer from the seams instead of asking each viewset to declare it: the request serializer of the **action being dispatched** (`<action>_request_serializer_class`, then `<action>_serializer_class` for an action already named `…_request`), then the view-wide `request_serializer_class` / `serializer_class`. On an `OPTIONS` request DRF pins `self.action` to the literal `"metadata"`, so the action is read out of the router's `action_map` against the verb the metadata pass is asking about. An action that reads nothing off the body — or a seam holding a `drf_spectacular` proxy, which documents a union of bodies but cannot be instantiated — answers `EmptyRequestSerializer`: "no declared fields", which is true.

`tests/test_options_metadata.py` is the gate, and it is a gate for the class: it walks the mounted URLconf, sends a real `OPTIONS` at every pattern (anonymous **and** as a staff user, because an anonymous sweep never reaches the metadata code on an authenticated route) and fails on any 5xx.

### Verification factors (step-up)

Mechanism (`@requires_verification`, challenge/grant stores) lives in `stapel_core.verification`; this module registers concrete factors at startup (`apps.py ready()` → `register_factor`, idempotent per id). Factors (`verification_factors.py`): `otp_email`, `otp_phone`, `totp`, `passkey` — interchangeable, any one closes a challenge. Endpoints (`urls.py: get_verification_urls`, always on): `GET /verification/<challenge_id>/`, `POST .../initiate/`, `POST .../complete/`, `GET|PUT /verification/preferences/`.

Host projects add factors **without touching this repo** via `STAPEL_VERIFICATION['EXTRA_FACTORS']` (dotted paths, stapel-core `verification/conf.py`) — same escape-hatch pattern as OAuth providers. Per-user opt-in/out is stored in `VerificationPreference` and served to core via the `auth.verification.policy` function.

### Events & functions (comm surface)

Emitted events (`stapel_core.comm.emit`, transactional outbox; schemas in `schemas/emits/`):

| Event | Payload | When |
|---|---|---|
| `user.registered` | `{user_id, auth_type, email, avatar_url}` (`events.py: UserRegisteredPayload`) — `avatar_url` is `User.avatar` (OAuth only today), `null` otherwise | First successful auth of a new account (`otp/views.py: _notify_user_registered`) — profile/workspace creation is done by subscribers |
| `user.signed_up` | `{user_id, auth_type, registered_at, was_guest, is_staff, ad_consent, consent_source, signup_context?}` (`events.py: UserSignedUpPayload`) | A self-serve sign-up completed — fresh account or promoted guest — once per account, ever (`signup.py: notify_user_signed_up`). Not a second `user.registered`: see *The sign-up milestone* |
| `user.created` | the JWT claim set: `{user_id, username, email, phone?, auth_type?, is_anonymous?, is_staff, is_superuser, is_active, staff_roles?}` (`events.py: UserProjectionPayload`) | An identity row was born, whoever wrote it — a `post_save` observer (`user_projection.py`), not a call site. See **The user projection** below |
| `user.updated` | same payload (the full claim set, not a delta) | A projected field of an existing row really changed. A re-save with no change, and any write whose `update_fields` cannot touch a projected field, emit nothing |
| `user.merged` | `{from_user_id, into_user_id, reason}` (`events.py: UserMergedPayload`) | A guest account was folded into an existing one on sign-in and the guest row DELETED (`otp/services.py: merge_anonymous_into`). Consumers re-parent every row they own from `from_user_id` onto `into_user_id`, idempotently — the opposite instruction to `user.deleted` on the same tables, which is why `stapel_core.lifecycle.E001` fails an app that answers only the delete half. Emitted in the same transaction as the ledger row and the delete. `reason` is `anonymous_promotion` on every path today: it does not distinguish them, and `UserMerge.source` is where that distinction is kept |
| `user.account_claimed` | `{user_id, kind, claimed_at}` (`events.py: UserAccountClaimedPayload`) | An account passed to the person who proved its unproven contact (`accounts.claim_by_proof`), in that transaction. Consumers drop what was set up under this user before `claimed_at` and still delivers or grants something; list in *Anchors and proof* |
| `user.contact_released` | `{user_id, kind}` (`events.py: UserContactReleasedPayload`) | An account lost a contact it had never proved, because somebody else proved it (`accounts.release_contact`), in that transaction. No contact in the payload |
| `user.session_created` | `{user_id, session_id, device_type, ip_address?, created_at}` | A session row was created (`SessionService.create`), in its transaction |
| `user.session_revoked` | `{user_id, session_id}` | A session was ended by an action — sign-out, per-session revoke, revoke-all, admin, refresh-token reuse (`SessionService.revoke_*`); once per session |
| `user.session_expired` | `{user_id, session_id, expired_at}` | A session reached `expires_at` unrevoked; announced once by the expiry sweep (`SessionService.announce_expired`, task `sweep_expired_sessions`, every 10 min, at most 500 rows a run, oldest first), some minutes after the fact. A sibling, not `session_revoked` with a reason: revocation is a security signal expiry is not, and consumers' copies of the revoked schema refuse extra fields. Per-session state elsewhere subscribes to both |
| `staff.role.assigned` | `{user_id, role, staff_roles, actor_id}` (`events.py: StaffRoleAssignedPayload`; `staff_roles` = full list **after** the change) | A staff role was assigned (`staff_roles.py: assign_staff_role` — admin, API, or direct service call). Audit stream for eventstore/notifications (admin-suite §3.8) |
| `staff.role.revoked` | `{user_id, role, staff_roles, actor_id}` (`events.py: StaffRoleRevokedPayload`) | A staff role was revoked (`staff_roles.py: revoke_staff_role`) |
| `user.deactivated` | `{user_id, reason?, actor_id?}` (`events.py: UserDeactivatedPayload`) | The account's `is_active` really went `True → False` — administrative, **reversible**, **not** a GDPR erasure. Emitted by the observer in `activation.py`, so the admin checkbox and a management shell announce it too; re-saving an already-deactivated user emits nothing |
| `user.reactivated` | `{user_id, actor_id?}` (`events.py: UserReactivatedPayload`) | `is_active` went `False → True`. Mandatory mirror: a consumer that suspended state on `user.deactivated` lifts it here |
| `user.connection_created` | `{user_id, connection_id, client_id, client_host, client_name, client_verified, redirect_host, scopes, resources, consented_at, activated_at, absolute_expires_at, language?}` (`events.py: UserConnectionPayload`) | An OAuth authorization-server connection became active: its authorization code was exchanged (not at consent), in that transaction (`oauth_server/connections.py: activate`). Ids and display strings only: no address, user agent or token material |
| `user.connection_ended` | same, plus `{ended_at, reason, actor_id?}` | A connection that had been active ended, once (`connections.end_connection`); `reason` is one of the end reasons in the authorization-server section |
| `gdpr.section.erased` | `{owner: "auth", subject_type, subject_key, correlation_id, receipt_id, counts}` | The erasure receipt, emitted **inside the erase's transaction** by the subscriber `register_gdpr_owner` built (`erasure.py`). `receipt_id` is derived (`auth:account:<key>:<correlation_id>`), so a redelivery mints the same one |
| `gdpr.owner.alive` | `{owner: "auth", subject_types: ["account"], correlation_id}` | Answer to `gdpr.owner.probe`, from the same subscriber that erases — which is what makes it evidence the erasure path is *consumed*. Until 0.25.0 nothing answered and owners-health read `auth: alive=false` |
| `notification.requested` | via `stapel_core.notifications.request_notification` | All outbound mail/SMS, with a `dedup_key` that names the event (one issued code, one link, one notice of one change request, one session), so a request delivered twice is sent once and a new event is not held back (no key: `totp_enabled`, `totp_disabled` and `all_sessions_revoked` when their audit row was not written, and a code sent by a `_deliver` override that sends by itself: call `super()._deliver` or pass your own key): types `otp_code`, `magic_link_login`, `new_device_login`, `suspicious_login`, `all_sessions_revoked`, `welcome`, `auth_change_requested` / `_reminder` / `_urgent` / `_completed` / `_rejected`, `auth_contact_released` (`change_type`). `auth_change_rejected` and `auth_contact_released` need stapel-notifications `>=0.36.0` (an older one logs and drops them); they are sent to one contact the account holds at that moment and has verified (`accounts.contact_held_now`): for a change, of the kind being changed, else of the other kind. An unverified contact may be somebody else's, so with no verified one nothing is sent. They carry no `user_id`, because with one the consumer fills the other channels from its own copy of the contacts. Every notice is a `request_notification` call, and so an event id, of its own. Templates live in the notifications service — copy changes are **not** an auth fork |

Provided functions (`functions.py`, registered in `ready()`; schema in `schemas/functions/`):

| Function | Payload → Result | Consumer |
|---|---|---|
| `auth.verification.policy` | `{user_id}` → `{disabled_scopes, enabled_scopes}` | `stapel_core.verification.policy.get_user_policy` (cached core-side) |
| `auth.provision_user` | `{username, password?, email?, display_name?, first_login_policies[]}` → `{user_id, generated_password?}` \| `{error}` | stapel-workspaces `POST <ws>/members/provision`. `first_login_policies` is a **set of independent demands** since 0.17.0 (#90) — `password_change` and `mfa_enroll` compose; the old single `first_login_policy` string cleared whichever flag it did not name. The singular key is still read when the plural one is absent (deprecated). Neither key present is a structured 400, not an empty set. An `email` another account has, or a pending change reserves, is not stored: the login is created without it and the answer does not say so |
| `auth.apply_first_login_policies` | `{user_id, policies[]}` → `{applied[]}` \| `{error}` | stapel-workspaces invitation accept, applying the org's `provisioned_user_policies` (0.17.0, #90). **Additive, never subtractive**: the flags are per-ACCOUNT while the callers are per-ORG, so subtraction would let one tenant lower another's bar. A policy already outstanding, or an `mfa_enroll` against an account that already carries a strong factor, is skipped and not reported as applied |
| `auth.mfa_status` | `{user_id}` → `{has_strong_mfa, factors[]}` | stapel-workspaces `require_mfa` enforcement sweep |
| `auth.admin_reset_password` | `{user_id, password?, first_login_policies?, actor_id?, reason?}` → `{generated_password?, sessions_revoked, first_login_policies_applied[]}` \| `{error}` | stapel-workspaces `POST <ws>/members/<uid>/password/reset` (0.18.0, #110). Everything that makes a reset safe lives behind this Function rather than in the caller: the target's sessions are revoked (a reset that leaves them standing recovers nothing), the new password is temporary by construction (`first_login_policies` defaults to `['password_change']`), and the ordering actor lands on `AuthAuditLog` (`via: admin_reset`). A **staff/superuser target is refused** with `error.403.privileged_account` — org administrator is a role inside one workspace, staff is a role over the deployment, and the first must never be a route to the second; the caller does not know who is staff, so the boundary is held here |
| `auth.resolve_merged_user` | `{user_id}` → `{user_id, merged, merged_at, source}` | Any consumer reconciling ids it holds against the merge ledger. `user.merged` is the instruction and this is the **record**: a service deployed after a merge never saw the event, a consumer whose handler was broken while it aged out of the stream cannot ask what it missed, and the guest row — the only other place the mapping lived — was deleted in the merge's own transaction. Follows the whole chain, not one hop (a guest merged into an account that was itself later merged returns the END), and an id that was never merged comes back unchanged with `merged: false`, so it is safe to call on every id rather than only suspected ones |
| `auth.issue_login_grant` | `{email, verified_email?, create_if_missing?, language?}` → `{grant_token}` | stapel-workspaces invitation claim (unregistered invitee). The token is a credential — never logged |
| `auth.signup_attribution` | `{user_id}` → `{user_id, click_id, click_id_type, captured_at, utm{}, landing_ref, created_at, updated_at}` \| `null` | Whatever knows an account became a paying one (billing, a subscription job), reporting that conversion offline to the ad platform weeks after the browser that produced the click is gone. A Function and not an endpoint on purpose: the caller is a service, and a front end has no use for the click identifier and every reason not to hold it. `click_id`/`click_id_type` are both blank on a tags-only record (channel known, nothing to upload offline — a different fact from no row at all). `null` is the **ordinary** answer — most accounts have no attribution — and must be read as "nothing to upload", never as "look it up somewhere else"; an unparseable `user_id` answers `null` too, so an unknown id cannot look like an outage |
| `auth.user_projection` | `{user_id}` → `{found, user?}` | The pull half of the user projection (0.34.2), for a consumer that names a second user it has never met and cannot wait for `user.created` to have already arrived — the account may predate the consumer, or the handler may have missed the fact while it aged out of the stream. `user`, when present, is exactly `projection_payload(user)` (`serialize_user_to_jwt_data` verbatim) — the same payload the event carries and `get_or_create_user_from_jwt` materialises a shadow row from, so mirroring on first contact and mirroring from the event never drift. `found: false` for an id nobody ever issued, one an erasure has since deleted (the row is gone either way, so the two cases are rightly indistinguishable), and any malformed id — never raised. A **deactivated** account still has a row: it answers `found: true` with `is_active: false` in the payload, and this Function does not act on that flag itself — the caller's own gate does, the same division `get_or_create_user_from_jwt` already holds for a token's own claim |

Consumed events (schemas in `schemas/consumes/`, documentation — the authoritative copy is the emitter's): `gdpr.erasure.requested` and `gdpr.owner.probe`, plus the deprecated `user.deleted` (stapel-gdpr emits it beside the request until its 0.6.0 and it runs the same `erase_subject`, so deleting the handler deletes no erasure logic) — subscribed unconditionally in `ready()`, in every mode. Also `gdpr.export.requested` / `gdpr.delete.requested`, only in microservices mode, via `manage.py consume_gdpr` (`management/commands/consume_gdpr.py`, service name `auth`). stapel-auth calls no other module's functions.

### The user projection — the seam for services that FK users

**The problem it solves.** Every Stapel service keeps its own `users` rows,
and until now they were filled from exactly one place: `JWT_CREATE_USERS_FROM_TOKEN`
in `stapel_core.django.jwt.utils`, which materialises a row for *the subject
of the token being verified*. One user per request — the one holding the
token. A flow that **names a second user the service has never seen** has
nothing to hang a foreign key on: stapel-chat's `participant_ids` (a buyer
opening a thread with a seller who has never opened chat), an assignee, a
recipient, a mention. The insert dies on a foreign key violation and a
well-formed request gets a bare 500.

**The shape.** Not "let every service invent a user row when it needs one" —
that is N silent mirrors with N different truths, and the mirror outlives
the account it copied. The owner publishes the fact once and consumers
project it: `user.created` / `user.updated`, through the transactional
outbox, applied by a component this module ships.

| Half | Where | What it is |
|---|---|---|
| Owner (emit) | `user_projection.py`, wired in `AppConfig.ready` | A `pre_save`/`post_save` pair on `AUTH_USER_MODEL`. Every birth path announces — OTP verify, password register, OAuth resolve, SSO, `auth.provision_user`, the login-grant mint, `POST /anonymous/`, `POST /admin-users/`, and a host's own `createsuperuser`, data migration or shell |
| Consumer (apply) | `stapel_auth.projection` — a Django app with **no models and no migrations** | `@on_action("user.created"/"user.updated")` handlers that upsert the local shadow row |

Installing the consumer in a service:

```python
INSTALLED_APPS = [
    ...,
    "stapel_auth.projection",   # NOT "stapel_auth" — no auth tables land here
]
```

and nothing else: the two topics are ordinary Actions, so the service's
existing `manage.py consume_actions` worker picks them up. The handler is
inert wherever `JWT_CREATE_USERS_FROM_TOKEN` is `False`, which is precisely
how the identity owner already declares "my `users` table is the original,
not a copy" — installing the app there is a no-op rather than a duplicate
writer.

**Why the two writers cannot diverge.** The payload is not a designed field
list. It is `stapel_core.django.jwt.utils.serialize_user_to_jwt_data(user)`
verbatim — the same function that builds the claims a shadow row is
otherwise made from — and the consumer applies it with
`get_or_create_user_from_jwt`, the same function the JWT middleware applies a
token with (for an active account; the status is decided first, see below). Token-driven creation and event-driven creation are *the same two
functions reached two ways*; a claim added to one is a claim added to both,
and `schemas/emits/user.created.json` is `additionalProperties: false` so a
claim added without the schema fails every emit immediately.

The handler passes `source="event"` where stapel-core takes it (0.107.5): core
applies guest status and privileges from an event as sent, and from a token only
as far as a token may decide them.

**Idempotency** falls out of the same choice: `get_or_create_user_from_jwt`
is a get-or-create that field-syncs an existing row, so a redelivered event,
a full replay, and a row this service already minted from a JWT all end in
one row with the same values.

**The account's status.** An event is the issuer's own statement, so its
`is_active` overrides the copy's in both directions (a token's claim never
does). `projection/handlers.py` decides this before core's writer runs:

| Copy | Payload | Result |
|---|---|---|
| erased, nothing personal left | any | nothing |
| erased name or address, the rest refilled | erased shape | anonymised again |
| erased name or address | any other | `is_active` off if the payload says so, privileges only removed, no identity |
| any other | erased shape | the copy is anonymised |
| none | erased shape, or inactive | nothing; no row is inserted |
| any | inactive | `is_active` off, privileges only removed, no identity |
| any | active, while the issuer's revocation store says deactivated or deleted | nothing: the event is older |
| inactive | active | `is_active` on, privileges only removed, no identity |
| inactive | no `is_active` | nothing |
| active or none | active, or no `is_active` | core's get-or-create and field sync |

An inactive payload never raises, so it is never retried or parked. Known
limit: events carry no per-user version, so event order is not guaranteed. An
old event replayed out of order can still move a copy's status, or put an older
address on an active copy, until the next event. Do not replay parked `user.*`
events; purge them and announce the accounts they were about on the issuer
(`user_projection.replay()` with the selected ids). A copy that
missed a reactivation stays inactive, whatever a token says: save the account
with its flag on the issuer (that lifts the store entry), then announce it with
`user_projection.replay()`.

**What to alert on.** An event the projection did not apply is logged at
WARNING by `stapel_auth.projection.handlers`, with a stable first word, and
counted on `stapel_auth_user_projection_unapplied_total` (stapel-core's metrics
facade, default namespace) under the same word as `reason`:

| Key | When | The copy |
|---|---|---|
| `user_projection_event_ignored` | the event is not inactive, the revocation store says deactivated or deleted | may miss a reactivation; harmless if the event is old |
| `user_projection_store_unreadable` | the store could not be read | unchanged; the event is retried, then parked (`bus_dlq_total`) |

The dry run below measures the same thing offline.

**Repairing the copies.** `manage.py reconcile_user_activation`; nothing is
written to a database without `--apply`, and no service calls another.
`JWT_CREATE_USERS_FROM_TOKEN` must be declared; "issuer" is a service with it
off and `stapel_auth` installed, "with copies" one with it on and without
`stapel_auth`. Anything else is refused. The event handler asks the same
`projection.copies.holds_copies()`, which also answers for an undeclared
setting: with `stapel_auth` installed the users are the originals, and events
leave them alone. With `stapel_auth` installed and the setting on, the command
refuses but events are still applied to the originals: declare `False` there.

| Where | Arguments | What |
|---|---|---|
| issuer | `--export FILE [--guest-flag]` | `id,is_active,erased` of every account (no contact, no name); with the flag also `is_anonymous,auth_type`, in a file that a service before 0.58.0 refuses |
| issuer | `--end-inactive-sessions [--apply]` | revokes live sessions of accounts that are inactive |
| issuer | `--restore-registered [--apply]` | counts accounts marked as guests that did register: `to_restore`, by evidence (`sign_up_record`, `verified_contact`, `oauth_identity`; one account can have several), and the `inactive` ones, which it leaves; `--apply` clears the mark through the model, account by account, so `user.updated` is emitted. No `user.signed_up` |
| each service with copies | `--status FILE --guest-flag [--confirm-guests] [--apply ...]` | the row below, then the guest flag: `to_registered` and `auth_type` are written; `to_guest` only with `--confirm-guests`; `skipped` is erased or inactive, here or in the file |
| each service with copies | `--status FILE [--apply [--allow-stale] [--confirm-bulk]] [--actor NAME]` | counts, then writes: `activate`, `deactivate`, `erase` (anonymised), `unchanged`, `held` (the file says active, the revocation store says ended: left alone), `absent` (no copy here, none is made), `unlisted` (a copy the file does not name: left alone) |
| each service with copies | `--inspect-events FILE [--status FILE]` | counts parked events (a JSON array or one JSON event per line) by what to do with them; never writes |

`--ids` adds the id of every copy that differs to a dry run of `--status`; no
e-mail and no name.

A service that does not install `stapel_auth.projection` hears no `user.*`
event: its copy of a deactivated account keeps `is_active` on, while the account
guard, which reads the issuer's revocation store, refuses that account's
requests. Do not read `is_active` of the copy there as the account's status.

An applied run locks the rows, decides again under the lock, can be repeated,
and prints and logs (WARNING, `stapel_auth.projection.reconcile`) one audit
line with who, when and the counts. The file is a snapshot: export right before
applying. `--apply` refuses a file older than 24 hours, dated in the future or
undated (`--allow-stale`), and a run that would deactivate or erase more than
10% of the copies (`--confirm-bulk`); the dry run says so in advance. A row that
is both active and erased refuses the file.

**An account that is a guest again.** A token issued to a guest says so until it
expires, and stapel-core writes the claim to the row. The issuer keeps what it
stored (`accounts.keep_stored_identity`); rows turned back by an earlier release
stay until they are repaired, and a guest can be merged away. The issuer first:
`--restore-registered`, look, `--apply`. Then the copies: each repaired row has
announced itself, `emit_user_projection` announces all of them, and
`--status FILE --guest-flag` with a fresh export shows what is left. Until a
service runs stapel-core 0.107.5, which stops a token from turning an existing
account back into a guest, an old token that is still valid can undo its copy
again, never the issuer's row: repeat the comparison there once the tokens
issued before the upgrade have expired.

**Backfill.** The observer only sees writes made after it is installed, so
accounts that predate the release are invisible to a consumer's table — the
difference between "new users can be named in a chat" and "users can be named
in a chat". Run `manage.py emit_user_projection` in the identity owner once
the consumers are listening (`--since`, `--dry-run`; `user_projection.replay()`
programmatically). It is also the repair for a `QuerySet.update()`, the one
write model signals cannot see.

**Outbox discipline, not best-effort.** `user.registered` is a milestone and
is swallowed on failure — a signup must not depend on a listener.
`user.created` is the opposite kind of fact: foreign keys resolve against it,
so it commits with its row or not at all. That couples the user write to a
*database* write, not to a broker: the outbox row lands in the same
transaction, and delivery is somebody else's retry.

**Not the `Projection` primitive.** `stapel_core.comm.Projection` materialises
a read-only `ProjectionModel` side table. A shadow user row is not a read
model — it is the row other tables' foreign keys point at — so this seam
writes `AUTH_USER_MODEL` directly and takes its idempotency from the
get-or-create instead of a sequence column.

**Deletion is not here.** An erased account is announced by `user.deleted`
(stapel-gdpr) with its own consumers; `user.updated` carrying `is_active:
false` is a suspension, and the two must never be conflated (see below).

### Account activation — `active` / `suspended` / `deleted` (#92)

`activation.py` owns the administrative deactivate/reactivate seam and keeps
three states that must never be spelled the same way apart:

| State | Mechanism | Reversible | Announced by |
|---|---|---|---|
| `active` | `is_active=True` | — | — |
| `suspended` | `is_active=False` — every path that mints a token refuses (`tests/test_inactive_account_sessions.py: MINT_PATHS`), and the sessions are revoked | **yes**, nothing is destroyed | `user.deactivated` |
| `deleted` | GDPR erasure (`erasure.py: erase_subject`) — rows removed | no | `gdpr.erasure.requested` / `user.deleted` (gdpr module) |

`user.deactivated` is **not** a rename of `user.deleted`: consumers must
*suspend*, never delete, and must undo on `user.reactivated`.

**Services** (exported lazily from the package root):
`deactivate_user(user, reason=None, actor=None)` /
`reactivate_user(user, actor=None)` — both return `True` only on a real
transition, both open the transaction that makes the emit atomic with the
write. `is_deactivated(user)` delegates to
`sessions.guard.account_disabled_error`, the same predicate the issuance
paths gate on, so this module and the guard cannot drift.

**Emission is by observer, not by call site.** `is_active` is a plain field
with a checkbox in every admin, so the `pre_save`/`post_save` pair in
`activation.py` (wired in `AppConfig.ready`) watches the real transition —
the service functions, the admin, and a management shell all announce
exactly once, and a no-op re-save announces nothing.

**The sessions end with the flag.** On `True → False` the same observer revokes
every session of the account, in the same transaction as the flag when there is
one (a bare `save()` in autocommit commits the flag first), and blacklists
their tokens after the commit. A reactivation restores none of them:
the person signs in again. `token/refresh/` refuses an inactive account by
itself as well (401 `error.401.account_disabled`, sessions revoked,
`login_denied` audited).

Two documented blind spots: `QuerySet.update()`/`bulk_update` bypass model
signals, so nothing is revoked or announced. Use `deactivate_user` per account,
or call `settle_deactivated(ids)` after the update (sessions, OAuth
connections, the revocation store; no event, so announce the same ids with
`user_projection.replay()` too). And a bare field flip carries no `reason`/`actor` (both
payload fields are optional for exactly that reason).

### Staff roles — assignments + JWT transport (admin-suite AS-2)

Role **definitions** (name → clearance profile) are deploy config owned by
`stapel_core.access` (AS-1: `STAPEL_ACCESS["ROLES"]` merge-registry over the
builtins `viewer`/`editor`/`admin`). This module owns role **assignments**
(user → role names) and their transport. Invariant A2: the auth service is the
*single writer* — consumer services never grow an assignment table; they read
the claim.

**Model**: `StaffRoleAssignment` (`models.py`, table `staff_role_assignments`)
— `user` FK + `role_name` string (validated against the registry at write
time, deliberately NOT a FK into a DB catalog), unique per (user, role).
Declared `@access(view/add/change/delete = HIGH)`: with the AS-1 mandate
backends installed, only clearance-HIGH staff manage assignments (step-up on
HIGH operations arrives with AS-6). Targets must already be staff — assigning
a role to a non-staff account is refused (dormant-privilege guard).

**Write paths** (each emits its outbox audit event in the same transaction):

- Services: `stapel_auth.staff_roles.assign_staff_role(user, role, assigned_by=None)`
  / `revoke_staff_role(user, role, revoked_by=None)` (exported lazily from the
  package root).
- Django admin: `StaffRoleAssignmentAdmin` (immutable rows — change = revoke +
  assign; writes routed through the services so events are never skipped).
- API: `GET|POST /staff-roles/`, `DELETE /staff-roles/<assignment_id>/`
  (`admin/views.py: StaffRoleViewSet`) — staff + the corresponding
  `authentication.*_staffroleassignment` model permission (mandate/DAC/superuser).

**JWT claim contract** (`staff_roles.py: serialize_user_to_jwt_data` /
`create_tokens_for_user` — every token-issuance path in this module goes
through it):

```jsonc
{
  "user_id": "…", "is_staff": true, "is_superuser": false, …,
  "staff_roles": ["accountant", "editor"]   // staff/superuser tokens only
}
```

- **Staff tokens always carry the claim, an empty list included.** The empty
  list is authoritative ("zero roles") — it is what lets a revocation
  propagate to consumers under REPLACE sync-down (в.3). Sorted, so the claim
  is byte-stable across refreshes.
- **Non-staff tokens carry no claim** — same shape as pre-AS-2 tokens.
  Consumers treat a missing claim as "no information" and must not touch
  their local `staff_roles` copy (an old token can neither grant nor revoke).
- Role names unknown to a consumer's registry are ignored there
  (forward-compatible; admin-suite §3.3).
- Every refresh re-reads roles from the DB (`sessions/views.py:
  load_user_data`), so revocation latency ≤ access-token lifetime (A3);
  immediate revocation — the existing Redis user-blacklist.

**Sync-down (consumer side)** lives in stapel-core
(`get_or_create_user_from_jwt`): local `staff_roles` (and, per в.3,
`is_staff`/`is_superuser`) are REPLACED from the claim, and the validated
claim is stamped onto the request user as `_stapel_staff_roles_claim` so
`MandateBackend`'s claim source reads the *fresh token*, not a stale field.

**Auth-service mandate wiring** — on the auth service itself, point the AS-1
role-source seam at the assignment table (fresher than any claim; revocation
is effective on the next request):

```python
STAPEL_ACCESS = {
    "ROLE_SOURCES": [
        "stapel_auth.staff_roles.assignment_roles",   # auth DB is the truth
        "stapel_core.access.sources.claim_roles",
        "stapel_core.access.sources.group_roles",
    ],
}
```

### Admin categories — `@access` declarations (admin-suite AS-5)

Every model in `models.py` carries (or implicitly defaults to) a
`stapel_core.access.access` category — one declaration, consumed by admin
visibility, default staff rights, and the audit report (admin-suite §0).
Undecorated = `business` (visible, staff-manageable) and is the correct,
zero-effort default for domain tables; it is NOT restated on each of them.

- **`@access.ops`** (read-only journal, view=HIGH): `LoginAttempt`, `AuthAuditLog`
  (security/audit logs), `AuthenticatorChangeRequest` (change-flow workflow
  record — its `change_token` is additionally pinned via
  `AuthenticatorChangeRequestAdmin.secret_fields` since it is a live bearer
  credential for the pending change, not just workflow metadata);
  `UserSignup` (the `user.signed_up` once-per-account ledger).
- **`@access.secret`** (superuser-only, sensitive fields masked):
  `ServiceAPIKey` (`key`), `RefreshTokenTracker` (`token`) — both
  pattern-auto-detected; `TOTPDevice` (`secret`, `backup_codes` — the latter
  pinned explicitly via `secret_fields`, since "backup_codes" doesn't match
  the mask-pattern list); `SSOConfig` (`oidc_client_secret`,
  pattern-auto-detected — the SAML fields on the same model are IdP-supplied
  public config, not secrets).
- **Left `business`** (considered and rejected for ops/secret): `UserSession`
  (stores `jti`, not the raw refresh token — its own docstring: "storing jti
  (not raw token) is safe if DB is compromised" — and is user-facing device
  management, not a passive journal); `PasskeyCredential` (WebAuthn
  `public_key`/`credential_id` are public-by-design crypto material, not
  secrets, despite the model name); `Organization`, `OrgMembership`,
  `VerificationPreference` (ordinary domain tables). `StaffRoleAssignment`
  already carries its own full-form declaration (admin-suite AS-2, above).

`admin/__init__.py` registrations for the ops/secret models above (plus
`AuthAuditLog`, `TOTPDevice`, `SSOConfig`, which previously had none) inherit
`stapel_core.django.admin.base.StapelModelAdmin` so the category cosmetics
(read-only rendering, field masking) apply. Where a `ModelAdmin` already
listed a masked field in its own `readonly_fields` (e.g. `ServiceAPIKeyAdmin`
had `key`), that entry was removed — the mixin's masked placeholder and the
class's raw readonly field would otherwise both render, and the raw one
leaks the real value.

### The session-issuance gate (`sessions/guard.py`)

Not an extension point so much as an **invariant with one place that holds it** — read this before adding any code path that hands out a session.

Every path that mints a *full* session funnels through `sessions.views._issue_session_tokens(user, request, *, path, audit_event)`. That function is the choke-point, and it is where admission is decided:

- **`is_active=False` → refused everywhere, unconditionally.** No next step exists, the refusal is final (`401 error.401.account_disabled`), and the body deliberately carries no account detail — it must not become an account-enumeration oracle.
- **First-login policy flags** (`password_change_required` / `mfa_enrollment_required`, raised by `auth.provision_user` / `auth.apply_first_login_policies`; INDEPENDENT since 0.17.0 — an org may demand both, and the login flow chains forced-change → mfa-enrol) → refused **with a next step**: the denial carries a freshly minted `challenge_token` plus a `requires` label, so the client can send the user to `POST /password/forced-change/` or `POST /mfa/enroll/exchange/`. A flag must never produce a dead 403 — otherwise a flagged user who arrived by magic link is locked out permanently (`/password/forced-change/` never asks for the old password, which is what makes the wide default humane). Scope is configurable via `FIRST_LOGIN_GATE_PATHS`; the default `'*'` treats a flag as "a mandatory step before ANY admission".

The gate is deliberately **not** inside `create_tokens_for_user`: that primitive is shared with the *intermediate* paths (forced change, the enroll-only exchange), which must stay outside the invariant or the user can never complete the very step they are held on. Password **reset** is not one of them: proving control of a mailbox replaces a password, it does not decide admission, so `/password/reset/{email,phone}/verify/` goes through the gate on `SessionPath.PASSWORD_RESET` like any other login.

Mechanics you have to respect when adding a path:

| Concern | Rule |
|---|---|
| Labels | Add a `SessionPath` constant and pass `path=SessionPath.X`. An undeclared caller **fails closed** (always gated). |
| Gates | A new door's flags join `urls_v1.ANY_SIGN_IN_FLAGS`, or its users get no `me/` and no `logout/` (see "Session plumbing follows any sign-in door"). |
| JSON paths | Nothing to do. `SessionIssuanceDenied` subclasses `StapelServiceError`, so the stapel-core DRF handler renders it identically everywhere — no per-caller `try/except`. The next step arrives in `params` (`requires`, `challenge_token`, `expires_in`). |
| Browser-redirect paths | Magic link, the OAuth callback, QR session-share and the SSO ACS answer a *navigation*: they catch `SessionIssuanceDenied` and redirect to `denial_redirect_url(...)` → `{FRONTEND_URL}/login?first_login=<requires>&challenge_token=<tok>&next=<n>` (or `?error=account_disabled` when there is no next step). A raw JSON error body in the address bar is not a recoverable flow. |
| Minting around the gate | Don't. `tests/test_session_issuance_gate.py` walks the AST and fails on any `create_tokens_for_user` caller that is neither inside the minter nor on an explicit, reason-annotated bypass roster. The roster records a *declared* intention, not a verified one — it protects against an unnoticed bypass, not a wrong one. |
| Sign-in time | `UserSession.authenticated_at` (migration `0031`, nullable) is when an interactive credential was last verified for the session's lineage; the authorization server's consent step reads it. The path's class decides it: `SessionPath.INTERACTIVE` (password, register, forced change, reset, OTP e-mail/phone, magic link, passkey, TOTP challenge, the two enrolment upgrades, OAuth login and callback, SSO, legacy `/token/`) writes now; `SessionPath.DERIVED` (QR session share, login grant, instant e-mail/phone change) must pass `authenticated_at=inherit(parent)` or the minter raises `TypeError`; a guest (`ANONYMOUS`) and an undeclared path write None. A new path goes into exactly one of the three sets (`tests/test_session_authenticated_at.py`). Outside the minter, `SessionService.create` / `create_for_pair` take a required `authenticated_at=` (`INTERACTIVE_NOW`, `inherit(parent)` / `Inherited(...)`, or None; a bare datetime is a `TypeError`), and every call site that creates a row is on a roster in that test with the value it writes. QR: a session share inherits the generating session's value, a login request the confirming session's, and either key is honoured only while that session is not revoked (`QRAuthService.redeemable`). Refresh keeps the row and its value. Rows created before `0031` have None: such a session is asked to sign in once before a first consent. |

### Closing registration (`registration.py`)

The sibling invariant of the session gate above, and the same shape: **one place decides whether a NEW account may be born.**

`AUTH_<METHOD>_REGISTRATION` is enforced at the creation site — not at the request-a-code step, where it used to sit reading `not LOGIN and not REGISTRATION` (an `and`, so it fired only when the whole channel was off; with login on and registration off the endpoint accepted any address and `email_verify` created the user unconditionally). Every creation site now goes through `registration.require_registration_open(method)` / `registration_open(method)`: OTP email/phone (fresh account **and** guest promotion), `_resolve_oauth_user` (both the promote and the create branch), and SSO JIT provisioning.

**Not gated, on purpose** — these are the owner's doors, and a deployment with all axes off and no owner path would have no way to create accounts at all:

| Path | Why it stays open |
|---|---|
| `auth.provision_user` (comm) | The canonical "only the owner makes accounts" surface — namespaced logins handed out by an org |
| `POST /admin-users/` | Service API key or staff only |
| `LoginGrantService.exchange(create_if_missing=True)` | The grant is minted server-side by a trusted issuer (workspaces invites), never by the person signing in; `AUTH_LOGIN_GRANT` is off by default |
| `POST /anonymous/` | A guest session is not an account — its own `AUTH_ANONYMOUS` axis. *Promoting* a guest into a real account IS registration and IS gated |
| A guest row that already holds the proven contact | It signs in to a row that exists: promoted in place, signed in or signed out (`accounts.claim_by_proof`), so closed registration does not refuse a guest that `accounts.accepts_proof` accepts. One that never proved the contact and has another way in (a phone and a password, or either contact and a passkey) is refused as an unknown contact is, and its row stays as it is |

**The oracle.** Refusing only *unknown* addresses turns the OTP endpoints into an account-existence oracle, so the tradeoff is a setting (`AUTH_REGISTRATION_CLOSED_BEHAVIOR`), not a rewrite: `silent` (default) answers everyone identically and never delivers the stranger's code — the record, the cooldown and the block state are all created exactly as for a member, so even the 429 is not a side channel; `request` refuses at `*/request/` (usable, fully enumerable); `verify` sends the code and refuses at `*/verify/` (enumerable *and* mails strangers). OAuth and SSO refuse a fresh identity outright — there is nothing to enumerate when the caller must already control the provider account.

To close sign-up on a deployment: set the four/five `AUTH_*_REGISTRATION` axes to `False` and create accounts through `auth.provision_user` (or `/admin-users/`). `GET /capabilities/` already reports each method's `can_register`, so the frontend hides the sign-up surface without further work.

### Receivers on the user model during a sign-up

At the e-mail, phone and password doors the account and the events of its creation are written in one transaction, so `pre_save` and `post_save` receivers on the user model run inside it. The session is written after the commit: when that fails, the account stays and the person signs in again. The guest door (`anonymous/`) has no surrounding transaction. At the first three doors a receiver that raises, or whose query fails on PostgreSQL, undoes the sign-up; one that waits for a network keeps the locks of the contact and the row. Send, publish and enqueue from `transaction.on_commit(..., robust=True)`, or listen to `stapel_core.signals.user_registered`, which is sent after the commit.

What this package connects does database work only: events are outbox rows, published after the commit, and a **publish** that fails does not fail the sign-up and stays in the outbox for the relay (`tests/test_sign_up_without_a_broker.py`). That is not a promise that every event is written: `user.registered` and `user.signed_up` are best effort, and when only their outbox row cannot be written the sign-up still answers 200 or 201, without them. That holds with `STAPEL_COMM["OUTBOX_ENABLED"]` on, the default. Off, `emit` publishes at once, inside the transaction, and a broker that is down fails the sign-up. stapel-core's receiver for deactivated accounts writes to the revocation store (the cache) inside the transaction; a store that refuses the write is logged and does not fail the sign-up.

### The sign-up milestone — `user.signed_up` (`signup.py`)

`user.registered` fires at account **creation**, guests included, and workspaces provision on it. Every creation site goes through `accounts.create_account`, which creates the row and emits it (`tests/test_account_birth.py` refuses a bare `User.objects.create` elsewhere in the package); before 0.49 the phone door, the admin broker and SSO provisioning never fired it. It cannot tell a reporter "a person signed up": it counts guests and says nothing when a guest is promoted on the same row. `user.signed_up` is that fact.

### Anchors and proof (`accounts.py`)

- An email/phone typed into `POST /password/register/` is stored **unverified**. It neither blocks nor receives the person who later proves it. `accounts.accepts_proof` decides which row a proof (OTP, magic link, a verified OAuth email, a login grant with `verified_email`, an SSO login inside the organisation's domain) signs in to:

  | The row that carries the unproven contact | Proof of the **phone** | Proof of the **e-mail** |
  |---|---|---|
  | Issued under a username (`auth_type="login"`, `auth.provision_user`) | the row loses the phone and keeps the rest; the prover gets an account of their own | the row loses the e-mail; same |
  | Privileged (staff, superuser, staff role, group, permission), in an organisation without an SSO subject, or holding anything else `accounts.HANDOVER` marks `blocks` or does not know | same | same |
  | Nobody can sign in to it (an import: no password, passkey, TOTP, OAuth, SSO or other proven contact) | signs in to it, data kept | same |
  | A password is the only way in | the row loses the phone and keeps the rest; the prover gets an account of their own | handed over clean: `accounts.claim_by_proof` ends or removes everything `HANDOVER` marks `revoke` |
  | SSO is the only way in | the row loses the phone and keeps the rest; the prover gets an account of their own | inside the organisation's domain: signs in to it, nothing removed. Outside it, or when the organisation has no domain: the row loses the e-mail and still opens through SSO; the prover gets an account of their own |
  | Any other way in | the row loses the phone and keeps the rest; the prover gets an account of their own | the row loses the e-mail and keeps the rest; the prover gets an account of their own |

  The table is about active rows. **A proof never signs in to an inactive row, changes it or brings it back** (`accounts.holder_for_proof`):

  | The inactive row | What its proof does |
  |---|---|
  | A guest, contact unverified (`accounts.yields_to_proof`) | the row loses the contact (`user.contact_released`, audit `contact_released`, as every release) and stays inactive; the prover signs in to an active row with the contact or gets an account of their own. A guest session proving it is promoted on its own row |
  | Registered with the contact unverified, or any row that proved it | 401 `error.401.account_disabled` (OAuth callback and SSO: a redirect with `error=account_disabled`; login grant: `error.400.grant_invalid`; magic link: `invalid_link`; a signed-in account adding it: 409) before anything is written; an account deactivated or erased while the request is served is refused the same way (`accounts.lock_active`); the audit row `login_denied` follows at the doors that end in a session (codes, OAuth, password reset, QR), and the `LoginAttempt` row at the codes and OAuth. The code is spent |
  | What an erasure left (`accounts.is_erased`) | nothing: the row is passed over and never changed |

  `is_active` carries no reason, so whether a refused account may come back is the operator's decision, in the Django admin (the user page of `stapel_core.django.users`): tick `is_active`, or clear the contact and its verified flag so that the person can register. There is no action or command for it. A code that is asked for releases nothing; only an accepted one does.

  A guest row that passes to the prover, or that its own guest session confirms, becomes a registered account on the same id and emits `user.signed_up`. `merge_anonymous_into` refuses to merge an account into itself.

  "An account of their own" is a registration and answers to the `AUTH_*_REGISTRATION` axis. A row that loses a contact it signed in by keeps opening with that name and its password: `ReleasedLogin` holds a keyed digest of the name, never the name, and a username equal to the contact becomes a generated one. The digest is tried last, after usernames and e-mails, so whoever holds the contact now comes first; it is not used by a password reset; a wrong password answers the same, after the same single hash check, whether or not such a row exists. It ends with a new contact of that kind, a new username, a handover, an erasure, or after `RELEASED_LOGIN_RETENTION_DAYS`. Rotating `SECRET_KEY` ends it too: the digest is keyed with it. **Verifying one's own contact while signed in keeps the account whole**: offer that step right after a password registration, or a person who comes back signed out lands in a new, empty account. There is no merge of two full accounts.
- An organisation without a domain vouches for no mailbox. One earlier rule remains for it: a guest who signs in through its SSO is promoted with a verified e-mail unless the IdP answers `email_verified: false`. A strict mode follows in a later release; setting the domain is strict today.
- **Whose account a contact is confirmed for.** `{email,phone}/{request,verify}/` serve both a sign-in screen and a settings screen. The optional boolean `for_current_account` tells them apart (`otp.views._current_account_error`):

  | Caller | absent | `true` (a settings screen) | `false` (a sign-in screen) |
  |---|---|---|---|
  | Account signed in | 409 `error.409.already_signed_in` | confirms for it, or 409 (taken, reserved) or 403 (the change flow) | 409 `error.409.already_signed_in` |
  | Access expired, refresh cookie of a live session | 401 `error.401.unauthorized`: refresh and retry | 401 `error.401.sign_in_required` | signs in |
  | `Authorization: Bearer` that does not authenticate | 401 `error.401.unauthorized` | 401 `error.401.sign_in_required` | 401 `error.401.unauthorized` |
  | Guest | signs in or registers | 401 `error.401.sign_in_required` | signs in or registers |
  | No credential, or a dead refresh cookie | signs in or registers | 401 `error.401.sign_in_required` | signs in or registers |

  What a client sends:
  - A settings screen: `true`.
  - A sign-in or registration screen: `false`. It never makes a signed-in request anonymous: over a live account session both routes answer 409 `error.409.already_signed_in`, before a code is sent or used, and the contact is not added to that account (two fronts on one site can share its cookies). Show "You are signed in as …" from `GET me/` with a button to sign out, then repeat.
  - A client that holds a guest session: no field. A valid guest access promotes that same account; an expired one answers 401, and after a refresh the retry promotes it. With `false` an expired guest is signed out: the proof opens another account and the guest account is not promoted.

  Any spelling the API reads as a boolean counts (`"True"`, `"1"`). A 401 sends no code, uses none, sets no token cookie and deletes no live refresh cookie. A settings screen sets it to `true` so that a confirmation never signs the browser into another account when its session has lapsed. Every other public route still ignores a bearer that does not authenticate. The refresh cookie reaches these routes only while `JWT_REFRESH_COOKIE_PATH` covers them (the default does): with a narrower path a lapsed cookie browser looks signed out, and only `true` protects it (`stapel_auth.W020` says so). `GET capabilities/` announces the field as `contact_proof.current_account: true`. When the key is absent (an older server), a settings screen refreshes its access token before requesting a code and before verifying, proceeds only with a valid one, and otherwise asks the person to sign in again without sending the request. The change routes (`change/instant/*`, `change/delayed/*`) always require an account; a magic link signs in to the account it was made for and confirms nothing for another.
- Both sides are told. The prover's `AuthResponse` has `contact_released_from_another_account: true` (an OAuth or SSO redirect: the query parameter of that name) when the contact was taken off another account; no account is identified. The account that lost it gets `auth_contact_released` at its other contact, if that is verified, and lists the kind in `user.contacts_to_confirm` until it has a contact of that kind again (read from its `contact_released` audit rows).
- **When the proof took the account over, the answer names what it removed.** `AuthResponse.credentials_removed` is a list out of `password`, `passkeys`, `totp`, `oauth` (a redirect of OAuth, SSO or a sign-in link: `credentials_removed=password`, comma-separated). The field is absent when nothing was removed. With today's rule only an account whose single way in is a password changes hands with credentials, so the list is `["password"]`. Tell the person that the password set earlier no longer works and offer a new one. `user.account_claimed` and the `account_claimed` audit row are written at every one of these doors. An account with TOTP is never taken over, so nothing is removed before a second factor is asked for.
- **Marking contacts you know to be genuine.** In an upgrade from below 0.49, after `migrate` and before the new release serves anybody, count with `auth_contact_change_audit` (`would_lose_credentials_at_first_proof`; ids with `--json`), and mark only the accounts for which you hold evidence that the person received something at that very address (a delivered and used code or link in your own logs, a confirmed order). One account at a time, saved through the model, so that every receiver of its signals runs:

  ```python
  with transaction.atomic():
      user = User.objects.select_for_update().get(pk=pk)
      if user.email == confirmed_address:
          user.is_email_verified = True
          user.save(update_fields=["is_email_verified"])
  ```

  Never a blanket `update()`: it runs no signal and marks addresses nobody confirmed. The risk: an address marked by mistake leaves the password of whoever typed it working on an account that the address's owner then signs in to. Everybody else verifies while signed in, or sets a new password by reset after the first sign-in by code.
- `accounts.HANDOVER` classifies every model bound to a user, of this package and of the authorization server, as `revoke`, `inert` or `blocks`. **A new model with a relation to the user goes into it**: `tests/test_account_handover.py` fails until it does, and until then a row of it keeps the account from being handed over. An `@access.secret` model of any other installed app blocks as well.
- **The stored account decides its contacts and whether it is a guest.** stapel-core writes the `email`, `phone`, `is_anonymous` and `auth_type` claims of a token to the row on every request, and a token issued before a change carries the older values. On the service that owns the accounts `accounts.keep_stored_identity` (`pre_save`) keeps the stored ones: for a save with `update_fields`, a contact named without its verified flag is not written, a registered account does not become a guest, and `auth_type` is written only together with `is_anonymous`. **Host code that changes a contact saves the flag with it** (`update_fields=["email", "is_email_verified"]`) or saves the whole row, as the admin does. Creating a row (manager, constructor, `createsuperuser`) and full saves store contacts as given; only a save of an existing row that names a contact in `update_fields` without its verified flag, and a contact coming from a token, are dropped. A new row is unverified unless the flag is set, and a full save leaves the flag as it is: host code that changes a verified contact resets it. **The boundary of that handler:** it guards partial saves (`save(update_fields=...)`) of an existing row and nothing else. A full `save()`, `QuerySet.update()`, `bulk_update` and the Django admin change a contact without it, by design: it prevents an accidental overwrite and is not access control. A service that mirrors accounts (`JWT_CREATE_USERS_FROM_TOKEN`) goes on writing the claims; on the owner that setting is refused (`stapel_auth.E034`).
- **What auth cannot revoke.** A handover ends what auth holds. Whatever another app keeps per user id and delivers or grants by (outgoing subscriptions, push tokens, connections to outside services, memberships and invitations, a host's own tables) has to subscribe to `user.account_claimed` and drop what is older than `claimed_at`.
- **For the host: three events about a guest or a claimed account.** They ask for different things.

  | Event | The account id | What a consumer does with its rows |
  |---|---|---|
  | `user.signed_up` with `was_guest: true` | the guest's id, unchanged | nothing: the rows already belong to the registered account. It is a milestone |
  | `user.merged` | the guest's id is gone, `into_user_id` goes on | moves every row from `from_user_id` to `into_user_id`, idempotently |
  | `user.account_claimed` | unchanged, but another person may hold it now | removes what was set up under this id before `claimed_at` and still delivers or grants something |

  *What the libraries do by themselves.* On `user.merged` the stapel libraries that keep rows per user move their own (profiles, notifications, billing with its credits, analytics, listings, chat, recordings, workspaces and others; `stapel_core.lifecycle.E001` refuses an app that answers only a deletion), and a service with a mirror of the accounts anonymizes the guest's copy. On `user.account_claimed` auth ends the sessions, credentials, pending changes and third-party connections it holds; `user.session_revoked` follows for each session, on which stapel-notifications drops the push devices bound to it. **No stapel library subscribes to `user.account_claimed` itself as of this release**: rules of stapel-webhooks, connections of stapel-integrations-core, workspace memberships and invitations, and push devices registered without a session stay as they were.

  *What the host does.* For its own tables keyed by a user id: subscribe to `user.merged` and move the rows, otherwise a guest's cart, drafts or uploads stay under an id nobody signs in to; the rules of stapel-webhooks are not moved by that library either (with a foreign key to the user they are deleted with it, in the service that owns the accounts). Subscribe to `user.account_claimed` and delete or switch off what sends, shares or grants, for its own tables and for the libraries just named if it installs them. Plain content (drafts, favourites) may stay: it is on the same id. For a merge that a service missed, ask `auth.resolve_merged_user`.
- The admin API (`POST /admin-users/`) stores contacts as verified by default. `mark_verified` is the operator's assertion; nothing checks it. A contact another account holds answers 409 `error.409.{email,phone}_taken`.
- Who holds a contact is read and written inside `accounts.contact_transaction`. **The protection against two simultaneous callers is PostgreSQL-only** (an advisory lock per contact): on SQLite and MySQL it is a plain transaction. `tests/test_contact_lock_pg.py` shows each writer waiting; a new writer of a contact joins it. Lookups that can meet several rows take the verified one first, then the oldest (`accounts.users_by_email`, `users_by_phone`).
- Email is matched case-insensitively at every door (`accounts.users_by_email`), and by case only: `accounts.same_mailbox` decides in Python, because a database's `iexact` folds some non-ASCII letters into ASCII ones. Addresses are stored as typed. Usernames are matched exactly. `manage.py auth_email_duplicates [--json]` lists accounts that already share one mailbox up to case; it writes nothing. A unique constraint on `lower(email)` is safe to add only once it prints nothing.

**Doors that emit** (each calls `notify_user_signed_up` after the save that made the account signed up):

| Door | Fresh | Promoted guest |
|---|---|---|
| `AuthViewSet.email_verify` | yes | yes |
| `AuthViewSet.phone_verify` | yes | yes |
| `AuthViewSet._resolve_oauth_user` (both OAuth doors pass their request) | yes | yes |
| `PasswordViewSet.register` | only with an e-mail or a phone | with an e-mail or a phone; password-only only under `AUTH_PASSWORD_DEANONYMIZES` |
| `PasswordService.change_via_otp` | — | yes, emitted by `PasswordViewSet.change_otp_verify` (it holds the request) |

`accounts.claim_by_proof` emits for a guest row that already holds the contact being proved, whichever door took the proof (codes, magic link, OAuth, login grant, SSO). The row can be old: consumers are idempotent by `user_id`.

**Never emits:** `POST /anonymous/`, `auth.provision_user`, accounts created by a login grant, enterprise SSO (JIT create and promotion of a guest session), `POST /admin-users/`, and a `LOGGED_IN` / `MERGED` / `MODIFIED` answer for an account that was registered already (a guest adding a password included). `tests/test_user_signed_up.py::TestDoorInventory` walks the package's AST: any function that creates a user or calls `promote_anonymous_session` must be a listed door that emits, or sit in `NOT_SELF_SERVE` with its reason — a new door fails there.

**Signup context — `signup_context.py`.** Each door above accepts an optional `signup_context` object (`POST /email/verify/`, `/phone/verify/`, `/oauth/login/`, `/password/register/`, `/password/change/otp/verify/` in the body; `GET /oauth/{provider}/authorize/` as one JSON-encoded `signup_context` query parameter parked in the flow state) and `notify_user_signed_up(..., signup_context=...)` copies it verbatim into the fact (absent when none or empty). Untrusted input with fixed bounds: at most 16 keys of `[A-Za-z0-9_.:-]` (≤64 chars), scalar values only (string ≤256, bool, finite number within ±2^53, null), ≤2048 bytes as compact JSON. A body field outside them refuses the request with `error.400.signup_context_invalid` before anything is created (OAuth: before the provider is asked); on the redirect query a malformed one is dropped with a WARNING, as the attribution is. Auth gives the keys no meaning — no referral semantics live here — and stores nothing: a login, merge or a later door carries nothing. `tests/test_signup_context.py` holds every door to passing it on.

**Once per account.** `UserSignup` (one row per user, the user is the primary key) is inserted in the same savepoint as the emit; a second door for the same account inserts nothing and emits nothing. The outbox `key` is a partition key, not a dedupe key, so it cannot hold this. Like `user.registered` the emit is best-effort: a failure rolls back the marker and the emit together, is logged, and never fails the registration. The row survives an erasure (it holds only the moment of birth; dropping it would re-arm the milestone).

**Consent — `AUTH_SIGNUP_CONSENT_RESOLVER`.** A dotted path to `resolver(request)`, returning `stapel_auth.signup.SignupConsent(ad_consent, source)` or an `(ad_consent, source)` pair, with `ad_consent` in `granted` / `denied` / `unknown` and `source` a short label kept as `consent_source`. It runs inside its own savepoint. Outcomes the library decides: no setting → `unknown` / `no_resolver`; no request → `unknown` / `no_request` (the resolver is not called); a resolver that raises, cannot be imported or answers outside the vocabulary → `denied` / `resolver_error`, and the registration goes on. The library ships no reader — which cookie or header means consent, and which signal outranks which, is the host's decision:

```python
# acme/consent.py — a host's own reader (names are examples)
from stapel_auth.signup import SignupConsent

def signup_consent(request):
    answer = request.COOKIES.get("acme_consent")
    if answer == "accepted":
        return SignupConsent("granted", "banner_accepted")
    if answer == "rejected":
        return SignupConsent("denied", "banner_rejected")
    if request.headers.get("Sec-GPC") == "1":
        return SignupConsent("denied", "gpc_header")
    return SignupConsent("unknown", "no_signal")

# settings.py
STAPEL_AUTH = {"AUTH_SIGNUP_CONSENT_RESOLVER": "acme.consent.signup_consent"}
```

### Test helpers for a consuming project (`testing.py`, 0.50.0)

`stapel_auth.testing` is a pytest plugin a project registers explicitly in its
root `conftest.py` (`pytest_plugins = ["stapel_auth.testing"]`; there is no
`pytest11` entry point, so nothing loads uninvited). Needs pytest-django.

| Name | What |
|---|---|
| `unique_phone()` | A fresh valid E.164 phone per call (fictional NANP 555-01XX), self-checked through `normalize_phone` |
| `unique_email()` | A fresh `@example.com` address per call |
| `signed_in_client` | Fixture, a factory: `signed_in_client(phone=None)` signs in by the first door whose login or registration axis is on, in this order: phone code, e-mail code, password (with `phone` given: the phone code only), and returns an `APIClient` carrying the session cookies (`.user`, `.phone`, `.email`; the unused one is `None`). The real endpoints run, with the code channel mocked for the test; where registration by that door is off, the account is created first. With none of the axes on it fails and names them |
| `otp_limiter_off` | Opt-in fixture (never autouse): `OTP_RATE_LIMIT_PER_HOUR=0`, `OTP_RESEND_COOLDOWN=0`, cache cleared |

The OTP limiter lives in the cache, which a project suite rarely clears: a
fixed test phone fails from its fourth sign-in in an hour. Use `unique_phone()`
and keep the limiter on; reach for `otp_limiter_off` only in a test about
repeated sends to one identifier.

### Signals

| Signal | Sender/args | When |
|---|---|---|
| `stapel_core.signals.user_registered` | `sender=user.__class__, user, request` | Same milestone as the `user.registered` event, but in-process and synchronous — the extension point for host-app hooks in a monolith (`otp/views.py: _notify_user_registered`). It is sent after the transaction that creates the account commits, so a Django `TestCase` sees it only under `captureOnCommitCallbacks(execute=True)`. Listener failures are logged, never raised |

### Flows (`flows.py`, autodiscovered by `stapel_core.flows`)

| Flow id | What it documents |
|---|---|
| `auth.passwordless_login` | Email OTP request → verify → `user.registered` on first login |
| `auth.password_login` | Password login (+ optional TOTP challenge via `PASSWORD_LOGIN_STEP_UP`) |
| `auth.step_up_verification` | **The reference flow** for the `stapel_core.verification` contract (403 envelope → info → initiate → complete → retry; preferences) |

Flow texts are i18n-keyed (flow-system.md §2; this module is the reference
migration): the `flows.py` literals are the canonical **English** source
texts with implicit keys (`flow.<id>.title` / `flow.<id>.step.<order>.note`),
and `translations/flows.en.json` / `translations/flows.ru.json` are the
committed catalogs `stapel_core.flows.i18n.resolve_flow_texts` picks up.
Drift gates in `tests/test_flow_i18n.py`: en catalog == literals, ru covers
the same key set. To localize into another language, ship (or generate via
`generate_flow_docs --lang X --llm`) another `flows.<lang>.json` — no fork,
the catalogs merge over INSTALLED_APPS.

**SA-document trees** (flow-system.md §4): `docs/flows/{en,ru}/` are the
rendered SA-documents (mermaid step diagram, steps, endpoint table with the
step-up verification contract), generated by `generate_project_docs` and
linked from the README ([Flows (EN)](docs/flows/en/README.md) · [Флоу
(RU)](docs/flows/ru/README.md)). `tests/test_flow_docs.py` is the release-gate
drift check: it regenerates into a temp dir and asserts byte-for-byte equality
with the committed tree. Regenerate after changing a flow or catalog with
`STAPEL_REGEN_FLOW_DOCS=1 pytest tests/test_flow_docs.py` and commit
`docs/flows/`.

**Error registry artifact** (error-remediation): `errors.py` declares each key's
en text and machine-readable `remediation` via
`register_service_errors(AUTH_ERRORS, remediation=AUTH_REMEDIATION)`.
`docs/errors.json` is the committed codegen artifact (the array of `{code,
status, params, remediation, en}` the frontend error bundle is generated from),
emitted by core's `generate_error_keys` and covering auth's keys plus the
cross-cutting `verification`/`captcha` keys. `tests/test_error_keys.py` is the
drift gate — regenerate with `STAPEL_REGEN_ERROR_KEYS=1 pytest
tests/test_error_keys.py` and commit `docs/errors.json`.

**Error localization** (i18n-shipping.md §5): `errors.json` stays the en canon;
ru ships as a flat `translations/errors.ru.json` catalog with a
`translations/.state.json` provenance sidecar, and human-readable references
[Errors (EN)](docs/errors.en.md) · [Ошибки (RU)](docs/errors.ru.md). Semantics of
the i18n seams (library-standard §3.3 — MODULE.md states the merge semantics of
each key): the **error registry** is `dict.update`/**last-wins** (a host
`errors.py` autodiscovered after ours overrides an en text — and its raise-time
render — without a fork); the **locale catalogs** are discovered over
INSTALLED_APPS and merged **later-wins** (a host app's
`translations/errors.<lang>.json` overrides our texts, and an override MUST keep
the canon's `{param}` slots — gated). ru provenance is honest: 112 keys seeded
from the curated `stapel-translate` builtin fixtures (`origin: seed:stapel-builtin`,
no tokens spent), 4 auth-only keys machine-translated (`origin: llm`, unreviewed —
the gate's W-counter, cleared by `translate_catalogs --approve`). Gate +
regenerate: `tests/test_error_i18n.py` (`check_translation_catalogs` — E on
missing/stale/params/byte-instability); regenerate with
`STAPEL_REGEN_ERROR_I18N=1 pytest tests/test_error_i18n.py::test_regen` and commit
`translations/errors.ru.json`, `translations/.state.json`, `docs/errors.{en,ru}.md`.

### OAuth authorization server — `stapel_auth.oauth_server` (extra `oauth-server`)

Third-party clients (an AI assistant's connector, an integration) obtain user-consented, resource-bound tokens from this deployment. Built on django-oauth-toolkit (DOT), pinned `==3.4.1` (private DOT names are overridden; `test_private_dot_names_still_exist`); nothing in `stapel_auth` imports DOT unless the gate is on and the factory is called.

Wiring (host):

```python
INSTALLED_APPS += ["oauth2_provider", "stapel_auth.oauth_server"]  # then migrate
STAPEL_AUTH = {
    "AUTH_OAUTH_SERVER": True,
    "OAUTH_SERVER": {
        "ISSUER": "https://auth.example.com",            # https origin, never from Host
        "RESOURCES": ["https://mcp.example.com/mcp"],    # RFC 8707 allowlist, exact strings
        "CIMD_ALLOWED_HOSTS": ["clients.example.com"],   # exact hostnames only
        "SCOPES": {"read": "Read your data"},
        "READ_ONLY_SCOPES": ["read"],                      # or list DEFAULT_SCOPES (E029)
        "RESOURCE_SERVERS": {"mcp-server": "https://mcp.example.com/mcp"},  # may introspect, exchange
        "DELEGATION_SCOPES": {"read": "files.read"},      # token exchange on; {} = 404
    },
}
from stapel_auth.oauth_server.config import build_oauth2_provider_settings
OAUTH2_PROVIDER = build_oauth2_provider_settings(STAPEL_AUTH["OAUTH_SERVER"])
LOGIN_URL = "https://auth.example.com/signin/"  # the sign-in page, on the ISSUER's origin (see below)

# urls.py — at the root: RFC 8414 puts the metadata of a path-less issuer there
from stapel_auth.urls import get_oauth_server_urls
urlpatterns += get_oauth_server_urls()
# or under a prefix without /api/, the metadata routed there at the edge:
# urlpatterns += [path("auth/o/", include(get_oauth_server_urls()))]
# the connected-applications API rides in stapel_auth.urls (auth/api/v1/connections/),
# or in get_oauth_connections_urls() for a host composing its own auth API
```

What `manage.py check` prints for this host (`tests/test_oauth_server_host_mount.py` writes such a project for every mount shape above, the split auth API and the library URLconf included twice, and runs every registered check and `migrate --plan`): no Error from any check, with nothing silenced, and `migrate` runs. stapel-core's `stapel_core.mounts.E004` lets a Stapel module's views live only under a path with an `api`, `swagger`, `schema` or `admin` segment; these endpoints cannot (`E019` forbids `/api/`, RFC 8414 fixes the metadata path), so the server's block declares itself outside that rule (`gated_urls(..., outside_canon=<reason>)`, stapel-core >= 0.104.0, this package's floor; the reason is `urls_v1.OAUTH_SERVER_OUTSIDE_CANON`). The exemption covers exactly the server's seven routes and stays visible: `check` prints one INFO `stapel_core.mounts.I001` per route (`authorize/`, `token/`, `revoke_token/`, `introspect/`, `token_exchange/`, `register_client/`, `.well-known/oauth-authorization-server`), naming the block `auth.oauth_server` and the reason; INFO never fails `check` unless it runs with `--fail-level INFO`. The connected-applications API is not exempt: mounted outside an `api` segment it is still E004. With the axis off nothing of the server is reported.

Turning it on from the environment is the host's job: the library reads no environment variable for any axis. In the host's settings module, for example `STAPEL_AUTH["AUTH_OAUTH_SERVER"] = os.environ.get("AUTH_OAUTH_SERVER", "") == "true"`, and build `OAUTH2_PROVIDER` after it. With the axis off nothing of the server is mounted (authorize, token, revocation, introspection, exchange, metadata, consent, the connections API) and none of it is in the generated schema; the rest of the module's schema is unchanged (`test_oauth_server_axis_off_is_absent_from_the_contract`, `test_surface_by_config.py`).

Discovery (RFC 8414). The metadata lives at `/.well-known/oauth-authorization-server` on the issuer's origin when `ISSUER` has no path, so mount the factory at the URLconf root or route that one path to it at the edge. An issuer with a path (`ISSUER_ALLOW_PATH`) has its document at `/.well-known/oauth-authorization-server/<issuer path>` (RFC 8414 §3.1): this factory does not serve that form, so the edge must rewrite it to the mounted document. The first-party OpenID document (`AUTH_OPENID_DISCOVERY`) is a different issuer (the first-party JWT issuer, its own token endpoint, no authorization endpoint) under the auth API (`<auth api>/v1/.well-known/openid-configuration`); do not also serve it at the issuer's root `/.well-known/openid-configuration`, where a client that falls back to OpenID discovery would read the wrong server. Introspection is split the same way: `<auth api>/v1/oauth2/introspect/` (`AUTH_TOKEN_INTROSPECTION`, service API key) answers only for first-party JWTs, the server's `introspect/` only for the access tokens it issued; neither answers `active` for the other's tokens or for a delegated token (`tests/test_oauth_server_introspection_pins.py`).

Mounting verifies the posture: building the patterns raises `ImproperlyConfigured` unless the gate is on and `E009`–`E018`, `E020`, `E022`–`E024` and `E026`–`E032` are clean (also with `enabled=True`), because Django runs no system checks at WSGI/ASGI boot. `get_oauth_server_urls()` and `stapel_auth.oauth_server.urls.urlpatterns_for_mount()` are the only ways to the patterns and both run that check. Never mount django-oauth-toolkit's own `oauth2_provider.urls` (or any DOT view, a subclass or a wrapper of one, or this package's protocol views, those deriving from `views.ServedByPosture`, outside the factory): it serves DOT's defaults, and `E021` reports it while the gate is on (it reads `ROOT_URLCONF` only, and judges a view by its class hierarchy and what a function wraps through `__wrapped__` and closure cells; a wrapper that reaches the view through a module global cannot be seen). The connected-applications API (`api.py`) is not a protocol view: it rides in `stapel_auth.urls` and E021 does not report it (`test_first_party_api_is_not_a_protocol_view`). The package's own views also refuse every request (`ImproperlyConfigured`, a 500) unless the gate is on and the mount-time posture is clean; the verdict is computed once per process. The refusal is the first thing every view does (`ServedByPosture.dispatch`; a view's own handling lives in `serve`): before the `/api/` refusal, the bearer page, the principal check or any session logout (`tests/test_oauth_server_serving_first.py`). With the gate off no check of this package reports anything, so a host that uses django-oauth-toolkit for its own purposes is not affected. These checks are not on stapel-core's worker boot roster (`BOOT_GATE_TAGS` is core's own closed list); the URLconf refusing to load is the runtime gate. Never mount under a path containing `/api/`: stapel-core's `CsrfExemptAPIMiddleware` (`'/api/' in request.path`) strips the CSRF cookie and exempts some cookie requests, so the consent POST would lose CSRF protection; the authorize view refuses such a path and `E019` reports it.

Deployment requirements (none of them can be checked from inside the process):

- Rate-limit `authorize/`, `token/`, `revoke_token/`, `introspect/`, `token_exchange/` and `register_client/` at the edge (nginx): a metadata-document fetch is triggerable pre-auth from the first three, and introspection and token exchange spend a password-hash verification on every call. `register_client/` is bounded by `DCR_ALLOWED_REDIRECT_URIS` (strangers cannot make rows grow), but a flood of refusals still costs a JSON parse and a log write.
- Restrict `introspect/` and `token_exchange/` at the edge to the resource servers' addresses: only clients listed in `RESOURCE_SERVERS` can use them, and nothing else needs to reach them. Neither is advertised for the exchange (the metadata document does not name `token_exchange/`).
- Mount the factory under a path without `/api/` (the origin root for a path-less `ISSUER`); `E019` and the authorize view refuse it, but only once a request arrives.
- Run `manage.py check --deploy` (or `check`) in the deploy pipeline and fail on errors: Django runs no checks at WSGI/ASGI boot. Mounting refuses `E009`–`E018`, `E020`, `E022`–`E024`, `E026`–`E032` and `E036`; `E019` and `E021` read the URLconf and surface only in `check`, as do `E025` and `W017`. `check` also prints `stapel_core.mounts.I001` (INFO) for every server route, the declared exemption from E004 (see *Wiring* above); a pipeline on `--fail-level INFO` fails on it.
- Run `manage.py migrate` for `oauth2_provider` and `stapel_auth_oauth_server`.
- Keep the `oauth2_provider` logger at INFO or above (`W016`): at DEBUG it logs authorization codes.
- Keep Django's `XFrameOptionsMiddleware` (and `CsrfViewMiddleware`): the consent pages set their own `X-Frame-Options: DENY` and `frame-ancestors 'none'`, but Django's CSRF-failure 403 and the `LOGIN_URL` page are not this package's and carry only what the middleware adds.
- Set `CSRF_FAILURE_VIEW` to a view that answers with no client-controlled content and the headers above, if the consent POST's CSRF failure should look like the rest of the step: Django's default 403 page carries none of the consent headers.
- `LOGIN_URL` re-auth contract: when freshness or `prompt=login` asks for a sign-in, the user is sent to `LOGIN_URL?next=<authorize path and query>` with a signed `stapel_login_after` in that query. The login page must (1) perform a NEW interactive sign-in even when a session exists (a page that sees a signed-in user and redirects straight to `next` sends the user to the "sign in again" page, never a loop), (2) send the user back to `next` unchanged, the mark included (a dropped or altered mark is treated as absent: the user is sent to sign in once more), and (3) finish within `LOGIN_MARK_SECONDS` (300 s). The mark is bound to the request's `client_id`, `redirect_uri` and `state`: it cannot be carried into another authorize request.
- Do not list `stapel_core.django.jwt.session.EmailAuthBackend` in `AUTHENTICATION_BACKENDS` on the authorization server's origin (`E024`, also refused at mount and per request): core's JWT middleware logs in whoever a bearer header names, on any path, with that backend, and listed, that login is a session the next header-less request carries into the authorize view.
- `LOGIN_URL` is an https URL on the issuer's origin (`"https://auth.example.com/signin/"`), or a path or URL name this URLconf serves; anything else is `E025` and the authorize view refuses to redirect there (`ImproperlyConfigured`). A path passes `E025` but stapel-core resolves it against this URLconf (`stapel_core.mounts.E001` when nothing serves it, unless it falls under an external mount declared in `STAPEL_MOUNTS`), so a sign-in page the frontend serves is written as the https URL (`test_login_url_path_must_be_served`). Unauthenticated users go there with `next=<authorize path>?<original query>`; the login flow must honour only same-origin `next` values and bring them back with the session cookie this origin reads. That sign-in is one of this module's doors that can issue a first, non-guest session on its own (`urls_v1.FIRST_SESSION_FLAGS`: e-mail, phone, password, social login, SSO, magic link; not anonymous, QR, passkey, legacy token or login grant, `NOT_A_FIRST_SESSION_FLAGS`), or the host's own sign-in served at `LOGIN_URL`. With none of those doors on, `check` reports `W017`, a Warning (a host with its own sign-in is valid, and an Error would stop `migrate`).
- The consent step needs a recent interactive sign-in before a client's first consent (`CONSENT_FRESH_LOGIN_SECONDS`). The built-in signal is the creation time of the first-party session (`UserSession.created_at`, found through the `sid` claim of the first-party JWT): a browser signed in through the Django session alone has no such time and is asked to sign in. A host whose login does not issue first-party JWTs sets `AUTHENTICATED_AT` or `CONSENT_FRESH_LOGIN_SECONDS: None`. `last_login` is not used: core's JWT middleware calls `login()` on every request, which updates it.

`OAUTH_SERVER` keys (`CONFIG_DEFAULTS`): `ISSUER`, `ISSUER_ALLOW_PATH` (False), `RESOURCES`, `DEFAULT_RESOURCE` (first of `RESOURCES`), `CIMD_ENABLED` (True), `CIMD_ALLOWED_HOSTS`, `SCOPES`, `DEFAULT_SCOPES` (None = all), `ACCESS_TOKEN_LIFETIME_SECONDS` (3600; bounds 60 s..24 h), `REFRESH_TOKEN_IDLE_SECONDS` (30 days, counted by DOT from the access token's expiry; bounds 1 h..90 d), `PRINCIPAL_POLICY` (dotted path to `policy(user) -> reason | None`, on top of the built-in floor), `RESOURCE_SERVERS` (`{confidential client_id: resource}`, each resource one of `RESOURCES`; empty = introspection answers 401 to everyone), `CLIENT_ID_FROM_ASSERTION` (True; see the token view), `RESOURCE_LABELS` (`{resource: label}` for the consent page; default the resource's host), `READ_ONLY_SCOPES` (scopes that only read; the page says read-only only when every granted scope is one), `VERIFIED_CLIENT_NAMES` (`{client_id: name}` an operator vouches for; ignored for metadata-document clients), `CONSENT_FRESH_LOGIN_SECONDS` (900; bounds 60 s..24 h, None disables; see the consent step), `CONSENT_APPROVED_BEFORE_EXEMPT` (True; False makes every consent ask for a fresh sign-in, approved before or not), `AUTHENTICATED_AT` (dotted path to `hook(request) -> aware datetime | None`), `CONSENT_CONTEXT` (dotted path to `hook(request, context) -> dict` of extra template variables), `CONNECTION_ABSOLUTE_SECONDS` (90 days from the consent, never moved; bounds 1 d..366 d), `CONNECTION_MAX_PER_USER` (20 live connections per user; 1..100), `DELEGATION_SCOPES` (`{granted OAuth scope: stapel-core delegated scope}`; `{}` = the token exchange answers 404), `DELEGATION_LIFETIME_SECONDS` (300; 30..300, core clamps again), `CONNECTIONS_URL` (None; where the user lists and disconnects connections: an absolute path on this site or an https URL on the issuer's origin, `E030`; the page at the cap and the new-connection notification link to it, and without it the cap page tells the user to sign out everywhere), `CONNECTION_NOTIFICATION_TYPE` (None = no notification; a notification type name, and only with `CONNECTIONS_URL`, `E031`; see *New-connection notification*), `ACTIVITY_TOPIC` (None = no activity log; a topic name, `E032`), `ACTIVITY_SERVICES` (`{service name: [resources of RESOURCES]}`; required with a topic, `E032`), `ACTIVITY_MAX_ROWS_PER_CONNECTION` (2000; 100..100000), `ACTIVITY_MAX_NEW_ROWS_PER_MINUTE` (20; 1..1000: distinct new activity rows one connection opens in one minute; see *Activity log*), `RETENTION_DAYS` (30; 7..365: how long ended connections and activity rows are kept; see *Activity log*), `DCR_ALLOWED_REDIRECT_URIS` (`{}`; an exact https return address -> operator-vouched name map for the listed-address client registration, `E036`; empty turns the route off and keeps `registration_endpoint` out of the metadata, see *Listed-address client registration* below). The dict is closed: any other key, or an `OAUTH_SERVER` that is not a dict, is `E020`. Every key has one type (`config.CONFIG_TYPES`, `E023`): `ISSUER_ALLOW_PATH`, `CIMD_ENABLED`, `CLIENT_ID_FROM_ASSERTION`, `CONSENT_APPROVED_BEFORE_EXEMPT` a real `bool` (`"False"` is not False); `ACCESS_TOKEN_LIFETIME_SECONDS`, `REFRESH_TOKEN_IDLE_SECONDS` an `int` that is not a `bool`; `RESOURCES`, `CIMD_ALLOWED_HOSTS` a list or tuple of `str`; `DEFAULT_SCOPES` `None` or a list or tuple of `str`; `SCOPES`, `RESOURCE_SERVERS` a dict of `str` to `str`; `ISSUER` a `str`; `DEFAULT_RESOURCE` `None` or a `str`; `PRINCIPAL_POLICY`, `AUTHENTICATED_AT`, `CONSENT_CONTEXT` `None`, a dotted path or a callable; `RESOURCE_LABELS`, `VERIFIED_CLIENT_NAMES` a dict of `str` to `str`; `READ_ONLY_SCOPES` a list or tuple of `str`; `CONSENT_FRESH_LOGIN_SECONDS` `None` or an `int` that is not a `bool`; `CONNECTION_ABSOLUTE_SECONDS`, `CONNECTION_MAX_PER_USER`, `DELEGATION_LIFETIME_SECONDS` an `int` that is not a `bool`; `DELEGATION_SCOPES` a dict of `str` to `str`; `CONNECTIONS_URL`, `CONNECTION_NOTIFICATION_TYPE`, `ACTIVITY_TOPIC` `None` or a `str`; `ACTIVITY_SERVICES` a dict of `str` to a list or tuple of `str`; `ACTIVITY_MAX_ROWS_PER_CONNECTION`, `ACTIVITY_MAX_NEW_ROWS_PER_MINUTE`, `RETENTION_DAYS` an `int` that is not a `bool`; `DCR_ALLOWED_REDIRECT_URIS` a dict of `str` to `str`. The builder never raises in a settings module: a wrong-typed value is built as its default, and `E023` refuses the mount.

**Not configurable** (`config.FIXED`): PKCE required with S256 only; no implicit or password grant; RFC 9207 `iss`; hashed access/refresh tokens; refresh rotation, family revocation on replay, grace 0 (DOT cannot combine hashed storage with a grace window, `oauth2_provider.E001`); exact redirect matching, `http` only on loopback (any port, `localhost` included); stock django-oauth-toolkit DCR off (`DCR_ENABLED=False`; the listed-address registration below has its own route, independent of DOT's `register/` views); no OIDC; consent always an explicit POST; only `authorization_code` and `refresh_token` served; authorization codes live 60 s; the scopes backend, oauthlib server and backend classes, `EXTRA_SERVER_KWARGS` and the CIMD fetch caps (5 s wall-clock, 16 KiB, 10 in flight, 60 s failure backoff, 300..86400 s cache) pinned. Change the server through `OAUTH_SERVER`, never by editing `OAUTH2_PROVIDER`: `E010` reports every builder key whose effective value differs and every `OAUTH2_PROVIDER` key the builder does not emit (only `ALWAYS_RELOAD_OAUTHLIB_CORE`, a per-request rebuild for test isolation, is accepted), because DOT ignores a misspelt key silently and honours any other.

Stored in plaintext, by DOT: a pending authorization code, for at most 60 s (access and refresh tokens are SHA-256 checksums). DOT logs the authorization response URL, code included, at DEBUG: keep the `oauth2_provider` logger at INFO or above (`W016`).

| Piece | Where | Contract |
|---|---|---|
| Validator | `oauth_server/validators.py: StapelOAuth2Validator` | Resource allowlist when the code is written (`save_authorization_code`), at the exchange and at refresh (`_check_and_set_request_resource`); a missing resource becomes `DEFAULT_RESOURCE` on the grant row, once, never on a user-less token. `validate_grant_type` serves only the code and refresh grants. `_load_application` calls `client_admitted` (both `cimd_client_admitted` and `dcr_client_admitted`) and refuses a row once the source's rule no longer holds: a CIMD row when CIMD is off or the host failed the current allowlist, a DCR row when one of its addresses left `DCR_ALLOWED_REDIRECT_URIS` or the set no longer carries one name. Authorize, token and revoke all go through here, and introspection / token exchange through `views._client_admitted`, so a suspension holds everywhere (nothing is revoked; re-listing restores). `_load_application` also treats a `client_id` holding a NUL or a lone surrogate as unknown without querying (PostgreSQL refuses a NUL in a text column): `invalid_client` 401 at token and revocation, DOT's unknown-client error page (400) at authorize; introspection does the same for its credentials and `validate_code` for the code. `save_bearer_token` locks the presented refresh token and treats one already rotated by a concurrent request as reuse: family revoked, `invalid_grant` |
| Principal floor | `oauth_server/validators.py: principal_refusal(user)` | Built in, not a hook: a deleted, inactive, staff, superuser or guest (`is_anonymous` true) user is refused at consent (authorize answers 403), at the code exchange, refresh and token exchange (`invalid_grant`), and introspection answers `active: false` for their tokens. stapel-core refuses the last three on every delegated request anyway, so a connection for them could never read. At refresh and exchange a refused user's connection ENDS (`account_deactivated` for an inactive user, `principal_refused` otherwise). Runs before the host policy; no hook or policy can lift it (`test_floor_refuses`, one case per flag at all five sites under a policy that allows everyone) |
| Connections | `oauth_server/connections.py`, model `Connection` (migration `0003`; `0007` adds the activity trim counters, `0008` `notice_attempted_at`, both additive) | One consent = one connection; see *Connections* below |
| Activity log | `oauth_server/activity.py`, models `ConnectionActivity`, `ConsumedAccessRecord` (migration `0005`, additive: two new tables, nothing existing altered, so no lock on a live table; migration `0007` adds the trim counters `activity_trimmed`, `activity_trimmed_last_at` to `Connection` (a default, no rewrite on PostgreSQL 11+) and the `overflow` outcome (choices only, no SQL); indexes: the unique row key `(connection, bucket, service, route, object_id, workspace_id, outcome)` serves the upsert, the per-connection trim and the cascade, so the foreign key carries no index of its own; `bucket` alone serves the purge; `event_id` unique serves the dedupe, `consumed_at` the forgetting) | What connected applications read, from stapel-core's access records; see *Activity log* below |
| Token exchange | `oauth_server/views.py: TokenExchangeView`, path `token_exchange/` | RFC 8693 for resource servers; see *Token exchange* below |
| Listed-address registration | `oauth_server/views.py: ClientRegistrationView`, `oauth_server/registration.py`, path `register_client/` | RFC 7591, limited to operator-listed addresses (`OAUTH_SERVER["DCR_ALLOWED_REDIRECT_URIS"]`). Off (404 for every method, decided in `serve()`) while the setting is empty, and absent from the metadata then. POST only when on, JSON body at most 16 KiB; ONE shared public row per address set (deterministic `client_id` = `"dcr-"` + sha256 of the sorted addresses joined by newline, first 40 hex); never a `client_secret`, a registration access token or a management URL in the answer. The assistant's own `client_name` is ignored (the consent page shows the listed name instead); `grant_types` and `response_types`, if present, must include `authorization_code` and `code`; everything else is dropped. The same request again gives the same answer; two workers racing meet on the unique `client_id` through `get_or_create`. See *Listed-address client registration* below |
| Code replay | `StapelOAuth2Validator.save_bearer_token`, `TokenView._end_if_replayed`, table `stapel_auth.oauth_server.models.RedeemedAuthorizationCode` (app label `stapel_auth_oauth_server`, migrations `0001`, `0006`) | Every code exchange records the code's SHA-256 with the refresh-token family it started and the application that redeemed it (`application_pk`), for the code lifetime counted from the redemption (60 s, so up to about 120 s after the code was issued; expired rows are deleted by the next exchange, no cron). A later presentation of that code **by the application that redeemed it** (a confidential application only when the request authenticated as it) that the token endpoint refuses with any 400 except `invalid_client` ends the connection (`token_replay`): the family revoked, rotated descendants included. Another client presenting the code, a confidential application's request without its secret, a request refused before its client was authenticated or identified, a refresh request carrying `code=` and a presentation after the record's lifetime end nothing (`test_a_spent_code_presented_by_another_client_ends_nothing`, `test_a_confidential_clients_spent_code_ends_only_with_its_secret`, `test_a_refresh_grant_carrying_a_spent_code_ends_nothing`, `test_a_replay_after_the_record_lifetime_ends_nothing`). The decision is taken in one place, the token view, from the client, grant type and code the validator authenticated and read (`validators.presented`), never from the form again. Two concurrent exchanges meet on the record's uniqueness: the second is refused and its refusal ends the first (PostgreSQL test). A second exchange that passed the grant check before the first committed and is then refused by the pending-connection check, PKCE (`invalid_grant`, or `invalid_request` for a missing verifier) or the redirect check (`invalid_request`) is a replay too, and a grant deleted under it answers `invalid_grant`, never a 500 (`test_second_code_exchange_parked_after_the_code_checks`, PostgreSQL, the window held open in each step; `test_a_presentation_refused_as_invalid_request_after_the_redemption_is_a_replay`). Every family revocation (code replay, interleaved refresh, DOT's stale-token reuse detection) goes through `validators.revoke_family`, which locks the family's live rows in pk order before DOT's UPDATE, so a successor inserted by a rotation in flight is revoked too (PostgreSQL tests, forced and free running, plus refresh + refresh + revoke + replay rounds without deadlock) |
| Hook: principal | `StapelOAuth2Validator.refuse_principal(user, request, *, step)` | Host policy on top of the floor (`policy(user) -> reason | None`; `step` is for the log line). Called at consent (`"consent"`), the code exchange (`"code"`), refresh (`"refresh"`), introspection (`"introspect"`) and token exchange (`"exchange"`); a reason → `invalid_grant` / `active: false` / the refusal page. A refusal SUSPENDS: nothing is revoked or ended, and lifting the policy restores the connection (`test_policy_refusal_suspends`) — what a rollout allowlist relies on |
| Hook: connection | `StapelOAuth2Validator.connection_alive(refresh_token, request)` | Called on refresh only after the library's own rule found the connection alive, so it can refuse more but never revive an ended, expired or floor-refused connection (`test_connection_alive_hook_can_only_narrow`). Default: the library's verdict again |
| CIMD fetcher | `oauth_server/cimd.py: NormalisingMetadataFetcher` | Refuses a client_id URL with an explicit non-443 port, userinfo or a fragment before any DNS; then DOT's `_validate_client_id_url` and `_resolve_and_validate` (every address public) and a connection to a resolved address only (SNI, certificate and `Host` use the hostname; no redirects, no retries) under ONE wall-clock deadline, `CIMD_FETCH_TIMEOUT_SECONDS`, over connect, TLS handshake, response headers and body (`DeadlineHTTPSConnection`: every socket wait gets what is left of it). DNS resolution is bounded by the system resolver, not by the deadline (that would take a thread per fetch); a resolution ending past the deadline refuses the fetch before connecting. DOT's `_read_document` reads the response (status, content type, 16 KiB cap, JSON object). Then the document is refused if any redirect URI is `http` off loopback or has an invalid port, and becomes `grant_types=["authorization_code","refresh_token"]` iff it allows `authorization_code`, and `token_endpoint_auth_method="none"` iff it offers `none` — the singular value, a list under that key, or `token_endpoint_auth_methods_supported` (a singular method we do not implement next to a list offering `none` is registered as public + PKCE; `jwks_uri` and the signing alg are not stored). Absent means `client_secret_basic`: refused; a malformed list: refused. Delete it when `test_stock_dot_still_refuses` fails and DOT bounds a fetch by one deadline |
| Authorize view | `oauth_server/views.py: AuthorizationView`, `oauth_server/consent.py` | The consent step is this package's own page, not DOT's template. GET validates the request, then opens a server-side transaction and renders the page; a GET never issues a code. The page carries only an opaque transaction id and the CSRF token; the transaction (table `AuthorizationTransaction`, migration `0002`) stores the validated parameters, the SHA-256 of the id, the user and a random value kept in the session, lives 10 min, is single-use (an atomic delete), at most 20 pending per user (`TRANSACTIONS_PER_USER`; at the cap a new page replaces the oldest only if that one is older than 30 s, `TRANSACTION_EVICT_AFTER_SECONDS`, otherwise the request gets a localised "too many requests are waiting" page, 429 with `Retry-After`, so a flood of authorize requests cannot push out the page the user is reading; checked without a lock, so concurrent requests may overshoot the cap by their number), expired rows purged on use (no cron). The POST answers only exactly one `action=allow` or `action=deny` (Deny first in the DOM; anything else, a repeated `action` included, re-renders the page, 400, no code); it re-checks user, session, expiry, the client (still allowed, redirect still registered), the principal and the resources, then issues the code for the stored parameters only: the POST's query and body cannot change them. Deny → `access_denied` with `state` and `iss`. `prompt`: `none` → `interaction_required` (`login_required` signed out), `login` → a new sign-in, `consent` → the page, anything else or a repeat → `invalid_request`, all after the client and redirect are validated; not advertised (no OIDC). `iss` on every redirect back; refuses a path containing `/api/`. Before anything is stored (and, on the POST, before the transaction is consumed) every value the code issuance writes is bounded (`views.stored_request_problem`): `code_challenge` matches `[A-Za-z0-9._~-]{43,128}` with method `S256`, `state` at most 2048 characters (`STATE_MAX_LENGTH`), `redirect_uri` and each resource at most 2048 (`URI_MAX_LENGTH`), each scope at most 255, `response_type` `code`, none holding a NUL or a lone surrogate; a violation is `invalid_request` at the validated redirect (an unacceptable `state` is not echoed), signed in or not, never a 500 (PostgreSQL fuzz in CI). The resource owner is the first-party cookie identity (the session, or the first-party JWT cookie, which stapel-core's `JWTAuthMiddleware` turns into a login); a bearer header is refused (403) and a login made within that request is undone. Signed-out users go to `LOGIN_URL?next=<authorize path + the original query>` (`E025`) |
| View attributes | `oauth_server/views.py: ServedByPosture.as_view` | Every package view carries the view-function attributes its django-oauth-toolkit counterpart carries (`login_required = False` from `login_not_required`, `csrf_exempt`), copied from every `dispatch` up the MRO; no documented difference (`tests/test_oauth_server_view_attributes.py`). So behind Django's `LoginRequiredMiddleware` the token, revocation, introspection and metadata endpoints answer unauthenticated clients and authorize keeps its own sign-in handling |
| Token view | `oauth_server/views.py: TokenView` | Any `grant_type` other than `authorization_code` / `refresh_token` (missing included) → 400 `unsupported_grant_type` before DOT sees it |
| Client id from an assertion | `oauth_server/views.py: client_id_from_assertion` (token and revocation views) | With `CLIENT_ID_FROM_ASSERTION` on: a request with no `client_id` and no `Authorization` header whose `client_assertion_type` is `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` is read as carrying `client_id` = the assertion payload's `iss`, when `iss == sub` is an https URL of at most 255 visible ASCII characters (anything else is treated as no assertion), the assertion is at most 8192 characters with exactly three segments and a JSON-object payload, and that id is an existing **public** client **registered from a metadata document**. Then the ordinary public-client path runs (PKCE verifier, exact redirect, code bound to that client). This is identification, not authentication: **the assertion is not verified, nothing is fetched because of it, a confidential or manually registered client is never reached this way, and tokens are not bound to any client key.** Anything malformed is the same 401 `invalid_client` as without it. A `client_id` and an assertion naming different clients → 400 `invalid_request` (RFC 6749 §5.2); naming the same one, `client_id` is used |
| Introspection | `oauth_server/views.py: IntrospectionView` | RFC 7662, POST only. Caller: a confidential client listed in `RESOURCE_SERVERS`, HTTP Basic or body credentials, non-empty secret; else 401. HTTP Basic credentials are form-urlencoded before base64 (RFC 6749 §2.3.1): a client id or secret holding `+`, `%` or `:` must be sent encoded (`+` otherwise reads as a space). Every refusal after the credentials are read spends one secret-hash verification (a dummy one for an unknown or unlisted id), so timing does not tell which ids exist (`ResourceServerEndpoint`, shared with the token exchange). `active: true` only for a live access token whose audience holds the caller's resource, whose connection is alive and whose user passes the floor and the host policy; `aud` then lists the caller's resource only, never the token's other audiences, `connection_id` names the connection and `exp` is never past the connection's absolute end. A read: it never ends a connection and never moves `last_used_at` |
| Metadata | `oauth_server/views.py: ServerMetadataView` | DOT's RFC 8414 view; issuer and endpoint URLs from `ISSUER`; introspection never lists `none`. `registration_endpoint` appears only while `DCR_ALLOWED_REDIRECT_URIS` is non-empty, built with the toolkit's shared helper; with the list empty the document is byte-identical to the one before the listed-address registration landed |
| Checks | `oauth_server/checks.py` | `E009` extra missing, or `oauth2_provider` / `stapel_auth.oauth_server` not installed · `E010` settings drift · `E011` issuer · `E012` CIMD on, allowlist empty · `E013` resources · `E014` scopes (`introspection` reserved: a token carrying it may introspect any token) · `E015` a hook (`PRINCIPAL_POLICY`, `AUTHENTICATED_AT`, `CONSENT_CONTEXT`) does not import · `E016` CIMD host not an exact hostname · `E017` lifetime out of bounds · `E018` `RESOURCE_SERVERS` outside `RESOURCES` · `E019` mounted under `/api/` · `E020` unknown `OAUTH_SERVER` key · `E021` a DOT view (subclass, wrapper) or a protocol view of this package mounted outside the factory (not the connected-applications API) · `E022` a DOT model swapped (`OAUTH2_PROVIDER_*_MODEL` naming anything but the stock model, compared as Django does, model name case-insensitively: the posture relies on DOT's hashed `token_checksum`, `token_family`/`revoke_family`, `resource` and `registration_source` columns and the methods that maintain them, which an override could undo unseen) · `E023` an `OAUTH_SERVER` value of the wrong type · `E024` core's `EmailAuthBackend` in `AUTHENTICATION_BACKENDS` · `E025` `LOGIN_URL` not a path or an https URL on the issuer's origin · `E026` `DELEGATION_SCOPES` naming a scope outside `SCOPES`, mapping to something that is not one delegated scope name (`[A-Za-z0-9._:-]{1,64}`), set while `RESOURCE_SERVERS` is empty, or a stapel-core that cannot mint delegated tokens · `E027` `REFRESH_TOKEN_IDLE_SECONDS` longer than `CONNECTION_ABSOLUTE_SECONDS` · `E028` this service accepts delegated tokens (`STAPEL_DELEGATION["ACCEPT"]`): the authorization server never admits what it mints · `E029` `DEFAULT_SCOPES` None (every scope for a client that asks for none) while a configured scope is outside `READ_ONLY_SCOPES` · `E030` `CONNECTIONS_URL` neither an absolute path nor an https URL · `E032` `ACTIVITY_TOPIC` not a topic name, or set with an empty `ACTIVITY_SERVICES`, a service name core would not publish, or a bound resource outside `RESOURCES` · `E036` a `DCR_ALLOWED_REDIRECT_URIS` entry is not an absolute `https` URL on a listable host (no userinfo, no fragment, at least two labels, printable ASCII without spaces, at most 2048 characters, a path required and without a backslash or a `.` / `..` segment, no `code`, `state`, `iss` or `error*` in the query, lowercase scheme and hostname as written), or its name is blank, over `NAME_LIMIT` characters, a control character holder, or would render as nothing on the consent page, or one name carries more than ten addresses · `W017` (Warning) no door that can issue a first, non-guest session (`urls_v1.FIRST_SESSION_FLAGS`) is on: unless the host serves its own sign-in at `LOGIN_URL`, a signed-out user sent there cannot get the first-party session consent needs · `W016` `oauth2_provider` logger at DEBUG (bounds of the connection, delegation, activity and retention settings join `E017`) |

#### Connections

`Connection` (app `stapel_auth_oauth_server`, migration `0003`, add-only) is one consent: the user, `client_id` (not a foreign key: metadata-document rows are purged by DOT), exactly what the page showed (`client_host`, `client_name`, `client_verified`, `redirect_uri`, `redirect_host`), the granted `scopes` and `resources` (lists; several scopes are carried through to the delegated token), `status` (`pending` / `active` / `ended`), the code's SHA-256 (`code_checksum`, cleared at activation), the DOT `token_family`, `access_token_checksum` (only for an exchange that issued no refresh token), the approving first-party session (`approved_sid`, `approved_authenticated_at`), the approving address and user agent (shown only to the user, cleared when it ends), the page `language`, `consented_at`, `activated_at`, `last_used_at`, `absolute_expires_at` (= `consented_at` + `CONNECTION_ABSOLUTE_SECONDS`, never moved), `ended_at`, `end_reason`, `notified_at` (for the notification slice). `DelegatedMint` records every delegated token minted for it (`jti`, resource server, expiry). Indexes: `(user, status)`, `(status, absolute_expires_at)`, `(status, last_used_at)`, `(status, consented_at)`, `(status, ended_at)`, unique `token_family`, unique `code_checksum`, `approved_sid`, `client_id`, mint `(connection, expires_at)`.

Lifecycle:

```
Allow ──► pending ──(code exchanged: user.connection_created)──► active ──► ended (user.connection_ended)
  │          └── code expires unredeemed ──► ended (not_redeemed, no event)
  ├── at CONNECTION_MAX_PER_USER live (active + redeemable pending): page naming the cap and a way out (409), nothing written
  └── approving first-party session revoked, expired or unknown when the answer is written: refused (400), nothing written
Deny ──► nothing recorded
```

The code is issued only with its pending connection, in one transaction with the grant row (`save_authorization_code`), the user's row locked so concurrent answers cannot pass the cap together; a code without one mints nothing (`test_code_without_connection_mints_nothing`). Alive = `active`, `now < absolute_expires_at`, `now - last_used_at < REFRESH_TOKEN_IDLE_SECONDS`, the user passing the floor. `last_used_at` moves on refresh and exchange, not on introspection.

| Trigger | Result |
|---|---|
| refresh or exchange past the absolute lifetime | ended `absolute_expired` |
| refresh or exchange past the idle window | ended `idle_expired` (DOT's own idle refusal is settled the same way) |
| refresh or exchange by an inactive user / staff, superuser, guest | ended `account_deactivated` / `principal_refused` |
| host `PRINCIPAL_POLICY` refuses | suspended: refused, nothing revoked |
| `SessionService.revoke_all` (sign out everywhere, password change, password reset, every caller) | every connection of the user ended `revoke_all` |
| refresh-token reuse detected on a first-party session (`revoke_on_reuse`) | the connections that session approved ended `session_compromised` |
| account deactivated (the `is_active` flip, after commit) | ended `account_deactivated` |
| erasure (`erase_subject`) / user row deleted | ended `account_erased`, then the user's activity is deleted under the connection locks and the rows are deleted |
| code replay, refresh-token reuse (DOT's or an interleaved one) | that family's connection ended `token_replay`; the user's others untouched |
| RFC 7009 revocation of one of its refresh or access tokens by its client | ended `client_revoked` |
| single sign-out, single session revoke, session row deleted | nothing |
| the next consent page (`connections.sweep`, small) | at most `SWEEP_ENDS_PER_REQUEST` (5) due connections ended, the kinds sharing it: pending past the code lifetime `not_redeemed`, active ones past a limit; at most `SWEEP_DELETES_PER_REQUEST` (25) rows of each kind past `RETENTION_DAYS` deleted (ended connections with their mints and activity, activity rows; `connections.purge_retained`, the only age-based deletion; it never ends anything); then the pending revocations and notifications retried |
| `manage.py oauth_server_sweep` (`connections.drain`) | the same, `SWEEP_LIMIT` (200) rows a step, step after step until nothing is due, plus expired mint rows and consumed record ids, then the pending revocations until none is left, the store refuses or 120 s have passed; refuses with the server off. Schedule it about every minute (and after an outage): the request paths retry pending revocations at most once per 30 s with a 1 s budget, so a large backlog outlives its tokens there (measured: 5000 ids pending, a store taking 20 ms a write, request paths alone wrote 429 of them, 9 %, before the rest expired and were admitted for their remaining life; at 5 ms a write, 27 %; this command wrote all 5000 in 112 s), and consent pages alone end five connections per page |
| the user disconnects (`DELETE connections/<id>/`, see *Connected applications*) | ended `user_revoked`, the user as actor |

`connections.end_connection(connection, reason, actor=None)` is the only writer of `status="ended"` (AST roster, `test_the_only_writer_of_ended`): in one transaction it locks the row, marks it ended, clears address and user agent, revokes the token family (`validators.revoke_family`) and its access token, emits `user.connection_ended` (when it had been active) and records every unexpired minted delegated `jti` as a `PendingRevocation`, in the same commit. **No call to the revocation store runs inside that transaction, and the end never depends on the store.** The database side always commits: the connection ended, its family and access token revoked, so refresh, introspection, the token exchange and any new mint refuse at once and unconditionally. After the outermost transaction commits (`transaction.on_commit(robust=True)`), `connections.flush_pending` writes the pending `jti`s to stapel-core's revocation store, latest expiry first, and deletes each one it takes; the first write the store does not take stops the flush, whether it answered False (stapel-core's `TokenBlacklist` turns its cache's errors into False) or raised, and so does `connections.STORE_BUDGET` (1 s of wall-clock time, checked before each write). A store that is down costs one failed write per call, a slow one about a second, never one per `jti` and never under the connection's or the user's lock. When any stays pending, one ERROR is logged per end (counts, never a `jti`) and the counter `stapel_auth:oauth_server:blacklist_refused` is bumped. `connections.retry_pending_revocations()` (same rules) writes them again, latest expiry first, `SWEEP_LIMIT` (200) a batch, batch after batch until none is left, a write fails or its budget has passed (`STORE_BUDGET`, 1 s, on a request path); an entry is deleted once the store takes it or its token has expired. On a request path it runs through `connections.retry_pending_throttled`, at most once per mark per `connections.LIST_RETRY_INTERVAL_SECONDS` (30; `connections.claim_mark`: only True or False from `cache.add` is an answer, and a cache that raises or answers anything else, as an error-swallowing client answers None, falls back to a mark in the process with the same interval, so one retry per interval per process, never none and never every call; the activity log's busy WARNING and after-end ERROR use the same marks): the connection list per user, the token exchange's `purge_mints` and the consent page's `sweep` sharing one mark (`SHARED_RETRY_KEY`), so no hot path repeats a failing burst. A marked retry that wrote everything drops its mark (the next call on that path is due at once); one that stopped on a failed write, or spent its 1 s with ids left, keeps the mark for its 30 s. `manage.py oauth_server_sweep` retries without a mark, until nothing is pending, the store refuses a write, or `connections.DRAIN_STORE_BUDGET` (120 s) has passed. **Retried only by that command, so hosts must schedule it**: the entries of an erased user (the connection is gone, the entry's `connection` is NULL: the connection list's per-user retry never sees them, only the exchange's and the consent page's shared mark does) on a deployment where neither runs, and every entry of a quiet deployment (no successful token exchange and no consent page in the meantime; a refused exchange, the ended connection's own token included, retries nothing, and a connection list retries only its user's entries). The flush works from the `jti`s, not the connection, so it also runs when an erasure or a user deletion removed the rows in the same transaction. Exposure, stated plainly: between the commit and the flush (milliseconds), and while the store refuses writes, a delegated token minted before the end stays admitted by the resource services until a retry writes it after the store recovers, and never past its remaining lifetime (`DELEGATION_LIFETIME_SECONDS`, at most 300 s); nothing else of the connection does (`tests/test_oauth_server_revocation_store.py::test_the_exposure_bound_with_the_store_down`, `::test_the_exposure_bound_with_the_real_store_down` with stapel-core's real class over a failing cache). The first retry after the recovery is the next request on a marked path once its mark has lapsed (at most 30 s after that path's last failed retry, and only if such a request comes), or the sweep command; it writes what its 1 s allows, latest expiry first (a store answering in about a millisecond takes about a thousand ids, one answering in 50 ms about 20), and the rest waits for that path's next retry 30 s later or for the command, which writes them all. Sign out everywhere, a password change or reset and a disconnect never fail because of the store. The pending entries are not tied to the user: erasure removes the connection and the entry stays until written or moot. Idempotent: a second call returns False and emits nothing. The session side reaches it through `sessions.services.register_account_listener` (events `revoke_all`, `session_compromised`, `deactivated`, `erased`), registered by this app's `ready` with a user `pre_delete` receiver; a listener's exception propagates rather than leave a credential alive quietly.

**Writing a stored account.** `accounts.lock_active(user, holds=)` (a door a person comes through) or `accounts.lock_row(user)` (operators, bookkeeping) first: the row lock, then the whole row read again into *user*, so nothing set on the instance before survives. `lock_active` refuses an inactive account (`account_disabled`) and one that is gone, has another password, is no guest any more or holds another contact than the one proved (`invalid_credentials`). Change the instance after it, then `accounts.save_account(user, *fields)`: those fields and `updated_at`. A new account is one insert, `accounts.create_account`. `tests/test_account_writes.py` fails for a function that does otherwise.

**Lock order, everywhere in this package: the contact's advisory lock (`accounts.contact_transaction`, several in sorted order), then the user row (`sessions.services.lock_user`), then the user's other rows (a change request, a session), then the connection row, then the token family.** A path takes the ones it needs, in this order. Every sign-in takes the user row before its check and holds it until its session is written, so whoever ends the sessions either sees that session or is seen by the check (`tests/test_session_mint_lock_pg.py`). `tests/test_contact_lock_pg.py::test_every_path_takes_the_contact_then_the_user_then_the_users_rows` reads the order from the SQL of every contact writer. The consent answer holds the user's row (`FOR NO KEY UPDATE`, `connections.lock_user`) from re-reading its approving first-party session in the database to the commit of its pending connection, and `end_for_user` takes the same lock before listing: a trigger either ends the new connection or the answer finds the session revoked, never neither. `FOR NO KEY UPDATE` does not wait on the `FOR KEY SHARE` a token insert takes on its user row, so a refresh holding a connection lock never deadlocks against a trigger. Refresh and code exchange lock the connection before DOT's rows (`save_bearer_token`), the exchange locks the connection before writing its mint, `end_connection` locks the connection before `revoke_family` locks the family, and a path that knows only a family (replay, reuse, RFC 7009) goes through `connections.end_family`, which locks the connection holding it first. Pinned from the SQL on PostgreSQL (`test_lock_order_connection_before_family`); races (exchange, refresh, code exchange, disconnect, sign out everywhere; 30 rounds each, free running and forced) in `tests/test_oauth_server_connections_pg.py`.

#### Connected applications (the user's list and disconnect)

DRF views (`oauth_server/api.py: ConnectionViewSet`) in the auth API, block `oauth_server_connections` of `AUTH_OAUTH_SERVER` (`get_oauth_connections_urls()`, part of `stapel_auth.urls`): with the axis off, or the server's apps not installed (`E009`), the routes are not mounted, and not in the schema while the axis is off; mounted by hand in either case they answer a rendered 404. Every answer carries `Cache-Control: no-store`. Callers: an authenticated, non-guest, non-enroll-only user of a first-party session. **A connected application never may**: a delegated (read-only, `stapel_core...delegation.is_read_only`) request and a request whose `request.auth` is one of django-oauth-toolkit's access tokens, or whose `Authorization: Bearer` value (read as oauthlib reads it: a case-insensitive scheme, then any whitespace run) hashes to an access token this server issued, get 403 `error.403.first_party_session_required` (`FirstPartyPrincipalOnly`). That covers a host that lists DOT's DRF authentication class and one that authenticates DOT tokens in a middleware from the header; a host that accepts this server's tokens any other way (a query parameter, a cookie) must refuse them on these routes itself. No step-up: removing access needs no extra proof.

| Method, path | Answer |
|---|---|
| `GET connections/` | 200 `{"connections": [...], "ended_truncated": bool}`. Active connections inside their absolute and idle lifetimes, newest first; each: `id`, `client_name`, `client_host`, `client_verified`, `redirect_host`, `on_this_device` (loopback redirect), `scopes` `[{name, description}]` (catalog `scope.<name>`, else `SCOPES`, in the request's language), `resources` `[{uri, label}]`, `read_only`, `consented_at`, `last_used_at`, `expires_at` (absolute), `idle_expires_at`, `approved_ip`, `approved_user_agent`, `status`, `ended_at`, `end_reason`, `revocation_pending` (ended, and a minted delegated token is still waiting for the revocation store; false otherwise). The list first retries the user's pending revocations, at most once per user per 30 s (`LIST_RETRY_INTERVAL_SECONDS`, a cache key), so a GET never turns into a stream of store writes. `?include=ended` adds ended connections that had been active and are still kept (30 days), newest end first, at most `connections.ENDED_LIST_LIMIT` (50; `ended_truncated` says more exist). Pending ones are not listed. Any other `include` → 400 |
| `DELETE connections/<uuid>/` | 204: `connections.disconnect(user, id)` → `end_connection(id, "user_revoked", actor=user)`; also 204 for the caller's own connection already ended, or pending (its code then never redeems). 404 `error.404.not_found` for any id the caller does not hold (another user's, unknown, malformed): the answer is the same. The 204 does not depend on the revocation store: a minted token it refused is pending (see above) and the list says `revocation_pending` |

| `GET connections/activity/` | 200 `{"items": [...], "next_anchor", "prev_anchor", "has_next", "has_prev", "count", "trimmed": [...]}`: the caller's activity rows (selected through `Connection.user`) whose minute is inside `RETENTION_DAYS` (a row past it is never listed, deleted yet or not), newest minute first; each `connection_id`, `service`, `route`, `object_id`, `workspace_id` (null when none), `outcome` (`ok`, `refused`, `error`, or `overflow`: the distinct reads of a minute past the per-minute bound, counted together, with an empty `service` and `route` and a null `object_id`), `count`, `first_at`, `last_at`. `trimmed`: for each connection in scope whose row cap removed rows, `{connection_id, rows, last_at}` (how many, and the latest time they recorded); empty when none, and a connection whose latest trimmed time is past `RETENTION_DAYS` is left out like its rows. Query: `connection` (a UUID the caller holds, any state; another user's or an unknown id is 404 `error.404.not_found`, the same answer and query count), `limit` (1..200, default 50), `anchor` + `direction` (`next` older / `prev` newer; stapel-core's `AnchorPagination`, tie-safe on the row id). Malformed → 400. Mounted before `DELETE connections/<id>/`, which would otherwise read `activity` as an id. A constant number of queries per page; no write. Treat every text field as data: it came from a resource service. |

After the 204: refresh → `invalid_grant`, introspection → `active: false`, exchange → `invalid_grant`, every delegated token already minted 401 at the services (`test_delete_is_immediate`). A resource server may still answer from its own introspection cache for up to its cache time. Disconnect racing refresh, exchange and code exchange: `tests/test_oauth_server_connected_apps_pg.py` (PostgreSQL).

#### Activity log (`oauth_server/activity.py`)

What a connected application read through a connection, for the user to see: "recent activity", a transparency feature, not an audit trail and not the alert channel. Fed by stapel-core's access records (`DelegationAccessMiddleware`, event `delegation.access`, published by each resource service on its `STAPEL_DELEGATION["ACCESS_TOPIC"]`, at most once).

- **Off unless** `AUTH_OAUTH_SERVER` is on, the server's apps are installed and `OAUTH_SERVER["ACTIVITY_TOPIC"]` is set. Both consumers are supported: the in-process subscriber (a topic and no broker; supported from the patch release after 0.57.0 on, with the stall-skip, deferred-bound and manual-transaction fixes) and the broker command. Then `ready()` subscribes `activity.handle_in_process` to the topic (in-process bus); on a broker run `manage.py consume_oauth_activity` (consumer group `auth-oauth-activity`; it refuses to start without a served topic). Every record is judged again, so a surviving subscription writes nothing once the axis or topic is off.
- **Binding** (`ACTIVITY_SERVICES`, `{service name: [resources]}`, required with a topic, `E032`): the record's `service` (the publisher's `SERVICE_NAME`) must be bound to the resource its token was minted for (`RESOURCE_SERVERS[mint.resource_server]`), and the connection must have granted that resource.
- **Ownership comes from the connection, never from the record.** Under the connection's row lock: the connection exists (this module never creates one, and changes only its trim counters), its user is the record's `user_id`, its client the record's `actor`, it was not ended `account_erased`, the record's `jti` (`[A-Za-z0-9_-]{1,64}`) is a `DelegatedMint` of that connection, the binding above holds, and the record happened while that token lived: `issued_at - 30 s <= occurred_at <= expires_at + 30 s` (`CLOCK_SKEW`). Otherwise dropped, logged at INFO and counted: `stapel_auth_oauth_activity_total{outcome=unknown_connection|foreign_user|foreign_client|erased|unknown_token|foreign_service|before_token|after_token|malformed|future|too_old|not_served|duplicate|late|busy|manual_transaction|reentrant|failed}`; `stored` when counted. **Not authenticated: the publisher.** What the bus cannot tell is who published: a service allowed on the topic that saw a token of a connection can add rows for that connection for the token's lifetime (at most `DELEGATION_LIFETIME_SECONDS` plus the skew), under any bound service's name, within the volume bounds below.
- **Never raises on a record.** Every text field is checked by shape and length and must be storable (no NUL, no lone surrogate), the time must convert to UTC; any error that is not the database's while judging or writing a record, and a value the database refuses (`DataError`), is `malformed`. Only a database failure raises (the broker redelivers).
- **Idempotent** on `event_id` (`ConsumedAccessRecord`, kept one day plus five minutes); a record older than one day (the mint retention) or more than five minutes in the future is not accepted.
- **After the end**: a record of a connection already ended is counted while it could be a read made before the end (`ended_at + DELEGATION_LIFETIME_SECONDS + 30 s`). An `ok` read later than that (judged before the token's own lifetime) means a revoked delegated token was admitted somewhere, or a publisher claims it: not stored, counted `outcome="after_end"` for every record (alert on that counter) and logged at ERROR (`ALARM`) at most once per connection per 10 minutes (`ALARM_LOG_WINDOW`; the rest at INFO). A later refusal or error is dropped (`late`).
- **Stored**, per minute (`bucket`), service, route name (`view_name`, `[A-Za-z0-9_.:-]{1,128}`, else empty), object id (the first UUID path parameter other than `workspace_id`), workspace id (path or query `workspace_id`, UUID only), outcome (`ok` < 400, `refused` 401/403, `error` otherwise): `count`, `first_at`, `last_at`. The minute and the times are `min(occurred_at, now)`: a publisher's clock never places a row in the future. Never the method, query values, titles, addresses, user agents, tokens or token ids; every field is checked by shape and length.
- **Volume and cost**: a connection opens at most `ACTIVITY_MAX_NEW_ROWS_PER_MINUTE` (20; 1..1000) distinct rows in one minute; further distinct reads of that minute are counted in one `overflow` row (empty service, route, object and workspace), and a row already open keeps counting. At most `ACTIVITY_MAX_ROWS_PER_CONNECTION` rows per connection (2000; 100..100000): when a row is added past it, the first written rows go (by insertion, the row id, never a time a publisher supplied; at most 100 per write), and the connection keeps how many went and the latest time they recorded (`activity_trimmed`, `activity_trimmed_last_at`), which the API returns as `trimmed`. So filling a connection's log with distinct reads takes at least `ACTIVITY_MAX_ROWS_PER_CONNECTION / (ACTIVITY_MAX_NEW_ROWS_PER_MINUTE + 1)` minutes (about 95 with the defaults), and the trace that something was removed stays. Per delegated request: one connection row lock, one mint lookup, one consumed-id lookup and insert, one row update, or a count of the minute's rows and an insert (plus one bounded trim query and a counter update when it trims), one commit, in a transaction of its own.
- **Forgetting**: the consumer itself deletes consumed ids past the accept window (by `consumed_at`) and activity rows past `RETENTION_DAYS` (rows it holds skipped), every 1000 records or 10 minutes after it last did (`activity.forget_if_due`): the broker command batch after batch (500 rows) until none is left, the in-process subscriber one batch per kind (it runs inside a resource request). The consent page's sweep does it too; no deletion depends on consent-page traffic.
- **Lock order**: the connection row, then activity rows; the consumer never takes a connection lock while holding an activity row. The purge deletes ended connections under their locks and activity rows it can lock without waiting (`SKIP LOCKED`). Erasure and the user's deletion lock the user's connections and delete their activity before the cascade, so a record committed between the cascade's collection and its delete cannot fail the deletion on the foreign key (`tests/test_oauth_server_activity_pg.py`, with its inversion).
- **Outages and waiting**: the in-process subscriber swallows every failure (counted `failed`) and bounds every wait. In one process, the records of one connection queue behind each other on a thread lock (kept only while a record of that connection holds or waits for it, and made only for a record whose token is a mint of that connection: the mint is read first, so records naming unknown connections create nothing); a record waits while the queue moves and is dropped (`busy`) once no record of its connection has finished for `activity.IN_PROCESS_QUEUE_TIMEOUT` (1 s), or after `activity.IN_PROCESS_QUEUE_LIMIT` (5 s) in all, so an application's own parallel reads are all counted, one after the other, and only the head of that queue asks the database. **It never writes inside a transaction of its caller** (a host middleware wrapping the request in `atomic`, a view under `ATOMIC_REQUESTS` making a nested delegated read): there the whole record, with the forgetting, is consumed once the caller commits (`transaction.on_commit`, in a transaction of its own, after the caller's locks are gone), so the connection row is never held for the host's transaction; a rollback of the caller's transaction loses that record, the accepted cost. The records one caller transaction deferred share one bound on its commit: `IN_PROCESS_LOCK_TIMEOUT` (250 ms) in all, counted from the first of them, for the queue and the row lock together; once it is spent the rest of them are dropped (`busy`, counted) without asking for the lock, so a host commit that deferred eight records while the row is held elsewhere waits 250 ms, not 2 s (`test_deferred_records_of_one_commit_share_one_lock_wait`). With autocommit off (no atomic block, or an atomic block entered with autocommit already off, where Django commits nothing on the block's exit, `connection.commit_on_exit` False, and runs no commit hook until autocommit is turned back on) the host manages its transaction itself and `on_commit` cannot be relied on: the record is dropped (`manual_transaction`, counted; one WARNING per 10 minutes), no lock is taken and no session setting is touched; manual transaction management is not supported by the in-process activity log (the broker consumer is unaffected). In its own transaction, on PostgreSQL, the head of the queue waits for the connection's row lock at most `activity.IN_PROCESS_LOCK_TIMEOUT` (250 ms, `SET LOCAL lock_timeout`) while another transaction holds it (an end, an erasure, a refresh, an exchange, another process's consumer). Its own transaction commits with `synchronous_commit = off` (the row lock is held until the commit; a crash can lose the last records of the log, never corrupt it), and the mint is read before the lock. Past either bound the record is dropped (`busy`, counted; one WARNING per connection per 10 minutes for each cause, with its own text: the row lock held by another transaction, or the in-process queue not moving). After a stall (no turn finished for that 1 s) the records of that connection do not wait for `activity.IN_PROCESS_QUEUE_STALL_SKIP` (5 s): each takes the turn if it is free and is dropped (`busy`) at once if not, so a stuck holder costs one request a second, not every request of that connection; any finished turn ends the skip, the stuck holder's included, so records arriving after it wait their turn again. A record whose own thread holds its connection's turn (a host receiver causing another delegated read of that connection while a record is consumed, the deferred record then running at the consumer's own commit) is dropped at once (`reentrant`, counted) instead of waiting for itself. On other databases the row lock is waited for as the backend waits (SQLite serialises writers under its busy timeout; MySQL under `innodb_lock_wait_timeout`); only the in-process queue's bound applies. The lock stays exclusive (`FOR UPDATE`): the per-minute bound and the trim count rows under it, and consumers sharing it would pass the bound together and deadlock on the trim counter. PostgreSQL tests: `test_an_applications_parallel_reads_are_all_counted[2|8|16]`, `test_the_in_process_consumer_waits_a_bounded_time_for_the_connection`, `test_a_record_inside_a_callers_transaction_is_consumed_after_its_commit`, `test_a_nested_read_in_an_atomic_request_is_recorded_after_the_view_commits`, `test_with_manual_transactions_the_record_is_dropped_untouched`. The broker command waits for the lock and lets a database error through so the bus redelivers; the consumed id keeps that safe. Records lost on the way are missing from the log: it is recent activity, **not an audit trail**. **Response latency, stated plainly**: the in-process subscriber runs inside the resource request (or right after its transaction commits) and the response waits for it. One record alone costs a few queries and a commit (milliseconds); an application's parallel reads of one connection are serialised, so a burst of N parallel reads adds up to N turns to the last one (measured on a loaded development machine, 32 parallel reads of one connection: about +165 ms median per request against the same reads without the consumer). Worst case for one request: `IN_PROCESS_QUEUE_LIMIT` (5 s) in the queue, then `IN_PROCESS_LOCK_TIMEOUT` (250 ms) for the row lock, then its own writes and commit, plus one forgetting batch per kind when due. A host that wants no added latency runs a broker bus (`STAPEL_BUS_BACKEND`; the in-process subscriber then receives nothing) and `manage.py consume_oauth_activity`, the out-of-process consumer, which no response waits for.
- **Reading**: `GET connections/activity/` (*Connected applications*).

#### New-connection notification

With `CONNECTION_NOTIFICATION_TYPE` set, a connection that becomes active (its code exchanged; never at consent) requests one notification through stapel-core's `request_notification`, after the activation commits (`transaction.on_commit`; a rolled-back activation requests nothing). The host registers the type and its copy in its notifications service; the library sends no text of its own. Arguments: the user's id and e-mail, `language` = the consent page's language, `dedup_key` = `oauth_connection:<connection id>`, `source_service` `auth`, and `variables` `{connection_id, client_name, client_host, client_verified, scopes: [{name, description}], read_only, connected_at, ip_address, manage_url}`: `client_name` is what the client calls itself (verified only per `VERIFIED_CLIENT_NAMES`), descriptions come from the consent catalog in that language, `ip_address` is where the consent was approved (the login alert's rule), `manage_url` is `CONNECTIONS_URL` made absolute on the issuer's origin. No token, code, checksum or family. `notified_at` records the request: **at most one per connection** (a re-consent is a new connection and a new notification; refresh and exchange request none). No request for a connection that is no longer active when the hook runs. A request refused or failed clears `notified_at`; the sweep (`connections.retry_notifications`, at most 10 per sweep) asks again for active connections activated in the last 24 hours with none, the idempotency key making a repeat safe; it takes the ones attempted longest ago first (`notice_attempted_at`, migration `0008`, never attempted first), so requests that keep failing never starve the newer ones; the attempt is stamped in a statement of its own before anything that can raise (the suppression counter, the request). It can still be lost: a process killed after claiming `notified_at` and before the bus took the request (never retried), and a connection that saw no sweep for 24 hours. At most `connections.NOTIFICATIONS_PER_DAY` (10) per user in 24 hours: the rest are counted (`stapel_auth.counters`), logged and recorded on the connection (`notice_suppressed_at`: never requested later), never queued. A failing or refused request is logged, clears `notified_at` and never fails the token response (`tests/test_oauth_server_connection_notice.py`). The link needs sign-in: no one-click revoke in a mailbox. Every client-supplied string in `variables` is untrusted: `client_name` has controls, markup characters, "verified" words, URL scheme markers and template syntax removed, the dots of host-looking words and of dotted-quad IPv4 addresses replaced by U+00B7 MIDDLE DOT (which NFKC keeps, so a renderer that normalises again gets no dot back; a dot is "." or an ideographic full stop, U+3002 or U+FF61, combining marks on it dropped; a quad's parts may be decimal, octal or hex, and a four-part version such as `1.2.3.4` reads the same and loses its dots) and runs of backslashes collapsed to one (no UNC path) (`consent.display_name`). Short IPv4 forms keep their dots: `127.1` and `127.0.1` (two and three parts, which `inet_aton` also reads as addresses) cannot be told from ordinary version numbers such as `1.2` or `2.0.1`, so they are left as written, and a renderer that links bare addresses could link them. That is why the host's template must still escape every variable, never render `client_name` as a link or in the subject, and lead with `client_host`. The library's own pages do so: the consent page shows the name only through `consent.identity_block` (`format_html`, escaped, inside a `<dd>` with no anchor), its own template engine autoescapes, and the only links in its templates (`continue.html`, `error.html`) carry the redirect target, `manage_url` or the sign-in URL, never a name; nothing in the package calls `urlize`. Residual: a name spelled with look-alike letters of another script (a homoglyph of a brand, no dot) passes; `client_host` and the verified mark are what the user should trust.

#### Token exchange

`POST <mount>/token_exchange/` (RFC 8693), form-encoded, CSRF-exempt, `login_not_required`, never cached, served only through the posture check; not in the metadata document; 404 while `DELEGATION_SCOPES` is empty. For resource-server authors:

- Authenticate as your confidential client listed in `RESOURCE_SERVERS` (HTTP Basic or `client_id` + `client_secret` in the body, as introspection, same one-hash timing). Anything else: 401 `invalid_client`.
- Send `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token=<the access token the client presented to you>`, `subject_token_type=urn:ietf:params:oauth:token-type:access_token`, optionally `scope=<granted OAuth scopes, space-separated>` to narrow (a scope not granted → 400 `invalid_scope`) and `requested_token_type=urn:ietf:params:oauth:token-type:jwt`. `actor_token`, `actor_token_type`, `audience`, `resource`, another `requested_token_type`, a wrong `subject_token_type`, a missing parameter or a repeated one → 400 `invalid_request`; another `grant_type` → 400 `unsupported_grant_type`. Unknown parameters are ignored: the user comes only from the subject token (`user_id`, `sub`, `requested_subject` change nothing).
- 400 `invalid_grant`, one body for every cause: unknown, expired or revoked subject token, a refresh token as subject, a token whose audience does not hold your resource (an empty audience included; `allows_audience()` is never used), a connection that is not alive, a user refused by the floor or the host policy, no scope left after mapping. 429 `temporarily_unavailable` with `Retry-After` when the connection already holds 100 unexpired delegated tokens (`views.MINTS_PER_CONNECTION`): cache the token for its lifetime.
- 200: `{"access_token": <delegated JWT>, "issued_token_type": "urn:ietf:params:oauth:token-type:jwt", "token_type": "Bearer", "expires_in": <= DELEGATION_LIFETIME_SECONDS and never past the connection's absolute end, "scope": <mapped delegated scopes, space-separated>, "sub": <user id>, "connection_id": <uuid>}`. The JWT is stapel-core's `delegated` type: `sid` = the connection id, `act.sub` = the OAuth client, claims from the user's database row, and the `aud` stapel-core puts on every token it signs (its configured JWT audience, if any): it is **not** bound to the resource server that asked for it, so any service of the fleet that accepts delegated tokens and has a path rule for its scope admits it. Present it as `Authorization: Bearer` with no cookie; a service admits it only with `STAPEL_DELEGATION["ACCEPT"]` and a path rule for one of its scopes. When the connection ends, every minted `jti` is blacklisted at once.
- The authorization server never admits a delegated token itself (`E028`; `test_delegated_token_refused_by_validate_token`).

#### Listed-address client registration

`POST <mount>/register_client/` (RFC 7591), `application/json`, CSRF-exempt, `login_not_required`, never cached, served only through the posture check. Off while `DCR_ALLOWED_REDIRECT_URIS` is empty: every method (GET included) answers 404 with `{"error": "not_found"}` and the RFC 8414 document carries no `registration_endpoint`. The operator turns it on by listing the assistant's exact return address under an operator-vouched name (no wildcard, no host prefix, no normalisation, here and at `authorize/`: `https://Vendor.example/cb` is not `https://vendor.example/cb`; Le Chat sends one https address, so one entry is enough). Use it for an assistant that has no metadata document: MCP 2026-07-28 deprecates dynamic registration in favour of such documents.

How to add an assistant:

1. Find the exact return address. An assistant with a metadata document names its addresses there (`redirect_uris`). For another one take it from the vendor's documentation: while the list is empty the route answers 404 before it reads the request, and nothing is logged. Mistral documents none; independent public reports agree on `https://callback.mistral.ai/v1/integrations_auth/oauth2_callback`. Once the list has an entry, every address refused as unlisted is written to the `stapel_auth.oauth_server.registration` logger at INFO (cut to 200 characters, `%r`, so a newline comes out escaped), and the address of the next assistant can be read there; the host's `LOGGING` has to let INFO through, Python's default does not. The log shows what somebody sent, not who sent it, and a look-alike is what an attacker would send: never list an address from it without step 2.
2. Check with the vendor that the address is the one the assistant really uses and is not shared by tenants that can read what arrives there. Where the vendor says nothing, take only an address on the vendor's own domain on which several independent sources agree to the character.
3. Add it to `STAPEL_AUTH["OAUTH_SERVER"]["DCR_ALLOWED_REDIRECT_URIS"]` (exact string) with a clear name (the name the consent page will show: `"Mistral Le Chat"` rather than `"mistral-mcp-client"`). List only the addresses the assistant really sends: every set of addresses it registers is a row of its own, and ten addresses under one name, the most `E036` allows, make at most 1,023 sets.
4. Restart the process, then try every assistant you already serve, not only the new one. From now on the metadata announces `registration_endpoint`, and an assistant that supports both a metadata document and registration may choose registration. It is then refused while its address is not listed, although its document is admitted: list the address of such an assistant as well. Grok was seen doing so in October 2026; its document, `https://grok.com/oauth/mcp-client.json`, names the addresses (list the `https` ones).

What is stored on a successful registration: **one shared public row** per set of listed addresses, identified by a deterministic `client_id` = `"dcr-"` + sha256 of the sorted distinct addresses joined by `"\n"`, first 40 hex. `client_type` public, `authorization_grant_type` authorization-code, `redirect_uris` the sorted addresses space-joined, `registration_source` DCR, `name` the listed name of that moment (every page reads the setting instead), `user` None. The row's `client_secret` is django-oauth-toolkit's default (random, hashed on save) and never leaves the server: an empty secret would let any caller authenticate as this client. No management access token, no management URL (RFC 7592 stays off); DOT's own `register/` views are never mounted (`FIXED["DCR_ENABLED"]=False`). A row found under the computed id that is not ours (source, type, grant or address set differ) is refused with 400 `invalid_client_metadata` and never repaired. Two workers racing on the same address set meet on the unique `client_id` through `get_or_create`.

The request body is read with a 16 KiB cap before anything else; only `redirect_uris` (1..10 distinct strings, exact keys), `grant_types` (if present: list of strings, must include `authorization_code`) and `response_types` (if present: list of strings, must include `code`) are judged. Everything else is ignored as RFC 7591 §2 asks. One unlisted address refuses the whole request (`invalid_redirect_uri`); every address must sit under one and the same listed name (`invalid_redirect_uri` otherwise). The 201 body echoes the operator's listed name, the sorted address set, `grant_types=["authorization_code","refresh_token"]`, `response_types=["code"]`, `token_endpoint_auth_method="none"`, `client_id_issued_at` (the row's creation time); no `client_secret`, no tokens, no URLs. `Cache-Control: no-store` on every answer.

Taking an address off the list (or renaming so two entries meet under different names): from the restart on, the rows whose set no longer passes `listed_name_for_addresses` are suspended at authorize, the consent POST, token (code and refresh), revoke, introspection and token exchange (`validators.dcr_client_admitted`, via the unified `client_admitted`). A delegated token handed out before lives on for up to `DELEGATION_LIFETIME_SECONDS`, and so does an introspection answer a resource server has cached. This is a suspension; nothing is revoked. Listing all of the row's addresses under one name again restores it, with its connections, and under any name: a row belongs to the addresses, so renaming an entry cuts nobody off. The same rule also suspends rows a host registered earlier through django-oauth-toolkit's own registration views, until their addresses are listed.

Which assistants this is not for: any client whose return address is a loopback address, `http` or a private scheme, as desktop and command-line assistants use (`E036` refuses them in the setting). Whichever program listens there receives the answer, so no name can be vouched for. They need a metadata document (CIMD) or a client made in advance. Nor for a program that insists on a `client_secret` in the answer, as Mistral's Python SDK does (its `extra/mcp/auth.py`; the hosted Le Chat does not): there is none to give, because anybody could ask for it.

Security answer ("a stranger registers with the vendor's genuine address and lures a person"): (a) whoever registers gets a **public** `client_id` and nothing else. A flow started with it ends at the vendor's own address; the stranger holds the PKCE verifier but never sees the code. The exact-address compare is why -- another page on the vendor's host could leak the code, so only the exact listed path is a match. (b) A stranger may start a connection in their own account at the vendor and send the link to a victim; PKCE does not help there (the verifier is at the vendor). Only the vendor's check that `state` belongs to the browser that started the flow stops it. On this side stand the consent page (with the verified name) and disconnecting, a fresh sign-in unless the person already has this assistant connected (`CONSENT_APPROVED_BEFORE_EXEMPT`, on by default), and the new-connection notification where `CONNECTION_NOTIFICATION_TYPE` is set -- equally true for metadata-document and hand-made clients; registration adds nothing. (c) So list only an address that is the vendor's own, is not shared by tenants that can read what arrives there, and whose page checks `state`.

#### The consent page

What it shows, in this order: the verified identity (for a metadata-document client the `client_id` URL's host; for a DCR row the operator's name from `DCR_ALLOWED_REDIRECT_URIS` for the row's stored addresses, so a renamed entry shows its new name from the restart on; for any other registered client the operator's name from `VERIFIED_CLIENT_NAMES`, else "an application registered with this service"), the host the answer is sent to (a loopback redirect reads "an application on this device"), and last the client's own name, marked as not verified (for a DCR row this "claimed name" row is omitted entirely: the operator's name is the one signal, and nothing the client sent is stored): NFKC-normalised, control, format (bidi, zero-width) and other `C*` characters removed, symbols (`S*`: check marks, emoji with their variation selectors, currency and math signs, `<` `>`) removed, every word holding a "verified" stem of a shipped catalog language removed (`consent.VERIFIED_STEMS`; a host shipping another language adds its stems there by contribution, and `tests/test_oauth_server_consent_hardening.py` derives the words from every shipped catalog), whitespace collapsed, at most two combining marks in a row, 64 characters. For a metadata-document client whose redirect host (not loopback) differs from the `client_id` URL's host the block adds a neutral notice (`identity.redirect_elsewhere`): the answer goes to a different site than the application's address; it does not refuse. No logo, link or URI from a metadata document is rendered. Then the account (masked email, else masked phone, else name), each resource (`RESOURCE_LABELS`, else its host), each scope with its description, "read-only" only when every scope is in `READ_ONLY_SCOPES`, the idle lifetime and that access can be revoked.

Headers on the page and on every page the view renders: `Content-Security-Policy: default-src 'none'; style-src 'nonce-<n>'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`. No client origin appears in any header. Every answer to the consent POST (Allow, Deny, an issuance error sent to the client) is a 200 continue page (`continue.html`, `consent.continue_page`), never a redirect: Chromium applies `form-action` to the whole redirect chain after a form submission, so a client callback that redirects on to another origin would land on a blocked navigation. The page moves on by an immediate `<meta http-equiv="refresh" content="0;url=…">` and a link with readable, localised text (`continue.link`); the target is the validated redirect URI with the response parameters, HTML-escaped, and only ever `http`/`https` (anything else is refused). Same headers, so it is `no-store`, `no-referrer` and cannot be framed (headless Chromium: callback on 127.0.0.1 and on `[::1]`, onward 302 to a third origin reached, no `Referer`, framed copy not rendered). No script. The stylesheet (`oauth_server/consent.css`) is inlined under the nonce. Django's own CSRF-failure 403 does not carry these headers.

Host seams (security blocks stay the package's):

- Template: override `stapel_auth_oauth_server/consent.html`, `error.html` or `continue.html` (they extend `base.html`, with blocks `title`, `head_extra`, `stylesheet`, `content`). The identity, grant and decision blocks arrive built (`identity_block`, `grant_block`, `decision_block`); the consent template must render `identity_block` and `decision_block` exactly once, else `ImproperlyConfigured`. The check proves textual presence only: it counts the blocks' HTML in the output, so a template can still hide them with CSS of its own stylesheet block, place them in a comment or an element the browser does not show, or draw a misleading page around them. Overriding the template is trusted host code. With no host template engine finding them, the package renders with its own engine.
- `CONSENT_CONTEXT`: extra variables; it cannot replace the blocks, the nonce, the stylesheet or the texts.
- Texts: catalog domain `oauth_consent` (`translations/oauth_consent.<lang>.json`, English and Russian shipped); a host overrides a key through stapel-core's catalog dirs (`STAPEL_I18N["EXTRA_CATALOG_DIRS"]`, or an app listed later). The language follows stapel-core's request resolution. Scope descriptions: `scope.<name>` in the catalog, else `SCOPES`.

Freshness: before a client's first consent (no live connection of that user to that client — active, inside its absolute and idle lifetimes, the user passing the floor, `connections.has_live`; an ended or pending one does not count; with `CONSENT_APPROVED_BEFORE_EXEMPT` off, before every consent) the sign-in must be newer than `CONSENT_FRESH_LOGIN_SECONDS`; else the user is sent to `LOGIN_URL` with a signed mark in `next` (bound to `client_id`, `redirect_uri` and `state`, a random nonce, `LOGIN_MARK_SECONDS` = 300 s), and a return without a sign-in newer than the mark gets an error page with a sign-in link (no loop). `prompt=login` uses the same mark. A mark from another request, or an expired one, counts as none. The sign-in time is `UserSession.authenticated_at` of the session the first-party token names (see *The session-issuance gate*), not the row's creation time: a session minted without a credential (QR share or login request from a stolen token, a guest) carries its parent's value or none. This limits, and does not close, the stolen-first-party-token residual: a token of a session signed in within the window, or a client the user approved before, still reaches the page.

Accepted behaviours:

- A second presentation of an already redeemed authorization code within the record's lifetime (60 s from the redemption, so up to about 120 s after the code was issued) by the application that redeemed it revokes the tokens of the first exchange and ends the connection (OAuth 2.1 §4.1.3): a code stolen together with the client's identity costs the client its grant rather than leaving it live. **A client that retries a code exchange whose answer it never received (a timeout) loses the connection and must send the user through authorization again.** A failed attempt (wrong verifier, wrong redirect) refused before the legitimate exchange commits changes nothing; any refusal but `invalid_client` once the code is redeemed, concurrently included, is a replay. A code presented by another client ends nothing (it is refused), and a confidential application's code ends its connection only with the application's secret. A refused client (`invalid_client`) changes nothing.
- A host-policy refusal (`PRINCIPAL_POLICY`) suspends a connection: refresh, introspection and exchange refuse, nothing is revoked, and lifting the policy restores it. A policy that raises refuses (fail closed). A metadata-document client whose host leaves `CIMD_ALLOWED_HOSTS`, or with CIMD off, is suspended the same way: every endpoint refuses it, its tokens introspect inactive and cannot be exchanged, nothing is revoked. **A suspension does not reach delegated tokens already minted**: they stay admitted until they expire, at most `DELEGATION_LIFETIME_SECONDS` (300 s). Only an end blacklists them. Deactivation and erasure END connections (a grant must not revive silently on reactivation), and so does the built-in floor at refresh and exchange.
- A single sign-out or a single session revoke does not end any connection (a connector is its own grant). "Sign out everywhere" and every other `SessionService.revoke_all` caller (password change and reset included) end all of the user's connections; refresh-token reuse detected on a first-party session ends only the connections that session approved; deleting a first-party session row alone ends nothing.
- The metadata-document fetch ignores the proxy environment variables (`HTTPS_PROXY` and the rest): it connects to the resolved address directly, so egress from the authorization server must be direct. DNS resolution time is not bounded by the fetch deadline (see the CIMD fetcher row).

Known gaps: `invalid_target` from the token endpoint comes back as JSON under `Content-Type: text/html` (DOT); a refetched metadata document may change a client's redirect URIs and name (DOT keeps the row) — codes and refresh tokens already issued stay bound to what they were issued for (`test_refetch_keeps_issued_bindings`), and the consent page marks the name as not verified. Look-alike client names and hosts get no warning. Per-client resource policy does not exist: any configured resource can be granted to any client. An anonymous authorize request is validated (a metadata-document fetch may happen) before the sign-in redirect. The consent page shows the idle lifetime, not the absolute one. The activity log is a later slice. A cookie-authenticated `DELETE connections/<id>/` has the same-origin posture of the sessions endpoints (SameSite cookies; a same-origin proof only with `STAPEL_JWT_COOKIE_CSRF`). In the test settings core's JWT middleware rewrites the user row from first-party token claims; a host whose authorization server mirrors users from tokens (`JWT_CREATE_USERS_FROM_TOKEN`) lets an older first-party token restore a flag the floor reads, until that token expires.

### Config axes + `capabilities.json` — the fourth contract artifact (ETALON)

`docs/capabilities.json` describes this module's **config axes** — machine-readable
metadata over the `STAPEL_AUTH` gates (design: `docs/capability-config.md` in the
stapel workspace root, §1-§2). It rides the same pipeline as the triad below:
emitted by `make contract`, drift-gated by `make contract-check` and
`tests/test_contract.py`, committed.

Derivable facts are derived, semantics are curated:

- **Derived** (`_capabilities.py`): axis `key`/`kind`/`default`/`group` from
  `conf.py: DEFAULTS` (include rule, documented there: a key is an axis iff it
  starts with `AUTH_` or ends with `_STEP_UP` — 13 method gates + anonymous +
  totp + 2 step-up policies = 17 axes; TTLs/rate-limits/credentials are tuning
  knobs, not axes). `gates.operations` come from `urls.py: GATE_REGISTRY` —
  every URL factory declares `(name, flags, patterns)` through `_gated()` where
  the gating executes — cross-referenced against `docs/schema.json`
  operationIds. Flags on one factory compose with **OR** (`gates.co_gates`
  lists the siblings): the block 404s only when all of them are off.
- **Curated** (`docs/capabilities.meta.json`, hand-written): per-axis
  `business_label` + `summary` in business language, module `provides`,
  `requires[]`, `extension_points[]`, optional `behavior` for axes that gate
  behavior rather than endpoints (the step-up pair). A missing or stale meta
  entry is a **loud emission error**, so the curated layer cannot silently
  desync from the code.

Consumers: the studio CTO capability index aggregates these manifests
shelf-wide; humans and third-party agents get a config surface they can read
without opening `conf.py`. Runtime truth for frontends remains
`GET /auth/api/capabilities/`. The emitter is a local prototype — the mechanism
moves to stapel-tools for the shelf sweep (capability-config.md §5-A6), with
only `capabilities.meta.json` staying per-module.

### Contract emission — the `schema` + `flows` + `errors` triad (ETALON)

This module emits its **own** machine-readable API contract, per-module, so the
frontend codegen reads a committed, version-pinned artifact instead of checking
out the monolith aggregate at floating `main` (contract-pipeline.md §2, verdict
**A**: contract = a reviewable commit, like `docs/errors.json` always was). The
triad lives in `docs/`:

```
docs/schema.json   drf-spectacular OpenAPI, this module only, canonical /auth/api/ prefix
docs/flows.json    generate_flow_docs machine artifact, canonical-prefix endpoint paths
docs/errors.json   generate_error_keys registry (the original per-module etalon)
```

The emitted `schema.json` + `flows.json` are **byte-identical to the monolith
aggregate's auth slice** — the paths under `/auth/api/` plus the transitive
`$ref` component closure they reference. That identity is what lets the frontend
repoint from the aggregate to per-module sources with a zero-diff `gen:check`.
`tests/test_contract.py::test_matches_monolith_auth_slice` asserts it in the
workspace (skipped in module CI, where the monolith isn't checked out).

**Harness** (three ~30-line files, plus the shared mechanism in `stapel_tools.codegen`):
- `_codegen_settings.py` — the single `settings.configure(**kwargs)` block, shared
  with `conftest.py` so the test instance and the codegen instance can never drift.
  `contract=True` swaps in the production `REST_FRAMEWORK` (DRF caches it on first
  access, so it must be right at configure time).
- `codegen_urls.py` — mounts `stapel_auth.urls` (+ `stapel_gdpr.urls`, exactly as
  the monolith does) at the canonical `auth/api/` prefix. **This is the
  make-or-break**: without it the emitted paths are bare (`/password/login/`) and
  the operationIds collapse — with it they match the aggregate byte-for-byte.
- `_codegen.py` — configures the instance on `codegen_urls`, then forces
  `spectacular_settings.SCHEMA_PATH_PREFIX = "/"` on the drf-spectacular singleton
  (see below) and calls the shared `emit_schema` / `emit_flows` / `emit_errors`.

**Gate:** `make contract` re-emits; `make contract-check` regenerates into a temp
dir and diffs — identical discipline to `test_error_keys` / `test_flow_docs`. The
CI-enforced gate is `tests/test_contract.py` (pytest, run in the module's venv).
Regenerate after any serializer/view/url/flow/error change:

    make contract        # emits the triad AND capabilities.json

then commit `docs/{schema,flows,errors,capabilities}.json`.

**Two non-obvious facts the emission depends on** (they bit auth-first and will
bite the copies, so they are the reason this is the etalon):
1. **`SCHEMA_PATH_PREFIX` must be pinned to `"/"`.** drf-spectacular derives
   operationIds by stripping the *common path prefix of all endpoints*. The
   monolith spans every module, so that prefix is `/` and operationIds keep the
   mount (`auth_api_anonymous_create`). A single-module harness sees only
   `/auth/api/*`, so it would strip that and collapse to `anonymous_create`.
   Pinning `SCHEMA_PATH_PREFIX="/"` reproduces the aggregate. `SCHEMA_PATH_PREFIX_TRIM`
   stays `False`, so the path *keys* keep `/auth/api/`.
2. **drf-spectacular ignores Django `SPECTACULAR_SETTINGS` here.** It snapshots its
   settings singleton at *import* time, before a `configure()`-based harness can
   populate it — so it (and the monolith, identically) emits on drf **defaults**
   (`info.title=""`, no `bearerAuth`, no `x-stapel-*` extensions). Do **not**
   "fix" this by applying `get_spectacular_settings` to the singleton: that would
   add title/hooks the monolith slice doesn't have and *break* byte-identity. The
   only override is `SCHEMA_PATH_PREFIX`, patched on the singleton after setup.

**Adding contract emission to another pair-backend** (notifications / profiles /
billing / workspaces — copy this module, 4 steps):
1. Extract the `conftest.py` `settings.configure` body into
   `_codegen_settings.py::settings_kwargs(root_urlconf, contract)`; have conftest
   call it (no behavior change). Add `drf_spectacular` to `INSTALLED_APPS` and the
   production `REST_FRAMEWORK` under `contract=True` (auth already had both).
2. Add `codegen_urls.py` mounting the module (+ any sibling the monolith co-mounts
   under the same service prefix) at the module's canonical `<mod>/api/` prefix —
   copy it from the monolith's `urls.py`, exactly.
3. Add `_codegen.py` (copy verbatim; change only the urlconf module name) — it
   pins `SCHEMA_PATH_PREFIX="/"` and calls the shared emitters. Add the `Makefile`
   `contract` / `contract-check` targets and `tests/test_contract.py`.
4. Run `make contract`, then verify byte-identity against the monolith slice
   (`test_matches_monolith_auth_slice`, retargeted to `/<mod>/api/`). **If it is
   not zero-diff, report the exact delta — do not hand-tune the artifact.** Modules
   with no `@flow_step` emit `flows.json = []` (valid). Confirm the schema's
   component closure is self-contained; a module that `$ref`s a sibling-only
   component (e.g. profiles↔auth user linkage) needs that sibling installed in its
   harness (contract-pipeline.md §9 Q2).

## Anti-patterns

- **Never import another stapel module** (`stapel_gdpr`, `stapel_notifications`, `stapel_workspaces`, ...) from code that extends or configures auth. Integration is only via `stapel_core` comm (events/functions), signals, registries, and dotted-path settings. Even the GDPR model dependency here is a lazy dotted path, not an import.
- **Don't monkey-patch views or serializers.** Subclass the view, override the `*_serializer_class` seam, and mount your subclass through the `get_*_urls()` factories (or your own `path()` entries). Handler bodies go through `get_<purpose>_serializer_class()` precisely so overrides are picked up everywhere.
- **Don't fork for branding/copy.** Email/SMS wording lives in notification templates (the module only emits `notification.requested` with a `notification_type` + variables); TOTP/passkey product names are `TOTP_ISSUER` / `WEBAUTHN_RP_NAME` settings; response shapes are serializer seams.
- **Don't add fields by editing models here.** Extra user fields go on your `AUTH_USER_MODEL` subclass of `AbstractStapelUser`. Auth-owned tables (sessions, audit log, ...) are upstream property — if they genuinely need a column, that is a contribution.
- **Don't hardcode a new OAuth provider or verification factor into this repo's registries.** Register from your app via `OAUTH_PROVIDER_CLASSES` / `register_provider()` and `STAPEL_VERIFICATION['EXTRA_FACTORS']` / `register_factor()`.
- **Don't bypass the feature gates.** To disable a method, flip its `AUTH_*` flag (and/or omit its URL factory); don't strip URLs from a vendored copy.
- **Don't mint a session outside `_issue_session_tokens`.** Calling `create_tokens_for_user` (or `TokenService`) directly in a new login path re-opens the exact hole `sessions/guard.py` closes — an account that owes a first-login step walks straight in (only `is_active` is checked there too). Route it through the minter with a `SessionPath` label. If it genuinely resolves an intermediate, say so on the bypass roster in `tests/test_session_issuance_gate.py`; the roster is what turns "we remember which bypasses are legitimate" into a failing build.
- **Don't consume `PROVIDER_REGISTRY` mutation as an API.** It is exposed for tests; the supported mutation path is `register_provider` / settings.
- **Don't reference the concrete user class.** Always `get_user_model()` / `settings.AUTH_USER_MODEL` (the module itself follows this rule everywhere).
- **Don't read the client IP from `request.META` / `request.headers`.** `X-Forwarded-For` and friends are caller-supplied unless a trusted edge overwrites them, and this module keys rate limits, lockouts and audit rows on that value. Go through `stapel_core.security.client_ip`; a deployment declares its proxy once via `STAPEL_SECURITY['TRUSTED_PROXY_HEADER']` (see above).
- **Don't resolve an identity from a token you did not mint without pinning its audience.** `OAuthService.get_user_data` runs the check; only the authorization-code callback may pass `token_is_ours=True`, and only because it exchanged the token itself. A new provider that cannot introspect keeps `verifies_audience = False` — looking verified while not being verified is worse than plainly refusing.
- **Don't set `USE_MOCK_*_OTP` per service.** Since 0.38.0 the posture's stage is the default, so a prototype gets the mock everywhere this module's OTP services run — including services that only consume them. A block copied into a second service is how one deployment ends up with two answers; pin a key only when that channel really has a provider, and expect `stapel_auth.W013` to say so out loud.
- **Don't silence a mock-channel finding.** `SILENCED_SYSTEM_CHECKS = ["stapel_auth.E004"]` on a stand that runs mock OTP on purpose erases the finding and records nothing about when it stops being true. Declare `stage="prototype"` on the posture instead and get the same finding as a warning that names the reason.
- **Don't leave the guest question open on a new view.** `DenyEnrollOnly` is about enrolment, not identity: a guest session passes it, so `[IsAuthenticated, DenyEnrollOnly]` alone admits guests and says nothing about whether that was meant. Declare `stapel_anonymous_access = ANONYMOUS_ALLOWED` (with the rows scoped to `request.user`) or add `IsNotAnonymousUser` and declare `ANONYMOUS_DENIED`. `tests/test_anonymous_view_declarations.py` runs the whole gate stack against a guest and asserts the undeclared count is zero.
- **Don't let a code sent to a new address overwrite a verified one.** Setting a first email/phone is one step; replacing a verified one goes through the change flow that proves the current authenticator. A new-address OTP is not authority over the old address (see above).

## App-layer override vs upstream contribution — rule of thumb

**App-layer** (stays in your project, your property): anything expressible through the tables above — a settings value or feature flag, a new OAuth provider class, a new verification factor, a swapped serializer on a subclassed view, a custom user model, a `user_registered` signal receiver or `user.registered` subscriber, notification template copy, a custom `REREGISTRATION_MODEL`, your own URLconf composition. Test: *does the change fit an existing seam without editing files in `stapel_auth/`?* If yes — it is an override, never a fork.

**Upstream contribution** (belongs in this repo, via the contribution pipeline — `contrib_open`, review origin, PyPI release): bug fixes; schema changes to auth-owned models/migrations; new endpoints or flows; a *missing seam* (e.g. serializer seams for `security/`, `sso_views.py`, `admin/`, `openid/` views; actually emitting the declared `user.session_created` / `user.session_revoked` events; a new generic setting). Test: *is the change generic — would other Stapel hosts want it, and does it require editing this repo?* If yes — contribute upstream; while the release is pending, consume the beta via the artifact channel, never a long-lived fork.

**Neither** (client-specific, un-mergeable): keep it in your app layer as an override built on the nearest seam; if no seam exists, the upstream contribution is *adding the seam*, and the specific behavior stays yours.
