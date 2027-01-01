# Changelog

## [0.59.0] - 2027-01-01

Minor. No migration; one new setting, off by default, one new route, one new boot
check. stapel-core `>=0.109.4`.

An assistant that publishes no client-metadata document and registers itself
instead (Mistral Le Chat, some others) could not connect without a client made
by hand: stock dynamic client registration stays off in this library. This
release adds an operator-scoped registration route that accepts RFC 7591
requests, but only for exact return addresses the operator listed by name.

### Upgrade

Nothing to configure. The registration route stays off while
`STAPEL_AUTH["OAUTH_SERVER"]["DCR_ALLOWED_REDIRECT_URIS"]` is empty (its
default): `POST /register_client/` answers 404 and the RFC 8414 metadata
document is byte-identical to the one 0.58.6 served. An operator that wants
to admit one assistant lists its exact https return address under a vouched
name and restarts the process, and the route and the `registration_endpoint`
field of the metadata come on together. Django-oauth-toolkit's own DCR views
stay disabled (`FIXED["DCR_ENABLED"] = False`) and are never mounted; there
is no RFC 7592 management endpoint and no registration access token.

Before you list the first address, read *Listed-address client registration*
in MODULE.md: an assistant you already serve through its metadata document may
choose registration once it is announced, and is refused until its own address
is listed.

One caveat for a host that once ran django-oauth-toolkit's own registration
outside this library: an `Application` row whose `registration_source` is
`dcr` is suspended unless all its stored addresses are listed under one name.
Nothing is deleted or revoked; listing the addresses restores the row.

### Added

- **`OAUTH_SERVER["DCR_ALLOWED_REDIRECT_URIS"]`**: a dict mapping an exact
  https return address to the operator-vouched name of the assistant that
  owns it. Empty (the default) turns the listed-address registration off.
  Several addresses may carry the same name (one assistant with two callbacks).
- **`POST /register_client/`** (RFC 7591), name `register-client`: off (404)
  while the setting is empty. On, it accepts one JSON object at most 16 KiB
  long carrying `redirect_uris` (1..10 distinct strings, exact keys of the
  setting, all under one listed name), an optional `grant_types` (must hold
  `authorization_code`), an optional `response_types` (must hold `code`); every
  other member is ignored. One shared public `Application` row per set of
  listed addresses, identified by a deterministic `client_id` (`"dcr-"` +
  sha256 of the sorted addresses joined by `"\n"`, first 40 hex), so the
  same request returns the same row, and the number of rows is bounded by
  the list: ten addresses under one name, the most the boot check allows,
  make at most 1,023 sets. `client_type` public, `authorization_grant_type`
  authorization-code, `registration_source` dcr, `name` the listed name; the
  default `client_secret` is kept so no caller can authenticate as this
  public client. The 201 body never carries a `client_secret`, a registration
  access token or a management URL (RFC 7592 stays off).
- **`registration_endpoint`** field in the RFC 8414 metadata, added by
  `ServerMetadataView` only while the setting is non-empty.
- **`validators.dcr_client_admitted`** and **`validators.client_admitted`**
  (a single entry point over `cimd_client_admitted` and `dcr_client_admitted`),
  called from `_load_application` and from `views._client_admitted`: a DCR
  row is served only while every stored address is still listed under one
  name, at authorize, the consent POST, token (code and refresh), revoke,
  introspection and token exchange. The refusal is a suspension, never
  revocation.
- **Boot check `stapel_auth.E036`**: each `DCR_ALLOWED_REDIRECT_URIS` key
  must be an absolute `https` URL on a hostname with at least two labels
  (no userinfo, no fragment, optional port 1..65535, a path required and
  without a backslash or a `.` / `..` segment, no parameter of the answer in
  the query, printable ASCII without spaces, at most 2048 characters,
  lowercase scheme and hostname as written); each name must be
  1..`NAME_LIMIT` printable characters, not blank, not reduced to nothing by
  `consent.display_name`, and may carry at most ten addresses. Reported by
  `posture_errors`, so mounting also refuses.

### Changed

- The consent page for a DCR row shows the operator's name from the setting
  (through `display_name`), not the row's stored `name` and not the name the
  client sent. A renamed entry shows its new name from the restart on.
  `VERIFIED_CLIENT_NAMES` is not consulted for DCR rows. The "claimed name"
  row in `identity_block` is omitted for DCR rows: the operator's name is
  the one signal, and nothing the client sent is stored.
- `_load_application` logs a DCR refusal with its own INFO line naming
  `DCR_ALLOWED_REDIRECT_URIS`; the CIMD line is kept unchanged.
- MODULE.md gains a "Listed-address client registration" section for
  operators (how to add an assistant, what delisting does, which clients
  it is not for, and the security answer to "a stranger registers with the
  vendor's genuine address and lures a person").

### Security

- The route is bounded by `DCR_ALLOWED_REDIRECT_URIS`, so open registration
  is not possible: a stranger cannot add an `Application` row for an address
  the operator did not list, and cannot choose the name the consent page
  shows.
- An exact-string address compare (no normalisation, no host match) prevents
  a stranger from registering a different path on a vendor's host. A
  registered client's address is compared the same way at `authorize/`, where
  django-oauth-toolkit alone would take another spelling of the scheme or the
  host; other clients keep the toolkit's comparison.
- The registration route is CSRF-exempt and accepts no cookie credentials:
  it does not touch the signed-in user's session.
- `FIXED["DCR_ENABLED"] = False` stands: django-oauth-toolkit's own DCR
  views (which would hand out a far-future registration access token and a
  management URL) are never mounted.

## [0.58.6] - 2026-12-30

Patch for `POST logout/`. No migration, no new setting, no change of a route. One new
error key. stapel-core `>=0.109.4`.

### Upgrade

Nothing to configure. The change is in force once every process runs 0.58.6. No
front-end release is needed, with one exception: a client whose logout request carries
neither cookies nor a token has to name the session, by `refresh_token` in the body or by
the `Authorization` header. For `@stapel/auth-react` see its own CHANGELOG.

A client may now be answered 503 `error.503.logout_incomplete`. `@stapel/auth-react`
signs the person out on the screen whatever the answer. A client of your own should do
the same. If its request names the session by itself (body or header), it sends the same
request again until the answer is 200. A request that names no session is answered 200 too
and confirms nothing, so a cookie client cannot repeat after the 503: its cookies are
cleared.

### Changed

- **A logout ends the session its token names**, whichever token of the session that is:
  the current refresh token, one that a refresh has replaced since, one past its expiry,
  or an access token. Every refresh and access token the session handed out stops
  working. A session may therefore be ended by an earlier token of its own. The
  exception is a refresh token issued before 0.54.0 (it has no `sid`) that has been
  replaced twice or more: its session cannot be found, and the answer is 200. The last
  of these expire one `JWT_REFRESH_TOKEN_LIFETIME` after the upgrade to 0.54.0.
- **It ends no other session.** The body's `refresh_token` names it, else the
  `Authorization` header, else the cookies. When the body or the header names another
  session than the cookies sent with the request are of, that session goes on and its
  cookies stay. Cookies the browser did not send (`SameSite`) cannot be told apart, and
  the answer clears them; with a `JWT_REFRESH_COOKIE_PATH` other than `/` it clears none
  for a request that sends no cookies. A body token that verifies and is no session token
  (a delegated one) leaves the cookies sent with it.
- **A `refresh_token` in the body that does not verify counts as not given**: the header
  or the cookies name the session. When the header names none, nothing is ended or cleared
  in two cases: that token states another session than the cookies are of (200: it was not
  found by its token; this browser's session is left alone), and, with
  `STAPEL_JWT_COOKIE_CSRF` on, the request has no accepted origin (403 when the access
  cookie is sent, 200 otherwise).
- **"Successfully logged out" means that the session named is over**, except in the cases
  above. When the database or the revocation store did not take the change, the answer is
  503 `error.503.logout_incomplete`, with the cookies cleared all the same (unless they
  are shown to be of another session). A repeat is safe. A session that is over already, a
  token that verifies for no session, and a request that names none are answered 200.
- The cookies are cleared with the path, domain and `SameSite` they were set with
  (`JWT_REFRESH_COOKIE_PATH`, `JWT_COOKIE_SAMESITE`).
- With `STAPEL_AUTH["ALLOW_UNTRACKED_REFRESH"]` on, no token of a session that is over is
  taken for an untracked one.
- `user.session_revoked` is written once for a session that two requests end at the same
  moment.
- A session already announced as expired (`user.session_expired`) is not announced as
  revoked by a later logout, unless a refresh has renewed it since.
- stapel-auth's own log lines of a logout name the session and no part of a token.
  stapel-core logs the first eight characters of each `jti` it blacklists.

### Fixed

- A token whose signature does not verify no longer changes the blacklist.

## [0.58.5] - 2026-12-29

Patch for deployments with a mocked code channel (posture stage `prototype`, or
`USE_MOCK_EMAIL_OTP` / `USE_MOCK_SMS_OTP`). Nothing changes without one. No migration,
no new setting, no change of a route, a body or an error key. stapel-core `>=0.109.4`.

### Upgrade

1. Without a mocked channel: nothing to do.
2. With one, accounts with elevated rights need codes that are really sent, now
   everywhere and not only at sign-in. Those are superusers, staff, holders of a staff
   role, and accounts with a Django permission, their own or through a group. Give the
   stand a mail or SMS provider for their addresses, or let them sign in with a password.
   For an account that has no password, on a stand without a provider, set one on the
   server: `manage.py changepassword <username>` (with `AUTH_PASSWORD_LOGIN` on). The
   password reset does not serve these accounts there.
   A front end draws as many boxes for the code as `MOCK_OTP_CODE` has digits
   (`GET capabilities/`), so make it `OTP_LENGTH` digits long (6 by default) for these
   people to be able to type the real one.
3. A tester whose account is in a Django group with permissions no longer signs in with
   the mock code. Take the permission or the group off a test account that should.
   Every other account, a workspace owner or a meeting chair included, uses the mock
   code as before.

### Changed

- **One definition of "elevated rights"**, `accounts.has_elevated_rights`, for every rule
  about the mock code: `is_superuser`, `is_staff`, a staff role (assignment, field, or
  a `role:*` group), a permission of the account, a group that carries a permission. A
  group without permissions and roles the application keeps in its own models do not
  count (MODULE.md, "Who the mock code does not speak for").
- **On a mocked channel a contact that such an account has, confirmed or not, gets a real
  code**, whatever it was asked for: sign-in, step-up, password change and reset,
  contact change, removing the authenticator app. The mock code is answered there like
  any wrong code.
- **The same for a code that acts on such an account when it is signed in**: the code sent
  to a new address or number is a real one.
- `password/reset/*/request/` and `password/change/otp/request/` answer 403
  `error.403.mock_otp_admin` to every account with elevated rights on a deployment with
  a mocked channel, as they did to staff.

## [0.58.4] - 2026-12-29

Patch for the QR codes (`AUTH_QR_LOGIN`). No migration, no new setting, no change of
a route, a body or an error key. stapel-core `>=0.109.4`.

### Upgrade

Nothing to configure and no front-end release needed. Codes on screen during the
upgrade keep working. The change is in force once every process runs 0.58.4: finish the
rollout before relying on it. QR codes live in Django's default cache: with more than one
process it has to be a shared one (Redis, Memcached, the database), as before.

### Fixed

- **A QR code ends once and for good.** `scan` and `confirm` are served only while the
  code is `pending`. After a rejection, a completed scan or a confirmation they answer
  400 `error.400.qr_fulfilled`, for both types of code; once a confirmed device has
  collected its session, 404 `error.404.qr_not_found`, as before. `status` keeps
  answering `rejected` until the code expires.
- **Of simultaneous requests for one code exactly one takes effect**: two scans, two
  confirmations, or a rejection next to either. The others get the same 400; `reject`
  answers 200 as before and changes nothing when the code has already ended.
- Two overlapping `status` requests of a device whose sign-in was confirmed deliver one
  session. The second answers `pending`, or `expired` once the session has been
  collected, as before.

## [0.58.3] - 2026-12-29

Patch. No migration, no new setting, no change of a route. One new error key.
stapel-core `>=0.109.4`.

### Upgrade

Hosts with `STAPEL_JWT_COOKIE_CSRF` on, or about to turn it on:

1. If the API is on the same origin as the app (same scheme, host and port):
   nothing to do.
2. If the API is on another origin than the app (another port, subdomain or site),
   do one of these first, then install this version, or, if the setting is still
   off, turn it on:
   - list the origin of the app's pages in `CSRF_TRUSTED_ORIGINS`; or
   - release the front end with `@stapel/auth-react` 0.37.3 or later, which renews
     with `POST` and `X-Requested-With: XMLHttpRequest`.

   Version 0.37.2 and earlier renews with `GET`. Browsers send the `Origin` of the
   page on that request whatever the referrer policy, so it is served when the
   origin is in `CSRF_TRUSTED_ORIGINS`. Otherwise it is answered 403 and the person
   signs in again.
3. Any other client that renews with the cookie from another origin needs one proof,
   with `GET` and with `POST`: an `Origin` or `Referer` in `CSRF_TRUSTED_ORIGINS`,
   or `X-Requested-With: XMLHttpRequest`.
4. The new error key is `error.403.refresh_origin_unproven`. A client treats it as
   the end of the session on that page and shows sign-in.

Every host:

- The limits on codes and magic links asked for an e-mail address are shared by all
  its spellings (letter case, surrounding whitespace). The sign-in lockout is as
  before, per identifier as typed. Nothing to configure. Counters, cooldowns and blocks
  kept under another spelling than the lower-case one are no longer read after the
  upgrade and expire by themselves; those of a lower-case address keep counting.
- With the setting off nothing else changes except the 400 below and the
  `dedup_key` of notifications.
- The signature of the `_deliver` hook of the OTP services is unchanged. An override
  that sends by itself gets no `dedup_key`: call `super()._deliver` or pass your own
  key.

### Changed

- **`GET token/refresh/` with the token of the cookie follows `Sec-Fetch-Site`**
  while `STAPEL_JWT_COOKIE_CSRF` is on. `same-origin` and `none` are served.
  `same-site` and `cross-site` need what a write needs: an `Origin` or `Referer` of
  the host or of `CSRF_TRUSTED_ORIGINS`, or `X-Requested-With: XMLHttpRequest`.
  Without `Sec-Fetch-Site` the same is asked of a request that has an `Origin`, a
  `Referer` or an `X-Requested-With`. The refusal is 403
  `error.403.refresh_origin_unproven`. A refused request rotates and revokes nothing
  and sets or clears no token cookie; the processing before the view is that of
  0.58.2 (Known limits).
  `POST`, and a token in the body, are as before.
- **A logout that ended nothing leaves the cookies as they are** while the setting
  is on: `POST logout/` without a token cookie and without a token that verifies,
  or with a body token that does not verify and no accepted origin. The answer is
  the same 200, without `Set-Cookie`. This includes the hint cookie when it is the
  only one left.
- **The limits on codes and magic links asked for an e-mail address are counted per
  mailbox.** The cooldown, the hourly budget, the wrong-code budget and the block of
  e-mail codes and the hourly budget of magic links use the form the account lookup
  compares (`accounts.fold_address`). Plus-addresses and dots are not folded. Phone
  numbers and the sign-in lockout are as before.
- **Notification requests carry a `dedup_key`** that names their event, so a request
  that is delivered twice is sent once. A new code, link, change request or session
  has a new key. The exceptions are `totp_enabled`, `totp_disabled` and
  `all_sessions_revoked` when their audit row was not written: those are sent
  without a key, as before.

### Fixed

- A JSON body that is not an object (a list, a number, a string, `null`) is a 400
  `error.400.validation_error` on `token/refresh/` and `logout/`. It was a 500.

### Known limits

- A client that sends none of `Sec-Fetch-Site`, `Origin`, `Referer` and
  `X-Requested-With` is served on `GET token/refresh/` as before.
- A code answers only to the spelling of the address it was requested with, as
  before. A person who corrects the letter case of the address waits for the
  cooldown before asking for another code.
- stapel-core's middleware runs before the endpoint, as in 0.58.2. For a `GET` that
  the endpoint then answers with 403 it may record an access token that is not sent,
  update the last-use fields of the session and the last login of the account, and
  open a Django session.
- `POST logout/` still answers 500 to JSON that cannot be parsed and to a content
  type it does not support.

## [0.58.2] - 2026-12-25

Patch. No migration, no new setting, no change of a route or a body.

### Upgrade

- With `STAPEL_JWT_COOKIE_CSRF` on, a client that calls `POST token/refresh/` or
  `POST logout/` with only the refresh cookie must send an allowed `Origin`: the
  host's own, or an entry of `CSRF_TRUSTED_ORIGINS`. A `Referer` of an allowed
  origin (when there is no `Origin`) or `X-Requested-With: XMLHttpRequest` is
  accepted too. A browser sends `Origin` with a `fetch` POST by itself.
- A server-side caller (server-side rendering, a backend-for-frontend) that
  forwards the refresh cookie to these two endpoints must send one of the accepted
  headers as well.
- Behind a TLS-terminating proxy the host's own `https` origin is accepted only
  when Django knows the request is `https` (`SECURE_PROXY_SSL_HEADER`) or the
  origin is listed in `CSRF_TRUSTED_ORIGINS`.
- Test HTTP clients that send cookies without an `Origin`, such as the request
  contexts of browser automation tools, get 403 on these two endpoints, as they
  already do on other cookie-authenticated writes. Set one of the headers above.
- Not affected: a client that sends the refresh token in the body, a bearer client
  that holds no refresh cookie, and every host with the setting off (the default).

### Changed

- **Token refresh and logout apply stapel-core's cookie-session `Origin` check when
  the refresh token came from a cookie.** The check, its setting and its 403 are
  the ones the access cookie already has. A refused request rotates, blacklists
  and revokes nothing, and the endpoint sets no token cookie. An access cookie
  that core's middleware renews before the view (`JWT_REFRESH_ALLOWED` on) is
  left out of the endpoint's own refusal; where core's authenticator refuses the
  access cookie of the request first, that renewal is as it was before this
  release.

### Known limits

- The check follows core's rule and does not apply to the GET form of the refresh
  endpoint.

## [0.58.1] - 2026-12-24

Patch. No migration, no new setting, no change of a route or a body.
**Before you start the beat with this release, run
`manage.py auth_pending_changes`** (Upgrade, step 1).

### Changed

- **The delayed removal of an authenticator app follows the rules of a delayed
  phone or e-mail change.** It was applied as soon as its date had passed,
  whether or not the account had been warned and however long ago the date was.
  Now it is applied only after its last warning (day 13) was sent, at least 24
  hours after the latest one, and at most `DELAYED_CHANGE_MAX_OVERDUE_DAYS` (7)
  past its date. After that it lapses: status `expired`, and the account is told
  at a verified contact (`auth_change_rejected`, `change_type: totp`,
  `reason: overdue`). It becomes `failed`, with an audit row, when the account is
  inactive by then. Without `send_change_notifications` in the schedule no
  removal is applied. An account without a verified contact cannot be warned, so
  its removal lapses.
- **Lapsing comes first in every run.** `cleanup_expired_requests` closes the
  delayed changes past their limit with a notice, as the other two tasks do, so
  the order of the first runs does not matter. It used to mark them without
  telling the account.

### Fixed

- **An account erasure removes the sign-ins recorded by account id.** Rows of
  `login_attempts` written under the id (guest and OAuth sign-ins), with the IP
  address and the user agent, stayed; so did rows under the e-mail in another
  letter case, under a contact the account had before a change, and under a guest
  merged into it. Rows of `auth_audit_log` without an account that carry the
  e-mail or a phone of the person, earlier ones included (refused sign-ins), or
  belong to one of their sessions are removed too, and so are
  consent pages left open at the authorization server. A phone is found by its
  digits, in any punctuation. For a contact only the rows of the time the account
  held it count: those of an earlier or a later holder stay, and the data export
  does not list them (Known limits). What happens to each table: MODULE.md,
  "Erasure, table by table".
- Cancelling a delayed change at the moment it is applied no longer marks an
  applied change as cancelled: the answer is 404.
- `auth_contact_change_audit` said it could be run before the upgrade and stopped
  with a database error there. It needs `migrate` of this release: before it, it
  says so and exits with code 4, and its help says when to run it.
- `stapel_auth.testing.signed_in_client` works with phone sign-in off. It signs in
  by the first door that is on, in this order: phone code, e-mail code, password,
  and creates the account first where registration is off. With none of them on it
  fails and names the axes. The client also has `.email`.

### Added

- `manage.py auth_pending_changes [--kind phone|email|totp] [--older-than DAYS]
  [--user ID] [--stale] [--json] [--apply]`: lists the pending delayed changes,
  ids, dates and counts only. `--apply` cancels what the same filters list, needs
  at least one filter, and does not tell the account. Exit codes: 0; 3 when a
  listed request is past its date (dry run only); 4 before `migrate`; 1 for wrong
  arguments.
- `stapel_auth.E035` (Error): stapel-gdpr older than 0.8.1 is installed with its
  default identity erasure. See Compatibility. `stapel_auth.W021` (Warning): its
  version cannot be read, so the check cannot judge.

### Compatibility

- **stapel-gdpr 0.8.1 or later.** Since 0.58.0 a save with `update_fields` that
  names an e-mail or phone without its verified flag keeps the stored contact.
  stapel-gdpr 0.6.0 to 0.8.0 erased the contacts that way, so an account closure
  left them on the row and stayed `deleting` with an error in the log. Three ways
  out: stapel-gdpr `>=0.8.1`; or
  `STAPEL_GDPR["PRIMARY_IDENTITY_ERASURE"] = "stapel_core.gdpr.identity.anonymize_identity"`;
  or `"delete"`, where nothing references the user row. A closure that stayed
  `deleting` has to be run again.
- That rule concerns partial saves of an existing row only. A full `save()`,
  `QuerySet.update()`, `bulk_update` and the Django admin change a contact without
  it, by design: it prevents an accidental overwrite and is not access control.

- `docs/schema.json` and the error reference are regenerated with stapel-core 0.108.0
  and stapel-gdpr 0.10.2, the versions an install resolves today. What changed in
  them belongs to those packages: two error keys, and the erasure routes and
  report of stapel-gdpr. No route or body of stapel-auth changed.

### For the host

- `user.account_claimed` (since 0.58.0) means that an account passed to the
  person who proved its contact, on the same id. It is not the event of a guest
  that registered (`user.signed_up` with `was_guest: true`, same id, nothing to
  move) or was merged into another account (`user.merged`, move your rows). No
  stapel library subscribes to `user.account_claimed` yet: a host that keeps, or
  installs a library that keeps, something per user that sends or grants (webhook
  rules, connections to outside services, memberships, invitations, push devices
  without a session) removes what is older than `claimed_at` itself. Table and
  details: MODULE.md, "Anchors and proof".
- Since 0.58.0 a sign-up by e-mail, phone or password writes the account and the
  events of its creation in one transaction, and `post_save` receivers on the user
  run inside it. The session is written after the commit, and the guest door has
  no surrounding transaction. What stapel-auth connects there writes to the
  database only; events are published after the commit, so a publish that fails
  does not fail a sign-up (now covered by a test). `user.registered` and
  `user.signed_up` stay best effort: a sign-up succeeds without them when their
  outbox row cannot be written. Keep `STAPEL_COMM["OUTBOX_ENABLED"]` on. A
  host's own receiver that publishes or enqueues does it in
  `transaction.on_commit`. MODULE.md, "Receivers on the user model during a
  sign-up".

### Known limits

- An erasure does not find a refused sign-in under a phone that was typed without
  its country code, with an extension, a bracketed trunk zero, letters or digits
  other than 0-9: the row keeps the name as it was typed. Nor sign-ins from before
  the first recorded use of a contact by the account (a completed change, a code
  accepted; the sign-up where there is neither): they are not attributed, because
  the contact may have been another person's. Nor an audit row of a
  guest that was merged into another account. MODULE.md, "Erasure, table by table".
- A refused sign-in typed with the username stays in `auth_audit_log`, as before: a
  username is free text and may be another person's name or contact.
- A contact that an account lost without a completed change (somebody else proved
  it) is not attributed to that account: refused sign-ins under it stay, as before.
- `erasure.erase_subject` is not one transaction by itself. The subscribers of the
  erasure events run it in one; the in-process provider of stapel-gdpr does not.
  `login_attempts` and `auth_audit_log` are emptied together in either case; the
  other tables follow one by one. After an interruption a repeat deletes what is
  left.

### Upgrade

1. **Before starting the beat** (stop it first where it runs): install this
   release, `migrate`, and run `manage.py auth_pending_changes`. Exit code 3 means
   that requests past their date are waiting. Cancel what nobody expects any
   more, for example `manage.py auth_pending_changes --kind totp --stale --apply`.
   On the earlier release this query shows the same, without personal data:

   ```sql
   SELECT change_type, count(*) AS pending,
          count(*) FILTER (WHERE scheduled_at <= now()) AS stale,
          count(*) FILTER (WHERE scheduled_at < now() - interval '7 days') AS lapses,
          min(created_at) AS oldest
   FROM authenticator_change_requests
   WHERE status = 'pending' AND scheduled_at IS NOT NULL
   GROUP BY change_type;
   ```

2. Replace every worker that runs `execute_pending_changes` before the beat is
   started: an older worker applies a due removal at once.
3. Schedule `send_change_notifications` together with `execute_pending_changes`
   (`BEAT_SCHEDULE` has both), then start the beat.

What the first run does by itself: a request more than
`DELAYED_CHANGE_MAX_OVERDUE_DAYS` past its date lapses with a notice. One that is
past its date by less gets the warnings it missed now and a new date 24 hours
away, and can be cancelled until then. One that is not due yet gets its warnings as
they fall due.
Nothing is applied on its age alone.

## [0.58.0] - 2026-12-24

Minor. **The delayed (14-day) phone/e-mail change is now off by default and must
be enabled explicitly: `STAPEL_AUTH["AUTH_DELAYED_CONTACT_CHANGE"] = True`.**
**When enabled, it requires proof of the new value:** clients call the new
`{phone,email}/change/delayed/request-new/` and send the code they get as `code`
to `.../delayed/initiate/`. Without it the answer is 400
`error.400.new_value_proof_required` and nothing is created. **A person who
registered with a password and an unverified phone or e-mail, and later proves
that contact while signed out, may land in a new, empty account.** The first
account is not lost: it still opens with its password, and it no longer has the
contact. There is no merge of two full accounts. Clients should offer
verification right after registration, while the person is signed in, and should
show the two new markers below. Migration `0032` (one table, one nullable
column, two choice lists). The numbered changes are summed up for an operator in
"What an existing deployment will see" at the end of this entry.

Added for clients
- `AuthResponse.contact_released_from_another_account` (boolean, always present,
  usually `false`): `true` when the contact just proved had been entered on
  another account without confirmation and was taken off it. Say so: "this
  address was entered on another account without confirmation; if that account is
  yours, sign in there the way you used to and add the contact again". It
  describes this one answer and identifies no account. An OAuth redirect carries
  it as `contact_released_from_another_account=true` next to `auth_status`, and
  so does the redirect at the end of an SSO sign-in; absent means `false`.
- `user.contacts_to_confirm` (array of `"email"` / `"phone"`, always present,
  usually empty) in every body that carries the user: `GET me/`, `AuthResponse`,
  `POST verify/`. It lists what was taken off this account that way. A kind
  leaves the list once the account has a contact of that kind again. Say: "Your
  {channel} was removed from this account. Add it again to confirm it." The right
  action is to add, not to confirm: a contact proved elsewhere answers 409.
- `for_current_account` (optional boolean) in the body of `POST email/request/`,
  `email/verify/`, `phone/request/` and `phone/verify/`: a settings screen sets it
  to `true` so that a confirmation never signs the browser into another account
  when its session has lapsed. Without a signed-in account (a guest is not one)
  the answer is 401 `error.401.sign_in_required` (new key, "Sign in to
  continue."). A sign-in screen sends `false`. Do not fill in a default: absent
  has a meaning of its own (17). The change routes always required an account
  and do not read it. `GET capabilities/` has `contact_proof.current_account:
  true`; an older server has no such key and ignores the field (what a client
  does then: MODULE.md, "Anchors and proof").
- `AuthResponse.credentials_removed` (optional array out of `"password"`,
  `"passkeys"`, `"totp"`, `"oauth"`): present only when this sign-in proved a
  contact that the account had never confirmed and removed the credentials set
  on it before. By the rule in (6) that is `["password"]`. The earlier sessions
  ended too. Say so and offer to set a new password. The redirects at the end of
  an OAuth or SSO sign-in and of a sign-in link carry
  `credentials_removed=password`. Status codes are unchanged.
- **Client version.** `@stapel/auth-react` 0.35.0 and older are not generated for
  this contract: they keep working and do not show the new fields.
  `TOTP_REQUIRED` on a sign-in by code (since 0.48.0) needs `@stapel/auth-react`
  0.26.0 or later.

Changed
1. **Delayed change, off by default.** `GET capabilities/` has
   `contact_change.delayed`; a client that finds no such key treats it as off.
   Off, `request-new/` and `initiate/` are not mounted and pending phone/e-mail
   changes are not applied; `status/` and `cancel/` keep working, so a request
   made earlier can be seen and cancelled. One with a proved value waits, without
   notices, until it is rejected as overdue. A host that mounts the two routes
   itself answers 403 `error.403.delayed_change_disabled` (new key). The delayed
   TOTP removal does not read this axis and works as before.
2. **It proves the new value.** `execute_pending_changes` and
   `send_change_notifications` first reject phone/e-mail requests without a
   proved new value, then those more than `DELAYED_CHANGE_MAX_OVERDUE_DAYS` (7)
   past their date, with a notice. When a change is applied, delayed or instant,
   its new value is looked up again under a lock: if another account holds it by
   then, the request becomes `failed` (new status), nothing is written, and the
   account is told at a verified contact.
3. **It is applied only after its last warning** (day 13), and at least 24 hours
   after the latest notice: a notice that goes out late moves `scheduled_at`.
   Without `send_change_notifications` in the schedule nothing is applied.
4. **Only a request with a proved new value reserves it.** Password registration
   and the admin API respect that reservation.
5. **Proving a phone** that another account only typed in creates an account of
   one's own; the other account loses the phone and keeps everything else. Before,
   an unverified contact blocked the person who proves it.
6. **Proving an e-mail** still takes over an account whose only way in is a
   password, now without its other unproven contact, pending changes, step-up
   preferences and third-party tokens; any other account loses the e-mail and
   keeps the rest. Table: MODULE.md, "Anchors and proof". Verifying a contact
   while signed in keeps the account as it is.
7. **A privileged account is never handed over** (staff, superuser, a staff role,
   a group or a permission), nor one with rows of a model `accounts.HANDOVER` does
   not know: the person who proves its unverified contact gets an account of
   their own.
8. **Nor is a member of an organisation without an SSO identity** (added by hand,
   never signed in through SSO).
9. **Nor is an account issued by `auth.provision_user`.** A provisioned member
   whose first e-mail code is used while signed out gets a separate account; the
   issued one loses the address and still opens with its username and password.
   Verify the address while signed in to it.
10. **An organisation with a domain vouches for addresses inside that domain
    only**, and only when the IdP does not answer `email_verified: false`. With
    that answer an account that already exists at the address is not linked, and
    the first SSO login is refused. An account that the first SSO login creates at
    an address inside the domain has a verified e-mail; it was unverified before.
11. **An organisation without a domain vouches for no mailbox.** A member who
    uses an e-mail code while signed out gets a separate account; the one opened
    by SSO loses the address and still opens through SSO. Set the organisation's
    domain to avoid it. One weaker rule remains (Known limits).
12. **A sign-in ends with what allowed it.** A QR key works only while the session
    that created or confirmed it is live: after a sign-out, "sign out everywhere",
    a password change or reset, or a handover, a scan answers 404 and a poll
    `expired`; a poll whose session cannot be recorded answers `expired` too and
    hands out no tokens. A first-login challenge, and the enrolment token traded
    for it, end when the account's password changes; ones issued before the
    upgrade are refused. A sign-in that overlaps a password change, a handover or
    a deactivation is refused (401). For this every sign-in locks its user row
    (`FOR NO KEY UPDATE`) while the session is written, not while the password is
    checked: simultaneous sign-ins of one user queue for that moment, different
    users do not. 200 sequential password sign-ins on a local PostgreSQL: median
    110 and 120 ms with the lock, 106 and 121 ms without it, which is noise.
13. **A contact taken off an account leaves no trace in its username.** A username
    equal to the contact is replaced by a generated one (`user_...`). The earlier
    name and password go on opening the account: a keyed digest of the name is
    kept in `auth_released_logins` for `RELEASED_LOGIN_RETENTION_DAYS` (180), or
    until the account gets a new contact of that kind or a new username. Whoever
    holds the contact now comes first, and a password reset reaches only them.
    A token issued before does not put the contact back (Fixed, below).
    Rotating `SECRET_KEY` ends these names: the digest is keyed with it.
14. **`auth.provision_user` with an address another account has, or a pending
    change reserves, creates the account without the address.** No error; an INFO
    line without the address. And when one account proved an address and others
    only carry it, SSO links the one that proved it instead of refusing.
15. **Names and contacts in use.** `POST /password/register/` answers 409
    `error.409.username_taken` instead of 500 when a phone-only registration finds
    its number in use as a username; with an e-mail, and in `POST /admin-users/`
    without a `username`, a free one is generated. `POST /admin-users/` answers 409
    `error.409.email_taken` / `phone_taken` for a contact another account holds.
    `mark_verified` is documented as the operator's assertion.
16. **The mock code never answers for a contact a staff account carries**, verified
    or not (`otp/views.py`, `email_request` and `phone_request`): a real code is
    sent.

17. **An expired access is not "signed out"** on the four routes above. Without
    `for_current_account`, a caller whose access has expired and whose refresh
    cookie is of a live session gets 401 `error.401.unauthorized`: refresh and
    retry; the retry is the call of a signed-in account and follows (22), or of
    the guest it belongs to. So does a caller whose
    `Authorization: Bearer` does not authenticate, whatever the flag says; send no
    header to sign in. A dead refresh cookie changes nothing. These 401 send and
    use no code. With `for_current_account: false` a browser in that state is
    signed out, and a sign-in screen can open another account by code.
18. **A sign-in link reads the refresh cookie too.** Followed in a browser whose
    access has expired and whose session is live, the account's own link goes
    to its target and changes nothing on the account; another account's link
    redirects with `error=account_conflict` and stays usable. Before, a browser
    in that state could be taken for signed out.
19. **Of two identical password changes sent at once one succeeds**: 200, and 401
    `error.401.invalid_credentials` for the second, whose old password is no
    longer the account's. Both used to answer 200.
20. **`merge_anonymous_into` raises `SessionIssuanceDenied`** when the guest is
    gone, was registered or was deactivated meanwhile, and writes only the
    verified flag of the surviving account (and what a handover changes): host
    code that set other attributes on that instance before the call saves them
    itself.
21. **`login_denied` is also audited** when the registration of a guest or a forced
    password change is refused because the account changed or is inactive.

22. **A sign-in form never adds a contact to the account that is already signed
    in.** `POST {email,phone}/request/` and `{email,phone}/verify/` with the session
    of a registered account answer 409 `error.409.already_signed_in` (new key)
    unless the body says `for_current_account: true`. No code is sent or used and
    nothing about the account is in the answer. Before, the contact was put on that
    account when it had no verified one of the kind: with two fronts sharing the
    cookies of one site, a person who typed their own phone on a sign-in form
    added it to somebody else's account. Guests register or sign in as before. A
    sign-in link and a QR code already answered a conflict over another session.
    **Breaking for a screen that adds a first contact, or confirms an unverified
    one, through these four routes: it has to send the flag** (Upgrade).
23. **`stapel_core.signals.user_registered` is sent after the transaction that
    creates the account commits**; a host's `TestCase` that waits for it needs
    `captureOnCommitCallbacks(execute=True)`. The deprecated
    `stapel.auth.user-contact-changed` topic is published after the commit too.

A login grant with `verified_email` counts as proof of the e-mail. A magic link
proves the address it was sent to and is refused if the account's address has
changed since.

Known limits
- At an organisation without a domain, a guest who signs in through SSO is still
  promoted with a verified e-mail when the IdP does not send `email_verified`, as
  in earlier versions. A strict mode follows in a later release.
- The new locks are PostgreSQL locks. On SQLite and MySQL the per-contact lock is
  a plain transaction.

- `SecurityService.cleanup_expired_anonymous_users()` is not scheduled by this
  package. It deletes guests by age alone, whether or not they hold a contact, are
  inactive or were erased.
- No admin action or command releases a contact from an inactive account; it is done
  by hand on the user's page in the Django admin.
- A provider sign-in that does not verify its e-mail, and a registration with a
  password, prove nothing: an address that any account carries, an inactive guest
  row included, stays taken for them.

Fixed
- Whether a proof may take an account over is asked again once its row is locked.
  An account that confirmed a phone, enrolled TOTP or became staff while the
  proof waited keeps its credentials; the proof answers 401
  `error.401.invalid_credentials` (a redirect with `error=invalid_link` from a
  sign-in link and an OAuth callback) and works when it is repeated.
- An upgrade of a stored password hash, which a sign-in does when the hasher's
  parameters changed, is written only over the hash that was checked. It could
  overwrite a password changed, or an erasure done, in the same moment. This
  covers this package's password doors; the check inside Django's own
  `authenticate()` (the legacy token route, the admin sign-in) is the user
  model's, in stapel-core.
- Two staff roles assigned or revoked at the same moment are both on
  `staff_roles`, and a role is not assigned to an account that stopped being
  staff meanwhile.
- An account stored with an empty password (some imports) could not confirm a
  contact or sign in by proof: the answer was 401. The empty value is now stored
  as an unusable password.
- Two requests of one guest, one that merges it into an account and one that takes
  a contact off that account, no longer deadlock.
- `reactivate_user` returns `False` for an erased account and leaves it erased.
  `deactivate_user` and `reactivate_user` decide on the stored row.
- A token issued before a change of the account no longer writes its older
  `email` or `phone` over the stored one, which kept its verified flag. On the
  service that owns the accounts a save whose `update_fields` names a contact
  without its verified flag keeps the stored value. **Host code that changes a
  contact with `save(update_fields=["email"])` has to name `is_email_verified`
  as well** (`phone`: `is_phone_verified`), or save the whole row. Services that
  mirror accounts (`JWT_CREATE_USERS_FROM_TOKEN`) go on syncing.
- A signed-in guest that confirms the e-mail or phone its own row already holds
  becomes a registered account on that row (`REGISTERED`, same id). It was treated
  as another account holding the contact, and the row was removed.
  `merge_anonymous_into` raises `ValueError` when both ids are one account.
- A guest row that is handed over to whoever proves its contact is a registered
  account from then on, through every door that takes a proof. It stayed a guest,
  and a later proof of a contact of another account could merge it away.
  `user.signed_up` is emitted for it, once per row.
- A proof never changes an inactive account. It used to mark the contact verified
  and then answer 401, and a signed-in guest that presented the proof was merged into
  the inactive account and removed. The answer is still 401
  `error.401.account_disabled` (a redirect with `error=account_disabled` after OAuth
  or SSO); it now comes before anything is written, and the `login_denied` audit row and
  the login attempt are added after it, at the doors that wrote them. A password reset is refused the same
  way before the password changes.
- A deactivation, an erasure or another change of an account committed while a request
  is being served is no longer written back. Whatever writes a stored account takes its
  row lock, reads the whole row again and saves only the fields it changes
  (`accounts.lock_active`, `lock_row`, `save_account`). A door that changes the
  caller's own account, a proof that changes an account, a password change or reset
  and an SSO sign-in refuse an account that was deactivated meanwhile, and one whose
  password was changed meanwhile (`error.401.invalid_credentials`).
- A guest that was deactivated, erased or registered meanwhile is not merged into
  another account, and its row stays.
- `auth.admin_reset_password` answers `error.404.not_found` for an erased account.
- `execute_pending_changes` does not apply a due phone or e-mail change to an account
  that is inactive by then: the request becomes `failed`, with an audit row
  `contact_change_rejected` (`reason: account_inactive`).
- An inactive guest row with an unverified contact no longer stands in the way of the
  person who proves it: it loses the contact and stays inactive, and the person signs
  in to the active account that has the contact or registers.
- A token issued to a guest no longer turns the account it became back into a
  guest. As a guest, a registered account could be merged into another one and
  removed.
- `token/refresh/` keeps the cookies it has just set when the access cookie sent
  with it is of a session that ended.
- The cookies of a new sign-in are always of the account that signed in. In a
  browser that still had cookies of an earlier session, the access cookie could
  be of that session, or the new cookies were deleted.
- Password reset by phone no longer fails when two accounts carry one number.
  Every contact lookup takes the verified account first, then the oldest.
- One code is accepted once when two requests present it at the same time.
- Password sign-in by e-mail works when another account uses that e-mail as its
  username.
- An instant change that has not been confirmed no longer holds the new value,
  or stops another account from starting one.
- E-mail lookups compare addresses by letter case only. On PostgreSQL some
  non-ASCII letters matched an ASCII one, so two different addresses could be
  read as one.
- SSO provisioning and `auth.provision_user` take the same per-contact lock as
  every other door.

Added
- `manage.py auth_contact_change_audit [--json]` (read-only): one count per
  behaviour change that touches existing rows. `would_lose_phone` and
  `would_lose_email` are the accounts that lose the contact if their owner proves
  it signed out, `would_be_handed_over_phone` and `would_be_handed_over_email` those
  that pass to whoever proves it. `guests_holding_contact` lists guest rows with a
  contact, `would_lose_*_inactive` the inactive guests that lose it,
  `refused_*_inactive` the inactive accounts whose proof is refused until an operator
  acts, `erased_accounts` the rows an erasure left (in no other count),
  `self_merged_ledger_rows` the merge records whose account is its own
  survivor. No phone or e-mail in its output; `--json` adds account ids, whether
  each contact was proved, and for a self-merge its time and door.
  `would_lose_credentials_at_first_proof` is the number to look at first.
- `manage.py reconcile_user_activation --restore-registered [--apply]` (issuer):
  counts accounts that are marked as guests although they registered (a sign-up
  record, a verified contact or an OAuth identity), and with `--apply` clears the
  mark one account at a time through the model.
- `reconcile_user_activation --guest-flag`, off by default: `--export` adds
  `is_anonymous,auth_type` to the status file and `--status` compares them with
  the copies. A copy that says guest for a registered account is repaired; the
  other direction is only counted unless `--confirm-guests` is given. Files
  without the columns are read as before; a service on 0.57.2 refuses a file that
  has them, so upgrade it first or export without the flag.
  `--ids` lists the ids of the copies that differ in a dry run.
- `RELEASED_LOGIN_RETENTION_DAYS` (180), purged by `cleanup_expired_requests`.
- Events `user.account_claimed` `{user_id, kind, claimed_at}` (an account passed
  to the person who proved its contact) and `user.contact_released`
  `{user_id, kind}` (an account lost an unproven contact), written in the
  transaction of the change, without the contact. **A service that keeps
  something per user which delivers or grants has to subscribe to
  `user.account_claimed`**: MODULE.md, "Anchors and proof".
- `stapel_auth.W019`: a sign-in door is open and `cleanup_expired_requests` or
  `sweep_expired_sessions` is not in the celery beat schedule.
- `stapel_auth.W020`: `JWT_REFRESH_COOKIE_PATH` keeps the refresh cookie from the
  contact request and verify routes, so an expired access looks signed out there.
- `stapel_auth.E034`: the service that owns the accounts has
  `JWT_CREATE_USERS_FROM_TOKEN` on. A service with `stapel_auth.projection` alone
  is not concerned.
- Notification types `auth_change_rejected` (`reason`: `unproven`, `overdue`,
  `not_available`) and `auth_contact_released` (`change_type`, to the contact an
  account still has when it lost the other). stapel-notifications `>=0.36.0` is
  recommended: an older one logs and drops them, and nothing else changes. Both
  go to one verified contact the account holds at that moment, or nowhere when it
  has none, and carry no `user_id`: they arrive by e-mail or SMS only, not as a
  push or in the inbox, and in the default language, not the person's own.
- Audit events `contact_released` and `account_claimed`.
- `stapel_auth.phones.normalize_phone`, the one phone normalisation behind the
  three serializers. Same results.

Upgrading
- `JWT_CREATE_USERS_FROM_TOKEN` has to be `False` (stapel-core's default) in the
  service that installs `stapel_auth`; with `True`, `check` and `migrate` stop at
  `stapel_auth.E034`.
- A generated project's bootstrap script that sets the admin's e-mail with
  `save(update_fields=["email"])` no longer stores it: name `is_email_verified` in
  the same save.
- Creating a row (manager, constructor, `createsuperuser`) and full saves store
  contacts as given; only a save of an existing row that names a contact in
  `update_fields` without its verified flag, and a contact coming from a token, are
  dropped. A new row is unverified unless the flag is set, and a full save leaves
  the flag as it is: host code that changes a verified contact resets it. As
  before, `createsuperuser` does not read
  `DJANGO_SUPERUSER_EMAIL` while the user model's `REQUIRED_FIELDS` is empty, which
  is stapel-core's default.
- A host that signs people in through python-social-auth's own pipeline
  (`social_core.pipeline.user.create_user`, `user_details`): this package has no
  step for it. A new account gets the provider's e-mail, unverified. A later
  sign-in does not touch the e-mail, not even an empty one: the pipeline protects
  the field. With `SOCIAL_AUTH_NO_DEFAULT_PROTECTED_USER_FIELDS` on,
  social-auth-app-django 8.3 names the e-mail in `update_fields`, so it is not
  stored. Change 6 applies to these accounts: if the person signs in by e-mail
  code, they get another account, and the earlier one loses the e-mail and still
  opens through the provider; `would_lose_email` counts them. To avoid both, add a
  step of your own after `user_details` that saves `email` and `is_email_verified`
  together when the provider says the address is verified and no other account
  holds it (`accounts.contact_taken`). The OAuth routes of this package do not use that pipeline.
- Pending phone/e-mail changes from earlier releases have no proof. The first
  run of `execute_pending_changes` rejects them and tells the account; the owner
  can start again while the axis is on.
- Replace the workers that run `execute_pending_changes` in the same rollout:
  older workers do not know the new rules.
- Run `auth_contact_change_audit`. It comes with this release and needs its
  `migrate`: run both from the new image before traffic is switched; the earlier
  release goes on serving on the migrated schema. A host that is still on the
  earlier release has the query below for `pending_unproven` (there every pending
  request is without proof), and the same query with `status = 'completed'` for
  `completed_unproven`. Changes completed before this release are
  listed, not reverted: ask those accounts to re-confirm the contact, or clear
  the verified flag.
- To keep offering the change: turn the axis on, schedule
  `send_change_notifications` and `execute_pending_changes`, and ship a client
  that has the code step and reads `contact_change.delayed`.
- Until the upgrade, this counts what is waiting, without personal data:

  ```sql
  SELECT change_type, count(*) AS pending,
         count(*) FILTER (WHERE scheduled_at <= now()) AS due,
         min(scheduled_at) AS next_due
  FROM authenticator_change_requests
  WHERE status = 'pending' AND change_type IN ('phone', 'email')
    AND scheduled_at IS NOT NULL
  GROUP BY change_type;
  ```

- Set the domain of every organisation (`organizations_without_domain`): without
  one it vouches for no mailbox, now. Its members with an unverified e-mail are in
  `sso_members_unverified_outside_domain`.
- Ask the people behind `would_lose_phone` and `would_lose_email` to verify the
  contact while signed in.
- **`user.signed_up` can now arrive for a row created long ago as a guest.**
  Subscribers that create a profile, a space, a welcome mail or credits have to be
  idempotent by user id.
- Guests that hold an address or a number (`guests_holding_contact`): when the
  person proves it, signed in or not, the same row becomes a registered account and
  its data stays. This signs in to an existing row, so it works with registration
  closed; a guest that holds no such contact still needs `AUTH_EMAIL_REGISTRATION` /
  `AUTH_PHONE_REGISTRATION`, as before. A guest listed with a `verified` contact was
  handed over by an earlier release and is promoted by its next proof of that
  contact; until then, a proof of another account's contact in its guest session
  still merges it into that account. Upgrade every instance before you ask such
  people to confirm.
- Inactive accounts. What the person sees who proves the contact of one:
  - an inactive guest whose contact is unverified (`would_lose_*_inactive`): they
    sign in to an active account with that contact, or register, where the
    `AUTH_*_REGISTRATION` axis is open. The row loses the contact and stays inactive
    with its data. If the data should follow the person, reactivate the row BEFORE
    they sign in;
  - any other inactive account, or one that proved the contact
    (`refused_*_inactive`): 401 `error.401.account_disabled`, as before. The code is
    spent. A login grant answers `error.400.grant_invalid`, a magic link
    `invalid_link`, as before, and a signed-in account that wants to add the contact
    409. It stays so until an operator opens the account in the Django admin (the user
    page of `stapel_core.django.users`) and either ticks `is_active`, or clears `email`
    or `phone` and its verified flag, after which the person can register;
  - what an erasure left (`erased_accounts`): nothing to do, nobody can prove its
    generated address.
- An account in the grace period of a closure cannot sign in to cancel it:
  stapel-gdpr deactivates it when the closure starts. This is unchanged; a
  stapel-gdpr release will follow.
- A guest account in that grace period with an unproved contact loses the contact to
  whoever proves it, who gets a new account; the closing account goes on to its
  erasure as requested.
- A request whose account got another password while it was served answers 401
  `error.401.invalid_credentials` (a redirect with `error=invalid_link` after OAuth or
  SSO): the client signs in again.
- The row lock needs a database with `SELECT ... FOR UPDATE`. SQLite has none: there
  the row is only read again.
- An account created by an operator, by `auth.provision_user`, by a login grant or by
  password registration is stored in one insert: a `post_save` receiver of the host
  sees one save where it saw two.
- Sign-up now runs inside one database transaction, so a host's own `post_save`
  receivers on the user model run before the commit: a receiver whose query fails
  aborts the sign-up on PostgreSQL even if it catches the error, and work that must
  see the committed row belongs in `transaction.on_commit` or in the
  `user_registered` signal (sent after the commit).
- `self_merged_ledger_rows` above 0: each row is an account an earlier release
  removed when a guest confirmed the contact it already held. The record has its id,
  the time and the door. Its e-mail, phone and username can still be in the
  `user.created` / `user.updated` events of the outbox, or in a service that mirrors
  accounts. What `auth` kept with it (passkeys, linked sign-ins, memberships) comes
  back only from a backup. Rows of other services keep its id.
- The database does not enforce unique e-mails. When several accounts carry the
  address that is proved, the verified one is taken, then the oldest;
  `auth_email_duplicates` lists them.
- Subscribe to `user.account_claimed` where MODULE.md asks for it. Until
  then, what the earlier party set up there outlives a handover.

If the change had been switched off by hand (the
`stapel_auth.tasks.execute_pending_changes` entry removed from the beat schedule
and `POST .../{phone,email}/change/delayed/initiate/` blocked at the edge), undo
it in this order. Do not restore the entry before every worker runs this
release.

1. Upgrade the web processes and the workers, and `migrate`.
2. Run the task once. It rejects the requests without proof before it applies
   anything (up to 0.58.0 it also applies the TOTP removals that are due; from 0.58.1 on
   those wait for their warnings):
   `manage.py shell -c "from stapel_auth.tasks import execute_pending_changes; execute_pending_changes()"`.
3. `manage.py auth_contact_change_audit` prints `pending_unproven: 0`.
4. Restore the schedule entry, and make sure `send_change_notifications` is
   scheduled too: a change is applied only after its warnings, so without that
   task nothing is ever applied.
5. Remove the edge block.

**Upgrading from below 0.49: count the unconfirmed e-mails first.** Until 0.49 a
password registration and other doors left accounts whose e-mail nobody
confirmed. An account whose e-mail is not marked verified and whose only way in
is a password loses that password and its sessions the first time the e-mail is
proved while signed out (by a code, a sign-in link, a provider or SSO); the
answer says `credentials_removed`. An unverified phone removes no credentials:
the account loses the phone. An account that also has a passkey, TOTP, a linked
provider or a verified phone keeps all of them and loses the e-mail. Before the
upgrade is announced:

1. Count them, after `migrate` and before the new release serves anybody (the
   command does not run on the older schema): `manage.py auth_contact_change_audit`,
   `would_lose_credentials_at_first_proof` (`--json` for ids).
2. Mark verified only the contacts you have evidence for, one account at a time
   and through the model (MODULE.md, "Marking contacts you know to be genuine").
   Never with a blanket `update()`.
3. The others verify while signed in, which keeps everything, or set a new
   password by reset after their first sign-in by code.

Nothing is removed from an account with TOTP, and none of its sessions ends,
before its second factor is confirmed: such an account is never taken over. If
its contact was never proved, the prover gets an account of their own and this
one loses the contact.

**Accounts that became guests again.** Until this release a token issued to a
guest, used after the guest had registered, wrote `is_anonymous` and `auth_type`
back to the account, on the issuer and on every copy. In this order:

1. On the issuer, once every instance runs this release:
   `manage.py reconcile_user_activation --restore-registered`, look at the
   counts, then `--apply`.
2. Then the copies: a fresh `--export FILE --guest-flag` on the issuer and
   `--status FILE --guest-flag [--apply]` in each service. Not before step 1:
   the file states what the issuer's rows say. A replay of the projection does
   it too, with the effects listed under "Upgrade" of [0.57.3].
3. Until a service runs stapel-core 0.107.5, which stops token sync from turning
   an existing account back into a guest, an old token that is still valid can
   undo its copy, not the issuer's row. Repeat the comparison there after the
   tokens issued before the upgrade have expired.

**Clients: say for whom a contact is confirmed.** A settings screen that adds or
confirms a contact through `{email,phone}/{request,verify}/` sends
`for_current_account: true` on both calls; without it the answer is now 409
`error.409.already_signed_in`. **A host whose own screens add a contact over a live
session must use a client release whose notes say that it sends
`for_current_account` (for `@stapel/auth-react`: the first release after 0.35.0
that states it; none of the mobile bricks' releases does yet). Until then, adding
a contact over a live registered session answers 409
`error.409.already_signed_in`.** This concerns `otpRequest` / `PasswordlessLogin`
of `@stapel/auth-react` and the mobile brick. A host that
calls the routes itself adds it to both calls. An older server ignores the
field, so the client can go first. The sign-in flows of an older client keep
working and only get the new answer over a live session. On a
sign-in form, answer the new key with "You are signed in as …" and a button to
sign out.

Upgrading from 0.37.0. No setting was renamed or removed. In order, then the
0.55.x list below (its steps 3 to 7 apply as well):

1. Raise stapel-core to `>=0.104.1` (0.37.0 asked for `>=0.64.0`) in every
   service that pins it beside this package, before this package. From 0.51.0
   the app does not boot on an older core.
2. Before migrating, look for two memberships with one `(org, sso_subject_id)`:
   `0026` prints them and stops ([0.43.0]). Then `migrate`: `0026` to `0032`, none of
   which rewrites data.
3. Declare every sign-in door you use in `STAPEL_AUTH`; most defaults closed in
   [0.55.0], and a closed door is a 404. The same entry closes
   `AUTH_SERVICE_API_KEYS`, `AUTH_ADMIN_API`, `AUTH_TOKEN_INTROSPECTION` and
   `AUTH_OPENID_DISCOVERY`, whose routes used to be mounted: a split deployment
   needs the last three.
4. A deployment whose posture says `stage="prototype"` now accepts the mock code
   unless it sets `USE_MOCK_SMS_OTP` / `USE_MOCK_EMAIL_OTP` to `False`
   ([0.38.0]).
5. Clients: an e-mail or phone verify can answer `TOTP_REQUIRED`; `GET /logout/`
   is 405; OAuth and OIDC sign-in must finish in the browser that started them
   ([0.48.0]). Password registration leaves the contact unverified ([0.49.0]).
   `OtpSentResponse.target` is masked ([0.39.2]).
6. Consumers of `user.registered`: it also fires for guests, with
   `is_anonymous` ([0.39.0]), and for phone, admin and SSO accounts ([0.49.0]).
7. SMS are capped at 10 an hour per client address and 300 per deployment
   ([0.48.0]). Behind a proxy, set `STAPEL_SECURITY["TRUSTED_PROXY_HEADER"]`
   first, or everybody shares one address.
8. Celery is the `celery` extra ([0.53.0]). Merge `BEAT_SCHEDULE` again:
   `sweep_expired_sessions` is new ([0.54.0]).
9. Re-registration hashes written by an earlier release no longer match
   ([0.41.0]). Releases before 0.41.0 wrote them without a scheme when an account
   was erased, up to two per person. Run `manage.py gdpr_purge_unverified_hashes`
   (stapel-gdpr) with the new release before `migrate` (step 2), otherwise
   `migrate` fails with `gdpr.E004`. If old instances are still serving at that
   moment (rolling deploy), run it again after the last one has stopped. A purge
   run earlier on the old release does not replace this.

Upgrading from 0.55.x. The entries below have the detail; in order:

1. stapel-core `>=0.104.1` (0.55.x asked for `>=0.101.0`): raise it first, in
   every service that pins it beside this package ([0.57.1], [0.56.0]).
2. Sign-in axes: 0.55.0 closed their defaults, so a deployment on any 0.55.x has
   already declared the doors it uses. Nothing was renamed since. From 0.54 or
   earlier, do [0.55.0] "defaults are closed" first, or sign-in routes
   disappear.
3. Code that reads `LockoutService.THRESHOLDS` / `WINDOW` now gets an
   `AttributeError`: use `LOCKOUT_THRESHOLDS` / `LOCKOUT_WINDOW` in
   `STAPEL_AUTH`. Check `stapel_auth.E033` stops a malformed value ([0.57.0]).
4. Code outside this package that creates sessions through
   `SessionService.create` or `create_for_pair` must pass `authenticated_at=`
   ([0.56.0]).
5. `migrate`: `authentication` `0031` (nullable `user_sessions.authenticated_at`)
   and `0032` (above). Both only add; no data is rewritten,
   and the previous release runs on the migrated schema. One exception after a
   rollback: it cannot delete the row of an account that has an entry in
   `auth_released_logins` (foreign key); delete the entry first.
6. `AUTH_OAUTH_SERVER` stays off unless you turn it on; its apps and migrations
   are needed only then ([0.56.0]).
7. `manage.py check`: `stapel_auth.W019` names the beat entries to add.

What an existing deployment will see. "Audit" is the count of
`auth_contact_change_audit` that sizes the change.

| # | Change | What operators and users see | Audit |
|---|---|---|---|
| 1 | Delayed phone/e-mail change off by default | The option is gone until `AUTH_DELAYED_CONTACT_CHANGE` is on; an old client gets 404 on `initiate/`; requests made earlier can still be seen and cancelled | none |
| 2 | It proves the new value | Requests made before the upgrade are rejected with a notice; those applied earlier are only listed | `pending_unproven`, `completed_unproven` |
| 3 | Applied only after its last warning | A change may be applied a day or more later than announced; never, without `send_change_notifications` | none |
| 4 | Only a proved request reserves its value | A registration that answered "taken" because of an unproved request succeeds | none |
| 5 | Proving a phone another account typed in | The person gets an account of their own; the other account is told at its verified e-mail, if it has one, loses the phone and still opens as before. An account nobody can sign in to passes to the person instead | `would_lose_phone`, `would_be_handed_over_phone`, `refused_phone_inactive`; shared now: `unverified_phone_held_by_verified`, `unverified_phone_held_by_unverified` |
| 6 | Proving an e-mail another account typed in | An account with no way in but that password, or with none at all, passes to the person: its password and sessions end, and a guest row becomes a registered account. Any other account loses the e-mail | `would_be_handed_over_email` (`..._no_other_way_in`, `..._password_only`), `would_lose_credentials_at_first_proof`, `would_lose_email`, `guests_holding_contact`, `refused_email_inactive`; shared now: `unverified_email_held_by_verified`, `unverified_email_held_by_unverified` |
| 7 | Privileged accounts are never handed over | An administrator with an unverified contact who signs in by code lands in a new, ordinary account; verify the contact first | `privileged_with_unverified_contact` |
| 8 | Nor are members without an SSO identity | A member added by hand who signs in by e-mail code gets a separate account outside the organisation | `memberships_without_sso_subject` |
| 9 | Nor are issued accounts | An issued member who signs in by e-mail code gets a separate account; username and password still open the issued one | `issued_logins_with_unverified_email` |
| 10 | A domain vouches inside itself only | A member whose address is outside the domain, or denied by the IdP, stays unverified; a first SSO login at an existing account may be refused | `sso_members_unverified_outside_domain` |
| 11 | No domain vouches for nothing | Members of a domain-less organisation who use an e-mail code signed out get a separate account | `organizations_without_domain`, `sso_members_unverified_outside_domain` |
| 12 | A sign-in ends with what allowed it | QR codes and first-login steps opened before the upgrade or a password change have to be started again | none |
| 13 | No released contact in a username | Some usernames turn into `user_...`; the old name and password work for 180 more days | `sign_in_names_to_release`, `usernames_equal_to_unverified_contact` |
| 14 | Provisioning with an address in use | The issued account has no e-mail; look for the INFO line. Some refused first SSO logins now succeed | none |
| 15 | Names and contacts in use | 409 instead of 500; generated usernames | none |
| 16 | No mock code for a contact of a staff account | On a stage with mock codes, such a contact needs a real one | none |
| 17 | An expired access is not "signed out" when a contact is proved | A client that sends no `for_current_account` and refreshes on 401 goes on as its guest, or gets the 409 of row 22 as an account; one that does not refresh shows an error until it signs out. A bearer that does not authenticate is a 401. With no credential, a live access or a dead cookie nothing changes | none |
| 18 | A sign-in link in a browser with an expired access | It goes on as the signed-in account, or reports a conflict | none |
| 19-21 | Two password changes at once; a merge of a guest that is gone; `login_denied` | A second identical request gets 401; more `login_denied` rows | none |
| 22 | A sign-in form over a live session | 409 `error.409.already_signed_in`; a profile screen that does not send `for_current_account: true` cannot add a contact | none |
| 23 | `user_registered` after the commit | Nothing for users; a receiver sees a committed account and holds no lock | none |

## [0.57.3] - 2026-12-24

Patch (0.57.3). No migration, no new setting, no contract change; the
stapel-core floor stays 0.104.1. For services that install
`stapel_auth.projection` (they keep copies of the issuer's users).

### Fixed

- Account events are applied as events on stapel-core 0.107.5. That version
  tells an event from a token and takes a caller that does not say which it is
  for a token, so the projection handler now says it. Guest status and
  privileges in services that keep copies follow the issuer's events again,
  also where `STAPEL_JWT_TOKEN_MAY_RAISE_PRIVILEGES` is `False`. On older
  stapel-core versions nothing changes.

### Upgrade

Services running stapel-core 0.107.5 need this release.

If a service with copies ran stapel-core 0.107.5 with stapel-auth 0.57.2 or
older, accounts that signed up or changed status meanwhile may be out of date
there. (Corrected in 0.58.0: this note used to recommend a full
`manage.py emit_user_projection`.) After **every** such service runs 0.57.3:

1. In each service, compare without `--apply`, with a fresh `--export` from the
   issuer: `manage.py reconcile_user_activation --status users-status.csv`. A
   non-zero `activate` means that many copies, inactive in this service and
   active at the issuer, would be switched on by a replay. Settle those first.
2. On the issuer, in a quiet period, announce only the accounts that signed up
   or changed status in that window, in a shell:
   `stapel_auth.user_projection.replay(User.objects.filter(pk__in=ids))`.

A replay delivers `user.created` again to all its subscribers. In every service
that keeps copies it activates a copy that was switched off by hand in that
service only, while the account is active at the issuer. It
sends each row as it was read, so it can overwrite a change made during the run.
stapel-profiles creates an empty profile for every announced id that has none.
An account deactivated or erased at the issuer is neither activated nor created
again. `emit_user_projection` without a filter does this for every account, and
its `--dry-run` only counts them; `--since` filters on `date_joined`, so it misses
an older account whose status changed later.

## [0.57.2] — 2026-12-23

Patch (0.57.2). No migration, no new setting, no new error key. Contract: paths,
parameters and bodies are unchanged; `docs/schema.v2.json` lists
`error.401.account_disabled` under 401 of `token/refresh/`, `verify/`,
`qr/{key}/confirm/` and `password/change/otp/verify/`. `docs/schema*.json` also carry one
description from stapel-gdpr 0.10.0. Every deployment should take it, the
issuer and every service that installs `stapel_auth.projection`, and follow
"Upgrade" below.

### Fixed

- `token/refresh/` refuses an inactive account with 401
  `error.401.account_disabled`, the answer of every sign-in door, before
  anything is minted or rotated. The account's sessions are revoked, the
  presented token is blacklisted and `login_denied` (path `token_refresh`) is
  audited in the same step.
- Deactivating an account revokes its sessions, whoever writes the flag:
  `deactivate_user`, the admin checkbox, a host's own `save()`. The rows and
  their `user.session_revoked` events are in the same transaction as the flag
  when there is one (`deactivate_user` and the admin open it; a bare `save()`
  in autocommit commits the flag first). **A reactivated
  account signs in again.** `QuerySet.update()` sends no signal: call the new
  `stapel_auth.settle_deactivated(ids)` after it.
- `create_tokens_for_user` raises `SessionIssuanceDenied` for an inactive
  account, so the callers that mint outside the session minter refuse too.
- `verify/` and `oauth2/introspect/` read the account, not only the token: for
  an inactive account the first answers 401 `error.401.account_disabled`, the
  second `{"active": false}`, also when the account no longer exists.
  `TokenService.verify_token` returns `None` for both.
- A QR sign-in confirmed before the account was deactivated or deleted is not
  handed over: the polling device gets `expired`.
- `stapel_auth.projection` applies the issuer's `is_active` to a copy in both
  directions. An inactive payload never raises, so it is never retried or
  parked, and makes no row where there is none. An erased or inactive copy
  never takes identity from an event; an inactive one takes the status and
  loses privileges the payload no longer has. A payload in erased shape
  anonymises the copy, also one whose name is erased but whose address, phone
  or privileges an earlier event had written back. An active event is ignored
  while the issuer's revocation store says the account is deactivated or
  deleted.
- Where `stapel_auth` is installed and `JWT_CREATE_USERS_FROM_TOKEN` is not
  declared, the projection handler leaves the user table alone: those rows are
  the originals.

### Added

- `manage.py reconcile_user_activation`, in the issuer and in every service
  with the projection app: repairs copies that diverged before this release
  and sorts parked `user.*` events. Files in, counts out; a dry run unless
  `--apply`. MODULE.md, "Repairing the copies".
- A user event the projection could not apply leaves a WARNING with a stable
  first word and a count on `stapel_auth_user_projection_unapplied_total`
  (label `reason`, the same word): `user_projection_event_ignored` (the
  revocation store says the account ended) and
  `user_projection_store_unreadable` (the event goes back to the transport,
  which retries and then parks it).

### Upgrade

Release this version to every service first. A service left on an older one
goes on parking inactive events.

1. `reconcile_user_activation` needs `JWT_CREATE_USERS_FROM_TOKEN` set in the
   settings of every service: `False` on the issuer, `True` where the users
   are copies. It refuses to run where the setting is not declared. A monolith
   (`stapel_auth` and its consumers in one process) is an issuer: `False`, and
   steps 1, 2 and 8 are all it needs.
2. On the issuer, end the sessions of accounts that were inactive already
   (the first line only counts):

       manage.py reconcile_user_activation --end-inactive-sessions
       manage.py reconcile_user_activation --end-inactive-sessions --apply

3. **Do not replay parked `user.created` / `user.updated` events: purge
   them.** They may carry outdated identity. On NATS each topic has one
   dead-letter subject for the whole fleet, `dlq_subject_for(topic)` in
   `stapel_core.bus.backends.nats`: by default
   `stapel.evt.user.created.dlq` and `stapel.evt.user.updated.dlq` in the
   stream `stapel-events`. It does not say which service parked an event, and
   it also holds what other subscribers of the topic parked: ask them before
   the purge. To count what is there, save the messages of the two subjects
   with the broker's tool, one bus envelope per line (JSON that spans several
   lines cannot be read):

       {"event_type": "user.updated", "payload": {"user_id": "..."}}

   and in a service that holds copies (reads only, compares with the copies of
   that service):

       manage.py reconcile_user_activation --inspect-events parked.jsonl

   Then purge **those two subjects, never the whole stream**: it holds every
   event of the fleet. The saved messages contain addresses and phone numbers:
   delete the file afterwards. Where the report says `drop, then announce`,
   purge as well; step 6 announces those accounts.
4. On the issuer, write the list of accounts and copy it to each service. It
   holds ids and flags only. Write it right before step 5:

       manage.py reconcile_user_activation --export users-status.csv

5. In each service, look, then apply:

       manage.py reconcile_user_activation --status users-status.csv
       manage.py reconcile_user_activation --status users-status.csv --apply --actor "$USER"

   The first prints (numbers are yours):

       status file: 1204 account(s), exported_at=2026-01-02T03:04:05+00:00
       user copies:
         activate  : 3
         deactivate: 11
         erase     : 0
         unchanged : 902
         held      : 0
         absent    : 288
         unlisted  : 0
       DRY RUN: nothing was changed. Run again with --apply to write.

   and one line `--apply would be refused: ...` per reason. `erase` cannot be
   undone, so `--apply` refuses a file older than 24 hours or without an export
   time (`--allow-stale` overrides) and a run that would deactivate or erase
   more than 10% of the copies in the service (`--confirm-bulk`, after reading
   the counts). The second prints the counts again and the audit line. A third
   run reports `activate`, `deactivate` and `erase` as 0.

   `unlisted` should be 0 or explained: a file cut short in the copy is
   accepted and shows only there. The work is committed 500 rows at a time; if
   a run stops with an error, the finished batches stay and there is no audit
   line: run it again.
6. On the issuer, announce the accounts that changed, so the copies whose events were
   purged get current values: only the selected ids, as described under "Upgrade"
   of [0.57.3], not a full `manage.py emit_user_projection`. A replay delivers
   `user.created` again to **all** its subscribers, not only to the projection.
7. Watch for `user_projection_event_ignored` and
   `user_projection_store_unreadable` in the logs of the services with copies
   (or the counter). One of them may mean that a copy differs from the issuer:
   see the first known limit.
8. Tell support: a reactivated person has to sign in again.

### Known limits

- **A lost reactivation leaves a live person refused by one service.** A copy
  now goes inactive, and a token cannot bring it back. If the reactivation
  event is lost, overtaken by a late inactive one, or ignored because the
  revocation store still said "deactivated", that service refuses the person
  until the next event or reconcile run, even after the store entry expires.
  The remedy, on the issuer: save the account with its flag, which lifts the
  store entry, then announce it.

      user.is_active = True
      user.save(update_fields=["is_active"])
      stapel_auth.user_projection.replay(User.objects.filter(pk=user.pk))

  Announce the accounts concerned, not everybody.
- Events carry no per-user version, so their order is not guaranteed: an old
  event replayed out of order can still move the status of a copy, or put an
  older address on an active one, until the next event or reconcile run.
- What an inactive copy missed (an address changed meanwhile) arrives with the
  next event or the person's next token, not with the reactivation.
- A sign-in that passed its check just before the deactivation committed can
  leave a session behind. Its refresh is refused, and ends it, only while the
  account is inactive: if the account is reactivated before that session is
  used, the session goes on.
- A QR sign-in confirmed less than five minutes before a deactivation is still
  handed over if the account is reactivated within that time.
- The status file does not name its issuer. A file from another environment that
  shares ids (a restored copy) is accepted: check where it came from.
- A copy with a real username and an erased e-mail address is treated as erased
  here (it receives no updates and cannot be reactivated in that service) until
  the repair command or an erased event completes it; run the repair before or
  together with the upgrade to the next stapel-core release.
- A ban record written with stapel-core's `blacklist_user()` is temporary and
  does not end the account's access: to block an account use
  `deactivate_user()`.

## [0.57.1] — 2026-12-16

Patch (0.57.1). Requires stapel-core >= 0.104.1 (was 0.103.0): 0.104.0 lost
the `outside_canon` exemption whenever its check ran before anything imported
the URLconf (seen on Python 3.14), which failed `check` and `migrate` in a host
that turned the server on. No
migration. Contract: the three connections operations change tag only.

- Fixed: with `AUTH_OAUTH_SERVER` on, a host's `check` (and so `migrate`)
  failed on `stapel_core.mounts.E004` for each of the server's six routes.
  The server's URL block now declares itself outside core's path rule
  (`gated_urls(..., outside_canon=...)`, stapel-core 0.104.0; reason in
  `urls_v1.OAUTH_SERVER_OUTSIDE_CANON`); `check` prints one INFO
  `stapel_core.mounts.I001` per route instead. The connections API block is
  not exempt.
- Fixed: activity log, in-process consumer: after a stall, any finished turn
  (the stuck holder's included) ends the 5 s skip; records arriving after
  the holder left were dropped `busy` without waiting.
- Fixed: activity log: the records one host transaction deferred share one
  250 ms bound (`IN_PROCESS_LOCK_TIMEOUT`) on its commit, queue and row lock
  together; the rest are dropped `busy` and counted. Each used to wait its
  own 250 ms.
- Fixed: activity log: a record inside `atomic()` entered with autocommit
  off is dropped `manual_transaction` (counted, WARNING); it used to be
  deferred to a commit hook Django never runs.
- Connections API schema: `connections/`, `connections/<id>/` and
  `connections/activity/` are tagged `Connected applications` (were `auth`);
  operationIds, paths, parameters and components unchanged.
- MODULE.md: run `manage.py oauth_server_sweep` about every minute (measured:
  request paths alone wrote 9-27 % of a 5000-id backlog before the tokens
  expired); the in-process activity log is supported from this release on.
- Tests: no wall-clock thresholds in the queue and store-budget tests
  (driven clock); the surface registries are restored after every test, so
  the suite passes under `pytest -n auto`.
- Fixed: with `AUTH_OAUTH_SERVER` on, `stapel_auth.E021` reported the
  library's own connected-applications API (`connections/`,
  `connections/activity/`, `connections/<id>/`, mounted by
  `include('stapel_auth.urls')`) as OAuth views outside the factory, so
  `check` and `migrate` failed in every host that turned the server on.
  E021 now reports django-oauth-toolkit's views and this package's protocol
  views (`views.ServedByPosture`), with their subclasses and wrappers, and no
  other view of the package.
- `tests/test_oauth_server_host_mount.py`: a host-shaped project per mount
  shape MODULE.md documents (server at the root, under a prefix, beside a
  split auth API, beside the library URLconf included twice, with a served
  sign-in path; axis off with and without the server's apps) runs every
  registered check and `migrate --plan` with nothing silenced.
- MODULE.md: `LOGIN_URL` is an https URL on the issuer's origin unless this
  URLconf serves the sign-in path (stapel-core resolves a path,
  `stapel_core.mounts.E001`); the `E025` hint says so. What `check` prints
  for a correct host is stated.

## [0.57.0] — 2026-12-12

Minor (0.57.0): `LockoutService.THRESHOLDS` / `WINDOW` removed, use
`LOCKOUT_THRESHOLDS` / `LOCKOUT_WINDOW`. Reading the class attributes raises
`AttributeError`. Assigning them is a deprecated compatibility path: a value
other than the old default is still honoured, with a `DeprecationWarning`,
and the path goes away in a later minor. Lockout behaviour on default
settings is unchanged.

### Fixed — the cross-code lockout was not configurable and contradicted `attempts_remaining`

Two independent counters answer wrong codes on `/{email,phone}/verify/`: the
code's own budget (`OTP_MAX_ATTEMPTS`, 422) and the cross-code
`LockoutService` (423). The lockout's tiers and window were class constants
read from no setting, so a host that raised `OTP_MAX_ATTEMPTS` to 100000 was
told `attempts_remaining: 99999` and locked out on the fifth wrong code.

- New settings `LOCKOUT_THRESHOLDS` (default `((5, 900), (10, 3600),
  (20, 86400))`) and `LOCKOUT_WINDOW`
  (default `3600`), equal to the old constants; neither is read from the
  environment. `()` disables the lockout: nothing is counted, nothing is
  locked, `check` never answers locked.
- System check `stapel_auth.W018`: `LOCKOUT_THRESHOLDS` is empty while
  `AUTH_PASSWORD_LOGIN` or `AUTH_LEGACY_TOKEN_LOGIN` is on — the lockout is
  the only throttle those doors have.
- System check `stapel_auth.E033`: thresholds must be a list or tuple of
  pairs of positive ints with strictly ascending failure counts; the window a
  positive int.
- `params.attempts_remaining` of `400 error.400.invalid_code_attempts` is now
  the smaller of the code's remaining budget and the failures left before the
  next lock. On defaults and a single code the two coincide; after
  re-requesting a code it reports the nearer lockout instead of the fresh
  code's budget.
- Every caller (email and phone verify, `/password/login/`, legacy `/token/`,
  `/totp/challenge/verify/`) goes through one
  `LockoutService.register_failure`, which returns the lock and the distance
  to the next lock (1 from the first tier on: every failure past it locks
  again). Read the live values with `LockoutService.thresholds()` /
  `window()`.

## [0.56.0] — 2026-12-12

In short: an optional OAuth 2.1 authorization server behind the new axis
`AUTH_OAUTH_SERVER` (off by default; off, nothing is mounted and nothing is
in the OpenAPI schema, and `GET capabilities/` reports
`oauth_server.connections: false`), the user's connected applications (list,
disconnect), delegation tokens with a revocation store, an activity log fed
by in-process or out-of-process consumers, management commands
`oauth_server_sweep` and `consume_oauth_activity`, system check
`stapel_auth.W017`, migrations `oauth_server` `0001`–`0008`. 38 config axes;
the `llms.txt` budget is 10200 tokens.

For hosts that leave the axis off, the emitted contract
(`_codegen --off AUTH_OAUTH_SERVER` against 0.55.2) differs only by the
`oauth_server` key of the capabilities answer (component
`OAuthServerCapabilities`) in `schema.json` / `schema.v2.json`, one error key
(`error.403.first_party_session_required`) in `errors.json`, and, in
`capabilities.json`, the `AUTH_OAUTH_SERVER` axis entry, the
`OAUTH_SERVER.PRINCIPAL_POLICY` extension point and `operations_total`;
`flows.json` is unchanged.

Minor. One additive migration of the `stapel_auth` app (`0031`, label
`authentication`): a nullable `user_sessions.authenticated_at` column, no
data rewrite; it applies whether or not the authorization server is on. The `oauth-server` extra brings
django-oauth-toolkit's migrations (app `oauth2_provider`) and one of its own:
`stapel_auth.oauth_server` (label `stapel_auth_oauth_server`, `0001`
to `0008`, seven new tables, then nullable or defaulted columns and a
choices change, all additive), installed only by hosts that turn the server on.
Requires stapel-core 0.103.0 (access records and anchor page state since 0.103.0; delegated tokens since 0.100.0; 0.55.0's surface gating). Inert unless
`AUTH_OAUTH_SERVER` is on.

### Added — OAuth 2.1 authorization server (`stapel_auth.oauth_server`)

- New extra `oauth-server` (`django-oauth-toolkit==3.4.1`, `oauthlib>=4.0.1`,
  `urllib3>=2.8.0`, also in `all`; DOT is pinned exactly because private DOT
  names are overridden)
  and gate `AUTH_OAUTH_SERVER` (off). `get_oauth_server_urls()` mounts
  `authorize/`, `token/`, `revoke_token/`, `introspect/`, `token_exchange/`
  and `/.well-known/oauth-authorization-server` in the `oauth2_provider`
  namespace; nothing imports django-oauth-toolkit while the gate is off.
- `STAPEL_AUTH["OAUTH_SERVER"]` (issuer, resources, CIMD host allowlist,
  scopes, lifetimes, principal policy) and
  `oauth_server.config.build_oauth2_provider_settings`, which writes the
  `OAUTH2_PROVIDER` dict. Fixed by the builder: PKCE with S256 only, no
  implicit or password grant, RFC 9207 `iss`, hashed token storage, refresh
  rotation with family revocation and no grace window, no DCR, no OIDC,
  forced consent.
- Validator: RFC 8707 resource allowlist when the code is written, at the code
  exchange and at refresh; a grant with no resource gets the configured
  default before its row is written; `http` redirect URIs only on loopback.
  Hook points `refuse_principal` and `connection_alive` (no-op by default).
- CIMD fetcher that keeps django-oauth-toolkit's transport and normalises a
  document to the authorization-code grant with `none` client
  authentication, or refuses it.
- Authorize view: a client's `approval_prompt` is ignored; error redirects
  carry `iss` too. Metadata never advertises `none` for introspection and
  never derives the issuer from `Host`.
- Boot checks `stapel_auth.E009`–`E015` (extra or app missing, effective
  settings drift from the builder, issuer, empty CIMD allowlist, resources,
  scopes, principal policy).

### Security review fixes (same unreleased slice)

- The URL factory verifies the posture when it builds the patterns:
  `ImproperlyConfigured` unless `AUTH_OAUTH_SERVER` is on and `E009`–`E018`
  are clean, `enabled=True` included (Django runs no checks at WSGI boot).
- The builder emits the whole `OAUTH2_PROVIDER` it wants (code lifetime 60 s,
  scopes backend, oauthlib server and backend classes, `EXTRA_SERVER_KWARGS`,
  CIMD caps); `E010` also reports every `OAUTH2_PROVIDER` key the builder did
  not emit. New `E016` (CIMD hosts are exact hostnames), `E017` (access token
  60 s..24 h, refresh idle 1 h..90 d), `E018` (`RESOURCE_SERVERS` within
  `RESOURCES`), `E019` (mounted under `/api/`), `W016` (`oauth2_provider`
  logger at DEBUG).
- Two interleaved refreshes of one token: the loser gets `invalid_grant` and
  the family is revoked (was a 500 and a silent double use).
- Introspection is our own view: POST only, callers limited to the new
  `OAUTH_SERVER["RESOURCE_SERVERS"]` confidential clients, `active` only for
  the caller's own resource.
- The token endpoint serves only `authorization_code` and `refresh_token`;
  anything else is 400 `unsupported_grant_type` (a `client_credentials` row
  got a resource-bound token; the device-code branch was a 500).
- CIMD: the fetch deadline is wall-clock over the body (a dripped body held a
  worker for hours); client_id URLs with an explicit non-443 port, userinfo or
  a fragment are refused before DNS; documents with an `http` redirect off
  loopback or an invalid port are refused; a registered client is refused
  once CIMD is off or its host leaves the allowlist.
- The authorize view never answers a GET with a code (`skip_authorization`
  rows, `approval_prompt=auto`); it refuses a path containing `/api/`.
- Redirect URIs with an invalid port are refused at authorize.
- Metadata documents: `none` is also read from
  `token_endpoint_auth_methods_supported`, so a document whose singular
  method is one this server does not implement (`private_key_jwt`) but whose
  list offers `none` registers as a public client with PKCE; nothing of its
  key material is stored. A malformed list refuses the document.

### Second review fixes (same unreleased slice)

- A deactivated or deleted user is refused at every point: consent (403),
  code exchange and refresh (`invalid_grant`), introspection
  (`active: false`). The floor is built in; `refuse_principal` and
  `PRINCIPAL_POLICY` add host policy on top and cannot lift it.
- The authorize endpoint takes the resource owner from the session only: a
  bearer `Authorization` header (a first-party JWT) is refused with 403.
- `OAUTH_SERVER["CLIENT_ID_FROM_ASSERTION"]` (on): a public metadata-document
  client that sends a jwt-bearer `client_assertion` and no `client_id` is
  identified by the assertion's `iss` (= `sub`) at the token and revocation
  endpoints. The assertion is not verified and is never authentication;
  confidential and manually registered clients are never reached this way.
  A `client_id` and an assertion naming different clients: 400
  `invalid_request`.
- `E020`: `STAPEL_AUTH["OAUTH_SERVER"]` is a closed dict; an unknown key is
  an error (also at mount time).
- Introspection: an unknown or unlisted client id spends the same one
  secret-hash verification as a wrong secret (timing no longer tells which
  ids exist); `aud` lists only the caller's own resource.
- `E016` matches a CIMD host against the whole value (`fullmatch`):
  `"clients.example.com\n"` passed the `$`-anchored pattern. Punycode
  (`xn--`) hosts are accepted, pinned.
- `oauth_server.urls` hands out patterns only through
  `urlpatterns_for_mount()`, which runs the mount-time posture check itself
  (the unguarded pattern builders are private). New `E021`: a
  django-oauth-toolkit view (`include("oauth2_provider.urls")`) mounted in
  `ROOT_URLCONF`, gate on or off.
- New `E022` (also at mount time): a swapped django-oauth-toolkit model
  (`OAUTH2_PROVIDER_{APPLICATION,ACCESS_TOKEN,REFRESH_TOKEN,GRANT,ID_TOKEN,DEVICE_GRANT}_MODEL`)
  is refused.
- A replayed authorization code revokes the tokens its first use minted
  (OAuth 2.1 §4.1.3), rotated descendants included; two concurrent exchanges
  of one code end with the second refused and the first revoked. Exchanges
  are recorded (code SHA-256 + token family, 60 s) in the new app
  `stapel_auth.oauth_server`, which hosts add to `INSTALLED_APPS` (`E009`).
- Metadata-document fetch: one wall-clock deadline now bounds connect, TLS
  handshake, response headers and body (headers dripped one byte per read
  held a worker for 9.9 s against a 1 s deadline). The fetcher owns the
  connection; URL validation, resolution and the public-address check stay
  DOT's. DNS resolution is bounded by the system resolver (documented).
- MODULE.md lists the deployment requirements: edge rate limits on the four
  endpoints, a mount path without `/api/`, `manage.py check` in the deploy
  pipeline, `migrate` for both apps, the provider logger above DEBUG, a
  same-origin `LOGIN_URL`.

### Added — the consent step (same unreleased slice)

- The authorize view renders this package's own consent page instead of
  django-oauth-toolkit's template. It names the verified host (the
  metadata document's `client_id` host, or an operator name from the new
  `VERIFIED_CLIENT_NAMES`) and the redirect host ("an application on this
  device" for loopback) before the client's self-declared name, which is
  marked unverified, stripped of control, bidi and zero-width characters and
  cut to 64 characters; no logo or URI from the document is rendered. It
  shows the masked account, the resources (`RESOURCE_LABELS`), the scopes,
  read-only only when every scope is in `READ_ONLY_SCOPES`, the idle lifetime
  and that access can be revoked.
- The page carries an opaque transaction id and the CSRF token only. The new
  table `AuthorizationTransaction` (migration `0002` of
  `stapel_auth_oauth_server`) holds the validated request for 10 minutes,
  single-use, bound to the user and the browser session; the POST issues the
  code for the stored parameters only and re-checks the client, the
  principal and the resources. Explicit `allow` / `deny` actions; Deny
  answers `access_denied` with `state` and `iss`.
- Headers on every page of the view: a nonce-based CSP with
  `frame-ancestors 'none'` and `form-action` limited to the server and the
  transaction's redirect origin, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `nosniff`. An
  IPv6 loopback redirect is answered through a 200 page (CSP cannot name it).
- `prompt=none|login|consent`; other values `invalid_request`.
- A client's first consent needs a sign-in newer than the new
  `CONSENT_FRESH_LOGIN_SECONDS` (900; None disables), read from the
  first-party session's creation time or the new `AUTHENTICATED_AT` hook.
- Sign-in redirect: `next` is the authorize path with the original query.
  New `E025`: `LOGIN_URL` that is not a path or an https URL on the issuer's
  origin. `E015` and `E017` also cover the new hooks and bounds.
- Template override, the `CONSENT_CONTEXT` hook and catalog domain
  `oauth_consent` (English, Russian) for hosts; the identity and decision
  blocks cannot be removed by a template.
- The token and revocation views are CSRF-exempt again (overriding
  `dispatch` dropped django-oauth-toolkit's exemption: a client POST with no
  Referer over https was refused 403).

### Fourth review fixes (same unreleased slice)

- `UserSession.authenticated_at` (migration `0031`, nullable, additive): when
  an interactive credential was last verified for the session's lineage. The
  consent step's fresh sign-in reads it instead of the row's creation time,
  which a session minted without a credential also had: a QR session share
  generated with a stolen first-party token and scanned anonymously, a QR
  login request confirmed by such a token, or a guest re-mint passed the
  requirement. Interactive paths write now; QR share, QR login request, login
  grant and the instant e-mail/phone change inherit their parent's value; a
  guest writes None. Refresh keeps it. Existing rows are None: those sessions
  are asked to sign in once before a first consent.
  `SessionService.create` / `create_for_pair` take a required
  `authenticated_at=` keyword (`INTERACTIVE_NOW`, `inherit(parent)`, None) —
  a caller outside this package must now pass it.
- Authorize: a `state` or `code_challenge` holding a NUL, a lone surrogate or
  an oversized value was a 500 on PostgreSQL (the transaction's JSON column,
  or the grant's `varchar(128)` after the transaction was consumed). Every
  stored value is now bounded before anything is written: `code_challenge`
  `[A-Za-z0-9._~-]{43,128}`, `state` 2048, `redirect_uri` and resources 2048,
  scopes 255; a violation is `invalid_request` at the validated redirect,
  without echoing an unacceptable `state`. The POST re-checks the stored
  values before consuming the transaction. CI's PostgreSQL job runs a fuzz
  over every authorize parameter.
- The answer to the consent POST is always the continue page (200, an
  immediate `<meta http-equiv="refresh">` and a link), Allow and Deny alike,
  and the consent CSP is `form-action 'self'` with no client origin. Chromium
  applies `form-action` to the whole redirect chain after a form POST, so a
  client callback that redirected on to another origin left the user on a
  blocked navigation with the code already delivered. A test or client that
  read `Location` from the POST answer reads the page's target instead.
- The package's views carry their stock counterparts' view attributes again
  (`login_not_required`, `csrf_exempt`), copied from every `dispatch` in the
  MRO: overriding `dispatch` had dropped them, and behind Django's
  `LoginRequiredMiddleware` the token endpoint redirected to the login page.
- The serving refusal runs first in every view of the package. Mounted
  directly with the gate off, authorize answered a bearer request with its
  403 page (logging the request's session out) and an `/api/` mount with the
  E019 error before refusing to serve; a view's own handling now lives in
  `serve`, and `dispatch` refuses before calling it.
- Pending consent pages: at the per-user cap (20) a new page used to drop
  the oldest page whatever its age, so a loop of authorize requests pushed
  out the page the user was reading. Now the oldest page makes room only if
  it is older than 30 s; otherwise the new request gets a localised "too
  many requests are waiting" page (429, `Retry-After`, catalog key
  `error.busy`).
- The sign-in mark (`stapel_login_after`) is bound to the authorize
  request's `client_id`, `redirect_uri` and `state`, carries a random nonce
  and lives 300 s (was 600 s, unbound): a mark lifted from one request no
  longer counts in another.
- A consent POST naming `action` more than once re-renders the page (400, no
  code); it used to act on the last value.
- The client's self-declared name loses symbols (`S*`: check marks, emoji,
  currency and math signs, `<` `>`) and every word holding a "verified" stem
  of a shipped catalog language. For a metadata-document client whose
  redirect host (not loopback) differs from its `client_id` host the identity
  block adds a neutral notice (`identity.redirect_elsewhere`).
- MODULE.md: the required-blocks check proves textual presence only; the
  `LOGIN_URL` re-auth contract for `stapel_login_after`;
  `CSRF_FAILURE_VIEW`; keep `XFrameOptionsMiddleware`.
- "Approved before" (the exemption from the fresh sign-in) counts only a
  credential the server would still honour: an unexpired access token or a
  refresh token the refresh grant would accept (unrevoked, still paired with
  its access token, inside the idle window). An unrevoked refresh row that
  idle expiry had already killed used to count. New
  `OAUTH_SERVER["CONSENT_APPROVED_BEFORE_EXEMPT"]` (True) switches the
  exemption off: every consent then asks for a fresh sign-in.

### Added — connections, lifetimes, the floor, token exchange (same unreleased slice)

- `Connection` (migration `0003`): one consent, created `pending` with its
  code (in the grant's transaction), `active` at the code exchange, `ended`
  once through `connections.end_connection(connection, reason, actor)`,
  which revokes its token family and access token, clears the approving
  address and user agent, emits `user.connection_ended` and blacklists every
  delegated token minted for it. Several per user and client; at most
  `CONNECTION_MAX_PER_USER` (20) live per user (a page names the cap). The
  approving first-party session, its sign-in time, address, user agent,
  language and exactly what the page showed are recorded. Denials record
  nothing.
- Lifetimes: idle (`REFRESH_TOKEN_IDLE_SECONDS`, from the last refresh or
  exchange) and absolute (`CONNECTION_ABSOLUTE_SECONDS`, 90 days from the
  consent); refresh and exchange end a connection past either; pending
  connections whose code expired end `not_redeemed`; ended rows are deleted
  after 30 days (on use, no cron).
- Choke points: the code exchange needs the pending connection; refresh,
  introspection (`active: false`, answer carries `connection_id`) and the
  exchange need it alive; code replay, refresh reuse and RFC 7009 revocation
  end only that connection. Lock order: the connection row, then the family.
- Session side (`sessions.services.register_account_listener`): sign out
  everywhere and every other `revoke_all` caller (password change and reset
  included), refresh reuse on the approving session, deactivation and
  erasure end connections; a single sign-out does not.
- The principal floor now also refuses staff, superusers and guest
  (`is_anonymous`) accounts, at consent, code, refresh, introspection and
  exchange; at refresh and exchange such a connection ends. A host
  `PRINCIPAL_POLICY` refusal suspends (nothing revoked). Replaces the
  accepted behaviour "deactivation suspends".
- The fresh-sign-in exemption ("approved before") is now a live connection
  to that client; `validators.honoured_refresh_tokens` is removed.
- `POST token_exchange/` (RFC 8693): a confidential client listed in
  `RESOURCE_SERVERS` trades a connector access token bound to its resource
  for a stapel-core delegated token (`DELEGATION_SCOPES` mapping, at most
  `DELEGATION_LIFETIME_SECONDS` and never past the absolute end; `sid` = the
  connection). 404 while `DELEGATION_SCOPES` is empty; not advertised.
- A code exchange whose tokens a concurrent replay revoked before the
  response was built answers `invalid_grant` instead of a 500.
- The consent answer re-reads its approving first-party session under the
  user's row lock and is refused when it is missing, revoked or expired;
  the session-side triggers take the same lock before listing, so an answer
  racing sign out everywhere never leaves a live connection.
- A metadata-document client that is no longer admitted (host off the
  allowlist, CIMD off) introspects inactive and cannot exchange; a
  `PRINCIPAL_POLICY` that raises refuses. Neither revokes anything.
- Setting `CONNECTIONS_URL` (check `E030`): the page at the cap links to the
  host's connections page, or tells the user to sign out everywhere.
- Introspection `exp` is never past the connection's absolute end; client
  secrets and presented tokens are marked sensitive for error reports.
- Events `user.connection_created` / `user.connection_ended`
  (`schemas/emits/`).
- Settings `CONNECTION_ABSOLUTE_SECONDS`, `CONNECTION_MAX_PER_USER`,
  `DELEGATION_SCOPES`, `DELEGATION_LIFETIME_SECONDS` (bounds in `E017`);
  checks `E026` (delegation mapping), `E027` (idle longer than absolute),
  `E028` (this service accepts delegated tokens), `E029` (`DEFAULT_SCOPES`
  None while a scope is not read-only), `E030` (`CONNECTIONS_URL`). A host with the old defaults
  (`SCOPES` with no `READ_ONLY_SCOPES` and no `DEFAULT_SCOPES`) now fails
  `E029` and must list one of them.

### Added — connected applications: the user's list and disconnect (same unreleased slice)

- `GET <auth api>/v1/connections/` (`?include=ended`) and `DELETE
  <auth api>/v1/connections/<id>/`, block `oauth_server_connections` of
  `AUTH_OAUTH_SERVER` (`get_oauth_connections_urls()`, part of
  `stapel_auth.urls`): off, not mounted and not in the schema. Disconnect goes
  through `end_connection` only (`user_revoked`, the user as actor), is
  idempotent (204 again) and answers 404 for any id the caller does not hold.
  Every answer is `Cache-Control: no-store`; without the server's apps the
  block is not mounted.
- Only a first-party session may call: a delegated token or an access token
  this server issued gets 403 `error.403.first_party_session_required`.
- Schema components `ConnectedApplication`, `ConnectedApplicationList`,
  `ConnectionScope`, `ConnectionResource`. The contract is emitted with
  `AUTH_OAUTH_SERVER` on; `python -m stapel_auth._codegen --off <AXIS>`
  emits a deployment without an axis (the test asserts the difference is
  exactly the two paths and four components).

### Added — ending a connection never depends on the revocation store (same unreleased slice)

- `end_connection` always commits the end (connection ended, token family
  and access token revoked). A delegated `jti` the revocation store refuses
  is recorded (`PendingRevocation`, migration `0004`), logged once per end
  as an ERROR with counts and retried by the sweeps and the user's own
  traffic until written or expired (at most 300 s). A minted token can
  outlive the end by its remaining lifetime, and only while the store is
  down. Sign out everywhere, password change and reset and the disconnect
  never fail because of the store. The list item carries
  `revocation_pending`.

### Added — the new-connection notification (same unreleased slice)

- `OAUTH_SERVER["CONNECTION_NOTIFICATION_TYPE"]` (None): when set, a
  connection that becomes active requests one notification through
  `stapel_core.notifications.request_notification` after the commit
  (idempotency key the connection id, the consent's language, the
  application's name and host, scopes with descriptions, read-only flag,
  time, approving address, `manage_url`; no token material). At most 10 per
  user per 24 hours, the rest counted, logged and marked on the connection
  (`notice_suppressed_at`). At most one per connection; a refused or failed
  request is asked again by the sweep within 24 hours; none for a connection
  no longer active. A failing request never fails the token response.
- `client_name` loses URL scheme markers and template syntax, the dots of
  host-looking words and of dotted-quad IPv4 addresses become U+00B7
  (stable under NFKC), and runs of backslashes collapse to one, in every
  place it is shown. A dot is "." or an ideographic full stop (U+3002,
  U+FF61), combining marks on it dropped; a quad's parts may be decimal,
  octal ("0177") or hex ("0x7f"). A four-part version number such as
  "1.2.3.4" reads as an address and shows as "1·2·3·4".
- `stapel_auth.E031`: the type is not a type name, or is set without
  `CONNECTIONS_URL`.

### Added — the activity log of connected applications (same unreleased slice)

- `GET <auth api>/v1/connections/activity/` (`oauth_connection_activity`,
  mounted before the detail route, in the same gated block): what the user's
  connected applications read with delegated access, newest first, one row
  per minute, service, route name, object id, workspace id and outcome
  (`ok` below 400, `refused` for 401/403, `error`), with a count and first
  and last times. Anchor pages (50, at most 200; a constant query count);
  `connection=` narrows to one connection the user holds, any other id is
  404 exactly like an unknown one. Same callers as the list (the user's own
  first-party session; no connected application, service key or admin),
  the same 404 while the axis is off, `Cache-Control: no-store`, no write.
- Fed by stapel-core's `delegation.access` records
  (`DelegationAccessMiddleware`) from the topic `OAUTH_SERVER["ACTIVITY_TOPIC"]`
  (None: nothing consumed, nothing written): subscribed in-process from
  `ready()` only with the axis on, the app installed and a topic; on a
  broker, `manage.py consume_oauth_activity`. A record counts only when its
  connection exists, belongs to the record's user and client, its `jti` was
  minted for that connection and its service is bound
  (`ACTIVITY_SERVICES`, service to resources) to the resource the token was
  minted for; anything else is dropped and counted
  (`stapel_auth_oauth_activity_total{outcome}`). Idempotent on `event_id`
  for one day (records older are not accepted). An `ok` read later than
  the end plus the delegated lifetime is not stored: ERROR log and
  `outcome="after_end"`, an alarm. Stored: identifiers only, never query
  text, titles, addresses, user agents, methods, tokens or token ids.
- At most `ACTIVITY_MAX_ROWS_PER_CONNECTION` (2000; 100..100000) rows per
  connection, the oldest trimmed on insert. `E032` refuses an unservable
  topic or binding.
- Migration `0005` (additive: `ConnectionActivity`, `ConsumedAccessRecord`).

### Changed — one retention period, one owner (same unreleased slice)

- `RETENTION_DAYS` (30; 7..365) replaces the fixed 30 days ended
  connections were kept, and is also how long an activity row is kept.
  `connections.purge_retained` (run by the existing sweep) is the only
  age-based deletion: ended connections past the period with their mints
  and activity, activity rows opened before it, consumed record ids past
  the accept window. It never ends a connection.
- Erasure and the user's deletion delete the user's activity under the
  connection locks before the cascade.

### Fixed — a second redemption of one code is a replay whatever refuses it

- Two exchanges of one code at once could end `[200, 400]` with the
  connection still active: the second passed the grant check, the first
  committed, and the second was then refused by the pending-connection
  check (or PKCE, or the redirect check) instead of reaching the replay
  rule. The token endpoint now ends the redemption on any `invalid_grant`
  for a code already redeemed (`token_replay`); `invalid_client` does not.
- The grant lookups after the code check (`get_code_challenge`,
  `get_code_challenge_method`, `confirm_redirect_uri`) answer
  `invalid_grant` instead of a 500 when a concurrent exchange deleted the
  grant.

### Changed — `CONNECTIONS_URL` must be on the issuer's origin

- `E030` now also refuses an absolute URL whose scheme, host or port is not
  the `ISSUER`'s, or that carries any userinfo, empty included (the rule of
  `LOGIN_URL`, `E025`); a malformed URL is reported, not raised.

### Seventh review fixes (same unreleased slice)

- A spent authorization code ends its connection only when the application
  that redeemed it presents it again (a confidential application
  authenticated): the redemption record stores the application
  (`RedeemedAuthorizationCode.application_pk`, migration `0006`). Another
  client holding a leaked code is refused and ends nothing. Such a
  presentation ends the connection on any 400 but `invalid_client`
  (`invalid_request` from the redirect or PKCE check included), judged once
  in the token view from what the validator authenticated and read; the
  validator no longer ends anything on its own.
- Activity log: a record is accepted only while its token lived
  (`issued_at - 30 s <= occurred_at <= expires_at + 30 s`, else
  `after_token`) and is stored at `min(occurred_at, now)`; a connection opens
  at most `OAUTH_SERVER["ACTIVITY_MAX_NEW_ROWS_PER_MINUTE"]` (20; 1..1000)
  distinct rows a minute, the rest of that minute counted in one `overflow`
  row; the row cap trims by insertion order, never by a publisher's time,
  and the connection keeps how many rows went and the latest time they
  recorded (migration `0007`), which `GET connections/activity/` returns as
  `trimmed`. The API lists nothing past `RETENTION_DAYS`, a `trimmed`
  entry whose latest time is past it included.
- Activity log: no record raises (a `jti` outside `[A-Za-z0-9_-]{1,64}`, a
  lone surrogate in any text, a time that does not convert to UTC, any
  non-database error and a `DataError` are `malformed`); the after-end
  ERROR line is logged at most once per connection per 10 minutes (the
  counter counts each record); the in-process subscriber never waits for a
  connection lock (`busy`); the consumer forgets consumed ids and rows past
  the retention itself, in batches, without consent-page traffic.
- Ending a connection no longer calls the revocation store inside its
  transaction: every unexpired delegated `jti` is recorded as pending with
  the end, and written after the commit (`connections.flush_pending`); the
  first store exception stops a flush or a retry, so a store that is down
  costs one call, not one per `jti`, and never holds the user's or the
  connection's lock. The connection list retries a user's pending ids at
  most once per 30 s.
- Revocation store writes stop at the first id the store does not take,
  whether it answered False (stapel-core's `TokenBlacklist` turns cache
  errors into False) or raised, and after 1 s of wall-clock time per call
  (`connections.STORE_BUDGET`); the rest stays pending. The token exchange
  and the consent page's sweep retry pending ids at most once per 30 s
  (one shared mark), like the connection list does per user. Only True or
  False from `cache.add` is an answer for these marks and for the activity
  log's busy WARNING and after-end ERROR: a cache that raises or answers
  None (an error-swallowing client) falls back to a mark in the process
  with the same interval (`connections.claim_mark`). A retry writes latest
  expiry first, batch after batch until none is left, a write fails or its
  1 s budget has passed; a marked retry that wrote everything drops its
  mark. `manage.py oauth_server_sweep` writes until nothing is pending or
  the store refuses (at most 2 minutes), and is the only retry of an erased
  user's entries where no exchange or consent page runs: schedule it.
- The new-connection notification retry takes the connections attempted
  longest ago first (`notice_attempted_at`, migration `0008`): requests that
  keep failing no longer hold all ten slots of every sweep. The attempt is
  stamped before anything that can raise (the suppression counter's cache
  included).
- Activity log: the in-process subscriber no longer drops an application's
  own parallel reads as `busy`. Records of one connection queue in the
  process, waiting while the queue moves (dropped after 1 s without a
  finished turn, or 5 s in all); on PostgreSQL the connection lock is waited for at
  most 250 ms (`lock_timeout`, replacing `NOWAIT`), the subscriber's own
  transaction commits with `synchronous_commit = off`, and the mint is read
  before the lock. `busy` drops log one WARNING per connection per 10
  minutes. The subscriber never writes inside a transaction of its caller:
  there the record is consumed after the caller commits
  (`transaction.on_commit`; a rollback loses it), so a host's transaction
  no longer keeps the connection row locked, drops parallel reads as
  `busy` or delays the user's disconnect; with autocommit off and no
  atomic block the record is dropped (`manual_transaction`, unsupported)
  and no session setting leaks into the host's transaction. A connection's
  in-process queue exists only while a record of it holds or waits for a
  turn, and only for a record whose token was minted for that connection.
  A record on the thread that holds its connection's turn is dropped at
  once (`reentrant`) instead of waiting 1 s for itself; the busy WARNING
  says whether the row lock or the in-process queue was the cause. After a
  stall (no turn finished for 1 s) the records of that connection skip the
  queue wait for 5 s (`IN_PROCESS_QUEUE_STALL_SKIP`): dropped at once while
  the turn is held, so a stuck holder no longer costs every later request
  of that connection a second. MODULE.md states the subscriber's response
  latency and its worst case.
- The sweep a consent page runs is small (at most 5 connections ended, 25
  rows of each kind deleted); `manage.py oauth_server_sweep` drains a
  backlog step after step until nothing is due.

### Added — the authorization server meets 0.55.1 and 0.55.2 (same unreleased slice)

- `GET capabilities/` reports the server as `oauth_server.connections`:
  true while `AUTH_OAUTH_SERVER` is on and the server's apps are installed,
  which is when this library's URL factory (`get_oauth_connections_urls()`)
  mounts `connections/`; it does not probe the host's URLconf. It reads the gate tuple
  `urls_v1.OAUTH_SERVER_FLAGS`, the one both server blocks are gated by.
  Off, the key is `false`; nothing else of the answer moves.
- `stapel_auth.W017` (a Warning): `AUTH_OAUTH_SERVER` on with no door that
  can issue a first, non-guest, first-party session on its own
  (`urls_v1.FIRST_SESSION_FLAGS`: e-mail, phone, password, social login,
  SSO, magic link; anonymous, QR, passkey, legacy token and login grant do
  not count, `NOT_A_FIRST_SESSION_FLAGS`). The authorize view sends a
  signed-out user to `LOGIN_URL`; the host may serve its own sign-in there,
  so it does not stop `migrate`. A system check only: mounting does not
  refuse it.
- `llms.txt` budget raised to 10200 tokens: the server's axis, surface and
  error codes took it ~145 past 10000.

## [0.55.2] — 2026-12-09

Patch. No migration. Requires stapel-core 0.101.0.

### Fixed — `me/`, `logout/` and `verify/` follow any sign-in door

0.55.0 and 0.55.1 mounted them only while e-mail or phone sign-in (login or
registration) was on. A deployment whose only door was a password, OAuth, SSO,
a passkey, a magic link, QR, a guest session, a login grant or the legacy
`/token/` issued sessions and then answered `GET me/` and `POST logout/` with
404: account panels could not read the account, and sign-out could not end the
session on the server.

The block (renamed `account` in `GATE_REGISTRY`, was `otp`) is now gated by
`urls_v1.ANY_SIGN_IN_FLAGS`, the union of every door's flag tuple: mounted while
any door is on, and not mounted with none. No new axis, so no new
`GET capabilities/` key: any sign-in method in that answer implies `me/` and
`logout/`. `verify/` validates any access token this module issued and moves
with them. The e-mail and phone change routes stay with their channels.

With e-mail or phone sign-in on, the URL map, `docs/schema.json` and
`docs/schema.v2.json` are what 0.55.1 served. With both off and any other door
on, a deployment gains `me/`, `logout/`, `verify/` (and their schema
operations); nothing is removed.

`tests/test_account_plumbing.py` finds every view that mints a session in the
source and fails when its block is gated by a flag outside
`ANY_SIGN_IN_FLAGS`, and walks each door alone from sign-in to sign-out.
MODULE.md documents the known dead end left in place: with `AUTH_TOTP` and
`AUTH_PASSKEY_LOGIN` both off, an account flagged for MFA enrolment cannot sign
in.

`docs/capabilities.json` lists the three operations under every door axis,
each with the other doors as co-gates. `llms.txt` budget raised to 10000
tokens for those derived lines.

## [0.55.1] — 2026-12-09

Patch. No migration. Requires stapel-core 0.101.0.

### Fixed — password management survives password login being off

0.55.0 mounted all eleven password routes under one gate, `AUTH_PASSWORD_LOGIN`
or `AUTH_PASSWORD_REGISTRATION`. A deployment that signs users in by OTP or
OAuth and keeps password login closed lost `password/methods/`,
`password/change/` and `password/change/otp/*` (404, absent from the schema):
an account that had a password could no longer change it. 0.54.1 mounted them
whatever the flags.

`password/forced-change/` went with them. Every sign-in door answers an
account flagged `password_change_required` with a challenge whose only
resolver is that route, so on 0.55.0 a flagged user arriving by OTP or magic
link with password login off hit a 404 — the dead end the first-login gate
exists to prevent. It is now always on (it refuses without a valid challenge
token).

The password routes are four blocks (`password`, `password.manage`,
`password.reset`, `password.forced_change`; table in MODULE.md). With password
login or registration on, the URL map is what 0.55.0 served, and
`docs/schema.json` differs only by the new fields of the
`GET capabilities/` answer (below). With both off, a deployment now serves `password/methods/`,
`password/change/`, `password/change/otp/{request,verify}/` and
`password/forced-change/`. Every one of the manage routes needs a session.

`password/reset/*` keeps its 0.55.0 behaviour exactly: it is part of password
authentication, mounted only while password sign-in or password registration
is on, with no flag of its own. Reset verify issues a session to whoever
proves the e-mail or phone, so it is never mounted without a password door.
The block is sensitive: forcing it open with `get_password_urls(enabled=True)`
while both are off is the boot error `stapel_core.surface.E001`.

### Added — `AUTH_PASSWORD_MANAGEMENT`

Default `True`: the four manage routes. Off: they are not mounted.

### Added — `GET capabilities/` reflects every configuration axis

The frontend reads its configuration from one place. Each of the 37 axes now
has exactly one key, and every new field is required (additive: these are the
only schema changes in this release):

- `password: {management: bool, reset: bool}` — the account's own password
  routes (`AUTH_PASSWORD_MANAGEMENT`) and the forgot-password routes, on
  exactly while password sign-in or password registration is on.
- `registration.password_deanonymizes: bool`, `registration.closed_behavior:
  "silent" | "request" | "verify"`, `registration.attribution: bool`.
- `login.grant: bool`, `login.grant_existing_accounts: "login" | "refuse" |
  "step_up"`, `login.legacy_token: bool` (mounted and password login on: the
  route refuses otherwise).
- `step_up: {oauth: bool, password: bool, otp: bool}` — `OAUTH_STEP_UP`,
  `PASSWORD_LOGIN_STEP_UP`, `OTP_LOGIN_STEP_UP`.
- `admin: {api: bool, service_api_keys: bool}` — `AUTH_ADMIN_API`,
  `AUTH_SERVICE_API_KEYS`.
- `openid: {discovery: bool, introspection: bool}` — `AUTH_OPENID_DISCOVERY`,
  `AUTH_TOKEN_INTROSPECTION`.

The placement axes were already reported as `methods[].placement`. Every key
that reports a mounted block is read through the flag tuple that gates the
block. The answer stays public and unauthenticated; for a route it says only
what an anonymous caller learns anyway from a 404 against a 401.

`tests/test_capabilities_axes.py` walks every axis and fails when one has no
key, two axes share a key, or a key does not follow its axis.

`llms.txt` budget raised to 8800 tokens: the new axis and block, and six
capabilities fields with their intents.

## [0.55.0] — 2026-12-07

Minor, **breaking defaults**. No migration. Requires stapel-core 0.101.0
(`stapel_core.django.surface`).

### Changed — a door the configuration did not open is not mounted

`include("stapel_auth.urls")` used to mount every route and leave the answer to
the view: `POST /anonymous/` on a deployment with guests off was a 403 that
confirmed the route, appeared in Swagger, and was one permission mistake from
being a way in. The `AUTH_*` flags now decide what exists — a closed block is a
404 and absent from the OpenAPI schema. A host that assembles its own URLconf
can still pass `enabled=True/False` to a factory.

The gating is core's `gated_urls` (one registry for every library); the block
list is `GATE_REGISTRY` as before. `otp` is split into `otp_email`,
`otp_phone` and the shared `me/logout/verify` block, `admin_api` into
`service_keys` and `admin_api`, `openid` into `openid` and `introspect`;
`capabilities/` is its own always-on block (the frontend reads it before it
can show any sign-in form).

### Changed — defaults are closed

| Axis | Was | Now |
|---|---|---|
| `AUTH_ANONYMOUS` | `True` | **`False`** |
| `AUTH_PHONE_LOGIN`, `AUTH_PHONE_REGISTRATION` | `True` | **`False`** |
| `AUTH_OAUTH_LOGIN`, `AUTH_OAUTH_REGISTRATION` | `True` | **`False`** |
| `AUTH_SSO_LOGIN`, `AUTH_SSO_REGISTRATION` | `True` | **`False`** |
| `AUTH_QR_LOGIN`, `AUTH_PASSKEY_LOGIN`, `AUTH_MAGIC_LINK_LOGIN` | `True` | **`False`** |
| `AUTH_EMAIL_LOGIN`, `AUTH_EMAIL_REGISTRATION`, `AUTH_TOTP` | `True` | `True` (unchanged) |

**To keep a door you had, say so in `STAPEL_AUTH`** (these keys are not
env-readable): e.g. `{"AUTH_ANONYMOUS": True, "AUTH_PHONE_LOGIN": True}`. A
posture from `stapel_core.django.presets` (`space(...)`, `private_space(...)`,
`public_space(...)`) writes every one of these explicitly.

### Added — four surface axes, all off by default

- `AUTH_SERVICE_API_KEYS` — the `service-keys` CRUD.
- `AUTH_ADMIN_API` — `admin-users/`, `admin/audit/`, `staff-roles/`.
- `AUTH_TOKEN_INTROSPECTION` — `POST oauth2/introspect/`.
- `AUTH_OPENID_DISCOVERY` — `.well-known/jwks.json` and `openid-configuration`.

The auth service of a split deployment turns the last three on (its neighbours
verify through them) and usually the first; a monolith needs none of them.

`docs/schema.json` still describes the whole surface (the contract is emitted
with every axis on); what a deployment serves is what it configured.

### Changed — contract artifacts follow stapel-core 0.100

Core's new `error.403.delegation_scope` is in `docs/errors.json`, and the
username `pattern` in `docs/schema*.json` now refuses the reserved
`shadow_<32 hex>` form. No behaviour change here.

## [0.54.1] — 2026-11-20

Patch. No migration. Requires stapel-core 0.99.5.

### Fixed — the schema names the credential each open-at-DRF operation checks

Found by the caller-state wire gate (`AuthStateReplay`, adopted here in
`tests/test_contract_wire.py`): three operations answered differently from
what `security` declared.

- `GET token/refresh/` was declared open (`{}`, plus the access-token
  schemes) and answers 401 without the refresh cookie. It now declares
  `JWTRefreshCookieAuth` (apiKey, cookie, the deployment's
  `JWT_REFRESH_COOKIE_NAME`) and nothing else; an access token never
  refreshed anything. `POST token/refresh/` declares the same cookie and keeps
  `{}`, because the refresh token may travel in the body instead.
- `POST oauth2/introspect/` was declared open and answers 401 without a
  service key. It now declares `ServiceAPIKeyAuth` (apiKey, header
  `X-API-KEY`, what `IsServiceAPIKey` reads).
- `GET user/account/close/status` (stapel-gdpr, mounted here) serves a
  caller with no session that presents the `X-Closure-Token` from the
  closure's 202 — by design; with neither credential it is 401. The schema
  now lists `ClosureTokenAuth` next to the session (stapel-gdpr 0.9.4).

## [0.54.0] — 2026-11-20

Minor. Migration `0030` (nullable column + partial index on `user_sessions`).
Requires stapel-core 0.99.4.

### Added — tokens carry their session (`sid`)

- Every pair minted for a session carries the session's id as the `sid` claim,
  in the access and the refresh token: all sign-in methods and guests (the
  `_issue_session_tokens` choke point), the QR login-request pair and the
  pair re-minted after a guest promotion. The id is generated before the mint
  (`sessions.services.new_session_id`); `create_tokens_for_user(user,
  session_id=...)` and `SessionService.create(..., session_id=...)` take it.
- Refresh keeps it: rotation stamps the row's id into the new pair, so a pair
  issued before this release gains the claim on its first rotation; the grace
  answer and core's mint-from-refresh copy it from the refresh token.
  Tokens without the claim keep working everywhere.
- Other services read the caller's session with stapel-core's
  `stapel_core.django.jwt.claims.request_session_id(request)` — verified, no
  stapel-auth import, works with mirrored users. `current_session(request)`
  reads the claim first (only among the caller's own sessions) and falls back
  to the access-token ledger.
- `tests/test_session_claim.py` holds a roster: a `create_tokens_for_user`
  call without `session_id=` fails the build unless listed with its reason.

### Added — `user.session_expired`

- A session that reaches `expires_at` unrevoked used to end silently; state
  bound to it elsewhere (a push device row) lived on. The sweep
  `SessionService.announce_expired(limit=500)` — task
  `stapel_auth.tasks.sweep_expired_sessions`, in `BEAT_SCHEDULE` every 10
  minutes — emits `user.session_expired {user_id, session_id, expired_at}`
  once per session: oldest expiry first, bounded per run, claimed by a
  conditional update of the new `UserSession.expiry_announced_at` in the same
  transaction as the outbox row. Revoked sessions are not announced again.
- A sibling of `user.session_revoked`, not the same event with a reason:
  revocation is a security signal expiry is not, and consumers' copies of the
  revoked schema are `additionalProperties: false`. Subscribe to both.

### Contract

- Regenerated against core 0.99.4: profile 2 binds `error.404.not_found` on
  the detail operations that reach the generic lookup (core 0.99.3), and
  `docs/errors.json` lists core's `error.400.too_many_ids` (core 0.99.2).

## [0.53.1] — 2026-11-20

Patch. No migration. Requires stapel-core 0.99.0.

### Fixed — no core key is reworded here any more

- `error.404.not_found` was re-registered with "Not found." and
  `error.429.rate_limit` with a three-param template, both owned by core
  without claiming them, so core's ru/es (translated from core's en) lagged
  the en this module served — the ru 429 named only the minutes. Core 0.99.0
  owns the three-param 429 wording and its translations, and its pairing gate
  now fails an emission that rewords a key its owner translates. Both
  re-registrations are gone; the 404 keeps its `retry` hint without a copy of
  the text.
- `error.422.blocked` and `error.423.account_locked` declare their params'
  types (`retry_after` / `retry_after_minutes` integer, `retry_after_display`
  string): `docs/errors.json` carries `param_types`, which a generated client
  types the wait by. `RETRY_PARAMS` is core's `RETRY_PARAM_TYPES`.
- Contract examples: stapel-gdpr's `DataOwnerHealthDTO` example validates now
  that core keeps falsy examples; its exception entry is removed.
  `docs/schema.json` / `schema.v2.json` change in examples only.

## [0.53.0] — 2026-11-19

Minor (pre-1.0: read the Changed list). No migration. Requires stapel-core
0.98.0. Found by a native client's end-to-end suite running bearer-only
against a scaffolded backend.

### Fixed — "the caller's own session" for bearer and cookie clients

- `GET /sessions/` never marked the caller `is_current`, and `DELETE
  /sessions/` ("sign out my other devices") revoked the caller's own session
  too. Both read a `refresh_jti` claim no access token carries, and only from
  the `Authorization` header — so cookie clients were affected as well.
  `sessions.services.current_session(request)` is now the one place this is
  decided: the access token's jti through the access-token ledger
  (`SessionAccessToken`, which every mint path records), else the refresh
  cookie's jti. Both tokens are signature-verified (the previous helper
  decoded them unverified) and looked up under `request.user`. The password
  change's "keep this session" reads the same function.
- `POST /logout/` with no refresh token (body or cookie) now revokes the
  session the access token belongs to, so its refresh token stops working;
  before, only the access token was blacklisted.

### Fixed — contract

- 16 of 72 examples did not validate against their own schema
  (`AuthResponse` with only `status`, a `user` with only `id`/`email`,
  `"True"` for a boolean, falsy examples dropped by core's docstring reader).
  Completed from one `sessions.dto.USER_EXAMPLE` / `TOKENS_EXAMPLE`; falsy
  examples pinned as field metadata. `docs/schema.json` (profile 1) changes
  in examples and field `example`s only, plus two capability descriptions.
  Gate: `tests/test_contract_examples.py` validates every example in both
  files (one foreign exception, stapel-gdpr's `DataOwnerHealthDTO`, listed
  with its owner and asserted current).
- `error.429.rate_limit`, `error.422.blocked`, `error.423.account_locked`
  carry `retry_after` (seconds), `retry_after_display` (`M:SS`) and
  `retry_after_minutes` (rounded up, never 0) — `errors.json` listed only the
  minutes. The templates now name all three (the 429 key is re-registered
  without taking it from core). `error.429.rate_limit` was already bound on
  the OTP request operations in `schema.v2.json`; `tests/test_rate_limit_contract.py`
  holds the wire answer to the binding and the params.
- `me` and `logout` declared `permission_classes=[IsAuthenticated]` on the
  `@action`, which `as_view({...})` never applies. Removed; behaviour
  unchanged (the `me` handler answers 401 itself; logout must work with an
  expired access token). `tests/test_action_declarations.py` fails on any
  action-level permission its mount does not run.

### Fixed — a sign-in no longer depends on celery

`stapel_auth.tasks` imported celery unconditionally and celery was not a
declared dependency: a project without it answered every sign-in with 500,
and with it, a broker that refused the message did the same. Celery is now
the optional `celery` extra (in `all`): without it the task functions are
plain callables and the login alert is evaluated in the request; with it, a
failed enqueue falls back to that. Any error in the alert is logged, never
raised. New check `stapel_auth.W014` when celery is absent.

### Changed

- SSO closes when both `AUTH_SSO_LOGIN` and `AUTH_SSO_REGISTRATION` are off
  (403 on `/sso/<slug>/login/`, `?error=sso_disabled` on ACS/OIDC callback,
  no org on lookup), like email/phone/OAuth. It had no per-request check, and
  `stapel_auth.urls` mounts every factory.
- New check `stapel_auth.W015`: a channel with its login axis off and its
  registration axis on stays open (that is the library's rule), while
  capabilities report `login.<m>=false`, `registration.<m>=true` — the
  `--auth-model public` scaffold pair for SSO. `registration.anonymous=true`
  is correct (guests are minted while `AUTH_ANONYMOUS` is on); its
  description now says so.
- W005/W006 read `stapel_core.security.trusted_proxy_header()` and name
  `STAPEL_SECURITY['TRUSTED_PROXY_HEADER']` (the legacy `STAPEL_NETINTEL` key
  still counts); `client_ip` imported from `stapel_core.security`. Floor
  `stapel-core>=0.98.0`.
- English texts of `error.422.blocked`, `error.423.account_locked`,
  `error.429.rate_limit` changed (new params named); translations unchanged.

## [0.52.0] — 2026-11-19

Minor, additive. No migration. Requires stapel-core 0.97.0; contract emission
(`make contract`, `tests/test_contract.py`) requires stapel-tools 0.81.1 (0.81.0 was never published).

### Added — `docs/schema.v2.json`, the contract in profile 2

The same 122 operations as `docs/schema.json`, emitted in stapel-tools'
contract profile 2 for native client generators. `docs/schema.json` stays
profile 1: it is what stapel-react's generators read and what the
monolith-identity gate compares.

- `JWTBearerAuth` declared next to the cookie on every secured operation.
- Public operations by the running permission gate: the OTP, password,
  OAuth and anonymous sign-in operations and `token/refresh/` now carry the
  anonymous alternative (43 operations, was 33). `GET /me/` does not — its
  handler answers `error.401.unauthorized` itself.
- `LoginResponse`, `PasswordOtpChangeResponse` and `TOTPDisableRequest`
  discriminators keyed by wire values (`LOGGED_IN`, `TOTP_REQUIRED`, …,
  `password_changed`, `totp`/`backup`/`otp`).
- `x-stapel-errors` on 115 of 122 operations (594 code bindings), derived
  from the views' code; `x-stapel-flows` (12), `x-stapel-verification` (1),
  `x-stapel-captcha` (7), `x-stapel-pagination` (2).

### Fixed — nine success responses had no body schema

In both files: `POST /totp/challenge/verify/` → `LoginResponse` (it mints a
session, or answers the first-login challenge), `POST
/passkey/authenticate/complete/` → `AuthResponse`, `POST /password/change/`
→ `PasswordChangedResponse`, `POST /totp/disable/` and both `DELETE
/sessions…` → `SimpleStatusResponse`, `POST /totp/disable-otp/request/` →
`OtpSentResponse` (what it returns), SAML metadata → `application/xml`
string, `GET /site/` → `SiteBootstrap` (stapel-core 0.97.0).
`PasswordOtpChangeResponse`'s plain variant is now `PasswordChangedResponse`
(`status: "password_changed"`, the one value it carries) instead of the
generic `SimpleStatusResponse`; the wire body is unchanged.
`tests/test_contract_wire.py` drives all nine against their declared schema.

### Tests

- `test_otp_login_step_up.py` uses a 160-bit TOTP secret: pyotp 2.12
  refuses secrets under 112 bits, which turned the old 80-bit fixture red.

## [0.51.0] — 2026-11-13

Minor. Migration `0029` (new table). Requires stapel-core 0.96.0
(`register_access_observer`); on an older core the app does not boot.

### Fixed — a per-device revoke kills every access token of the session at once

A session remembered one access jti, written by some mint paths only. Tokens
minted by stapel-core's mint-from-refresh (the JWT middleware's expired-token
and proactive refresh, the channels re-auth), tokens superseded by a later
rotation, and the pair minted after a guest promotion were unknown to the
session, so revoking it left them valid until they expired; reuse detection
and `revoke_by_jti` blacklisted no access token at all.

- `SessionAccessToken` (migration `0029`) records every access token minted
  for a session; `SessionService.record_access` is the one writer, reached
  from `create`, `rotate`, the grace answer, the new `create_for_pair`, and
  `record_minted_access`, registered with stapel-core's
  `register_access_observer` (floor `stapel-core>=0.96.0`).
- `revoke_session_tokens` blacklists the refresh jti and every unexpired
  recorded access token; `revoke_session`, `revoke_by_jti`, `revoke_all`, the
  per-device `DELETE /sessions/<id>/` and reuse detection all go through it.
  A token recorded on an already-revoked session is blacklisted on the spot.
- The guest-promotion re-mint in `POST /password/change/otp/verify/` now gets a
  session row like any login.
- `tests/test_access_token_recording.py`: each path's token is recorded and
  dead after revoke; an AST roster fails on a new mint call site.

### Added — `fictional_phone(rng=None)`

`stapel_auth.fictional_phone` (module `stapel_auth.fictional`) returns a valid
E.164 number from the reserved fictional range (NANP 555-0100..0199) without
importing pytest or Django, for runtime seeders; `rng=random.Random(seed)`
makes it reproducible. `stapel_auth.testing.unique_phone` draws from the same
pool.

### Added — `signup_context`, an opaque object carried into `user.signed_up`

Every sign-up door (email/phone OTP verify, OAuth login and the redirect flow,
password register, the guest promotion in `password/change/otp/verify/`)
accepts an optional `signup_context` object and copies it verbatim into the
`user.signed_up` fact (new optional field), so another module — a referral
code — needs no second client call after the sign-up. Auth never interprets
it. Bounded as untrusted input (16 scalar keys, 2048 bytes); a malformed body
field refuses with the new `error.400.signup_context_invalid` (en/ru/es),
a malformed redirect query parameter is dropped with a warning.
`notify_user_signed_up` takes `signup_context=`.

## [0.50.1] — 2026-10-23

0.50.0 was tagged and never published: its CI stopped at the schema lint.
This release carries 0.50.0 unchanged plus the fix below.

### Fixed — the password-OTP `method` enum in the contract

`PasswordOtpRequestSerializer` / `PasswordOtpVerifySerializer` passed the
`PasswordMethodType` members as choices, so `docs/schema.json` advertised
`"PasswordMethodType.EMAIL" | "PasswordMethodType.PHONE"` instead of the wire
values `"email" | "phone"`, under drf-spectacular's collision name
`Method204Enum` (stapel-schema-lint SCH004). The choices are the values now,
and the component is pinned as `PasswordOtpMethodEnum`
(`_codegen_settings.enum_name_overrides`). The endpoints accepted `"email"`
and `"phone"` before and after; the react pair's generated type changes at
its next regen.

## [0.50.0] — 2026-10-23

### Added — `stapel_auth.testing`, the test contract a consuming project registers

A pytest plugin with `unique_phone()` (a fresh valid E.164 number per call,
self-checked through `normalize_phone`), `unique_email()`, the fixture
`signed_in_client(phone=None)` (the real `phone_request` → `phone_verify`
flow with the SMS mock on for the test; returns an `APIClient` carrying the
session cookies) and the opt-in fixture `otp_limiter_off`
(`OTP_RATE_LIMIT_PER_HOUR=0`, `OTP_RESEND_COOLDOWN=0`, cache cleared; never
autouse, the limiter stays on by default). A project registers it with
`pytest_plugins = ["stapel_auth.testing"]` in its root `conftest.py`; there is
no `pytest11` entry point.

## [0.49.0] — 2026-10-22

Minor (pre-1.0: a minor is breaking): password registration no longer marks
the typed email/phone verified.

### Security — account pre-hijacking through password registration

`POST /password/register/` stored a caller-supplied email/phone as verified.
An attacker registered a victim's address with their own password; the
victim's later email sign-in landed in that row, where the attacker was
signed in. The anchors are now stored unverified, and the first proof of an
unproven anchor on an existing account (OTP, magic link, verified OAuth email,
guest merge) takes it over: `accounts.claim_by_proof` revokes every session
and removes the password and passkeys, then marks the anchor proven. Accounts
issued under a username (`auth_type="login"`) keep their credentials.

### Fixed — an authenticator change left other sessions signed in

`_invalidate_all_tokens`, run after an instant or delayed (14-day) phone/email
change, revoked only `RefreshTokenTracker` rows, a table nothing writes. It now
revokes every `UserSession` through `SessionService.revoke_all`; the instant
flow re-issues the caller a fresh pair.

### Fixed — accounts born without `user.registered`

The phone-OTP door, `POST /admin/users/` and SSO provisioning created users
without the event profiles, workspaces and notifications provision on. Every
creation site now goes through `accounts.create_account`; an architecture test
refuses a bare `User.objects.create` elsewhere.

### Fixed — one mailbox could become two accounts

The OTP, password, passkey, SSO and login-grant doors matched email exactly,
so `Alice@x.com` and `alice@x.com` were two accounts and a password login over
both raised `MultipleObjectsReturned` (a 500). Every door now matches through
`accounts.users_by_email` (case-insensitive, oldest first); a password login
tries each case-variant account. `manage.py auth_email_duplicates` lists
existing duplicates without writing; no data is changed.

## [0.48.1] — 2026-10-15

Patch: the service-keys router no longer owns the bare `v1/` path. It was a
DRF `DefaultRouter`, whose API root view answered `<prefix>/api/v1/` and so
captured the list/create route of any module mounted under the same prefix
(a monolith with one service prefix lost its workspaces list). It is a
`SimpleRouter` now; the service-keys routes and their names are unchanged.

## [0.48.0] — 2026-10-15

Minor, security. Several answers change shape for callers that relied on
them; each is listed with what to do.

### Fixed — OAuth / OIDC login CSRF (redirect flows bound to the browser)

`GET /oauth/{provider}/authorize/` and the OIDC SSO start now set an
HttpOnly, SameSite=Lax cookie (`stapel_flow_oauth` / `stapel_flow_oidc`,
Secure per `JWT_COOKIE_SECURE`, domain per `JWT_COOKIE_DOMAIN`) holding a
random nonce; the parked state keeps only its SHA-256. The callback refuses
(`400 error.400.oauth_failed`, OIDC: `/login?error=sso_invalid_response`)
unless the browser presents the matching cookie, before any code exchange —
so a state started by one browser can no longer sign another browser in, or
merge that browser's guest into somebody else's account. The cookie is
expired on every callback answer. Module: `stapel_auth.flow_binding`.

### Fixed — email/SMS code login demands TOTP (`OTP_LOGIN_STEP_UP`, default on)

`POST /email/verify/` and `/phone/verify/` answer `TOTP_REQUIRED` with a
`challenge_token` (the `LoginResponse` union, as `/password/login/` does)
instead of a session when the account — staff included — has an active TOTP
device and the outcome is `LOGGED_IN` or `MERGED`. Finish with
`POST /totp/challenge/verify/`. Clients that treat every 200 from verify as a
session must handle `TOTP_REQUIRED`.

### Fixed — redirect targets judged as the browser reads them

`stapel_auth.hosts.safe_return_target` / `safe_relative_path`: tabs and
newlines are deleted (browsers delete them), then any remaining control
character, any backslash, scheme-relative `//`, userinfo, and non-https
schemes are refused. Used by the OAuth `redirect_after`, the magic-link and
QR `redirect_url` validators (which used to accept `/\t/evil.test`).

### Fixed — atomic budgets (beyond 0.47.1's guest mint)

Wrong-code attempts (a per-code guess counter in front of the store's own),
the cross-code lockout tiers, the guest-mint budget, the magic-link hourly cap
and concurrent OTP sends now count with `cache.add` + `cache.incr`
(`stapel_auth.counters`), so a burst of parallel requests cannot all read
"budget left". A magic link is consumed by exactly one request.

### Added — SMS budget (`SMS_BUDGET_PER_IP_PER_HOUR` 10, `SMS_BUDGET_GLOBAL_PER_HOUR` 300)

Every real SMS is drawn from a per-client-address and a deployment-wide
hourly budget (`0` disables either). Over budget, the caller gets the
ordinary "code sent" answer and nothing is sent.

### Fixed — refresh-token reuse revokes the session

A superseded refresh token presented again outside the
`REFRESH_ROTATION_GRACE_SECONDS` window now revokes the session it belonged to
(its current token stops working too). Only the token one rotation back maps
to its session; an older one is refused without revocation.

### Changed — enumeration

`POST /magic/request/` spends its hourly cap for every requested address, so
the 429 no longer distinguishes registered addresses. `POST /email/request/`
and `/phone/request/` answer an address reserved by somebody's pending change
with the ordinary 200 (and no code) unless the caller is a signed-in account
— `409 error.409.{email,phone}_reserved` is now only for that caller.

### Fixed — OAuth identities use verified addresses only

GitHub: the primary verified address from `/user/emails`, never the public
profile field or an unverified/non-primary entry. Zoom: `verified == 1`.
Existing accounts are matched case-insensitively; an address the provider did
not verify is never stored on a new account.

### Removed — `GET /logout/`

Logout is `POST /logout/` only (a GET is a logout any page can trigger).
`GET` now answers 405. The refresh token a logout revokes must verify.

### Changed — `auth.admin_reset_password` always demands `password_change`

An administrator-chosen password stops working at its first use whatever
`first_login_policies` says; callers may add `mfa_enroll`.

## [0.47.1] — 2026-10-15

### Fixed — the guest-mint budget is spent atomically

`POST /anonymous/` counted its per-client hourly budget
(`ANONYMOUS_RATE_LIMIT_PER_HOUR`) with a cache read followed by a write, so
concurrent requests all read the same count and all minted. The budget is now
opened with `cache.add` and spent with `cache.incr`; the window is fixed from
the first mint rather than slid by each one.

## [0.47.0] — 2026-10-14

Minor: a new column (migration `0028_signupattribution_landing_ref`,
expand-only), a new request field on the guest door, and a relaxed request
contract on every attribution door.

### Added — signup attribution at the guest door

`POST /anonymous/` accepts the same optional `attribution` object as the OTP
verify body and stores it against a newly minted guest (a reused guest
session records nothing; `AUTH_SIGNUP_ATTRIBUTION` applies as everywhere).
The row follows the guest: promotion keeps it on the same user, and
`merge_anonymous_into` now moves it onto the surviving account
(`attribution.carry_over_on_merge`) unless the survivor already holds a newer
capture — the same newer-`captured_at`-wins rule as a write. A failure there
logs and never fails the merge.

### Added — `landing_ref`

`SignupAttribution.landing_ref`: the landing surface the visitor clicked
through (e.g. `transcribe_hero`), at most 64 characters of `[a-z0-9_]`.
Accepted in every `attribution` object and as `ref` on
`GET /oauth/{provider}/authorize/`; returned by `auth.signup_attribution`.
An invalid value is dropped on its own with a WARNING, keeping the rest of
the record. A record naming only a `landing_ref` is a record.

### Changed — tolerant OAuth authorize query

`attribution_from_query` also reads the bare keys `source`, `medium`,
`campaign`, `term`, `content` (`utm_<key>` wins when both are present) and
takes `captured_at` as now when it is missing — the query is the navigation.

### Changed — a malformed attribution never refuses a sign-up

The OTP verifiers, `POST /oauth/login/` and `POST /anonymous/` no longer
answer `400 error.400.attribution_invalid` for a malformed `attribution`
object: it is dropped with a WARNING and the account is created without it.
`parse_signup_attribution` still raises the key for a direct Python caller.
Clients that relied on the 400 to detect a broken capture library should read
the server log instead.

## [0.46.0] — 2026-10-14

Minor: a new emitted event, a new setting, a new table (migration
`0027_usersignup`, expand-only).

### Added — `user.signed_up`, one per account, at every self-serve door

`user.registered` fires at account creation, guests included, so it cannot
answer "a person signed up": the guest promoted on the same row announced
nothing, and the phone door announced nothing at all. `user.signed_up`
(`schemas/emits/user.signed_up.json`, `events.UserSignedUpPayload`) carries
`{user_id, auth_type, registered_at, was_guest, is_staff, ad_consent,
consent_source}` and is emitted by `signup.notify_user_signed_up` at the
e-mail and phone OTP verifiers, both OAuth doors, password register with an
e-mail or a phone (password-only only under `AUTH_PASSWORD_DEANONYMIZES`),
and the `change_via_otp` promotion — fresh accounts and promoted guests
alike, only on the branch that registered. Guest enrolment,
`auth.provision_user`, login grants, enterprise SSO, `/admin-users/` and
every LOGGED_IN / MERGED / MODIFIED answer emit nothing.

Once per account: the new `UserSignup` row (user as primary key) is written
in the emit's own savepoint, so a second door for the same account emits
nothing. Best-effort like `user.registered`: a failure is logged and never
fails the registration.

### Added — `AUTH_SIGNUP_CONSENT_RESOLVER`

A dotted path to the host's `resolver(request)`, returning
`signup.SignupConsent(ad_consent, source)` or an `(ad_consent, source)` pair;
its answer rides on `user.signed_up`. Unset: `unknown`. No request:
`unknown`. A resolver that raises, cannot be imported or answers outside
`granted` / `denied` / `unknown`: `denied`, and the registration succeeds.
The library ships no reader.

### Changed — the OAuth create branch hands its request to `user_registered`

`_resolve_oauth_user` takes the view's `request` and passes it to
`_notify_user_registered`, so the in-process `user_registered` signal gets
the request on OAuth too.

`tests/test_user_signed_up.py` covers every door, every non-door, the
consent outcomes, and an AST inventory that fails when a function creating
a user or calling `promote_anonymous_session` is neither an emitting door
nor listed as not self-serve.

## [0.45.0] — 2026-09-25

Minor: the session table answers stapel-core's mint-from-refresh too.
Floor `stapel-core>=0.91.0`. No migration.

### Fixed — the middleware minted from refresh tokens the view refused

On a client fleet one browser presented a refresh jti its session had
rotated away from: `/token/refresh/` refused it 27 times in five days,
while `JWTAuthMiddleware` minted 25 access tokens from it on expired
requests to this service. The client saw "refresh 401, /me 200", bounced to
sign-in, and lost a 7.1 GB upload at its `complete` call.

`apps.ready()` now registers `sessions.services.refresh_is_honoured` with
stapel-core's `register_refresh_check`. It gives the view's answer: the
session's current jti and not revoked, or its previous jti inside
`REFRESH_ROTATION_GRACE_SECONDS`, or an untracked jti only under
`ALLOW_UNTRACKED_REFRESH` (and never one a session has rotated away from).
`tests/test_refresh_middleware_parity.py` walks the view and the middleware
side by side; without the registration the superseded and revoked cases go
red.

## [0.44.0] — 2026-09-19

Minor, not patch: a new emitted event (`user.contact.changed`, previously
published by exactly one flow through the pre-comm Kafka helper), a new comm
Function (`auth.contacts_page`), and a contract that gains both.

### Fixed — ten of the eleven ways to get an e-mail address announced nothing

A notification service keeps a mirror of "where can this person be written
to" and fills it from one event: `user.contact.changed`. The only producer of
that event in this library was `AuthenticatorChangeService._apply_change` —
the *change my e-mail/phone* flow. Every path that **establishes** an address
was silent:

- e-mail and phone OTP registration (`otp/views.py` `email_verify` /
  `phone_verify`, both the fresh-account and the guest-upgrade branches);
- OAuth first login, brand-new account (`otp/views.py:1726`
  `_resolve_oauth_user` case 4) and the guest-upgrade branch above it
  (case 3) — on a Google-first deployment that pair is nearly every account;
- SSO provisioning (`sso_service.py:644` `_provision`, both branches);
- password registration (`password/views.py:654`);
- admin-created users (`admin/views.py:113`);
- login-grant provisioning (`login_grant/services.py:189`) and
  `auth.provision_user` (`functions.py:349`).

Measured on a live fleet before the fix: 192 accounts with a verified e-mail
in auth, 0 of them in the mirror, and transactional mail — payment receipts,
"your file is ready" — journalled as `skipped: no email address for this
recipient` for months. The addresses were in auth the whole time.

The fix is not ten emits. `stapel_auth.contact_projection` is a single
`pre_save`/`post_save` observer on `AUTH_USER_MODEL` — the same shape
`activation.py` and `user_projection.py` already use — because the fact being
announced ("this row's deliverable address is now X") is a property of the
write, not of the view that performed it. The eleven call sites know nothing
about it, and so does the twelfth login method. `_apply_change`'s hand-rolled
publish is gone: its `user.save()` now reaches the same observer.

Emission goes through the transactional outbox (`stapel_core.comm.emit`,
action `user.contact.changed`) inside its own `transaction.atomic()`, so the
event commits with the user row. A deprecated best-effort publish onto the
legacy Kafka topic `stapel.auth.user-contact-changed` rides along for the
window in which a consumer still runs `manage.py consume_contacts` rather
than the comm action consumer; it is the only thing here allowed to fail
quietly.

`tests/test_contact_projection.py` is the gate: the auth flows as a
parametrised list, each driven through its own entry point, each asserting an
outbox row for its user — plus the architecture assertion that
`contact_projection.py` is the package's ONLY producer of the fact, so a
future hand-rolled emit next to a new view fails rather than quietly becoming
a second writer.

### Added — `auth.contacts_page` comm Function

`{"after"?, "limit"?, "since"?, "addressable_only"?}` →
`{"contacts": [{user_id, email, phone, email_verified, phone_verified,
language}], "next": <cursor|null>}`. The **pull** half of the contact
projection, next to the stream.

A projection that can only be fed forward has no repair: a consumer deployed
after the accounts existed, a handler down while the facts aged out of the
topic, a bulk `QuerySet.update()` no model observer can see, or a fleet where
the events were never emitted at all. Keyset-paginated rather than offset so
a concurrent write cannot make the walk skip or duplicate a row. `language`
is null until a host's `AUTH_USER_MODEL` defines one — auth owns no language
of its own, and a mirrored guess would give that chain a fourth source of
truth.

Service-only by construction: a comm Function is name-addressed on the
internal transport, with no URL, session or browser that can reach it. This
one is a bulk read of personal contact data and must never be given an HTTP
surface.

## [0.43.0] — 2026-09-18

Minor, not patch: a new UNIQUE constraint and its migration
(`0026_unique_sso_subject_per_org`), plus a contract that gains a route.

### Fixed — SSO first login raced on a column that was never unique

`SSOUserService.get_or_create_user` resolved the account with
`User.objects.get_or_create(email=...)`. Email is deliberately NOT unique on
the user model — accounts merge, guest rows are promoted, two products share a
mailbox — so that call had no unique key to collide on, and Django's own
IntegrityError retry inside `get_or_create` had nothing to recover from:

- two first logins arriving together (an IdP opening two tabs, a retried ACS
  POST, two pods behind one callback) both read "no such user" and both INSERT.
  Nothing raises. The person now has two accounts;
- and from then on every login through that address raises
  `MultipleObjectsReturned` from inside `get_or_create` — the flow stops
  working entirely, with no name for what happened.

The identity an IdP asserts is its subject (`NameID`/`sub`) **inside one
organisation**, and that pair is now unique in the database
(`unique_sso_subject_per_org`, partial: a membership created outside SSO
carries no subject, and "no identity" must not read as one shared identity).
The first-login path follows the key:

1. look the identity up by `(org, subject)` — a returning subject is resolved
   without consulting the address at all, so an IdP that changes someone's
   email no longer creates a second account;
2. otherwise create the account and the identity inside ONE
   `transaction.atomic()` whose conflict point is the identity insert. The
   loser of a race rolls its own half-made account back, re-reads the winner's
   identity ONCE, and returns that user. An `IntegrityError` that is not the
   identity constraint is re-raised, not swallowed;
3. email keeps exactly the role the fleet gave it — LINKING to an account that
   already exists here, still gated by `SSO_LINK_EXISTING_BY_EMAIL` /
   membership / org domain. What it no longer does is pick one row out of
   several: an address matching more than one account is `AmbiguousSSOEmail`,
   logged with the count, because choosing silently is an account takeover
   with extra steps.

The migration refuses rather than repairs: a duplicate `(org, subject)` pair
means two accounts already answer to one IdP identity, and choosing the
survivor is an account merge with a person behind it. It prints every
colliding pair with its row count and user ids and stops, instead of letting
`AddConstraint` fail with a bare `UniqueViolation` naming nothing — and
without deleting anything.

Tests: the deterministic loser (a real INSERT forced to collide → one user,
one identity, no orphan), the unresolvable `IntegrityError`, the ambiguous
address, identity-before-email resolution — and the real interleaving, two
threads on two connections, in a new `concurrency` CI job on `postgres:16`
(the idiom is stapel-core's). The suite asserts the database URL was honoured,
so that job cannot go green on SQLite.

### Changed — `docs/schema.json` now lists `GET /auth/api/v1/jwt/status/`

The route has been mounted since 0.42.0, but `stapel_core`'s `JWTStatusView`
was a plain Django view and drf-spectacular emits nothing for those, so the
contract did not know it existed (the known gap 0.42.1 recorded). `stapel-core`
0.85.0 makes it a DRF view with a response serializer and adds
`stapel_core.contract.W001` so the next invisible route is named at
`manage.py check` time. Re-emitted here; the floor moves to
`stapel-core>=0.85.0`.

The operation is driven against the wire (`tests/test_contract_wire.py`), not
just declared. The monolith aggregate owes a regeneration for this one path —
`tests/test_contract.py::test_matches_monolith_auth_slice` compares against a
sibling repository and is red in the workspace until that aggregate is re-cut
(module CI checks out only this repo and skips it).

## [0.42.1] — 2026-09-18

Patch: the contract artifacts 0.42.0 bumped past.

0.42.0 raised `pyproject.toml` but did not re-run `make contract`, so
`docs/capabilities.json` — and the README assembled from it — still declared
`0.41.1`. `contract-check` is the tag-time gate, and it was red; 0.42.0 was
therefore never tagged and never published. This release carries the same
`jwt/status/` route with artifacts and package version agreeing.

Known gap, not introduced here: `stapel_core`'s `JWTStatusView` is a plain
Django `View`, not a DRF one, so drf-spectacular emits no path for it and
`docs/schema.json` does not list `/auth/api/v1/jwt/status/`. The route is
mounted and covered by `tests/test_jwt_status_gate.py`; the contract cannot
see it until the view moves to an APIView upstream.

## [0.42.0] — 2026-09-18

Minor: a new gated route (`get_jwt_status_urls`), no behavior change to any
existing one.

### Added — `GET jwt/status/`, the read-only sibling AUTH-02 left retired

AUTH-02 (2026-08-24, a fleet host) retired the whole unversioned
`api/jwt/{refresh,status}` mount because the *refresh* half re-minted a
token pair with no tracked-session requirement and no `load_user_by_uid`
trust decision. `stapel_core.django.jwt.views.JWTStatusView` never
re-mints anything — it only decodes and reports the caller's own
cookie-borne tokens — so it carries none of that risk. It is mounted back
here, under the v1 canon this time, as its own always-on gate
(`get_jwt_status_urls`) — narrower than what was retired: `token/refresh/`
stays the only refresh surface.

Reference consumer: `stapel-core`'s admin session-timeout widget
(`static/admin/js/jwt_session.js`), which used to hardcode the pre-v1,
now-permanently-404 literal `/auth/api/jwt/status/` — 804 hits/week on one
open admin tab, log audit 2026-09-18. See `stapel-core` 0.83.2.

## [0.41.1] — 2026-09-17

Patch: delete this module's copies of `gdpr.section.erased` and
`gdpr.owner.alive`.

`stapel-core` owns both facts and has shipped schemas for them since 0.81.0.
These copies validated identically to core's — they differed only in prose —
so nothing was being refused here. They go because identical copies are how
divergent ones start: two sibling modules had already drifted theirs into
pinning `owner` to their own name, which rejects every other owner's receipt
inside the erasure's own transaction.

Floor moves to `stapel-core>=0.81.0`, the release that ships the two schemas.

## [0.41.0] — 2026-09-17

Minor, not patch: the re-registration hash VALUE changes, so a hash written by
an older release no longer matches a lookup from this one.

### Fixed — this module invented a hash format, and the format leaked the address

`_store_reregistration_hashes` computed its own digest of the identifier:

    hashlib.sha256(email.lower().strip()).hexdigest()

No key, no salt, no purpose binding — recoverable from a wordlist in seconds.
The row exists so an erasure does not have to keep the address, and it kept a
trivially reversible copy of it instead.

It also named no `scheme`, so `ReRegistrationHash`'s `unverified` default spoke
for it. Rows like that are ignored by lookups and reported by `gdpr.E004` —
which is an **Error**, so they refuse this service's next boot. A live fleet
found out on 2026-09-16: a deliberate erasure drill wrote one correct
`hmac-sha256-v1` row (from stapel-gdpr) and two `unverified` ones (from here)
in the same second, and auth crash-looped on its next restart, hours later,
with nothing on screen connecting the two.

The hash format belongs to the library that owns the model, so this now
delegates to `stapel_gdpr.reregistration.store_hashes()` — purpose-bound keyed
HMAC, scheme recorded, retention set, idempotent. Everything this module used
to approximate, correctly.

Where `stapel_gdpr.reregistration` is not importable, **no row is written** and
a warning says so. Guessing the format is what produced the defect; a missing
re-registration record costs a deletion-oracle check, while a wrong one costs
the address and the service's next boot.

Two tests changed rather than being worked around: they asserted the unsalted
digest, which is to say they pinned the defect.

## [0.40.0] — 2026-09-16

No migration. The floor is unchanged.

### Added — the contract is proved against the wire, and it found two lies

`docs/schema.json` is emitted from `@extend_schema` annotations, and an
annotation is a **claim** the generator cannot check against the method body.
`tests/test_contract.py` compares the committed document against a fresh
emission of the same annotations — it proves the file is not stale, and
nothing else, because both sides come from the claim.

`tests/test_contract_wire.py` performs every operation the committed schema
declares with a JSON body and validates the body it gets back. **97 declared,
96 driven, 1 excluded by name with its reason.** A missing recipe fails
loudly; `RECIPES ∪ UNDRIVABLE` is asserted to equal the declared set, so a
silent gap is impossible. It reads the committed document and never emits, so
unlike the drift gate it runs on every interpreter.

It found two mismatches on the day it was written, both "declares a concrete
type, sends null" — the shape that makes a generated client's typed field
wrong. **Both are fixed here, not exempted.**

### Fixed — `POST /oauth2/introspect/` sends the expiry it promises

`exp` and `iat` were declared `integer` and sent `null` on every **active**
token, and `token_type` could only ever be the `"access"` default whatever the
token was. The endpoint read them off `jwt_provider.validate_token()`, which
answers **user data**: `extract_user_data` strips `exp`/`iat`/`jti`/
`token_type` on the way out, so those three could never be anything else. An
RFC 7662 consumer got `null` where a unix timestamp was promised — it could
not cache the answer or schedule revalidation.

The claims are now decoded separately, **after** `validate_token` and never
instead of it: that call is what enforces revocation and the user-ban check,
and `decode_token` enforces neither, so swapping them would have turned a
contract fix into a security regression.

### Fixed — `GET /security/status/` declares a nullable field as nullable

`totp.backup_codes_remaining` was declared a **required** `integer` and
answered `null` for every account without TOTP. `TOTPService.
backup_codes_remaining` is typed `int | None`; `SecurityStatusTOTP` annotated
it `int`; the emitter copied the DTO. The DTO now matches the service.

`null` rather than `0` deliberately: `is_enabled` already carries "there is no
TOTP here", and `0` means the codes are used up — a different state with a
different fix. Every other concrete field in that module was checked against
the code that fills it (`.count()`, booleans, lists); this was the only one.

### Changed — CI promotes this library to `stapel-schema-lint --strict`

SCH001 ships at warning fleet-wide because 25 of 26 schema-bearing libraries
have no wire test. This library has one, so it opts in and cannot regress:
delete the wire test and the build fails.


## [0.39.2] — 2026-09-14

No migration. The floor is unchanged. Two findings from an external audit of a
consuming fleet's browser extension against a live deployment, both of the same
class: the module did one thing and its contract said another.

### `OtpSentResponse.target` now carries the masked contact it always promised

`POST /email/request/` answered production callers with the **full e-mail
address** they had just typed, and `POST /phone/request/` with the full
number. Everything that describes the field says otherwise — the dataclass
docstring (*"Masked email or phone where OTP was sent"*), the component schema
and its `u***@example.com` example, the generated `auth.d.ts`, and every
consumer doc written off them. So a client rendering `target` verbatim, as the
contract invites, put the whole address on the code-entry screen: the one
screen most likely to be held up in a room, handed over, or screenshotted into
a support ticket.

Six views across four modules build this DTO and four of them already masked
(`password/views.py`, `mfa/views.py`). That is the shape of the bug worth
fixing, not the two call sites: a promise kept by whoever remembered is not a
promise. The mask moved into `otp.serializers.OtpSentResponseSerializer.
to_representation`, so whatever a producer puts in the dataclass, what leaves
over HTTP is masked — a subclass swapping the serializer seam, or a seventh
view added next year, cannot opt out by forgetting. The two raw call sites are
fixed as well, and `utils.mask_target` is idempotent (anything already
carrying `***` passes through untouched), which is what lets both layers
stand: `PasswordService.mask_phone` renders `+79***34`, and re-masking that
would have eaten the country code and shown the user a number that did not
look like theirs.

E-mail masks to first character + `***` + `@domain`; phone to the country code
+ `*** ***` + the last four digits in pairs.

**Contract movement:** the `OtpSentResponse` component does **not** move — its
description and its `u***@example.com` example were already correct, which is
precisely why this was a defect and not a change of intent. What moves is the
two request operations' own `OpenApiExample` response bodies, which had been
written from the buggy behaviour (`"target": "user@example.com"` →
`"u***@example.com"`, `"+12345678900"` → `"+1 *** *** 89 00"`), plus their
descriptions.

### The wrong-code ladder: 400, then 422 **or** 423, and the rule for which

Consumer docs listed `422 error.422.blocked` and `423 error.423.account_locked`
side by side for "too many wrong codes" on `/{email,phone}/verify/`, as if
either might come back. A client reading that has no branch to write.
Production settled it by answering 423 — while the module's contract did not
declare 423 on the operation at all, so a consumer generating error handling
off `docs/schema.json` had no 423 branch to generate.

Both are real, they are different limits, and which one a caller meets is
decided by **how the guesses were spread**:

* the code's **own** attempt budget (`OTP_MAX_ATTEMPTS`, default 5) lives
  inside the code entry; spending it destroys the code and blocks the
  identifier for `OTP_BLOCK_DURATION` (default 10 min) → **422**;
* the **cross-code** failure counter (`LockoutService`, rolling hour, tiers at
  5/10/20 → 15 min / 1 h / 24 h) only advances on guesses that were actually
  checked, and the guess that spends the budget comes back blocked instead —
  so five wrong guesses at one code leave it at four, one short. Reaching
  **423** takes a fresh code: a new budget, the same counter.

The defaults make both limits five, which is how the same "five wrong codes"
produced 422 in the test suite and 423 in production.

`/{email,phone}/verify/` now declare `423` and `503` (both emitted, neither
declared), `/{email,phone}/request/` declare `429` (emitted, and already named
by one of their own examples), and the operation descriptions carry the rule.
`MODULE.md` states it as a table. `tests/test_otp_wrong_code_ladder.py` pins
the behaviour *and* asserts the committed schema declares each status, so the
next consumer doc can be written off the contract instead of off production.

Writing that gate corrected the fix's own first draft: it claimed a blocked
identifier is refused a new code with 422, when the send side checks the
30-second resend cooldown first and answers 429 inside that window. The docs
now say the two are a sequence, not a choice.

`docs/errors.json` and `docs/llms.txt` are unchanged: both carry the flat error
registry, and no error code, status, parameter set or remediation moved — what
was missing was never in them to fix.

## [0.39.1] — 2026-09-12

No migration, no behaviour change. `v0.39.0` was tagged and never published:
the version bump did not carry a `make contract` regeneration, so
`docs/capabilities.json` still said `0.38.1` and four contract tests failed —
the drift gate, the capabilities envelope, and the two README assertions that
read the version back out of it. The publish workflow gates on a green CI run
for the tagged commit, so it stopped at `ci-gate` with the release itself
untouched. Same shape as 0.38.0 → 0.38.1 one day earlier, and the same fix:
regenerate and re-cut.

`docs/schema.json` is unchanged, which is the useful part of the evidence —
0.39.0 adds no HTTP surface. What moved is an emitted event payload, and the
only generated artifacts that mention it are the capabilities envelope's
version string and the README assembled from it.

## [0.39.0] — 2026-09-12

No migration. The floor is unchanged.

### A guest account reaches the registration milestone

`POST /anonymous/` was the one account-creating path in this module that
never called `_notify_user_registered`. Every other creation site does — OTP
email, OTP phone, password register, OAuth, `auth.provision_user` — so
`user.registered` meant "a real account appeared" everywhere except the one
place that also creates a real account.

Downstream that silence is not cosmetic. `stapel_workspaces`'
`consume_auth_events` bootstraps the personal workspace off `user.registered`
and off nothing else, so a guest belonged to no workspace at all, and every
workspace-scoped surface in a consuming fleet answered them 403. On one such fleet
that was half of why the ten-minute anonymous trial could not run: the
product's ruling is that a guest may create a recording, upload it and read
its transcript, and a guest with no workspace cannot hold a recording.

The ruling behind the change is that a guest account **is** an account. It
owns rows from its first second, it is the only key to them, and it keeps its
user id when it signs up (`promote_anonymous_session` is the same row; the
other half, `merge_anonymous_into`, already moves memberships through
`user.merged`, which `stapel_workspaces` consumes). So it gets the milestone,
and the personal workspace that follows from it, like any other signup.

### `user.registered` carries `is_anonymous`

A listener that must NOT fire for a guest — a welcome email to an account
with no address, a marketing-consent record — needs to skip deliberately.
The flag is present on **every** path, not just the guest one: an optional key
would force `payload.get("is_anonymous", False)` on every consumer and make a
typo read as "not a guest", which is the wrong direction to fail for a flag
whose job is suppressing mail.

It is not derivable from `auth_type`. `promote_anonymous_session` rewrites
`auth_type` on the same row when the guest attaches an anchor, so a consumer
that stored `auth_type == "anonymous"` would be holding a fact with an expiry
date on it.

`schemas/emits/user.registered.json` and `events.UserRegisteredPayload` both
carry the field; the schema keeps `additionalProperties: false`, so a consumer
validating against it accepts the new key rather than rejecting the event.

### The milestone belongs to the row, not to the response

`POST /anonymous/` answers `201` for a *reused* session too — by `device_id`
inside its 60-second slot, or by presenting the anonymous JWT. Firing the
milestone per call would have bootstrapped a fresh personal workspace every
time a guest's client re-enrolled. It fires only on the branch that actually
creates the `User` row, which is also the only branch that spends the minting
budget.

## [0.38.1] — 2026-09-11

No migration. `v0.38.0` was tagged and never published: CI was red on
`docs/schema.json` (the publish workflow gates on a green CI run for the tagged
commit). 0.38.1 is that release plus the regeneration and one finding it
exposed.

### The drift: stapel-gdpr 0.6.0

`docs/schema.json` was emitted against stapel-gdpr 0.5.x. 0.6.0 gives the
anonymous DSAR intake a rolling hourly budget per caller
(`INTAKE_RATE_LIMIT_PER_HOUR`), which changes that endpoint's description and
adds `429` to three operations. Regenerated against the range CI installs.
Nothing in this module moved.

### A consumer service could not see this module's settings

`stapel_auth.projection` is installed in services that never mount the auth
module — a profiles service keeps the shadow user row and verifies a contact
phone through `stapel_auth.otp.services` over a dotted-path seam resolved at
request time. Nothing imported `stapel_auth.conf` during `django.setup()`
there, and `stapel_core.conf.registered_settings()` only lists namespaces whose
`conf` module has been imported.

So `stapel_core.django.presets`, asking "what will this process actually read
for `STAPEL_AUTH['USE_MOCK_SMS_OTP']`", fell back to the settings dict — where
0.38.0 deliberately leaves the key absent, because the posture's stage derives
it — and reported `stapel_core.presets.W003`: *"the declared posture stage is
prototype, but nothing prototypical is on: no mock one-time-code channel is
enabled"*, on a service whose mock channel was enabled. A check that tells an
operator to flip a stage to `live` while the stub it names is running is worse
than no check at all.

`UserProjectionConfig.ready()` now imports the namespace. It costs one settings
object — no models, no views, nothing this app is models-free about — and the
same answer becomes visible to every walker of that list, including
`stapel_core.conf_checks`' ignored-env-var warning.

## [0.38.0] — 2026-09-11

No migration. The floor is unchanged (`stapel-core>=0.64.0`): the posture and
`stage()` ship there already.

### The posture's stage is the mock-OTP default, not just its excuse

0.36.0 made `stage="prototype"` the sanctioned way to KEEP a mock one-time-code
channel on a real host — E001/E004 come back as W011/W012 instead of erroring.
Every service still had to switch the channel on by hand in its own
`STAPEL_AUTH` block, and that is the half that does not survive a fleet.

This module's OTP services do not run only in the service that mounts it.
`stapel_auth.otp.services.PhoneVerificationService` is the default provider
stapel-profiles uses to verify a contact phone, inside the profiles process.
On a client fleet the auth service declared the block and mocked; the
profiles service declared none, fell back to `False`, and sent a real code to
an SMS provider that fleet has never configured. Every attempt logged
`INFO ... Verification code sent to phone` and then
`WARN ... Invalid code for phone, 4 attempts left`. No phone could be
verified, and nothing in either service was wrong on its own terms — one
deployment simply held two answers to one deployment-wide question.

The stage now answers it once:

| declared stage | `USE_MOCK_SMS_OTP` / `USE_MOCK_EMAIL_OTP` unset resolves to |
|---|---|
| `prototype` | `True` — the channel accepts `MOCK_OTP_CODE` (`'0000'`) |
| `live` | `False`, exactly as before |
| no posture declared | `False`, exactly as before |

* A per-service value still wins. An explicit `True` under `live` is still
  `stapel_auth.E001` / `E004`; an explicit `False` under `prototype` is the new
  **`stapel_auth.W013`** — allowed (a stand with a real SMS provider on one
  channel is a real thing) and reported, so the departure is a decision
  somebody wrote down rather than a line copied from another service's
  settings. `AuthSettings.declares()` is what both the resolution and the check
  ask, so they cannot drift.
* The environment is not a declaration here and never was: both keys are
  `no_env` (any non-empty string is truthy, so `USE_MOCK_SMS_OTP=false` in a
  pod would ENABLE the mock).
* The derived value is read **where it is consumed**, never captured at import.
  A settings module spreads the posture while it is still executing, and this
  package's `conf` is imported by app configs, checks and services alike — a
  module-level read would pin whatever was true before the preset landed.
* `AuthCapabilities.phone_mock` / `email_mock` are unchanged code and therefore
  now report `True` on a prototype that sets nothing, which is what the
  frontend needs to stop promising a code that never arrives. The contract
  artifacts do not move: `docs/capabilities.json` describes axes and DTO
  fields, and the emission harness declares both keys explicitly.
* `stapel_core.presets.W003` ("prototype declared, nothing prototypical is
  on") reads the same resolved value, so a prototype no longer reports itself
  idle merely because no service spelled the keys out.

**Deployments:** a service that sets `USE_MOCK_*_OTP = True` alongside
`stage="prototype"` can now delete those two lines — the posture says it. A
service that verifies phones or emails and has no posture at all should adopt
one; that, not a copied mock block, is what makes its answer the fleet's.

## [0.37.0] — 2026-09-11

No migration. The floor is unchanged (`stapel-core>=0.64.0`): nothing here
needs a newer core.

### A login grant is a passwordless session into an account that already exists

Security audit 2026-09-11, M-4 / §7 item 3a. `LoginGrantService.exchange()`
resolved an address that already had a full account by simply signing it in —
which is the right primitive for the invitation flow it was written for, and
is also a 7-day, MFA-free door into every workspace, document and mandate that
address already owns, openable by anyone who may mint a grant. A forwarded
letter or a shared mailbox is a full session.

The behaviour is unchanged and no longer the only one available:

```python
LoginGrantService.exchange(token, existing_accounts="refuse")
```

| `AUTH_LOGIN_GRANT_EXISTING_ACCOUNTS` | an address that already has an account gets |
|---|---|
| `login` (default) | a session — the historical answer |
| `refuse` | `ExistingAccountRefused` → `403 error.403.grant_existing_account` |
| `step_up` | `ExistingAccountStepUp` → a TOTP challenge (`status=TOTP_REQUIRED`, `challenge_token` for `POST /totp/challenge/verify/`) when the account has TOTP; an ordinary session when it has none |

* The two non-default answers **raise** rather than returning `None`. `None`
  from `exchange()` has always meant *the grant* is unusable — unknown, spent,
  expired — and the caller answers 400. "The grant was fine and the account is
  the reason" is a different thing to tell the holder and a different line in
  an audit log.
* **A guest row is never "an existing account".** A grant is precisely how a
  guest stops being one, so an anonymous user still takes the `login` path
  under every policy.
* `step_up` counts TOTP only. A passkey is not counted: there is no challenge
  endpoint that trades one for the session this flow mints, and a policy that
  silently downgraded to a plain login for passkey-only accounts would be the
  worse failure. An account whose factor state cannot be read is treated as
  having one.
* The endpoint's OpenAPI description names all three outcomes;
  `docs/schema.json` moves by that one description, so the react pair
  regenerates.

New setting, new error key (`error.403.grant_existing_account`, remediation
`reauthenticate`, en/ru/es), new axis in `capabilities.json`. Default
`login` — nothing changes for a deployment that does not set it.

### The refresh cookie's `Path` (§7 item 3c) is in stapel-core

`set_jwt_cookies` lives there, so the switch does too:
`JWT_REFRESH_COOKIE_PATH` in stapel-core 0.65.0, honoured by the one place
that writes the cookie and all three that clear it. Nothing to change here.

## [0.36.1] — 2026-09-10

No migration, no behaviour change. `v0.36.0` was tagged and never published:
CI was red on `docs/schema.json` (the publish workflow gates on a green CI run
for the tagged commit), and 0.36.1 is that release plus the regeneration.

### The committed schema was a dependency release behind

`docs/schema.json` is emitted from a live `{auth + gdpr + core}` instance, so
it moves when a dependency inside the declared range moves — CI installs the
latest of that range, a workspace holds whatever it last resolved. It had gone
stale against **stapel-gdpr 0.5.10**, whose erasure views gained the docstrings
that say guests reach them on purpose; those docstrings are the OpenAPI
descriptions of three `/auth/api/` paths. Regenerated with `make contract`.
Nothing here is a decision — it is the emitter catching up.

## [0.36.0] — 2026-09-10

Requires **stapel-core >= 0.64.0** (the posture `stage` and
`stapel_core.django.hosts`). No migration.

### Mock OTP on an unlaunched stand: a stage, not a silenced check

A stand can be run as production — public host, real TLS, real data — while
nobody has been told about it, and there a mock channel is a decision. Until
now the only way to keep it was `SILENCED_SYSTEM_CHECKS = ["stapel_auth.E004"]`,
which erases the finding and records no intent: the next reader cannot tell a
decision from a leftover, and the id stays silenced on the day the stand IS
advertised.

`stapel_auth.E001` and `stapel_auth.E004` now pass their finding through
`stage_finding`:

| declared posture stage | E001 | E004 |
|---|---|---|
| `live`, or no posture declared | error, unchanged | error, unchanged |
| `prototype` | `stapel_auth.W011` | `stapel_auth.W012` |

The warning carries the error's own message and hint plus one sentence:
*"Declared posture stage is prototype: this is expected until launch. Flip the
posture to stage="live" before the deployment is advertised; the same finding
is then an error."* Nothing changes for a deployment that declares no posture,
which is every deployment that has not adopted one. Both docstrings now name
the stage as the sanctioned route and no longer document `SILENCED_SYSTEM_CHECKS`
as the escape.

`_looks_public` moved to `stapel_core.django.hosts.looks_public` — one host
classifier for every check that has to ask — and is re-exported here under its
own name, unchanged.

### `GET /capabilities/` reports the posture

`posture.preset` and `posture.stage` (`"live"` / `"prototype"` / `null` when no
posture is declared) join the `email_mock` / `phone_mock` transparency fields
they belong with: those say a channel is stubbed, this says whether that is
meant. Additive — a client that does not read them is unaffected.

### Seven views admitted guests and nothing said so

`stapel_core.adoption.W003` (core 0.63.2) runs the gate instead of reading its
spelling, and reported seven views of this module. All seven are gated
`[IsAuthenticated, DenyEnrollOnly]`, and `DenyEnrollOnly` asks about
enrolment, not identity: a guest session passes it, so the static check saw a
second permission class and stayed silent while every one of them admitted
guests.

Each view now states its answer, and the queryset behind each `ALLOWED` was
checked to be scoped to the caller:

| view | verdict | why |
|---|---|---|
| `security.views.AuditLogViewSet` | `ANONYMOUS_ALLOWED` | `filter(user=request.user)` — a guest generates these events and may read them |
| `security.views.SecurityStatusViewSet` | `ANONYMOUS_ALLOWED` | reads `request.user` and nothing else |
| `sessions.views.SessionViewSet` | `ANONYMOUS_ALLOWED` | own sessions only; a guest that cannot end its own session cannot sign out of a shared device |
| `verification.views.VerificationViewSet` | `ANONYMOUS_ALLOWED` | `_get_owned_challenge` refuses a challenge minted for anybody else |
| `verification.views.VerificationPreferenceViewSet` | `ANONYMOUS_ALLOWED` | `user=request.user` on every read and write |
| `oauth.views.OAuthLinkViewSet` | `ANONYMOUS_ALLOWED` | own links; linking mints no login route (sign-in resolves `User.oauth_provider`/`oauth_id`, never these rows) |
| `otp.views.AuthenticatorChangeViewSet` | `ANONYMOUS_DENIED` + `IsNotAnonymousUser` | a change flow proves the CURRENT authenticator first and a guest holds none — setting an address on an anonymous session promotes it, which is the other door and the only sanctioned one. The service already answered `no_current_value` on every guest call; the gate now says why |

`tests/test_anonymous_view_declarations.py` is the permanent probe: it builds
each view's whole permission stack, calls it once with `AnonymousUser` and once
with a guest row, and asserts that the number of views that refuse the first,
admit the second and declare nothing is **zero**. A gate that raises while
being probed yields no verdict and is skipped rather than guessed at.

## [0.35.1] — 2026-09-09

No migration. `v0.35.0` was tagged and never published: CI was already red on
`main` over three stale contract artifacts (below), and the publish workflow
gates on a green CI run for the tagged commit. 0.35.1 is that release plus the
regeneration.

Nothing this release changes touches `docs/schema.json` on its own — every
action already declared its request serializer to OpenAPI, so what changes is
what the *server* answers to a verb the OpenAPI document never described.

### The committed contract artifacts were a dependency wave behind

`docs/schema.json`, `docs/errors.json` and the three `docs/errors.<lang>.md`
reference pages are emitted from a live `{auth + gdpr + core}` instance, so
they move when a dependency inside the declared range moves — and CI installs
the latest of that range while a workspace holds whatever it last resolved.
They had gone stale against **stapel-gdpr 0.5.8** (three `error.401/403.gdpr.*`
closure-token keys, the `X-Closure-Token` parameter and its 401/403 responses
on cancel-closure) and **stapel-core 0.62.0** (the `error_language` field
description, which that release rewrote). Regenerated with `make contract` and
`STAPEL_REGEN_ERROR_I18N=1`. Nothing here is a decision; it is the emitter
catching up, and it is what turns `main` green again.

`tests/test_contract.py::test_matches_monolith_auth_slice` compares this
module's slice against `stapel-example-monolith`'s committed aggregate. That
aggregate is stale for the same reason and is a separate repo's regeneration;
the test is skipped in module CI, where the monolith is not checked out.

### `OPTIONS` on every route this package mounts answered 500

Measured on a client stand, 2026-09-09: `OPTIONS /auth/api/v1/anonymous/` and
`OPTIONS /auth/api/v1/token/refresh/` returned 500 with a traceback. DRF's
`SimpleMetadata` builds the `actions` block by instantiating the view's
serializer; every viewset here is a `GenericViewSet` whose serializers are
per-action seams, so none of them set `serializer_class`; and
`GenericAPIView.get_serializer_class` answers a missing one with
`AssertionError` — which is not an `APIException`, so
`stapel_exception_handler` never saw it and the request died as an unhandled
500.

Those two routes are pre-auth, which is what made them visible: everywhere
else the permission check refuses first and DRF's metadata quietly skips the
`actions` block, so the same defect sat behind a 401 on **twelve** viewsets
and appeared the moment a signed-in client, or a staff tool, sent `OPTIONS`.
They are also exactly what a cross-origin client's CORS preflight hits before
it can sign in, which is a browser client that cannot reach the login screen.

The seams already held the answer, so `SerializerSeamsMixin` now derives it
rather than asking each of eleven viewsets to declare it:

* `get_serializer_class()` resolves the *action being dispatched* —
  `<action>_request_serializer_class`, then `<action>_serializer_class` for an
  action already named `…_request`, then the view-wide `request_serializer_class`
  / `serializer_class`. So `OPTIONS` on `email/request/` describes
  `EmailAuthRequestSerializer` and `OPTIONS` on `email/verify/` describes
  `EmailAuthVerifySerializer` — two actions of one viewset, two real bodies,
  which is the thing a single `serializer_class` could not have said.
* On an `OPTIONS` request DRF pins `self.action` to the literal `"metadata"`,
  so the action is read out of the router's own `action_map` against the verb
  the metadata pass is asking about.
* An action that genuinely reads nothing off the body answers
  `EmptyRequestSerializer` — "no declared fields", which is true, rather than
  raising. A seam holding a `drf_spectacular` proxy (a
  `PolymorphicProxySerializer` standing for a union of bodies) is treated the
  same way: it documents an endpoint but cannot be instantiated, and calling
  it would be the same 500 from the other side.
* The four viewsets that carried no seams at all — `AdminUserViewSet`,
  `JWKSView`, `OpenIDConfigurationView`, `SecurityStatusViewSet` — now carry
  the mixin, so the answer is uniform across the package rather than correct
  only where someone remembered.
* Twenty-two actions that declared a request serializer to OpenAPI and not to
  the seam now declare it to both, so `OPTIONS` describes the real body on
  every route that has one. That also widens the override seam: a host can
  now swap those serializers by subclassing, which is what the mixin's
  docstring already promised.

**The gate is the class, not the two routes.**
`tests/test_options_metadata.py` walks the mounted URLconf, issues a real
`OPTIONS` at every pattern — once anonymous, once as a staff user, because an
anonymous sweep never reaches the metadata code on an authenticated route —
and fails on any 5xx. A new view that forgets its seam turns it red the day it
is written. The two named routes are asserted in full: 200, `Allow: …POST…`,
`Content-Type: application/json`, and an `actions.POST` block whose fields are
that endpoint's real request serializer.

### Upgrading

* `OPTIONS` bodies are new where there were none — a 500 before, a metadata
  document now. Nothing else changes shape: this module's own change leaves
  `docs/schema.json` alone.
* A host that worked around this with its own `DEFAULT_METADATA_CLASS` can
  drop it. Note that on a project which imports DRF from inside its settings
  module that key was inert anyway — see stapel-core 0.62.0, which repairs the
  import-order trap that made it so.
* New public names: `stapel_auth.utils.EmptyRequestSerializer`,
  `stapel_auth.sessions.serializers.TokenRefreshRequestSerializer` and
  `LogoutRequestSerializer`.

## [0.34.3] — 2026-09-06

Patch. One state-only migration (`0025`, no SQL on any backend). Schema
change: two fields become optional, one enum grows.

### The accepted click identifiers were one ad account wide

`click_id_type` accepted `gclid`, `gbraid` and `wbraid` — Google Ads, and
only Google Ads — and `click_id` was required. A deployment whose primary ad
channel is anything else had no shape to send: a landing carrying a `yclid`,
an `fbclid` or a `ttclid` was refused with `error.400.attribution_invalid`,
and so was a landing carrying no click identifier at all, which is what an
email campaign, a price aggregator or an untagged paid placement looks like.
The client's choice was then between dropping the tag and taking a 400 into
its registration call, and either way the account's origin was reported as
direct traffic. An accepted enum narrower than the ad accounts actually
buying the traffic does not narrow what is *collected*; it narrows what can
be *explained*.

`click_id_type` now also accepts `yclid` (Yandex Direct), `fbclid` (Meta) and
`ttclid` (TikTok Ads) beside the three Google identifiers, which are
unchanged. `click_id` is optional when `utm` carries a `source`: a record
that names only the channel is stored, with both identifier columns blank —
blank, never null, because "this landing had no click id" is a fact and not a
gap. `captured_at` stays required; it is what tells a stale replay from a
fresher capture, and it is as available on a tag-only landing as on any
other.

The object still cannot be a free-for-all, and the three shapes that could
not be reported anywhere are still refused with the same key: a `click_id`
with no type (an offline upload names the field it posts to, so an identifier
of unknown provenance has no destination), a type naming no identifier, and a
record carrying neither an identifier nor a `utm.source` — an empty row is
strictly worse than no row, since it occupies the account's one attribution
slot while saying nothing. A `click_id`/`click_id_type` sent as an empty
string means "absent", not "invalid", so a capture library that fills every
key it knows about is not punished for it; the emitted enum stays exactly the
platforms an upload can name.

The flat-query door (`GET /oauth/{provider}/authorize/`) reads the same
tag-only record, and a navigation carrying no advertising tag at all still
parks nothing. The stored row, the `auth.signup_attribution` Function and the
admin carry the new types with no shape change; a reader has to be ready for
a blank identifier pair, which means "channel known, nothing to upload
offline" — a different fact from "no row", which means the origin was never
captured.

## [0.34.2] — 2026-09-06

Patch. No migration, no schema change. One new comm Function.

### A consumer can now ask for a user it has never met

Every service that keeps a shadow `users` table fills it from one place:
`JWT_CREATE_USERS_FROM_TOKEN`, which materialises a row for the subject of
the token currently being verified — exactly one user per request, the one
holding the token. A flow that *names* a second user the service has never
seen — an assignee, a recipient, a participant a buyer has never opened chat
with — has nothing to hang a foreign key on. `user.created` covers a
consumer that is already subscribed when the account is born; it does
nothing for one that starts consuming late, or whose handler missed the
fact while it aged out of the stream, or that simply needs the row *now*,
synchronously, on first contact (filed by stapel-video 0.11.2, MODULE.md
§4e).

`auth.user_projection` is the pull half of the pair `user.created` /
`user.updated` already are the push half of: `{user_id}` →
`{found: bool, user?: {...}}`. `user`, when present, is exactly
`projection_payload(user)` — `serialize_user_to_jwt_data` verbatim, the same
claim payload the events carry and `get_or_create_user_from_jwt` already
materialises a shadow row from, so a row built from the pull call and one
built from the push event are the same row by construction.

`found: false` names both an id nobody ever issued and one an erasure has
since deleted — the row is gone either way, so the two are rightly
indistinguishable from here — and any malformed id, without raising. A
**deactivated** account is not erased: the row stays, and the answer is
`found: true` with `is_active: false` in the payload, exactly as a token's
own claim would carry it. This Function does not act on that flag; it
reports it and leaves the admission decision to the caller's own gate, the
same division `get_or_create_user_from_jwt` already holds for a token.

## [0.34.1] — 2026-09-05

Patch. No migration, no schema change.

### A marketing tag could take a sign-in down

0.34.0 read the optional attribution off the OAuth `authorize` query string
with the same validator the request bodies use, and refused a malformed one
the same way — with a 400. That is right for a body, which arrives from code
that can be fixed and can read an error envelope. It is wrong here: the
response to `GET /oauth/{provider}/authorize/` is a *browser navigation*, a
redirect to the provider's login screen. Answering it with JSON puts an
error envelope in the address bar of somebody trying to sign in, and loses
the entire sign-in over an advertising tag.

A malformed tag on that route is now dropped with a warning and the redirect
happens anyway — the same rule this module already applies to a denial on
the callback side. Request bodies keep the 400, where it costs nothing and
tells the client what to fix.

## [0.34.0] — 2026-09-05

Minor (pre-1.0: minor = breaking, patch = compatible). One migration
(expand-only, one new table), one new setting, one new error key, one new
comm Function, three request schemas gain an optional field.

### A registration can now say which ad click produced it

A conversion reported from the browser counts only while the ad platform can
still tie the *session* the event fired in to the session the ad click landed
in. In a product where signing up means reading a code from a webmail tab, or
returning through an OAuth provider, or coming back to the tab half an hour
later, or arriving with no answered consent banner — that tie is broken on
the normal path, not on an edge case. It fails silently: the reports look
healthy and the campaign is credited with nothing.

Offline conversion import is the one channel that needs no cookie at the
moment of conversion, and the only one that can report a conversion the
browser never witnessed — the account that started paying three weeks after
it registered, which is the goal actually worth bidding on. It needs one
thing the browser cannot supply later: the click identifier, held
server-side from the moment the account was born.

So every door that answers `REGISTERED` now accepts an optional
`attribution` object:

```json
{"click_id": "EAIaIQobChMI...", "click_id_type": "gclid",
 "captured_at": "2026-09-05T10:11:12.000Z",
 "utm": {"source": "google", "medium": "cpc", "campaign": "brand"}}
```

* `POST /email/verify/` and `POST /phone/verify/` take it in the body;
* `POST /oauth/login/` takes it in the body;
* `GET /oauth/{provider}/authorize/` takes it as flat query parameters
  (`click_id`, `click_id_type`, `captured_at`, `utm_*`) and parks it in the
  server-side flow state the callback already reads. The redirect flow has no
  body of its own, and the identifier never travels through the provider.

It is stored **only when the call registers the account**. A login carries no
new attribution: a returning user's browser still holds the cookie from
whatever ad brought them the first time, and re-dating the account's origin
on every sign-in would report the same person as a fresh conversion. An older
`captured_at` never overwrites a newer one — last click wins, and "last" is
the clock, not the arrival order, because retries and second tabs reorder
arrival and nothing reorders a timestamp.

`click_id_type` is one of `gclid` / `gbraid` / `wbraid`. The last two arrive
instead of a `gclid` when the visitor declined app tracking, the upload names
the field explicitly, and a `gbraid` presented as a `gclid` is rejected
rather than coerced — so the caller has to say which of the three it holds.

Unknown keys are ignored (a capture library that learns a new tag next month
must not start refusing sign-ups); a malformed object is refused with
`error.400.attribution_invalid` rather than dropped, because an attribution
silently thrown away is a campaign silently reported as worthless.

**Reading it back:** `auth.signup_attribution` (`{user_id}` → the row, or
`null`). A Function and not an endpoint, because the caller is a service —
whatever knows an account started paying — and not a browser, which has no
use for the identifier and every reason not to hold it. `null` is the
ordinary answer, not an error.

**What it will not do:** storing attribution cannot refuse an account. Every
write is wrapped, so an unmigrated host or a database hiccup logs loudly and
leaves the registration untouched. The opposite trade is not one any
deployment would choose.

**New setting** `AUTH_SIGNUP_ATTRIBUTION` (default `True`, not readable from
the environment). On by default is not the usual privacy switch being broken
open: nothing is collected here on its own — a row exists only if the
deployment's own frontend sends the object, which the shipped capture code
does only after the visitor accepted analytics. Off makes the field a no-op
(ignored, not refused), so switching it does not take an already-deployed
frontend's sign-up down with it.

**GDPR:** `SignupAttribution` is erased with the rest of the account trail
and counted on the receipt (`signup_attribution`). A cascade would not have
covered it — the default primary-identity strategy keeps the user row.

**Also in this release, and not cosmetic:** `tests/test_contract.py` carried
its own copy of the capability-axis grouping rules, so a new axis could pass
the emitter and fail the test whose job was to check the emitter. The rules
now live once, in `_capabilities.py`, and the test imports them.

## [0.33.1] — 2026-09-05

Patch. No migration, no schema change.

### The grace window (D413) didn't cover its own race

Two genuinely simultaneous `/token/refresh/` calls presenting the same
superseded jti both passed the view's initial, non-locking session lookup
before either had rotated — so neither took the pre-rotate grace check, and
the loser only discovered it lost when `rotate()`'s locked compare-and-swap
found the jti already gone and returned `None`. The view answered
`error.401.refresh_revoked` without ever re-consulting the grace window,
which is exactly the reload-race 0.33.0 was written to survive, just caught
one step later. Losing that CAS now re-checks whether the presented jti is
the session's current `previous_jti` inside the grace window and, if so,
answers with the winning rotation's pair — read from the same cache the
pre-rotate path uses, with two short (50ms) retries covering the gap between
the winner's row-lock release and its cache write. That write now happens
from inside `rotate()`'s own transaction, before the lock releases, so the
retry is a safety margin rather than the only thing standing between the
loser and a spurious logout.

## [0.33.0] — 2026-09-05

Minor (pre-1.0: minor = breaking, patch = compatible). One migration
(expand-only, two nullable columns), one new setting, no schema change.

### A reload racing a refresh logged the user out for good

Measured on a fleet (D413): a refresh rotates the session row's `jti`, and a
page that booted while that rotation was in flight presents the superseded
jti two to twelve seconds later — `rotate()` reads it as a replay, the view
answers `error.401.refresh_revoked`, and the session is dead for good. It
reproduced on one full-page reload in four, with no attacker anywhere in the
walk.

Reuse detection keeps its teeth and gains a window.
`STAPEL_AUTH['REFRESH_ROTATION_GRACE_SECONDS']` (default `10`, `0` restores
the old behaviour) makes the session's **immediately previous** jti
answerable for that many seconds after the rotation. Inside the window the
answer is the pair the winning rotation produced — the access token is
re-minted, the session is neither rotated again nor revoked, and the racing
tab converges on the winner's refresh token instead of walking away with a
doomed one. The window is measured from the rotation and never from the
reuse, so replaying a token cannot walk it forward, and exactly one previous
jti is covered: a jti two rotations back, the previous one after the window,
a revoked session and a blacklisted token are all still
`error.401.refresh_revoked`. Each grace answer logs `refresh_grace_reuse` at
INFO.

`UserSession` gains `previous_jti` and `rotated_at`
(`0023_session_refresh_rotation_grace`, both nullable so N-1 code can keep
INSERTing session rows through the migrate→swap window). The pair a rotation
produced is kept in the cache, keyed by the jti it replaced, for exactly the
grace window and nowhere else — the session row stores jtis, never tokens.
The window therefore needs a cache shared by every process serving
`/token/refresh/`; without one it degrades to the old revocation and says so
at WARNING.

The OpenAPI schema, the flow docs and the error registry are unchanged: this
is a status change on an existing response, not a new shape.

## [0.32.2] — 2026-09-02

Patch. Reverts 0.32.1's floor, and corrects what 0.32.1 said.

**0.32.1's changelog was wrong.** It claimed stapel-core 0.51.0–0.53.0 shipped
wheels missing `stapel_core.django.sites` and raised the floor to `>=0.54.1`
to exclude them. The published wheels were checked afterwards and all four —
0.51.0, 0.52.1, 0.53.0, 0.54.1 — contain the module. Nothing on PyPI was ever
broken, and this floor had no reason to move. It moves back to `>=0.51.0`,
which is the version that actually introduced what this library uses
(`stapel_core.sites`, since 0.31.0).

What really happened: **this repo's CI installs stapel-core from git main**
(`pip install git+…/stapel-core.git`), not from PyPI. Core's main briefly
carried a `pyproject.toml` whose `[tool.setuptools] packages` list had lost
the `stapel_core.django.sites` line to a rebase conflict resolution — tagged
as core 0.54.0, caught by core's own CI, never published, fixed in 0.54.1.
For the window it was on main, every sibling whose CI builds core from source
failed at `django.setup()`. 0.32.0's publish was one of them.

The diagnosis jumped from "a wheel is missing a module" to "the published
wheels are missing a module" without checking a published wheel. The check
takes one `pip download`.

## [0.32.1] — 2026-09-02

Patch. Raised `stapel-core` to `>=0.54.1`. **Superseded by 0.32.2 — its
stated reason was incorrect; see that entry.**

## [0.32.0] — 2026-09-02

Minor (pre-1.0: minor = breaking, patch = compatible). One new table, one
migration, one new comm Function.

### The guest→survivor mapping lived only in an event

`user.merged` is emitted in the merge's own transaction and is the
instruction consumers act on. It is a delivery, and a delivery is not a
record:

- a stream has retention;
- a service deployed the week after a merge never saw the event;
- a consumer whose handler raised for a week has no way to ask what it
  missed;
- and the guest row — the only other place in this service where the mapping
  existed — is deleted three lines after the emit.

So "why does this survivor own that guest's listing?" had no answer six
months later, and a consumer that fell behind had no way to catch up. 0.31.1
made auth state its position on `user.merged`; this makes auth able to answer
questions about one.

### `UserMerge` — the ledger

`{merged_id, survivor_id, merged_at, source}`, table `auth_user_merge`,
migration `0022_usermerge`. Written in the **same transaction** as the emit
and the delete: either all three commit or none does. A ledger that could
disagree with the event would be worse than no ledger, because it would be
trusted — `test_a_failed_merge_leaves_no_ledger_row` is that assertion.

- **Not foreign keys, deliberately.** `merged_id` names a row deleted
  microseconds later, so an FK is impossible; `survivor_id` names a row that
  may be erased on a GDPR request, and an FK would either block that erasure
  or null the mapping out. The table exists to outlive both.
- **Idempotent by construction.** `merged_id` is unique — an id can be
  absorbed once, because it stops existing — and the write is
  `update_or_create`, so a retry that reached it twice finds the row it
  already wrote instead of raising over agreeing with itself.

### `source` — the distinction the event cannot make

Every merge path emits `reason: "anonymous_promotion"`. True, and useless: an
OAuth `(provider, oauth_id)` match is the provider saying "this is the same
account you saw before", while an email match is the provider asserting an
address is verified — a much weaker claim, and the one an attacker would
attack. `MergeSource` records which: `email_otp`, `phone_otp`,
`oauth_identity`, `oauth_email`, `unknown`. `merge_anonymous_into` takes
`source=` and all four call sites pass it.

### `auth.resolve_merged_user` — the reconciliation read

`{user_id}` → `{user_id, merged, merged_at, source}`.

Follows the **whole chain**, not one hop: a guest merged into an account that
was itself later merged returns the end of the chain. One hop would hand the
caller another dead id and expect it to know to ask again. An id that was
never merged comes back unchanged with `merged: false`, so a reconciliation
job can call it on every id it holds rather than only on ones it already
suspects. `UserMerge.resolve()` and `UserMerge.absorbed_by()` are the two
directions in Python; both cap their walk rather than spin on a cycle a bad
backfill could write.

### Tests

`tests/test_user_merge_ledger.py` — 21 cases across the write, the
atomicity, the resolve/absorbed_by walks, the Function, and the real HTTP
walks for all four sources including **both OAuth merge paths** (identity
match and verified-email match) plus the two that must write nothing: a
refused unverified-email collision, and a signed-in user who is not a guest.

## [0.31.1] — 2026-08-30

### Auth states its own position on `user.merged`

stapel-core 0.52.1 added `stapel_core.lifecycle.E001`: an app that handles
`user.deleted` and not `user.merged` is a system-check error, because a merge
re-parents rows and an app that only knows deletion strands them. Auth handles
`user.deleted` through its gdpr-owner registration, so it was reported.

The answer is an explicit no-op (`stapel_auth.actions.handle_user_merged`).
Auth is the event's author, not its consumer: `merge_anonymous_into` saves the
survivor, emits the announcement and deletes the guest row in one transaction,
and everything auth owns through that row goes with it by cascade. Answering
our own announcement would be a second implementation of the merge racing the
first — in-process, inside the emitting transaction, against a row that block
is about to delete.

Nothing changes at runtime. What changes is that the position is now written
down instead of being an absence a reader has to prove.

## [0.31.0] — 2026-08-30

### Added — links and redirects follow the host the user is actually on

One build, one backend, one user table, N hosts. A product put a second brand
on a second domain — same catalogue, same accounts, same containers, a
different name — and `FRONTEND_URL` stopped being an answer. It is one string,
chosen at deploy time, and every link this module mints was reading it: a
password reset requested on the second domain arrived carrying the first
brand's host. The person clicked through to a site they had never visited, on
a domain whose cookie jar their session does not live in, and the link simply
did not work. Nothing logged an error, because nothing was wrong with the
link — it was a perfectly good link to the wrong site.

The registry that knows better is `stapel_core.sites` (core 0.51.0, now the
floor). This release is the auth half of it:

- **`GET /<auth-prefix>/api/v1/site/`** is mounted here
  (`urls_v1.get_site_bootstrap_urls`, always on, `AllowAny`,
  `Cache-Control: public, max-age=300`). The view is core's; auth owns the
  mount because auth is the module every fleet installs and the only one
  already public at `/api/v1/` before a session exists. The address is
  therefore identical in every deployment, which is what lets a storefront
  hardcode one relative URL and ask "which brand am I?" before its first
  paint — instead of baking the brand into the image at build time.
- **`stapel_auth.hosts`** — two functions, and the whole per-host vocabulary
  is in them. `frontend_url_for(request)` is `https://<host>` for a request
  that arrived on a registered host or alias, and `FRONTEND_URL` otherwise.
  `allowed_return_origins()` is the exact origins a redirect target may name:
  `FRONTEND_URL`'s own origin ∪ `registry.origins()`.

Switched to `frontend_url_for(request)`: the magic-link mail and every branch
of its verify redirect, the OAuth callback's `/totp-challenge` step-up and its
session-denial redirect, the SAML ACS and OIDC callback error landings
(17 call sites behind `sso_views._frontend_url`), the SSO success redirect,
the QR session-share denial and account-conflict redirects, and the
revoke-suspicious link's two landings.

Left on `FRONTEND_URL`, deliberately: the login-alert email's own fallback,
because a Celery worker has no `Host` header and the primary site is the
deployment's default face by design. Where such a task mints a *user-visible*
link the base is now resolved **in the view** and carried as a task argument —
`LoginNotificationService.check_and_notify(user, session, request=…)` →
`evaluate_login_notification(..., frontend_url=…)`. A worker cannot guess a
host, and the honest fix is to tell it rather than to let it read a setting
that is right for one brand out of two.

Also unchanged, and for reasons: `JWT_ISSUER` and the session table are
fleet-wide — one account signs in on every host, and a per-host issuer would
split that in half. `BACKEND_URL` (the SAML SP entity ID, the ACS URL, the
OIDC redirect URI) is an identifier registered with an IdP, so a value that
varied with `Host` would fail the audience check on every host but one. The
WebAuthn RP ID and origin still follow `FRONTEND_URL`; a per-host RP is a
step of its own, not a line in this one.

`stapel_core.sites.W001` fires when `FRONTEND_URL`'s host is not in the
registry — the no-request fallback would then point at a domain this
deployment does not serve.

### Changed — `redirect_after` is validated against parsed origins, not a prefix

`_sanitize_redirect_after` used to compare the target's scheme and netloc with
`FRONTEND_URL`'s. That was right for one host and has no answer for two, so
the allowlist is now `allowed_return_origins()` — and the comparison is worth
spelling out, because this is the check standing between an OAuth callback and
an open redirect that once carried session tokens with it.

The value is **parsed** (`urlsplit`) and its `scheme://netloc` compared by
equality. Never `startswith`: `https://example.com.attacker.test/` begins with
a registered host and is somebody else's site, and
`https://attacker.test/?u=example.com` merely mentions one. `https` only, with
exactly one exception kept on purpose — `FRONTEND_URL`'s own scheme, which is
what keeps `http://localhost:3000` usable in development while
`http://<registered host>/` stays refused. Relative `/path` is accepted as
before, and `//host` / `/\host` are still not paths.

A deployment with no registry is unchanged: the allowlist is `FRONTEND_URL`'s
origin alone, which is what it was.

## [0.30.0] — 2026-08-30

### Fixed — an OAuth sign-in threw the guest's work away without saying so

The OTP verifiers have always had two answers for a guest who signs in: when
the anchor is free the guest row is promoted in place (same id, nothing to
move), and when the anchor already belongs to an account the guest is folded
into it and `user.merged` tells every other service to reassign its rows.

`_resolve_oauth_user` only ever had the first. Its cases 1 and 2 — a returning
`(provider, oauth_id)`, or an existing account on the same provider-verified
email — returned the survivor and walked away from the guest, whose row was
left behind unreferenced until the 30-day sweep. No event, so nothing could
carry the recordings, favourites or chat threads across; the person saw a
successful sign-in and an empty account. It now takes the same path the OTP
side takes: `merge_anonymous_into`, `user.merged`, status `MERGED`.

An unverified provider email matching an existing account still refuses
(`OAuthEmailNotVerified`) and the guest keeps everything — a merge on an
address nobody proved is account takeover.

`_merge_anonymous_into` moved from `otp/views.py` to
`stapel_auth.otp.services.merge_anonymous_into`, next to
`promote_anonymous_session`, which is the other half of the same decision, and
its `verified_flag` is now optional: a `(provider, oauth_id)` match identifies
the survivor without asserting anything about their email.

### Added — the OAuth redirect names its outcome

`GET /oauth/{provider}/callback/` now appends `auth_status=REGISTERED |
LOGGED_IN | MERGED` and `provider=<name>` to `redirect_after` (and to the
`/totp-challenge` parameters, so the step-up path carries it through). A
browser OAuth round-trip lands on one URL whichever happened, so a client had
no way to tell a registration from a login — the answer exists only on the
server, and a conversion fired on the click counts every returning user as a
new one. It is deliberately NOT on `/me`: "created" is a fact about this
event, not a property of the account.

`POST /oauth/login/` reports the same outcome in `AuthResponse.status`, which
previously said `LOGGED_IN` even when the call had just created the account.

### Fixed — the OAuth flow was not bound to the session that opened it

`oauth_authorize` now records the caller's user id in the `oauth_state` entry,
and `oauth_callback` drops `request_user` from the resolution when the live
cookie names a different session than the one that started the flow. The
cookie still governs — honouring a pinned id without it would turn login-CSRF
into account takeover — so this only rules out the other direction: a session
that swapped underneath the redirect (a second tab signing out, a new guest
minted) can no longer be silently upgraded by a flow it never opened.

### Breaking

`AuthViewSet._resolve_oauth_user` returns `(user, AuthStatus)` rather than
`user`. Hosts that override or call it must unpack.

## [0.29.0] — 2026-08-28

### Fixed — `device_id` was a bearer token for somebody else's guest session

`POST /anonymous/` parked the minted guest under `anon_device:<device_id>` for
60 seconds and issued that guest's JWTs to anyone who sent the same string.
`device_id` is caller-supplied, carries no proof of ownership and had no
entropy floor, so `device_id: "device1"` was a guessable slot. Since guests are
minted silently by storefronts and `user.merged` reassigns a guest's favourites
and chat threads onto whatever account it signs into, riding a slot moved from
"an unattached session" to theft of the victim's rows.

Two changes, both needed:

* the slot is keyed by the caller's address as well as the id —
  `anon_device:<client_ip>:<device_id>`, with the address read through
  `stapel_core.netintel.client_ip`, the same helper the mint budget uses. A
  client that changes address inside the 60s window just mints a second guest;
* a `device_id` shorter than 16 characters, or outside `[A-Za-z0-9-._~:+/=]`,
  is refused with `error.400.device_id_weak` (new key). A UUID or a random
  hex/base64 token passes; `"device1"` does not. Omitting `device_id` still
  mints normally — the floor applies only to a value that was sent.

## [0.28.1] — 2026-08-24

### Fixed — the step-up test expired a challenge in a cache core had stopped using

`0.28.0` never reached PyPI: its publish run's test job went red on
`test_info_expired_challenge_404` (200 != 404), on both 3.11 and 3.13. The
cause is a seam, not this module's surface — the library payload of 0.28.1 is
0.28.0's.

`ChallengeInfoTests._expire_challenge` simulated an expired challenge by
deleting core's `CHALLENGE_KEY` through `django.core.cache.cache`. Since
**stapel-core 0.45.0** the challenge lives in the *fleet* cache
(`stapel_core.core.fleet_cache` — the same connection with `KEY_PREFIX` and
`VERSION` forced to fleet values), so that delete computes a different key,
removes nothing, and the endpoint correctly keeps answering 200 for a challenge
the helper only believed it had expired. CI installs stapel-core from git main,
which is why the first run after 0.45.0 landed was the one that went red — the
same failure reproduces on `0.27.1`.

The helper now deletes through core's own accessor and **asserts the challenge
is actually gone** before the test proceeds. If core moves the store again this
fails in the setup, naming it, instead of downstream looking like an endpoint
bug.

Nothing in the library reads that cache directly — `CHALLENGE_KEY` appears in
this module only in the test.

**Left for core:** `stapel_core.verification` exports `create_challenge`,
`get_challenge` and `complete_challenge`, but nothing that drops a challenge,
so a consumer wanting to test the expired path has to reach for the private
`grants._cache()`. A public primitive there would close this seam for the whole
fleet rather than one test.

## [0.28.0] — 2026-08-24

**Requires stapel-core >= 0.45.0** (the canonical serializer seam).

### Added — `PATCH /passkey/{id}/`: a passkey could be named once and never renamed

`device_name` was writable at exactly one moment — the `device_name` field of
`POST /passkey/register/complete/` — and never again. Whatever the browser
suggested at enrollment, or whatever was mistyped into that box, was the label
the credential carried for the rest of its life. There was no endpoint to
change it, so a settings UI could not offer a rename however obviously it
belonged there.

```
PATCH /auth/api/v1/passkey/{id}/   {"device_name": "Work laptop"}
→ 200  the updated passkey row
```

**Authorization.** Ownership is a *lookup* predicate, not a check performed
after the row is read: `PasskeyViewSet._own_credential` filters on
`(id, user=request.user, is_active=True)`, so another user's credential can
only leave it as `None`, and the view answers **404** — byte-identical to the
answer an id that never existed gets. A 403 would have confirmed to a stranger
that a given credential id is real and simply not theirs, and a passkey id is a
stable handle to a specific person's authenticator; there is nothing to gain
from the distinction and an enumeration oracle to lose. Ownership is resolved
*before* the body is validated, so the route does not leak field-level
validation to a caller who does not own the row either.

`DELETE` now goes through the same `_own_credential` — the two per-credential
routes share one scoping predicate, so a bug in it would have to be written
twice to reach production.

Enroll-only sessions (first-login `mfa_enroll`) are refused: `rename` is not in
`ENROLL_ONLY_ALLOWED_ACTIONS`, so `DenyEnrollOnly`'s default-deny answers the
structured 403. Registering a passkey is enrollment; renaming one is
management, and riding the same path as `DELETE` must not have widened that
surface.

Only the label is writable. The credential's attested identity (`aaguid`,
`transports`, `credential_id`) and its observed history (`created_at`,
`last_used_at`, `sign_count`) are not the client's to edit and are absent from
`PasskeyRenameSerializer`; a body that names them is ignored, which is pinned
by a test.

The route name stays `passkey_destroy` even though the path now serves two
verbs — a URL name is something host projects `reverse()`, and renaming it to
match the widened surface would break them for cosmetics.

`passkey_renamed` joins `AuthEventType` (migration `0021`, an `AlterField` over
choices — no column changes), carrying both the new and the previous label.

### Unchanged, and worth stating — the passkey row already carried its three facts

The settings row that prompted this needed to show what a credential lives in,
when it arrived, and whether it has ever been used. All three were already in
the contract (`transports[]`, `created_at`, `last_used_at` on
`PasskeyItemSerializer`); **no read field was added**. They now have tests of
their own so a future serializer trim cannot quietly take them back.

### Changed — `SerializerSeamsMixin` stops being a copy of the core seam

`stapel_auth.utils.SerializerSeamsMixin` now subclasses
`stapel_core.django.api.views.SerializerSeamMixin` instead of redefining the
two-name seam next to it. What stays local is only the part core deliberately
leaves to the view: core documents the purpose-prefixed convention
(`list_response_serializer_class` ↔ `get_list_response_serializer_class()`) and
expects each getter to be spelled out, while this module declares 83 such
attributes across 11 viewsets — 83 hand-written one-line getters would be a
copy of a seam, not a seam, so they are still derived. Behaviour is unchanged
for every existing view.

## [0.27.1] — 2026-08-24

### Fixed — the monolith-identity gate was failing on the harness, not the surface

`tests/test_contract.py::test_matches_monolith_auth_slice` asserts that
`docs/schema.json` is byte-identical to the monolith aggregate's `/auth/api/`
slice. It had been red on `/auth/api/v1/gdpr/schema/`, and the cause was in the
emission harness rather than in anything this module serves.

`SERVE_PERMISSIONS` is the one `SPECTACULAR_SETTINGS` key drf-spectacular does
**not** freeze at import time — it is read when `SpectacularAPIView.as_view()`
runs, i.e. when the urlconf loads, which is after a `configure()`-based harness
has populated Django settings. The monolith inherits
`stapel_core.django.settings.SPECTACULAR_SETTINGS` and mounts the schema
endpoints under `IsStaffUserForSwagger`; this harness sets no
`SPECTACULAR_SETTINGS` at all and got drf's `AllowAny` default. The single path
both instances mount through `get_swagger_urls` therefore rendered a different
`**Permissions:**` line and a different `security` block on each side.

`_codegen._configure` now pins `SERVE_PERMISSIONS` on the spectacular singleton,
the same way it already pins `SCHEMA_PATH_PREFIX` — and deliberately *not* by
populating Django's `SPECTACULAR_SETTINGS`, because the rest of that dict IS
frozen at import on both sides, so honouring it here would start emitting
`TITLE`, `SECURITY` and the `x-stapel-*` extensions the monolith emits without.
That would trade one divergence for several.

`docs/schema.json` regenerated. No library behaviour changes; the emitted
description of one gdpr-mounted schema endpoint does.

## [0.27.0] — 2026-08-24

**Requires stapel-core >= 0.42.0** (the OAuth audience seam).

### Security — `POST /oauth/login/` accepted a token minted for anyone's app

The endpoint is unauthenticated, mounted by default (`AUTH_OAUTH_LOGIN`), and
took an access token straight from the request body:

```
POST /oauth/login/  {"provider": "google", "access_token": "ya29..."}
```

It asked the provider "who owns this token?" and issued **our** session for
whoever came back. But an OAuth access token is a bearer credential scoped to
the OAuth **client** it was minted for — it is not a statement about who the
holder is to us. A token minted for *somebody else's* app against a victim's
Google account therefore resolved to the victim here, and any app that victim
had ever signed into could mint one. That is a login takeover, and the door was
open in production.

An earlier pass filed this as identity-provenance corruption on the strength of
"the only caller is the authenticated link endpoint". That was wrong: the
unauthenticated `oauth_login` view (`urls_v1.py`) is the other caller.

**A caller-supplied token is now accepted only when the provider can PROVE it
was minted for one of this deployment's own OAuth clients.** The check lives at
`OAuthService.get_user_data`, the one boundary both caller-supplied-token paths
cross (`POST /oauth/login/` and `POST /oauth/links/`). Every non-proof refuses:
no mechanism, nothing pinned, a mismatch, or an exception inside the verifier.

The authorization-code flow (`/oauth/{provider}/authorize/` → `/callback/`) is
untouched. Its token comes from our own `client_secret` exchange, so it is ours
by construction; that call site — and only that one — passes `token_is_ours=True`.

#### Pin the audiences (new setting, required for token-body login)

```python
STAPEL_AUTH = {
    "OAUTH_ACCEPTED_AUDIENCES": {
        "google": [
            "<web>.apps.googleusercontent.com",
            "<ios>.apps.googleusercontent.com",
            "<android>.apps.googleusercontent.com",
        ],
    },
}
```

A **list**, because Google (and others) issue a separate client ID per
platform: a single-value check would refuse every native sign-in. Unset for a
provider = its own `client_id` from `OAUTH_PROVIDERS`, the only audience that
can be inferred. `no_env` — it is the trust anchor of this endpoint.

#### Which providers can prove it, and which now refuse

| Provider | Mechanism | Multi-ID list? |
|---|---|---|
| `google` | `GET oauth2.googleapis.com/tokeninfo` → `aud` | yes |
| `facebook` | `GET graph.facebook.com/debug_token` → `data.app_id` | yes |
| `github` | `POST api.github.com/applications/{client_id}/token` (HTTP Basic as the app) | **no** — it can only answer "is this token mine"; other audiences need their own secrets and are refused, not silently honoured (`W010`) |
| `zoom` | **none** — Zoom publishes no introspection endpoint (verified 2026-08-24: `/oauth/token` and `/oauth/revoke` route, `/oauth/introspect` 404s), no third-party verification keys, and `/users/me` proves liveness, not provenance | token-body door refuses; **redirect flow unaffected** |
| `apple`, `twitter`, `yandex`, `vk`, `sber` | none — no profile call either | refuse both doors, as before |

`data.is_valid` is deliberately not the Facebook check: `debug_token` reports
`is_valid: true` with somebody else's `app_id` for a token that is perfectly
valid and simply not ours. The app id is the audience.

### Added

- `STAPEL_AUTH['OAUTH_ACCEPTED_AUDIENCES']` — `{provider_id: [client_id, ...]}`.
- `oauth_providers.accepted_audiences()` / `audiences_are_declared()`.
- `OAuthService.client_config()`; `OAuthService.get_user_data(..., token_is_ours=False)`.
- `verify_audience` on Google / GitHub / Facebook / TestProvider; explicit
  `verifies_audience = False` on every provider that cannot.
- Boot checks, all gated on `AUTH_OAUTH_LOGIN`: **`W009`** (provider cannot
  verify — token-body refuses it), **`E008`** (can verify, nothing pinned —
  every token refused), **`W007`** (audiences inherited from `client_id`, not
  declared), **`W010`** (declared audiences this provider cannot check).
- `tests/test_oauth_audience.py` — 32 tests.

### Upgrading

1. Bump the floor: `stapel-core>=0.42.0`.
2. If your frontend posts provider access tokens to `POST /oauth/login/`,
   declare `OAUTH_ACCEPTED_AUDIENCES` for each provider it uses — including
   every per-platform client ID. `manage.py check` names what is missing.
3. Zoom (and Apple/Twitter/Yandex/VK/Sber) can no longer be used with the
   token-body endpoint. Move those buttons to the redirect flow, which is
   unchanged.
4. Providers registered by your own app keep working: `get_user_data` gained an
   optional `config` parameter and stapel-core calls one-argument
   implementations with one argument. Such a provider cannot verify an
   audience, so it refuses the token-body endpoint until it implements
   `verify_audience` and sets `verifies_audience`.

## [0.26.0] — 2026-08-24

### Security — a live session was authority over the recovery address

`POST /email/verify/` and `POST /phone/verify/` treated an authenticated
non-anonymous session plus one OTP delivered to a **new** address as authority
to rewrite the address already on the account:

```python
request_user.email = email          # otp/views.py, both channels, verbatim
request_user.is_email_verified = True
request_user.save()
```

The code proves the caller controls the new address. It says nothing about the
one the account had already verified — so whoever held a live session (a stolen
JWT, a borrowed unlocked phone, an XSS) could point the recovery address at
themselves and the real owner was locked out permanently, never having been
sent anything at the address they still controlled. The machinery that proves
the CURRENT authenticator — request-old → verify-old → `change_token` — lives
in the same file and was simply bypassed.

The line is now drawn where the proof is: **setting** a first authenticator is
one step, **replacing** a verified one is the change flow.

| Account state on that channel | `*/request/` and `*/verify/` for a different value |
|---|---|
| Nothing verified, or the same value | Works, single step → `MODIFIED` (unchanged) |
| A verified value, different from the new one | `403 error.403.change_requires_current` |

Both steps refuse, so no OTP is spent on a code that could not be applied.
Replacing a verified value goes through
`{email,phone}/change/instant/{request-old,verify-old,request-new,verify-new}/`
(or the delayed 14-day strategy for a channel the user has lost) — all of which
are unchanged and keep working. There is deliberately **no configuration axis**:
no deployment wants "a code to an address you chose rewrites the address you
did not".

### Security — the client IP was whatever the client said it was

`otp/views.py::AuthViewSet.get_client_ip` read `X-Forwarded-For` and took its
**leftmost** element. Behind the standard nginx recipe
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for` the proxy
*appends*, so that element is the caller's own text. Everything this module
keys on the client IP was therefore forgeable by rotating one header: the
`ANONYMOUS_RATE_LIMIT_PER_HOUR` guest-mint budget, the progressive OTP lockout,
and the IP written into `LoginAttempt`, `AuthAuditLog` and `UserSession` — the
last of which is what a user is shown as "where you signed in from".

Every hand-rolled read in the repo now goes through the one library seam,
`stapel_core.netintel.client_ip`:

- `otp/views.py::AuthViewSet.get_client_ip` (login attempts, lockouts, the
  guest-mint budget) — kept as an overridable method, reimplemented;
- `otp/views.py::AuthViewSet.me` (the unauthenticated-request diagnostic log);
- `otp/views.py::phone_delayed_initiate` / `email_delayed_initiate`;
- `mfa/views.py::delayed_initiate`;
- `sessions/services.py::_get_client_ip` (session rows + `AuditService`).

**Deployments must declare their proxy trust.** `client_ip` trusts
`REMOTE_ADDR` and nothing else until told otherwise, so behind a proxy with
nothing declared every caller now shares one rate-limit budget, one lockout
counter and one audit address — safe, but wrong. Say what the edge sets:

```python
# settings.py — ONLY if the proxy OVERWRITES this header on every request
STAPEL_NETINTEL = {"TRUSTED_PROXY_HEADER": "HTTP_X_REAL_IP"}
```
```nginx
proxy_set_header X-Real-IP $remote_addr;   # replace, never append
```

Two new system checks make the silence audible, because a silent wrong default
is what made this exploitable in the first place:

- **`stapel_auth.W005`** — the deployment declares it is behind a proxy
  (`SECURE_PROXY_SSL_HEADER`, `USE_X_FORWARDED_HOST`, `USE_X_FORWARDED_PORT`)
  but names no client-IP header.
- **`stapel_auth.W006`** — `TRUSTED_PROXY_HEADER` names `HTTP_X_FORWARDED_FOR`,
  a header proxies conventionally append to; pointing the setting at it behind
  an appending edge reintroduces the original defect one layer down. Silence it
  via `SILENCED_SYSTEM_CHECKS` once you have confirmed your edge replaces the
  header — so the fact that somebody checked is written down.

Also note: `sessions/services.py::_get_client_ip` used to skip private-looking
candidates in order to reach past the proxy, which is precisely what made it
read caller text. Session rows now carry `REMOTE_ADDR` (the proxy) until the
header is declared.

### Added

- `error.403.change_requires_current` (remediation `verify`), with `ru`/`es`
  catalogs and `docs/errors.*` regenerated.
- `stapel_auth.W005` / `stapel_auth.W006` in `checks.py`.
- `otp/views.py::_rewrites_a_verified_authenticator` — the shared predicate
  behind the four call sites (`{email,phone}_{request,verify}`).
- `tests/test_authenticator_rewrite_guard.py`, `tests/test_client_ip_trust.py`.

### Upgrading

- Hosts whose frontend implemented "change my email/phone" as
  `*/request/` + `*/verify/` must move that button to the change flow; the old
  call answers `403 error.403.change_requires_current`. First-time set is
  unaffected.
- Hosts behind a reverse proxy should add `STAPEL_NETINTEL['TRUSTED_PROXY_HEADER']`
  as above; `manage.py check` names the omission.

## [0.25.2] — 2026-08-24

### The contract promised six boxes for a four-digit code

A stand running mock OTP (`USE_MOCK_EMAIL_OTP`/`USE_MOCK_SMS_OTP` on,
`MOCK_OTP_CODE='0000'`) issued a four-character code and told the frontend, via
`GET /capabilities/` → `otp.email_code_length`/`phone_code_length`, that codes
are `OTP_LENGTH` (6) digits long. The frontend was doing exactly the right
thing — reading the contract instead of hardcoding — and drew six boxes for a
code that can only fill four. Nobody could log in.

The defect was not the number; it was that there were two of them. Generation
read `MOCK_OTP_CODE` (`otp/services.py::generate_code`) and the contract read
`OTP_LENGTH` (`oauth/services.py::AuthCapabilitiesService.get_capabilities`),
two independent computations of one fact that agreed only while the mock code
happened to be as wide as the setting.

**`otp.services.issued_code_length(channel, *, force_real=False)`** is now the
single source: the width this deployment ACTUALLY issues on that channel — the
mock code's width when that channel is mocked, `OTP_LENGTH` otherwise. Both the
generation path and `OtpMeta` consume it, and no third place computes it. The
mock arm of `generate_code` still returns `MOCK_OTP_CODE` verbatim, which is
what makes the function's answer true by construction rather than by agreement;
`force_real` (the admin escape hatch) asks for the real width without moving
the contract, which describes what an ordinary caller receives.

Consequences for a host: a deployment with mock OTP on now advertises the mock
code's width, so a capabilities-driven code input renders the right number of
boxes with no frontend change. A deployment with mocks off is unaffected —
`OTP_LENGTH` as before. `tests/test_otp_length.py` gates the property across
the whole mock × length matrix, not a sample: for every combination, what the
contract reports IS the length of the code the service hands out.

Also: `otp/constants.py` said `OTP_LENGTH` defaults to 4. It has defaulted to 6
since 0.21.0.

## [0.25.1] — 2026-08-24

### `last_login` was never written by anything in this module

Django stamps `User.last_login` from `update_last_login`, a receiver of the
`user_logged_in` signal that `django.contrib.auth.login` sends. Nothing here
uses session login: every flow in this module — password, each OTP verify,
OAuth, SSO, magic link, QR, passkey, TOTP challenge, login grant, the legacy
`/token/` endpoint — mints a JWT and sends no signal. So for every account
that authenticated through this library, a column the rest of Django (and
every host reading it) treats as "has this account ever signed in" stayed
NULL indefinitely.

It was not a hypothetical. A host's accounting page filtered
`last_login IS NOT NULL` and found nobody — while `auth_audit_log`, in the
same database, listed those users' logins with timestamps. The library was
recording the truth in its own table and lying in the one Django exposes.

**`sessions.services.stamp_last_login(user)`** is now the one place the
column is written, and the main caller is
`sessions.views._issue_session_tokens` — the choke point every full-session
path already funnels through (org-program §P13). That placement is the point:
a login flow added next year inherits the stamp by going through the gate it
must go through anyway, instead of having to remember a line. The two minters
that legitimately mint around the choke point (the guest-promotion re-mint in
`password/views.py::change_otp_verify`, the QR `login_request` confirm) call
it directly, and `tests/test_last_login_stamp.py` gates that with an AST scan:
a new bypassing minter that does not stamp fails the build.

Two smaller things fall out of having one place:

- **Token refresh does not stamp.** Presenting a live refresh token proves a
  session is still alive, not that anyone authenticated; stamping there would
  quietly redefine the column as "last request by a logged-in browser". The
  exclusion is pinned by a test so it cannot be "fixed" by someone reading
  the refresh path on its own.
- **A challenge is no longer recorded as a login.** Password login used to
  stamp by hand *before* its TOTP step-up and first-login branches, so an
  account that got a challenge and no session came out looking like it had
  signed in. The stamp now sits downstream of every branch that can still
  turn the request away. The other hand-written stamp, on the legacy
  `/token/` endpoint, is gone the same way — it was why that one endpoint
  told the truth and no other did.

### The accounts that already logged in

`0020_backfill_last_login_from_audit_log` fills the historical NULLs from the
evidence the module had all along: the latest successful-login row per user
in `auth_audit_log` (`login_success`, `sso_login`, `oauth_login`, `qr_login`,
`totp_login`, `passkey_login`, `magic_link_used`, `login_grant_used` — the
verbs frozen at migration time, so later edits to `AuthEventType` cannot
change what a shipped migration means).

NULLs only, and no row means no stamp: an account with no successful-login
event stays NULL, because NULL is the honest answer to "we have no evidence
this ever happened" and substituting `date_joined` would turn a knowable gap
into a plausible lie. Keyset-paginated in batches of 1000, so it is bounded
on a user table of any size. Backwards is a no-op — once written, a
backfilled stamp is indistinguishable from a real one, so "undo" could only
destroy data.

No schema change, no API change: `docs/schema.json` is byte-identical.

## [0.25.0] — 2026-08-23

### `auth: alive=false` — the one module in the fleet that answered no probe

stapel-gdpr's owners-health board has said `auth: alive=false` in production
for as long as it has existed, and every part of that was true: liveness is
answered by the subscriber that *erases*, and stapel-auth had none. It was a
declared data owner, its in-process provider really did erase, and it was
the last module in the fleet with no `gdpr.owner.probe` handler — so the one
store that holds everybody's credentials was also the one the board could
not vouch for.

**The first migration onto `stapel_core.gdpr.register_gdpr_owner`**
(stapel-core 0.35.0, hence the floor bump to `>=0.35.0`). The protocol is
not re-implemented here — none of it. `apps.ready()` registers the owner and
hands over one callable:

```python
register_gdpr_owner("auth", ["account"], erase_subject)
```

and core subscribes `gdpr.erasure.requested` (erase → `gdpr.section.erased`
with `counts` and the derived `receipt_id`, inside the erase's transaction),
`gdpr.owner.probe` (→ `gdpr.owner.alive {owner, subject_types}` from the
same module), and the deprecated `user.deleted`, which runs the same erase.
Contracts documented in `schemas/consumes/` and `schemas/emits/`.

### Auth hosts stapel-gdpr — so both receipt paths run in one process

Auth is not an ordinary owner: it is the service the orchestrator itself
lives in, so a single account erasure now runs the comm subscriber **and**
the in-process provider the orchestrator walks, and the local self-receipt
(`_record_local_receipts`) sits beside the receipt the subscriber emits. Two
paths to one `ErasurePart` is exactly the shape that produces a double
receipt, and a receipt is the thing an erasure is finalized against.

It does not double-receipt, and that is now pinned rather than assumed:
`mark_section_erased` excludes parts already `done` and the local pass skips
them, so whichever path arrives second changes nothing —
`tests/test_gdpr_owner.py::test_hosting_gdpr_in_process_writes_exactly_one_receipt`
drives a real `execute_deletion` with synchronous in-process comm, counts
every write that actually flips a part to `done`, and asserts there is
exactly one — the subscriber's, with its measured counts, not overwritten by
the later path's zeroes. A redelivered request finds the part done and
leaves `receipt_id`, `receipt_at` and `counts` untouched.

### One erasure, two callers — and it now erases three tables it forgot

The erasure moved out of `gdpr.py` into `erasure.py: erase_subject(subject_type,
subject_key, workspace_id)` — idempotent, returning what it removed per
model (`{"sessions": 1, "passkeys": 1, ...}`), `None` for a subject type
this module does not claim. The provider's `delete()` and the comm
subscribers both call it, so a monolith and a fleet erase the same rows the
same way; `AuthGDPRProvider.export()` and the `_user_identifiers` /
`_store_reregistration_hashes` seams are unchanged.

Routing it through one counted function is what exposed the gap: three
tables were never erased at all —

- `LinkedOAuthAccount` — the person's Google/GitHub user ids, plus the email
  and display name those providers reported;
- `StaffRoleAssignment` — a staff role left standing on an erased account;
- `VerificationPreference` — their step-up preferences.

Nothing cascaded them away either: the default primary-identity strategy is
`anonymize`, which keeps the user row. They are erased now and counted in
the receipt. A receipt that certifies an erasure while a provider's id for
the person stays joinable is worse than no receipt at all.

Also: the subject key is no longer stringified on its way to the ORM. The
fleet's user pk is a UUID and other deployments' is an integer; `str()`
around an integer pk turns a valid key into an unparseable one, and an
unparseable key is — correctly — never receipted.

### Docs — contract regenerated against stapel-gdpr 0.5.2

The contract harness mounts `stapel_gdpr`, whose 0.5.2 (its own OpenAPI, for
the frontend pair) moved three paths auth emits: `dsar`,
`user/account/close/status` and the added `internal/export/{request_id}/part-ready`.
Regenerated `docs/{schema,flows,errors,capabilities,llms.txt}` + `README.md`.
The `test_matches_monolith_auth_slice` gap carried from 0.24.1 is unchanged
and still local-only (CI does not check the monolith sibling out).

## [0.24.1] — 2026-08-23

### Docs — contract regenerated against stapel-gdpr 0.5.1

The contract harness mounts `stapel_gdpr`, and gdpr 0.5.x (entity-scoped
erasure, DSAR intake, owner health) had gone unreflected: `docs/schema.json`
was missing the six paths gdpr 0.5 added — `erasures`, `erasures/{id}`,
`me/erasures`, `dsar`, `dsar/{id}`, `owners/health` — plus their error keys,
so `test_contract_has_no_drift` and `test_matches_monolith_auth_slice` were
red. Regenerated `docs/{schema,flows,errors,capabilities,llms.txt}` +
`README.md` against stapel-gdpr 0.5.1 (PyPI latest); no source changes.

`docs/errors.{en,es,ru}.md` regenerated in step (the new gdpr-owned error
keys are covered by gdpr's own translation catalogs, not auth's — no
`translations/errors.*.json` changes were needed).

### Known gap — carried, not introduced

`test_matches_monolith_auth_slice` still fails locally (only when the
sibling `stapel-example-monolith` checkout is present; CI does not check it
out, so this does not gate publishing): the `/auth/api/v1/gdpr/schema/`
path's `IsStaffUserForSwagger` vs `AllowAny` permission description differs
from the monolith's aggregate. That path's content is byte-identical before
and after this release's regen, so the drift is pre-existing and orthogonal
to the gdpr catch-up — most likely `drf-spectacular`'s settings singleton
freezing to library defaults before the single-module codegen harness
configures Django (`_codegen.py`'s own comment already flags this as
fragile), which the stapel-core 0.28→0.34 pin jump appears to have broken
parity on. Left for a follow-up that touches `_codegen.py`'s settings
freezing order, out of scope for a contract-artifacts-only patch.

## [0.24.0] — 2026-08-22

### Added — the user projection: a service can now hold a row for a user it has never met

Every Stapel service keeps its own `users` table, and until now exactly one
thing filled it: `JWT_CREATE_USERS_FROM_TOKEN`, which materialises a row for
*the subject of the token being verified*. One user per request — the one
holding the token. Any flow that **names a second user the service has never
seen** therefore had nothing to hang a foreign key on. stapel-chat's
`participant_ids` is the case that surfaced it: a buyer opening a thread with
a seller who has never opened chat inserts a `ConversationParticipant` whose
`user_id` matches no local row, the insert dies on a foreign key violation,
and a well-formed request gets a bare 500. The same hole is under every
assignee, recipient and mention in the fleet.

The fix is an owner-emitted projection, not N services inventing user rows on
demand (that is the same disease with more mirrors, each with its own truth,
each outliving the account it copied). Auth now publishes its identity rows
as facts, and ships the consumer that applies them:

- **`user.created` / `user.updated`** (`events.py: UserProjectionPayload`,
  `schemas/emits/`), emitted through the transactional outbox by a
  `pre_save`/`post_save` observer on `AUTH_USER_MODEL` (`user_projection.py`,
  wired in `AppConfig.ready`). By observer and not by call site because a
  user row is born in at least eight places here — OTP verify, password
  register, OAuth resolve, SSO, `auth.provision_user`, the login-grant mint,
  `POST /anonymous/`, `POST /admin-users/` — plus every host's own
  `createsuperuser`, data migration and management shell. A fact stream that
  foreign keys depend on cannot be maintained by remembering to call
  something. A re-save that changes nothing, and any write whose
  `update_fields` cannot touch a projected field (`update_last_login`, the
  hottest write in the module), emit nothing and cost no query.

- **`stapel_auth.projection`** — the consumer, a Django app with no models
  and no migrations that a service adds to `INSTALLED_APPS` (the app, never
  `stapel_auth` itself, so no auth tables land in a consumer's database).
  The two topics are ordinary Actions, so an existing `manage.py
  consume_actions` worker picks them up with nothing new to run. The handler
  is inert wherever `JWT_CREATE_USERS_FROM_TOKEN` is `False` — the switch by
  which the identity owner already declares that its `users` table is the
  original, not a copy.

What keeps the two writers from drifting is that they are the same two
functions. The payload is `serialize_user_to_jwt_data(user)` verbatim — the
function that builds the claims a shadow row is otherwise made from — and the
consumer applies it with `get_or_create_user_from_jwt`, the function the JWT
middleware applies a token with. Adding a claim to one adds it to both, and
the schemas are `additionalProperties: false` so adding one to neither fails
loudly at the first emit. Idempotency comes from the same place: the
materializer is a get-or-create that field-syncs, so a redelivered event, a
full replay, and a row this service already minted from a JWT all end in one
row with the same values.

- **`manage.py emit_user_projection`** (`--since`, `--dry-run`;
  `user_projection.replay()` programmatically) re-announces existing accounts
  as `user.created`. The observer only sees writes made after it exists, so
  without this the fix would read "*new* users can be named in a chat". It is
  also the repair for a `QuerySet.update()`, the one write model signals
  cannot see.

Unlike `user.registered` — a milestone, deliberately swallowed on failure so
a signup never depends on a listener — `user.created` commits with its row or
not at all: an account whose birth nobody recorded is exactly the silent
defect this closes. That couples the user write to a *database* write, not to
a broker; the outbox row lands in the same transaction and delivery is
somebody else's retry.

`user.updated` carrying `is_active: false` is a suspension and never an
erasure: `user.deactivated`/`user.reactivated` (#92) still carry the
administrative transition, and GDPR removal is still `user.deleted`. Deletion
is not part of this stream.

## [0.23.0] — 2026-08-17

### Fixed — the device a QR signs in could not use what it was handed

`GET /qr/{key}/status/` answered a fulfilled `login_request` with a JSON token
pair and nothing else. That is enough for a native/bearer caller and useless to
a cookie-mode browser front end — `@stapel/auth-react`'s default, where the
client attaches no bearer header at all by contract. Such a front end received
a real grant it could not spend on a single subsequent request: its own user
lookup went out with no credential, was refused, and the delivered session was
dropped without a word on either device. Every other flow that signs a browser
in over a plain response sets the JWT cookies (`/qr/{key}/scan/`, magic link,
SSO, OAuth); this one now does too, plus the non-httponly `stapel_auth_hint`
that accompanies every cookie-minted session. The JSON pair is unchanged, so
bearer callers see no difference.

The same handler recorded the polling device's session inside a bare
`except Exception: pass`. A session row or audit line that fails to write is a
real failure of that request; it is now logged (`logger.exception`) instead of
being unfindable afterwards.

### Fixed — the two halves of `/qr/{key}/scan/` named two different sign-in pages

A `login_request` scanned by a browser with no session redirected to
`/sign-in?redirect=…`, while the account-conflict branch of the same view — and
the sign-in route the pair's own nav manifest declares (`@stapel/auth-react`'s
`auth.login`) — say `/login`. One of the two was therefore always a
fall-through into whatever the host's catch-all does, and a redirect to a route
that does not exist fails nowhere, so it stayed quiet. Both halves now name
`/login`. Hosts that really do serve the sign-in screen at `/sign-in` need a
redirect from it, or the route renamed.

## [0.22.1] — 2026-08-16

### Fixed — the suite CI runs and the suite we run were two different suites

`0.22.0` was green here and red in CI: 18 failures, all of them the shape of
state carried between tests — a `429` where a `200` belonged, a stale-code
`MISMATCH` where `NOT_FOUND` belonged, a `change_token` that was never minted.
Nothing was wrong with the codes. The autouse fixture that empties the cache
around every test lived in the repo-root `conftest.py`, and CI runs
`pytest --pyargs stapel_auth.tests`, where collection is rooted at the *package*
directory: test node ids start at `test_*.py`, the repo root is not an ancestor
of any of them, and its fixtures reach nothing. The file is still imported,
which is what kept the hole quiet.

That mattered here and not before because `0.22.0` is the release that moved
one-time codes out of their tables and into the cache-backed TTL store. The
database rolls back between tests; the cache does not. The move turned a
harmless asymmetry into eighteen failures.

The harness now lives in `tests/conftest.py`, the one conftest both invocation
styles load, and the root file is a path-only shim with no definitions at all —
`tests/test_harness_isolation.py` fails if anything is added back to it. Two
further consequences of the same split are closed with it: `ROOT_URLCONF`
depended on which `pytest_configure` won a race (bare vs mounted urlconf), and
the `sys.path` de-shadowing that keeps `import openid` off the repo-local
`openid/` directory now runs where it is needed rather than relying on that
race. No library code changed.

## [0.22.0] — 2026-08-16

### Removed — the OTP tables; codes live in a TTL store

`PhoneVerification` and `EmailVerification` are gone, along with their tables,
their admin pages and `SecurityService.cleanup_expired_verifications`. One-time
codes now live in `stapel_core.verification.codes.OneTimeCodeStore` (core
0.28.0, the new floor): hashed, TTL-scoped, and swept by nothing because
nothing accumulates.

The tables were wrong in two ways. They held the code **verbatim**, so one read
of that table — a dump, a backup, a support query, an injection elsewhere —
authenticated as any account with a pending code. And they held it **after it
stopped meaning anything**, which is why they needed a sweeper: a job a host
merges into its own beat schedule, or forgets to. Migration `0019` drops both.
No data migration is owed and none is offered: every row is a one-time code
with a ten-minute life, so the set worth carrying is empty before any deploy
finishes.

### Changed — absence and wrongness are different facts

Presenting a code with nothing waiting for it used to answer `invalid_code`.
It now answers `error.400.code_expired`, reworded to say what actually
happened: **"The wait for your code expired. Please sign in again."** An
expired wait is not a refusal, it is an invitation to start over, and
rendering it as "invalid code" tells a user they made a mistake when the
system merely stopped waiting. This also covers the case a cache restart
produces — Redis is not durable, every pending code dies with it, and the
message is already true for that too.

The email path spent a hardcoded **7** guesses while `OTP_MAX_ATTEMPTS` said
5; both paths now read the setting. The resend cooldown and
`OTP_RATE_LIMIT_PER_HOUR` moved to the store with their semantics intact (the
hourly window still rolls; it is not a bucket that resets on the hour), and
the attempt budget now lives *inside* the code's own entry, so a fresh code
always arrives with a fresh budget and a spent budget cannot outlive the code
it killed.

### Added — `error.503.verification_unavailable`

The login path fails **closed** when the store cannot answer, and says so:
*"We could not check your sign-in right now. Please try again in a moment."*
It is returned by the OTP verify endpoints and by `LockoutService.check`,
which previously let a cache outage escape as an unhandled 500. Neither may
render as a wrong code or a lockout: an unanswerable question has no verdict
in it, and "we could not ask" is not "you may not".

## [0.21.1] — 2026-08-15

### Changed — `stapel-core` floor raised to 0.26.0

`docs/errors.json` carries an `owner` per entry, and only stapel-core 0.26.0
emits it. The floor stayed at `>=0.24.0`, so a consumer resolving an older
core regenerated an artifact without `owner` and the drift gate went red —
the field was declared but never required. The floor now matches the
artifact that is committed.

## [0.21.0] — 2026-08-14

### Changed — the gdpr error rows come from their owner now

`stapel-gdpr` 0.4.0 ships `translations/errors.{ru,es}.json` for the ten
`error.*.gdpr.*` keys it owns, so this module stops carrying a copy of seven of
them and reads all ten from the owner instead:

* `translations/errors.{ru,es}.json` lose the seven pre-ownership-scoping gdpr
  entries (byte-identical to what the owner now publishes — the `foreign`
  finding `check_translation_catalogs` raises the day the owner ships the
  language), and `translations/.state.json` loses their provenance rows.
* `docs/errors.{en,ru,es}.md` grow from 127 to 130 rows: the co-mounted
  registry gained `error.403.gdpr.account_closed`,
  `error.410.gdpr.download_consumed` and `error.503.gdpr.closure_unavailable`
  in the 2026-08-11 GDPR wave. They render in Russian and Spanish rather than
  as `_(en)_` fallbacks because stapel-translate 0.6.1 added those three
  strings to the curated builtin corpus and the owner seeded its catalog from
  it.

No behavior change here: the runtime already merged every installed app's
catalog, so only the reference doc and the write-side duplication move.

### Changed — requires stapel-core >= 0.24.0

The floor moved from `0.23.1` to `0.24.0`. It is a hard floor, not a courtesy
bump: the AUTH-01 fix lives in core (`EmailAuthBackend` compares the secret
instead of resolving a user by email), and the regression gate shipped here
imports `stapel_core.django.auth_backend_checks`, a module that does not exist
before 0.24.0. Installing this release against an older core fails at import,
which is the honest outcome — an older core is the vulnerable one.

Two of core's moved defaults reached into this module, and both are fixed here
rather than pinned around:

* **The `stapel_auth_hint` cookie was left non-Secure next to a Secure refresh
  cookie.** `hint_cookie.py` kept its own copy of core's cookie defaults
  (`JWT_COOKIE_SECURE`, fallback `False`); core 0.24.0 turned that setting on
  by default, so a deployment that never declared it started sending a
  TLS-only session cookie accompanied by a hint cookie readable over plain
  HTTP — precisely what the module promises cannot happen. The attributes are
  now read off the refresh cookie already on the response instead of being
  re-derived, so the promise is structural and no future default can split the
  pair again. `httponly=False` stays the one deliberate difference.
* **Comm payload schemas are enforced by default** (`STAPEL_COMM`
  `VALIDATE_SCHEMAS` used to follow `settings.DEBUG`). A malformed
  `first_login_policies` — a bare string, an unknown member — is therefore
  refused at the comm boundary and never reaches `auth.provision_user`,
  `auth.apply_first_login_policies` or `auth.admin_reset_password`. The
  handlers' own guards still hold for a deployment that opts out, so the
  suite now pins both layers: the schema refusal, and the structured
  `{"error": error.400.bad_request}` with validation off.

### Security — permissive defaults closed (upgrade notes)

Every item below changes a DEFAULT. The safe value is now what you get without
saying anything; the permissive value is available, but only as an explicit
act. Read this section before upgrading a running deployment.

**`POST /token/` no longer bypasses the password-login gate, the TOTP step-up
and the lockout counter.** The legacy token endpoint was registered with an
empty gate tuple ("always on") and its view consulted no setting, so it served
the same credential trade as `POST /password/login/` while ignoring all three
answers that path respects: `AUTH_PASSWORD_LOGIN` (`False` on stock defaults —
a deployment that never turned password login on had it fully open here),
`PASSWORD_LOGIN_STEP_UP` (`True` — the dedicated path mints a TOTP challenge,
this one minted the session, an MFA bypass for every TOTP-enabled account) and
`LockoutService` (no counter, no throttle, no captcha — an unlimited
password-guessing oracle).

* **New setting `STAPEL_AUTH['AUTH_LEGACY_TOKEN_LOGIN']`, default `False`.**
  While it is off, `POST /token/` answers `403`. To keep the endpoint, set it
  to `True` **and** keep `AUTH_PASSWORD_LOGIN` on — the alias is refused
  whenever password login itself is off.
* **Behavior change when it is on:** the endpoint now applies the same lockout
  as `/password/login/` (shared counter, keyed on the same identifier, `423`
  once the threshold is crossed) and the same TOTP step-up. A TOTP-enabled
  account therefore receives a `TOTPChallengeResponse`
  (`status=TOTP_REQUIRED`, `challenge_token`) with HTTP 200 instead of a token
  pair; finish it at `POST /totp/challenge/verify/`. A client that reads
  `access` unconditionally will fail loudly rather than silently skipping the
  second factor. `PASSWORD_LOGIN_STEP_UP=False` opts out of the step-up on
  both paths, as before.
* The route also moved out of the always-on `sessions` gate entry into its own
  `legacy_token` entry, so a host assembling its own URLconf from the
  factories gets no `/token/` route unless the setting is on. `/token/refresh/`
  and the `/sessions/` management endpoints are unaffected and stay always-on.
* `/token/` is deprecated: it is an alias of `POST /password/login/` kept for
  clients pinned to the token-pair response shape. New deployments should use
  the dedicated path and leave this setting alone.

**SSO: what the assertion does not say is no longer read as consent.** Four
`absent ⇒ accept` branches in `sso_service.py` now refuse, each with its own
named opt-out so a deployment flips only the one its IdP forces:

* an assertion with no `Conditions` (or a `Conditions` with no `NotOnOrAfter`)
  has no validity window and never expires — refused.
  **`STAPEL_AUTH['SAML_REQUIRE_CONDITIONS']`, default `True`.**
* an assertion with no `AudienceRestriction` is addressed to nobody in
  particular, so an assertion the IdP minted for a DIFFERENT service provider
  was accepted here — refused.
  **`STAPEL_AUTH['SAML_REQUIRE_AUDIENCE']`, default `True`.**
* a response with no `InResponseTo` answers no request of ours, so the
  single-use request-id correlation has nothing to bite on (IdP-initiated
  login CSRF) — refused. Deployments that really run IdP-initiated SSO (a tile
  in the IdP's app dashboard) must now say so:
  **`STAPEL_AUTH['SAML_ALLOW_IDP_INITIATED']`, default `False`.**
* an SSO login could take over an EXISTING local account purely because the
  email string matched — no `email_verified` is checked anywhere on the OIDC
  path, and an IdP is free to assert any address, including the deployment's
  own admin@. An existing account is now claimed only when the user already
  holds a membership in that org, or the address is inside the org's
  configured `domain` (a staff-only, org-unique field). Otherwise the login is
  refused (`?error=sso_invalid_response`) and the account is left alone.
  **`STAPEL_AUTH['SSO_LINK_EXISTING_BY_EMAIL']`, default `False`,** restores
  the old wholesale behavior. Just-in-time provisioning of a NEW account is
  unchanged. **Upgrade note:** set `Organization.domain` for every org whose
  members already have accounts here — the field used to be decorative for
  login and is now load-bearing.

**Permission allowlists are deny-by-default.** `PasswordViewSet` and
`QRAuthViewSet` resolved permissions from a list of AUTHENTICATED actions and
answered `AllowAny` for everything else, and `AdminUserViewSet` declared
`AllowAny` at class level with the staff/service-key check written inside
`create_user`'s body. No endpoint was actually open — every action that
existed was classified — but the cost of adding one was "public". The lists
are inverted now (they name the PUBLIC actions; anything unlisted needs a
session, plus `DenyEnrollOnly`), matching the shape `TOTPViewSet` and
`PasskeyViewSet` already had, and the admin broker carries the new
`stapel_auth.permissions.IsStaffOrServiceAPIKey` at class level. No setting:
there is no deployment for which "an action nobody classified is public" is
the right answer. The refusal body and status for `POST /admin-users/` are
unchanged (structured 403, not DRF's 401).

**Guest minting is capped.** `POST /anonymous/` is unauthenticated by design
(`AUTH_ANONYMOUS`, still on by default — a guest session carries no
privileges, and turning it off would silently break every guest flow in the
fleet) and every call created a real `User` row plus a JWT, with a
caller-supplied `device_id` as the only dedup: no captcha, no throttle, no
counter. **New setting `STAPEL_AUTH['ANONYMOUS_RATE_LIMIT_PER_HOUR']`,
default `20`** — new guests per client per hour, `429` beyond it, `0`
disables the cap. Reusing an existing guest session (same `device_id`, or
presenting the anonymous JWT) costs nothing, so the legitimate flow is
untouched; raise the number if your deployment fronts many guests behind one
NAT.

**`OTP_LENGTH` now defaults to `6`** (was `4` — a 10⁴ space that
`OTP_MAX_ATTEMPTS` and `OTP_RATE_LIMIT_PER_HOUR` narrow but do not enlarge).
Set `STAPEL_AUTH['OTP_LENGTH'] = 4` to keep short codes. `MOCK_OTP_CODE`
still defaults to `'0000'`; mock mode is a development affordance and its
length has never had to match.

**The hourly limits in `conf.py` are consumed rather than decorative.**
`OTP_RATE_LIMIT_PER_HOUR` (default `3`) and `MAGIC_LINK_RATE_LIMIT_PER_HOUR`
(default `3`) shipped as documented caps that no code read: OTP sends were
throttled only by `OTP_RESEND_COOLDOWN` (a gap between sends — 120 codes an
hour to one address at the default 30s), and `MagicLinkService` used a
hardcoded `RATE_LIMIT = 3` that ignored the setting. Both are wired now, per
identifier, `0` disables. **Upgrade note:** if you were relying on more than
three OTP sends per hour to one address, raise
`OTP_RATE_LIMIT_PER_HOUR` — the shipped value is now enforced.

### Security — the 2026-08-11 audit's authentication findings

**AUTH-01 — a wrong password was a password.** The legacy `POST /token/`
endpoint authenticates through `django.contrib.auth.authenticate()`, and the
deployment wired `stapel_core.django.jwt.session.EmailAuthBackend`, which
resolved a user by email and returned it without comparing a secret. The
backend is fixed in stapel-core; what lands here is the regression gate that
would have caught it — `tests/test_legacy_token_credentials.py` wires the real
backend stack (this suite's settings never did, which is why the deployed
configuration was the one nobody exercised) and asserts that every password
alias refuses a wrong nonempty password with no token, no cookie and no
session row, and that the stack passes core's `stapel_auth_backends` boot
check.

**AUTH-02 — a forged refresh token bought real tokens.** `POST
/token/refresh/` decoded the submitted token with `verify=False`, trusted its
`user_id`/`jti`, signed a fresh pair, and only then asked the session table
whether that was legitimate. Verification now comes first — signature,
algorithm, expiry, issuer, audience — followed by a token-type check (an
access token is signed by the same key and is not a refresh credential). A
token whose jti no `UserSession` tracks is refused instead of being read as a
pre-session-tracking legacy token, which is the state a forgery lands in;
`STAPEL_AUTH['ALLOW_UNTRACKED_REFRESH']` (default `False`) re-opens that door
for a deployment that needs it as a migration aid.

**AUTH-03 — a magic link walked past TOTP.** `magic_link/views.py` asked
`getattr(user, "totp_enabled", False)` — an attribute the user model does not
have, so the default answered "no second factor" for every TOTP user. It asks
`TOTPService.is_enabled(user)` now, and so does the second copy of the same
expression in `mfa/views.py`. `tests/test_user_attribute_probes.py` closes the
shape rather than the two instances: every string-literal attribute this
package probes on a user object must exist on the configured user model.

**AUTH-04 — password reset was an admission nobody admitted to.** Both reset
verify endpoints called the low-level mint directly, so a disabled account
walked in, a first-login obligation was skipped, and the session that came out
was untracked. Both go through `_issue_session_tokens` on the new
`SessionPath.PASSWORD_RESET`, as does the legacy `/token/` endpoint, which had
been running the admission predicate by hand and minting around the
choke-point.

**AUTH-05 — revocation that failed quietly, rotation that raced.** A failed
`SessionService.revoke_all` during a password change was logged and swallowed,
reporting a recovery that had not happened; it propagates now. Refresh
rotation reads its session row `select_for_update` inside the transaction that
writes it, and looks it up by `(jti, user)` so one user's jti cannot rotate
another's session. Changing a password with the current one revokes every
*other* session — the reaction to a suspected compromise no longer leaves the
attacker logged in — while sparing the session the request is made from.

### Notes

- `tests/test_contract.py::test_matches_monolith_auth_slice` is red again, and
  as in 0.14.6 it is not this library's emission that is wrong. Declaring the
  real permission on `AdminUserViewSet` changed what `PermissionAwareAutoSchema`
  renders into the description of `/auth/api/v1/admin-users/`: it no longer
  claims `**Permissions:** AllowAny` for an endpoint that was never actually
  open. `docs/schema.json` here was regenerated to match; the sibling
  `stapel-example-monolith` aggregate it is byte-compared against was not, so
  the stale half is the one still advertising the old string. Regenerating that
  aggregate closes it with a zero diff. Module CI is unaffected — the test is
  skipped when the monolith sibling is absent, which is every CI run — so this
  is a workspace-only gap, recorded here rather than left for someone to
  rediscover.

- `tests/test_error_i18n.py::test_error_reference_matches_a_fresh_regeneration`
  is red for a cross-repo reason worth stating exactly, because the shape
  invites misattribution. `docs/errors.{en,ru,es}.md` render every key in the
  registry of the harness instance, and that instance co-mounts stapel-gdpr;
  the gdpr security wave adds three keys (`error.403.gdpr.account_closed`,
  `error.410.gdpr.download_consumed`, `error.503.gdpr.closure_unavailable`),
  which is the 127 → 130 difference the byte comparison reports. Regenerating
  the reference here does not close it: the other seven `gdpr.*` strings are
  translated in the shared `stapel-translate` builtin corpus, these three are
  in no corpus at all, so a regeneration writes `_(en)_` fallback rows into the
  ru/es references and turns `test_error_docs_exist_for_every_language` red
  instead. The fix belongs where the strings do — the three texts join the
  builtin corpus (or stapel-gdpr starts shipping its own catalogs, as the
  ownership rule in stapel-core 0.22.0 would prefer) — after which
  regenerating here closes both. Neither `docs/errors.json` nor the contract
  triad is affected; those carry all 130 keys and `make contract-check` is
  clean.

## [0.20.2] — 2026-08-10

### Fixed — this module translates only the keys it owns

`translations/errors.{ru,es}.json` each carried 41 verbatim copies of the
cross-cutting keys stapel-core owns (`error.404.not_found`,
`error.400.field.*`, the verification and captcha keys, …). Not one was an
intentional reword — the coverage gate demanded them, because before
stapel-core 0.22.0 the canon it checked was the whole in-process registry.
Core ships those catalogs itself now and the loader merges them, so the copies
were a second, drifting shadow of a text this module does not answer for, and
the gate (`test_catalog_gate_green`) correctly went red on them. That red is
what blocked every tag in this repository.

ru 128 → 87 keys, es 127 → 86. What this module still answers for — every key
it owns, in every target language — is what
`test_every_language_covers_every_key_this_module_owns` now checks, scoped
through `owned_keys` / `owner_of_dir`.

The reference does not move: `docs/errors.{en,ru,es}.md` regenerated after the
deletion are **byte-identical** to the ones regenerated before it, because
stapel-core 0.23.1 resolves a key this module does not own from its owner's
catalog (`module_catalog`). Verified as bytes, not asserted as intent — and
`test_error_reference_matches_a_fresh_regeneration` now keeps it that way, so a
committed reference can never again be green while being unreproducible.

The `stapel-core` pin moves to `>=0.23.1` accordingly: with an older core these
pruned catalogs would resolve to English at runtime.


## [0.20.1] — 2026-08-09

### Added — Spanish ships as a language of the library, not as a host override

`translations/errors.es.json` (127 keys) + `docs/errors.es.md`, generated by the
same contour that produces Russian — no hand-written JSON, no product-side
override file. 111 values are lifted verbatim from the curated
`stapel-translate` builtin corpus (`origin: seed:stapel-builtin`), which is what
"clients don't spend tokens" means in practice: the corpus was paid for once.
The remaining 16 are machine translations of this module's own keys, recorded
`origin: llm` — **unreviewed**, and counted as such by the gate now that
stapel-core 0.20.1 stopped treating a curated corpus as human sign-off. Nobody
has read these; `translate_catalogs --approve` is the state transition that
changes that, and it has not been run.

Register and terminology follow the corpus rather than being invented per
module: informal *tú* address, *espacio de trabajo*, *llave de acceso*, *nombre
para mostrar*.

The harness in `tests/test_error_i18n.py` is now language-generic — a language
is a tag in `LANGUAGES` plus whatever the corpus does not carry, and the
catalog, the provenance sidecar, the reference page and the gate all follow.
Adding the next language is not a second copy of this work.

### Packaging

`translations/*.json` was already declared here (this module was the wave-1
pilot), so the Spanish catalog ships with the wheel as the Russian one does.
The four sibling modules that carried catalogs without declaring them are fixed
in their own releases.

## [0.19.1] — 2026-08-02

### Packaging / contract

- `docs/llms.txt` — the fifth contract artifact — is now emitted, drift-gated
  by `make contract`/`contract-check`, and badged in the README. stapel-auth's
  render (~7261 tokens) exceeds the generator's default 4000-token budget; the
  ceiling is deliberately raised to 8000 for this module rather than trimming
  intent/summary lines to fit.
- `docs/llms.txt` is now listed in `package-data` so it actually ships in the
  wheel (it was being emitted and gated but not packaged).
- Badge canon + Python 3.14 classifier added to `pyproject.toml`/README.

## [0.19.0] — 2026-08-02

### Регистрацию наконец можно закрыть, оставив вход (#86)

`AUTH_EMAIL_REGISTRATION`, `AUTH_PHONE_REGISTRATION`,
`AUTH_OAUTH_REGISTRATION`, `AUTH_SSO_REGISTRATION` существовали с самого
начала, публиковались наружу как `can_register` — и **выключить их было
нельзя**. Проверка стояла не там: на ручке запроса кода и через «и».

```python
# было, otp/views.py: email_request
if (not auth_settings.AUTH_EMAIL_LOGIN
        and not auth_settings.AUTH_EMAIL_REGISTRATION):
    return error_403_forbidden()
```

Отказ срабатывал, только когда канал выключен **целиком**. Ровно в той
конфигурации, ради которой флаг и заводился — вход открыт, регистрация
закрыта — ручка принимала любой адрес, слала код, а `email_verify` делал
безусловный `User.objects.create`. У телефона то же самое. OAuth и SSO
свои оси не читали вообще. Флаг был табличкой на двери, которую никто не
запирал.

- **Гейт переехал туда, где аккаунт создаётся.** Новый модуль
  `registration.py` — одно место, решающее, можно ли родить учётку;
  сквозь него проходят ВСЕ пути создания: OTP почта и телефон (и свежий
  аккаунт, и промоушен гостевой сессии), `_resolve_oauth_user` (обе
  ветки — и промоушен, и создание), JIT-провижининг SSO. Существующий
  пользователь входит ровно как раньше по всем путям: вход — это не
  регистрация, как и смена собственной почты авторизованным.
- **Двери хозяина не тронуты** — иначе развёртывание с выключенными
  осями осталось бы вообще без способа завести аккаунт:
  `auth.provision_user`, `POST /admin-users/` (сервисный ключ или staff),
  обмен login-гранта, выписанного доверенным эмитентом. Гостевая сессия
  (`POST /anonymous/`) — не аккаунт, у неё своя ось `AUTH_ANONYMOUS`;
  а вот её промоушен в настоящую учётку — регистрация, и он под гейтом.
- **`AUTH_REGISTRATION_CLOSED_BEHAVIOR`** — отказ только незнакомым
  адресам превращает OTP-ручки в **оракул существования аккаунта**:
  перебором выясняется, кто заведён в организации. Три честных поведения,
  и у каждого своя цена, поэтому это настройка, а не переписывание:
  `silent` (**умолчание**) — ответ незнакомцу и участнику побайтово
  одинаков, просто код незнакомцу не доставляется; запись, кулдаун и
  блокировка создаются как обычно, так что даже 429 не становится
  побочным каналом, а сохранённый код в мок-режиме перестаёт быть
  публичной «0000». Оракула нет; цена — человек с опечаткой в адресе
  ждёт письмо, которого не будет. `request` — 403
  `error.403.registration_closed` сразу на `*/request/`: самое понятное
  сообщение и полный перебор. `verify` — код уходит, отказ на
  подтверждении: перебор И письма незнакомцам, зато минимальная разница
  с поведением до #86. Неизвестное значение падает в закрытый конец
  (`silent`), а не в открытый.
- OAuth и SSO отказывают названно (403 / редирект
  `?error=registration_closed`): чтобы узнать «этот гугл-аккаунт здесь не
  заведён», надо уже владеть этим гугл-аккаунтом — перебирать нечего.
- Новый ключ ошибки `error.403.registration_closed` (+ ru-каталог), новая
  ось в `capabilities.json`.

Чтобы закрыть регистрацию на своём развёртывании: выставить нужные
`AUTH_*_REGISTRATION` в `False` и заводить людей через
`auth.provision_user`. Умолчания не изменились — оси по-прежнему `True`
(кроме пароля), поэтому обычное развёртывание не замечает релиза.

## [0.18.0] — 2026-07-30

### Добавлено — `auth.admin_reset_password`: сброс пароля по распоряжению админа (#110)

Админ организации должен уметь сбросить пароль участнику. Соблазн —
отдать это вызывающему сервису: разрешить пользователя, `set_password`,
сохранить. Такая версия неправильна четырьмя разными способами, и каждый
из них закрыт здесь, а не там:

- **Старые сессии переживают сброс.** Сброс, оставляющий живые сессии,
  ничего не восстанавливает: тот, кто уже внутри, там и остаётся.
  Функция снимает все сессии (`SessionService.revoke_all` — блэклист JTI
  + `user.session_revoked` на каждую) и возвращает их число.
- **Новый пароль остаётся постоянным.** Его теперь знает кто-то кроме
  владельца аккаунта, значит он обязан перестать работать при первом же
  использовании. `first_login_policies` по умолчанию
  `["password_change"]` — механика #90; с 0.15.0 это требование держат
  все 19 путей выдачи сессии, а не только форма пароля. Организация
  может добавить `mfa_enroll` или передать `[]` — и тогда это решение на
  протоколе, а не умолчание.
- **Никто не знает, кто это сделал.** Актор ложится в `AuthAuditLog`
  (`event_type=password_reset`, `metadata.via="admin_reset"`,
  `actor_id`, `reason`). «Кто сбросил этот пароль» обязано отвечаться из
  собственного журнала auth, а не только из событий вызывающего сервиса.
  `via` отличает административный сброс от самообслуживания — на модели
  это один и тот же тип события.
- **Суперпользователя сбрасывает админ организации.** Админ
  организации — роль внутри одного воркспейса; staff — роль над всем
  развёртыванием, и первая никогда не должна быть маршрутом во вторую.
  Граница держится здесь, потому что вызывающий сервис знает, кто
  администрирует воркспейс, и ничего не знает о том, кто администрирует
  развёртывание. Ответ — `error.403.privileged_account`.

Сгенерированный пароль возвращается РОВНО один раз, не логируется и не
едет ни в одном событии (канон приватности login-грантов). Неизвестный и
кривой `user_id` дают ОДИН И ТОТ ЖЕ `error.404.not_found` — вызывающий
строит свой анти-оракул поверх, и этот шов не должен подкладывать ему две
разные формы для утечки.

- Новый ключ ошибки `error.403.privileged_account` (+ ru-каталог).

## [0.17.0] — 2026-07-30

### Политики первого входа — набор независимых требований, а не выбор одного (#90)

`auth.provision_user` принимал одну строку `first_login_policy` и писал
создание аккаунта так:

```python
password_change_required=(policy == "password_change"),
mfa_enrollment_required=(policy == "mfa_enroll"),
```

— то есть запрос любого из требований **активно снимал** второе.
Организация не могла потребовать и смену пароля, и второй фактор. Не
потому, что механики не было: строка пользователя несёт два независимых
булева с волны 0, `required_intermediate` всегда разрешала их по порядку
(сначала смена пароля, потом enroll), а `POST /password/forced-change/`
всегда сцеплялся в mfa-интермедиат, когда подняты оба. Ограничение жило
целиком в этом payload — и именно из-за него галочки в модалке
приглашения были инертными.

И это перестало быть декоративным в 0.15.0: `first_login_error` стоит
внутри `_issue_session_tokens`, единственного минтера, через который
проходят все 19 путей выдачи полной сессии, а `FIRST_LOGIN_GATE_PATHS`
по умолчанию `'*'`. Поднятый флаг теперь закрывает вход везде, а не
только по паролю.

- **`first_login_policies`** (массив) в `auth.provision_user`.
  `password_change` и `mfa_enroll` компонуются; `[]` — осознанное «без
  требований». Устаревший `first_login_policy` (строка) читается, когда
  множественного ключа нет, как набор из одного элемента — потребитель,
  прибитый к stapel-workspaces < 0.13, продолжает работать. **Отсутствие
  обоих ключей — структурная 400, а не пустой набор**: опечатка в имени
  ключа не должна тихо создавать аккаунт вообще без требований.
- **`auth.apply_first_login_policies`** (`{user_id, policies[]}` →
  `{applied[]}`) — поднять политики на СУЩЕСТВУЮЩЕМ аккаунте. Канонический
  вызывающий: приём приглашения в stapel-workspaces, применяющий
  `provisioned_user_policies` организации. **Аддитивна, никогда не
  вычитает**: флаги живут на аккаунте, а вызывающие — на организации, и
  вычитающий контракт позволил бы одному тенанту опустить планку другого.
  Уже выставленная политика и `mfa_enroll` против аккаунта с сильным
  фактором пропускаются и не попадают в `applied`.
- **`FirstLoginPolicyService.POLICIES` / `POLICY_FLAGS` / `normalize_policies`
  / `flag_kwargs` / `apply`** — словарь политик и отображение
  «политика → колонка» в одном месте. `flag_kwargs` называет ВСЕ флаги, а
  не только поднимаемые: перечисление одних только True оставляет
  остальные на модельном дефолте — ровно так поведение «поднял один,
  снял другой» и переживает рефакторинг незамеченным.

### Известное ограничение (названо явно)

Флаги первого входа живут на пользователе, а не на членстве. Аккаунт,
вступивший в организацию А с `mfa_enroll`, закрыт для ЛЮБОГО входа,
включая вход в организацию Б, пока не зарегистрирует фактор. Это честное
прочтение предусловия на уровне учётных данных — и причина, по которой шов
дёргается только тогда, когда организация действительно настроила
политику.

## [0.16.0] — 2026-07-30

### Added — деактивация аккаунта наконец объявляется наружу (#92)

`is_active=False` был локальным фактом. С 0.15.0 гвард сессий отказывает
деактивированному аккаунту на всех 19 путях выдачи — и на этом всё
кончалось: вниз по потоку никто не узнавал о флипе, поэтому
деактивированный пользователь сохранял все членства в воркспейсах,
продолжал висеть в списках участников и продолжал стоить владельцу
оплаченное место. Деактивация не распространялась никуда, кроме входа.

- **`user.deactivated` / `user.reactivated`** (`events.py`,
  `schemas/emits/`) — новые события транзакционного аутбокса.
  `user.deactivated` = `{user_id, reason?, actor_id?}`,
  `user.reactivated` = `{user_id, actor_id?}`. Оба поля-опции реально
  опциональны: чекбокс в админке не несёт ни причины, ни актора.

- **`activation.py`** — сам шов. `deactivate_user(user, reason=None,
  actor=None)` и `reactivate_user(user, actor=None)` (оба экспортированы
  лениво из корня пакета) возвращают `True` только на настоящем переходе
  и открывают транзакцию, внутри которой эмит атомарен с записью.
  `is_deactivated(user)` делегирует в
  `sessions.guard.account_disabled_error` — тот же предикат, на который
  уже опираются пути выдачи, чтобы модуль и гвард не могли разъехаться в
  определении «отключён».

- **Эмитит наблюдатель, а не точка вызова.** `is_active` — обычное поле
  Django с чекбоксом в любой админке, поэтому событие вешает пара
  `pre_save`/`post_save` (подключается в `AppConfig.ready`), следящая за
  настоящим переходом значения. Сервисный вызов, галка в админке и
  `manage.py shell` объявляют одинаково и ровно один раз, а
  пересохранение уже деактивированного пользователя не объявляет ничего —
  идемпотентность в источнике, а не в потребителе. `pre_save` пропускает
  вставки, `loaddata` и записи, чей `update_fields` не может задеть
  `is_active`, поэтому лишнего SELECT на горячем пути логина
  (`update_last_login`) не появляется.

### Важно для потребителей: это НЕ переименование `user.deleted`

Три состояния разведены намеренно и не должны писаться одинаково:

| Состояние | Механизм | Обратимо | Событие |
|---|---|---|---|
| `active` | `is_active=True` | — | — |
| `suspended` | `is_active=False` — административное снятие доступа | **да**, ничего не разрушено | `user.deactivated` |
| `deleted` | GDPR-стирание (`gdpr.AuthGDPRProvider.delete`) — строки удаляются | нет | `user.deleted` (модуль gdpr) |

Потребитель `user.deactivated` обязан **приостанавливать, а не удалять**,
и обязан снимать приостановку на `user.reactivated`. Зеркальное событие
не декоративное: без него деактивация — дверь в одну сторону, и
восстановленный аккаунт входит в пустой продукт.

### Известные слепые зоны (задокументированы, не заметены)

- `QuerySet.update()` и `bulk_update` минуют сигналы модели: массовый
  `User.objects.filter(...).update(is_active=False)` деактивирует молча.
  Для этого и существует `deactivate_user()`.
- Голый флип поля (`user.is_active = False; user.save()`) не несёт
  `reason`/`actor` — событие уйдёт без них.
- `post_save` срабатывает вне транзакции, которую `Model.save()` открывает
  сам себе, поэтому эмит атомарен с записью только когда транзакцию держит
  вызывающий. Сервисные функции её открывают, change-form админки уже
  работает внутри транзакции; голый `save()` в шелле эмитит в autocommit.

## [0.15.0] — 2026-07-30

### Security
- **One place decides whether an account may be handed a session.** The
  library could mark a user `is_active=False` and could hang first-login
  policies on them (`password_change_required` / `mfa_enrollment_required`),
  but only the password login path ever looked. Every other path that mints a
  session — email/phone OTP, OAuth (both the token exchange and the browser
  callback), magic link, QR session-share, passkey sign-in, login-grant, SSO,
  the instant authenticator-change paths — minted one without a glance. So a
  **deactivated account signed in through OTP**, and a **forced password
  change or 2FA enrollment was walked around with a magic link**. Not two
  bugs: one invariant that was held by the politeness of its callers.

  The invariant now lives in `sessions/guard.py` and is enforced inside
  `sessions.views._issue_session_tokens`, the final minter every full-session
  path funnels through. Deliberately **not** inside `create_tokens_for_user`:
  that primitive is shared with the *intermediate* paths (forced change, the
  enroll-only exchange, password reset), which must stay outside the
  invariant — gating them would lock a user out of the very step they are
  being held on.

  - `is_active=False` → refused on every path, unconditionally, with no
    configuration knob. The refusal carries no account detail, so it cannot be
    used to probe which accounts exist.
  - a first-login flag → refused **with a next step**: the denial carries a
    freshly minted `challenge_token` and a `requires` label, so a flagged user
    who arrived by magic link is pointed at `POST /password/forced-change/`
    (which never asks for the password they do not know) instead of hitting a
    dead 403.

- **SSO was minting sessions around the gate.** `SsoService.
  issue_session_and_redirect` carried a verbatim copy of the minter's body —
  token pair, `UserSession` row, audit event, login notification — and so
  reproduced both holes word for word. It also never checked `is_active` for
  an *existing* user: `get_or_create(email=..., defaults={'is_active': True})`
  applies the default only on create, so a deactivated account came back
  through the ACS and got a live session. The duplicate is gone — SSO calls
  the shared minter (one session row, still the `sso_login` audit verb via the
  new `audit_event` argument) and inherits the gate.

### Added
- `STAPEL_AUTH['FIRST_LOGIN_GATE_PATHS']` (default `'*'`) — which issuance
  paths the first-login **flags** block. `'*'` reads a flag as "a mandatory
  step before ANY admission"; a list of `sessions.guard.SessionPath` labels
  narrows it (`['password', 'legacy_token']` is the "password admission only"
  reading, which deliberately leaves OTP/magic-link/OAuth open to a flagged
  account). `no_env`. Does **not** cover `is_active`, which is never
  negotiable.
- `sessions/guard.py`: `session_precondition_error(user, *, path)` and its two
  halves `account_disabled_error` / `first_login_error`; the typed
  `SessionIssuanceDenied` (a `StapelServiceError`, so the stapel-core DRF
  handler renders it identically on every JSON path with no per-caller
  `try/except`); `SessionPath` labels for all 19 issuance paths;
  `denial_redirect_url` for the browser-redirect paths.
- Browser-redirect paths (magic link, OAuth callback, QR session-share, SSO
  ACS) map a denial to `{FRONTEND_URL}/login?first_login=<requires>&
  challenge_token=<tok>&next=<n>` — the shape the TOTP-challenge redirect
  already used, plus a discriminator — rather than to a JSON body the user
  would stare at in the address bar.
- `tests/test_session_issuance_gate.py`: the table walks `SessionPath.ALL`
  rather than a hand-kept list, and two AST tests enumerate *callers* — every
  `_issue_session_tokens` call must declare a path label, and every
  `create_tokens_for_user` caller must be inside the minter or on an explicit
  reason-annotated bypass roster. A hand-maintained list of "which paths are
  final" is precisely what went stale and let SSO through; the build fails now
  instead of a comment going out of date.

### Changed
- The duplicated checks are gone: the legacy `/token/` endpoint
  (`sessions/views.py`) and `password/login` (`password/views.py`) read the
  same predicate the minter uses instead of re-implementing it.
  `first_login_intermediate_response` is now the *interactive rendering* of
  that one rule (a 200 challenge DTO where the minter raises), not a second
  copy of it. Password-login response shapes are unchanged.
- The legacy `/token/` first-login 403 now carries `requires` /
  `challenge_token` / `expires_in` in `params`, so that endpoint stops being a
  dead end too. Error keys and status codes are unchanged.

### Compatibility
- Active accounts with no first-login flags — that is, everyone outside org
  provisioning — are unaffected on every path.
- Minor, not patch: a deployment that had been relying (knowingly or not) on a
  deactivated or flagged account still being able to sign in via OTP, magic
  link, OAuth, QR, passkey, login-grant or SSO will see those paths start
  refusing. That is the fix.

## [0.14.6] — 2026-07-30

### Fixed
- **Passkeys were unusable on any deployment that only set `FRONTEND_URL`.**
  `conf.py` has documented `WEBAUTHN_RP_ID: None  # Falls back to request host`
  since the port, but `PasskeyService._rp_config()` fell back to the literal
  string `'localhost'`. The `origin` in the very same tuple already derived
  from `FRONTEND_URL`, so the ceremony went out with `rpId='localhost'` next to
  `origin='https://<the real host>'`. WebAuthn requires the rpId to be the
  origin's host or a registrable suffix of it, so browsers abort with a
  `SecurityError` and no passkey can be registered or used at all. The rpId now
  falls back to the `FRONTEND_URL` host, from the same source as the origin;
  `'localhost'` survives only for the case where `FRONTEND_URL` is unset
  itself, and an explicit `WEBAUTHN_RP_ID` still wins (that is how you share
  one credential across subdomains: `rp_id='example.com'` for an origin of
  `https://app.example.com`). Found on a live deployment by a client.

  Compatible: where `FRONTEND_URL` is unset or is itself a localhost URL, the
  resolved rpId does not change.

### Notes
- `tests/test_contract.py::test_matches_monolith_auth_slice`, red since 0.14.3
  and released around twice, is **green again** — and it was never this
  library's fault. The library's own emission was correct; the sibling monolith
  aggregate it is compared against had simply not been regenerated since
  2026-07-17, so it was missing the six endpoints added by 0.9.0 / 0.11.0 /
  0.12.0. Regenerating that aggregate closes the gap with a zero diff against
  the committed `docs/schema.json` — no contract change was needed here.

## [0.14.5] — 2026-07-29

### Fixed
- **`OTP_MAX_ATTEMPTS` did nothing.** It has shipped in `conf.py` since day one
  and was read by nobody: the verify path hardcoded `attempts >= 5`, the log
  said `/5` and the response said `5 - attempts`. A host that raised the limit
  still got five tries and had no way to find out. Both verification services
  now read it — and read it lazily, at call time, like everything else in this
  package, so a long-lived service instance cannot freeze whatever the settings
  said when it was constructed.
- **The lockout was a literal `timedelta(minutes=10)`** next to that setting.
  It is now `OTP_BLOCK_DURATION` (default 600 s), and the `retry_after` the API
  returns comes from the same value instead of a separate hardcoded `600`.

### Notes
- Worth knowing when tuning these: the **send** path refuses a new code while
  the latest verification for that address is blocked. So the block does not
  only stop guessing — it also stops asking for a fresh code, for the same
  duration. Five wrong codes therefore cost a full `OTP_BLOCK_DURATION` before
  anything can be retried at all, which is what "very few retries" feels like
  from the outside. Nothing here is remembered beyond that window.


## [0.14.4] — 2026-07-28

### Fixed
- **OTP codes always went out in English.** `EmailVerificationService` and
  `PhoneVerificationService.send_verification_code()` called
  `request_notification()` without `language`, although the parameter exists in
  `stapel_core.notifications` for exactly this. An anonymous OTP request has no
  `user_id` and no profile yet, so the resolver in `process_notification` had
  nothing to look the language up from and fell back to a hardcoded `"en"` —
  while Django had already resolved the request's language via
  `LocaleMiddleware`. Both services now pass `language=get_language()`.
  Found on a live deployment by a client, 2026-07-28.

### Known
- `tests/test_contract.py::test_matches_monolith_auth_slice` is red and was
  already red on a clean tree before this change (verified by stashing it) —
  the contract has drifted from the monolith slice for an unrelated reason.
  Released anyway by explicit decision; tracked separately.


## [0.14.3] — 2026-07-26

### Added — `error-keys/` is finally mounted

`AuthErrorKeysView` has existed since the port but no `urls*.py` ever mounted it — in
*any* stapel library. stapel-translate's `error_collector` polls
`/{prefix}/api/v1/error-keys/` on every service, so the whole endpoint class
answered 404 from Django's URL resolver and the collector harvested nothing
while reporting a plain `HTTP 404`. It is now mounted in `urls_v1.py` at
`error-keys/` (v1 canon), service/staff-gated as the base view declares.

Deliberately **not** in the contract triad: `ErrorKeysView` sets
`schema = None` and `/error-keys` is on the flows allowlist, so `make
contract` is a no-op diff — this is infrastructure, not product surface.

### Fixed — the OIDC discovery document advertised URLs that do not exist

`/.well-known/openid-configuration` handed external clients four literals
carried over from the pre-library monolith (which mounted these views directly
under `{URL_PREFIX}`): `…/api/v1/auth/token/`, `…/auth/token/refresh/`,
`…/auth/me/` — a duplicated `auth/` segment — and `/{URL_PREFIX}.well-known/
jwks.json`, which matched neither the DRF route nor the nginx static file.
Every client that read discovery walked into a 404 on the most expensive
surface there is: a published contract with parties we do not control.

The endpoints are now derived with `reverse()`, so they follow the host mount
and the `v1/` segment and cannot drift again; a route a deployment left
unmounted (feature-gated factories) is omitted instead of advertised. New
`STAPEL_AUTH['JWKS_URI']` makes the second legitimate JWKS home — the static
`jwks.json` that `generate_jwks_to_dir()` writes for nginx at the host root —
an explicit deployment claim rather than a silent guess.

Why nothing caught it: `tests/conftest.py` pointed `ROOT_URLCONF` at the inner
`stapel_auth.urls_v1`, so the suite never crossed the mount (the stapel-
workspaces pre-v1 incident, one repo over). The suite now runs on
`tests/conftest_urls.py` (`auth/api/` + `urls.py`), and
`tests/test_openid_discovery_contract.py` puts every URL discovery emits back
through `resolve()`. Side effect of the same fix: the committed SA flow docs
under `docs/flows/` were generated from that bare urlconf and published
un-mounted paths (`POST /password/login/`) — regenerated, and they now agree
with the canonical `docs/flows.json` byte for byte.

## [0.14.2] — 2026-07-26

### Added
- **`stapel_auth.E004` — mock OTP on a host that is not local.** E001 ties
  that hazard to `DEBUG=False`, which is exactly what a stand on dev
  settings never trips: a client stand served a fixed OTP code for ANY
  address, on the public internet, months after real email/SMS providers
  were wired — "sign in as anyone", with nothing in the system objecting
  (found 2026-07-26). E004 keys off REACHABILITY instead: mock OTP plus an
  `ALLOWED_HOSTS` entry that is not localhost-ish (`*` counts as public).
  A deployment that runs on a pin code on purpose silences it explicitly
  via `SILENCED_SYSTEM_CHECKS` — the intent then lives in that settings
  layer instead of being inherited from a DEBUG flag.

## [0.14.1] — 2026-07-26

### Added
- **`OAUTH_CALLBACK_PATH`** — the path this service sends as `redirect_uri`
  is now a setting (default: the current `/{url_prefix}api/v1/oauth/
  {provider}/callback`). That value is registered verbatim in Google's /
  GitHub's / Zoom's console, i.e. it is a contract with a third party that
  no deployment can update from code — and moving the module's urlconf onto
  `/v1/` silently re-pointed it, so every live OAuth app started failing
  with `Error 400: redirect_uri_mismatch` and nothing in our logs (a client
  stand, 2026-07-25). A deployment that cannot re-register right away pins
  the old path here; a future canon change cannot invalidate it again.

## [0.14.0] — 2026-07-25

### Added — system check `stapel_auth.E003`: `FRONTEND_URL` unset with `DEBUG=False`

Every redirect this pair issues off session (SSO callback, magic link, QR
account-conflict, OTP-challenge continuation, security email/phone
verification links) falls back to `auth_settings.FRONTEND_URL or ""` with no
further validation. Missing it used to be a plain `warnings.warn` in
`apps.py` — easy to miss (Python warnings routinely never reach a
container's visible log stream), and a host's own legacy flat `FRONTEND_URL`
Django setting carrying a dev-friendly default (e.g. `http://localhost:3000`)
commonly satisfies `AppSettings`' resolution order anyway, so real users' auth
redirects silently land on a developer's laptop instead of the deployment's
real origin. `manage.py check`/`migrate` (which most deploy entrypoints run
before serving) now fails loudly instead, same treatment as `stapel_auth.E001`
(mock OTP) and `E002` (OTP length).

### Removed
- The `warnings.warn` in `AppConfig.ready()` for unset `FRONTEND_URL` — superseded by `E003`.

## [0.13.0] — 2026-07-24

### Changed — OTP length: storage cap 8, generated length configurable
- `otp.constants.OTP_CODE_LENGTH` is now the STORAGE/WIRE CAP (4 → 8;
  migration 0018 widens EmailVerification/PhoneVerification.code).
- Generated code length is the new runtime setting
  `STAPEL_AUTH["OTP_LENGTH"]` (default 4 — behavior unchanged);
  `MOCK_OTP_CODE` may now be 4-8 digits (e.g. a 6-digit sandbox pin).
- `capabilities()` otp meta exposes the GENERATED length, not the cap.
- New system check `stapel_auth.E002`: OTP_LENGTH/MOCK_OTP_CODE over the
  cap fail loudly at boot (silent wire truncation is impossible).

## [0.12.1] — 2026-07-24

### Fixed
- **0.12.0/0.11.0 wheels shipped without `stapel_auth.login_grant`** — the
  explicit packages list didn't include the new package, so importing
  `stapel_auth.urls_v1` from the wheel raised ModuleNotFoundError. List
  extended; wheel contents verified before tagging this time.

## [0.12.0]

Auth side of the org-program security hardening (workspaces-org-program §C,
Wave 3). Requires stapel-core ≥0.14 (factor `strength`, the
`password_change_required`/`mfa_enrollment_required` user flags, the
`login` auth_type, the namespace-tolerant username validator).

### Org provisioning (§C1)
- New comm function `auth.provision_user` `{username, password?, email?,
  display_name?, first_login_policy}` → `{user_id, generated_password?}`
  (schema committed in `schemas/functions/auth.provision_user.json`).
  Creates an org-provisioned `auth_type="login"` account with the FULL
  namespaced username `org_slug/local` (exactly one `/`; validated by the
  new `utils.parse_namespaced_login` / `utils.validate_local_username`
  helpers on top of the core username canon) and no email anchor by
  default. Caller-provided passwords are validated by the deployment's
  password canon; an omitted password is generated crypto-strong
  server-side and returned exactly ONCE — it is never logged and never
  rides an event payload (tested). Structured failures instead of raises:
  `{"error": "error.400.username_namespace_invalid" | "error.409.username_taken"
  | "error.400.bad_request"}`. Emits `user.registered` with an additive
  nullable `display_name` hint (schema updated) for downstream consumers.
- New comm function `auth.mfa_status` `{user_id}` → `{has_strong_mfa,
  factors: [{id, strength}]}` (schema in
  `schemas/functions/auth.mfa_status.json`) — the factors the user can
  actually complete, with the strength canon applied; unknown users get
  `{false, []}`.

### Strength canon (§C2 — «email-код ≠ 2ФА»)
- The registered verification factors now declare `strength`: `totp`,
  `passkey` and `otp_phone` are **strong**; `otp_email` stays weak. Strict
  "has 2FA" checks everywhere go through
  `stapel_core.verification.strong_factors`.

### First-login intermediates (§C2)
- While `password_change_required`/`mfa_enrollment_required` is up, a
  successful password login returns `FIRST_LOGIN_REQUIRED {requires:
  "password_change"|"mfa_enroll", challenge_token, expires_in}` (cache
  token, 10-minute TTL — `FirstLoginPolicyService`) instead of a session;
  the same check runs in the TOTP step-up verify, so a TOTP-enabled flagged
  account still proves the second factor first. The `LoginResponse` union
  gains the third member. Flag-less logins are byte-identical to 0.11
  (release gate, tested).
- New endpoint `POST /password/forced-change/` `{challenge_token,
  new_password}`: password canon validation (a rejected password does NOT
  consume the challenge), clears the flag, mints a full session — or chains
  into the `mfa_enroll` intermediate when both flags are set.
- New endpoint `POST /mfa/enroll/exchange/` `{challenge_token}`: trades the
  challenge for a LIMITED enroll-only session — an access token with the
  `enroll_only` JWT claim, deliberately **no refresh token** (a refresh
  would mint a claim-free token and escalate silently) and no UserSession
  row. New DRF permission `DenyEnrollOnly` rides every authenticated view
  and cuts the surface down to TOTP setup/confirm, passkey registration and
  logout (central allowlist in `permissions.py`; structured 403
  `error.403.mfa_enrollment_required` elsewhere). Activating a strong
  factor clears the flag and the confirm response additionally carries the
  full-session `tokens` pair (TOTP confirm + passkey register complete).
- The legacy `POST /token/` obtain endpoint 403s flagged accounts with
  `error.403.password_change_required` / `error.403.mfa_enrollment_required`
  instead of silently bypassing the policy.
- Gating decision (documented in `urls_v1.py`): NO new conf flags — the
  intermediates are driven by USER flags and are byte-inert without them.
  `/password/forced-change/` rides the password factory's gate (it is only
  ever entered from a password login); `/mfa/enroll/exchange/` is a new
  `mfa.enroll` gate block mounted while EITHER `AUTH_TOTP` or
  `AUTH_PASSKEY_LOGIN` is on.

### MFA events (§C3)
- New outbox events `user.mfa_enabled` / `user.mfa_disabled` `{user_id,
  factor}` (schemas in `schemas/emits/`). ACCOUNT-LEVEL transitions of the
  "has a strong second factor" predicate, not per-factor ticks — a second
  passkey, or a TOTP disable while a verified phone still counts as strong,
  emits nothing, so the workspaces require_mfa consumer can
  suspend/unsuspend on the events directly. Emission points (atomic with
  the factor write): `TOTPService.confirm`, `TOTPService.disable`,
  `TOTPService.force_disable` (which also covers the delayed-change execute
  task) and `PasskeyService.registration_complete` / the new
  `PasskeyService.deactivate` (the passkey delete view now goes through
  it).

### Errors
- New keys + ru: `error.403.password_change_required`,
  `error.403.mfa_enrollment_required`, `error.400.username_namespace_invalid`,
  `error.400.first_login_challenge_invalid`.

### Docs/contract
- `docs/{schema,flows,errors,capabilities}.json`, the flow doc trees and
  the error/flow i18n catalogs regenerated; new `auth.first_login` flow
  documents the whole first-login machine.

## [0.11.0]

Login grant primitive (workspaces-org-program §B3, Wave 2) — the magic-link
mechanic generalized for service-to-service use. New `login_grant/` package:
a cache-stored, single-use, 15-minute token minted **by comm** instead of by
email — `auth.issue_login_grant` `{email, verified_email?, create_if_missing?,
language?}` → `{grant_token}` (registered in `apps.ready()`, committed schema
in `schemas/functions/auth.issue_login_grant.json`). The holder exchanges it
at `POST /grant/exchange/` for a full JWT session (same session mint, cookies
and audit as every other login flow; `AuthResponse` with
`LOGGED_IN`/`REGISTERED`). A grant minted with `create_if_missing` provisions
the account on exchange when the email is unregistered: `auth_type="email"`,
`is_email_verified` per the issuer's `verified_email` assertion (default
true), unusable password, `user.registered` emitted. The event payload (and
`schemas/emits/user.registered.json`) gains an additive nullable `language`
field — a dead-reckoning hint like `avatar_url` for downstream consumers
(profiles `app_language`); only login-grant provisioning populates it today.
New gate `AUTH_LOGIN_GRANT` (default **off**): gates the
`get_login_grant_urls()` factory (404 on host-assembled URLconfs) and the
view per-request (403 on the always-on `include('stapel_auth.urls')` mount),
surfaced as an `auth.login` capability axis. New error key
`error.400.grant_invalid` (expired/consumed/unknown grant) with ru
translation. Canonical caller: the workspaces invitation claim flow — the
invite email already proved mailbox ownership, so clicking the link can mean
"the account is ready" without a second email.

## [0.10.0] — 2026-07-20

Configurable password-as-identity policy (`AUTH_PASSWORD_DEANONYMIZES`, THE
IDENTITY MODEL knob). By default a password stays a CREDENTIAL, not an
identity: setting one on an anonymous guest session only makes that same
account portable (loginable from another device) and `register()` returns
`MODIFIED` — the row stays anonymous; only a verified anchor (email/phone/
social) deanonymizes. A deployment that deliberately wants classic
login/password accounts ("90s-style" — username+password IS the account)
sets `AUTH_PASSWORD_DEANONYMIZES=True`, and a password-only `register()` on
an anonymous session then promotes it (`auth_type="password"`, `REGISTERED`).
Off by default. Exposed as an `auth.registration` capability axis. Pair it
with the frontend's `registrationAnchors` including `"password"` so the
register surface actually offers the form (@stapel/auth-react ≥0.8.0).

## [0.9.0] — 2026-07-20

TOTP anti-takeover hardening — brings TOTP up to the same standard the
phone/email authenticator change flow already had. Previously TOTP only had
instant enroll (`setup`→`confirm_setup`) and instant disable: no atomic
replace, no delayed/cancellable mode for a lost device, and no notification
on change — a stolen session (or a leaked code/backup code) could strip 2FA
instantly with the owner never told. Closes that gap by reusing the
`AuthenticatorChangeRequest` model/status machine and the delayed-change
Celery tasks (`send_change_notifications` / `execute_pending_changes` /
`cleanup_expired_requests`) that already back phone/email changes, adding
`change_type="totp"` rather than a parallel model.

### Security fix
- `mfa.services.TOTPService.setup()` now requires proof of the CURRENT
  device (`code` or `backup_code`) when one is already active. Previously
  `setup()` unconditionally deactivated any existing active device with
  **zero proof** — an authenticated session (stolen or otherwise) could
  silently strip working 2FA by calling `/totp/setup/` then
  `/totp/setup/confirm/` with a code it computed itself, bypassing
  `disable()`'s proof requirement entirely. First-time enrollment (no
  active device yet) is unaffected — no proof required. Callers without
  the old device's code/backup code use the new delayed flow below instead.

### Added
- **Instant replace**: `POST /totp/setup/` now accepts optional `code` /
  `backup_code` in the body — proof of the current device, gating the
  re-enrollment that `POST /totp/setup/confirm/` completes as before.
- **Delayed (anti-takeover) mode for a lost device** — `change_type="totp"`
  on `AuthenticatorChangeRequest` (see `models.py` docstring for the
  encoding: `old_value` unused, `new_value` an opaque per-request marker
  since TOTP has no "new address" to reserve, unlike phone/email):
  - `otp.services.AuthenticatorChangeService.initiate_delayed_totp(user, ...)`
    — schedules a TOTP disable `DELAYED_PERIOD_DAYS` (14) out. Requires a
    verified email or phone (the notify/cancel channel); returns
    `{'error': 'no_verified_contact'}` cleanly otherwise — a lost device
    AND no recovery contact is a support case, not a silent path.
  - `POST /totp/change/delayed/initiate/`, `GET /totp/change/delayed/status/`,
    `POST /totp/change/delayed/cancel/` — same shape as the phone/email
    delayed endpoints, reusing their DTOs/serializers (`DelayedInitiateResponse`
    / `DelayedStatusResponse` / `DelayedCancelResponse` /
    `DelayedChangeCancelSerializer`).
  - Once the cooldown elapses, `tasks.execute_pending_changes` (already
    polled by the existing `BEAT_SCHEDULE`, no new beat entry needed) force-
    disables the device instead of swapping a contact field; the user
    re-enrolls afterward via the normal instant `setup`/`confirm_setup`
    pair. `tasks.send_change_notifications` sends the same day-1/7/13
    notifications, resolved to the user's current verified contact
    (`tasks._notify_kwargs_for_request`) since TOTP has no "old address" —
    `get_pending_status`/`send_change_notifications` display it as
    `"authenticator app"` rather than a masked address.
- **Notify on every TOTP change** (item 3): `mfa.services.notify_totp_change`
  — best-effort notification to the verified contact, wired into
  `confirm_setup` (`totp_enabled`), `disable` (`totp_disabled`, all three
  proof methods), and the delayed flow's day-1/7/13 + completion
  notifications above.
- New error keys `error.400.totp_proof_required` (setup called without
  proof while a device is active) and `error.400.totp_not_enabled`
  (delayed-mode initiate with no active device).
- Migration `0017_alter_authenticatorchangerequest_change_type` — adds the
  `totp` choice (additive, no data migration).

### Frontend follow-up (separate track)
- `POST /totp/setup/` needs `code`/`backup_code` fields wired for the
  "replace" case (only when TOTP is already enabled) — 400
  `totp_proof_required` if omitted.
- New delayed-mode screen: initiate (no body beyond optional `device_id`)
  → show `scheduled_at`/cancel affordance for 14 days → poll
  `/totp/change/delayed/status/` → cancel via
  `/totp/change/delayed/cancel/` with `change_request_id`. On
  `no_verified_contact`, surface a "contact support" dead-end rather than
  a retry.

## [0.8.0] — 2026-07-20

THE IDENTITY MODEL, enforced end to end: an account is REGISTERED
(`is_anonymous=False`) iff it has a verified identity ANCHOR (email, phone,
or a federated identity — OAuth/SSO). Credentials (password/passkey/TOTP)
never promote on their own — an anonymous user who sets a password stays
anonymous; the password only makes that SAME guest account portable
(loginable from another device).

### Added
- `otp.services.promote_anonymous_session(user, *, auth_type)` — the
  primitive that flips `is_anonymous`/`auth_type` and upgrades the
  `anon_*` placeholder username, factored out of the two inline branches
  that used to hand-roll it (`otp/views.py` `email_verify`/`phone_verify`).
  Now also called from the password module's OTP-verify-contact path
  (defensive — the precondition there normally makes an anon+verified state
  unreachable), OAuth login/callback, and SSO JIT provisioning.
- `AuthMethodInfo.can_login`/`.can_register` on every entry of
  `GET /auth/api/v1/capabilities/`'s `methods[]` — per-method capability,
  derived from the existing `AUTH_<M>_LOGIN`/`AUTH_<M>_REGISTRATION` settings
  pairs (kept for back-compat). `can_register` is always `false` for
  passkey/qr/magic_link — no registration axis exists for them.
- `"sso"` added to `AbstractStapelUser.AUTH_TYPE_CHOICES` (stapel-core
  0.12.5) — SSO-promoted accounts now get an accurate `auth_type` instead of
  being mislabeled.

### Fixed
- **Orphaning**: `password/views.py` `register()`, OAuth login/callback
  (`otp/views.py` `_resolve_oauth_user`), and SSO JIT provisioning
  (`sso_service.py` `SSOUserService.get_or_create_user`) used to silently
  create a brand-new account when called on an already-anonymous session,
  abandoning the guest row. All three now attach a FRESH anchor to the SAME
  anonymous row (promoting it) instead — a collision with a DIFFERENT
  existing account still resolves exactly as it did before (a genuine
  account-merge flow is a follow-up, not built here).
- **Response contract**: `password/change/otp/verify/` used to always
  return the contentless `SimpleStatusResponse`, even in the (normally
  unreachable, now defended) case where it promoted an anonymous session —
  a client's `session.adopt()` never fires without a `user`. It now returns
  a `PasswordOtpChangeResponse` (`AuthResponse | SimpleStatusResponse`):
  a full `AuthResponse` with fresh tokens when promotion happened, the
  original bare status otherwise.
- **Password registration on an existing anon session**: `register()` used
  to always create a new account, even when called with only a `password`
  and no email/phone (no anchor) — now correctly leaves the guest account
  anonymous (portable, not promoted) per THE IDENTITY MODEL, while still
  reusing the same row rather than orphaning it.

## [0.7.7] — 2026-07-20

Closes a deployment trap in the delayed (14-day, no-old-channel-proof)
authenticator-change strategy: `tasks.py`'s `send_change_notifications`,
`execute_pending_changes` and `cleanup_expired_requests` had no documented
Celery beat schedule anywhere — a host that installs this app and wires
`include('stapel_auth.urls')` gets working delayed-change *endpoints* but a
`PENDING` request just sits there forever unless the host happens to already
run these three tasks on some schedule of its own devising.

### Added
- `stapel_auth.BEAT_SCHEDULE` (also `stapel_auth.tasks.BEAT_SCHEDULE`) — a
  `CELERY_BEAT_SCHEDULE`-shaped dict naming the three tasks with concrete
  intervals (`execute_pending_changes` every 5 min, `send_change_notifications`
  hourly, `cleanup_expired_requests` daily), namespaced entry keys
  (`stapel-auth-*`) so merging into a host's own schedule can't collide with
  an unrelated task of the same short name. Discoverable, not auto-wired —
  installing this app still never touches a host's `celery.py`; see
  MODULE.md's new "Celery beat schedule" section for the exact merge snippet
  and the reasoning behind each interval.

## [0.7.6] — 2026-07-19

Consumer-facing fix (real report, a client fleet's migrators): a `session_share` QR
scan (`QRAuthViewSet.scan`) — and every other redirect-based login (magic-link
verify, SSO SAML/OIDC callback, OAuth social callback) — mints fresh httponly
JWT cookies via a plain HTTP redirect, entirely outside the SPA's own login
call. A bearer-mode `@stapel/auth-react` host had no way to tell "a redirect
just minted a live session for me" from "there was never a session" without
attempting a network refresh on every cold load — so it silently never
attempted one, and users landed on those flows looked logged out despite a
valid server-side session.

### Added
- `stapel_auth_hint` — a non-httponly, non-sensitive (`"1"`) companion cookie
  now set alongside the refresh-token cookie by every flow that mints one
  (`stapel_auth/hint_cookie.py`): QR `session_share` scan, magic-link verify,
  SSO SAML/OIDC callback, OAuth social callback, and the direct JSON-response
  login/refresh endpoints (harmless, for consistency). Same
  lifetime/Secure/SameSite/domain/path as the refresh cookie it accompanies;
  cleared alongside it on logout. `@stapel/auth-react ^0.5.3`'s
  `bootstrapProbe: "auto"` reads this cookie via `document.cookie` to decide
  whether a bearer-mode cold load is worth a refresh-probe, closing the QR
  session-share/magic-link/SSO/OAuth blind spot without paying a network
  round trip on visitors who were never on a cookie-issuing backend.

## [0.7.5] — 2026-07-17

Fixed an inverted-logic bug in `AuthCapabilitiesService.get_capabilities()`
(owner-caught in a live review): `phone_real = not USE_MOCK_SMS_OTP` /
`email_real = not USE_MOCK_EMAIL_OTP` treated a mock OTP provider as a
*disabled* channel. A mock provider does not disable delivery — it changes
delivery (the code goes to logs instead of a real SMS/email), which is the
whole point of the dev-canon default (`.env.local` ships mocks on so login
tabs stay usable without real providers wired up). The bug did the opposite:
it hid the email/phone login tabs exactly when mock was on.

### Fixed
- `email`/`phone` in `RegistrationCapabilities`/`LoginCapabilities` and the
  corresponding entries in `methods[]` are now gated **only** by the
  matching `AUTH_*_LOGIN`/`AUTH_*_REGISTRATION` axis — a mock OTP provider
  no longer disables the channel.

### Added
- `RegistrationCapabilities.email_mock` / `.phone_mock` and
  `LoginCapabilities.email_mock` / `.phone_mock` — additive transparency
  fields reporting whether that channel's OTP delivery is currently mocked
  (`USE_MOCK_EMAIL_OTP`/`USE_MOCK_SMS_OTP`), independent of `enabled`, so a
  host frontend can show a "dev mode" badge.
- `AuthMethodInfo.mock` — same transparency, per entry in `methods[]`
  (always `false` for methods with no OTP delivery leg: password, passkey,
  qr, magic_link, sso, oauth).
- System check `stapel_auth.E001` (tag `stapel_auth`): errors at
  `manage.py check` time if `USE_MOCK_SMS_OTP`/`USE_MOCK_EMAIL_OTP` is still
  on with `DEBUG=False` — the prodguard-class gate for "mock OTP shipped to
  production" (`stapel_auth/checks.py`), the same failure shape
  `stapel_core.django.prodguard` catches for secrets/DB passwords.

## [0.7.4] — 2026-07-17

Contract-transparency fix-up: `POST /qr/generate/` accepted `redirect_url`
and `allow_unauthenticated_scanner` but never echoed them back, so a caller
had no way to confirm what was actually recorded against the key (the flow
itself worked — scan-redirect was already covered by tests — but the
response looked like the fields were silently dropped).

### Added
- `QRGenerateResponse` gains `redirect_url` (normalized, `null` if not
  supplied — mirrors what `QRAuthService` actually stores, e.g. a blank
  string collapses to `null`) and `allow_unauthenticated_scanner` (the
  actually-applied boolean, defaulting `false`). Additive — existing fields
  unchanged.

### Changed
- `docs/schema.json` / `docs/capabilities.json` regenerated via
  `make contract` for the new response fields and version bump.

## [0.7.3] — 2026-07-17

Fix-up #2: 0.7.2's regen still baked the *old* version into
`docs/capabilities.json` — `make contract` was run before the version bump
landed in `pyproject.toml`, so the artifact still said 0.7.1 while the
package said 0.7.2. Re-ran `make contract` with 0.7.3 already in
`pyproject.toml`; confirmed `docs/capabilities.json` now says 0.7.3 and the
full suite (1242 passed) is green.

## [0.7.2] — 2026-07-17

Fix-up: 0.7.1's CI/publish failed on contract drift — `docs/capabilities.json`
embeds the package version and wasn't regenerated for the 0.7.1 bump.
Regenerated via `make contract`; no other diff. Contract tests green locally.

## [0.7.1] — 2026-07-17

Fleet follow-up to stapel-core 0.12.0 (legacy shim sweep). No source changes
were needed — `stapel-auth` already imports the canonical
`stapel_core.django.jwt.*` paths, not the removed `django.{utils,jwt_provider,
authentication}` shims. Full suite green against core 0.12.0.

### Changed
- `stapel-core` dependency ceiling `<0.12` → `<0.13`.

## [0.7.0] — 2026-07-17

Legacy scrub (owner directive: only current code, no back-compat shims).
Removals of public surface ⇒ minor bump per house semver.

### Removed — legacy X-Step-Up-Token surface (was deprecated, slated for 1.0)
- `POST /totp/step-up/` endpoint (`totp_step_up`), `TOTPService.create_step_up`
  / `consume_step_up` / `_issue_step_up_token` / `STEP_UP_TTL`, the
  `TOTPStepUpSerializer` / `TOTPStepUpResponseSerializer` / `TOTPStepUpResponse`
  contract types, the `LEGACY_STEP_UP_GRANT_SCOPES` setting (server-side grant
  bridge) and the `error.403.step_up_required` key. The unified step-up
  contract (`@requires_verification` + the `/verification/` envelope flow) is
  the only mechanism now. `AuthEventType.TOTP_STEP_UP` audit choice dropped
  (migration 0016); MODULE.md migration recipe deleted.

### Removed — backward-compatibility shim modules
- `stapel_auth.services`, `stapel_auth.serializers`, `stapel_auth.views`,
  `stapel_auth.otp.utils` — pure re-export shims deleted; import from the
  owning sub-packages (`sessions/`, `otp/`, `oauth/`, `security/`,
  `password/`, `mfa/`, `magic_link/`). `stapel_auth.dto` keeps only the
  cross-cutting `SimpleStatusResponse`; sub-package DTOs import from their
  home modules. Root `UserSerializer` duplicate dropped (canonical one lives
  in `sessions/serializers.py`); dead `MagicLinkRequestDTO` deleted.
- `events.TOPIC_USER_REGISTERED` back-compat alias — use
  `EVENT_USER_REGISTERED`.

### Changed
- Adapted to stapel-core's shim scrub: imports moved to
  `stapel_core.django.jwt.{provider,utils,authentication}`; captcha test
  overrides use the namespaced `STAPEL_CAPTCHA` setting.

## [0.6.0] — 2026-07-17

Owner directive: how each auth method is *displayed* must be configurable on
the backend exactly like its *availability* already is. Contract-expanding
minor (postmortem §60: expansion is never a patch), plus the security-profile
inventory pass (owner directive p.5) and an owner follow-up on OTP metadata.

### Added — per-method placement + icon in the capabilities contract
- `AUTH_<METHOD>_PLACEMENT` settings (email/phone/password/magic_link/sso/oauth/qr/passkey)
  — sibling axis to the existing `AUTH_*_LOGIN` gates, `main | overflow | bottom`.
  Sane defaults: email/phone=`main`, password/magic_link=`overflow`,
  sso/oauth/qr/passkey=`bottom`.
- `GET /auth/api/v1/capabilities/` now emits `methods: AuthMethodInfo[]` —
  one entry per login method with `placement`, a fixed `order`, a derived
  `interaction` (`inline` for `main`; `modal` for everything else, except
  oauth/sso which always `redirect`) and a bundled `icon_svg` (hand-drawn,
  license-clean, 24x24, `currentColor`) a host frontend may override.
- `docs/capabilities.json`: 8 new `auth.placement` axes (25 axes total, up
  from 17).

### Added — OTP metadata (frontend must not guess code length/ttl/cooldown)
- `GET /auth/api/v1/capabilities/` now emits `otp: OtpMeta` —
  `email_code_length`/`phone_code_length` (4), `totp_code_length` (6),
  `ttl_seconds` (600) and `resend_cooldown_seconds` (30), single-sourced
  from the same constants/settings the backend actually validates against
  (`otp/constants.py::OTP_CODE_LENGTH`, `TOTPService.CODE_LENGTH`,
  `AUTH_OTP_TTL`, new `AUTH_OTP_RESEND_COOLDOWN` setting) — a frontend that
  previously hardcoded a 6-box code input against a 4-digit backend now has
  a contract field to read instead.
- `AUTH_OTP_RESEND_COOLDOWN` (default 30s) is a new setting; `AUTH_OTP_TTL`
  (already existed, default 600s) is now actually wired into OTP expiry —
  previously the setting was read nowhere and the expiry was a hardcoded
  `timedelta(minutes=10)` that merely happened to match the default.

### Added — OAuth account links (security-profile inventory)
- `GET/POST /oauth/links/`, `DELETE /oauth/links/{provider}/` — connect/
  disconnect additional OAuth provider accounts on an already-authenticated
  user, distinct from the login/registration OAuth flow. New
  `LinkedOAuthAccount` model; the account a user originally registered/
  logged in with is reported as `primary` and is not removable through this
  endpoint. Unlink is blocked (`error.400.last_auth_method`) when it would
  leave the account with no way to sign in.
- `security/status` (`connected_oauth`) now reports every linked provider,
  not just the primary one.

### Changed — "magic link" renamed to "email link" in user-facing text
- English error/summary strings and the response message updated
  (`error.400.magic_link_invalid`, `error.429.magic_link_rate`, the
  `MagicLinkViewSet` endpoint summaries). Error *keys* are unchanged.

### Security-profile inventory (owner directive p.5)
Sessions (list/revoke-one/revoke-all), TOTP (setup/confirm/disable +
recovery codes) and passkeys (list/register/authenticate/remove) were
already complete. Password change (old+new) was already complete. OAuth
account links (list/link/unlink) were missing entirely — implemented above.

### Changed — dependency ceiling
- `stapel-core>=0.10,<0.11` → `<0.12` (stapel-core released 0.11.x — bus
  singleton lifecycle, config-checks, validation error params/language).
  Suite passes against stapel-core 0.11.2; lower bound stays `>=0.10` since
  nothing here depends on a 0.11-only feature.

## [0.5.9] — 2026-07-16

### Fixed
- Release hygiene: v0.5.8 CI was red because `docs/capabilities.json` was
  regenerated before the version bump (envelope pinned `0.5.7`). Regenerated
  at `0.5.9`; retag per house precedent (0.5.8 never reached PyPI).

## [0.5.8] — 2026-07-16

### Changed
- **v1 canon sweep §60** (api-versioning.md §2, §6): `urls.py` renamed to
  `urls_v1.py` (paths inside unchanged); the new root `urls.py` mounts it
  under `v1/` and re-exports the per-feature factories + `GATE_REGISTRY`.
  Hosts including `stapel_auth.urls` under `auth/api/` now serve
  `/auth/api/v1/...`; bare `/auth/api/...` no longer exists (no live external
  consumers; sweep lands before the §3 API00x gates are enabled).
- Contract artifacts regenerated (`make contract`): `/v1/` in every path and
  `auth_api_v1_*` operationIds — the single expected diff of the sweep.
- Absolute-URL builders follow the canon: SSO SAML/OIDC callbacks, magic-link
  verify, suspicious-login revoke URL, OAuth callback URI, OpenID discovery
  endpoints now emit `/auth/api/v1/...`.
- `_capabilities.py` canonical_prefix → `/auth/api/v1`.
- Lint hygiene to a clean `stapel-verify`: explicit `# noqa: R007/R006` on
  pre-existing findings (documented endpoints not yet attached to flows).

## [0.5.7] - 2026-07-16

### Fixed — user.session_created / user.session_revoked are now actually emitted

The emit schemas (`schemas/emits/user.session_created.json` /
`user.session_revoked.json`) were published without any `emit()` in the
code — a silent contract lie (2026-07-16 audit). Session lifecycle events
now go through the transactional outbox atomically with the `UserSession`
write, mirroring `staff_roles`:

- `SessionService.create` emits `user.session_created` (login, refresh
  legacy-token path, SSO, QR) — `ip_address` omitted when unknown (the
  schema field is a plain string).
- `SessionService.revoke_by_jti` (logout), the new
  `SessionService.revoke_session` (per-device revoke endpoint) and
  `SessionService.revoke_all` (password change, revoke-all endpoint) emit
  `user.session_revoked` — once per session, idempotent re-revokes stay
  silent.
- The suspicious-login "this wasn't me" endpoint now revokes through
  `SessionService.revoke_all` — its raw queryset update previously skipped
  JTI blacklisting *and* would have skipped the event.
- `events.py`: payload dataclasses + registry entries for both events.

Tests validate the outbox payloads against the published JSON schemas.

## [0.5.6] - 2026-07-14

### Fixed — contract drift blocking every publish since 2026-07-09

- `v0.5.5` was tagged but never reached PyPI: `docs/schema.json` was
  generated with drf-spectacular 0.29, which renders a blank-eligible
  URLField/EmailField as a flat typed string; 0.30 (what a fresh install
  actually resolves via the floating `drf-spectacular>=0.27` pin) renders it
  as `oneOf[typed, maxLength:0]` instead. Unrelated to the SSOConfig width
  fix below, but failed `test_contract_has_no_drift` on the canonical Python
  3.12 CI leg and blocked the publish job from ever running. Regenerated
  against drf-spectacular 0.30 to match CI's actual resolution.

## [0.5.5] - 2026-07-14

### Fixed — OAuth/SSO URLField truncation (500s) + missing `consume_gdpr` command in installs

- **OAuth avatar**: a pathologically long provider avatar URL now degrades to
  no-avatar on signup instead of 500ing (`otp/views.py`) — belt-and-suspenders
  with `stapel-core` 0.10.1 widening `users_user.avatar` 200→500.
- **`SSOConfig.saml_sso_url` / `saml_slo_url` / `oidc_discovery_url`** widened
  `URLField` 200→500 (migration `0014_widen_sso_config_urls`, expand-only).
  Same bug class as the OAuth avatar: Django's `URLField` default is
  varchar(200), and real IdP endpoints (Okta/Azure AD SSO URLs with encoded
  query params) routinely exceed it.
- **Packaging**: `stapel_auth.management` / `stapel_auth.management.commands`
  (the `consume_gdpr` bus consumer used in microservices mode) were missing
  from `[tool.setuptools].packages` — every PyPI install was silently missing
  `manage.py consume_gdpr`. Same class of bug as `stapel-core`'s
  `projections` subtree miss (7b0eb1e); found by a packaging audit
  (tree-vs-pyproject diff) done alongside this release.
- **Dependency pin**: `stapel-core` requirement was still `>=0.8,<0.9` — three
  major releases behind every other stapel-* module (`>=0.10,<0.11`) and
  behind the 0.10.1 this release's avatar fix pairs with. A clean install of
  `stapel-auth` would have resolved a `stapel-core` that predates both the
  avatar widening and the `Projection`/config-seam features other code here
  already assumes. Bumped to `>=0.10,<0.11`.

### Added — config axes + `docs/capabilities.json`, the fourth contract artifact (capability-config.md §1-§2/§5, ETALON)

- **`AUTH_ANONYMOUS`** (new setting, default `True`) — anonymous auth is its own
  config axis with its own URL factory `get_anonymous_urls()` (exported from the
  package root). Fixes §5-A1: `/anonymous/` used to live inside the otp factory
  under the email/phone gates, so disabling email+phone silently 404'd guest
  auth while `GET /capabilities/` kept hardcoding `anonymous: true`. The
  capability now reads the setting; the view 403s per-request on always-on
  mounts. Path and URL name unchanged.
- **`AUTH_TOTP`** (new setting, default `True`) — gates the `/totp/*` block of
  `get_mfa_urls()` exactly the way `AUTH_PASSKEY_LOGIN` gates `/passkey/*`
  (§5-A2; TOTP was the only ungated method-functionality). `GET /capabilities/`
  grows an additive `mfa: {totp, passkey}` section.
- **`conf.py` on `stapel_core.conf.AppSettings`** (§5-A3) — the bespoke
  accessor is gone; same public surface (`auth_settings.<KEY>`, `AuthSettings()`,
  `DEFAULTS`, `OAuthProviderConfig` coercion). `no_env` now protects secrets,
  dotted-path seams and every boolean gate (env strings are truthy);
  `INTERNAL_SERVICE_KEY` no longer falls back to the environment.
- **`docs/capabilities.json`** (§5-A4) — machine-readable config-axis manifest,
  emitted by `make contract`, drift-gated by `make contract-check` +
  `tests/test_contract.py` like the triad. Derived: axis key/kind/default/group
  from `DEFAULTS`, `gates.operations` from the new `urls.py: GATE_REGISTRY`
  (every factory declares its flags + patterns via `_gated()` where the gating
  executes) cross-referenced with `schema.json` operationIds. Curated:
  `docs/capabilities.meta.json` (business_label/summary per axis, provides,
  requires, extension_points) — missing/stale meta is a loud emission error.
  17 axes; the schema/flows/errors triad stays byte-identical with all
  defaults on.

### Added — per-module contract emission: `schema` + `flows` triad (contract-pipeline.md Wave 1, ETALON)

stapel-auth now emits its **own** API contract per-module, completing the triad
`docs/{schema,flows,errors}.json` (`errors.json` already existed). The frontend
codegen can now read auth's committed artifacts instead of the monolith aggregate
at floating `main` — contract-pipeline.md verdict **A** (contract = a reviewable,
version-pinned commit). This is the reference implementation the other four
pair-backends copy.

- **Harness** (reuses `stapel_tools.codegen`, adds ~90 lines of per-module config):
  - `_codegen_settings.py` — single source of truth for the `settings.configure`
    block, shared with `conftest.py` (extracted, no test-behavior change); a
    `contract=True` mode swaps in the production `REST_FRAMEWORK`.
  - `codegen_urls.py` — mounts `stapel_auth.urls` + `stapel_gdpr.urls` at the
    canonical `auth/api/` prefix (exactly as the monolith does), so emitted paths
    are `/auth/api/...` not bare `/password/login/`.
  - `_codegen.py` — the `python -m stapel_auth._codegen --out docs` entrypoint.
- **`docs/schema.json`** (new) — drf-spectacular OpenAPI for auth only, canonical
  prefix; **`docs/flows.json`** (new location) — `generate_flow_docs` machine
  artifact with canonical-prefix endpoint paths.
- **Byte-identity** with the monolith aggregate's auth slice (paths under
  `/auth/api/` + their component closure) is **exact**: 90 paths, 112-component
  closure, zero diff vs both the committed and freshly-regenerated monolith.
  `flows.json` and `errors.json` are byte-identical too.
- **Gate:** `make contract` / `make contract-check`; `tests/test_contract.py`
  (drift + determinism + canonical-prefix + monolith-slice identity) is the
  CI-enforced gate.
- Two emission subtleties documented in MODULE.md (they are why auth is the
  etalon): `SCHEMA_PATH_PREFIX` must be pinned to `"/"` to reproduce the
  multi-module common prefix in operationIds, and drf-spectacular emits on its
  *default* settings here (its singleton snapshots settings at import time), so
  the harness must reproduce the defaults — not apply `get_spectacular_settings`.

## [0.5.4] - 2026-07-08

### Added — admin-suite AS-5: `@access` category rollout + `StapelModelAdmin`

Applies the `stapel_core.access` category decorators (admin-suite §0/AS-5
sweep) to this module's models and switches their `ModelAdmin`s to
`StapelModelAdmin` so the category cosmetics (read-only rendering, secret
masking) take effect.

- `@access.ops` (read-only journal): `PhoneVerification`, `EmailVerification`,
  `LoginAttempt`, `AuthAuditLog`, `AuthenticatorChangeRequest` (the latter's
  `change_token` additionally pinned via `secret_fields` — a live bearer
  token, not just workflow metadata).
- `@access.secret` (superuser-only, masked fields): `ServiceAPIKey`,
  `RefreshTokenTracker`, `TOTPDevice` (`secret_fields=('secret',
  'backup_codes')`), `SSOConfig` (`oidc_client_secret`).
- New admin registrations for previously-unregistered ops/secret models:
  `AuthAuditLogAdmin`, `TOTPDeviceAdmin`, `SSOConfigAdmin`.
- Fixed a latent masking bypass while migrating: `ServiceAPIKeyAdmin` and
  `AuthenticatorChangeRequestAdmin` each listed their now-secret field
  (`key`, `change_token`) directly in `readonly_fields`, which renders the
  raw value in a second, unmasked field alongside the mixin's masked
  placeholder — removed those entries so masking is the only rendering.
- Left `business` (undecorated) after review: `UserSession`,
  `PasskeyCredential`, `Organization`, `OrgMembership`,
  `VerificationPreference` — see MODULE.md for the reasoning.
- No migration: the decorator is a plain class attribute (verified via a
  `makemigrations --check --dry-run` harness against a real settings shape).

### Added — ru error catalog + bilingual error reference (i18n-shipping волна 1)

Reference application of the `stapel_core.i18n` catalog contour to the `errors`
domain (i18n-shipping.md §5) — the pattern wave-2 sweeps copy 1:1.

- `translations/errors.ru.json` — flat `{code: text}` ru catalog covering all
  116 auth error keys, with `translations/.state.json` provenance sidecar.
  Provenance is honest: **112** keys seeded from the curated `stapel-translate`
  builtin fixtures (`origin: seed:stapel-builtin` — no tokens spent), **4**
  auth-only keys machine-translated (`origin: llm`, unreviewed — the gate's
  W-counter). `translations/.errors.ru.llm-cache.json` is the committed,
  content-hash translation cache.
- `docs/errors.en.md` · `docs/errors.ru.md` — generated human-readable
  references (`generate_error_docs`); README + MODULE.md link both languages
  (lint R100 clean). MODULE.md documents the i18n seam semantics (registry
  `update`/last-wins override shim, catalogs merge/later-wins, params preserved).
- `tests/test_error_i18n.py` — `check_translation_catalogs` gate (E on
  missing/stale/params-mismatch/byte-instability all green) + env-gated regen
  (`STAPEL_REGEN_ERROR_I18N=1 pytest tests/test_error_i18n.py::test_regen`).

### Added — `avatar_url` on `user.registered` (feat-oauth-avatar, auth half)

Wires the OAuth avatar through to the event so downstream consumers (e.g.
profiles → CDN re-fetch, per the recon verdict) have something to subscribe
to; auth itself never fetches or stores the image, it only forwards the URL
the provider handed back.

- `UserRegisteredPayload.avatar_url: str | None = None` (`events.py`).
- `schemas/emits/user.registered.json` gains `"avatar_url": {"type":
  ["string", "null"]}` — required by the schema's `additionalProperties:
  false`, so this was a hard prerequisite for emitting the field at all.
- `_notify_user_registered` (`otp/views.py`) now sends `user.avatar or None`
  as `avatar_url`. Only the OAuth registration path
  (`_resolve_oauth_user`) ever populates `User.avatar`; every other
  `auth_type` emits `avatar_url: null`.

### Added — staff role assignments + `staff_roles` JWT claim (admin-suite AS-2)

Producer half of the staff-role transport: role *definitions* stay in deploy
config (`stapel_core.access`, AS-1); role *assignments* now live in the auth
service — the single writer (invariant A2) — and ride every staff JWT.

- **`StaffRoleAssignment` model** (migration `0013`, table
  `staff_role_assignments`): user → role-name string, unique per pair,
  `assigned_by` audit column. `role_name` is validated against the
  `STAPEL_ACCESS["ROLES"]` registry at write time — deliberately not a FK
  into a DB catalog, so definitions stay un-editable at runtime (MAC).
  Declared `@access(view/add/change/delete = "high")` — clearance-HIGH
  surface under the AS-1 mandate. Targets must already be staff
  (dormant-privilege guard: `error.400.staff_role_target_not_staff`).
- **Services** `assign_staff_role` / `revoke_staff_role` / `staff_roles_for`
  (`staff_roles.py`; exported from the package root): idempotent writes that
  emit `staff.role.assigned` / `staff.role.revoked` (schemas in
  `schemas/emits/`, payload carries the full role list *after* the change)
  through the transactional outbox — row and audit event commit together.
- **`staff_roles` JWT claim.** Every token-issuance path (obtain pair,
  refresh, password reset, QR confirm, SSO, `TokenService`,
  `_issue_session_tokens`) now goes through
  `staff_roles.create_tokens_for_user`, which appends the sorted role list to
  staff/superuser payloads. **Staff tokens always carry the claim — an empty
  list included** (authoritative-empty: this is what makes a revocation reach
  consumer services under REPLACE sync-down). Non-staff tokens carry no claim
  (identical to pre-AS-2 tokens: consumers must treat absence as "no
  information"). Refresh re-reads roles from the DB, so revocation latency is
  bounded by the access-token lifetime (A3); immediate revocation remains the
  Redis user-blacklist.
- **Django admin** for assignments (immutable rows — change = revoke +
  assign; writes routed through the services so audit events are never
  skipped) and a management **API**: `GET|POST /staff-roles/`,
  `DELETE /staff-roles/<assignment_id>/` — gated by staff +
  `authentication.*_staffroleassignment` model permissions
  (mandate / DAC / superuser; never "any staff").
- **AS-1 wiring for the auth service**: `stapel_auth.staff_roles.assignment_roles`
  is a ready-made `STAPEL_ACCESS["ROLE_SOURCES"]` source reading the
  assignment table directly (fresher than any claim). See MODULE.md.
- New error keys: `error.400.unknown_staff_role`,
  `error.400.staff_role_target_not_staff` (docs/errors.json regenerated).

**Heads-up (в.3, breaking on the consumer side when the stapel-core
counterpart lands):** the sync-down in stapel-core's
`get_or_create_user_from_jwt` switches from "upgrade-only" to **REPLACE from
the claim** for `staff_roles` AND for the `is_staff` / `is_superuser`
booleans — auth becomes the source of truth for staff status everywhere.
Migration path for services that today rely on *locally assigned* staff
flags on shadow users: recreate those staffs in the auth service (e.g. via
`POST /admin-users/` + role assignment) **before** upgrading stapel-core;
after the upgrade a login with a fresh token overwrites local
`is_staff`/`is_superuser` with the auth-side values. Old tokens without the
claim change nothing (absence = no information), so mixed fleets degrade
safely during rollout.

### Fixed — shadowed `admin.py` never loaded in production (auth-tails)

- **The Django admin registrations were invisible in production.** The
  `ModelAdmin` classes for `PhoneVerification`, `EmailVerification`,
  `ServiceAPIKey`, `RefreshTokenTracker`, `AuthenticatorChangeRequest` and
  `LoginAttempt` lived in a top-level `admin.py`, but the sibling `admin/`
  package (`admin/__init__.py`) shadows it at the same import path
  (`package-dir = {"stapel_auth": "."}`). Django's admin autodiscover imports
  `stapel_auth.admin`, which resolved to the empty package, so **none of these
  models appeared in the Django admin site.** The registrations now live in
  `admin/__init__.py` and load normally; `admin.py` is deleted. This is a
  behavioural change — the six models now show up in the admin as originally
  intended. No `AlreadyRegistered` conflict: the `admin/` package contained
  only DRF views/serializers/DTOs, no competing `ModelAdmin`.

### Fixed — root-relative URLs break under a mount prefix (auth-tails)

- **QR `scan_url` no longer hardcodes the `/auth/api/` mount point.**
  `QRAuthViewSet.generate` built the scan URL from a literal
  `f"/auth/api/qr/{key}/scan/"`, which is wrong whenever the auth URLconf is
  `include()`d under a different prefix (see `stapel_core.django.mounts` /
  `STAPEL_MOUNTS`). It now derives the path with
  `reverse("qr_scan", kwargs={"key": key})`, so the returned URL follows
  whatever prefix the app is mounted under.
- **OAuth step-up TOTP redirect is anchored to `FRONTEND_URL`.** The OAuth
  callback redirected the browser to a bare `/totp-challenge?…` (a *frontend*
  route) on the backend origin. It now prefixes `FRONTEND_URL`, matching the
  SSO / magic-link redirect convention, so the browser lands on the SPA. When
  `FRONTEND_URL` is unset the redirect stays same-origin-relative, preserving
  the previous behaviour.

### Fixed — five latent crashes exposed by the new coverage suite (quality-auth-coverage)

All five were invisible to the old suite because the affected paths were either
mocked end-to-end or never exercised; the new tests run the real
implementations and every fix ships with regression tests.

- **`cleanup_expired_anonymous_users` raised `AttributeError` on every call.**
  It read `settings.ANONYMOUS_USER_LIFETIME` — a key that does not exist (the
  configured key is `STAPEL_AUTH['ANONYMOUS_USER_LIFETIME_DAYS']`, an int number
  of days, not a `timedelta`), so any invocation crashed before deleting
  anything. Now reads `auth_settings.ANONYMOUS_USER_LIFETIME_DAYS` and builds the
  cutoff with `timedelta(days=...)`.
- **`MagicLinkService.send` raised `NameError` on every real call.** The method
  logs `AuditService.log('magic_link_sent', ...)` but the module never imported
  `AuditService`, so a real magic-link send crashed right after enqueuing the
  email. The import now lives at module scope.
- **Session revoke/confirm endpoints returned HTTP 500 on success.**
  `SessionViewSet.revoke_one`, `confirm_session` and `revoke_all` did
  `from .dto import SimpleStatusResponse`, but the class lives in the top-level
  `stapel_auth.dto` — the success path raised `ImportError` *after* the DB
  mutation (session already revoked/confirmed, then 500 to the client). Imports
  fixed; the endpoints now return their documented 200 payloads.
- **Logout never revoked the session row.** `_logout` imported `SessionService`
  from `otp.services` (it lives in `sessions.services`) inside a swallowed
  `except`, so `revoke_by_jti` never ran and a logged-out session stayed in the
  user's active-sessions list until token expiry. Import fixed.
- **SSO login crashed on `UNIQUE(user_sessions.jti)`.**
  `SSOUserService.issue_session_and_redirect` called `_issue_session_tokens`
  (which already registers the refresh jti as a `UserSession`) and then created
  a *second* session from the same jti — every real SSO login died on the unique
  constraint. It now mints the token pair directly and persists the session
  once, keeping the SSO-specific `sso_login` audit event.

### Changed — coverage raised from 81% to ≥99% line (quality-auth-coverage)

- ~450 tests added across 12 new test files: real `MagicLinkService`,
  `PasskeyService` against a mocked `webauthn.*` crypto boundary, real `pyotp`
  TOTP flows, SessionViewSet/SecurityStatus/AdminAuditLog endpoints, SSO
  service/views branch matrix, `consume_gdpr` via `call_command` + MemoryBus,
  admin registrations via the registry pattern, URL factory gates, OAuth
  provider branches, JWKS RS256, token introspection, and fault-injected
  defensive branches. One `# pragma: no cover` in the whole codebase
  (`admin/serializers.py` — E.164 length guard unreachable after
  `is_valid_number`).

### Removed — dead code excised (quality-auth-coverage)

- **`security_views.py` deleted (271 statements).** The module was fully
  superseded by the feature packages (`security/`, `magic_link/`, `mfa/`) and was
  no longer wired into `urls.py` nor imported anywhere. Not part of the public
  surface (`__init__.py` lazy exports, `MODULE.md`, `README`, `schemas/`), so its
  removal touches no documented API.
- **`oauth/providers.py` deleted (148 statements).** A byte-for-byte duplicate of
  the canonical top-level `oauth_providers.py` (which `apps.py` registers and
  `__init__.py` re-exports `PROVIDER_REGISTRY` from). Its only live reference —
  `oauth/services.py` importing `get_enabled_providers` — now points at the
  canonical module; the function is behaviour-identical (both query the shared
  `stapel_core.oauth` registry).
- **`OTPViewSet.set_auth_cookies` removed** — an unreferenced helper with zero
  call sites (JWT-cookie setting goes through `stapel_core.django.utils`
  directly).
- **Unused `PasswordResetSerializer` / `PasswordResetConfirmSerializer` removed**
  from `password/serializers.py` — never imported; the live password-reset flow
  uses the `PasswordReset{Email,Phone}{Request,Verify}Serializer` family.
- **`magic_link/dto.py` deleted** — `MagicLinkRequestDTO` was never imported
  anywhere (the magic-link views respond through their serializers directly).
- These modules/symbols were dead (not reachable from any URL, registry, or
  public export), so despite being source-level removals the change is
  behaviour-preserving — released as a patch.

### Deprecated — step-up unification: the verification envelope is the one step-up contract (auth-stepup-unification)

- **`POST /totp/step-up/` is deprecated (removed in 1.0).** The endpoint keeps
  working through 0.x but now advertises its retirement: the response carries a
  `Deprecation: true` header and a `Link: …; rel="successor-version"` pointing at
  the `/verification/` flow, the OpenAPI operation is flagged `deprecated`, and
  the endpoint logs a single deprecation warning per process. The one step-up
  contract of Stapel is the verification envelope (`@requires_verification` +
  `error.403.verification_required`); the hand-rolled `X-Step-Up-Token` mechanism
  is superseded.
- **Server-side grant bridge for zero-downtime brownfield transit.** A
  successful `/totp/step-up/` now *additionally* writes a
  `stapel_core.verification` grant for every scope in the new
  `STAPEL_AUTH['LEGACY_STEP_UP_GRANT_SCOPES']` setting (default `["sensitive"]`,
  `max_age = STEP_UP_TTL = 900`). An already-deployed legacy frontend that still
  calls `/totp/step-up/` therefore keeps passing endpoints migrated to
  `@requires_verification`, so a host can migrate its backend guards first and
  its frontend later. Set `LEGACY_STEP_UP_GRANT_SCOPES = []` to disable the
  bridge and issue only the legacy token.
  - **Semantics differ, deliberately:** the legacy `X-Step-Up-Token` is
    one-time; the bridged grant is *reusable within `max_age`* per scope. For
    strict one-shot behaviour, keep `max_age` short. The bridge grants only the
    configured scopes — a step-up never satisfies an unrelated scope (no scope
    escalation).
- **`TOTPService.create_step_up` / `consume_step_up` emit `DeprecationWarning`.**
  Both keep working; the deprecated endpoint uses an internal, warning-free
  helper so a legit call does not double-warn. Removed in 1.0.
- **`error.403.step_up_required` marked deprecated** (kept in the catalogue for
  hosts that still raise it; no stapel-auth code raises it). Removed in 1.0. No
  new error key is introduced and `errors.json` is unchanged.
- **`totp_step_up` audit event is now emitted** by the legacy endpoint on
  success (the `AuditLog` choice already existed but was never written).
- **`@stapel/auth-react`: no change** — the package is envelope-only; no
  `X-Step-Up-Token` bridge is added on the client, per design.

### Added — declarative error remediation + committed `errors.json` (error-remediation)

- **Error registry moved onto the core declarative mechanism with
  `remediation`.** `errors.py` now calls
  `register_service_errors(AUTH_ERRORS, remediation=AUTH_REMEDIATION)`, declaring
  a machine-readable recovery hint (`retry`, `wait_and_retry`, `reauthenticate`,
  `verify`, `fix_input`, `contact_support`, `bug`) for every auth key across the
  verification / login / QR / OAuth / password / magic-link / passkey / SSO /
  captcha flows. The backend en text and remediation are now the canon the
  frontend derives from (previously the frontend guessed remediation from a
  heuristic and shipped its own en fallbacks). Several keys carry deliberate
  intent the heuristic got wrong — OAuth/captcha/passkey ceremonies are
  `retry`-able (not `fix_input`); a disabled account or unconfigured SSO needs
  `contact_support`; `send_failed` is transient (`retry`).

- **`docs/errors.json` committed as a codegen artifact with a drift gate.**
  Generated by core's `generate_error_keys` (the array of `{code, status,
  params, remediation, en}` the frontend consumes), covering every key the
  service can raise — auth's own plus the cross-cutting `verification` and
  `captcha` keys. `tests/test_error_keys.py` is the drift gate: it regenerates
  and asserts byte-for-byte equality with the committed artifact (regenerate
  with `STAPEL_REGEN_ERROR_KEYS=1 pytest tests/test_error_keys.py`), exactly like
  the flow-doc gate.

## 0.5.3 — 2026-07-06

### Changed
- Pinned `stapel-core` to the `>=0.8,<0.9` window (library-standard §7.1: one
  minor window; floor `0.8.0` is published on PyPI — no pin into the void).
- CI: added the release-track job (library-standard §7.4) — installs the package
  the way an end user does (`pip install .`, dependencies resolved from PyPI
  strictly by the declared pins, no git-main core, no editable siblings), asserts
  `stapel-core` resolves inside the `0.8` window, and runs an import smoke.
  Advisory (continue-on-error) until the whole stapel graph is on PyPI; becomes
  the blocking precondition for a `vX.Y.Z` tag once it is.


## 0.5.2 — 2026-07-06

### Packaging
- Tests excluded from the built wheel/sdist (the `stapel_auth.tests`
  subpackage is no longer listed in `[tool.setuptools] packages`). Added
  `[project.urls]`, completed the trove classifiers (MIT/OSI, Python 3.13,
  `Typing :: Typed`, OS Independent, `3 :: Only`, Development Status) and a
  `[tool.ruff]` lint section (single source shared with the git hooks/CI).


## 0.5.1 — 2026-07-05

### Fixed — complete OpenAPI (`@extend_schema`) coverage for the last untyped views

drf-spectacular reported five auth endpoints as "unable to guess serializer"
(APIViews / plain ViewSets whose request bodies it could not introspect),
producing a thin, untyped generated client. Each now carries an
`@extend_schema` reflecting its real contract (request serializer / `request=None`
for bodyless POSTs, response serializers, real error status codes):

- `TokenIntrospectView` (openid) — added `TokenIntrospectRequestSerializer` +
  `TokenIntrospectResponseSerializer` (RFC 7662 shape: always `active`, plus the
  claim fields when valid); `401` for missing/invalid service API key.
- `PasskeyViewSet.register_begin` (mfa) — `request=None`, 200 options / 400.
- `QRAuthViewSet.confirm` / `reject` (qr) — `request=None`, 200 `SimpleStatus`.
- `SessionViewSet.confirm_session` (sessions) — `request=None`.
- `SAMLACSView` (sso) — external IdP form POST documented as `OpenApiTypes.OBJECT`
  (base64 `SAMLResponse`, SAML 2.0 spec-defined), 302 redirect.

Also fixed a misplaced `@extend_schema_view` that listed `AuthViewSet` method
names on `SessionViewSet` (12 "argument not found on view" warnings): the tag
decorator moved to `AuthViewSet` (its real home), and `SessionViewSet` got its
own correct `["Session"]` tags. No runtime/contract change — annotations only.

Known residual: the `LoginResponse` polymorphic union still emits two
"discriminator field status" warnings — `AuthResponse.status` is a 5-value enum,
so it cannot serve as a fixed OpenAPI discriminator key. Both sub-serializers are
fully typed; resolving this cleanly is a schema-modeling change out of scope here.

## 0.5.0 — 2026-07-05

### Added — bilingual flow SA-document trees + release-gate drift check (flow-system.md §4)

stapel-auth is the reference module for the rendered flow SA-documents. The
committed `docs/flows/{en,ru}/` trees (mermaid step diagram, numbered steps,
endpoint table with the step-up verification contract) are generated from the
single language-agnostic `docs/flows/flows.json` by `generate_project_docs`
(stapel-core 0.5.0). The README tags both trees:
`[Flows (EN)](docs/flows/en/README.md) · [Флоу (RU)](docs/flows/ru/README.md)`.

- `tests/test_flow_docs.py` is the **release-gate drift check** (attributes-
  static discipline): it regenerates into a temp dir and asserts byte-for-byte
  equality with the committed tree. Regenerate after a flow/catalog change with
  `STAPEL_REGEN_FLOW_DOCS=1 pytest tests/test_flow_docs.py` and commit
  `docs/flows/`.
- Requires **stapel-core >= 0.5.0** (the `FLOW_DOC_RENDERER` seam,
  `generate_project_docs`, `DOC_LANGUAGES`).

No code or contract change to the auth service itself — flows/catalogs are
unchanged; this ships the rendered documentation artifacts and their gate.

## 0.4.1 — 2026-07-05

### Fixed — `user.registered` emit is now truly best-effort under ATOMIC_REQUESTS

- `otp.views._notify_user_registered` now emits inside its own
  `transaction.atomic()` block. Previously the "swallow never fails
  registration" claim held only in autocommit mode: under `ATOMIC_REQUESTS=True`
  the helper ran inside the request transaction, and a failing emit (outbox
  insert / schema validation) marked that transaction rollback-only
  (`comm/actions.py`). Swallowing the exception did not help — the next DB query
  (`_issue_session_tokens`) raised `TransactionManagementError`, 500-ing the
  request and rolling back the just-created user. Wrapping emit in a nested
  atomic isolates the failure to a savepoint (Django rolls it back and clears
  `needs_rollback`), so registration survives an emit failure in **both** modes.
  Being inside an atomic also silences the emit-outside-atomic guard's
  per-registration WARNING spam in autocommit mode. Transactional-outbox
  ordering is preserved. New regression tests cover both request modes.

## 0.4.0 — 2026-07-05

### Changed — flow i18n reference migration (flow-system.md §2, stapel-core 0.4)

- The three business flows (`auth.passwordless_login`, `auth.password_login`,
  `auth.step_up_verification`) migrated to i18n keys: the `flows.py` literals
  are now the canonical **English** source texts (previously Russian) with
  implicit keys `flow.<id>.title` / `flow.<id>.description` /
  `flow.<id>.step.<order>.note`. This changes the `title`/`description`/`note`
  literals in generated flows.json/markdown to English — hence the minor bump;
  flow ids, structure, orders and API bindings are unchanged.
- New committed catalogs `translations/flows.en.json` and
  `translations/flows.ru.json` (full 20-key set; en mirrors the literals).
  `stapel_core.flows.i18n.resolve_flow_texts` / `generate_flow_docs --lang ru`
  renders the Russian texts from them; other languages fall back to English or
  go through the DOC_TRANSLATOR seam on demand.
- Drift gates in `tests/test_flow_i18n.py`: en catalog == in-code literals,
  ru catalog covers exactly the same key set, resolution renders Russian.
  This is the first-instance pattern every module copies.
- Requires `stapel-core>=0.4.0,<0.5`.

## 0.3.4 — 2026-07-05

### Changed
- CI/pre-commit/pre-push now run `stapel_core.lint.emit_check` (outbox-atomicity
  gate, stapel-core 0.3.3+). Hooks guard-fall back to a skip when core is older.
- `otp.views._notify_user_registered`: annotated the `user.registered` emit with
  an `emit-check: ok` pragma (EMIT002). It is a best-effort post-commit
  notification fan-out — the helper holds no ORM write of its own, the caller
  creates+commits the user independently, and the swallow is intentional so a
  broker/listener outage never fails registration. No behaviour change.

## 0.3.3 — 2026-07-05

### Fixed
- Migration drift under Django 6: the committed migrations were behind the
  models. `0012` regenerates the missing `AlterField`s —
  `AuthAuditLog.event_type` choices (new audit event types added to the enum
  without a migration) and the `SSOConfig.id` / `OrgMembership.id` primary keys
  (created as `AutoField` in `0010` but the app config declares
  `BigAutoField`). `makemigrations --check` is now clean.

## 0.3.2 — 2026-07-04

### Added
- `MODULE.md` — agent-facing extension-point map (part of the July 2026
  framework-wide documentation sweep). No functional changes.

## 0.3.1 — 2026-07-03

### Added
- Verification flows wired to `stapel_core.verification`: registers
  otp_email/otp_sms/totp/passkey factors, challenge endpoints under the
  auth prefix, per-user verification-method preference (migration 0011),
  verification Function with committed schema.


## 0.3.0 — 2026-07-02

### Added
- Step-up verification factors (`otp_email`, `otp_phone`, `totp`,
  `passkey` — interchangeable) registered with
  `stapel_core.verification`; three verification endpoints
  (initiate / verify / status) drive any `@requires_verification`
  challenge in any service.
- Exemplar flows: `auth.passwordless_login`, `auth.password_login`,
  `auth.step_up_verification`.

### Changed
- OAuth login no longer forces OTP (`OAUTH_STEP_UP` defaults to False);
  password-login TOTP step-up stays on (`PASSWORD_LOGIN_STEP_UP=True`).
- Canonical event name `user.registered` (comm action name); legacy Kafka
  topic `stapel.auth.user-registered` retired, `TOPIC_USER_REGISTERED`
  kept as an import alias.

## 0.2.0 — 2026-07-02

### Security

- **SAML (sso_service.py)**
  - `SAMLService.parse_response` now enforces `AudienceRestriction`: when the
    assertion carries audiences, one of them must equal our SP entityID for
    the org, otherwise the response is rejected.
  - `InResponseTo` is validated against the AuthnRequest id stored in cache
    at login (`saml_req:{slug}:{request_id}`) and **consumed** — each request
    id answers exactly one response, exactly once. Responses without
    `InResponseTo` are treated as IdP-initiated and still allowed.
  - Assertion **replay protection**: accepted assertion IDs are cached until
    the assertion's `NotOnOrAfter`; presenting the same assertion again is
    rejected.
  - The ACS view passes the org slug into `parse_response`; SAML timestamps
    with fractional seconds are now parsed.
- **OTP / TOTP throttling**
  - Email and phone OTP verify endpoints (`/email/verify/`, `/phone/verify/`)
    now use the same progressive `LockoutService` pattern as password login:
    5 failed codes lock the identifier (15 min, then 1 h, then 24 h),
    returning `423 error.423.account_locked`; success clears the counter.
  - `/totp/challenge/verify/` is throttled per challenge token with the same
    pattern, and `TOTPService.resolve_challenge` now **invalidates the
    challenge after 5 failed codes** — a stolen challenge token yields at
    most five guesses.
- **QR auth device binding**
  - `POST /qr/generate/` sets a random nonce as an httponly cookie
    (`stapel_qr_{key}`) and stores it with the QR record in Redis.
  - `GET /qr/{key}/status/` for `login_request` keys requires the matching
    cookie — a device that merely saw the QR image can no longer poll the
    key and steal the issued session tokens (`403
    error.403.qr_device_mismatch` otherwise).
  - `session_share` scans by an **unauthenticated** scanner are rejected with
    `403 error.403.qr_unauth_scan` unless the QR was generated with the new
    explicit `allow_unauthenticated_scanner: true` flag (default: false).

### Decoupling / stapel-core integration

- **auth → gdpr import broken**: `stapel_auth/gdpr.py` no longer imports
  `stapel_gdpr.models.ReRegistrationHash` directly. The model is resolved
  lazily via the new `REREGISTRATION_MODEL` auth setting (default
  `"stapel_gdpr.models.ReRegistrationHash"`) using
  `django.utils.module_loading.import_string`; if unavailable, deletion
  degrades to a warning instead of failing. stapel-gdpr is not a hard
  dependency.
- **Signals + comm**: user registration completion (email OTP registration,
  OAuth first login, password registration) now
  - sends `stapel_core.signals.user_registered` (kwargs: `user`, `request`),
  - emits `stapel_core.comm.emit("user.registered", {...})` with the same
    payload the legacy `stapel_core.bus.publish` carried
    (`user_id` (uuid string), `auth_type`, `email`), replacing the direct
    bus publish.
- **Event schemas**: `schemas/emits/user.registered.json` added;
  `user.session_created.json` / `user.session_revoked.json` fixed so
  `user_id` is a string (uuid) matching the real payloads.
- **User references**: `models.py` uses `settings.AUTH_USER_MODEL` string
  references in all FKs (migrations unchanged — verified with
  `makemigrations --check`); code paths (`tasks.py`, `security_views.py`,
  `security/views.py`, `mfa/views.py`) use
  `django.contrib.auth.get_user_model()` instead of importing
  `stapel_core.django.users.models.User`.
- **conf.py hygiene**: `otp/services.py` and `password/services.py` read
  `USE_MOCK_SMS_OTP`, `USE_MOCK_EMAIL_OTP` and `MOCK_OTP_CODE` through
  `auth_settings`, so `STAPEL_AUTH={'USE_MOCK_SMS_OTP': True}` works (flat
  Django settings and env vars still work as fallbacks).

### Composable URLs

- `urls.py` split into per-feature urlpatterns factories, exported from
  `stapel_auth.urls`: `get_otp_urls()`, `get_password_urls()`,
  `get_oauth_urls()`, `get_sso_urls()`, `get_mfa_urls()`, `get_qr_urls()`,
  `get_magic_link_urls()`, `get_sessions_urls()`, `get_admin_api_urls()`
  (plus `get_security_urls()` and `get_openid_urls()`).
- Each factory is gated by the corresponding `AUTH_*` feature flags from
  `conf.py` (`enabled=None` consults the flags; `enabled=True/False`
  overrides). `include('stapel_auth.urls')` behavior is **identical** to the
  previous monolithic urls.py — same paths, same names (this module
  assembles all factories with `enabled=True`; per-request flag gating
  remains in the views).

### Cleanup / packaging

- Deleted dead byte-duplicates: the `sso/` package (`sso/service.py`,
  `sso/views.py` — `urls.py` wires the top-level `sso_views.py` /
  `sso_service.py` pair, which stays) and the top-level `tests_extra.py`,
  `tests_services.py`, `tests_sso.py` (the `tests/` package versions are
  canonical). `pyproject.toml` packages list updated.
- Added `py.typed` marker and included it in package-data.
- New tests: SAML audience/InResponseTo/replay, OTP + TOTP lockout, QR
  device binding and unauthenticated-scanner opt-in, URL factory
  equivalence and flag gating, GDPR lazy model resolution, mock-OTP settings
  routing, user.registered signal/emit + schema validation.
