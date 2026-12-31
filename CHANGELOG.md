# Changelog

## 0.6.0 — 2026-12-30

Security hardening; upgrading is recommended. Review the upgrade notes before
deploying, and refresh the ejected accounts controller, account views and
passkey script through the normal review process. Upgrading from 0.5.1 needs no
migration.

### Upgrade notes

- **First confirmation asks for the account's password.** The first time an
  account proves an address, the confirmation page asks for the password
  chosen at sign-up, or lets the address owner choose a new one. Choosing a new
  one ends every session and removes passkeys and sign-in providers added
  before confirmation. Accounts created through a provider keep the existing
  keep-or-remove choice. An ejected accounts controller must pass the new
  `current_password` parameter and an ejected `accounts/_proof` view needs the
  new fields; doctor reports both as changed upstream.
- **Action Cable.** `ApplicationCable::Connection` must resume sessions with
  `AddAuth::Rails.resume_session(cookies)`. Run
  `bin/rails generate add_auth:session_upgrade` again to rewrite the stock
  lookup; a customised file is left alone and pointed out, and doctor reports a
  connection that still uses the stock lookup.
- **Rails is capped below 8.2.** The gem now requires `rails >= 8.0, < 8.2`.
  The ceiling moves in a release tested on the next Rails line.
- **`challenge_on` is validated.** Unknown action names raise at configuration
  time and strings are converted to symbols. The stored list is frozen: assign
  a new list instead of appending to it.
- **Email change.** Asking to change to an address that is already in use now
  answers like any other request and sends nothing. Requests are limited per
  client network and per account.
- **Host test suites.** Call `AddAuth::Testing.transactional_tests!` once in
  the test setup of a suite that uses Rails transactional tests.
- **Provider sign-in.** Hosts that use `omniauth_openid_connect` should run
  0.8.2 or later, which fixes two ID-token verification flaws. The optional
  `openid_connect` bridge now needs verification key material.

### Security

- A mailbox proof alone no longer confirms an account that has a password, and
  a password reset on a never-confirmed account also removes passkeys and
  sign-in providers added before it.
- A pending address change holds its claim on the new address only while its
  confirmation link is live.
- Objects that carry a session bearer, challenge or handoff secret render as
  filtered in `to_s`, `inspect`, `pp` and JSON.
- Session attributes are computed by AddAuth; a caller can only describe the
  client's address and user agent.
- The parameter filter matches short protocol names such as `code` and `state`
  exactly, so host fields such as `postal_code` are no longer masked.
- A provider callback for a sign-in that AddAuth started is refused when the
  request carries a `nonce` parameter. The nonce for such a sign-in is held in
  the session, and host-owned callbacks are unaffected.
- The optional `openid_connect` bridge returns no result unless it is given
  verification key material, so it never accepts an unverified ID token.
- Per-IP rate limits count each IPv4 address or IPv6 /64 as one client on every
  protected endpoint, as the passkey limit already did. IPv4 counters are
  unchanged.

### Added

- Ruby 4.1 support. Rails 8.0 hosts on Ruby 4.1 need `json < 3.0`, which the
  gem already declares.
- `AddAuth::MaintenanceJob` runs the maintenance pass from a job scheduler;
  `bin/rails add_auth:deliver_pending` is unchanged. The pass also releases
  address claims whose confirmation link has lapsed and reports
  `address_claims_released`.
- Handled failures reach Rails' error reporter and the log, with no request
  data. A permanently rejected message emits `delivery_failed.add_auth`, and a
  request whose encrypted intake expired before its job ran emits
  `request_expired.add_auth`.
- `add_auth:passkeys --no-email-link` leaves email-link sign-in as configured.
  `add_auth:mobile_sessions` now installs the session upgrade it depends on.
- A generated captcha initializer lets an image build boot without provider
  keys when `SECRET_KEY_BASE_DUMMY` is set, and refuses every guarded request
  in that state. A production server without keys still fails to boot.

### Changed

- Resuming a session no longer takes the account lock or writes on every
  request; `last_seen_at` is updated at most once a minute. Host callbacks on
  `Session` do not run for that update.
- A unique violation raised by a host's provisioning callback during sign-up
  is raised instead of being answered as a duplicate address, and a host
  validation on the address is shown as a validation failure.
- Provider and passkey responses with status 429 or 503 carry `Retry-After`.
- Every bundled page sets its own document title.

### Fixed

- reCAPTCHA v2 waits for Google's script to be ready before rendering.
- The passkey script no longer shows raw browser or parser error text, and its
  cancel URL is a Stimulus value.
- The generated `SessionsController` and `PasswordsController` entry points keep
  their CSRF check on a Rails 8.2 prerelease, which moves the framework's
  verification to a new callback.

## 0.5.1 — 2026-10-21

Security hardening; upgrading is recommended. Refresh ejected account and
passkey controllers/views through the normal review process.

- The first email confirmation of an account with a linked sign-in provider
  names that provider in the email and on the page. Only an explicit "Confirm
  and keep" preserves the link; any other confirmation removes it.
- Automatic password lockout gates only password sign-in. It no longer revokes
  existing sessions or blocks passkey, email-link or provider sign-in, never
  counts failures for accounts that cannot use a password, and is cleared by a
  successful password reset. Manual locks are unchanged.
- Sign out everywhere also revokes outstanding email proofs, account proofs
  (such as a pending address change), passkey/provider ceremonies and mobile
  handoffs.
- Rate limits check the IP budget first and charge the identifier budget only
  after a configured challenge passes. Passkey sign-in option requests use their
  own IP budget, and `passkeys.anonymous_limit` now applies per IPv4 address or
  IPv6 /64 rather than globally.

## 0.5.0 — 2026-09-18

- Honor Rails' `primary_key_type` generator setting for all AddAuth-owned tables.
  Support PostgreSQL UUID sessions and mixed integer/UUID account/session keys,
  retaining bigint defaults and deriving references from the existing schema.
- Use creation time and a typed ID in opaque session-page cursors; validate
  revocation and explicitly enabled legacy session adoption for either key type.
  For apps already using hardened sessions, re-run `add_auth:session_upgrade`
  for the new pagination index. Existing tables retain their IDs; refresh ejected
  controllers through the normal review process.
  Follow the [upgrade guide](https://addauthgem.com/upgrading/#uuid-support) for
  the release gate, migration review, opaque client cursors and rollback boundary.

## 0.4.0 — 2026-09-13

- Constrain JSON below 3.0 for the supported Rails decoding API; independently
  installed hosts must be able to decrypt account and email proof deliveries.

- Add explicit optional password-signup confirmation with atomic provisioning and
  initial session issuance. Unverified email stays unverified; required
  confirmation remains the default.
- Add an independent opt-in for single-use password reset proofs to unconfirmed
  password accounts, retaining account restrictions and authority revocation.
- Allow password-only lifecycle/step-up generation without enabling email sign-in.
- Expand the generated Rails initializer with executable defaults and commented
  alternatives. Feature generators update their own setting in that file.

## 0.3.0 — 2026-09-09

Optional account lifecycle, bounded Devise migration and native authentication.
The standard Rails-generator installation remains supported; enable only the
additional capabilities your host needs. The latest-0.x support policy continues.

- Add read-only Devise inventory, additive account preparation, explicit legacy
  password adoption and retired-source write fences. Preserve account IDs and
  reject ambiguous identifier/credential conversions.
- Add optional registration, confirmation/reconfirmation, reset, lock/unlock,
  account changes and remembered sessions with shared Core policy and delivery.
- Integrate maintained provider libraries without owning their registrations,
  protocol exchange, unrelated routes or provider API credentials. Preserve
  identity ownership and require independent enrollment confirmation.
- Add opt-in finite native sessions, account-scoped revocation, S256-bound
  single-use browser handoffs and optional nonce-bound Apple token verification.
  Mobile duration settings are separate from browser settings; refresh-token
  families are not part of this finite profile.
- Verify generated/ejected pages with Turbo, ordinary JavaScript without Turbo
  and permitted no-JS. Add populated migration, checkpoint, compatibility
  rollback, provider and native integration fixtures.

## 0.2.2 — 2026-09-08

- Reject Solid Cache as an authentication rate-limit store: simultaneous first
  increments can be lost. Runtime fails closed and doctor explains how to
  configure a separate atomic store. Solid Queue and ordinary application
  caching remain independent choices. No schema, cookie or job-format change.
- Add checksum-pinned upgrades from the published 0.2.1 package to the candidate
  and back, including persisted authority, pending delivery and customized
  ejections; run this acceptance on every supported Ruby/Rails CI combination.
- Verify Solid Queue with a separate queue database, demonstrate Solid Cache
  counter unsuitability on PostgreSQL, and measure bounded maintenance.
- Refresh immutable checkout action pins to 7.0.1 and add upgrade/compatibility
  guidance. See the upgrade guide before changing a deployed bundle.

## 0.2.1 — 2026-09-07

- Install release dependencies into RubyGems' normal gem path so the attestation
  preload and Bundler resolve the same OpenSSL version. Check that loading order
  before requesting publishing credentials. Retain OIDC and attestations.
- The immutable `v0.2.0` tag passed all acceptance checks but did not publish a
  package because its release action hit an OpenSSL activation conflict.
  Authentication runtime and feature behavior are unchanged from that candidate.

## 0.2.0 — 2026-09-07

First integrated 0.2 release for Rails 8.0 and 8.1 hosts on Ruby 3.3, 3.4 and
4.0. Local integration acceptance covers real stores, generated hosts, browser
journeys and SMTP/queue/cache recovery. Hosts own verification of their production
providers and physical devices. Review generated changes when upgrading this
pre-1.0 API. The earlier `v0.1.0` tag did not publish a gem.

### AddAuth name

- Rename the development gem from Latchkey to `add_auth`, with Ruby namespace
  `AddAuth` and `add_auth:*` generators/tasks. Standard Rails/Thor naming handles engine loading, models, controllers and
  generator discovery without an inflection override.
- Fresh installations use AddAuth tables, configuration, cookies, cryptographic
  contexts, jobs and ejection manifests. This release does not migrate an
  existing Latchkey installation or provide a legacy namespace alias.

### Operations and documentation

- Bound session pages to 50 candidates plus the current browser and one lookahead,
  using account-scoped creation-order cursors. Add session lookup/retention indexes.
- Bound each maintenance operation to 100 rows by default (configurable 1–1000).
  Add opt-in session and email/notification receipt retention. Recheck eligibility
  during cleanup, protect active delivery leases and report completed-pass counts.
- Check standalone notification queue/mail configuration and successful cleanup
  in doctor; fail the sweep if the queue declines a handoff.
- Add local Redis/Sidekiq/SMTP restart and retry acceptance without runtime
  dependencies on those services.
- Expand the RubyGems-first manual with passkeys, reauthentication, recovery,
  notifications, testing and operations guides, highlighted code and accessible
  Mermaid diagrams. Email themes remain an optional host presentation choice.

### Security and lifecycle hardening

- Prevent fixed-window rate-limit bursts and cap anonymous passkey ceremonies;
  require production doctor to observe a recent successful cleanup run.
- Return an unavailable response for invalid passkey configuration and safely
  redirect when a step-up purpose is removed during a request.
- Keep generated-host Gemfiles and lockfiles isolated under Bundler 4, and serve
  public assets through a stateless controller restricted to GET/HEAD.
- Atomically retire the browser's previous session on password/email sign-in,
  including account switches; retain it on failed proof or database rollback.
- Invalidate installed email tokens on password/address changes even while email
  sign-in is disabled, preserving hosts without email persistence.
- Recheck current account, initiating session and bearer generation under lock
  for revoke-one. Its Core API now requires the initiating `session:`.
- Treat mail callback/interceptor suppression as cancellation: revoke the link,
  emit `delivery_cancelled.add_auth` with only the issuance ID, and never mark it
  delivered or resend it. Actual delivery errors retain the same-intent retry.
- Apply shared abuse/CSRF/challenge policy to legacy and new password entry
  points; throttle and lock password reauthentication for revoke-all.
- Bind step-up to proof time, current credentials and bearer generation, and
  recheck authority under the transaction lock. Require transaction-owned email
  session creation, including connection/thread provenance.
- Redact provider tokens/secrets; classify outages accurately and bound provider
  payloads, scores, network deadlines and response sizes.
- Use scoped Stimulus widgets with Turbo retry/cache cleanup, shared session-only
  assets, HTML/stream reauthentication errors and correct frame/redirect behavior.
- Fail closed on missing production captcha configuration; expand doctor and
  packaged-host/README tests. Pin release actions, require tested tag provenance
  and add PostgreSQL CI plus the Ruby 4.0/PostgreSQL branch checks.
### Authentication features and host integration

- Add explicit email/passkey-only mode, rejecting password proof while keeping
  installed Rails password aliases guarded. Support a User without password
  methods during email-address invalidation. Default password behavior is unchanged.
- Require authenticated sessions on account-management endpoints even in hosts
  whose general page guard permits anonymous readers; retain public proof routes.
- Add optional browser-bound ordinary email links and public password/email/passkey
  reauthentication, always binding email elevation to its browser/session/purpose.
- Add discoverable passkey enrollment, explicit/conditional sign-in, management,
  UV and exact RP/origin enforcement, atomic counters and last-credential checks.
- Add trusted-address recovery with replacement grants and opt-in strict policy
  enforced across sign-in, reset, fallback, feature toggles and policy changes.
- Add encrypted security-notification intents sharing email delivery leases,
  retries, cancellation and the pending-delivery/expired-ceremony sweep.
- Add complete view/controller/JavaScript/mailer-view ejection, preserved source
  fingerprints, doctor upstream diffs and framework-neutral browser/mail helpers.
- Require WebAuthn 3.4.3 or newer in the 3.x line and Public Suffix 7.x for the
  verified ceremony API and RP public-suffix validation; Ruby/Rails floors stay.

- Add the signed-ID session bridge, random bearer cookies, absolute/idle expiry,
  revocation, safe return paths and host password/address invalidation hooks.
- Add authenticated session visibility and revoke-one management at `/sessions`;
  metadata excludes bearer material and ownership is checked under the account lock.
- Add password-reauthenticated `/sessions/revoke-all`, which revokes every active
  bearer under the account lock and clears the initiating browser.
- Add the Rails-independent step-up policy foundation: purpose-bound grants,
  separate freshness/strength windows, session/account binding and passkey UV
  enforcement, persisted evidence, atomic bearer rotation and host mutation guards.
- Complete the default email sign-in path with encrypted request jobs, idempotent
  issuance, leased delivery retries, recovery sweep, inert link confirmation and
  deliberate account switching. Keep public request responses generic.
- Add shared HTML/Turbo login pages, no-JS password/email flows, scoped CSS and
  semantic class/stylesheet overrides for host Bootstrap and Tailwind builds.
- Add server-backed Turnstile and reCAPTCHA v2/v3 challenge adapters with
  hostname/action/score checks, bounded HTTPS verification, explicit closed/open
  outage policy, provider markup and a Turbo-safe reCAPTCHA v3 submit bridge.
- Add `add_auth:challenge turnstile|recaptcha` scaffolding with environment-keyed
  secrets and an idempotent fixed challenge asset route.
- Extend `add_auth:doctor` to verify session elevation columns, challenge policy
  and the reCAPTCHA v3 asset route alongside origin/mail/cache checks.
- Add view ejection, fresh-host installation tests, CSRF-enabled Chrome journeys,
  real cookie/worker failure tests and permanent default-color contrast checks.

- Add the Rails-backed email-token persistence slice: atomic replacement and
  consumption/session persistence, encrypted expiring delivery intent, replay,
  address/eligibility checks, rollback and query-cache protection.
- Add `add_auth:email_tokens` with additive schema and custom-model preservation;
  add inert configuration install and per-feature session/email generators.
- Require explicit strong HMAC key material in Core; derive Rails defaults through
  the engine and make challenge verification outcomes immutable.
- Add shared fake/SQLite contracts, host request specs, fresh Rails generator tests
  and a Ruby/Rails CI matrix. Replace generated Minitest stubs with RSpec coverage.
