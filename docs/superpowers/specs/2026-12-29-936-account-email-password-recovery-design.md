# Account Email & Password Update Flows, Risky-Device MFA, 24h Recovery Window & SSO — Design Spec (Issue #936)

- **Date:** 2026-12-29
- **Issue:** [Concord-Voice/Self-Hosted#936](https://github.com/Concord-Voice/Self-Hosted/issues/936)
- **Repository:** `Concord-Voice/Self-Hosted` (public)
- **Baseline:** `4c18d0d2d` (highest migration `000284`)
- **Design Panel:** `architect` + `system-engineer` (reconciled)
- **Governing Docs:** `docs/adr/0046-account-authentication-and-recovery.md`, `.claude/rules/domains/backend.md`, `.claude/rules/domains/migrations.md`

---

## 1. Scope & Boundary (`#936` vs. `#937`)

### In Scope for `#936`
1. Paired PostgreSQL 16 migrations `000300_account_recovery_window.{up,down}.sql` and `000301_validate_phone_mfa_secondary_purpose.{up,down}.sql` creating the shared recovery lifecycle state machine, 24-hour credential/factor snapshot store, durable secondary-MFA / forgot-password challenge store, single-use SSO re-authentication proof store, and widening `phone_mfa_operations_purpose_check` with `'secondary_mfa'`.
2. New dependency-free domain package `services/control-plane/internal/accountrecovery` (zero circular imports).
3. Hardened `POST /api/v1/users/me/email/begin` and `POST /api/v1/users/me/email/confirm` (`internal/mfa/backup_emails.go`) — preserving full backwards compatibility with existing callers.
4. Hardened `POST /api/v1/users/me/password` (`internal/users/handlers.go`) — preserving full backwards compatibility while adding inline `forgot_password` fallback (`e2ee_reset: false` re-wrap vs. `e2ee_reset: true` explicit key reset).
5. Helper endpoints:
   - `POST /api/v1/users/me/account-change/secondary-mfa/send`
   - `POST /api/v1/users/me/password/forgot/send-code`
   - `POST /api/v1/auth/sso/:provider/reauth/begin`
   - `POST /api/v1/auth/sso/:provider/reauth/complete`
6. 72-hour `post_recovery` cooldown guard on primary email, password, and authenticated backup-email mutations (exempting sessionless third-party backup-email disavowal).
7. Tokenless "Verification and Recovery" notification email template (`internal/email`) sent to old primary + verified backup email(s) with static `RECOVERY_PORTAL_URL` (zero tokens/query params per ADR-0046).
8. Closed-enum `securityevent` additions (4 reason codes, 3 route templates), 4 `stepup.Purpose` additions, `docs/api/openapi.yaml` updates, and `docs/adr/0046-account-authentication-and-recovery.md` implementation note.

### Explicitly Deferred to `#937`
- Auth middleware enforcement of `in_recovery` (Containment Gate).
- Unauthenticated/browser Recovery Portal Containment Gate, Authentication Crucible, Remediation, Post-Recovery exit, and IOC storage/ingestion endpoints.
- `#936` lays the schema and state machine so `#937` transitions `recovery_eligible -> in_recovery -> post_recovery` with **zero `ALTER TABLE` churn** on `#936`'s tables.

### Explicitly Untouched
- `internal/users/keymaterial.go` (`replaceKeyMaterialTx` is reused directly as one of the four allowed `public_keys` writers).
- `internal/middleware/auth.go`, unauthenticated `/auth/recovery/*` routes, Recovery Circle, Trusted Device recovery, `internal/authority*`, `services/media-plane/`, `client/admin/`, and `packages/`.

---

## 2. Database Schema (Paired Migrations `000300` + `000301`)

### Design Constraints
- **Zero alterations to `users`:** Avoids `ACCESS EXCLUSIVE` on `users` and preserves migration `000189`'s strict credential-column classification (`TestMigration000189_CredentialColumnsAreAllClassified`).
- **No `accountguard`-reserved column names:** Neither `000300` nor any Go code outside `internal/accountguard` uses `enrolled_at`, `enrol_class`, or `matures_at`.
- **Single-transaction migration files:** `golang-migrate` executes each `.sql` file as one implicit transaction. Plain `CREATE INDEX` is used on newly created empty tables; widening `phone_mfa_operations_purpose_check` splits `ADD CONSTRAINT ... NOT VALID` + swap (`000300`) from `VALIDATE CONSTRAINT` (`000301`).

### `000300_account_recovery_window.up.sql`
Leading statement: `SET LOCAL lock_timeout = '3s';`

1. **`account_recovery_states`** (1:1 sibling of `users`):
   - `user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE`
   - `state VARCHAR(32) NOT NULL DEFAULT 'none'` (`CHECK IN ('none','recovery_eligible','in_recovery','post_recovery')`)
   - `eligible_opened_at TIMESTAMPTZ`, `eligible_expires_at TIMESTAMPTZ` (both non-null and ordered when `state = 'recovery_eligible'`)
   - `recovery_started_at TIMESTAMPTZ` (non-null when `state = 'in_recovery'`; reserved for `#937`)
   - `recovery_completed_at TIMESTAMPTZ` (reserved for `#937`)
   - `post_recovery_until TIMESTAMPTZ` (non-null when `state = 'post_recovery'`)
   - `last_trigger_kind VARCHAR(32)` (`CHECK NULL OR IN ('email_change','password_change','forgot_password_change','forgot_password_reset')`)
   - `active_snapshot_id UUID` (FK to `account_recovery_snapshots(id) ON DELETE SET NULL`)
   - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
   - Partial indexes on `(eligible_expires_at) WHERE state = 'recovery_eligible'` and `(post_recovery_until) WHERE state = 'post_recovery'`.

2. **`account_recovery_snapshots`** (append-only within 24h window):
   - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
   - `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
   - `trigger_kind VARCHAR(32) NOT NULL` (same 4-value CHECK)
   - `old_username`, `new_username` (`VARCHAR(50) NOT NULL`)
   - `old_primary_email`, `new_primary_email`, `old_primary_email_norm`, `new_primary_email_norm` (`VARCHAR(255) NOT NULL`)
   - `old_password_hash` (`TEXT NOT NULL`, Argon2id PHC string only; never logged or returned). The new hash is not stored
   - `old_credential_descriptor` (`TEXT`; NULL for a legacy credential. A split credential, ADR-0051, needs its descriptor to be used again)
   - `backup_emails_snapshot JSONB NOT NULL DEFAULT '[]'::jsonb` (verified backup addresses)
   - `mfa_methods_snapshot TEXT[] NOT NULL DEFAULT '{}'`
   - `totp_secret_enc BYTEA`, `totp_secret_nonce BYTEA`, `totp_key_version INTEGER`, `totp_last_used_step BIGINT` (all-or-nothing tuple CHECK; sealed AES-GCM under `mfa.Keyring`)
   - `backup_codes_hash TEXT[] NOT NULL DEFAULT '{}'`, `backup_codes_used BOOLEAN[] NOT NULL DEFAULT '{}'`
   - `webauthn_credentials_snapshot JSONB NOT NULL DEFAULT '[]'::jsonb` (public metadata only)
   - `phone_factor_id UUID`, `phone_factor_revision UUID`, `phone_ciphertext BYTEA`, `phone_nonce BYTEA`, `phone_encryption_key_version INTEGER`, `phone_destination_digest TEXT`, `phone_selected_route TEXT` (all-or-nothing tuple CHECK; route `IN ('text','whatsapp')`)
   - `sso_identities_snapshot JSONB NOT NULL DEFAULT '[]'::jsonb`
   - `expires_at TIMESTAMPTZ NOT NULL`, `consumed_at TIMESTAMPTZ`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()` (`CHECK (expires_at > created_at)`)
   - Indexes: `(user_id, expires_at DESC)`, `(old_primary_email_norm, expires_at) WHERE consumed_at IS NULL`, `(expires_at)`.
   - **Multi-change retention invariant:** A second credential change within 24 hours appends a new snapshot row, updates `active_snapshot_id`, and extends `eligible_expires_at = GREATEST(eligible_expires_at, clock_timestamp() + interval '24 hours')` without destroying earlier snapshots. Their `expires_at` moves with the window, up to 7 days after each was created, so `#937` can authenticate the owner's original pre-takeover credentials.

3. **`account_change_challenges`** (durable secondary-MFA & forgot-password email OTP challenges):
   - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
   - `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
   - `action_kind VARCHAR(32) NOT NULL` (`CHECK IN ('email_change_secondary','password_change_secondary','password_forgot_email','password_forgot_secondary')`)
   - `credential_epoch TEXT NOT NULL DEFAULT ''` (`CHECK (credential_epoch = '' OR credential_epoch ~ '^[0-9a-f]{32}$')`)
   - `login_family_id UUID NOT NULL`
   - `target_email_norm VARCHAR(255)`, `primary_method VARCHAR(32)`, `allowed_secondary_methods TEXT[] NOT NULL DEFAULT '{}'`
   - `code_hash BYTEA` (`CHECK NULL OR octet_length(code_hash) = 32`)
   - `delivery_channel VARCHAR(32)` (`CHECK NULL OR IN ('primary_email','backup_email','phone')`), `delivery_target_id UUID`
   - `send_count INTEGER NOT NULL DEFAULT 0` (`CHECK BETWEEN 0 AND 3`), `failed_attempts INTEGER NOT NULL DEFAULT 0` (`CHECK BETWEEN 0 AND 5`)
   - `primary_verified_at TIMESTAMPTZ`, `consumed_at TIMESTAMPTZ`, `expires_at TIMESTAMPTZ NOT NULL`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
   - Indexes: `(user_id, action_kind, expires_at) WHERE consumed_at IS NULL`, `(expires_at)`.

4. **`sso_reauth_proofs`** (single-use fresh IdP OIDC re-auth tokens, modeled on `000162`):
   - `token_hash BYTEA PRIMARY KEY` (`CHECK octet_length(token_hash) = 32`)
   - `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
   - `provider VARCHAR(32) NOT NULL` (`CHECK IN ('google','apple')`)
   - `purpose VARCHAR(64) NOT NULL` (`CHECK IN ('account.email_change','account.password_change')`)
   - `credential_epoch TEXT NOT NULL DEFAULT ''` (same 32-hex CHECK)
   - `login_family_id UUID NOT NULL`
   - `expires_at TIMESTAMPTZ NOT NULL`, `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()` (`CHECK (expires_at > created_at)`)
   - 5-minute TTL, capped at 8 live rows per user on mint, consumed atomically via `DELETE ... RETURNING` (rollback restores it).

5. **`phone_mfa_operations_purpose_check` widening:**
   - Adds `'secondary_mfa'` via `ADD CONSTRAINT phone_mfa_operations_purpose_check_v2 ... NOT VALID`, drops old constraint, renames v2 into place.

6. **`account_factor_removals`** (when a user last lost a usable factor):
   - `user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE`, `removed_at TIMESTAMPTZ NOT NULL`
   - Written only by `ENABLE ALWAYS` triggers on `user_mfa_totp`, `user_mfa_webauthn`, `user_mfa_phone_factors` and `user_backup_emails`. The sweeper deletes a row after 72 hours.

7. **`000300_account_recovery_window.down.sql` (fail-closed):**
   - `SET LOCAL lock_timeout = '3s';`
   - `LOCK TABLE ... IN ACCESS EXCLUSIVE MODE` before checking emptiness (guarded with `to_regclass`).
   - Refuses rollback (`RAISE EXCEPTION`) if any active `recovery_eligible`/`in_recovery` row, unexpired `post_recovery` row, or `'secondary_mfa'` phone operation exists.
   - Restores and validates original 5-value `phone_mfa_operations_purpose_check`, then drops the factor-removal triggers and the 5 new tables.

### `000301_validate_phone_mfa_secondary_purpose.{up,down}.sql`
- Up: `SET LOCAL lock_timeout = '3s'; ALTER TABLE phone_mfa_operations VALIDATE CONSTRAINT phone_mfa_operations_purpose_check;`
- Down: deliberate no-op comment (`000300.down.sql` restores and validates the original 5-value constraint so `up -> down -> up` preserves identical `pg_constraint.convalidated` state).

---

## 3. Package Architecture (`internal/accountrecovery`)

Zero import cycles: `internal/accountrecovery` imports only stdlib, `google/uuid`, `lib/pq`, `redis/go-redis/v9`, `internal/credepoch`, `internal/email`, `internal/loginfamily`, `internal/securityevent`, and `pkg/logger`. It does **not** import `auth`, `mfa`, `users`, `oauth`, or `stepup`.

- `state.go`: `State`, `TriggerKind`, `PostRecoveryCooldownError`, `ErrRecoveryInProgress`, `EnforceChangeAllowedTx`, `OpenRecoveryWindowTx`.
- `snapshot.go`: `SnapshotData`, `BackupEmailSnap`, `WebAuthnCredSnap`, `SSOIdentitySnap`, `CaptureSnapshotTx` (reads under caller's existing `users` lock).
- `risk.go`: `DeviceSignal`, `DeviceRiskResult`, `AssessDeviceRisk` (read-only pool queries outside mutating tx).
- `challenge.go`: `Challenge`, `ActionKind`, `CreateChallengeTx`, `LoadChallengeForUpdateTx`, `RecordChallengeCodeTx`, `VerifyAndConsumeChallengeTx`, `ComputeUnusedSecondaryMethods`.
- `sso_reauth.go`: `MintSSOReauthProof`, `SpendSSOReauthProofTx`.
- `notify.go`: `RecoveryMailer` interface (satisfied by `*email.Service`), `NotifyRecoveryWindowOpened` (deduplicates old primary + verified backup emails, detached `context.WithoutCancel` with 10s timeout, logs fixed `failure_class` only).
- `sweep.go`: `SweepExpired` (invoked from hourly `runCleanup` loop in `cmd/server`).

**Cross-package wiring:**
- Optional `SecondaryMFAChecker` interface in `internal/users`, satisfied by `*mfa.Handler` (exposing `VerifyCodeWithMethodTx`, `VerifyPhoneSecondaryMFATx`, `PhoneSecondaryOffer`, and `RecoveryPolicyTx`).
- Extracted `requireAccountRecoveryWired` boot guard helper in `internal/api/router.go` to stay within `NewRouter`'s `go:S3776` cognitive-complexity ceiling of 15.

---

## 4. Risky/Unseen-Device Classifier & Secondary MFA Policy

### 5-Step `AssessDeviceRisk` Rule (runs pre-transaction)
1. **Active session signal mismatch (stolen-token replay):** The caller's own refresh row is read also after it was rotated or revoked. No such row → **`Risky = true`** (`session_unknown`). If the row's `machine_id` and the request's `X-Machine-Id` differ, also when only one of them is empty → **`Risky = true`** (`session_machine_mismatch`). Else if both `machine_id` values are empty and both IPs are non-empty and differ → **`Risky = true`** (`session_ip_mismatch`).
2. **Trusted recovery device match:** Non-empty `X-Machine-Id` matching a `trusted_recovery_devices(user_id, machine_id)` row designated `>= 24h` ago → **`Risky = false`**. A device designated just now proves nothing, because the person asking may have designated it.
3. **Previously seen device history (>= 24h):** Non-empty `X-Machine-Id` matching a `refresh_tokens` row created `>= 24h` ago (or empty `machine_id` matching IP + `User-Agent` `>= 24h` ago) → **`Risky = false`**. The age of the login family does not count, because a refresh can move an old session to a new device.
4. **New-account initial session grace (< 24h since signup):** `users.created_at > NOW() - INTERVAL '24 hours'`, no step-1 mismatch, and no other distinct `machine_id` on an earlier `refresh_tokens` row → **`Risky = false`**.
5. **Default:** **`Risky = true`** (`unseen_device`).

*Residual:* `X-Machine-Id` is client-asserted until device-bound keys ship; keep `AssessDeviceRisk` behind a narrow boundary for future strengthening.

### Secondary MFA Deduplication & Harm-Reduction Fail-Open
- Factor families: `totp` and `backup_code` share family `totp` (cannot pair TOTP primary with backup-code secondary).
- Deterministic unused candidate order (excluding families consumed in primary/supplemental step):
  1. `totp` (confirmed, mature)
  2. `webauthn` (≥1 enrolled credential, mature)
  3. `backup_email` (≥1 verified, uncontested, **mature** backup email when email delivery is available)
  4. `phone` (enabled, mature factor when `phoneOps.PhoneAvailable()`)
- **Factor maturity:** every factor counts only 72 hours after it was added. The interval comes from `accountguard_maturity_stamp()` (migration `000189`). A phone factor has no `matures_at` column, so its `enabled_at` plus that interval is used. If the only unused factor is still maturing, the change is refused with `403 secondary_mfa_not_ready` and no challenge is stored.
- **Removed factors:** triggers on the four factor tables record in `account_factor_removals` when a user last lost a usable factor. If no unused factor is left and one was removed within the same 72 hours, the change is refused in the same way. Without this, a device that owes a second factor could remove the factor and go on.
- **Forgot-password follows account recovery:** the signed-in reset by mailbox code runs the same policy as signed-out recovery (`RecoveryPolicyTx`), on known devices too. An account that recovery refuses gets `503`. One that owes a further factor there owes it here as the second factor. One that owes more than one gets `403 account_recovery_required`.
- **Backup-email codes:** at most 10 per user per day on this route.
- If `len(available) == 0`: emit `securityevent.ReasonRiskyDeviceSecondaryMFAExhausted` (`EventSecurityControl`, `OutcomeDegraded`, `SeverityMedium`) and proceed (**lead-accepted harm-reduction residual**).
- If `len(available) > 0` and no secondary factor was supplied yet: return the proofs of this request (`ReturnFactorsTx`), commit the `account_change_challenges` row and answer `403 secondary_mfa_required`. The client sends the same proofs again together with the second factor, and both are consumed in the transaction that makes the change. Emits `ReasonRiskyDeviceSecondaryMFATriggered`.

---

## 5. Hardened API Contracts (Backwards-Compatible)

### `POST /api/v1/users/me/email/begin`
- Accepts existing fields plus optional `sso_reauth_token`, `secondary_challenge_id`, and `secondary_mfa { method, code }`.
- Fixes missing `AcquireEmailAddressLockTx` before `users` lock.
- Enforces `post_recovery` 72h cooldown & `in_recovery` refusal (`403 post_recovery_cooldown` / `409 account_recovery_in_progress`).
- Enforces fail-closed per-address email issuance budget (max 5 codes / 15m per target mailbox, so tags and alias domains share one budget; Redis failure → `503`).
- SSO-only accounts (`EffectivePasswordLoginDisabled`) accept either `sso_reauth_token` (`purpose = account.email_change`) or stored `password` (E2EE passphrase) + primary MFA; otherwise return `403 sso_reauth_required`. An account that signs in with a password gets `403 sso_reauth_not_allowed` for an SSO proof.
- A change confirmed by SSO always counts as risky, because `auth_time` cannot be required: Google sends it only for apps with the session age claim enabled, and Apple never does.
- Inserts a 10-minute `user_email_reservations (reason = 'pending_change')` row under the email advisory lock.
- Returns `200 OK { change_id, email, expires_at }`.

### `POST /api/v1/users/me/email/confirm`
- Retains request `{ change_id, code }` and Redis key `primary_email_change:<changeID>` (with fail-closed 5-attempt cap deleting code on 5th failure).
- Inside one transaction: advisory email lock → writer barrier → `users FOR NO KEY UPDATE` → epoch/family guard → `EnforceChangeAllowedTx` → delete caller's own `pending_change` reservation + `CheckAddressAvailableTx` → `OpenRecoveryWindowTx` (24h `recovery_eligible` + snapshot) → insert `displaced_primary` 72h reservation → update `users.email` → `rotateCredentialFamiliesTx` (`credential_epoch` + terminalize prior `login_families`) → revoke `refresh_tokens`.
- Post-commit: `fenceOp.Commit`, `CloseCommittedFamilies`, additive continuation token pair (`access_token`, `refresh_token`, `session_id`), emit `recovery_eligible_opened`, send tokenless "Verification and Recovery" notice to old primary + verified backup email(s).

### `POST /api/v1/users/me/password`
Three explicit modes (all enforce 72h `post_recovery` cooldown, risky-device secondary MFA, `OpenRecoveryWindowTx`, `credential_epoch` rotation + `login_families` terminalization + `refresh_tokens` revocation + `CloseCommittedFamilies`, continuation token pair, `recovery_eligible_opened`, and tokenless notification email):
1. **`forgot_password: false` (default):** Byte-identical contract — `current_password` required, `e2ee_reset: true` rejected (`400`), atomic re-wrap of `user_keys`, `presence_override`, and all 4 `sync_domains` (including `link_preview_policy` + `409 client_update_required`).
2. **`forgot_password: true, e2ee_reset: false`:** In-session re-wrap — `current_password` omitted; requires primary inline MFA (when enrolled) + `supplemental_mfa` (`totp`, `webauthn`, `email_code`, or `sso_reauth`; the last one only when password sign-in is off).
3. **`forgot_password: true, e2ee_reset: true`:** Password-unknown E2EE reset — `current_password` omitted; requires RSA-4096 SPKI `public_key` + `acknowledge_data_loss: true` + primary MFA + `supplemental_mfa`. Runs inside `presenceHistory.WithReadySenderMode(..., ForcedSecurityClear, ...)`, enforces `keystatus.RefuseIfBound[Tx]` (`409 authority_key_bound`), invokes existing `replaceKeyMaterialTx`, deletes stale password-derived `sync_domains` rows, and completes `ForcedSecurityClear`. Those rows and the messages encrypted to the old keys cannot be read afterwards. The snapshot does not hold them, so a recovery cannot bring them back either.

### Helper Dispatch Endpoints
- `POST /api/v1/users/me/account-change/secondary-mfa/send` (`mfaHandler`, under `userRoutes`, `RateLimitByUserFailClosed(5, 15m)`).
- `POST /api/v1/users/me/password/forgot/send-code` (`usersHandler`, under `userRoutes`, `RateLimitByUserFailClosed(3, 15m)` and 10 codes per day, primary email only).
- `POST /api/v1/auth/sso/:provider/reauth/begin` & `/complete` (`oauthHandler`, under `protected` `/api/v1/auth`, `RateLimitByUserFailClosed(10, 15m)`, requires `X-Concord-SSO-Client-Binding`, Google `prompt=login` + `max_age=0`, `iat <= 5m`, strict `(provider, provider_user_id)` match preserving Apple `privaterelay` non-auto-link rules).

### `post_recovery` 72-Hour Cooldown Coverage
- **Blocked:** `ChangePrimaryEmailBegin`, `ChangePrimaryEmailConfirm`, `ChangePassword`, `SendForgotPasswordEmailCode`, `AddBackupEmail`, `VerifyBackupEmail`, `DeleteBackupEmail`, `SetBackupEmail`, `SetEmailMFATarget`.
- **Explicitly exempted:** Sessionless third-party backup-email self-removal (`POST /api/v1/auth/backup-email/remove/confirm`) so a third-party mailbox owner can always disavow an unwanted link.

---

## 6. Canonical Transaction Lock Order & Concurrency Invariants

Every mutating transaction uses `sql.LevelReadCommitted` and acquires locks in this strict global order:
1. `auth.AcquireEmailAddressLockTx(ctx, tx, normalizedEmail)` *(email routes only)*
2. `loginfamily.EnsureWriterBarrierTx` / `AcquireWriterBarrierTx` (`login_family_rollout FOR SHARE`)
3. `users` row lock (`FOR NO KEY UPDATE` for all writers; `FOR SHARE` only on read-only paths — never upgrade `FOR SHARE` to `FOR NO KEY UPDATE`; lazy timestamp check on `FOR SHARE`, auto-clear to `'none'` only under `FOR NO KEY UPDATE` or sweeper)
4. `account_recovery_states FOR UPDATE` → `account_change_challenges FOR UPDATE` → `sso_reauth_proofs DELETE ... RETURNING`
5. Step-up / inline MFA / phone factor verification
6. `CaptureEpochTargetsTx` → `fenceOp.RotateTx` → `RevokeFamiliesForEpochTx`
7. Snapshot capture & `account_recovery_states` upsert (`recovery_eligible`)
8. Domain mutations in migration-age order (`user_preferences` → `saved_gifs` → `friend_organization` → `presence_override_preferences` → `link_preview_policies`, or `ForcedSecurityClear` + `replaceKeyMaterialTx`; `user_email_reservations` + `users.email`) → `refresh_tokens` revocation

- **Zero Redis / SMTP / Twilio calls inside any `*sql.Tx`,** except the one Redis read of the legacy SMS marker in `RecoveryPolicyTx`, which signed-out recovery makes in the same place.
- Use `clock_timestamp()` (not `now()`) for in-transaction deadline comparisons.
- Preserve exact `errCommitAmbiguous` discipline (`fenceOp.ReconcileCommittedEviction`, `CloseCommittedFamilies`, no `Rollback`, no budget `Clear`, no notice emails).

---

## 7. Config, Tokenless Email, Telemetry, Guard Tests & Adjudicated Decisions

### Config (`RECOVERY_PORTAL_URL`)
Optional non-secret env var (validated HTTPS in every environment, zero query/fragment/userinfo):
- Default: `"https://concordvoice.chat/recovery"` when `INSTANCE_TYPE == "saas"`, `""` when `INSTANCE_TYPE == "self-hosted"`.
- Wired in `pkg/config/config.go`, `services/control-plane/.env.example`, `docker-compose.production.yml`, and self-host compose if env vars are enumerated there.

### Tokenless Email Template
- `services/control-plane/internal/email/templates/account_change_recovery_notice.html` + `SendAccountChangeRecoveryNotice`.
- Sent post-commit to old primary email + verified backup email(s) (deduplicated).
- Zero tokens, zero query parameters, zero new-email leakage. When `RECOVERY_PORTAL_URL == ""`, directs the user to open the Concord Voice app's Recovery flow without rendering a broken web link.

### Closed `securityevent` & `stepup.Purpose` Additions
- `ReasonCode` (+4, added to `const` + `reasons` map): `recovery_eligible_opened`, `risky_device_secondary_mfa_triggered`, `risky_device_secondary_mfa_exhausted`, `post_recovery_cooldown_enforced`.
- `RouteTemplate` (+3, added to `const` + `routes` map + `router.go` `nightwatchRoutes`/`nightwatchFallbackEvents`): `POST /api/v1/users/me/email/begin`, `POST /api/v1/users/me/email/confirm`, `POST /api/v1/users/me/password`.
- `stepup.Purpose` (+4, `allPurposes` only — NOT `ownRulePurposes`, NOT `graceEligiblePurposes`): `account.email_change`, `account.email_change_secondary`, `account.password_change_secondary`, `account.password_forgot_supplemental`.

### Adjudicated Design-Panel Open Questions
1. **Authority-bound key on `forgot_password: true, e2ee_reset: true`:** Refuse with `409 authority_key_bound` via `keystatus.RefuseIfBound[Tx]` (matching `ReplaceMyKeys`).
2. **Forgot-password email OTP target:** Current primary email only (reserves mature verified backup emails for risky-device secondary MFA so channels stay distinct).
3. **Sessionless T2b backup-email disavowal during `post_recovery`:** Exempted (only removes an unwanted link; never adds/replaces). All authenticated backup-email mutations are blocked during `post_recovery`.
4. **Backup email maturity for risky-device secondary MFA:** Mature + uncontested + verified only (`verified_at IS NOT NULL AND maturity_contested_at IS NULL AND matures_at <= NOW()`).

### Mandatory Guard Tests & Quality Gate Acceptance Criteria
- Guard tests updated in lockstep: `TestMigration000189_CredentialColumnsAreAllClassified`, `TestInlinePurpose_TablesCoverTheClosedSet`, `TestInlinePurpose_ProductionVerifierCallerCensus`, `TestNewRouter_WebOriginScopeCoversEveryRoute`, `TestOnlyFourWritersTouchPublicKeys`, `TestNewRouterActivityHistoryWiringOrderIsSingleAndFinal`, `TestShutdownOrdering_CleanupBeforePresenceClose`, `./scripts/api/check-openapi-coverage.sh`.
- Quality gate thresholds:
  - New blocker/critical issues: `<= 0`
  - New high-confidence security hotspots: `<= 0`
  - New code coverage: `>= 80%`
  - Full `cd services/control-plane && go test ./...` + migration `up -> down -> up` + `./scripts/api/check-openapi-coverage.sh` passing.
