# Design Spec — Self-Hosted #937: Hardened Containment Gate, Authentication Crucible, Remediation, 72h Post-Recovery & IOCs

- **Issue:** `Concord-Voice/Self-Hosted#937` (parent epic `Concord-Voice/Hosted#4818`)
- **Branch:** `feature/937-account-recovery-containment-crucible` (base `76e169ab1ab5d5c83ef3dc82029410cc6ad99c33`)
- **Status:** Draft for Phase 2 Plan Gate (`mode=on-the-loop`)
- **Date:** 2026-12-31

---

## 1. Locked Decisions & Constraints

1. **Branch / worktree:** Reuses worktree on `feature/937-account-recovery-containment-crucible` off `origin/main` (`76e169ab1`).
2. **Asymmetric feature-flag gating (`ACCOUNT_RECOVERY_WINDOW`):**
   - When `ACCOUNT_RECOVERY_WINDOW=false`: new `#937` containment/crucible/remediation/IOC routes are **not registered** (`404`), matching `#936`.
   - **Always active (fail-closed regardless of flag):** server-side `In Recovery` lockdown gate whenever `account_recovery_states.state = 'in_recovery'`, `post_recovery` cooldown checks if a row exists, and the expiry sweeper (`post_recovery` → `none`, expired `recovery_eligible` → `none`) so no account can be stranded on flag rollback.
3. **Zero URL tokens:** Notices link strictly to `RECOVERY_PORTAL_URL` (SaaS default `https://concordvoice.chat/recovery`, self-hosted `""`). Containment requires up-front pre-change MFA in a `POST` JSON body.
4. **Step 4a.ii 2-of-3 channel fail-open:** When only `primary_email` was enrolled pre-change (no backup email, no phone), Crucible requires `primary_email` alone (lead-accepted harm-reduction residual). If self-hosted `users.email` is `NULL` (`000285`) with no backup email or phone, **fail closed** (`409 recovery_unavailable_no_channel`).
5. **SSO parity:** `trust_sso_security=TRUE` **MUST NEVER** bypass pre-change MFA on containment (Step 1) or Crucible (Step 4a).
6. **Public-repo hygiene:** No private repo names, private issue numbers, or private paths.

---

## 2. State Machine

```
none
  └─ email/password change (#936) ──▶ recovery_eligible (24h TTL; earliest unconsumed snapshot anchors baseline)
                                        └─ Step 1 Hardened Containment Gate ──▶ in_recovery (indefinite; ALL normal access blocked)
                                                                                  ├─ Step 4a Authentication Crucible
                                                                                  ├─ Step 4b Remediation + optional IOCs
                                                                                  └─ Step 6 Explicit Affirmation ──▶ post_recovery (72h TTL; blocks primary/backup email & password changes)
                                                                                                                       └─ clock_timestamp() >= post_recovery_until ──▶ none
```

- Repeated changes inside an active 24h `recovery_eligible` window extend the window and append snapshots. Step 1 anchors on the **earliest unconsumed, unexpired snapshot** in the chain (`ORDER BY created_at ASC LIMIT 1`); Step 4b exposes the full chain for diff/history restoration.

---

## 3. Data Model & Paired PostgreSQL 16 Migrations (`000302`–`000303`)

Existing newest migrations on `origin/main`: `000300_account_recovery_window` and `000301_validate_phone_mfa_secondary_purpose`.

### `000302_account_recovery_containment_crucible.{up,down}.sql`
`SET LOCAL lock_timeout = '3s';`

1. **`account_recovery_states` extensions** (nullable / metadata-only defaults; CHECKs added `NOT VALID`, validated in `000303`):
   - `containment_snapshot_id UUID REFERENCES account_recovery_snapshots(id) ON DELETE SET NULL`
   - `containment_device_hash BYTEA` (`CHECK (containment_device_hash IS NULL OR octet_length(containment_device_hash) = 32)`)
   - `containment_reason VARCHAR(64)`
   - `crucible_stage VARCHAR(32) NOT NULL DEFAULT 'none'` (`none`, `pending_channels`, `channels_verified`, `pending_remediation`, `completed`)
   - `crucible_passed_at TIMESTAMPTZ`
   - `crucible_channels_verified TEXT[] NOT NULL DEFAULT '{}'`
   - `crucible_required_channels TEXT[] NOT NULL DEFAULT '{}'`
   - `remediation_completed_at TIMESTAMPTZ`
   - Partial index `idx_account_recovery_states_in_recovery` on `(user_id) WHERE state = 'in_recovery'`.
2. **`recovery_portal_sessions`** (opaque 256-bit DB-backed token; zero `JWT_SECRET` cross-class risk):
   - `id UUID PK`, `token_hash BYTEA NOT NULL UNIQUE` (32 bytes SHA-256), `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `snapshot_id UUID NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE`, `device_credential_hash BYTEA NOT NULL` (32 bytes), `credential_epoch TEXT NOT NULL DEFAULT ''`, `purpose VARCHAR(32)` (`containment`, `crucible`, `remediation`), `crucible_verified_at TIMESTAMPTZ`, `password_remediated_at TIMESTAMPTZ`, `origin_ip INET`, `user_agent TEXT` (<= 512 bytes), `last_seen_at TIMESTAMPTZ`, `revoked_at TIMESTAMPTZ`, `expires_at TIMESTAMPTZ`, `created_at TIMESTAMPTZ`.
   - Short TTL: 30m sliding up to 2h max; revoked atomically on device mismatch or Step 6 completion.
3. **`account_recovery_crucible_challenges`**:
   - `id UUID PK`, `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `portal_session_id UUID NOT NULL REFERENCES recovery_portal_sessions(id) ON DELETE CASCADE`, `snapshot_id UUID NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE`, `channel VARCHAR(32)` (`primary_email`, `backup_email`, `phone`, `totp`, `webauthn`, `backup_code`, `old_password`), `destination_digest TEXT` (HMAC/SHA-256; never plaintext), `code_hash BYTEA` (32 bytes), `send_count INTEGER (0..3)`, `failed_attempts INTEGER (0..5)`, `verified_at TIMESTAMPTZ`, `consumed_at TIMESTAMPTZ`, `expires_at TIMESTAMPTZ`, `created_at TIMESTAMPTZ`, `updated_at TIMESTAMPTZ`.
4. **`account_recovery_attempt_budgets`** (durable Postgres anti-griefing budget; **not** evictable Redis):
   - PK `(identifier_hmac BYTEA, device_credential BYTEA, scope VARCHAR(32))` where `identifier_hmac` is HMAC-SHA256 of normalized old email, `device_credential` is SHA-256 of server-minted `HttpOnly; Secure; SameSite=Lax` device cookie (or native client random 256-bit token), and `scope IN ('containment', 'crucible')`.
   - Columns: `attempts INTEGER >= 0`, `max_attempts INTEGER > 0`, `locked_until TIMESTAMPTZ`, `window_started_at TIMESTAMPTZ`, `window_expires_at TIMESTAMPTZ`, `updated_at TIMESTAMPTZ`.
   - Defaults: `containment` 5 attempts / 15m → 30m lock (exp backoff capped at 24h); `crucible` 5 attempts / 1h → 1h lock (never destroys `in_recovery`).
   - Griefing isolation: external spammer can only exhaust their own `(identifier_hmac, attacker_device)` row; victim's device budget remains untouched.
5. **`account_recovery_session_anomalies`** (solves ADR-0046's 1-hour `machine_id` cleanup):
   - Captured at `OpenRecoveryWindowTx` **and** supplemented at Step 1 containment (before revocation starts the 1h `exactSignalLimit` clock). Capped at 50 most recent sessions in the preceding 48h.
   - Columns: `id UUID PK`, `snapshot_id UUID NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE`, `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `session_id UUID`, `family_id UUID`, `device_name TEXT`, `user_agent TEXT`, `ip_prefix TEXT` (`/24` IPv4 or `/48` IPv6 only), `device_fingerprint_hmac BYTEA` (per-snapshot salted HMAC of `machine_id`), `session_created_at TIMESTAMPTZ`, `last_used_at TIMESTAMPTZ`, `revoked_at TIMESTAMPTZ`, `used_new_credentials BOOLEAN NOT NULL`, `is_suspicious BOOLEAN NOT NULL`.
   - `sessions.SweepRevokedSignals` stays untouched for normal users.
6. **`account_recovery_iocs`** (append-only via `REVOKE UPDATE, DELETE`):
   - `id UUID PK`, `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE` (GDPR Article 17 erasure), `snapshot_id UUID REFERENCES account_recovery_snapshots(id) ON DELETE SET NULL`, `evidence_ref UUID NOT NULL UNIQUE DEFAULT gen_random_uuid()`, `kind VARCHAR(32)` (`email_change`, `backup_email`, `phone`, `mfa_factor`, `session`, `sso_identity`), `value_digest BYTEA` (32 bytes HMAC/SHA-256; never raw IP/email/token), `metadata_redacted JSONB` (closed allowlist: `ip_prefix`, `factor_type`, `timestamp`, `session_id`), `observed_at TIMESTAMPTZ`, `reported_at TIMESTAMPTZ`, `expires_at TIMESTAMPTZ` (90-day retention, 45 days since 000309).
   - Emits PII-free `securityevent` with `EvidenceRef = ioc.EvidenceRef.String()`.
7. **`account_recovery_remediations`** (append-only via `REVOKE UPDATE, DELETE`):
   - `id UUID PK`, `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `snapshot_id UUID NOT NULL REFERENCES account_recovery_snapshots(id) ON DELETE CASCADE`, `portal_session_id UUID REFERENCES recovery_portal_sessions(id) ON DELETE SET NULL`, `action VARCHAR(48)` (`restore_primary_email`, `restore_backup_email`, `restore_phone`, `change_password`, `rewrap_e2ee_key`, `reset_e2ee_key`, `add_mfa_factor`, `update_mfa_factor`, `remove_mfa_factor`, `revoke_sessions`, `revoke_sso_identities`, `enter_post_recovery`), `completed_at TIMESTAMPTZ`.

**Runtime-role grants (inside `000302`):** Match `000229`/`000230`/`000296` (`concord_rt_<sha256(current_database())[:32]>`). `REVOKE UPDATE, DELETE` on `account_recovery_iocs` and `account_recovery_remediations`.

**`phone_mfa_operations`:** Reuse existing `'recovery_challenge'` purpose (already allowed by `000300`) — zero DDL lock on `phone_mfa_operations`.

**Fail-closed `000302.down.sql`:** Lock `users` → `account_recovery_states` in `ACCESS EXCLUSIVE MODE`; raise `ERRCODE = '55000'` if any row has `state = 'in_recovery'`, `crucible_stage <> 'none'`, active `recovery_portal_sessions`, `account_recovery_iocs`, or `account_recovery_remediations`. Drop tables in reverse FK order, then drop new constraints/columns on `account_recovery_states`.

### `000303_validate_account_recovery_containment_checks.{up,down}.sql`
Separate transaction (`SHARE UPDATE EXCLUSIVE`). Validates `NOT VALID` CHECK constraints added to `account_recovery_states` in `000302`. Down is a no-op.

**README lock:** Update `services/control-plane/migrations/README.md` header to `## Existing Migrations (000001–000303)`.

---

## 4. Principle-7 Anti-Enumeration & Step 1 Containment

Across **every** Step 1 failure class (non-existent, ineligible, already `in_recovery`, wrong username/password/MFA/SSO, or locked budget):
- **Status:** `401 Unauthorized`
- **Body:** `{"error_code":"recovery_containment_failed","error":"Unable to start account recovery."}`
- **Headers:** `Cache-Control: no-store`, identical `Content-Type`, no `Retry-After` variance.
- **Event:** single PII-free `ReasonRecoveryContainmentDenied`.
- **Timing:** execute a dummy Argon2id verification (`auth.DefaultParams()`) with deterministic synthetic salt + dummy constant-time MFA check whenever no eligible snapshot exists or budget is locked.
- **Split-credential descriptor lookup:** `POST /api/v1/auth/recovery/portal/containment/descriptor` returns the earliest active snapshot's `old_credential_descriptor` when matched, or `splitcredential.Keys.SyntheticDescriptor(realm, normalizedEmail)` otherwise (identical JSON shape, zero existence oracle).

---

## 5. HTTP API Surface (all gated on `ACCOUNT_RECOVERY_WINDOW=true`)

Common hardening: `Content-Type: application/json` (`415` otherwise), `http.MaxBytesReader` (**4 KiB**, **8 KiB** for password/E2EE re-wrap), `DisallowUnknownFields`, Fetch Metadata + Origin CSRF (`middleware.RecoveryCSRF`), `Cache-Control: no-store`, zero URL tokens. Portal session via `HttpOnly; Secure; SameSite=Strict` cookie (plus `X-Recovery-Portal-Session` header for native clients).

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `POST /api/v1/auth/recovery/portal/containment/descriptor` | Public | Split-credential descriptor lookup (real or synthetic) |
| `POST /api/v1/auth/recovery/portal/containment/confirm` | Public + up-front pre-change MFA | Step 1 containment; atomic flip to `in_recovery`, rotate `credential_epoch`, revoke all sessions/families, WS eviction, mint portal session |
| `GET /api/v1/auth/recovery/portal/status` | Portal session | Current `state`, `crucible_stage`, required/verified channels, `post_recovery_until`, session expiry |
| `POST /api/v1/auth/recovery/portal/crucible/reverify` | Portal session | Device-switch re-verification of Step 1 credentials + pre-change MFA |
| `POST /api/v1/auth/recovery/portal/crucible/send-code` | Portal session | Send 6-digit OTP to pre-change `primary_email`, `backup_email`, or `phone` (30s cooldown, max 3 sends) |
| `POST /api/v1/auth/recovery/portal/crucible/verify` | Portal session | Verify 2-of-3 channels (single-primary fail-open; nullable-email fail-closed), old password / SSO re-auth, and pre-change non-email/phone MFA (1 vs 2 distinct families; `backup_code` maps to `totp` family) |
| `GET /api/v1/auth/recovery/portal/remediation/summary` | Portal session (`crucible_verified_at != NULL`) | Diff summary of multi-changed emails/backup emails/phones, post-change MFA additions, 48h session anomalies, and `old_wrapped_private_key`/salt/alg |
| `POST /api/v1/auth/recovery/portal/remediation/email` | Portal session (`crucible_verified_at != NULL`) | Restore original primary/backup email or keep current |
| `POST /api/v1/auth/recovery/portal/remediation/phone` | Portal session (`crucible_verified_at != NULL`) | Restore original phone or keep current |
| `POST /api/v1/auth/recovery/portal/remediation/password` | Portal session (`crucible_verified_at != NULL`) | Mandatory password change (no old password/MFA re-prompt); E2EE key re-wrap **or** destructive reset via existing `internal/users` helper (`TestOnlyFourWritersTouchPublicKeys`) |
| `POST /api/v1/auth/recovery/portal/remediation/mfa` | Portal session (`crucible_verified_at != NULL`) | Add, update, or remove MFA methods |
| `POST /api/v1/auth/recovery/portal/remediation/ioc` | Portal session (`crucible_verified_at != NULL`) | Record `"This wasn't me"` IOC in `account_recovery_iocs` + emit PII-free `securityevent` with `evidence_ref` UUID |
| `POST /api/v1/auth/recovery/portal/complete` | Portal session (`crucible_verified_at != NULL` & `password_remediated_at != NULL`) | Step 6 explicit affirmation; atomic flip `in_recovery` → `post_recovery` (72h), revoke portal sessions, clear Redis marker, require fresh login |
| `POST /api/v1/auth/recovery/portal/logout` | Portal session | Revoke portal session & clear cookie |

---

## 6. Always-On `In Recovery` Lockdown & Eviction

- **Middleware:** `middleware.RequireInRecoveryLockdown(db)` inserted unconditionally right after `middleware.AuthRequired` on `authRequired`, `serviceInviteGroup`, attestation routes, and `pilotTicketHandlers`. Checks Redis marker `acct_in_recovery:<userID>` with Postgres read-through on miss (`fail-closed 503` on DB error). Returns `403 {"error":"Account is currently in recovery","error_code":"account_in_recovery"}`.
- **Login / refresh / remember-me:** Checked **after** credential verification in `internal/auth/` so unauthenticated callers cannot probe `in_recovery` status.
- **WebSocket:** Enforced in `WSTicketHandler.IssueTicket`, `websocket/handler.go` (`authenticateViaTicket`, `validateAccessToken`, `admitRegisteredClient`). Containment commit reuses `credepoch.Op.RotateTx` + `loginfamily.RevokeFamiliesForEpochTx` + `loginfamily.CloseCommittedFamilies` + `hub.DisconnectUser` + `credentialEpochVoiceEvictor`.
- **Account erasure:** `POST /api/v1/privacy/erase-account*` is blocked while `in_recovery`. Only T2b `/auth/backup-email/remove/*` remains exempt per ADR-0046.
- **Expiry sweeper:** Runs bound to `lifecycleCtx` regardless of `ACCOUNT_RECOVERY_WINDOW`.

---

## 7. Package Layout & Canonical Lock Ordering

- **`internal/accountrecovery/`** (leaf package — never imports `auth`, `mfa`, `users`, `oauth`, `websocket`):
  - `portal_session.go`, `budget.go`, `ioc.go`, `session_anomaly.go`, `containment.go`, `crucible.go`, `remediation.go`, `handler.go` (wired via narrow interfaces in `internal/api/router.go`).
- **`internal/middleware/`**: `recovery_lockdown.go`, CSRF additions in `login_csrf.go`.
- **`internal/auth/`**, **`internal/websocket/`**, **`internal/users/`** (exported helper for destructive E2EE reset preserving `TestOnlyFourWritersTouchPublicKeys`), **`internal/oauth/`** (unauthenticated fresh OIDC verifier for password-disabled SSO containment/crucible).
- **`internal/securityevent/`**: reuse 6 existing recovery constants; add 9 new closed `ReasonCode` constants (`account_in_recovery_denied`, `recovery_containment_started`, `recovery_containment_denied`, `recovery_crucible_challenge_issued`, `recovery_crucible_verified`, `recovery_crucible_failed`, `recovery_remediation_completed`, `recovery_portal_session_revoked`, `recovery_ioc_recorded`) + route templates.

**Canonical DB lock order:**
1. `users` (`FOR NO KEY UPDATE`)
2. `loginfamily.AcquireWriterBarrierTx` (when rotating epoch / revoking families)
3. `account_recovery_states` (`FOR UPDATE`)
4. `account_recovery_snapshots` (`FOR UPDATE` / `FOR SHARE`)
5. `recovery_portal_sessions` (`FOR UPDATE`, ordered by `id ASC`)
6. `account_recovery_crucible_challenges` (`FOR UPDATE`)
7. `account_recovery_attempt_budgets` (ordered by `(identifier_hmac, device_credential, scope)`)
8. `refresh_tokens` / `login_families`
9. Append-only `account_recovery_remediations` / `account_recovery_iocs` (`INSERT` only; no network I/O while holding locks).

---

## 8. Design Decisions to Adjudicate at Phase 2 Gate

All 8 decisions have recommended defaults embedded above — please confirm or override:

| # | Decision | Recommended Default |
| --- | --- | --- |
| Q1 | Login `in_recovery` check timing | After password (+MFA) succeeds (prevents unauthenticated `in_recovery` oracle) |
| Q2 | Step 1 status & `device_credential` | Uniform `401` + server-minted `HttpOnly; Secure; SameSite=Lax` device cookie (native header fallback) + outer IP rate limit |
| Q3 | Split-auth descriptor lookup | Unauthenticated `POST .../containment/descriptor` returning real snapshot descriptor or `SyntheticDescriptor` |
| Q4 | Account erasure while `in_recovery` | Blocked (`403 account_in_recovery`); only T2b backup-email remove exempt |
| Q5 | Phone MFA purpose CHECK | Reuse existing `'recovery_challenge'` purpose (zero DDL lock on `phone_mfa_operations`) |
| Q6 | 48h session anomaly storage | Dedicated `account_recovery_session_anomalies` table (salted `machine_id` HMAC + `/24`/`/48` prefix, cascaded to snapshot) |
| Q7 | Destructive E2EE reset seam | Reuse/export existing `internal/users` helper (preserves `TestOnlyFourWritersTouchPublicKeys`) |
| Q8 | Portal session token format | Opaque 256-bit DB-backed token (SHA-256 hash in `recovery_portal_sessions`) |
| Q9 | `account_recovery_iocs.user_id` erasure | `ON DELETE CASCADE` on `users(id)` for GDPR Article 17 erasure |
| Q10 | Legacy password-only account with 0 pre-change MFA | Fail closed (`401 recovery_containment_failed` uniformly; do not weaken containment MFA gate) |
