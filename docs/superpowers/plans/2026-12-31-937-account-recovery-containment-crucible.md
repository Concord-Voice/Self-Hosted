# Implementation Plan — Self-Hosted #937: Hardened Containment Gate, Authentication Crucible, Remediation, 72h Post-Recovery & IOCs

- **Spec:** [`docs/superpowers/specs/2026-12-31-937-account-recovery-containment-crucible-design.md`](../specs/2026-12-31-937-account-recovery-containment-crucible-design.md)
- **Branch:** `feature/937-account-recovery-containment-crucible` (base `76e169ab1ab5d5c83ef3dc82029410cc6ad99c33`)
- **Date:** 2026-12-31

---

## Quality & CI Guardrails (apply across all waves)

- **Squawk 2.75+:** `-- squawk-ignore <rule>` on its own whole line directly above the violating sub-clause *inside* `ALTER TABLE`, with rationale on the preceding comment line.
- **Migration README lock:** `services/control-plane/migrations/README.md` header must match newest migration (`000001–000303`).
- **SonarCloud:** cognitive complexity `<= 15`, params `<= 7`, no duplicated literals (`go:S1192`), `>= 80%` new-code coverage, 0 new issues/hotspots.
- **Go test lint:** no single-return JSON type assertions (`scripts/check-no-single-return-json-assertion.sh`).
- **Integration tests (PG16 + Redis + `-race`):** never call `dbtest.ExecReplica` on non-superuser `ts.DB`; respect `login_families` immutability trigger (`000194`); respect nullable `users.email` (`000285`).
- **Public-key writer invariant:** `TestOnlyFourWritersTouchPublicKeys` must pass unchanged.
- **Commits:** bare Conventional Commits (`type: description`), `Co-Authored-By: Antigravity <noreply@google.com>`, never `--no-verify`.

---

## Wave 1 — Schema, Vocabulary & Lockdown Middleware (parallel, zero file overlap)

### Task 1A — Migrations `000302` & `000303` (`database-migration`)
- Create `services/control-plane/migrations/000302_account_recovery_containment_crucible.{up,down}.sql`:
  - `account_recovery_states` extensions + `NOT VALID` CHECKs + partial index `idx_account_recovery_states_in_recovery`.
  - Tables: `recovery_portal_sessions`, `account_recovery_crucible_challenges`, `account_recovery_attempt_budgets` (PK `(identifier_hmac, device_credential, scope)`), `account_recovery_session_anomalies`, `account_recovery_iocs` (`evidence_ref` UUID, `ON DELETE CASCADE`, 90d TTL, 45d since 000309), `account_recovery_remediations`.
  - Runtime-role grants matching `000229`/`000230`/`000296`; `REVOKE UPDATE, DELETE` on `account_recovery_iocs` and `account_recovery_remediations`.
  - Fail-closed `down.sql` checking `in_recovery`, `crucible_stage <> 'none'`, active portal sessions, IOCs, remediations.
- Create `services/control-plane/migrations/000303_validate_account_recovery_containment_checks.{up,down}.sql` (validates `NOT VALID` constraints; no-op down).
- Update `services/control-plane/migrations/README.md` header to `000001–000303` and add rows.
- Add migration round-trip + fail-closed down guard tests.

### Task 1B — `securityevent` Vocabulary (`backend-developer`)
- Update `services/control-plane/internal/securityevent/securityevent.go` (+ tests):
  - Add 9 closed `ReasonCode` constants: `account_in_recovery_denied`, `recovery_containment_started`, `recovery_containment_denied`, `recovery_crucible_challenge_issued`, `recovery_crucible_verified`, `recovery_crucible_failed`, `recovery_remediation_completed`, `recovery_portal_session_revoked`, `recovery_ioc_recorded`.
  - Add closed `RouteTemplate` constants for all `#937` portal routes.

### Task 1C — Always-On Lockdown Middleware (`backend-developer`)
- Create `services/control-plane/internal/middleware/recovery_lockdown.go` (+ unit tests):
  - `RequireInRecoveryLockdown(db, redis)` — checks Redis `acct_in_recovery:<userID>` with Postgres read-through on miss, fail-closed `503` on DB error, `403 account_in_recovery` + `ReasonAccountInRecoveryDenied` when `state = 'in_recovery'`.
  - Independent of `ACCOUNT_RECOVERY_WINDOW`.

---

## Wave 2 — `internal/accountrecovery/` Domain Core (parallel, depends on Wave 1)

### Task 2A — Sessions, Budgets, IOCs & Session Anomalies (`backend-developer`)
- `portal_session.go`: create/load/lock/revoke opaque 256-bit DB-backed portal sessions (SHA-256 `token_hash`), sliding 30m / 2h max TTL.
- `budget.go`: atomic Postgres reserve/check/reset on `(identifier_hmac, device_credential, scope)` + sweeper prune.
- `ioc.go`: append-only `RecordIOCTx` with `evidence_ref` UUID + closed `metadata_redacted` allowlist + digest-only storage.
- `session_anomaly.go`: capture bounded 48h session anomalies (max 50 rows, `/24`/`/48` IP prefix, per-snapshot salted `machine_id` HMAC, `used_new_credentials`, `is_suspicious`) at window open and Step 1 containment.
- Unit + PG16 integration tests (`-race`).

### Task 2B — Containment, Crucible, Remediation & Expiry (`backend-developer`)
- `containment.go`: earliest unconsumed snapshot chain lookup, Principle-7 constant-work failure path (dummy Argon2id + dummy MFA), atomic `ConfirmContainmentTx` (strict canonical lock order, flip to `in_recovery`, rotate `credential_epoch`, revoke sessions/families, mint portal session, capture anomalies), `IsInRecovery` / `IsInRecoveryTx`.
- `crucible.go`: device-change re-check, 2-of-3 channel counting (`min(2, enrolled)`; single-primary fail-open; nullable-email fail-closed), OTP send/verify reusing `challenge.go` constants, old password / SSO re-auth verification, pre-change non-email/phone MFA counting (`backup_code` maps to `totp` family; snapshot-level replay tracking).
- `remediation.go`: diff summary across snapshot chain, restore/keep primary/backup email & phone, mandatory password change (E2EE re-wrap or destructive reset callback), MFA highlight metadata, Step 6 affirmation commit (`in_recovery` → `post_recovery` 72h, revoke all portal sessions, mark snapshots consumed).
- Extend `state.go` / `sweep.go` for `post_recovery` 72h expiry via `clock_timestamp()`.
- Unit + PG16 integration tests (`-race`) covering concurrent attempts, budget lockouts, Principle-7 capture (bytes/headers/events/timing), multi-change restoration, and 72h boundary.

---

## Wave 3 — Adapters, Enforcement & Router Wiring (parallel after Wave 2)

### Task 3A — Portal HTTP Handlers (`backend-developer`)
- `internal/accountrecovery/handler.go` (+ `handler_test.go`): all 14 portal endpoints behind narrow dependency interfaces; strict 4 KiB / 8 KiB body caps, `DisallowUnknownFields`, `Cache-Control: no-store`, cookie + `X-Recovery-Portal-Session` header support, zero URL tokens.

### Task 3B — Enforcement Hooks (`backend-developer`)
- `internal/auth/`: post-credential `in_recovery` rejection on login, passkey finish, SSO session completion, refresh, remember-me (`403 account_in_recovery`); re-check in `WSTicketHandler.IssueTicket`.
- `internal/websocket/handler.go`: `in_recovery` check in `authenticateViaTicket`, `validateAccessToken`, and `admitRegisteredClient`; wire post-commit `hub.DisconnectUser` eviction.
- `internal/users/`: expose existing key-replacement helper for Step 4b destructive E2EE reset (preserving `TestOnlyFourWritersTouchPublicKeys` and `keystatus.RefuseIfBoundTx`).
- `internal/oauth/`: add unauthenticated fresh OIDC verifier for password-disabled SSO containment/crucible against `sso_identities_snapshot` (zero `trust_sso_security` bypass).

### Task 3C — Router, CSRF & OpenAPI (`backend-developer`)
- `internal/api/router.go`: mount `#937` routes inside `registerAccountRecoveryRoutes` (gated on `cfg.AccountRecoveryWindow`); mount `RequireInRecoveryLockdown` unconditionally on `authRequired`, `serviceInviteGroup`, attestation routes, and `pilotTicketHandlers`; keep expiry sweeper active unconditionally; add `nightwatchRoutes` + `nightwatchFallbackEvents`.
- `internal/middleware/login_csrf.go`: extend Fetch Metadata + Origin CSRF protection to portal `POST` routes.
- `docs/api/openapi.yaml`: document all new paths, schemas, cookie/header security schemes, and `account_in_recovery` error code.

---

## Wave 4 — Documentation & Verification

- Update `docs/adr/0046-account-authentication-and-recovery.md`, `docs/threat-model.md`, `.claude/rules/domains/backend.md`, `.claude/rules/domains/migrations.md`, and `CHANGELOG.md`.
- Run verification checks before Phase 4/5:
  - `scripts/check-no-single-return-json-assertion.sh`
  - `squawk` on `000302` and `000303`
  - `golangci-lint run` (with `/opt/homebrew/bin/golangci-lint` and `GOLANGCI_LINT_CACHE=/tmp/golangci-lint-cache`)
  - `go test -race` across touched packages (including PG16 + Redis integration suites)
  - `TestMigration000136_FilesAndSchemaLock`, `TestOnlyFourWritersTouchPublicKeys`, `TestPurposes_MatchTheOpenAPIEnum`
