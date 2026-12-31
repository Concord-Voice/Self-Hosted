# Account Email & Password Update Flows, Risky-Device MFA, 24h Recovery Window & SSO — Implementation Plan (Issue #936)

- **Date:** 2026-12-29
- **Issue:** [Concord-Voice/Self-Hosted#936](https://github.com/Concord-Voice/Self-Hosted/issues/936)
- **Design Spec:** `docs/superpowers/specs/2026-12-29-936-account-email-password-recovery-design.md`
- **Branch:** `feature/936-account-email-password-recovery` (base `4c18d0d2d`, highest migration `000284`)
- **Approach:** `dynamic` (`mode=on-the-loop`)

---

## Execution Order & Parallelism

```
Task 1 (migrations 000296+000297)
  ├── Task 2 (config, tokenless email, securityevent, stepup)   [parallel]
  └── Task 3 (internal/accountrecovery package)                  [parallel]
        └── Task 4 (internal/oauth fresh SSO re-auth)
              ├── Task 5 (internal/mfa email/secondary/cooldown) [parallel]
              └── Task 6 (internal/users password/forgot)        [parallel]
                    └── Task 7 (router, OpenAPI, ADR-0046, full gates)
```

---

### Task 1 — Paired Migrations `000296` & `000297` + Migration Tests
- **Dynamic Dispatch:** `database-migration` (D3 isolation: PG16 migration safety + `up -> down -> up` constraint parity).
- **Files:**
  - Create `services/control-plane/migrations/000296_account_recovery_window.up.sql`
  - Create `services/control-plane/migrations/000296_account_recovery_window.down.sql`
  - Create `services/control-plane/migrations/000297_validate_phone_mfa_secondary_purpose.up.sql`
  - Create `services/control-plane/migrations/000297_validate_phone_mfa_secondary_purpose.down.sql`
  - Create `services/control-plane/internal/database/migration_000296_test.go`
- **Requirements:**
  - Tables: `account_recovery_states`, `account_recovery_snapshots`, `account_change_challenges`, `sso_reauth_proofs`, plus `phone_mfa_operations_purpose_check` widening (`NOT VALID` in `000296`, `VALIDATE CONSTRAINT` in `000297`).
  - Zero alterations to `users`; avoid `accountguard`-reserved column names (`enrolled_at`, `enrol_class`, `matures_at`).
  - Fail-closed `000296.down.sql` with `LOCK TABLE ... IN ACCESS EXCLUSIVE MODE` before emptiness assertions.
- **Tests:** Up → down → up round-trip `pg_constraint` diff (including `convalidated`), down refusal with active `recovery_eligible`/`post_recovery` or `'secondary_mfa'` phone op, `TestMigration000189_CredentialColumnsAreAllClassified` still green.
- **Verify:** `cd services/control-plane && go test ./internal/database -run 'TestMigration000(189|296)'`

---

### Task 2 — Config (`RECOVERY_PORTAL_URL`), Tokenless Email Template, Closed `securityevent` Enums & `stepup.Purpose` Additions
- **Dynamic Dispatch:** `backend-developer` (parallel with Task 3 after Task 1).
- **Files:**
  - Modify `services/control-plane/pkg/config/config.go` + `pkg/config/config_test.go`
  - Modify `services/control-plane/.env.example`
  - Modify `docker-compose.production.yml` (and self-host compose if env vars are enumerated there)
  - Create `services/control-plane/internal/email/templates/account_change_recovery_notice.html`
  - Modify `services/control-plane/internal/email/service.go` + `internal/email/service_test.go`
  - Modify `services/control-plane/internal/securityevent/securityevent.go` + `internal/securityevent/securityevent_test.go`
  - Modify `services/control-plane/internal/stepup/purpose.go` + `internal/stepup/purpose_test.go`
- **Requirements:**
  - `RECOVERY_PORTAL_URL` defaults (SaaS vs self-hosted) and strict URL validation (HTTPS, no query/fragment/userinfo).
  - Tokenless notice template: asserts zero tokens, zero query params, zero new-email leakage.
  - 4 `ReasonCode`s + 3 `RouteTemplate`s registered in both `const` blocks and `reasons`/`routes` validation maps.
  - 4 `stepup.Purpose` constants added to `allPurposes` only (not `ownRulePurposes` or `graceEligiblePurposes`).
- **Verify:** `cd services/control-plane && go test ./pkg/config ./internal/email ./internal/securityevent ./internal/stepup`

---

### Task 3 — New `internal/accountrecovery` Domain Package
- **Dynamic Dispatch:** `backend-developer` (D2 context weight; parallel with Task 2 after Task 1) + `test-writer` (D3 isolation for DB/risk matrix tests).
- **Files:**
  - Create `services/control-plane/internal/accountrecovery/{state,snapshot,risk,challenge,sso_reauth,notify,sweep}.go`
  - Create `services/control-plane/internal/accountrecovery/accountrecovery_test.go`
  - Create `services/control-plane/internal/accountrecovery/integration_test.go`
- **Requirements:**
  - Zero imports from `auth`, `mfa`, `users`, `oauth`, or `stepup`.
  - Exact 6-step `AssessDeviceRisk` classifier, unused secondary-MFA deduplication + exhaustion helper, append-only 24h snapshot capture & extension, `EnforceChangeAllowedTx` lazy timestamp check (safe under `FOR SHARE`, clears only under `FOR NO KEY UPDATE` or sweep), `SweepExpired`, and detached post-commit `NotifyRecoveryWindowOpened`.
- **Verify:** `cd services/control-plane && go test ./internal/accountrecovery/...`

---

### Task 4 — Fresh SSO Re-Authentication in `internal/oauth`
- **Dynamic Dispatch:** `backend-developer` (after Tasks 1–3).
- **Files:**
  - Create `services/control-plane/internal/oauth/reauth.go`
  - Modify `services/control-plane/internal/oauth/handler.go` (`ssoStateRecord` `Intent: "reauth"` bindings, `HandlerDeps.AccountRecovery`, `HandlerDeps.SecurityEvents`)
  - Create `services/control-plane/internal/oauth/reauth_test.go`
- **Requirements:**
  - `ReauthBegin` & `ReauthComplete` reusing Google/Apple OIDC verifiers, `X-Concord-SSO-Client-Binding`, Apple KV bridge, Google `prompt=login` + `max_age=0`, `iat <= 5m` freshness, strict `(provider, provider_user_id)` match preserving Apple `privaterelay` non-auto-link rules, minting single-use 5m `sso_reauth_proofs`.
- **Verify:** `cd services/control-plane && go test ./internal/oauth/...`

---

### Task 5 — Hardened Primary Email Change, Secondary MFA Dispatch & `post_recovery` Cooldown in `internal/mfa`
- **Dynamic Dispatch:** `backend-developer` (parallel with Task 6 after Task 4).
- **Files:**
  - Modify `services/control-plane/internal/mfa/phone_operations.go` (`PhonePurposeSecondaryMFA = "secondary_mfa"`, send/verify helpers)
  - Modify `services/control-plane/internal/mfa/backup_emails.go` (harden `ChangePrimaryEmailBegin`/`Confirm`, add `SendAccountChangeSecondaryMFA`, enforce `EnforceChangeAllowedTx` on `AddBackupEmail`, `VerifyBackupEmail`, `DeleteBackupEmail`, `SetBackupEmail`, `SetEmailMFATarget`; exempt sessionless T2b)
  - Modify `services/control-plane/internal/mfa/handlers.go` (expose `VerifyCodeWithMethodTx`, wiring setters `SetAccountRecovery`, `SetTokenPairIssuer`, `SetSessionDisconnector`, `SetInstanceType`)
  - Modify `services/control-plane/internal/mfa/inline_purpose_consumers_test.go` (lockstep census + purpose count updates)
  - Update `services/control-plane/internal/mfa/backup_emails_test.go` & create `services/control-plane/internal/mfa/primary_email_hardened_test.go`
- **Requirements:**
  - Fix `AcquireEmailAddressLockTx` order in `ChangePrimaryEmailBegin`, add 10m `pending_change` reservation + per-address issuance cap (5/15m, fail-closed on Redis error).
  - Bring `ChangePrimaryEmailConfirm` to parity with `ChangePassword`: `loginfamily` capture/revoke/`CloseCommittedFamilies`, `refresh_tokens` revocation, continuation token pair, ambiguous-commit handling, 24h `recovery_eligible` + snapshot, `recovery_eligible_opened`, tokenless notice.
- **Verify:** `cd services/control-plane && go test ./internal/mfa/...`

---

### Task 6 — Hardened `POST /api/v1/users/me/password` & Forgot-Password Fallback in `internal/users`
- **Dynamic Dispatch:** `backend-developer` (parallel with Task 5 after Task 4).
- **Files:**
  - Modify `services/control-plane/internal/users/handlers.go` (optional `SecondaryMFAChecker` interface, `SendForgotPasswordEmailCode`, harden `ChangePassword` for all 3 modes + `post_recovery` cooldown + risky-device secondary MFA + 24h recovery window/snapshot + tokenless notice + security events)
  - Create `services/control-plane/internal/users/password_change_hardened_test.go`
- **Requirements:**
  - `forgot_password: false` byte-identical for existing callers (`presence_override` + 4 `sync_domains` + `409 client_update_required`).
  - `forgot_password: true, e2ee_reset: false` re-wraps keys with supplemental MFA / email code / `sso_reauth_token`.
  - `forgot_password: true, e2ee_reset: true` checks `keystatus.RefuseIfBound[Tx]` (`409 authority_key_bound`), wraps in `ForcedSecurityClear`, calls existing `replaceKeyMaterialTx` (never forks a 5th `public_keys` writer), deletes stale password-derived `sync_domains` rows.
- **Verify:** `cd services/control-plane && go test ./internal/users/...`

---

### Task 7 — Router Wiring, Sweeper, Guard Tests, OpenAPI & ADR-0046
- **Dynamic Dispatch:** `backend-developer` + `docs-writer` (for `docs/api/openapi.yaml` and `docs/adr/0046-account-authentication-and-recovery.md`).
- **Files:**
  - Modify `services/control-plane/internal/api/router.go` (extracted `requireAccountRecoveryWired` helper, literal path registrations for the 4 new routes, `nightwatchRoutes` & `nightwatchFallbackEvents` entries for the 3 routes)
  - Modify `services/control-plane/cmd/server/main.go` (wire `accountrecovery.SweepExpired` into hourly `runCleanup`)
  - Verify `services/control-plane/internal/api/web_origin_scope_test.go`
  - Modify `docs/api/openapi.yaml`
  - Modify `docs/adr/0046-account-authentication-and-recovery.md` (implementation note)
- **Full Guard-Test & Verification Checklist:**
  - `TestMigration000189_CredentialColumnsAreAllClassified`
  - `TestMigration000296` (up → down → up + down refusal)
  - `TestInlinePurpose_TablesCoverTheClosedSet`
  - `TestInlinePurpose_ProductionVerifierCallerCensus`
  - `TestNewRouter_WebOriginScopeCoversEveryRoute`
  - `TestOnlyFourWritersTouchPublicKeys`
  - `TestNewRouterActivityHistoryWiringOrderIsSingleAndFinal`
  - `TestShutdownOrdering_CleanupBeforePresenceClose`
  - `cd services/control-plane && go test ./...`
  - `./scripts/api/check-openapi-coverage.sh`
  - `golangci-lint run` (if available)
