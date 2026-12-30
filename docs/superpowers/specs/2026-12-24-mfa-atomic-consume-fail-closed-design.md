# MFA Atomic Consume & Fail-Closed Setup Lockout — Design Spec

**Target repository:** `Concord-Voice/Self-Hosted`  
**Scope:** `services/control-plane/internal/mfa/`, `docs/api/openapi.yaml`, `CHANGELOG.md`

---

## Problem Statement

1. **`TOTPVerifySetup` post-judgment attempt counting:** `TOTPVerifySetup` currently checks `mfa_setup_lockout:<userID>` before code evaluation, but increments `mfa_setup_attempts:<userID>` via `recordCodeFailure` only *after* `MatchCodeStep` fails. This leaves two gaps:
   - Concurrent requests can all pass the `EXISTS` precheck and judge codes in parallel.
   - If the threshold lockout `SET` fails (`500`), `mfa_setup_attempts:<userID>` is already at the threshold (`5`) while `mfa_setup_lockout:<userID>` is absent, so a subsequent valid code (even after the 5/min per-user route limiter resets) is judged and returns `200` with backup codes.
2. **`Verify` single-use concurrency verification:** `completeVerifiedChallenge` already claims `mfa_challenge_used:<jti>` atomically via `SetNX` with `challengeTTL` before calling `completeVerifyPurpose`, but lacks deterministic barrier-controlled concurrent valid-submission tests proving that at most one of `N` parallel valid submissions completes or mints a session/token on a single challenge.
3. **Vacuous setup fault test & OpenAPI gap:** `TestTOTPVerifySetupFailsWhenTheFailedAttemptCannotBeCounted` uses a 1-byte nonce that can fail decryption before reaching the injected Redis fault, and `POST /mfa/totp/verify-setup` in `docs/api/openapi.yaml` omits `500` and `503` dependency-failure responses.

---

## Design Decisions

### 1. Shared Pre-Judgment Attempt Reservation (`reserveCodeAttempt`)

Extract an unexported helper `reserveCodeAttempt(ctx, attemptsKey, lockoutKey) (attempt int64, charged stepup.Charged, exceeded bool, err error)` in `services/control-plane/internal/mfa/handlers.go`:
- Fail closed if `h.redis == nil`.
- Atomically increment and set a fixed 5-minute window (`PEXPIRE NX`) via `stepup.ChargeKey(ctx, h.redis, attemptsKey, verifyAttemptWindow)`.
- If `attempt > failedAttemptLimit` (`5`): call `charged.Refund(ctx)`. If the refund fails, arm `lockoutKey` via `SetNX` (`verifyLockoutDuration = 15m`) and fail closed if that write also fails.
- Both `reserveVerifyAttempt` and `reserveSetupAttempt` delegate to `reserveCodeAttempt`, keeping route-specific HTTP responses and Nightwatch telemetry separate (setup does not emit `RouteAuthMFAVerify` events).
- Remove `recordCodeFailure` once grep confirms zero remaining callers.

### 2. `TOTPVerifySetup` Execution Order & Invariants

1. Bind JSON (`400`).
2. Check `mfa_setup_lockout:<userID>` via `EXISTS` (`500` fail-closed on Redis error; `429` if locked).
3. Read pending row from `user_mfa_totp` (`400` if no setup; `500` on DB error; `409` if already verified).
4. Decrypt secret via `h.keyring.Open` (`500` on error).
5. Reserve attempt via `reserveSetupAttempt` **before** `MatchCodeStep` (so `400`/`409`/DB/decrypt errors do not spend attempts, while Redis unavailability or excess attempts fail closed before judging any code).
6. Judge code via `MatchCodeStep`:
   - On `!matched`: if `attempt >= failedAttemptLimit`, write `SET mfa_setup_lockout:<userID> "1" 15m` (fail closed `500` on error). **Never delete `mfa_setup_attempts:<userID>`** on lockout or lockout-write failure — keeping the counter at `5` ensures subsequent requests (including valid codes) hit `ChargeKey` → `6 > 5` → refund → `429` for the full 5-minute window.
   - On `GenerateBackupCodes` error: refund busy hasher (`backuphash.ErrBusy` → `503 Retry-After: 1`) via `stepup.RefundIfBusy` before `writeBackupHashFailure`.
7. Commit `enableVerifiedTOTP` (`WHERE enabled = FALSE AND totp_secret_nonce = $5`).
8. Post-commit effects (`DEL mfa_setup_attempts:<userID>` and `SET mfa_totp_setup_session:<userID>`) remain best-effort: plaintext backup codes exist only in this `200` response, and both fail in the safe direction (higher counter / optional pre-MFA refresh-challenge exemption withheld).

### 3. `Verify` Single-Use Claim

`completeVerifiedChallenge` uses `SetNX(ctx, redisKeyMFAChallengeUsed, "1", challengeTTL)` (`5m`), which outlives the JWT `ExpiresAt` (`now + 5m`). No production code change is needed; add deterministic barrier-controlled concurrent valid-submission tests (`N <= failedAttemptLimit` at the `SetNX` barrier, plus an `N = 8` start-barrier burst) across email, TOTP, backup codes, WebAuthn, and `PurposeMFAUpgrade`.

### 4. OpenAPI & Quality Gate

- Document `POST /mfa/totp/verify-setup` `500` and `503` (`Retry-After: 1`) responses, `409`/`429` details, and post-commit best-effort semantics in `docs/api/openapi.yaml`.
- Quality gate: ≥ 80% new-code coverage, 0 new blocker/critical SonarQube issues, 0 new high-confidence security hotspots (`docs/ci/quality-gate-definition.md` where applicable), `go test -race`, `golangci-lint`, `go vet`, and static guards passing.
