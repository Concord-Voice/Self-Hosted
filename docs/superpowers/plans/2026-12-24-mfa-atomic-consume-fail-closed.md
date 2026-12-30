# MFA Atomic Consume & Fail-Closed Setup Lockout — Implementation Plan

**Spec:** [`2026-12-24-mfa-atomic-consume-fail-closed-design.md`](../specs/2026-12-24-mfa-atomic-consume-fail-closed-design.md)

## Tasks

1. **Production handler updates (`services/control-plane/internal/mfa/handlers.go`)**
   - Add `setupAttemptsPrefix`, `redisKeyMFASetupAttempts`, `redisKeyMFASetupLockout`.
   - Extract `reserveCodeAttempt` and refactor `reserveVerifyAttempt` + add `reserveSetupAttempt`.
   - Update `TOTPVerifySetup` to reserve attempts before `MatchCodeStep`, preserve `mfa_setup_attempts:<userID>` at threshold on wrong code / lockout-write failure, refund on `backuphash.ErrBusy`, and document post-commit best-effort semantics.
   - Remove dead `recordCodeFailure`.

2. **Tests (`login_fail_closed_test.go`, `silent_failure_regression_test.go`, `security_event_test.go`)**
   - Make `recordingLoginCompleter` concurrency-safe (`atomic.Int32`).
   - Fix vacuous `TestTOTPVerifySetupFailsWhenTheFailedAttemptCannotBeCounted` with `newRealTOTPFixture` and `sfFault("evalsha|eval", "mfa_setup_attempts:")` + `sfRequireFired`.
   - Replace obsolete `TestRecordCodeFailure*` tests with `TOTPVerifySetup` fixed-window, concurrency cap (`N = 20`), lockout-write-failure valid-retry refusal (`429`), and non-consumption on `400`/`409`/DB/decrypt error tests.
   - Update Class B (`TOTPVerifySetup`) in `silent_failure_regression_test.go` to `AttemptChargeFault`, valid-retry `429` after `LockoutSetFault`, and past-threshold refund/lockout parity tests.
   - Add deterministic barrier-controlled concurrent valid-submission tests for `Verify` (email, scripted TOTP, `PurposeMFAUpgrade`, over-limit burst, real-DB distinct backup codes, and WebAuthn).

3. **Docs & Changelog (`docs/api/openapi.yaml`, `CHANGELOG.md`)**
   - Update `POST /mfa/totp/verify-setup` in `docs/api/openapi.yaml` (`description`, `409`, `429`, `500`, `503` with `Retry-After`).
   - Add `### Security` entry in `CHANGELOG.md` under `## [Prerelease]`.

4. **Verification**
   - Run `go -C services/control-plane test -race -count=1 ./internal/mfa/...`, `golangci-lint run ./internal/mfa/...`, `go vet ./...`, static guards, OpenAPI coverage check, and public-content privacy grep.
