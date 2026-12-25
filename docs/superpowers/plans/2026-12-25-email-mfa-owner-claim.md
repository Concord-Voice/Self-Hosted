# Owner-Bound Email MFA Send Claim & Atomic Rollback — Implementation Plan

**Spec:** [`2026-12-25-email-mfa-owner-claim-design.md`](../specs/2026-12-25-email-mfa-owner-claim-design.md)

## Tasks

1. **Production code (`services/control-plane/internal/mfa/handlers.go`)**
   - Add `releaseEmailSendScript` adjacent to `releaseOwnedScript`.
   - Update `sendEmailCodeOnce` to generate a CSPRNG owner token via `newEmailSendOwnerToken()` (wrapping `uuid.NewRandom()`), store it in `mfa_email_sent:<jti>` via `SetNX`, and pass `(ctx, claims.UserID, ownerToken, sentKey, codeKey)` to `releaseEmailSend` on both `Set(codeKey)` and `SendVerificationCode` failures.
   - Update `releaseEmailSend` to execute `releaseEmailSendScript` under `cleanupContext(ctx)` and log only `user_id` and `error`.

2. **Tests (`services/control-plane/internal/mfa/email_send_claim_test.go`)**
   - Barrier-controlled parallel send (`N = 8` → `1 × 200`, `7 × 429`, 1 email send, UUIDv4 owner token, code verifies).
   - Fault injection: `newEmailSendOwnerToken` RNG failure (`500`, 0 sends, neither key stored via `TestSendEmailMFACodeOwnerTokenRNGFailureFailsClosed`), `SetNX` failure (`500`, 0 sends), `Set(codeKey)` failure (`500`, 0 sends, claim released, retry succeeds), `SendVerificationCode` failure (`500`, claim + code released, retry succeeds & verifies), cleanup script error redaction.
   - Stale owner-mismatch rollback (`beforeEvalOnceHook` pausing Owner A's rollback while Owner B claims `sentKey` and writes `codeKey` → Owner A deletes neither, Owner B's code verifies).

3. **Changelog (`CHANGELOG.md`)**
   - Add one `**MFA:**` entry under `## [Prerelease]` → `### Security`.

4. **Verification**
   - Run targeted `-race` tests + coverage on `sendEmailCodeOnce` / `releaseEmailSend`, `golangci-lint`, `go vet`, static guards, OpenAPI check, and privacy grep.
