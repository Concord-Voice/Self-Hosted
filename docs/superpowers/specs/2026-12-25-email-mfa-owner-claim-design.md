# Owner-Bound Email MFA Send Claim & Atomic Rollback — Design Spec

**Target repository:** `Concord-Voice/Self-Hosted`  
**Scope:** `services/control-plane/internal/mfa/`, `CHANGELOG.md`

---

## Problem Statement

`sendEmailCodeOnce` already claims `mfa_email_sent:<jti>` via `SetNX` before storing `mfa_email_login:<jti>` and calling `emailSvc.SendVerificationCode`. However:
- `mfa_email_sent:<jti>` stores a constant `"1"`.
- `releaseEmailSend` issues an unconditional `DEL` on `mfa_email_sent:<jti>` (and `mfa_email_login:<jti>` on delivery failure).

If an earlier owner's failure cleanup runs after its claim expired or was replaced by a newer owner, unconditional `DEL` can remove the newer owner's send claim **and** live login code.

---

## Design Decisions

1. **Per-attempt CSPRNG owner token:** Generate `ownerToken, err := newEmailSendOwnerToken()` (a package-level test seam wrapping `uuid.NewRandom()`) at the top of `sendEmailCodeOnce` (failing closed with `500 errMsgFailedSendCode` on RNG error) and claim `mfa_email_sent:<jti>` via `SetNX(ctx, sentKey, ownerToken, emailCodeTTL)`.
2. **Atomic ownership-safe rollback (`releaseEmailSendScript`):**
   - `KEYS[1]` is `mfa_email_sent:<jti>`, `KEYS[2]` is `mfa_email_login:<jti>`, `ARGV[1]` is `ownerToken`.
   - The script checks `redis.call('GET', KEYS[1]) == ARGV[1]` before deleting all `KEYS` in one atomic Lua execution.
   - Because only the `SetNX` winner writes `mfa_email_login:<jti>`, checking `KEYS[1] == ARGV[1]` protects both the claim and the associated login code.
   - Both `Set(codeKey)` failure and `SendVerificationCode` failure call `releaseEmailSend(ctx, claims.UserID, ownerToken, sentKey, codeKey)` using `cleanupContext(ctx)`, logging only `user_id` and `error` on Redis failure.
3. **`verifyEmailCode` unchanged:** It only reads `mfa_email_login:<jti>` and never inspects the value of `mfa_email_sent:<jti>`.
4. **OpenAPI unchanged:** `POST /auth/mfa/email/send` already accurately describes `200`/`400`/`401`/`429`/`500` semantics.
5. **Quality gate:** ≥ 80% new-code coverage, 0 new blocker/critical SonarQube issues, 0 new high-confidence security hotspots, `go test -race`, `golangci-lint`, `go vet`, and static guards passing.
