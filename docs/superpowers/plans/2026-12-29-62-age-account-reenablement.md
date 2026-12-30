# Self-Hosted#62 — Implementation Plan

1. Add `EventAgeAccountReenabled` to `services/control-plane/internal/admin/types.go` and emit Nightwatch `EventPrivilegedAction` in `audit.go`.
2. Implement shared atomic service `services/control-plane/internal/admin/age_reenable.go`:
   - Closed `AgeReenableReason` enum & bounded `ticket_ref` validation.
   - `loginfamily.LockUsersTx`, `account_erasure_jobs` check, strict `disabled_reason = 'age_verification'` guard.
   - Atomic `UPDATE users` + `DELETE FROM age_verification_records` + `admin_audit_log` insert via `AuditLog.WriteWith`.
   - Denied/failure audit rows recorded outside rolled-back tx.
   - Post-commit detached `DEL user_disabled:<id>` + self-healing stale-denylist retry.
3. Implement Admin HTTP API `services/control-plane/internal/admin/age_reenable_http.go` and register gated routes in `routes.go` (`10 / hour` fail-closed limiter, WebAuthn step-up action `reenable_age_account`).
4. Wire `reenable-age-account` verb in `adminctl.go` and test helpers in `export_test.go`.
5. Add unit + integration tests in `internal/admin/age_reenable_test.go` and precedence round-trip test in `internal/age/reenable_roundtrip_integration_test.go`.
6. Update docs: `docs/runbooks/age-account-reenablement.md`, `docs/age-claim-canonical-form.md`, `docs/policies/data-retention.md`, `CHANGELOG.md`.
7. Verify locally (`go test`, `go vet`, `extract-routes.py --check`), run Phase 4 `security-reviewer`, open PR (`Closes #62`), wait for CI + SonarCloud green, reconcile, and stop at Phase 9 user gate.
