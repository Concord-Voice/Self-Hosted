# Self-Hosted#62 — Age-Verification Account Re-Enablement Design

**Issue:** `Concord-Voice/Self-Hosted#62` (final child of epic `#44`)  
**Date:** 2026-12-29  
**Architecture:** Option B (backend control-plane only; zero schema migrations, zero new DB role grants, zero PII stored)

## Problem

When a client submits a signed age claim with `valid_age=false`, the control-plane terminally disables the account (`users.disabled = TRUE`, `disabled_reason = 'age_verification'`), revokes all login families, and sets a fail-closed Redis denylist key (`user_disabled:<id>`). Mis-flagged users or users who later turn 16 have no supported recovery path.

## Design Summary

One shared atomic service in `services/control-plane/internal/admin/age_reenable.go` exposed via two authenticated surfaces:

1. **Admin HTTP API (WebAuthn step-up):**
   - `POST /admin/api/v1/users/:user_id/age-reenable/stepup`
   - `POST /admin/api/v1/users/:user_id/age-reenable`
   - Mounted under `AdminAuthRequired`, fail-closed per-`(admin, IP, method, route)` rate limit (`10 / hour`), reusing `beginAdminStepUp` / `redeemAdminStepUp` with action binding `reenable_age_account`.
2. **Host-CLI break-glass parity:**
   - `control-plane admin reenable-age-account --user-id <uuid> --reason <misflagged|aged_in|client_bug|appeal_approved> [--ticket-ref <ref>] [--actor <handle>]`

## Invariants

- **Strict `disabled_reason` & erasure guard:** Under `loginfamily.LockUsersTx(..., UserNoKeyUpdate)`, refuse any user missing (`404 user_not_found`), with an active row in `account_erasure_jobs`, or with `disabled_reason != 'age_verification'` (`409 not_age_disabled`).
- **Identity-blind & zero-PII audit:** Only closed reason enum (`misflagged`, `aged_in`, `client_bug`, `appeal_approved`) and optional opaque `ticket_ref` (`^[A-Za-z0-9._-]{1,64}$`). Never stores DOB, age, email, IP, or free-form appeal text.
- **Atomic audit via `AuditLog.WriteWith`:** Updates `users`, deletes `age_verification_records` (resetting to `unverified` so Model A precedence from `#61` cannot deadlock future valid claims), adopts `concord_admin_rt_<sha>` via `SET LOCAL ROLE`, inserts `admin_audit_log` row (`EventAgeAccountReenabled = "age_account_reenabled"`), and emits Nightwatch `EventPrivilegedAction` / `ReasonAuditCommitted`.
- **Denylist cleanup & self-healing retry:** Post-commit detached `DEL user_disabled:<id>` (`5s` timeout). If Redis `DEL` fails, returns `denylist_cleared: false` (CLI exits `1`). Re-running against a now-enabled user with a stale `user_disabled:<id>` key clears the stale key and audits `action: "stale_denylist_cleared"`.
- **Session posture:** Revoked login families remain revoked; the user signs in fresh and completes a new client-signed age verification.
