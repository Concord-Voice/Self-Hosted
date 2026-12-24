# Auth, Passkeys, Verified Backup Emails, and Sign-Up MFA Gate (Issues #108, #109, #110)

**Date:** 2026-12-24
**Status:** Approved Phase 2 Design (`on-the-loop`)
**Issues:** `Concord-Voice/Self-Hosted#108`, `Concord-Voice/Self-Hosted#109`, `Concord-Voice/Self-Hosted#110`, `Concord-Voice/Desktop#37`

## Overview
Combines three adjacent authentication & account-security initiatives into one coordinated backend contract:
1. **Passkeys (`#109`, C7):** Discoverable user-verified (`UV`) passkey login and inline `mfaenforce` support (`go-webauthn/webauthn` v0.18.2), pinned `WithCredentialParameters` (ES256, RS256, ES384), live per-assertion `UserVerified` verification (never latched), and `backup_eligible`/`backup_state` persistence with `!(!BE && BS)` enforcement.
2. **Verified Backup Emails & Primary Email Change (`#108`, C5):** `user_backup_emails` (max 2, 6-digit code verification, 72h `matures_at`, `accountguard_material` trigger), `user_email_reservations` (displaced primary protection), mailbox-key normalization, global per-address advisory lock (`pg_advisory_xact_lock` before `users`), primary email change with epoch rotation, sessionless `T2b` backup self-removal, and break-glass resolution from any mature verified address.
3. **Sign-Up MFA Gate, Postgres Email-MFA Target & Legal Acceptance (`#110` + Legal):**
   - `REQUIRE_MFA_AT_SIGNUP` defaults to `false` on `self-hosted` (optional) and `true` on `saas` (required; `ValidateProduction()` refuses `false`).
   - New accounts created while `REQUIRE_MFA_AT_SIGNUP=true` start with `users.setup_completed_at = NULL`, enforced fail-closed by `RequireSetupCompleted` on protected routes and `POST /api/v1/ws/ticket`. Completing a possession factor (TOTP, Passkey, or Security Key) sets `setup_completed_at = NOW()` and matures initial setup credentials (`password_matures_at`, `email_matures_at`, factor `matures_at`). Phone MFA remains optional alongside a possession factor.
   - `email_mfa_enabled` and `email_mfa_target_id` move from Redis to Postgres (`users`), targeting primary or a verified, mature backup address.
   - Registration (`POST /api/v1/auth/register` and SSO `complete-registration`) requires explicit `terms_accepted` and `privacy_accepted` alongside `age_confirmation`. Phone MFA exposes `mobilePolicyUrl` in `/server/capabilities`.
