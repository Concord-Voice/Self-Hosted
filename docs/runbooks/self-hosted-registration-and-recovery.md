# Self-Hosted Registration, Email/Age Policies, and Local Recovery (`Self-Hosted#116`)

This runbook documents `EMAIL_POLICY` and `AGE_POLICY` configuration, zero-SMTP operation, username-or-email login, and operator-issued local recovery on self-hosted Concord Voice deployments (`INSTANCE_TYPE=self-hosted`).

SaaS deployments (`INSTANCE_TYPE=saas`) fail closed if `EMAIL_POLICY` is not `required` or `AGE_POLICY` is not `enabled`.

## Policy Matrix

| Variable | Values | Self-Hosted Default | SaaS (Pinned) | Behavior |
| --- | --- | --- | --- | --- |
| `EMAIL_POLICY` | `required`, `optional`, `disabled` | `optional` | `required` | Controls whether registration accepts/requires email, whether outbound SMTP runs, and how `RequireVerifiedEmailForPolicy` gates verified routes. |
| `AGE_POLICY` | `enabled`, `disabled` | `disabled` | `enabled` | Controls whether registration requires `age_confirmation` and whether `/api/v1/age/claim` & `/api/v1/age/resync` accept claims (`409 age_policy_disabled`, non-disabling when `disabled`). |

### All 6 `(EMAIL_POLICY × AGE_POLICY)` Combinations on Self-Hosted
- `EMAIL_POLICY=disabled`:
  - `email` field in `POST /api/v1/auth/register` is rejected (`400 email_not_accepted`).
  - `users.email` is stored as SQL `NULL` (never a fabricated placeholder).
  - Control plane leaves `emailSvc = nil` so **zero outbound SMTP** traffic is possible.
  - `SMTP_HOST` is not required in production config validation.
  - `POST /api/v1/auth/login` accepts username-only (`@` returns `400 email_login_disabled`).
  - `POST /api/v1/auth/recovery/begin` returns `403 email_recovery_disabled`.
  - Account erasure needs no email confirmation, because none could arrive. The password and MFA proof still apply.
- `EMAIL_POLICY=optional`:
  - Blank email registers directly in a single PostgreSQL transaction (inserts user with `email = NULL`, keys, consumes service invite atomically, mints session with `has_email: false`, zero SMTP).
  - Non-blank email requires SMTP verification via `pending_registrations` (`SMTP_HOST` remains required by production config validation when `EMAIL_POLICY=optional`; `503 email_delivery_unavailable` is returned if `emailSvc` is unwired).
  - Access JWTs carry `has_email: false|true`; verified routes and WebSocket admission allow `!has_email || email_verified`. Account erasure asks for an email confirmation only when the account has an unverified address.
- `EMAIL_POLICY=required`:
  - Preserves the full email-verified registration, login, and recovery contract.
- `AGE_POLICY=disabled` vs `enabled`:
  - `disabled`: registration does not require `age_confirmation`; on the direct no-email path, optional `age_acknowledged: true` records `users.age_acknowledged_at`. `GET /api/v1/age/policy` remains static, IP/header-blind, zero-DB/Redis and includes `"age_policy": "disabled"`. Claim/resync routes return non-disabling `409 age_policy_disabled`.
  - `enabled`: preserves full age verification gating and `age_verified = true` behavior.

## Discovery Contracts
- `GET /api/v1/service/descriptor` exposes on `registration`: `serviceInviteRequired`, `emailPolicy`, `agePolicy`, `localRecoveryModes`, and `emailVerificationRequired = (emailPolicy == "required")`.
- `GET /api/v1/server/capabilities` exposes on `auth`: `emailPolicy`, `agePolicy`, `localRecoveryModes`, and `emailVerificationRequired = (emailPolicy == "required")`.
- String policies are never emitted inside `customizedSettings`.

## Canonical Lockouts
Resolved accounts share a single Redis lockout bucket keyed by `uid:<canonical-user-uuid>` across:
- `POST /api/v1/auth/login` (by username or email; an email address is matched as typed first, then in lower case)
- Authenticated step-up password checks (`internal/stepup`, `internal/sessions`, `internal/ownership`, `internal/mfa`)
- SSO account-link password verification (`internal/auth/oauth_adapter.go`)

Unknown login identifiers execute constant-cost dummy Argon2id work and rate-limit under `unknown:<sha256(normalized-identifier)>`.

## Non-Weakened Local Account Recovery (Self-Hosted Only)
No-email accounts retain full E2EE and MFA protection. Local recovery never disables MFA and never bypasses E2EE key wrapping:

```bash
docker exec concordvoice-control-plane ./main admin issue-user-recovery --username <name> --ttl 15m
```

- Stores only the SHA-256 digest in `local_recovery_tokens` (migrations `000285`–`000286`), bound to `users.credential_epoch` and capped at `1h` TTL. An hourly pass deletes each token one hour after its deadline, used or not.
- Appends an `admin_audit_log` entry (`event_type = 'user.recovery_token.issued'`) with target `user_id`, `username`, and `expires_at` — never the plaintext token.
- Prints the one-time token exclusively to `stdout`.
- Redeemed via `POST /api/v1/auth/recovery/verify-local` (`5/15m/IP`, fail-closed):
  - Atomically marks `consumed_at = NOW()`.
  - If MFA is enrolled, returns the standard MFA challenge (`mfa_required: true`) — MFA is never bypassed.
  - Otherwise enters `CompleteRecovery` with `verifiedFactor = "local_admin_token"` to mint a standard `recovery_v3` token for password reset with existing E2EE Recovery Key / Trusted Device or explicit data-loss account reset (`POST /api/v1/auth/recovery/reset-account`).

## Database Migrations & Rollback Safety
- `000285_nullable_email_and_age_policy`: drops `NOT NULL` on `users.email`, adds `chk_users_email_non_empty` (`NOT VALID`) and `users.age_acknowledged_at`, creates `local_recovery_tokens` with `000229`/`000230` runtime-role hardening revoking `DELETE`.
- `000286_validate_nullable_email_and_recovery_fks`: validates both constraints in a separate transaction.
- `000307_expire_local_recovery_tokens`: adds the function that deletes ended tokens. The runtime may run it but still has no `DELETE`.
- `000285.down.sql` fails closed and refuses rollback if any row has `users.email IS NULL`.
