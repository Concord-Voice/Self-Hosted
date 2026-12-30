# Runbook: Age-Verification Account Re-Enablement (`#62`)

When a user's device submits a signed age claim with `valid_age=false`, the control-plane terminally disables the account (`users.disabled = TRUE`, `disabled_reason = 'age_verification'`), revokes all login families, and writes `user_disabled:<id>` to Redis.

Use this runbook to re-enable an account after out-of-band appeal review (for example, a mis-flagged account, client bug, or a user who has since turned 16).

## Safety Guards & Privacy Invariants

- **Strict reason guard:** Only accounts with `disabled = TRUE` and `disabled_reason = 'age_verification'` and **no** row in `account_erasure_jobs` can be re-enabled. Accounts disabled for `account_erasure` or any other reason are refused (`409 not_age_disabled`).
- **Identity-blind audit:** Only a closed reason code (`misflagged`, `aged_in`, `client_bug`, `appeal_approved`) and an optional opaque ticket reference (`^[A-Za-z0-9._-]{1,64}$`) are recorded in `admin_audit_log` under `event_type = 'age_account_reenabled'`. Never enter birthdates, emails, or free-form personal notes.
- **Reset to `unverified`:** Re-enablement deletes the prior `age_verification_records` row in the same database transaction so Model A precedence (`#61`) does not deadlock subsequent valid claims. Previous refresh tokens remain revoked.

## Option 1: Admin HTTP API (WebAuthn Step-Up)

Requires an active Admin Console session (`__Host-cv_admin_sid`) and a fresh hardware-key WebAuthn assertion bound to action `reenable_age_account`. Rate-limited fail-closed at `10` requests per hour per `(admin, IP, route)`.

1. Begin step-up:
   ```http
   POST /admin/api/v1/users/{user_id}/age-reenable/stepup
   Content-Type: application/json

   {}
   ```
2. Complete the WebAuthn prompt in the browser/client and submit:
   ```http
   POST /admin/api/v1/users/{user_id}/age-reenable
   Content-Type: application/json

   {
     "reason": "appeal_approved",
     "ticket_ref": "SUP-1234",
     "stepup": {
       "handle": "<64-hex handle>",
       "assertion": { ... }
     }
   }
   ```

Expected response (`200 OK`):
```json
{
  "user_id": "<uuid>",
  "reenabled": true,
  "already_enabled": false,
  "previous_record_cleared": true,
  "denylist_cleared": true
}
```

## Option 2: Host-CLI Break-Glass (`docker exec`)

```bash
docker exec -it <control-plane-container> \
  control-plane admin reenable-age-account \
  --user-id <uuid> \
  --reason appeal_approved \
  --ticket-ref SUP-1234 \
  --actor <operator-handle>
```

## Troubleshooting: `denylist_cleared: false`

If PostgreSQL committed the re-enablement but the post-commit Redis `DEL user_disabled:<id>` failed (CLI exits `1`, HTTP returns `"denylist_cleared": false`), re-run the same command or API call once Redis is healthy. The service detects the enabled user with a stale `user_disabled:<id>` key, deletes it, and records `action: "stale_denylist_cleared"` in `admin_audit_log`.

## Post-Re-Enablement User Experience

The user signs in fresh (prior sessions stay revoked). `GET /api/v1/age/status` returns `verified: false`, and the client performs a new age check (on-device DOB evaluation or Apple/Google SSO assurance).
