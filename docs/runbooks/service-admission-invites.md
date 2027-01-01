# Service Admission Invites Runbook (`Self-Hosted#115`)

This runbook covers operator and API management of one-time, service-bound admission invites on self-hosted Concord Voice deployments (`INSTANCE_TYPE=self-hosted`).

SaaS deployments (`INSTANCE_TYPE=saas`) do not enforce service admission invites; `/api/v1/service/invites*` and `/admin/api/v1/service-invites*` return `404`.

## Security Model

- **Separate ledger:** Service admission uses `service_invites` and `service_roles` (migrations `000283` and `000284`), completely separate from community `server_invites` and `redemption_codes`. Community-admin permissions never grant service invite authority or owner bootstrap authority.
- **High-entropy secrets:** Codes use the versioned envelope `cvsi1.<kind_tag>.<public_service_id>.<secret>`, where `<kind_tag>` is `m` (`member`) or `o` (`owner_bootstrap`), `<public_service_id>` is the canonical lowercase UUID from `server_identity.public_service_id` (`000281`), and `<secret>` is 24 bytes (192 bits) from `crypto/rand` encoded with unpadded `base64.RawURLEncoding`.
- **Digest-only storage:** Only `SHA-256("concord-service-invite-v1\x00" || public_service_id || "\x00" || invite_kind || "\x00" || raw_secret_bytes)` is stored. Digests are checked with `subtle.ConstantTimeCompare`.
- **No secret leakage:** Invite codes are printed only once at issuance (CLI `stdout` or `201 Created` response body). They are never logged, stored in audit JSONB, or accepted in URL query parameters (`RejectQuerySecretMiddleware` rejects query secrets with `400 invite_in_query_forbidden`). Responses set `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
- **Display handle:** `code_hint` is an independent random 8-character handle drawn from the 32-character unambiguous alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, never derived from the secret or digest.
- **Append/transition-only ledger:** Runtime database roles have `DELETE`, `TRUNCATE`, `TRIGGER`, and `REFERENCES` revoked on `service_invites`. A `BEFORE UPDATE` trigger (`ENABLE ALWAYS`) blocks transitions out of `consumed`/`revoked` and mutations to immutable binding/provenance columns.

## Host-Shell Operator CLI

Host shell access is the root of trust (identical to `admin bootstrap`). Run on the host. The binary in the container is `./main`:

```bash
# 1. Bootstrap the first service owner (CLI-only; at most one live bootstrap invite)
docker exec concordvoice-control-plane ./main admin service-invite issue --kind owner_bootstrap --ttl 24h --note "initial owner"

# 2. Issue a member admission invite (default TTL 24h; allowed range 5m..720h)
docker exec concordvoice-control-plane ./main admin service-invite issue --kind member --ttl 48h --note "friend"

# 3. List invites (safe summary fields only; never codes or digests)
docker exec concordvoice-control-plane ./main admin service-invite list --limit 100

# 4. Revoke an active or reserved invite
docker exec concordvoice-control-plane ./main admin service-invite revoke --id <invite-uuid>

# 5. Grant or revoke service_roles directly (e.g. upgrading an existing account)
docker exec concordvoice-control-plane ./main admin service-role grant --user <user-uuid> --role owner
docker exec concordvoice-control-plane ./main admin service-role grant --user <user-uuid> --role admin
docker exec concordvoice-control-plane ./main admin service-role revoke --user <user-uuid>
```

> `owner_bootstrap` invites can **only** be issued via the host-shell CLI (`CHECK (invite_kind <> 'owner_bootstrap' OR issued_via = 'cli')`). Consuming an `owner_bootstrap` invite atomically grants `role = 'owner'` in `service_roles` (enforced by a single-owner partial unique index).

## HTTP API Reference

### In-App Service Owner / Admin API (`/api/v1/service/invites`)
Requires `Authorization: Bearer <jwt>`, verified email, completed setup, and a row in `service_roles` (`owner` or `admin`). Community RBAC roles are ignored.

- `POST /api/v1/service/invites` — Issue a `member` invite (`20/h/user`, fail-closed). Body: `{ "ttl_seconds": 86400, "note": "optional" }`. Returns `201 { "invite": ..., "code": "cvsi1.m...." }`.
- `GET /api/v1/service/invites?limit=100` — List summaries (`30/m/user`, fail-closed). Never returns codes or digests.
- `DELETE /api/v1/service/invites/:id` — Revoke an active or reserved invite (`30/m/user`, fail-closed).

### Platform Admin Console API (`/admin/api/v1/service-invites`)
Requires an active `__Host-cv_admin_sid` session (`AdminAuthRequired`). Active only when `ADMIN_CONSOLE_ENABLED=true`. Every issuance and revocation writes an append-only row to `admin_audit_log` (`event_type = 'service_invite'`, containing `invite_id`, `code_hint`, `invite_kind` — never plaintext secrets).

- `POST /admin/api/v1/service-invites` — Issue a `member` invite (`30/m/IP`, fail-closed).
- `GET /admin/api/v1/service-invites?limit=100` — List summaries (`30/m/IP`, fail-closed).
- `DELETE /admin/api/v1/service-invites/:id` — Revoke an active or reserved invite (`30/m/IP`, fail-closed).

### Registration & SSO Reservation Lifecycle
- **Local password registration (`POST /api/v1/auth/register`):** Accepts `service_invite_code` in the JSON body. Validates envelope and `public_service_id` before Argon2id hashing and uniqueness checks. Atomically reserves the invite inside `InsertOrTakeover` (`reservation_kind = 'local_pending'`, inline reclaim of expired reservations, bounded by `MaxInviteReservations = 5`).
- **Confirmation (`POST /api/v1/auth/register/confirm`):** Consumes the reservation, inserts any `owner_bootstrap` role, creates the user, and mints `login_families` + `refresh_tokens` inside **one PostgreSQL transaction** (`PromoteWithTx`). Any failure rolls back account, role, session, and invite consumption together.
- **Abandonment & sweep:** `DELETE /api/v1/auth/register/:pending_id` releases the reservation back to `active`. `StartPendingCleanupWorker` sweeps expired reservations every 2 minutes.
- **SSO ceremony (`POST /api/v1/auth/sso/:provider/initiate` & `/cancel`):** Accepts `intent` (`sign_in` or `create`) and optional `service_invite_code` strictly in the JSON body. `intent=create` reserves the invite (`reservation_kind = 'sso_ceremony'`) before issuing the auth URL and releases on cancel (after verifying caller `X-Concord-SSO-Client-Binding`), assertion failure, or expiry. Existing-account fallback in `create` intent checks `users.disabled` and enforces MFA when `trust_sso_security=false` and MFA is enrolled (releasing the reservation and returning an MFA challenge with `existing_account_fallback: true` without minting tokens). `owner_bootstrap` invites are refused on existing-account fallback (`sso_existing_fallback`). New-account completion consumes and mints in one transaction (`consumed_via = 'sso_new_account'`).
- **Ordinary sign-in:** `POST /api/v1/auth/login`, `/auth/refresh`, MFA, passkeys, and SSO `intent=sign_in` for existing admitted accounts require **no** service invite.

## Discovery Metadata
- `GET /api/v1/service/descriptor` reports `registration.mode: "invite_only"` on self-hosted (`"open"` on SaaS).
- `GET /api/v1/server/capabilities` reports `auth.serviceInviteRequired: true` on self-hosted (`false` on SaaS).
- See [self-hosted-registration-and-recovery.md](self-hosted-registration-and-recovery.md) for `EMAIL_POLICY`, `AGE_POLICY`, zero-SMTP registration, and local recovery.

## Error Codes
| Code | HTTP | Meaning |
| --- | --- | --- |
| `service_invite_required` | `403` | Missing invite code on self-hosted registration or unknown SSO sign-in |
| `service_invite_invalid` | `403` | Uniform refusal for malformed, wrong-service, wrong-kind, expired, revoked, consumed, or reservation-exhausted code |
| `invite_in_query_forbidden` | `400` | Invite secret passed in URL query string |
| `service_invite_authority_required` | `403` | Caller lacks a `service_roles` owner/admin entry |
| `service_invites_unavailable` | `404` | Service admission invites are disabled on SaaS deployments |
| `service_invite_not_found` | `404` | Invite ID not found for this service |
| `invalid_invite_id` | `400` | Invite `:id` path parameter is not a valid UUID |
| `service_owner_exists` | `409` | Returned by CLI/issuance when an owner already exists (HTTP consumption collapses to uniform `403 service_invite_invalid`) |
| `service_invite_terminal` | `409` | Attempted to revoke an already consumed or revoked invite |
| `active_invite_limit_reached` | `409` | Service already holds 500 live unconsumed invites |
