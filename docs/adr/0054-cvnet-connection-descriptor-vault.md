# ADR 0054: Opt-In E2EE CVNet Connection Descriptor Vault

- **Status:** Accepted (Desktop#91)
- **Date:** 2027-01-01
- **Parent Epic:** `Concord-Voice/Self-Hosted#59`

## Context

Users who connect the desktop client to Concord Voice (CVNet) and one or more
self-hosted Concord Voice services want an optional way to restore their saved
connection descriptors (server endpoints, ports, display labels, and non-secret
account references) across devices. Existing encrypted UI preferences
(`user_preferences`) are not scoped solely to CVNet, lack fixed-bucket padding,
and are not designed to protect self-hosted descriptors from stale destructive
overwrites or accidental upload to third-party servers.

## Decision

1. **CVNet-only dedicated storage (`connection_vaults`, migration `000310`):**
   - One opaque encrypted row per CVNet user: `(user_id, encrypted_data, version, updated_at)`. `encrypted_data` uses `TEXT` (an explicit exception matching `link_preview_policies`) rather than `BYTEA` because it stores the ADR-0051 `b1:` text envelope verbatim.
   - `user_id` cascades on account deletion.
   - No plaintext connection indexes, hostnames, labels, or connection counts are stored.
   - Advertised via `capabilities.connectionVaultSync` and `features.connectionVaultSync` (`true` on `saas`, `false` on `self-hosted`).
   - All three endpoints (`GET`, `PUT`, `DELETE /api/v1/users/me/connection-vault`) return `403 connection_vault_unavailable` on self-hosted instances.

2. **Authenticated envelope and fixed-bucket padding:**
   - Ciphertext uses the ADR-0051 `b1:` envelope format (`AES-256-GCM`, 12-byte random IV, 16-byte authentication tag, canonical single-line base64, max `196,608` bytes). The server validates the `b1:` prefix, canonical single-line base64, minimum 28 decoded bytes, and max `196,608` bytes.
   - Client-enforced: binds `(serviceUuid, userId, "connection_vault", 1)` in AES-256-GCM AAD so ciphertext cannot be replayed across accounts, services, or schema versions.
   - Client-enforced: pads serialized descriptor snapshots into fixed size buckets (`4 / 16 / 64 / 128 KiB`) before encryption to reduce connection-count leakage.

3. **Optimistic CAS and conflict-safe removal:**
   - `PUT /api/v1/users/me/connection-vault` requires `expected_version` (`0` for create, `>0` for update) under `loginfamily` writer barrier and credential-epoch checks. Mismatches return `409 version_conflict` with `current_version`.
   - `DELETE /api/v1/users/me/connection-vault?expected_version=N` requires a positive canonical base-10 `expected_version` and removes the row atomically under the same lock and epoch check.
   - Successful writes and deletes broadcast `connection_vault_updated` (`version` or `0` on delete).

4. **Strict separation from live sessions and secrets:**
   - Passwords, rotating refresh tokens, cookies, access tokens, machine identities, and endpoint approvals are never stored in the vault and remain strictly device-local.
   - *Forget locally*, *remove cloud backup*, *revoke device session*, and *delete service account* remain distinct operations.

5. **Password-change, recovery, and destructive key-reset lifecycle:**
   - `changePasswordSyncDomains` accepts optional `connection_vault` (fifth sync domain, locked after `link_preview_policies` to preserve migration-age lock order). It is rotated atomically in both ordinary password change and non-destructive forgot-password rewrap, and guarded against silent orphaning during legacy credential upgrade (`409 client_update_required`).
   - Once a `connection_vaults` row exists, a password change omitting `sync_domains.connection_vault` returns `409 client_update_required` so the vault is never silently orphaned under the old key.
   - Both destructive key resets (`replaceKeyMaterialTx`, `RecoveryResetAccount`, and forgot-password reset) and key-preserving `RecoveryResetPassword` forced security clear delete `connection_vaults` inside the same transaction (alongside `presence_override_preferences`) because ciphertext encrypted under the pre-recovery password-derived key is discarded.
   - Account deletion cascades via `ON DELETE CASCADE`.

## Privacy Notes

- The CVNet server can observe account ownership, update timing, and padded ciphertext bucket size.
- Storage encryption does not conceal OIDC sign-in participation between CVNet and a relying-party self-hosted server.
- Down-migration `000310_create_connection_vaults.down.sql` locks the table and refuses to drop it while encrypted rows remain.
