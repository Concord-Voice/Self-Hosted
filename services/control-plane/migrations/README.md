# Database Migrations

This directory contains versioned database migrations for the Concord Control Plane service using [golang-migrate](https://github.com/golang-migrate/migrate).

## Migration File Naming

Name migrations with the following pattern:
```
{version}_{description}.{direction}.sql
```

Examples:
- `000001_create_users.up.sql` - Creates users table
- `000001_create_users.down.sql` - Drops users table (rollback)
- `000002_create_auth_tables.up.sql` - Creates auth-related tables
- `000002_create_auth_tables.down.sql` - Drops auth tables (rollback)

## Creating New Migrations

### Using Make (Recommended)

```bash
cd services/control-plane
make migrate-create NAME=add_user_status
```

This will create two files:
- `migrations/000004_add_user_status.up.sql` - Forward migration
- `migrations/000004_add_user_status.down.sql` - Rollback migration

### Manual Creation

You can also manually create migration files following the naming pattern above.

## Running Migrations

### Apply All Pending Migrations

```bash
make migrate-up
```

This is automatically run when the control-plane server starts.

### Rollback Last Migration

```bash
make migrate-down
```

Migration 000208 refuses this command on a used installation because removing
its quota would restore unbounded permanent reservation growth. Keep that
migration and use a compatible server binary; see the
[reservation operator procedure](../../../docs/design/message-id-reservation-baseline.md#prospective-issuance-quota-migration-000208).

### Check Current Version

```bash
make migrate-version
```

## Migration Best Practices

1. **Always create both UP and DOWN migrations** - A guarded down may refuse when reversing a used installation would discard data or remove a security bound
2. **Test rollbacks** - Check both an unused round trip and the guard that refuses unsafe rollback
3. **One logical change per migration** - Do not mix unrelated schema changes
4. **Know the runner's transaction boundary** - The runner uses golang-migrate v4 (version pinned in `services/control-plane/go.mod`) with the default PostgreSQL driver configuration. Each file is sent as one simple-query `Exec`; PostgreSQL wraps a multi-statement query in one implicit transaction. Put each `CREATE INDEX CONCURRENTLY` in its own one-statement file, because it cannot run inside a transaction block.
5. **Avoid data migrations in schema migrations** - Consider separate data migration scripts
6. **Never modify committed migrations** - Create new migrations to fix issues
7. **Pass squawk** - The `squawk` pre-commit hook and the `migration-lint` PR CI job lint new and changed `*.up.sql` files against `.squawk.toml` (PostgreSQL 16). Run it by hand with `pre-commit run squawk --files <file>`. Suppress a false positive on one statement with `-- squawk-ignore <rule>` and a reason; see `[internal]rules/migrations.md` § Migration linting (squawk)
   - The ignore line must be exactly `-- squawk-ignore <rule>[, <rule>]`, directly above the statement, with the reason on its own comment line above it. CI refuses any other line that mentions `squawk-ignore`: `squawk-ignore-file`, a bare ignore with no rule, text after the rules, or an ignore in a trailing or block comment.
8. **Merge in version order** - golang-migrate never applies a version below the one already recorded, so a migration must merge after every migration with a lower number.

## Migration Structure

### Up Migration (`*.up.sql`)
```sql
-- Migration: add_user_status (up)
-- Purpose: Add status field to users table

ALTER TABLE users ADD COLUMN status VARCHAR(20) DEFAULT 'active';
```

### Down Migration (`*.down.sql`)
```sql
-- Migration: add_user_status (down)
-- Purpose: Remove status field from users table

ALTER TABLE users DROP COLUMN IF EXISTS status;
```

## Existing Migrations (000001–000315)

### Promotional campaigns & account-bound redemption codes

| # | Name | Description |
| --- | --- | --- |
| 000311 | redemption_code_target_user | Add nullable `target_user_id` column and `NOT VALID` FK to `redemption_codes` |
| 000312 | promo_campaign_deliveries | Create `promo_campaign_deliveries` ledger table with `NOT VALID` FKs (guarded down refuses when `'sent'` rows exist) |
| 000313 | validate_promo_campaign_fks | Validate the `000311`–`000312` foreign keys in a separate transaction |
| 000314 | idx_redemption_codes_target_user | Add concurrent partial index on `redemption_codes (target_user_id)` |
| 000315 | server_reserved_term_allowlist | Creates `server_reserved_term_allowlist` keyed by `server_id` (`REFERENCES servers(id) ON DELETE CASCADE`) with `reason`, `granted_by`, `created_at`, and `updated_at` for explicit admin-managed bypass of Tier-3 brand/authority reserved-term checks (Airspace listings, non-structural vanity slugs, and server tags). Tier-1/2 slurs/profanity and structural vanity slugs remain enforced. Guarded down locks the table and refuses rollback (`restrict_violation`) while any row exists (force **314** only after verifying the table is absent; delete rows before down). |

Migrations 000243–000244 add custom vanity invite links (`server_vanity_invites`, `server_vanity_invite_holdbacks`, the `BEFORE DELETE ON servers` holdback trigger `record_deleted_server_vanity_holdback`, and the concurrent `idx_server_invites_lower_code` index). The 000243 down migration refuses while any active/in-grace slug or unexpired holdback remains.


### Account recovery window (#936)

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000306 | validate_account_recovery_containment_checks | Validates the `NOT VALID` foreign-key and CHECK constraints added to `account_recovery_states` by `000305` in a separate transaction (`SHARE UPDATE EXCLUSIVE`). After a failed up, force **305** and migrate again. Down migration is a no-op. |
| 000305 | account_recovery_containment_crucible | Extends `account_recovery_states` with containment/crucible columns, `NOT VALID` FK/CHECK constraints, and `idx_account_recovery_states_in_recovery`. Adds `recovery_portal_sessions`, `account_recovery_crucible_challenges`, `account_recovery_attempt_budgets`, `account_recovery_session_anomalies`, and append-only `account_recovery_iocs` / `account_recovery_remediations` (with runtime-role grants matching `000296` and `UPDATE`/`DELETE` revoked on the two append-only tables). Does not alter `users` or `phone_mfa_operations`. Fail-closed down refuses while any `in_recovery` or non-`'none'` `crucible_stage` row, active portal session, IOC, or remediation record exists. After a failed up, confirm `recovery_portal_sessions` is absent, force **304** and migrate again. After a refused down, confirm `recovery_portal_sessions` exists and force **305**. |
| 000301 | validate_phone_mfa_secondary_purpose | Validates the widened `phone_mfa_operations_purpose_check` constraint admitting `'secondary_mfa'` added by `000300` in a separate transaction (`SHARE UPDATE EXCLUSIVE`). After a failed up, force **300** and migrate again. Down migration is a no-op. |
| 000300 | account_recovery_window | Adds `account_recovery_states`, `account_recovery_snapshots`, `account_change_challenges`, `sso_reauth_proofs` and `account_factor_removals` (with triggers on the four factor tables that record a removed factor), and widens `phone_mfa_operations_purpose_check` to admit `'secondary_mfa'` via `NOT VALID` + constraint swap (no change to `users`). Fail-closed down migration refuses while a recovery window or cooldown is active or a `secondary_mfa` phone operation exists; Stop the control plane before a down, because a running server writes to these tables. After a failed up, confirm `account_recovery_states` is absent, force the highest lower version that exists in this directory, and migrate again. After a refused down, confirm `account_recovery_states` is still there and force **300**. |

### DM expiration backfill scope

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000302 | cvnet_oidc_sso | Adds `cvnet_oidc_clients` (immutable `client_id`, `public_service_id`, `pairwise_sector_salt` trigger), `cvnet_oidc_signing_keys` (single-active partial unique index, AES-256-GCM wrapped PKCS#8), `user_sso_identities.provider_issuer` (with `NOT VALID` check and updated 000189 `accountguard_material_user_sso_identities` trigger), and `000229`/`000230` runtime-role hardening (no `DELETE`/`TRUNCATE`) for Self-Hosted#117. Guarded down migration refuses while any client, key, or issuer-scoped SSO row exists. |
| 000303 | cvnet_oidc_sso_unique_index | Concurrently creates `idx_user_sso_identities_provider_issuer_user_id` on `user_sso_identities (provider, provider_issuer, provider_user_id)` outside a transaction block. Down drops the index concurrently. |
| 000304 | validate_cvnet_oidc_sso_constraints | Validates `chk_user_sso_identities_cvnet_issuer`, promotes `idx_user_sso_identities_provider_issuer_user_id` to `UNIQUE`, and drops legacy `user_sso_identities_provider_provider_user_id_key`. Down restores the legacy constraint. |
| 000297 | audit_expiry | Adds `expire_audit_records(batch)`, which removes `admin_audit_log` and `audit_log` rows 45 days after the event, and takes `UPDATE` and `DELETE` on `audit_log` from the runtime role. Adds the owner-only `audit_holds` and `admin_users.signin_notice_at` (backfilled from the last seen sign-in). Guarded down refuses while any hold exists; rows that already expired stay gone (#875). After a failed up, confirm `audit_holds` is absent, force **296** and migrate again. After a refused or failed down, confirm `audit_holds` exists, then force **297**, never 296. Stop the control plane before a down. |
| 000298 | audit_log_created_at_index | Adds `idx_audit_log_created_at` on `audit_log (created_at)` for the hourly expiry. One `CREATE INDEX CONCURRENTLY` statement; the down drops the index concurrently. |
| 000299 | erasure_reader_single_plan | Checks erasure readers in one query. The nested function of 000293 was planned again for every message. Access rules, owner and rights stay the same. The down restores the nested form. After a failed up, force 298 and migrate again; after a failed down, force 299 and retry. The nested form is installed when `prosrc` of `erasure_history_can_read` names `erasure_history_reader_eligible`. |
| 000307 | expire_local_recovery_tokens | Adds `expire_local_recovery_tokens()`, which deletes `local_recovery_tokens` rows one hour after their deadline. The runtime role may run it but still holds no `DELETE` on the table. Down drops the function; deleted tokens stay gone (#882). After a failed up, confirm the function is absent, force **306** and migrate again. After a failed down, confirm it exists, then force **307**, never 306. |
| 000308 | expire_authority_requests | Adds `expire_authority_requests()`, which deletes `authority_outbox` rows 30 days after their answer, except an answer that a pending enrollment still waits for. The runtime role may run it but still holds no `DELETE` on the table. Down drops the function; deleted requests stay gone (#884). After a failed up, confirm the function is absent, force **307** and migrate again. After a failed down, confirm it exists, then force **308**, never 307. |
| 000309 | expire_account_recovery_iocs | Adds `expire_account_recovery_iocs()`, which deletes `account_recovery_iocs` rows past their deadline, at most 1,000 for each call. `UPDATE` and `DELETE` stay revoked from the runtime role, which may only call the function. Also shortens stored deadlines to 45 days after the report. Down drops the function; deleted reports stay gone and the deadlines stay short (#72). After a failed up, confirm the function is absent, force **308** and migrate again. After a failed down, confirm it exists, then force **309**, never 308. |
| 000310 | create_connection_vaults | Adds `connection_vaults`: one opaque encrypted CVNet connection descriptor vault row per user (`ON DELETE CASCADE`), with positive version and update timestamp, and no plaintext connection indexes or counts (`Desktop#91`). Down locks the table and refuses to drop it while any vault record remains. After a failed up, confirm `connection_vaults` is absent, force **309** and migrate again. After a refused or failed down, confirm `connection_vaults` exists, then force **310**, never 309. |
| 000290 | add_totp_name_and_last_used | Adds `authenticator_name` (`TEXT NOT NULL DEFAULT 'Authenticator App'`, CHECK of 1 to 64 characters, not blank, no control characters) and nullable `last_used_at TIMESTAMPTZ` to `user_mfa_totp`. The CHECK is NOT VALID on purpose and needs no later validation, because the column is new. No backfill. Apply before the binary. After a failed up, confirm `authenticator_name` is absent, force **289** and migrate again. Down drops both columns, unguarded: it loses chosen names and last-used times, never a secret. Stop the control plane before a down, and roll its image back too, because an older image refuses to boot on a newer database version. After a failed down, confirm `authenticator_name` exists, then force **290**, never 289. |
| 000289 | split_credential_activation | The version from which the server creates split credentials (ADR-0051). An older server has no such file, so it refuses to start on this schema instead of failing the sign-in of every upgraded account. The up validates the two `NOT VALID` CHECKs of 000261 and changes no data. Stop every older control plane before the new binary starts, and do not apply it by hand ahead of a blue-green cutover: it stops an older server from starting, not one that already runs. Stop the control plane first for the down, too. Down refuses with `restrict_violation` while an account or a pending sign-up, expired ones included, has a split credential; a refused or failed down leaves 288 dirty: force **289**, never 288. A failed up leaves 289 dirty: fix the cause, force **288** and migrate again. There is no rollback after the first account with a split credential, new or upgraded. |
| 000288 | authority_realms | Creates `authority_realms`, the account authority realms that must not be used again, seeded with an existing `server_identity.credential_realm`. The first `authority init` or `authority upgrade` takes the server's `credential_realm` and records it here; a later one finds it here and takes a new realm, and so does the first one on a server whose id existed before 000288. The control plane records a configured authority's realm at startup. The runtime role set can read and insert but not change rows, checked by effective privilege. Apply before the binary. After a failed up, confirm the table is absent, force **287** and migrate again. Down drops the table, unguarded; after a failed down, confirm the table exists, then force **288**, never 287. |
| 000287 | phone_consent_evidence | Adds the consent evidence to `phone_mfa_consent_events`, all nullable: the sealed number (`phone_ciphertext`, `phone_nonce`, `encryption_key_version`, set together and only on a `grant`), `ip_address`, `client_application`, `client_version` and `grant_consent_id` (only on a `withdraw`; not a foreign key). The CHECKs are NOT VALID on purpose and need no later validation, because the columns are new. No backfill. Apply before the binary. Down takes ACCESS EXCLUSIVE and refuses with `restrict_violation` while any row holds evidence; after a refused down, confirm `phone_ciphertext` exists, then force **287**; after a failed up it does not exist, so force **286** and migrate again. |
| 000286 | validate_nullable_email_and_recovery_fks | Validates `chk_users_email_non_empty` and `fk_local_recovery_tokens_user` created in `000285` in a separate transaction (`SHARE UPDATE EXCLUSIVE`). Down migration is a no-op. |
| 000285 | nullable_email_and_age_policy | Drops `NOT NULL` on `users.email`, adds `chk_users_email_non_empty` (`NOT VALID`) and `users.age_acknowledged_at`, and creates `local_recovery_tokens` (with `000229`/`000230` runtime-role hardening revoking `DELETE`) for Self-Hosted#116. Guarded down migration refuses rollback if any `users.email IS NULL`; force-recovery clean version is `285`. |
| 000284 | validate_service_admission_invite_fks | Validates all `NOT VALID` foreign-key constraints on `service_roles` and `service_invites` created in `000283` in a separate transaction (`SHARE UPDATE EXCLUSIVE`). Down migration is a no-op. |
| 000283 | service_admission_invites | Adds dedicated `service_roles` and `service_invites` ledger (with inline 1:1 reservation state, terminal immutability trigger, `owner_bootstrap` CLI-only CHECK, single-owner/single-live-bootstrap partial unique indexes, and `000229`/`000230` runtime-role hardening revoking `DELETE`) for Self-Hosted#115. Guarded down migration locks both tables `ACCESS EXCLUSIVE` before verifying emptiness; force-recovery clean version is `283` (never `282`). |
| 000282 | add_dm_expiration_backfill_author | Adds nullable `dm_conversations.expiration_backfill_author_id` so 1:1 DM retroactive expiration backfills remain scoped to the acting participant across resumed batches; guarded down refuses while any author-scoped marker is non-NULL. |

### Self-hosted service identity

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000281 | server_identity_public_service_id | Adds immutable `server_identity.public_service_id` UUID for pre-auth `GET /api/v1/service/descriptor` identity negotiation (#112). Down migration refuses while any `server_identity` row exists unless `concord.allow_destructive_service_identity_rollback = 'on'`. |

### Redemption codes and server names

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000278 | sanitize_redemption_and_server_names | Backfills `redemption_codes` (`max_redemptions = 1` for single-use codes with null or greater-than-one limits, and revokes nonpositive limits) and normalizes `servers.name` values (control-char replacement, trim, 100-char cap, fallback for names shorter than 3 chars), refreshing `server_directory_listings.search_document` for modified servers. Irreversible no-op down migration. |
| 000279 | add_redemption_and_server_name_checks | Adds `NOT VALID` check constraints `chk_redemption_codes_single_use_max_redemptions`, `chk_redemption_codes_max_redemptions_positive`, and `chk_servers_name_valid`. Down drops the constraints. |
| 000280 | validate_redemption_and_server_name_checks | Validates the three constraints from 000279 in a separate transaction (`SHARE UPDATE EXCLUSIVE`). Down is a no-op (`000279` down drops the constraints). |

### Voice lifecycle

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000276 | add_voice_media_boot_binding | Adds `voice_participants.media_boot_id` and `server_voice_room_terminals`. Rollback refuses while boot bindings or terminal records remain. |
| 000277 | validate_voice_media_boot_binding | Validates the nonzero media boot ID constraint after the previous migration releases its exclusive lock. |

### Member management

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000267 | server_member_management | Adds membership-bound activity aggregates, coverage markers, and bounded prune preview and receipt tables. Its down migration refuses while any managed data remains. See [member activity and pruning rollout](../../../docs/runbooks/member-activity-pruning.md). |

### Phase 1A — Authentication & E2EE
| # | Name | Tables/Changes |
|---|------|---------------|
| 000001 | create_users | `users`, `user_keys` |
| 000002 | create_auth_tables | `refresh_tokens` |
| 000004 | public_keys | `public_keys` |
| 000011 | session_revoked_at | Adds `revoked_at` to sessions |
| 000012 | remember_me | Remember-me persistent sessions |

### Phase 1B — Channels & Text Chat
| # | Name | Tables/Changes |
|---|------|---------------|
| 000003 | create_servers_and_channels | `servers`, `channels`, `server_members` |
| 000005 | server_icon_url | Adds `icon_url` to servers |
| 000006 | messages_table | `messages` |
| 000007 | user_profile_fields | Profile fields (display_name, bio, avatar, links) |
| 000008 | channel_fields | Channel emoji, description, position |
| 000009 | server_invites | `server_invites` |
| 000010 | channel_read_states | `channel_read_states` |
| 000013 | channel_encryption | E2EE channel enforcement |
| 000014 | channel_keys | `channel_keys`, `pending_key_requests` |
| 000015 | fix_invite_timestamps | Timestamp corrections |
| 000016 | user_preferences | `user_preferences` |
| 000017 | fix_timestamps | Additional timestamp fixes |
| 000018 | message_composite_index | Performance index on messages |
| 000019 | header_image_url | Header/banner images |

### Phase 1C — Voice, Media & Desktop Hardening
| # | Name | Tables/Changes |
|---|------|---------------|
| 000020 | voice_participants | `voice_participants` |
| 000021 | channel_voice_settings | Voice channel settings |
| 000022 | channel_groups | Channel groups/categories |
| 000023 | voice_text_channels | Voice text chat support |
| 000024 | user_color_scheme | Per-user color schemes |
| 000025 | revocation_mode | Session revocation modes |
| 000026 | dm_system | `dm_conversations`, `dm_participants`, `dm_messages`, `dm_read_states`, `dm_channel_keys`, `dm_pending_key_requests`, `dm_voice_participants` |
| 000027 | friend_codes_and_privacy | `friendships`, `friend_codes`, `privacy_settings` |
| 000028 | machine_id_and_key_version | Machine ID tracking, key versioning |

### Phase 2A — Foundations & Security
| # | Name | Tables/Changes |
|---|------|---------------|
| 000029 | mfa | MFA tables (TOTP, WebAuthn) |
| 000030 | mfa_recovery_columns | MFA recovery code columns |
| 000031 | backup_email | Backup email for account recovery |
| 000032 | dm_privacy_level | DM privacy level settings |
| 000033 | mfa_enabled_at | Timestamp for MFA enablement |
| 000034 | key_derivation_alg | Key derivation algorithm tracking |
| 000035 | rbac_system | RBAC roles, permissions, overrides |
| 000036 | category_overrides | Channel category permission overrides |
| 000037 | server_banner_url | Server banner/header image URL |
| 000038 | allow_embedded_content | Embedded content preference |
| 000039 | embed_suppression | Per-message embed suppression |
| 000040 | email_verification | Email verification tokens and state |
| 000041 | dm_key_revocations | DM key epoch revocation tracking |
| 000042 | create_media_files | `media_files` table (object storage) |
| 000043 | recovery_keys | Account recovery keys |
| 000044 | trusted_devices | Trusted device tracking for MFA |
| 000045 | recovery_circles | Social recovery circles |
| 000046 | username_change_tracking | `username_changed_at` column on users, `username_history` table |
| 000047 | ownership_transfer | Server ownership transfer records |

### Phase 2B — Chat Enhancements & GIF Integration

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000048 | message_reactions | `message_reactions` table |
| 000049 | message_replies | Reply threading on messages |
| 000050 | message_pinning | `pinned_messages` table |
| 000051 | message_attachments | `message_attachments` table |
| 000052 | attachment_position_unique | Unique constraint on attachment position |
| 000053 | group_dm_admin_roles | Admin roles for group DMs |
| 000054 | server_mute_deafen | Server-level mute/deafen state |
| 000055 | klipy_gif_integration | Klipy GIF integration tables |
| 000056 | klipy_privacy_settings | Klipy privacy preference settings |
| 000057 | dm_message_pinning | DM message pinning support |

### Phase 2B (cont.) — Registration, Privacy, DM, Attestation & Entitlements

| # | Name | Tables/Changes |
| --- | --- | --- |
| 000058 | pending_registrations | `pending_registrations` (email-verification holding) |
| 000059 | account_deletions_and_cascade_fix | `account_deletions` + refresh_tokens ON DELETE CASCADE fix |
| 000060 | drop_sentry_delete_attempted_column | Drop `sentry_delete_attempted` column |
| 000061 | user_sso_identities | `user_sso_identities` + users SSO columns |
| 000062 | remove_is_encrypted | Drop `is_encrypted` (E2EE-everywhere, #201) |
| 000063 | create_notification_preferences | `notification_preferences` |
| 000064 | dm_messages_call_event_kind | `dm_messages.kind` (call-event) |
| 000065 | dm_messages_call_event_use_type_column | `dm_messages.type` call-event column |
| 000066 | client_attestation_registry | Client attestation registry |
| 000067 | temp_sbac_overrides | Temporary SBAC channel_permission_overrides |
| 000068 | drop_servers_e2ee_default | Drop per-server `e2ee_default` opt-out (E2EE-everywhere residual, #1655) |
| 000069 | age_verification | Age-verification signed-claim records (ADR-0025, #1653) |
| 000070 | subscriptions | `subscriptions` (one active per user) — entitlements foundation #1295 |
| 000071 | redemption_codes | `redemption_codes` registry (hashed, single-use/promo) #1295 |
| 000072 | code_redemptions | `code_redemptions` ledger (UNIQUE(code_id,user_id)) #1295 |
| 000073 | drop_users_e2ee_preference | Drop per-user `e2ee_preference` from users + pending_registrations (E2EE-everywhere residual, #1648) |
| 000074 | user_presence_settings | `user_presence_settings` — per-user presence + custom-text-status preferences (#1233) |
| 000075 | create_friend_organization | `friend_organization` — per-user zero-knowledge AES-256-GCM friend-category blob. The server stores ciphertext and version only (#324) |
| 000076 | redemption_code_issuance | `redemption_code_issuance` — platform audit trail for redemption-code generation (CLI + admin HTTP), one row per issue/batch in-txn with minted codes (#1303) |
| 000077 | admin_auth | `admin_users` / `admin_webauthn_credentials` / `admin_audit_log` (append-only via `concord_admin_rt` role) — platform-admin auth for the Admin/Ops console #1688 |
| 000078 | default_load_gifs_automatically_true | Default GIF autoload preference to true for new users (#1766) |
| 000079 | username_case_normalization | Lowercase usernames + unique `LOWER(username)` index (#1931) |
| 000080 | add_member_timeout | Member timeout moderation state (#549) |
| 000081 | dm_message_reactions | `dm_message_reactions` table (#1713) |
| 000082 | channel_group_same_server | Composite `(group_id, server_id)` FK enforcing a channel's category is on the SAME server (CV-CAN-010/011/012) |
| 000083 | subscription_expired_status | Adds `'expired'` to the `subscriptions.status` enum for the expiry sweeper's terminal/idempotency marker (#2158) |
| 000084 | user_presence_overrides | Encrypted `custom_text` preference plus separately materialized recipient exclusions (#1234) |
| 000085 | serialize_message_edits_with_key_revocations | Serializes channel/DM ciphertext edits with key-revocation ledger inserts on the stable parent row (#1741) |
| 000086 | ops_metrics | Aggregate-only operations samples and hourly rollups (#1689) |
| 000087 | presence_history | Opt-in activity intervals, consent settings, and durable presence-write reconciliation markers (#1235) |
| 000088 | ops_metrics_reader | Restricted admin metrics reader role (#1690) |
| 000089 | add_presence_category_settings | Master, Server Voice, and Private Call persisted privacy controls (#2229) |
| 000090 | message_purge | Privacy-safe purge audit, receiver-hide ranges, and confirmed attachment reap markers (#1352) |
| 000091 | account_activity_metrics | Private latest-qualified activity marker plus aggregate account/upload metric keys (#2291) |
| 000092 | mfa_totp_key_version | Stamp MFA TOTP seeds with the encryption-key version used for keyring rotation (#2307) |
| 000093 | voice_lifecycle_watermarks | Add nullable lifecycle-event watermarks and defaults while preserving old-replica writes (#2231) |
| 000094 | backfill_voice_lifecycle_watermarks | Backfill lifecycle watermarks from stable `joined_at` without taking `ACCESS EXCLUSIVE` (#2231) |
| 000095 | guard_voice_lifecycle_watermarks_not_null | Add unvalidated non-null guards after the backfill (#2231) |
| 000096 | validate_voice_lifecycle_watermarks_not_null | Validate lifecycle guards without blocking ordinary writes (#2231) |
| 000097 | enforce_voice_lifecycle_watermarks_not_null | Revalidate rollback proofs, then convert lifecycle guards to metadata-native `NOT NULL` constraints (#2231) |
| 000098 | add_activity_settings_cleanup_marker | Durable before/after policy evidence and completed-suppression receipts for retrying/finalizing Rich Presence settings cleanup (#2231) |
| 000099 | user_credential_epoch | Durable per-user credential-epoch fence for destructive access-token revocation (#2201) |
| 000100 | add_refresh_token_predecessor | Exact predecessor-to-successor lineage for grace-period refresh recovery (#2428) |
| 000101 | add_presence_offline_fences | Durable Rich Presence emission-denial fences after disconnects |
| 000102 | add_channel_initial_key_distributions | Creator-only fence for incomplete channel-key distributions (#2503) |
| 000103 | bind_rotation_distributor | Durable first-distributor claim for every batched successor-epoch key distribution (#2503) |
| 000104 | validate_rotation_distributor_fk | Validate the distributor foreign key after the schema-change transaction (#2503) |
| 000105 | enforce_rotation_distributor_writer | Block old handlers from bypassing a successor epoch's distributor claim (#2503) |
| 000106 | bind_rotation_key_fingerprint | Pin the client-asserted CSK fingerprint across rotation batches, fence old-replica initial writers, and default future omitted claims to recoverable unclaimed state (#2503) |
| 000107 | recover_unwritten_rotation_claims | Backfill the recovery default for databases that applied 000106 before that default moved there (#2503) |
| 000108 | reject_unissued_rotation_epochs | Reject old-replica wrapped-key writes for successor epochs without a recorded revocation (#2503) |
| 000109 | reject_revoked_distribution_epochs | Reject new wrapped-key writes into already-revoked channel epochs (#2534) |
| 000110 | tighten_subscription_source | Restrict subscriptions.source to code and stripe after the Kickstarter campaign closed unfunded (PR #2660) |
| 000111 | add_active_pending_plans | Durable active-category Rich Presence reconciliation on a sibling rail to 000087 (#2448) |
| 000112 | allow_friend_requests_from | Friend-request privacy gate enforced by a single constant-shape statement (#1240) |
| 000113 | presence_audience_suppressed_metric | Admit presence_audience_suppressed_total into the closed operations metric catalog (#1654) |
| 000114 | media_files_storage_backend | Add nullable per-object attachment backend placement (ADR-0038, #2759) |
| 000115 | media_files_storage_key_lookup | Add pair-key lookup support for account-erasure attachment recovery (#2759) |
| 000116 | media_files_reap_attempts | Track failed orphan-reap attempts for bounded retry fairness |
| 000117 | tier1_erasure_delete_obligations | Durable key-only retry obligations for erased-user avatar and banner objects |
| 000118 | tier1_erasure_key_tombstones | Make 000117 rows permanent key-reuse tombstones (the hourly pass releases them since #874); retain delete-attempt evidence |
| 000119 | tier1_profile_clear_delete_obligations | Historical transient clear rail, consumed and transferred into permanent obligations by 000120 |
| 000120 | tier1_profile_upload_intents | Transfer 000119 evidence to permanent obligations (released since #874); add canonical profile slots and durable pre-PUT intents for immutable generations |
| 000121 | guard_tier1_profile_storage_shape | Add NOT VALID forward UUID-generation key-shape guards |
| 000122 | validate_tier1_profile_storage_shape | Validate the forward profile storage-shape guards |
| 000123 | guard_profile_key_slot_backlink | Add NOT VALID reverse non-NULL owner/prefix/slot backlink guard |
| 000124 | validate_profile_key_slot_backlink | Validate the reverse profile key/slot guard |
| 000125 | reject_unclassified_profile_keys | Add NOT VALID explicit NULL-slot rejection for profile-shaped keys |
| 000126 | validate_profile_key_requires_slot | Backfill slots on historical soft-deleted exact legacy profile rows, then validate explicit NULL-slot rejection |
| 000127 | message_expiration_schema | Add nullable message expiry timestamps and shared channel/DM expiration policy state |
| 000128 | messages_expires_at_index | Concurrent partial index on `messages (expires_at)` for non-null expiry timestamps |
| 000129 | dm_messages_expires_at_index | Concurrent partial index on `dm_messages (expires_at)` for non-null expiry timestamps |
| 000130 | message_purge_expiry_reason | Broaden `message_purges_reason_check` to admit `expiry` and leave it `NOT VALID` |
| 000131 | validate_message_purge_expiry_reason | Validate `message_purges_reason_check`; down restores the broader `NOT VALID` check |
| 000132 | add_voice_lifecycle_observed_at | Add PostgreSQL-observed Server Voice lifecycle lease and expiry index (#2907) |
| 000133 | preserve_voice_lifecycle_replay_lease | Preserve the lease on exact Server Voice lifecycle replays (#2907) |
| 000134 | clamp_future_dm_voice_lifecycle_stamps | Data repair, not schema: clamp already-poisoned far-future `dm_voice_participants` stamps the ingress clamp cannot reach (#3205) |
| 000135 | camera_layering_ops_metrics | Admit the camera-layering gate-flip and pressure-demand counters to the closed operations metric catalog (#3094) |
| 000136 | presence_liveness_ops_metrics | Admit the presence-TTL-lapse and abnormal-socket-close counters to the closed operations metric catalog, so the two failure modes #3328 separated are countable rather than only described (#3328) |
| 000137 | expiration_event_message_type | `messages.type` discriminator plus `expiration_event_payload` on `messages` and `dm_messages` — durable, server-authored system rows recording an expiration-policy change (#1351) |
| 000138 | dm_participant_visibility_columns | Add per-participant DM `hidden_at` and `dm_message_hidden_ranges.includes_own` provenance (#2820) |
| 000139 | dm_participant_hidden_index | Add the concurrent partial index for hidden DM participant rows (#2820) |
| 000140 | add_server_voice_terminal_outbox | Add guarded Server Voice terminal obligations for stale-leave retry through local Hub admission (#3298) |
| 000141 | add_server_voice_terminal_outbox_user_index | Add the user index supporting account-erasure cascades for terminal obligations (#3298) |
| 000142 | server_voice_terminal_outbox_ops_metrics | Admit aggregate Server Voice terminal-outbox lifecycle counters to the closed operations metric catalog (#3298) |
| 000143 | add_server_voice_terminal_delivery_claim | Add recoverable worker claim metadata for terminal-outbox delivery attempts (#3298) |
| 000144 | member_roles_server_composite_fk | Composite `(role_id, server_id)` FK binding a membership to a role on the SAME server, plus non-negative CHECKs on all five permission-bitfield columns. A cross-server row or a negative grant fails the migration closed rather than being deleted or rewritten; a negative deny is normalised (#2869) |
| 000145 | serialize_dm_revocation_parent_lock | Serialize DM revocation and membership mutations on the conversation parent |
| 000146 | add_dm_block_reconciliation | Add durable directional DM block reconciliation markers |
| 000147 | add_dm_block_voice_ejections | Add durable DM voice-ejection delivery/retry outbox |
| 000148 | add_dm_block_voice_ejection_generation | Add nullable generation column for DM voice-ejection callbacks |
| 000149 | backfill_dm_block_voice_ejection_generation | Backfill and default DM voice-ejection generations |
| 000150 | enforce_dm_block_voice_ejection_generation | Validate and enforce DM voice-ejection generations |
| 000151 | add_credential_epoch_voice_ejections | Add durable exact-generation credential-epoch media-ejection outbox |
| 000152 | extend_voice_lifecycle_rollout_grace | Extend the Server Voice lifecycle rollout grace; irreversible timestamp repair, with documented no-op down migration |
| 000153 | guard_blocked_friendship_reconciliation | Abort compatibility retrofit when final blocked friendships remain |
| 000154 | add_voice_enforcement_sessions | Add the durable exact-session voice-enforcement registry and rollout activation singleton |
| 000155 | message_purge_clear_reason | Broaden `message_purges_reason_check` to admit `clear` and leave it `NOT VALID` (#3462) |
| 000156 | validate_message_purge_clear_reason | Validate `message_purges_reason_check`; down restores the broader `NOT VALID` check (#3462) |
| 000157 | add_server_mfa_enforcement | Per-server `servers.enforce_mfa_dangerous_actions` toggle, default FALSE (#3453). The down is guarded: it refuses while any server enforces |
| 000158 | add_user_mfa_totp_last_used_step | Nullable `user_mfa_totp.last_used_step BIGINT`, the last accepted TOTP time step, so a code is accepted at most once (RFC 6238 §5.2). No default, no backfill; the down is unguarded |
| 000159 | add_voice_authorization_revision_sequence | Add the database-assigned monotonic revision watermark used by voice authorization snapshots; down refuses to drop a consumed sequence |
| 000160 | add_voice_pending_admissions | Add the channel pending-admission base table and expiry index |
| 000161 | version_voice_pending_admissions | Add exact admission and socket identity columns to pending admissions |
| 000162 | add_step_up_tokens | `step_up_tokens` — single-use, purpose-bound password and WebAuthn step-up tokens, stored as SHA-256 only and spent in the consumer's transaction (#3455, PR #3509) |
| 000163 | trusted_device_recovery_v2 | `recovery_requests` — hash-only JTI and bound v2 offer/approval/completion context; drain ephemeral ceremonies and guard rollback while live v2 requests remain (#2550, #2621, #2622) |
| 000164 | message_purges_include_pinned | `message_purges.include_pinned` — whether a purge included pinned messages; DEFAULT TRUE (every earlier purge deleted pins); since #3459 the expiry writer writes it explicitly inside its batch transaction, TRUE when the context lets pins expire or a pinned row is among the victims; the clear reap writes it explicitly, FALSE for a watermark-bounded batch and TRUE for a zero-participant one. An AFTER INSERT trigger mirrors each keep-pins purge into `message_purges_kept_pins`, so the down drops only the column and a re-up restores FALSE from that table (#3458) |
| 000165 | default_friend_requests_mutual_servers | Default future `privacy_settings` rows to Mutual Servers without changing stored choices; drain old control-plane binaries before migration (see deploy runbook) |
| 000166 | align_presence_and_fof_defaults | Default future Server Voice details to Off, Private Call audience to Friends, and Friends of Friends to On without changing stored choices; same drain and rollback gate |
| 000167 | add_voice_command_transport | Permanent singleton transport generation and immutable broker provisioning proof; down refuses a provisioned receipt |
| 000168 | pin_aware_message_expiry | `channels.expiration_include_pinned` and `dm_conversations.expiration_include_pinned` (NOT NULL DEFAULT TRUE, so every existing timer keeps expiring pins), and nullable, unindexed `messages.held_expires_at` / `dm_messages.held_expires_at`: a pinned row in a context that keeps pins carries its would-be stamp there instead of in `expires_at`, so the sweeper never sees it. A permanently NOT VALID CHECK enforces the held shape on new writes; two evidence tables let a down then up restore keep-pins contexts and held stamps without relabelling a context whose policy moved (#3459) |
| 000169 | add_voice_command_outbox | Typed immutable enforcement commands, transactional allocation/publication cursors and leased delivery receipts; down refuses commands or nonzero cursors |
| 000170 | add_voice_command_capacity | Recorded consumer-acknowledged prefix retirement and bounded outstanding actor admission; backfills pending targets without dropping over-limit queues; down refuses retirement or admission evidence |
| 000171 | guard_messages_key_version | Reject new NULL or nonpositive channel-message versions with a `NOT VALID` check (#2844) |
| 000172 | validate_messages_key_version | Validate the channel-message version check in a separate migration transaction (#2844) |
| 000173 | enforce_messages_key_version | Set channel-message `key_version` `NOT NULL` and drop its default while retaining the positive check (#2844) |
| 000174 | guard_dm_messages_key_version | Reject new NULL or nonpositive DM-message versions with a `NOT VALID` check (#2844) |
| 000175 | validate_dm_messages_key_version | Validate the DM-message version check in a separate migration transaction (#2844) |
| 000176 | enforce_dm_messages_key_version | Set DM-message `key_version` `NOT NULL` and drop its default while retaining the positive check (#2844) |
| 000177 | feedback_screenshot_lifecycle | PostgreSQL screenshot byte staging and quota ledger, receipt-backed submission and unresolved-pin retention, transactional abandoned-upload expiry and retained-image offload tracking with a durable three-attempt application PUT cap; preserves existing images and guards rollback while lifecycle evidence exists |
| 000178 | subscriptions_stripe_billing | `subscriptions.status` admits every Stripe status (live set unchanged); adds `plan`, `billing_interval`, `founders_rate`, `cancel_at`; CHECKs make a `stripe` row carry both Stripe ids and a period end (#2033); down refuses Stripe rows and new statuses |
| 000179 | subscriptions_per_source_live_indexes | Replaces the one-live-row-per-user index with a unique live-code index, a unique `stripe_subscription_id` index and live-Stripe indexes on `user_id` and `current_period_end`; down refuses while a user holds two live rows |
| 000180 | stripe_customers | One Stripe Customer per user and one user per Customer, cascading with the user; down refuses any mapping |
| 000181 | stripe_webhook_events | Webhook dedupe by `evt_` id, no payload, `processed_at` index for 30-day retention; plain down |
| 000182 | billing_erasure_outbox | Pending Stripe Customer erasures with no user id or FK; down refuses any pending obligation |
| 000183 | billing_ops_metrics | Admit the `billing_erasure_outbox_pending` gauge and `billing_drift_corrections_total` counter to the closed operations metric catalog (#2033) |
| 000184 | feedback_screenshot_backend | Stores the selected backend in the screenshot lifecycle ledger for deferred offload; rollback refuses while live or potentially written vendor placements exist |
| 000185 | token_theft_pending_revocations | Records pending theft-triggered refresh-token sweeps; rollback requires certified empty Redis fallbacks and an empty recovery table |
| 000186 | billing_credit_outbox | Pending D1 code credits, committed with the code claim and applied to Stripe afterwards; down refuses while any credit is pending |
| 000187 | subscription_plan_changes | Stores each subscriber's discounted Stripe unit amount and the app-owned pending plan change; rollback refuses while Stripe subscriptions exist (#2033; 000186 belongs to #4085) |
| 000188 | subscription_seats | Wing +1 seats: one open seat per Wing subscription and one active seat per holder, 7-day invites, cascading with the parent and both users; down refuses while any seat is pending or active (#2470). |
| 000189 | accountguard_maturity | Credential maturity, material versions, provenance and contest columns on `users` and the four factor tables, material triggers (all `ENABLE ALWAYS`) with the `mfa-rekey` rewrap exemption, the global `accountguard_material_version_seq` (START 2) that numbers every insert and material change of `users.password_version`, `users.email_version` and the four factor tables' `material_version` so a re-enrolled credential never reuses a version, and the dormant `accountguard_state` marker; down runs under `lock_timeout = '3s'`, refuses while activated or while any credential is contested, and drops the sequence (#3680) |
| 000190 | app_attest_keys | Apple App Attest public keys for the iOS client, one row per attested key with its last assertion counter (ADR-0010 D17); down drops the table, so every iOS device re-attests |
| 000191 | accountguard_rewrap_xact_bind | `accountguard_is_rewrap()` accepts only `'mfa-rekey:' \|\| pg_current_xact_id()`, so a session-level rewrap flag exempts no later transaction; down refuses while `accountguard_state` holds no row, then restores 000189's body (#3680 follow-up) |
| 000193 | seat_end_reason_pair_ineligible | Widens `subscription_seats_end_reason_check` to admit `pair_ineligible`, the end of a seat its pair's friendship no longer supports (an unfriend or block ends a pending invite; a block by either side ends an active seat); down refuses while any seat carries it. 000192 is unused: #4135 took 000194 instead (#4133 follow-up) |
| 000194 | add_login_family_authority | Logical login families and immutable SID membership, sealed revocation frontiers, exact media connection/room associations and closure evidence, permanent boot fences and one-way activation receipt; down refuses activation or retained authority/delivery evidence (#2272; 000190 belongs to #4131 and 000191 to #4137). |
| 000195 | add_voice_participant_admission_id | Adds nullable `voice_participants.admission_id` and `admission_socket_id`: the admission and socket a Server Voice join consumed. A redelivered `voice.joined` whose reservation is gone is a replay when the row holds that exact pair (#253). The down drops only replay evidence. |
| 000196 | admin_credential_generation | Adds an administrator credential generation that enrollment ceremonies must match; reset increments it atomically with credential removal. Down refuses once a generation has advanced. |
| 000197 | add_admin_session_generation | Initially adds a nonnegative durable generation to `admin_users` (tightened by 000199–000200); reset-enrollment advances it atomically with credential removal and pending status so pre-reset platform-admin sessions cannot revive; every administrator starts at 1, so pre-migration sessions stop matching and any value above 1 records a revocation; down refuses once any generation passes 1. |
| 000198 | add_session_revoke_allowance | Moves the rolling session-revocation allowance to a nullable users timestamp and binds simple-mode auth windows to a reset generation. Existing users start a conservative 24-hour window; new users start with no timestamp. Down refuses while any recorded window is active. |
| 000199 | add_positive_admin_session_generation_check | Aborts under a bounded write-blocking lock if any existing admin generation is nonpositive, then adds a positive check for future writes. The original nonnegative check remains. |
| 000200 | validate_positive_admin_session_generation | Validates the positive check against existing administrator rows without holding an exclusive lock across the scan. Existing nonpositive rows are already rejected by 000199. |
| 000201 | e2ee_format_metadata | Adds nullable dormant stored-format and request-fingerprint metadata to channel/DM messages and encrypted media, with user/message-v1/attachment-v4 shape constraints; no writer or fallback behavior is enabled. |
| 000203 | admin_audit_login_success_index | One-statement `CREATE INDEX CONCURRENTLY` of a partial index on `admin_audit_log (admin_id, ts DESC)` for successful sign-ins, the inner lookup of the admin sign-in notice; a first sign-in no longer scans the whole log. Merge after the change that holds 000202: golang-migrate never applies a version below the one recorded. Down drops the index concurrently. |
| 000204 | admin_audit_event_result_ts_index | One-statement `CREATE INDEX CONCURRENTLY` on `admin_audit_log (event_type, result, ts)` for the notice's count of `admin_created` successes since the previous sign-in. Same merge order as 000203. Down drops the index concurrently. |
| 000206 | message_id_reservations | Adds a dormant global ID-only reservation namespace for channel and DM message UUIDs, plus the online baseline gate; no message-v1 writer is enabled. |
| 000207 | prefix_legacy_backup_code_hashes | Rewrites each bare lowercase 64-hex SHA-256 element of `user_mfa_totp.backup_codes_hash` to `v1$` plus the same digest, keeping array order and `backup_codes_used`; other elements are untouched. Run only after every serving replica reads bare, v1 and v2 hashes. The down strips `v1$` under a `SHARE ROW EXCLUSIVE` lock and refuses while any element is neither bare nor v1, such as a generated v2 code. |
| 000208 | bound_message_id_reservation_growth | Adds 64 bounded issuance shards and a lifetime active-account limit for new channel, DM, and attributed system messages. Deletion or expiry does not restore quota; historical backfill remains outside the counters. The down refuses after any message or reservation exists. See `docs/design/message-id-reservation-baseline.md` for capacity checks and operator procedure. |
| 000209 | channel_override_catalog | Strips channel and category permission overrides to the per-type catalog (voice keeps the voice subset, which drops bit 10; text and bulletin keep the text subset; categories keep the union) and records the prior values in `permission_override_strip_receipts`. Adds four VALID catalog CHECKs (channel and category) and two NOT VALID bit-62 CHECKs on channel overrides; the Go cleanup removes the remaining bit-62 rows. The down restores stripped bits from the receipts but never bit 30, or bit 62 on categories. |
| 000210 | linked_chat_voice_authority | A voice channel's linked chat now uses its voice channel's permissions (#467), so its own state is removed: clears `sync_permissions` on every linked chat and deletes every linked chat override row without bit 62, recording both in `linked_chat_sync_receipts` and `linked_chat_override_receipts`. Bit-62 rows are left for the Go cleanup step, which writes them to the same receipt table with bit 62 cleared. Row locks only, 3 s lock timeout. The down restores the flags and the receipt rows whose channel (and user target) still exists, except temporary move grants, with bit 62 masked out, then drops both tables; it cannot restore bit 62 or purged chat keys. |
| 000211 | voice_any_rank_permissions | Adds voice any-rank permission bits 33-35 (Mute, Deafen and Move Members any rank). Strips stray bits 33-35 from roles, backfills Move any rank into roles that hold Move Members, and widens the four override catalog CHECKs to include the new bits. Adds CHECKs that each any-rank bit implies its base bit and that no override deny holds one, plus an `inactive_any_rank` column with its CHECKs on roles and both override tables. The down drops all of these and keeps the rollback state for a later up. |
| 000212 | tier1_erasure_obligation_key_c_index | Adds `idx_tier1_erasure_obligations_key_c` on `tier1_erasure_delete_obligations (storage_key COLLATE "C")`, so the unresolved profile upload cap counts a user's avatar and banner obligations by byte-ordered key range instead of scanning every tombstone. One `CREATE INDEX CONCURRENTLY` statement; the down drops the index concurrently. If an up stops part way, drop the INVALID index before you force the version. |
| 000213 | retain_voice_sanctions_across_membership | A server mute or deafen, and a running server timeout, now survive leave and rejoin. Adds `departed_server_member_sanctions` (two flags and `timed_out_until`) and `departed_dm_participant_sanctions` (two flags), keyed by server or conversation and user, with a row only for a set flag or a running timeout (the hourly cleanup removes a timeout once it passes, and the whole row when it holds nothing else) and every FK `ON DELETE CASCADE`. No departure time is stored. An AFTER DELETE trigger on `server_members` and on `dm_participants` keeps a set flag, and a timeout that has not passed. When the deleted row has neither, it deletes that member's kept row for the same server or group, if one exists, and keeps nothing, so the live row always wins and a cleared sanction stays cleared. It has no WHEN clause and runs for every deleted row. A BEFORE INSERT trigger puts it back on the next membership row (a kept timeout only if it has not passed since) and deletes the kept row. A cascade from a server, conversation or account delete keeps nothing. SHARE ROW EXCLUSIVE on `users`, `servers`, `dm_conversations`, `server_members` and `dm_participants`, 3 s lock timeout. The down drops the triggers and both tables, so departed members rejoin unsanctioned. Merge after the change that holds 000212: golang-migrate never applies a version below the one recorded. |
| 000214 | billing_grace_settlements | Grace settlement outbox: one row per Stripe subscription that ended or is ending past due, with no FK. Records the settlement decision (`exit`, `void_post_grace`, `prorate_annual`, `none`) before any Stripe write; CHECKs pin the 7-day exit evidence and the decided/completed pairing. Backfills canceled Stripe rows as `origin = 'backfill'`. The down refuses while any row records a decision that wrote to Stripe, or a decision not yet completed. |
| 000215 | message_id_quota_isolation | Adds dormant finite public/protected issuance pools and operator-only activation. Channel writes use a protected pool only when server and author bind to the same pool; DMs use the author binding. Activation snapshots legacy spend and seals the old shards. The down refuses after activation or staging. See the [operator procedure](../../../docs/design/message-id-reservation-baseline.md#isolated-issuance-pools-migration-000215). |
| 000216 | voice_soft_presence | Adds nullable `disconnected_at` and `disconnect_expires_at` (`TIMESTAMPTZ`) columns, pair/order CHECK constraints, and partial reaper and self-lookup indexes to `voice_participants` and `dm_voice_participants` for 60-second DB-authoritative soft-presence disconnect grace. Single-transaction PG 16 DDL preserving `voice_participants -> dm_voice_participants` lock order; the down drops the indexes, constraints, and columns idempotently. |
| 000222 | phone_mfa_schema | Stores verified phone factors, consent receipts, account-bound challenges, provider generations and recovery proofs. The downgrade checks for live authority, retained receipts and destination quarantine before removing the schema. [Phone MFA rollback procedure](../../../docs/runbooks/phone-mfa.md#disable-and-rollback) |
| 000223 | index_phone_operations_factor | Find operations when a verified factor is removed. Indexes non-null `phone_mfa_operations.factor_id` values concurrently. |
| 000224 | index_phone_consent_factor | Find consent receipts when a verified factor is removed. Indexes non-null `phone_mfa_consent_events.factor_id` values concurrently. |
| 000225 | index_phone_recovery_operation | Find recovery proofs when an expired operation is removed. Indexes non-null `mfa_recovery_phone_proofs.operation_id` values concurrently. |
| 000226 | index_phone_recovery_factor | Find recovery proofs when a verified factor is removed. Indexes non-null `mfa_recovery_phone_proofs.factor_id` values concurrently. |
| 000227 | server_tags | Adds nullable `users.badge_server_id` (no FK, preserving `users -> servers` lock order) and `servers.{tag_text,tag_icon,tag_color}` with a permanently `NOT VALID` tuple consistency CHECK (`servers_tag_tuple_consistency`). Alters `users` before `servers` under a 3 s `lock_timeout`; guarded down locks `users, servers` in `ACCESS EXCLUSIVE` mode and refuses rollback while any tag or badge pointer is non-null. |
| 000228 | users_badge_server_id_idx | One-statement `CREATE INDEX CONCURRENTLY` partial index `idx_users_badge_server_id` on `users (badge_server_id) WHERE badge_server_id IS NOT NULL` for bounded post-commit wearer cleanup. Down drops the index concurrently. |
| 000229 | cp_runtime_role | Creates, per database, the NOLOGIN runtime group `concord_rt_<sha(db)>` and the login identity `concord_app_<sha(db)>` (`database.RuntimeRoleNames`), and the audit role `concord_admin_rt_<sha(db)>` (000077's grants in this database only; the runtime adopts it instead of the cluster-wide `concord_admin_rt`), and records each role's oid in the owner-only `runtime_role_registry`; a pre-existing role it does not record is refused. No LOGIN or password: the deploy tooling sets them. Grants table read/write and sequence use to the runtime group, by default privileges for later objects, with writes carved out of `schema_migrations`, `admin_audit_log`, the message ID quota and reservation settings, the account-guard marker and the migration-only evidence tables; makes the quota charge trigger `SECURITY DEFINER`; revokes `CREATE` on `public` and the large-object creators from `PUBLIC`; adds four owner-owned `SECURITY DEFINER` wrappers for the operations metrics reader. Every check fails closed with `55000`. The down keeps the login role while it has LOGIN, and drops only a role the registry records. |
| 000230 | cp_runtime_reach_hardening | Narrows the runtime roles 000229 created: revokes `TEMPORARY` on the database from `PUBLIC` and the runtime group, sequence `UPDATE`, and `TRIGGER`, `TRUNCATE` and `REFERENCES` on every table, default privileges included, and checks each by effective privilege. Pins `search_path` on every function in `public` that no extension owns. The operations metrics reader credential now expires one day after it is minted; adds `concord_rt_ops_reader_renew()`, which refuses a reader that cannot log in. Every check fails closed with `55000`. The down returns `TEMPORARY` to the runtime group only and restores the 000229 reader function. |
| 000231 | server_subscriptions | Adds `server_subscriptions` table (no FK from `server_id` to `servers`, preserving `users -> servers` lock order and server deletion cleanup) and `servers.allow_role_subscription_management BOOLEAN NOT NULL DEFAULT FALSE` under a 3 s `lock_timeout`. A `code` row may carry no Stripe ids. Strips every bit that was undefined before it, bit 36 (`manage_subscription`) included, from `roles.permissions`. Guarded down refuses rollback while any subscription row exists or any server enables role subscription management. |
| 000232 | server_billing_cancel_outbox | Durable outbox for setting `cancel_at_period_end` on Stripe server subscriptions when a server is deleted. Guarded down locks the table and refuses while any cancellation obligation is pending. |
| 000233 | create_link_preview_policies | Adds `link_preview_policies`: one opaque encrypted policy row per user, cascaded on account deletion, with a positive version and update timestamp. General preferences never own this record. Apply the server contract before enabling clients that advertise cross-device policy sync. Rollback locks the table and refuses to remove it while any policy remains. |
| 000234 | add_phone_dispatch_gate | Adds the shared phone MFA dispatch gate and opaque per-send permits. Admission starts open for compatibility. Rollback refuses a closed gate, a missing singleton or unresolved permits with `restrict_violation`; after a refusal force **234**, never 233. |
| 000235 | account_erasure_jobs | Creates `account_erasure_jobs` (one row per queued account erasure: the request-time Custom Status audience and graph-presence audience as `UUID[]`, the latter empty when the account shows no Custom Status; `requested_at`; a worker `lease_until`; `attempts`; the enumeration cursor `enumerated_through` (`UUID`) and `enumerated` (`BOOLEAN`, default false)) and `account_erasure_fence_progress` (one row per channel to fence, `done` set in the fence batch transaction, partial pending index, `channel_id` index for the channel cascade). The request records no channel: the job enumerates them in bounded chunks outside the users lock, fences them in batches, and the final step refuses until `enumerated` is set and no row is pending, then hands the graph-presence audience to the capture as its prior audience. Both tables cascade from the account; progress rows cascade from their channel. Guarded down (schema-qualified through `current_schema()`): locks `users`, `channels`, then both tables, and refuses (`restrict_violation`) while any job row exists, since a pending erasure must finish first; when empty it drops both tables. |
| 000236 | reapply_server_subscription_guards | Runs again the two statements 000231 gained after its first version merged, for a database that applied that first version: the code-row CHECK `server_subscriptions_code_no_stripe_ids_check` (skipped when present; refuses, naming the count, while a code row carries a Stripe id) and the strip of undefined bits 31-32 and 37-61 from `roles.permissions`. Bit 36 is kept. A no-op where the edited 000231 ran. The down file drops the CHECK, but Concord's `cmd/migrate` keeps it when rolling back to 000235. The strip is irreversible. |
| 000237 | add_users_entitlement_version | Adds `users.entitlement_version BIGINT NOT NULL DEFAULT 0 CHECK (entitlement_version >= 0)` (PostgreSQL 16 metadata-only DDL) as a monotonic counter column for cross-replica entitlement fan-out ordering and deduplication. Down drops the column. |
| 000238 | channel_nsfw_and_privacy_gate | Adds `privacy_settings.nsfw_access_enabled BOOLEAN NOT NULL DEFAULT FALSE` and `channels.is_nsfw BOOLEAN NOT NULL DEFAULT FALSE` under a 3 s `lock_timeout`. Guarded down locks `privacy_settings, channels` in `ACCESS EXCLUSIVE` mode and refuses rollback (`restrict_violation`) while any row has `nsfw_access_enabled = TRUE` or `is_nsfw = TRUE`. |
| 000239 | channels_top_level_idx | One-statement `CREATE INDEX CONCURRENTLY` partial index `idx_channels_server_top_level` on `channels (server_id) WHERE linked_voice_channel_id IS NULL` for the 1/3 server NSFW channel ratio count. Down drops the index concurrently. |
| 000240 | airspace_public_directory | Adds `servers.description VARCHAR(500)`, drops `NOT NULL` on `server_invites.created_by`, adds `server_invites.is_directory_invite` + `chk_server_invites_creator_or_directory`, and creates `server_directory_listings` (with `effective_nsfw` generated column, `search_document` `TSVECTOR`, GIN and partial keyset indexes) under a 3 s `lock_timeout`. Guarded down locks `server_directory_listings, server_invites, servers` in `ACCESS EXCLUSIVE` mode and refuses (`restrict_violation`) while any listing row (including an unpublished draft), directory or system invite, or server description exists. The approved exception to migration immutability covers only this down guard. A later migration cannot protect a rollback starting at 000240. The up migration and schema are unchanged. |
| 000241 | server_invites_directory_unique_idx | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` partial unique index `idx_server_invites_one_active_directory` on `server_invites (server_id) WHERE is_directory_invite AND NOT is_revoked`. Down drops the index concurrently. |
| 000242 | server_invites_directory_constraint_validate | Validates `chk_server_invites_creator_or_directory` on `server_invites` in a separate transaction after `000240` (`NOT VALID`). Down is a no-op (`000240` down drops the constraint). |
| 000243 | create_server_vanity_invites | Adds `server_vanity_invites`, `server_vanity_invite_holdbacks`, and the `BEFORE DELETE ON servers` holdback trigger `record_deleted_server_vanity_holdback`. Guarded down refuses while any active/in-grace slug or unexpired holdback remains. |
| 000244 | index_server_invites_lower_code | One-statement `CREATE INDEX CONCURRENTLY` on `server_invites (LOWER(code))` (`idx_server_invites_lower_code`). Down drops the index concurrently. |
| 000245 | group_bundle_subscriptions | Widens `subscriptions.plan` and `subscriptions.pending_plan` to `VARCHAR(32)` and adds `NOT VALID` `subscriptions_plan_check` / `subscriptions_pending_plan_check` constraints admitting Hypersonic, Wing+Mach, and Squadron plans. Guarded down refuses while any new plan exists. |
| 000246 | validate_subscriptions_plan_check | Validates `subscriptions_plan_check` and `subscriptions_pending_plan_check` in a separate transaction (`SHARE UPDATE EXCLUSIVE`). Down is a no-op (`000245` down restores the original CHECK constraints). |
| 000247 | bundle_boost_slots_and_server_subs | Creates `bundle_boost_slots` and `bundle_boost_slot_requests`, widens `server_subscriptions.source` (`stripe`, `code`, `bundle_slot`, `afterburner`), and adds `server_subscriptions.bundle_slot_id` (`ON DELETE CASCADE`) with `NOT VALID` `server_subscriptions_bundle_slot_check`. Guarded down refuses while boost-slot rows exist. |
| 000248 | validate_server_subs_bundle_slot | Validates `server_subscriptions_source_check`, `server_subscriptions_bundle_slot_check`, and `server_subscriptions_bundle_slot_id_fkey` in a separate transaction. Down is a no-op (`000247` down drops the column and restores the original source CHECK constraint). |
| 000249 | idx_server_subs_live_bundle_slot | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` partial unique index `idx_server_subscriptions_live_bundle_slot` on `server_subscriptions (bundle_slot_id)` where `bundle_slot_id IS NOT NULL` and status is live. Down drops the index concurrently. |
| 000250 | squadron_seats_lifecycle | Adds `subscription_seats.leaving_at`, widens `subscription_seats` state (`leaving`) and `end_reason` (`capacity_reduced`) CHECK constraints (`NOT VALID`), and creates `user_conversion_graces` (with no Captain FK) plus `idx_user_conversion_graces_live`. Guarded down refuses while leaving/capacity_reduced seats or live grace rows exist. |
| 000251 | validate_drop_wing_open_seat_idx | Validates `subscription_seats` constraints from `000250` and drops `idx_subscription_seats_open_per_subscription` and `idx_subscription_seats_active_holder`. Guarded down refuses while multi-seat subscriptions or leaving seats exist. |
| 000252 | idx_subscription_seats_open_holder | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` on `subscription_seats (subscription_id, holder_user_id)` where `state IN ('pending', 'active', 'leaving')`. Down drops the index concurrently. |
| 000253 | idx_subscription_seats_active_leaving | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` on `subscription_seats (holder_user_id)` where `state IN ('active', 'leaving')`. Down drops the index concurrently. |
| 000254 | idx_subscription_seats_holder_activated | One-statement `CREATE INDEX CONCURRENTLY` on `subscription_seats (holder_user_id, activated_at DESC)` where `activated_at IS NOT NULL`. Down drops the index concurrently. |
| 000255 | afterburner_pools_and_pledges | Adds `servers.allow_afterburner BOOLEAN NOT NULL DEFAULT FALSE`, creates `afterburner_pools`, `afterburner_pledges`, and `afterburner_stripe_outbox`, and adds `server_subscriptions.afterburner_pool_id` with `NOT VALID` foreign-key and source-integrity CHECK constraints. Guarded down refuses while any server enables Afterburner or any Afterburner row remains. |
| 000256 | validate_server_subs_afterburner | Validates `server_subscriptions_afterburner_pool_id_fkey` and `server_subscriptions_afterburner_pool_check` (`SHARE UPDATE EXCLUSIVE`). Down is a no-op (`000255` down drops the column and constraints). |
| 000257 | idx_server_subs_live_afterburner | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` partial unique index `idx_server_subscriptions_live_afterburner_pool` on `server_subscriptions (afterburner_pool_id)` where `afterburner_pool_id IS NOT NULL` and status is live. Down drops the index concurrently. |
| 000258 | authority_outbox | Creates `authority_outbox`, the outbox of signed requests to the account authority, keyed `(account_id, request_id)` with no foreign key to `users`, plus the partial index `idx_authority_outbox_pending_next_attempt` on `(next_attempt_at) WHERE state = 'pending'`, and the owner-owned `BEFORE UPDATE` trigger `trg_authority_outbox_resolved_is_final` (function `authority_outbox_resolved_is_final()`), which refuses with `55000` any update of a row no longer `pending`, so a resolved row is final. Revokes the default runtime-group privileges and grants SELECT, column-level INSERT of the request columns and column-level UPDATE of the delivery-state columns only (no DELETE, no UPDATE of the stored request bytes or keys, no insert of a resolved row), then checks them by effective privilege for the group, the login role and the audit role. Guarded down locks the table and refuses while any `pending` row remains with `restrict_violation`, otherwise drops the trigger, the index and the table, then the function; after a refusal confirm `authority_outbox` exists, then force **258**, never 257. |
| 000259 | independent_email_phone_mfa | Adds explicit email and phone pairing, its challenge revision and the last successful sign-in method to `users`. Pairing defaults to off. Existing recovery policy is unchanged. Down locks `users` and refuses with `restrict_violation` if any pairing, nonzero revision or saved sign-in preference exists. Keep the paired-capable server in place and preserve or migrate the affected state before rollback. Disabling a pair alone does not clear its revision. After a refusal, confirm all three columns remain before restoring the migration version to **259**. |
| 000260 | account_key_bindings | Creates `account_key_bindings`, one row per account recording its E2EE key enrollment with the account authority (status, registration marker, request fields, receipt), with named shape CHECKs, the enrollment challenge columns `challenge_digest` and `challenge_expires_at` (set together or not at all), and the partial index `idx_account_key_bindings_unverified` on `(updated_at) WHERE status = 'pending' AND receipt = 'unverified'`. Adds the trigger `account_key_binding_transition` on `account_key_bindings`, which refuses with `restrict_violation` a first insert in any status but `unenrolled`, a status move outside the allowed set, a change of the request fields while the binding is bound, a move from `pending` back to `unenrolled` without a stored refused or rejected outbox outcome, and a challenge change on a row that is not `unenrolled` and any non-`unenrolled` row holding a challenge; a pending binding's receipt never returns from `unverified` or `superseded` to `none`. Adds the `ENABLE ALWAYS` trigger `account_key_binding_fence` on `public_keys` (function `account_key_binding_fence()`), which refuses with `restrict_violation`, while the binding is `pending`, `active` or `blocked`, a change of `public_key`, `key_version` or `user_id`, any new key row and any key delete, except the delete that cascades from erasing the users row. Narrows the runtime role set to SELECT, INSERT of `(user_id, status, registered_at)` and UPDATE of every column but `user_id`, `registered_at` and `created_at` (no DELETE: a binding leaves only by the users cascade), and checks the effective privileges. No backfill. Apply before the binary. Stop the control plane first: the down takes ACCESS EXCLUSIVE on `users` and `public_keys`. Down locks `users` and `public_keys`, then the table, and refuses with `restrict_violation` while any binding is bound; after a refusal, confirm the table exists, then force **260**, never 259. The down drops every registration marker. |
| 000261 | split_credentials | Storage for the split login credential of ADR-0051. Adds `credential_protocol` (default `legacy`), `credential_descriptor` and `credential_generation` (default 0) to `users` with two `NOT VALID` CHECKs (`users_credential_protocol_check`, `users_credential_shape`), and the `ENABLE ALWAYS` trigger `account_credential_guard` (function `account_credential_guard()`), which refuses with `restrict_violation` a write that returns a split account to legacy, or that changes its hash, descriptor or generation without the other two or by more than one generation. The `ENABLE ALWAYS` trigger `account_credential_insert_guard` refuses to insert a legacy account from a pending sign-up that has a descriptor. Adds a nullable `credential_descriptor` to `pending_registrations`. Creates `server_identity`, one row that the control plane inserts on its first start and that the runtime role set can read and insert but not change, and `credential_upgrade_tickets` (cascades with the user) with the index `idx_credential_upgrade_tickets_user`. No backfill. Apply before the binary. Stop the control plane first: the down takes ACCESS EXCLUSIVE on `users`. Down locks `pending_registrations` and `users`, and refuses with `restrict_violation` while an account or a pending sign-up, expired ones included, has a split credential; after a refusal, confirm `server_identity` exists, then force **261**, never 260. The down drops the server identity. |
| 000262 | create_server_emojis | Creates `server_emojis` (declaring `users` FK before `servers` FK for canonical lock order) with PNG/GIF, dimension, storage-key, and name-format CHECKs and four indexes, and widens `message_reactions.emoji` and `dm_message_reactions.emoji` from `VARCHAR(32)` to `VARCHAR(64)`. Guarded down locks `server_emojis`, `message_reactions`, and `dm_message_reactions` in `ACCESS EXCLUSIVE` mode and refuses (`restrict_violation`) while any `server_emojis` row or any reaction with `char_length(emoji) > 32` or `emoji LIKE 'custom:%'` remains; after a refusal confirm `server_emojis` exists, then force **262**, never 261. |
| 000263 | passkeys_webauthn | Adds `is_passkey`, `backup_eligible`, `backup_state`, `credential_algorithm`, and `NOT VALID` `user_mfa_webauthn_backup_flags_check` (validated in `000266`) to `user_mfa_webauthn`. |
| 000264 | verified_backup_emails | Creates `user_backup_emails` (with account-guard maturity/provenance columns and `user_backup_emails_material_guard()` trigger) and `user_email_reservations`. |
| 000265 | signup_mfa_and_email_target | Adds `setup_completed_at` (backfilling pre-existing users), `email_mfa_enabled`, `email_mfa_target_id`, `terms_accepted_at`, `privacy_accepted_at`, and `NOT VALID` `users_email_mfa_target_fkey` (validated in `000266`) to `users`, plus `terms_accepted` and `privacy_accepted` to `pending_registrations`. |
| 000266 | validate_passkey_and_email_mfa_constraints | Validates `user_mfa_webauthn_backup_flags_check` (000263) and `users_email_mfa_target_fkey` (000265) in a separate transaction. |
| 000268 | dedupe_friendships_and_personal_threads | Deduplicates duplicate `is_personal = TRUE` DM conversations (keeps oldest by `created_at ASC, id ASC`, clears `is_personal` on extras without deleting conversations or messages) and mirrored `friendships` pairs (`blocked` > `accepted` > `pending`, tie-break `created_at ASC, id ASC`, deleting only losing rows without firing INSERT/UPDATE triggers on surviving blocked rows). Irreversible no-op down migration. |
| 000269 | idx_friendships_canonical_pair | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` unique index `idx_friendships_canonical_pair` on `friendships (LEAST(requester_id, addressee_id), GREATEST(requester_id, addressee_id))`. Down drops the index concurrently. If an up stops part way, drop the INVALID index before forcing the version and retrying. |
| 000270 | idx_dm_conversations_one_personal_per_user | One-statement `CREATE UNIQUE INDEX CONCURRENTLY` partial unique index `idx_dm_conversations_one_personal_per_user` on `dm_conversations (created_by) WHERE is_personal = TRUE`. Down drops the index concurrently. If an up stops part way, drop the INVALID index before forcing the version and retrying. |
| 000271 | guard_collection_storage_shapes | With a 3-second lock timeout, adds `NOT VALID` owned collection-shape checks and marks them with `000271` metadata. Down removes only owned, unvalidated checks and refuses to adopt another constraint with the same name. |
| 000272 | validate_collection_storage_shapes | Validates each compatible check from 000271 independently and marks it as validated. Historical incompatible rows remain untouched, and an absent check remains absent. Down demotes only checks validated by 000272 to their 000271 `NOT VALID` form. |
| 000273 | add_dm_creator_departure_state | Permits a coordinated DM creator departure without assigning a successor, adds `creator_departed` and `history_read_only`, and creates durable version 2 erasure operation, job, context, and outbox tables. The creator consistency check is added `NOT VALID`. Migration 000274 validates it. Guarded down refuses while operation evidence or departed/read-only conversations exist. |
| 000274 | erasure_history_fences | Validates the creator-departure check, creates the inactive tracking sentinel and revision records, and installs legacy-queue exclusion, subject-deletion, writer-revision, and pending-context fences. Guarded down refuses while operations, tracking, revisions, or departed/read-only conversations exist. |
| 000275 | erasure_history_readers | Adds historical item records and grants, the reader and departed-author predicates, and disconnect triggers that remove historical eligibility after membership or key loss. Guarded down refuses while protected erasure state remains. |
| 000291 | detached_message_attribution | Admitted Keep operations may detach authors of eligible messages. Both choices can detach encrypted files from the uploader. New records require a live author. Guarded down refuses while detached authors or uploaders exist, and it reads all three tables with every reader blocked. |
| 000292 | erasure_item_audience_limits | Keeps item-level limits and viewer revocations independent of the operation. Empty audiences deny all readers. Guarded down refuses while any limit or viewer exists. |
| 000293 | erasure_holds_and_progress | Isolates held items from normal reads and records per-item progress. Guarded down refuses while any hold or progress exists. |
| 000294 | erasure_history_mutations | Records the local transaction associated with each witnessed journal position, deployment and writer generation. Guarded down refuses while any receipt exists. |
| 000295 | erasure_media_reclaim | Fences registered physical generations against new references and persists disposal work with leased retries. Generations outlive the `media_files` row. Guarded down refuses while any generation, reclaim state or obligation exists. |
| 000296 | runtime_table_grants | States the runtime group's grants on 31 tables in one place. The down does nothing. |

If 000199 finds a zero-generation administrator, keep that account inactive. Purge Redis admin sessions or wait for the 8-hour absolute session cap before assigning a positive generation and re-enrolling; setting zero directly to one while older sessions exist could restore a generation-one session.

### Session-revocation allowance cutover (migration 000198)

This migration is **not safe with old and new control-plane writers running at
the same time**: the old binaries authorize the free revoke in Redis, while the
new binaries authorize it in PostgreSQL. Stop admitting requests, drain all
in-flight requests, and stop every old control-plane writer before applying
000198. Apply the migration using the normal migration runner, then start only
the new binaries and resume traffic. Do not rely on a rolling or blue-green
overlap for this cutover.

Existing accounts are conservatively treated as having just revoked a session,
so a free revoke may require password and any enrolled MFA for up to 24 hours.
New accounts receive the normal fresh allowance. Existing simple-mode Redis
authentication windows are invalidated; a new one may be granted after a
successful authenticated revoke. Revoke-all and mode changes advance the
generation, so a delayed Redis write cannot revive a previous auth window.

For rollback, stop and drain every new writer first. The down migration refuses
while any PostgreSQL timestamp is within its 24-hour window, because an older
binary cannot see those revokes. Wait until the guard passes, and at least five
minutes after draining for simple-mode authentication windows to expire, before
running the down migration and starting old binaries. A binary-only rollback
does not transfer the PostgreSQL allowance back into Redis and is unsafe.

### Logical login authority (migration 000194, #2272)

The additive schema creates `login_family_rollout`, `login_families`,
`login_family_sids`, `login_family_revocations`,
`login_family_revocation_targets`, `voice_auth_boot_fences`,
`voice_auth_connections`, `voice_auth_room_bindings`,
`voice_auth_connection_closures` and `voice_auth_room_closures`.
Triggers protect immutable identity, sealed operation frontiers, terminal-family
ownership, exact generation closure and permanent boot retirement. Principal IDs
deliberately have no `users` foreign key: account erasure must retain obligations.
The new tables start empty, so their ordinary transactional indexes do not scan
existing populated tables. There is no inferred historical family backfill.

Apply before the paired family-aware binaries; prepared capability does not
open client admission. Activation records an immutable rollback floor and
invalidates all unrevoked unmapped legacy refresh rows, including expired rows.
Existing usable pre-family credentials require reauthentication. Follow the
[cutover and retirement procedure](../../../[internal]deploys.md#logical-login-session-cutover-and-rollback-2272).

The down is for unused schema only. It sets `lock_timeout` (3s) and
`statement_timeout` (30s), locks the rollout relation first and refuses any
activation/receipt, then locks and checks only the ten relations this migration
creates. Any retained row, including completed auth operations, closures or
retired boots, refuses removal. It deliberately does NOT count the pre-existing
`voice_enforcement_sessions` (000154) or `credential_epoch_voice_ejections`
(000151): live calls keep rows there and nothing in the dropped schema depends on
them beyond the room-binding foreign key, whose table is itself checked. Do not
delete evidence, edit a committed migration or reset the floor to make an older
binary boot. A refused down leaves schema 194 intact but may record the previous
version dirty: inspect the actual schema and only then repair metadata to
**clean 194**.

Every evidence table also carries a statement-level `BEFORE TRUNCATE` trigger
(`login_family_immutable()`), because the row-level delete guards do not fire on
`TRUNCATE`. Disposable test databases bypass it with
`session_replication_role = replica` (superuser only) through
`testdb.ExecReplica`; production's application role cannot. `socket_id` is bounded
1..255 octets, the same as `voice_enforcement_sessions.socket_id` (000154), and
the closure insert trigger takes the boot generation lock before reading
`voice_auth_boot_fences.retired_at`.

Never force a lower version and continue downs. A compatible rollback image must embed 194
and preserve protocol-4 family enforcement; empty queues do not permit an older
pair. Broad branch validation and physical commissioning are separate from this
schema description.

### Message key-version constraints (migrations 000171–000176, #2844)

Both `messages.key_version` and `dm_messages.key_version` are required positive
integers with no server default. Each table retains a permanent
`CHECK (key_version IS NOT NULL AND key_version >= 1)` as well as native
`NOT NULL`. The migration phases are deliberately separate: add the guard as
`NOT VALID`, validate it in its own transaction, then enforce `NOT NULL` and
drop the old default. The migration runner applies all pending files at control-
plane startup; the files separate lock phases but are not operator pause points.

User ciphertext writers persist the client-supplied epoch after server-side
validation. Server-authored `call_event` and `expiration_event` metadata
writers explicitly store version 1 only as a noncrypto placeholder for the
uniform positive column. It does not claim that metadata content was encrypted
at that epoch.
Historical version-1 rows remain indistinguishable from rows that previously
received the default; no backfill or provenance claim is made.

Before deployment, run the counts-only preflight in
[`[internal]deploys.md`](../../../[internal]deploys.md). Stop on any
unexpected row type or malformed row, any nonpositive version, or any NULL
ciphertext row. Drain and verify all old control-plane writers, including hosts
outside the deploying Docker daemon, before the new binary starts migrations.
The migration scan and lock duration must be rehearsed against a production-sized
copy. A rollback to an older binary requires quiescing writes and applying all
six down migrations in reverse order first; the downs restore nullable columns
with `DEFAULT 1` but do not change stored values.

Migration 000017 converted `messages.created_at` to `TIMESTAMPTZ`, and migration
000026 declared `dm_messages.created_at` as `TIMESTAMPTZ`; expiration backfills use
both values directly and do not repeat a legacy timezone conversion. Migration
000127 carries the schema changes, while
000128 and 000129 remain separate one-statement concurrent-index migrations so the
runner can execute them outside an explicit transaction.

Migration 000130 broadens `message_purges_reason_check` to admit `expiry` and
leaves the replacement constraint `NOT VALID`. Migration 000131 validates that
constraint; its down migration restores the broader `NOT VALID` constraint from
000130. Apply both before starting the expiry writer. A downgrade through
000130 is refused while expiry audit evidence exists; it does not delete or
rewrite that evidence.

Migrations 000138–000139 add private participant visibility for DMs. `hidden_at`
controls one participant's conversation-list visibility; `includes_own` marks
the Clear-history ranges that also hide that participant's own messages. The
000139 index is a separate one-statement `CREATE INDEX CONCURRENTLY` migration.
Deploy the new columns and replace/drain the singleton control-plane reader
before admitting Clear traffic. The 000138 down migration refuses live hide or
Clear data and never deletes it.

Migrations 000140–000141 add the guarded Server Voice terminal outbox and its
account-erasure index. Deploy both before writer code; the schema-first rollout keeps
the table empty while the transactional child index is created.

Migration 000142 admits the six aggregate terminal-outbox counters. Apply it before
deploying code that emits those keys. Its down migration removes only those six
retired aggregate series under an `ACCESS EXCLUSIVE` lock, then restores the exact
000136 catalog; it does not alter the outbox table.

Migration 000143 adds nullable delivery-claim metadata. Apply it before code that
claims terminal delivery; its down migration removes only that ephemeral metadata
and leaves terminal obligations intact.

Migrations 000155–000156 repeat the 000130–000131 shape for `clear`, the
reason the cleared-DM reap writes. Apply both before starting the reap. A
downgrade through 000155 is refused while `clear` audit evidence exists; it
does not delete or rewrite that evidence.

Migration 000157 adds the per-server "Enforce MFA On Dangerous Actions" flag as a
metadata-only `BOOLEAN NOT NULL DEFAULT FALSE`. Its down migration refuses while any
server enforces, because dropping the column would silently turn enforcement off.
A refused down leaves golang-migrate recording **156** as dirty (it writes the
target version before running the file) while the column still exists: confirm
the column, then force **157**. Never force 156, because a following down would
run 000156's down.

Migration 000158 adds the nullable `user_mfa_totp.last_used_step`, which a TOTP
acceptance advances under a compare-and-set guard so each code verifies once.
It is safe to apply before the code that writes it: an older binary ignores the
column. Its down drops the column unguarded, because the value only matters for
the ~90 s a code stays inside its skew window.

Migration 000159 adds the `voice_authorization_revision_seq` sequence used to assign
monotonic revisions to voice authorization snapshots. Its down migration uses
`ALTER SEQUENCE ... CACHE 1` before checking whether the sequence has been consumed,
then refuses to drop it once any revision has been allocated; this preserves the
watermark and prevents stale snapshots from becoming current after a rollback.

Migration 000160 creates the bounded channel pending-admission table and expiry
index. Migration 000161 adds the exact `admission_id` and `socket_id` identity
columns. The authorization revision sequence already exists in 000159 and is not
recreated or dropped by this pair.

Migration 000162 creates `step_up_tokens`, the store for the password step-up
tokens `POST /api/v1/auth/step-up/password` mints and the WebAuthn inline tokens
`verify-inline/finish` mints (the latter lived in Redis before). A consumer spends
one with a single `DELETE … RETURNING` inside its own transaction, so a rollback
restores it. The table is new and empty, so its two indexes are plain
`CREATE INDEX` (golang-migrate runs each file as one transaction, so
`CONCURRENTLY` was not available anyway). Apply it before the binary that
mints; CHECKs pin the hash length, a non-empty purpose and the credential
epoch's 32-hex format. A token binds to the user and the credential epoch,
not to a session. Every mint deletes the minting user's expired rows and keeps at
most 16 live rows per user, oldest first; the hourly cleanup job sweeps expired
rows globally. The down drops the table: every row is at most 60 seconds from
expiry, so a rollback costs at most one re-prompt.

Migration 000163 replaces trusted-device recovery's raw JTI column with a
32-byte SHA-256 hash and adds bound v2 context, offer/completion timestamps and
state/envelope constraints. Under an `ACCESS EXCLUSIVE` lock, it drains only the
historical 15-minute `recovery_requests` ceremonies; users must start fresh
requests. Accounts, trusted devices, Recovery Circle records and account keys
are not deleted. The existing owner foreign key and user/status index remain.

The down takes the same lock and refuses unexpired v2 `pending`, `offered` or
`approved` requests. It drains terminal/expired ceremonies, then restores the
empty prior schema without reconstructing raw JTIs or approval ciphertext.
Schema rollback must preserve v1 refusal and never restore the old vulnerable
approval binary. Stage schema/control plane before desktop rollout; older
clients need update/restart and a fresh request. See the
[trusted-recovery protocol and release checklist](../../../docs/design/trusted-device-recovery.md).

Migration 000167 creates the singleton `voice_command_transport` receipt before
command transport bootstrap starts. Its generation never changes. Bootstrap
commits `provisioned_at`, `stream_created_at`, `owner_store_created_at` and
`initializing_revision` together; the row requires these four values to be all
absent or all present. A trigger protects generation/creation time and refuses
changes to a committed provisioning proof. The two broker creation fingerprints
are canonical UTC RFC3339Nano `TEXT`, preserving nanoseconds that `TIMESTAMPTZ`
would round; ordinary database event times remain `TIMESTAMPTZ`.

The down migration locks the singleton in the connection's current schema and
refuses while `provisioned_at` is present. An unprovisioned down removes only the
receipt and protection function in that schema. A rollback retains this additive
schema and uses a compatible binary
that embeds migration 000167. An older image that lacks this migration can fail
golang-migrate's version-existence check before startup: `internal/migrationrunner.Run`
calls `m.Up()`, and v4.20.1's `readUp` requires the current recorded version to
exist in the image's migration source. Do not erase the receipt
or reset broker state to make such an image start. Unprovisioned up/down/up is
reversible; a provisioned receipt requires explicit transport reconciliation
before removal.

If this guarded down was attempted and refused, golang-migrate can report
**version 166 dirty** even though the transaction rolled back and the schema
remains at 167. Inspect the actual singleton, constraints and receipt first. Only
after verifying that exact state, repair the migration metadata to **clean 167**;
never force 166 and continue downs. A dirty marker from a different migration or
an uncertain schema requires its own investigation.

Migration 000169 adds `voice_command_outbox` and the singleton
`voice_command_sequence` allocation/publication cursors. Commands retain typed,
immutable envelope fields independently of account, room and session cleanup;
only delivery lease, retry and receipt fields can change. The command counter
is updated in the authoritative transaction, so rollback restores allocation
and committed batches remain gap-free. Publication records a verified broker
sequence and advances the published cursor in one transaction.

Its down migration takes the publisher's lock order and refuses if any command
row or nonzero cursor remains. A binary rollback retains this additive schema
and uses a compatible image that embeds migration 000169. Do not erase commands,
reset cursors or force an older schema version to bypass that refusal. See the
[voice command transport runbook](../../../[internal]voice-command-transport.md)
for delivery diagnostics and preservation of continuity evidence.

Migrations 000178–000182 are the Stripe billing foundation (epic #2033). 000178
widens `subscriptions.status` to every Stripe status without changing the live
set, adds the plan, interval, founders-rate and `cancel_at` columns, and adds
CHECKs that make a `stripe` row carry both Stripe ids and a period end. 000179
makes the live-row indexes per source, so a user can hold a live code grant and
a live Stripe subscription at once. 000180–000182 add `stripe_customers`,
`stripe_webhook_events` and `billing_erasure_outbox`. Every down except 000181's
refuses while billing data exists. A refused down leaves golang-migrate
recording **N-1** as dirty while the schema is still at N: confirm the schema,
then force **N**, never N-1 (table in `[internal]rules/migrations.md` § "Stripe
billing"). The rollback floor is PR-1: an image built before 000178 fails the
version-existence check and cannot boot against it. A PR-1 image fails the same
check once 000183 is recorded, so a rollback from PR-2 to PR-1 runs the 000183
down first (`down 1`, back to 182; it never refuses).

Migration 000183 admits the two billing operations metrics
(`billing_erasure_outbox_pending`, `billing_drift_corrections_total`) to the
closed `ops_metric_*` CHECKs, widening the 72-key 000142 catalog to 74. Apply it
before deploying code that emits either key. Its down migration follows the 000142
protocol: under an `ACCESS EXCLUSIVE` lock on both metric tables it deletes only the
two retired series, then restores the exact 000142 catalog. Unlike the 000178–000182
downs it does not refuse, because the rows are telemetry rather than an obligation.

Migration 000185 records pending token-theft refresh-token revocations. The service
uses these rows to deny authentication while a failed sweep is retried. Its down
migration requires a connection-local `concord.token_theft_redis_clearance=verified`
setting after the rollback operator stops all recovery writers and confirms both
Redis fallback namespaces are empty. It also refuses while any database recovery
row remains. See the deployment runbook for the verification and down sequence.

Migration 000231 creates `server_subscriptions` with an inline
`REFERENCES users(id)`, which briefly takes `SHARE ROW EXCLUSIVE` on `users`
(bounded by its 3 s `lock_timeout`). Apply it before the binary that reads
the table. It also strips every bit that was undefined before it, bit 36 included,
from `roles.permissions`: bit 36 becomes `manage_subscription` here and a role
could already hold it as meaningless garbage (000213 did the same for bits
33-35). Role writes refuse undefined bits from now on. A refused 000231 down leaves golang-migrate recording **230** as dirty
while the schema is still at 231: confirm the table and column still exist, then
force **231**. Never force 230, because a following down would run 000230's
down. A refused 000232 down is the same one step higher: force **232**, never
231.

The CHECK and the strip were added to 000231 after its first version had merged.
golang-migrate records only the version number, so a database that applied the
first version never ran them. Migration 000236 runs both again. Its strip keeps
bit 36: on such a database bit 36 is live `manage_subscription` authority that
the first 000231 left in place, so only bits 31-32 and 37-61 are cleared. A
code row that already carries a Stripe id stops 000236 with `check_violation`
and the row count; clear the Stripe ids on that row by hand, force **235**, and
migrate again. Never force 234: 000235 has committed, and replaying it fails on
its `CREATE TABLE`.

Use Concord's `cmd/migrate` for every rollback that crosses 000236. It records
the move to 000235 and keeps the CHECK, because neither 000231 history records
which migration installed it. The strip cannot be reversed. The 000236 down file
still drops the CHECK when it is run directly or by stock golang-migrate.

A refused 000234 down (`restrict_violation`: the gate is closed, the singleton
is missing, or a permit remains) leaves **233** recorded dirty while the schema
is still at 234. Confirm `phone_mfa_dispatch_gate` exists, then force **234**,
never 233, because a following down would run 000233's down. Reopen the gate or
drain the permits (`docs/runbooks/phone-mfa.md`), then run the down again.

A refused 000262 down (`restrict_violation`: `server_emojis` rows remain, or
`message_reactions`/`dm_message_reactions` contain an `emoji` with
`char_length(emoji) > 32` or `LIKE 'custom:%'`) leaves golang-migrate recording
**261** as dirty while schema 262 is intact. Confirm `server_emojis` exists,
then force **262**, never 261, because a following down would run 000261's down.

## Troubleshooting

### Dirty Migration State

`RunMigrations` fails closed on any dirty version. Do not clear the flag blindly
or assume that PostgreSQL rolled the migration back. Inspect the `schema_migrations`
row and `pg_index.indisvalid`, then repair or drop only the identified partial
concurrent index. Verify the intended schema and choose or force the correct clean
version explicitly; never blindly force `version - 1`.

Control-plane startup fails closed while the dirty marker is present; it does
not clear the marker automatically. Inspect the schema and recover explicitly
before restarting the service.

```bash
# Inspect the dirty version and the affected indexes/schema
make migrate-version
# After the identified repair, verify the intended schema and force that exact
# clean version, then rerun migrations.
```

### Migration Conflicts

If working in a team and migrations conflict:
1. Pull latest changes
2. Rename your migration to have a higher version number
3. Update any references to the migration

## Environment Variables

Migrations use the `DATABASE_URL` environment variable:

```bash
# .env file
DATABASE_URL=postgres://concord:concord_dev_password@localhost:5432/concord?sslmode=disable
```

## CI/CD Integration

Migrations run automatically when the control-plane server starts
(`cmd/server/main.go`). No deploy workflow invokes `make migrate-up`.
