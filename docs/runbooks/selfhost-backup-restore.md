# Self-host backup and restore

`concord-selfhost backup` and `concord-selfhost restore` save and recover one self-hosted instance. Run both from the repository root, as the user who runs `concord-selfhost up`.

## What a backup holds

`concord-selfhost backup [--out DIR] [--json]` writes `concord-backup-<UTC time>.tar.gz` with mode `0600` into `DIR`. The default `DIR` is `./backups`. A `DIR` that does not exist is created with mode `0700`. An existing `DIR` must already be owned by the same user with mode `0700`; the command refuses any other directory and never changes its mode. The archive contains:

| Part | Content |
|---|---|
| `postgres.dump` | `pg_dump --format=custom` of the `concord` database. PostgreSQL must be running. |
| `minio.tar` | The bundled MinIO volume. Present only in bundled storage mode. With BYO S3, back up your bucket using your provider's own tools. |
| `env` | The root `.env`, **including every secret**. Restore compares every value except `JWT_SECRET`, which it replaces. |
| `manifest.json` | Schema, release, storage mode, creation time, and a SHA-256 for each part |

Treat the archive like the `.env` it contains: copy it off the host to encrypted storage, and never commit it. `/backups/` is git-ignored.

During a live backup, MinIO is copied without pausing the stack. Use a maintenance window to capture a coordinated recovery set for a new host or a release downgrade.

### Capturing a coordinated recovery set

The application archive excludes the NATS JetStream volume, PostgreSQL cluster roles and TLS certificates. A provisioned voice-command receipt in PostgreSQL binds the database to its original JetStream stream and owner store. An empty or newly initialized broker cannot satisfy the receipt.

1. Use an exclusive maintenance window. For a prior release with guarded
   media retirement, run its `concord-selfhost stop` while media, control plane
   and NATS are still available. Require success before capturing anything.
   The wrapper retires media before stopping the whole project. Restart only
   the existing PostgreSQL container for `pg_dump` with
   `docker compose … start postgres` and wait for PostgreSQL readiness.
   Run selected Compose commands from the existing physical install root
   with its `.env`, base, production and Self-Hosted files, and the `services`
   profile.

   The reviewed v0.3.0 recovery pair uses the legacy wrapper. Its capture
   stops `media-plane` in the selected Compose model and confirms a clean exit
   while control plane and NATS are still available, then stops the remaining
   application writers and leaves PostgreSQL running for the dump. Use a
   pair-specific reviewed sequence for any other legacy wrapper.
2. Resolve JetStream from the selected NATS container's named mount at `/data`. Check that the corresponding Compose volume has the selected project label and logical volume `nats-data`. Stop NATS before copying it. Copy the complete stopped volume and preserve its file ownership and modes, including the stream, durable consumer and owner store linked to the PostgreSQL receipt.
3. Stop bundled MinIO before taking the application backup. In BYO S3 mode, capture and verify the provider backup while application writers are stopped. Capture the application archive before resuming any writers.
4. Record the matching release, database schema, and PostgreSQL cluster roles and attributes required by the dump. Capture the certificate configuration separately. Store the application archive and broker copy together in encrypted off-host storage, and verify both checksums before using them for recovery.

Keep the pre-update copies separate from any volumes or database touched by the newer version.

With `--json`, stdout carries `{"schema":1,"ok":true,"archive":"<file name>"}` on success and `{"schema":1,"ok":false}` on failure. Progress goes to stderr.

## Backup admission

Before it creates staging data, runs `pg_dump`, copies storage, or removes
anything, backup checks the destination. It refuses when there are already 24
regular `concord-backup-<UTC>.tar.gz` archives there, when it cannot determine
the source or free-space size, or when free space is less than twice the
database plus bundled-MinIO source size, with an additional 1 GiB reserve.
BYO object storage has no bundled-MinIO source size. Backup never prunes old
archives to make room; move or delete a verified old archive yourself before
retrying.

When the Admin Console starts a backup through the Host Agent, the agent also
persists admission before it creates the job. One admission is allowed per
rolling hour, including when the prior backup later fails or the agent
restarts. A second request receives 429 `backup_rate_limited`.

## Restore

Run restore in an exclusive maintenance window. Wait for it to finish before running another lifecycle or restore command against this project.

`concord-selfhost restore ARCHIVE --confirm [--json]` replaces the database objects in the backup and, in bundled mode, restores the stored files from the backup. Database objects created after the backup can remain. Before it stops anything, it refuses an archive if any of the following conditions apply.

- It contains anything other than the top-level directory and the four known parts (`manifest.json`, `postgres.dump`, `env`, `minio.tar`) as regular files. The archive is read once, and each part is written by its name, never by a path from the archive.
- A part is missing, a part is not in the manifest, or a checksum does not match.
- Its release differs from this install. The release is the git commit in a git checkout, or the content of `VERSION` in an install without git.
- Its storage mode differs from this install.
- Its `env` differs from the current `.env` outside `JWT_SECRET`, or either copy has anything other than one `JWT_SECRET=` entry.

When every check passes, the command:

1. Stops the stack.
2. Replaces `JWT_SECRET` with a new random value while preserving every other `.env` byte.
3. Starts Redis and Postgres alone.
4. Runs `pg_restore --clean --if-exists --single-transaction`.
5. Revokes every restored active refresh token with a timestamp one hour in the past, so the 30-second grace-recovery path cannot revive it.
6. Deletes old opaque admin sessions, enrollment and login challenges, step-up grants, WebSocket tickets, recovery-code markers, email verification tokens, and SSO continuation tokens from Redis, plus the cached credential epochs, then verifies none remain. Other Redis state is preserved.
7. In bundled mode, unpacks the archived MinIO copy into the volume, then replaces the old objects with it.
8. Removes the selected Compose project's containers and networks while preserving its named volumes.
9. Runs `concord-selfhost up`, then `concord-selfhost health`.

The new signing secret invalidates every pre-restore signed access, challenge, and recovery token; restored refresh tokens are revoked and old opaque Redis authorization state is cleared too. Sign in again after a successful restore. This prevents a recovery token consumed after the backup was made from becoming valid when the restored system has no Redis replay marker, and prevents an old refresh token or admin session from regaining access. Both application planes start together with the same new secret.

Expect refresh failures after startup as each client presents a token that restore revoked. Unbound clients emit high-severity refresh-replay security events, and key-bound clients log a "no live successor" warning. Both are the replay defence working as intended.

### What a restore rolls back

Restore returns the database objects in the dump to their backed-up contents. Objects created after the backup, such as a schema or table added by a newer release, can remain. For a release change, follow the pair's reviewed recovery procedure and verify the resulting schema before resuming service. Signing-secret rotation and session revocation still apply. Changes to these backed-up records made after the backup are lost, and the old values work again:

- password changes and password resets;
- removed passkeys, security keys, and admin WebAuthn credentials;
- MFA resets and used backup codes;
- removed trusted recovery devices and replaced recovery keys;
- revoked server invites and redeemed redemption codes;
- reversed or completed ownership transfers, whose emailed reversal tokens work again.

After a successful restore, re-apply each such change that you know of, starting with any made in response to a compromise.

### Restoring onto a new host

1. Install the **same release** with the installer. Keep the original application stack stopped. Prepare destination nginx, certificates, hosting and NAT settings for the archived install identity. Set up the selected release's required security-event log boundary. Leave both application planes stopped on the destination until restore starts them.
2. Verify the [coordinated recovery set](#capturing-a-coordinated-recovery-set). In a private directory, extract `env` with `tar -xzf ARCHIVE ./env`. Install it as the destination `.env` with mode `0600`. This preserves the database and encryption keys for this install. Restore replaces `JWT_SECRET`.
3. Prepare a fresh PostgreSQL database and the cluster-level roles required by the matching release before loading the dump. Preserve their release-defined attributes, ownership markers and grants. For a fresh bundled v0.3.0 database, the reviewed [role prelude](examples/selfhost-v030-recovery-roles.sql) prepares the restricted admin role from [migration 000077](../../services/control-plane/migrations/000077_admin_auth.up.sql) and database-scoped metrics reader from [migration 000088](../../services/control-plane/migrations/000088_ops_metrics_reader.up.sql). It expects the empty `concord` database and the `concord` cluster owner. Use the role prelude for this preparation and let the backup restore the schema.
4. Load the matching stopped JetStream copy into the empty destination volume selected for the NATS container's `/data` mount before starting NATS. If the database has a provisioned transport receipt and the matching broker copy is missing, keep the application stopped until continuity can be established. The receipt and the durable owner state must be preserved. For BYO S3, restore and verify the matching provider snapshot at the archived endpoint and bucket before running the wrapper.
5. Run `restore`. The tested v0.3.0 recovery uses matching-release backports for [admitting the shipped coturn wrapper](https://github.com/Concord-Voice/Self-Hosted/pull/471), [rotating signed and refresh-session authority](https://github.com/Concord-Voice/Self-Hosted/pull/308) and [removing temporary Compose containers before guarded up](https://github.com/Concord-Voice/Self-Hosted/pull/474). Verify the equivalent behavior on the reviewed recovery copy before application startup.
6. Verify the recovered schema is clean and matches the expected release. Check the restored database records and object readback, healthy control and media planes, and TURN TLS. Verify that the restored voice transport matches the captured receipt and that an unexpired former access token and its refresh token are rejected. Verify a fresh sign-in separately.

A restore on an existing host also needs the broker state that matches the database snapshot. For a migration-bearing downgrade, restore into a fresh database with the matched role and broker setup above. A successful in-place import can leave newer schema objects behind, and a newer dependency can make `pg_restore --clean` fail.

### When restore fails partway

- **The stop or the signing-secret install fails:** nothing was restored and `.env` is unchanged. Fix the failure, then either re-run restore or run `concord-selfhost up` to resume the prior state.
- **Redis or Postgres startup, `pg_restore`, refresh-token revocation, or Redis cleanup fails:** The stack stays stopped. Even if `pg_restore --single-transaction` left the database unchanged, authorization invalidation is incomplete. Fix the failure and re-run restore; do not run `concord-selfhost up` first.
- **The MinIO step fails:** the archive is unpacked beside the live objects and swapped in only after it unpacks fully, so a bad stream leaves the old objects in place. The database has already been restored by then. Fix the failure and re-run the same restore before starting the stack.
- **Compose teardown fails:** restore exits without starting the application. Backing services may still be running. Fix the teardown failure and re-run the same restore before starting the stack.

## Updating to a release tag

`concord-selfhost update --to vX.Y.Z --confirm [--json]` works only in a git checkout of Self-Hosted. It runs these steps:

1. It requires a key in `infrastructure/deploy/release-signers`. The shipped file is empty of keys, so the Git-checkout updater remains disabled. Follow the [attested archive procedure](selfhost-archive-update.md) for release updates.
2. It refuses if tracked files have local changes.
3. It fetches only that tag into a private ref (`refs/concord-update/candidate`), so local tags are never replaced. It refuses unless `git verify-tag` passes against `release-signers` (SSH signatures) and the signed tag object names the requested tag and points at a commit. The name check stops an older signed release from being served under a newer tag name.
4. It runs `backup`. If the backup fails, nothing has changed.
5. It checks out the tag (detached), then runs the **tag's own** `concord-selfhost up` and `health`.

Before an update that changes the schema, capture a [coordinated recovery set](#capturing-a-coordinated-recovery-set). If health fails, the command prints the prior checkout and restore commands. For a migration-bearing rollback, recover that prior release in a fresh database with the matched broker copy. The built-in backup made by `update` supplies the application archive only.

Once `concord-selfhost authority init` or `upgrade` has run, `up` also migrates the account-key authority's database. Backups do not include that database, so a rollback leaves the authority's schema where the newer release put it. If the older release's authority then refuses that schema, `up` warns and the rest of the stack still runs; nothing calls the authority until the client integration ships.

### Migration 000209 (channel override catalog)

The control plane applies 000209 when it boots, like every migration. It briefly takes an exclusive lock on the role and override tables (3 s lock timeout), strips permission bits that no channel can use from existing overrides, and records each stripped value in `permission_override_strip_receipts`. It also removes every existing Manage Channels allow (bit 3) from channel and category overrides. Some of those are live today: a channel's Manage Channels allow lets that member change the channel's message expiration, and after the upgrade they lose it until an admin grants it again. Bit-3 denies are kept. The migration's own row-count notice reaches no log (the control plane sets no notice handler, and Postgres does not log NOTICE by default), so count what it changed from the receipts: `SELECT override_table, count(*) FROM permission_override_strip_receipts GROUP BY override_table;`. If the lock times out, the migration rolls back whole and the control plane refuses to boot on a dirty version; the recovery rule is in the migrations rules.

An older binary cannot start against a database at version 209: it has no 000209 migration file, so its boot migration fails and the boot is fatal. Only a process that was already running before the migration keeps working, and a write from it that would store a bit the new constraints refuse fails with a 500. The legacy Administrator (bit 62) override rows stay until the new binary's cleanup runner removes them, 30 seconds after boot and every 10 minutes after that, until a pass finds none.

The new binary refuses every channel type change (`PATCH /channels/:id` with a different `type` answers 400); to change a type, delete the channel and create it again. An old process still accepts a type change, so while an old process and the new one run side by side, keep the overlap short and make no channel type change between voice and text or bulletin. An old process changes the type without translating the channel's own overrides, so a private channel can become visible to members its category excluded. An old process can also still write a value the new constraints admit: a user override rewritten while a role keeps a legacy Administrator allow (as before this release, until the cleanup runner reaches that channel), or a Manage Channel Permissions allow (bit 30), which the new binary honours as per-channel override delegation, so review any bit-30 allow written during the overlap. After cutover, run this query. On the new binary it returns nothing; for each row it does return, re-add the view deny for the channel's current type (View Text Channels on a text or bulletin channel, View Voice Channels on a voice channel):

```sql
SELECT o.channel_id, o.id FROM channel_permission_overrides o JOIN channels c ON c.id = o.channel_id
WHERE (c.type <> 'voice' AND (o.deny & 512) <> 0 AND (o.deny & 1024) = 0)
   OR (c.type = 'voice' AND (o.deny & 1024) <> 0 AND (o.deny & 512) = 0);
```

Until the cleanup runner completes, each of its passes runs the same query and logs one ERROR line with `failure_class` `admin_override_cleanup_view_bit_drift`, a `count` and up to 100 `channel_ids`. That catches a type change an old process committed during the migration or early in the overlap; the new binary makes none. The runner repairs nothing, and it stops after its first pass that finds nothing to clean, which can come while the overlap is still running. So run the query after cutover regardless.

Right after cutover, also review two values an old process could write during the overlap. The Manage Permissions bit (bit 30) is accepted: an old process can write it only for an Administrator (on an override) or the owner (on a role), and both can grant it anyway once it is enforced. List the rows that hold it:

```sql
SELECT 'channel', id FROM channel_permission_overrides WHERE ((allow|deny) & 1073741824) <> 0
UNION ALL SELECT 'category', id FROM category_permission_overrides WHERE ((allow|deny) & 1073741824) <> 0
UNION ALL SELECT 'role', id FROM roles WHERE (permissions & 1073741824) <> 0;
```

A Manage Channel allow (bit 3) that an old process writes after the migration's strip escapes that strip and becomes a live channel-scoped Manage Channel grant once channel-scoped management is enforced. Its writer held server-wide Manage Channels or Administrator. Review the rows newest first:

```sql
SELECT id, channel_id, updated_at FROM channel_permission_overrides WHERE (allow & 8) <> 0 ORDER BY updated_at DESC;
SELECT id, category_id, updated_at FROM category_permission_overrides WHERE (allow & 8) <> 0 ORDER BY updated_at DESC;
```

To roll back to a release before 000209, recover the prior release in a fresh database using the matched pre-update database and broker captures above. Verify the prior schema and that `permission_override_strip_receipts` is absent before resuming service. The self-host image ships no `migrate` binary and publishes no Postgres port, so there is no supported in-place down on a self-host install. Operators who run `cmd/migrate` from the source tree can run the 000209 down; its restore limits are in the migrations rules.

### Migration 000210 (linked voice chat authority)

A voice channel's chat now uses its voice channel's permissions. A member who can see the voice channel can see its chat, and a member who cannot see the voice channel cannot see the chat or read its history. The chat has no permissions of its own: the API refuses to set or delete an override on it, or to turn on category sync for it, with a 400 `linked_voice_chat`.

The control plane applies 000210 when it boots. It takes row locks only (3 s lock timeout), so channels stay usable while it runs. It turns off category sync on every voice channel chat and deletes the chat's own permission overrides, recording both in two receipt tables, `linked_chat_sync_receipts` and `linked_chat_override_receipts`. Overrides that carry the legacy Administrator bit (bit 62) are not deleted by the migration. The new binary's cleanup runner removes them later, together with any chat keys a member should no longer hold. Expect a notice with the number of chats whose sync it turned off, the number of override rows it deleted, and the number of chats under a parent that is not a voice channel of the same server. If the lock times out, the migration rolls back whole and the control plane refuses to boot on a dirty version; the recovery rule is in the migrations rules.

A chat whose linked parent is not a voice channel of the same server is left in place, but nobody can see or use it after the upgrade, the owner included. The notice counts these. List them with:

```sql
SELECT c.id AS chat_id, c.server_id, c.linked_voice_channel_id AS parent_id,
       p.type AS parent_type, p.server_id AS parent_server_id
FROM channels c
LEFT JOIN channels p ON p.id = c.linked_voice_channel_id
WHERE c.linked_voice_channel_id IS NOT NULL
  AND (p.id IS NULL OR p.type IS DISTINCT FROM 'voice' OR p.server_id <> c.server_id);
```

An empty result means no chat is affected.

During a blue-green overlap, an old process still treats a chat as a channel with its own permissions. It can write a chat override, turn on a chat's sync, or hand out a chat key after the migration ran. It also decides a chat's access from the chat's own overrides, which the migration deleted, so for the length of the overlap it lets any member with View Text Channels read a chat that a chat-level deny kept private, and gives them its key. The new binary never reads a chat's own overrides when it decides access. The next boot's cleanup pass removes those rows and purges any such key. The cleanup runner can finish while the overlap is still running, so keep the overlap short, and restart the new control plane once after the last old process has stopped. That restart runs a fresh cleanup pass with no old process left to undo it.

The migration also removes deliberate chat restrictions. A member denied View Text Channels on a voice channel's chat, but allowed to see the voice channel, can read that chat after the upgrade. To keep such a member out, deny View Voice Channels on the voice channel instead. List the denies the upgrade removed with:

```sql
SELECT r.channel_id AS chat_id, c.linked_voice_channel_id AS voice_channel_id,
       r.target_type, r.target_id, r.deny
FROM linked_chat_override_receipts r
JOIN channels c ON c.id = r.channel_id
WHERE r.deny <> 0;
```

The receipt tables hold IDs and permission bitfields only. They stay until the 000210 down drops them. Do not drop them by hand: the cleanup runner and account erasure write to `linked_chat_override_receipts`, so without it the cleanup fails on every pass and every account erasure fails.

To roll back to a release before 000210, recover the prior release in a fresh database using the matched pre-update database and broker captures above. Verify the prior schema and that `linked_chat_override_receipts` is absent before resuming service. There is no supported in-place down on a self-host install. Never run a release before 000210 against a database that has 000210: it reads a chat's own overrides, which the migration deleted, so every chat that a chat-level deny kept private becomes readable, with its key, to members with View Text Channels. Operators who run `cmd/migrate` from the source tree can run the 000210 down. It turns sync back on and restores the deleted override rows from the receipts (the newest receipt when one target has several), then drops the receipt tables. It cannot restore the Administrator bit on rows the cleanup runner removed (they come back without it), rows whose channel or user was deleted since, or chat keys the cleanup runner purged. It does not restore temporary move grants, because their voice sessions have ended.

### Migration 000212 (retained voice sanctions)

A server mute, a server deafen and a running timeout now survive leave and rejoin. Before, a sanctioned member who left the server, or was kicked, or was banned and then unbanned, came back with no mute, deafen or timeout. So a timed-out member could end their own timeout by leaving and joining again. A group admin's hard mute or hard deafen in a group DM had the same gap. After the upgrade, the member gets the same mute, deafen or timeout back on rejoin. A mute or deafen stays until a moderator or group admin clears it. A timeout still ends at its original time.

Only members who leave after the upgrade keep a sanction. A member who left, was kicked or was banned before 000212 rejoins without it, so sanction them again after they return. A kept sanction can be cleared only after the member is back. A group admin can no longer set or clear a hard mute or hard deafen on themselves: the four hard mute and deafen routes answer 400 when the admin names their own ID. So a sanctioned member who becomes admin when the creator leaves stays sanctioned.

The control plane applies 000212 when it boots. It adds two tables, `departed_server_member_sanctions` and `departed_dm_participant_sanctions`, and four row triggers. It changes no existing row. It takes a SHARE ROW EXCLUSIVE lock on `users`, `servers`, `dm_conversations`, `server_members` and `dm_participants`, with a 3 s lock timeout. Writes to those tables wait while it runs, and reads continue. The migration changes only the catalog, so the wait is short. A long transaction on any of those tables makes the lock time out. Then the migration rolls back whole and the control plane refuses to boot on a dirty version. The recovery steps are in `.claude/rules/domains/migrations.md`, section "Departed-member voice sanctions". Apply it in a quiet period.

The triggers act on every writer. If you delete a membership row by hand, first run `SELECT 1 FROM servers WHERE id = '<server id>' FOR UPDATE` in the same transaction. For a group DM, run `SELECT 1 FROM dm_conversations WHERE id = '<conversation id>' FOR NO KEY UPDATE`. A process that still runs the previous release during a blue-green overlap is covered as soon as the migration commits. A kept row holds a user ID, a server or conversation ID, two flags and, for a server, the time a running timeout ends. The hourly cleanup removes that time once the timeout ends, and removes the whole row when it holds nothing else. A kept row holds no departure time. Server delete, group delete and account erasure remove it. A data-only restore, or any write with triggers off, can leave a kept row beside a member who is still in the server or group. The member's own row wins when they next leave. If that row has no sanction then, for example because a moderator or group admin cleared it, the kept row is deleted and the member rejoins unsanctioned.

It is safe to roll back 000212 with its down migration. There is no in-place down on a self-host install, because the self-host image ships no `migrate` binary and publishes no Postgres port. Operators who run `cmd/migrate` from the source tree can run the 000212 down. Otherwise, recover the prior release in a fresh database using the matched pre-update database and broker captures above. Stop the control plane before you run the down. The down takes an ACCESS EXCLUSIVE lock on the same five tables, with a 3 s lock timeout, and that lock conflicts with every read. The down drops the four triggers and both tables. If it fails, it leaves the version below 212 recorded dirty with the schema still at 212: force version 212, never the lower version, then run the down again (see the migrations section named above). The roll-back loses every kept mute, deafen and timeout. A member who left while sanctioned rejoins without that sanction, as before 000212. A member who is still in the server or group keeps the flags and the timeout on the membership row.

The 000212 down returns the schema only to the previous migration. An older release cannot boot on a database at a version for which it has no migration file. To start an older release, run the down of every later migration, newest first, back to that release's last migration (`-steps=N`), and follow each migration's own rollback section: the 000210 section, for example, forbids a release before 000210 on a 000210 schema. Otherwise, recover the prior release in a fresh database.
