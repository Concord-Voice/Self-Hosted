# Self-host backup and restore

`concord-selfhost backup` and `concord-selfhost restore` save and recover one self-hosted instance. Run both from the repository root, as the user who runs `concord-selfhost up`.

## What a backup holds

`concord-selfhost backup [--out DIR] [--json]` writes `concord-backup-<UTC time>.tar.gz` with mode `0600` into `DIR`. The default `DIR` is `./backups`. A `DIR` that does not exist is created with mode `0700`. An existing `DIR` must already be owned by the same user with mode `0700`; the command refuses any other directory and never changes its mode. The archive contains:

| Part | Content |
|---|---|
| `postgres.dump` | `pg_dump --format=custom` of the `concord` database, taken while the stack runs |
| `minio.tar` | The bundled MinIO volume. Present only in bundled storage mode. With BYO S3, back up your bucket using your provider's own tools. |
| `env` | The root `.env`, **including every secret**. Restore compares every value except `JWT_SECRET`, which it replaces. |
| `manifest.json` | Schema, release, storage mode, creation time, and a SHA-256 for each part |

Treat the archive like the `.env` it contains: copy it off the host to encrypted storage, and never commit it. `/backups/` is git-ignored.

MinIO data is copied while MinIO runs. The copy is crash-consistent, but the stack is not paused. Stop the stack first if you need a frozen copy.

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

1. Install the **same release** with the installer.
2. Extract `env` from the archive with `tar -xzf ARCHIVE ./env`.
3. Replace `.env` with it, and set its mode to `0600`. Restore retains its database and encryption keys but replaces its `JWT_SECRET`.
4. Run `restore`.

The `.env` check exists because the database and its keys must come from the same install. Copying the archived `env` into place is therefore a deliberate step. Older archives remain pinned to their original release identity; upgrading the checkout makes restore refuse them. Before a new-host or Redis-loss restore of an older archive, use a reviewed backport of this restore helper on the matching-release checkout, or arrange equivalent signing-key rotation before either application plane starts.

### When restore fails partway

- **The stop or the signing-secret install fails:** nothing was restored and `.env` is unchanged. Fix the failure, then either re-run restore or run `concord-selfhost up` to resume the prior state.
- **Redis or Postgres startup, `pg_restore`, refresh-token revocation, or Redis cleanup fails:** The stack stays stopped. Even if `pg_restore --single-transaction` left the database unchanged, authorization invalidation is incomplete. Fix the failure and re-run restore; do not run `concord-selfhost up` first.
- **The MinIO step fails:** the archive is unpacked beside the live objects and swapped in only after it unpacks fully, so a bad stream leaves the old objects in place. The database has already been restored by then. Fix the failure and re-run the same restore before starting the stack.
- **Compose teardown fails:** restore exits without starting the application. Backing services may still be running. Fix the teardown failure and re-run the same restore before starting the stack.

## Updating to a release tag

`concord-selfhost update --to vX.Y.Z --confirm [--json]` works only in a git checkout of Self-Hosted. It runs these steps:

1. It refuses if `infrastructure/deploy/release-signers` names no key, which is true **today**. The release key is added when the release-signing work starts signing tags. Until then, every tag is refused.
2. It refuses if tracked files have local changes.
3. It fetches only that tag into a private ref (`refs/concord-update/candidate`), so local tags are never replaced. It refuses unless `git verify-tag` passes against `release-signers` (SSH signatures) and the signed tag object names the requested tag and points at a commit. The name check stops an older signed release from being served under a newer tag name.
4. It runs `backup`. If the backup fails, nothing has changed.
5. It checks out the tag (detached), then runs the **tag's own** `concord-selfhost up` and `health`.

If health fails, the command prints the two commands to roll back: check out the previous commit, then restore the backup it just took. A backup can only be restored onto the release that wrote it, so check out the previous commit first.

Once `concord-selfhost authority init` or `upgrade` has run, `up` also migrates the account-key authority's database. Backups do not include that database, so a rollback leaves the authority's schema where the newer release put it. If the older release's authority then refuses that schema, `up` warns and the rest of the stack still runs; nothing calls the authority until the client integration ships.

### Migration 000209 (channel override catalog)

The control plane applies 000209 when it boots, like every migration. It briefly takes an exclusive lock on the role and override tables (3 s lock timeout), strips permission bits that no channel can use from existing overrides, and records each stripped value in `permission_override_strip_receipts`. It also removes every existing Manage Channels allow (bit 3) from channel and category overrides. Some of those are live today: a channel's Manage Channels allow lets that member change the channel's message expiration, and after the upgrade they lose it until an admin grants it again. Bit-3 denies are kept. Expect a notice with the number of rows it changed per table. If the lock times out, the migration rolls back whole and the control plane refuses to boot on a dirty version; the recovery rule is in the migrations rules.

An older binary cannot start against a database at version 209: it has no 000209 migration file, so its boot migration fails and the boot is fatal. Only a process that was already running before the migration keeps working, and a write from it that would store a bit the new constraints refuse fails with a 500. The legacy Administrator (bit 62) override rows stay until the new binary's cleanup runner removes them, 30 seconds after boot and every 10 minutes after that, until a pass finds none.

The new binary refuses every channel type change (`PATCH /channels/:id` with a different `type` answers 400); to change a type, delete the channel and create it again. An old process still accepts a type change, so while an old process and the new one run side by side, keep the overlap short and make no channel type change between voice and text or bulletin. An old process changes the type without translating the channel's own overrides, so a private channel can become visible to members its category excluded. An old process can also still write a value the new constraints admit: a user override rewritten while a role keeps a legacy Administrator allow (as before this release, until the cleanup runner reaches that channel), or the Manage Permissions bit (bit 30), which this release does not enforce. After cutover, run this query. On the new binary it returns nothing; for each row it does return, re-add the view deny for the channel's current type (View Text Channels on a text or bulletin channel, View Voice Channels on a voice channel):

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

To roll back to a release before 000209, use the rollback above: check out the previous commit, then restore the backup that `update` took. The restore returns the database to its pre-000209 state, which also removes the receipts. The self-host image ships no `migrate` binary and publishes no Postgres port, so there is no supported in-place down on a self-host install. Operators who run `cmd/migrate` from the source tree can run the 000209 down; its restore limits are in the migrations rules.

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

During a blue-green overlap, an old process still treats a chat as a channel with its own permissions. It can write a chat override, turn on a chat's sync, or hand out a chat key after the migration ran. The new binary never reads a chat's own overrides when it decides access. The next boot's cleanup pass removes those rows and purges any such key. The cleanup runner can finish while the overlap is still running, so keep the overlap short, and restart the new control plane once after the last old process has stopped. That restart runs a fresh cleanup pass with no old process left to undo it.

The migration also removes deliberate chat restrictions. A member denied View Text Channels on a voice channel's chat, but allowed to see the voice channel, can read that chat after the upgrade. To keep such a member out, deny View Voice Channels on the voice channel instead. List the denies the upgrade removed with:

```sql
SELECT r.channel_id AS chat_id, c.linked_voice_channel_id AS voice_channel_id,
       r.target_type, r.target_id, r.deny
FROM linked_chat_override_receipts r
JOIN channels c ON c.id = r.channel_id
WHERE r.deny <> 0;
```

The receipt tables hold IDs and permission bitfields only. They stay until the 000210 down drops them. Once you no longer need that rollback, you may drop both tables.

To roll back to a release before 000210, use the rollback above: check out the previous commit, then restore the backup that `update` took. There is no supported in-place down on a self-host install. Operators who run `cmd/migrate` from the source tree can run the 000210 down. It turns sync back on and restores the deleted override rows from the receipts, then drops the receipt tables. It cannot restore the Administrator bit on rows the cleanup runner removed (they come back without it), rows whose channel or user was deleted since, or chat keys the cleanup runner purged. It does not restore temporary move grants, because their voice sessions have ended.
