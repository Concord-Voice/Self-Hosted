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

`concord-selfhost restore ARCHIVE --confirm [--json]` **replaces the database** and, in bundled mode, **all stored files**. Before it stops anything, it refuses an archive when any of these is true:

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
8. Runs `concord-selfhost up`, then `concord-selfhost health`.

The new signing secret invalidates every pre-restore signed access, challenge, and recovery token; restored refresh tokens are revoked and old opaque Redis authorization state is cleared too. Sign in again after a successful restore. This prevents a recovery token consumed after the backup was made from becoming valid when the restored system has no Redis replay marker, and prevents an old refresh token or admin session from regaining access. Both application planes start together with the same new secret.

Expect refresh failures after startup as each client presents a token that restore revoked. Unbound clients emit high-severity refresh-replay security events, and key-bound clients log a "no live successor" warning. Both are the replay defence working as intended.

### What a restore rolls back

The database returns to the moment of the backup. Rotating the signing secret and revoking sessions do not undo that. Any of these made after the backup are lost, and the old values work again:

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

The control plane applies 000209 when it boots, like every migration. It briefly takes an exclusive lock on the role and override tables (3 s lock timeout), strips permission bits that no channel can use from existing overrides, and records each stripped value in `permission_override_strip_receipts`. Expect a notice naming the rows it changed. If the lock times out, the migration rolls back whole and the control plane refuses to boot on a dirty version; see the recovery rule in the migrations rules (force version 208, then boot again).

An older binary running against the migrated database is safe to read from. A write that would store a bit the new constraints refuse fails with a 500 instead of storing it. The legacy Administrator (bit 62) override rows stay until the new binary's cleanup runner removes them, 30 seconds after boot and every 10 minutes after that, until a pass finds none.

To roll back to a release before 000209, run the 000209 down from the new tag **before** you start the old image: `migrate -command=down -steps=1` from the new release's `cmd/migrate`, against the database. The command is also the way to reach a dirty database. Restoring the backup that `update` took is the other way back, and it also removes the receipts. The down puts back what the up stripped, with limits:

- Bit 30 and bit 62 are never restored, and a category never gets bit 62 back. Bit-62 rows the cleanup runner removed after the up are not in any receipt; only the `channel_override_administrator_revoked` audit rows record them.
- A voice-only allow the up stripped from a text channel is not restored (it was inert there). A stripped deny is restored on every channel type.
- A row deleted since the up has nothing to restore. If a later release has dropped the receipt table, the down restores nothing.
