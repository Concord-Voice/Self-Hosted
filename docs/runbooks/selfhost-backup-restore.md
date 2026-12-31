# Self-host backup and restore

`concord-selfhost backup` saves one self-hosted instance. `concord-selfhost restore` recovers one instance. Run both commands from the repository root.

For a standalone checkout, run `backup` as the deployment user. For a root-owned Host Agent installation, use the console to create the backup. Run a command-line restore as root.

```bash
sudo ./infrastructure/deploy/concord-selfhost restore ARCHIVE --confirm
```

Restore reads the database owner password from its root-only secret file. The password is not on the command line. The command does not print the password. A non-root restore changes nothing. It prints the required `sudo` command.

> **Root-owned Host Agent installations:** Configure the deployment user before the first restore. Root runs privileged restore steps. It runs `up` and `health` as the configured deployment user. Do not transfer ownership of the wrapper or release files to fix a restore refusal.

> **Backups need a key.** Until you [set up the backup key](#set-up-the-backup-key), `backup` and `update` are refused and `health` warns `backup_key_missing`. Every backup is deleted before it is 30 days old, even if it is the only one.

## Set up the backup key

Backups are encrypted to an RSA-4096 key. The server keeps only the public half. Do this once on every server, after you install a release that has `backup-key` and no longer expect to return to the older release.

1. Create the key as root. Choose an existing directory (not a link) that only its owner can write, and a passphrase of at least 12 characters.

   ```bash
   sudo ./infrastructure/deploy/concord-selfhost backup-key init --export-dir DIR
   ```

2. Move the file that `init` names, `DIR/concord-backup-<key>.pem`, to another machine and delete it from the server. Every key has its own file name, and the restore command names the one that it needs. The file belongs to root: to copy it with your own account, first run `sudo chown "$USER"` on it. Keep a second copy of the file and its passphrase somewhere safe. **Without them, nobody can open a backup.**
3. **`confirm` deletes old backups at once.** It keeps the newest seven in `./backups` and removes any that are 30 days old. First copy an older archive that you still need to another machine, and delete that copy by its own 30-day limit.
4. Confirm the key. The server must be running and must use systemd. The command prints a line to run on the machine that holds the private key, which needs OpenSSL 3. The `openssl` that comes with macOS cannot open the key file: there, first run `brew install openssl@3 && export PATH="$(brew --prefix openssl@3)/bin:$PATH"` in the same terminal. Type the code that it returns: 32 characters, `0-9` and `a-f`. The other machine's prompt can follow the code on the same line; do not copy it.

   ```bash
   sudo ./infrastructure/deploy/concord-selfhost backup-key confirm
   ```

`confirm` takes a first encrypted backup into `./backups`, which also encrypts the older `.tar.gz` archives in that directory with their original dates. It then turns on `concord-backup-expiry.timer`. If the backup fails, the timer is not turned on. Fix the cause and run `confirm` again.

To replace the key, run both commands again. Backups use the old key until the new one is confirmed. Keep the old private key for 30 days, because older archives still need it. Run `confirm` again after you move the installation or change the owner of `infrastructure/deploy`. After a move, first create the old `backups` directory again, empty, with mode `0700` and the same owner. You can remove it after the next hourly pass. If root owns `infrastructure/deploy`, every directory above it must belong to root too, because the timer then runs as root.

## When backups are deleted

- A successful backup keeps the newest seven archives in its directory and deletes older ones, after it has read the new file back. Each `update` attempt takes one too, so copy the backup from before a failed update elsewhere if you retry several times. Archives for a replaced key do not count and stay until their own limit. It prints how many it deleted. To keep a longer history, give each series its own `--out` directory.
- The timer runs every hour, and at boot after a missed run. It deletes an archive that is within two hours of 30 days from its capture, even the last one. A new name, a copy or a new file time does not change that date.
- The timer checks `./backups` and every directory that `--out` has used since this release. Delete older archives in other directories yourself. The timer cannot see copies on other machines or on a disk that is not mounted. Each file shows its own limit: `sed -n 2p ARCHIVE` prints `expires_at`. Delete off-host copies by then.
- The timer changes nothing in a directory that another account owns or can write to. It reports that directory as missing.
- A damaged archive with no usable date moves to `quarantine/` in the same directory and is deleted seven days later. Files that are not Concord backups stay. An archive from a time when the clock was days ahead goes there too, and you can restore it until then.
- To set an earlier limit, create `/etc/concord-backup/cutoffs` as root with mode `0644`. Both settings are optional: `{"max_age_days":14,"captured_before":[{"time":"2027-01-05T00:00:00Z","gone_by":"2027-01-10T00:00:00Z"}]}`. The second one removes every archive captured before `time` by `gone_by`.

Deleting a file does not remove it from disk snapshots or from flash storage. Use an encrypted disk, and let snapshots expire within the same 30 days.

`health` shows these warnings. They never make `health` fail. Run it as root or as the owner of `infrastructure/deploy`: another account cannot read the state and always sees `backup_expiry_failed`. This includes the `health` that a restore runs on a root-owned installation.

| Warning | What to do |
|---|---|
| `backup_key_missing` | [Set up the backup key](#set-up-the-backup-key). |
| `backup_expiry_failed` | No complete pass in the last three hours. Run `systemctl status concord-backup-expiry.service`. If you deleted a directory that still held backups, create it again, empty and with mode `0700`. You can remove it after the next hourly pass. Without that, the warning ends when the last of those backups had to be gone. If the server clock was ahead for a time and is right now, delete `/var/lib/concord-backup/status.json`; until then, backup, restore and the timer refuse to run. |
| `backup_review_needed` | An unencrypted, damaged or missing backup was found. Delete a `backup-open` copy that you no longer need. |
| `backup_coverage_ending` | The newest backup that the current key opens expires within seven days, or there is none. Take a backup. |

The state is in `/var/lib/concord-backup`. `status.json` holds counts and times, and no names or keys.

## What a backup holds

`concord-selfhost backup [--out DIR] [--json]` writes `concord-backup-<UTC time>.tar.gz.sealed` with mode `0600` into `DIR`. Run it as the owner of `infrastructure/deploy`. The default `DIR` is `./backups`. A `DIR` that does not exist is created with mode `0700`. An existing `DIR` must already be owned by the same user with mode `0700`; the command refuses any other directory and never changes its mode. When root runs the backup, every parent of `DIR` must also belong to root and be closed to other accounts. FAT and exFAT disks are not supported. The working copies are encrypted too, with a key that exists only in memory. The archive contains:

| Part | Content |
|---|---|
| `postgres.dump` | `pg_dump --format=custom` of the `concord` database. PostgreSQL must be running. |
| `minio.tar` | The bundled MinIO volume. Present only in bundled storage mode. With BYO S3, back up your bucket using your provider's own tools. |
| `env` | The root `.env`, **including every secret**. Restore compares every value except `JWT_SECRET`, which it replaces. |
| `manifest.json` | Schema, release, storage mode, creation time, and a SHA-256 for each part |

Copy the archive off the host, away from the private key, and never commit it. The command reads each file back, which shows that it is complete. Only a restore shows that the database loads. `/backups/` is git-ignored.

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

Before it creates staging data, runs `pg_dump` or copies storage, backup
removes the staging of a stopped run and checks the destination. It refuses when there are already 24
unexpired backup archives there, when it cannot determine
the source or free-space size, or when free space is less than twice the
database plus bundled-MinIO source size, with an additional 1 GiB reserve.
BYO object storage has no bundled-MinIO source size. Backup never deletes an
archive to make room for the new one. Move or delete an old archive yourself
before you retry.

When the Admin Console starts a backup through the Host Agent, the agent also
persists admission before it creates the job. One admission is allowed per
rolling hour, including when the prior backup later fails or the agent
restarts. A second request receives 429 `backup_rate_limited`.

### Staged #862 recovery boundary

The wrapper checks PostgreSQL before capture, before replacing the database,
after import and before control-plane startup. It checks for admissions even
on releases that predate the journal. Scoped mutations, admitted operations,
retained audience limits or media reclaim records stop the legacy path.
A backup or a start that finds them also writes the permanent quarantine.
An unknown schema or a failed query stops the check. The guarded controller
uses its normal network, database and migration sequence. It checks the
marker before migration and the live tables before starting the control
plane. The standalone binary checks the tables before workers or listeners.
It cannot see a marker outside its filesystem.

Restore writes `.concord-erasure-recovery-quarantine` in the project root
before stopping the stack. It blocks normal startup and backup. If a legacy
restore is interrupted, keep traffic and workers stopped. Correct the failure
and rerun restore with the same archive or with another verified backup of
this release. The wrapper verifies every part, writes the digest of that
archive's manifest into the pending marker, and repeats the database checks and
authorization cleanup. Only the marker of the running restore can be removed
after successful teardown. Scoped history replaces it with
a quarantine that no retry and no other archive can clear. If the wrapper still refuses, preserve
the artifacts and involve the operator. Never remove a marker by hand.
An absent marker cannot prove that an older snapshot is complete.

The staged replay verifier requires an independent journal, a sealed cutoff,
a new writer generation, durable positions and verified consumer results.
The wrapper has no production witness or release adapter. It cannot reopen a
scoped restore. Do not use a successful legacy restore, local transaction
receipt or archive manifest as a substitute for that evidence.

Before a future recovery release may open traffic, the operator must establish
lineage for every local, off-site, repacked and provider copy, including its
capture position, component versions, retained object generations, earliest
deadline and disposal result. A restore stays quarantined when an interior or
final replay segment is missing, a reservation or outcome is unresolved, a
hold has no scoped basis, a generation cannot be witnessed, or a legacy binary
cannot enforce the restored restrictions. Keep inbound traffic, workers and
external effects closed while reconciling. A failed cleanup remains an
obligation with its original deadline. Moving or restoring a copy never renews
that deadline.

## Restore

Run restore in an exclusive maintenance window. Wait for it to finish before running another lifecycle or restore command against this project.

`sudo ./infrastructure/deploy/concord-selfhost restore ARCHIVE --confirm [--json]` replaces the database objects in the backup and, in bundled mode, restores the stored files from the backup. Database objects created after the backup can remain. It prints one command for the machine that holds the private backup key, then asks for the result: the key of this one archive. The private key never returns to the server. In a script, send the archive key on standard input. The Admin Console shows the same command and has a field for the result.

Before it stops anything, it refuses an archive if any of the following conditions apply.

- It is not encrypted. Only the older release that made it can restore it.
- It is at or past its [30-day limit](#when-backups-are-deleted). There is no override.
- The archive key is wrong, or the file was changed or cut.
- It contains anything other than the top-level directory and the four known parts (`manifest.json`, `postgres.dump`, `env`, `minio.tar`) as regular files. The archive is read once, and each part is written by its name, never by a path from the archive.
- A part is missing, a part is not in the manifest, or a checksum does not match.
- Its release differs from this install. The release is the git commit in a git checkout, or the content of `VERSION` in an install without git.
- Its storage mode differs from this install.
- Its `env` differs from the current `.env` outside `JWT_SECRET`, or either copy has anything other than one `JWT_SECRET=` entry. A backup taken before the database-roles update is the one exception; see [Migrations 000229-000230](#migrations-000229-000230-database-roles).
- A permanent recovery quarantine is present. A pending marker from an interrupted restore does not block another verified archive. See the [staged recovery boundary](#staged-862-recovery-boundary).

When every check passes, the command:

1. Writes the pending recovery marker, then stops the stack.
2. Replaces `JWT_SECRET` with a new random value while preserving every other `.env` byte.
3. Starts Redis and Postgres alone.
4. Resets the default grants in the `public` schema and runs `pg_restore --clean --if-exists --single-transaction`, which sets them. It checks for scoped account-erasure state before and after this step and stops if there is any.
5. Revokes every restored active refresh token with a timestamp one hour in the past, so the 30-second grace-recovery path cannot revive it.
6. Deletes old opaque admin sessions, enrollment and login challenges, step-up grants, WebSocket tickets, recovery-code markers, email verification tokens, and SSO continuation tokens from Redis, plus the cached credential epochs, then verifies none remain. Other Redis state is preserved.
7. In bundled mode, unpacks the archived MinIO copy into the volume, then replaces the old objects with it.
8. Removes the selected Compose project's containers and networks while preserving its named volumes, then clears the matching pending marker.
9. Runs `concord-selfhost up`, then `concord-selfhost health`, as the configured deployment user.

### Configure a root-owned Host Agent installation

Use this procedure only when the Host Agent runs a root-owned wrapper. Do this after setup and before the first restore. Do not run another Host Agent write or `concord-selfhost` command during this procedure.

1. Use a local, non-root deployment user. The user must have a usable home directory and Docker access.
2. Confirm that the wrapper and its release files match the installed release. Package upgrades leave `/opt/concord` unchanged.
3. Run this command from the installation root as root:

   ```bash
   sudo ./infrastructure/deploy/concord-selfhost configure-restore-user USER
   ```

4. The command records the installation path, user name, and user ID in `/etc/concord-voice/restore-user`.
5. The command prepares the deployment lock and restart-association state under `/var/lib/concord`.
6. Check that root or the deployment user owns the installation environment file and that its mode is 0600. Restore stages the new file for the deployment user.
7. Run `sudo ./infrastructure/deploy/concord-selfhost restore ARCHIVE --confirm` only after this command succeeds.

The command is an offline adoption step. It refuses an unsafe wrapper, invalid user, unsafe state path, or active deployment state. Before it stops the stack, restore also checks the message broker credentials and that Activity History is disabled. Fix the reported condition and run the command again.

For a package upgrade, install the matching package first. Then apply the matching release scripts to `/opt/concord` with the supported release procedure. Run `configure-restore-user` again before a restore. The package updates the agent and release archive. It does not replace `/opt/concord` or its environment file.

To return to a source checkout, stop the Host Agent and use a checkout owned by the deployment user. Run backup, restore, `up`, and `health` from that checkout. Use a matching release and coordinated recovery set for a release rollback. This configuration command does not make an in-place rollback safe.

The new signing secret invalidates every pre-restore signed access, challenge, and recovery token; restored refresh tokens are revoked and old opaque Redis authorization state is cleared too. Sign in again after a successful restore. This prevents a recovery token consumed after the backup was made from becoming valid when the restored system has no Redis replay marker, and prevents an old refresh token or admin session from regaining access. Both application planes start together with the same new secret.

Expect refresh failures after startup as each client presents a token that restore revoked. Unbound clients emit high-severity refresh-replay security events, and key-bound clients log a "no live successor" warning. Both are the replay defence working as intended.

The server is down for most of a restore. On a small public test server the whole command took about 11 minutes, because it stops and starts every service.

### What a restore rolls back

Restore returns the database objects in the dump to their backed-up contents. Objects created after the backup, such as a schema or table added by a newer release, can remain. For a release change, follow the pair's reviewed recovery procedure and verify the resulting schema before resuming service. Signing-secret rotation and session revocation still apply. Changes to these backed-up records made after the backup are lost, and the old values work again:

- password changes and password resets;
- removed passkeys, security keys, and admin WebAuthn credentials;
- MFA resets and used backup codes;
- removed trusted recovery devices and replaced recovery keys;
- revoked server invites and redeemed redemption codes;
- reversed or completed ownership transfers, whose emailed reversal tokens work again;
- audit holds: a newer hold is lost, and a hold that you released since then returns.

After a successful restore, re-apply each such change that you know of, starting with any made in response to a compromise.

### Restoring onto a new host

1. Install the **same release** with the installer. Keep the original application stack stopped. Prepare destination nginx, certificates, hosting and NAT settings for the archived install identity. Set up the selected release's required security-event log boundary. Leave both application planes stopped on the destination until restore starts them.
2. Verify the [coordinated recovery set](#capturing-a-coordinated-recovery-set). In a private directory, run `INSTALL_ROOT/infrastructure/deploy/concord-selfhost backup-open ARCHIVE`, which asks for the archive key. Extract `env` with `tar -xzf` from the `.tar.gz` file that it writes, and delete that file. Install it as the destination `.env` with mode `0600`. This preserves the database and encryption keys for this install. Restore replaces `JWT_SECRET`.
3. Prepare a fresh PostgreSQL database and the cluster-level roles required by the matching release before loading the dump. Preserve their release-defined attributes, ownership markers and grants. For a fresh bundled v0.3.0 database, the reviewed [role prelude](examples/selfhost-v030-recovery-roles.sql) prepares the restricted admin role from [migration 000077](../../services/control-plane/migrations/000077_admin_auth.up.sql) and database-scoped metrics reader from [migration 000088](../../services/control-plane/migrations/000088_ops_metrics_reader.up.sql). It expects the empty `concord` database and the `concord` cluster owner. Use the role prelude for this preparation and let the backup restore the schema.
4. Load the matching stopped JetStream copy into the empty destination volume selected for the NATS container's `/data` mount before starting NATS. If the database has a provisioned transport receipt and the matching broker copy is missing, keep the application stopped until continuity can be established. The receipt and the durable owner state must be preserved. For BYO S3, restore and verify the matching provider snapshot at the archived endpoint and bucket before running the wrapper.
5. Run `restore`. The tested v0.3.0 recovery uses matching-release backports for [admitting the shipped coturn wrapper](https://github.com/Concord-Voice/Self-Hosted/pull/471), [rotating signed and refresh-session authority](https://github.com/Concord-Voice/Self-Hosted/pull/308) and [removing temporary Compose containers before guarded up](https://github.com/Concord-Voice/Self-Hosted/pull/474). Verify the equivalent behavior on the reviewed recovery copy before application startup.

   If the media-plane start times out, [check Docker state and media readiness](selfhost-quickstart.md#check-media-startup) before you retry. Keep the recovery checkpoint until all checks pass.

6. Verify the recovered schema is clean and matches the expected release. Check the restored database records and object readback, healthy control and media planes, and TURN TLS. Verify that the restored voice transport matches the captured receipt and that an unexpired former access token and its refresh token are rejected. Verify a fresh sign-in separately.
7. If you set up an account-key authority after this backup was made, record its realm before you run `authority init` or `authority upgrade` again. The new authority has other keys, and apps would read the old realm with new keys as an attack. Use the realm that the setup printed: `docker compose … exec -T postgres psql -U concord -d concord -c "INSERT INTO authority_realms (realm_id) VALUES ('REALM') ON CONFLICT DO NOTHING"`. `concord-selfhost up` records it for you only while the finished authority is still in its directory on this host. If you removed that directory, or moved to a new host, run the command yourself.

A restore on an existing host also needs step 7 if you removed the authority's directory, and the broker state that matches the database snapshot. For a migration-bearing downgrade, restore into a fresh database with the matched role and broker setup above. A successful in-place import can leave newer schema objects behind, and a newer dependency can make `pg_restore --clean` fail.

### Returning to a release without encrypted backups

An older release cannot read a `.sealed` file. **Before** you switch back, write the original archive with the release that is still installed:

```bash
./infrastructure/deploy/concord-selfhost backup-open ARCHIVE
```

Run it as the owner of the archive. It asks for the archive key and writes an unencrypted `.tar.gz` beside the archive. The timer still deletes it within 30 days of the capture, unless the command says that the timer does not cover this directory. Delete that file after the restore. The update that installs encrypted backups takes its own backup with the older release, so that one is not encrypted until you run `backup-key confirm`.

### When restore fails partway

- **If stopping the stack or installing the signing secret fails**, the prior data remains in place, and restore clears the marker it wrote. Correct the failure and repeat the restore, or run `concord-selfhost up` to keep the current data. If an earlier restore was already interrupted, its marker stays and normal startup stays blocked.
- **Redis or Postgres startup, `pg_restore`, refresh-token revocation, or Redis cleanup fails:** The applications stay stopped. Redis and Postgres may be running. Even if `pg_restore --single-transaction` left the database unchanged, authorization invalidation is incomplete. Fix the failure and re-run restore with the same archive or another verified backup of this release; do not run `concord-selfhost up` first.
- **The MinIO step fails:** the archive is unpacked beside the live objects and swapped in only after it unpacks fully, so a bad stream leaves the old objects in place. The database has already been restored by then. Fix the failure and re-run the same restore before starting the stack.
- **Compose teardown fails:** restore exits without starting the application. Backing services may still be running. Fix the teardown failure and re-run the same restore before starting the stack.
- **The account-erasure check finds scoped state:** the applications stay stopped and the marker becomes a quarantine that no retry clears. Keep the artifacts and involve the operator.
- **The account-erasure check cannot read the database or does not recognize the schema:** the pending marker stays. Fix the cause and re-run restore. If it still refuses, keep the artifacts and involve the operator.

While a restore is pending, `up` and `backup` stop with `an interrupted restore is pending; run restore again with the same archive or another verified backup of this release`. If one archive cannot be restored, use another one. After a permanent quarantine, `up`, `backup` and every restore stop with `erasure recovery quarantine is present; do not start or restore this deployment without independently sealed recovery evidence`.

## Updating to a release tag

`concord-selfhost update --to vX.Y.Z --confirm [--json]` works only in a git checkout of Self-Hosted. It runs these steps:

1. It requires a key in `infrastructure/deploy/release-signers`. The shipped file is empty of keys, so the Git-checkout updater remains disabled. Follow the [attested archive procedure](selfhost-archive-update.md) for release updates.
2. It refuses if tracked files have local changes.
3. It fetches only that tag into a private ref (`refs/concord-update/candidate`), so local tags are never replaced. It refuses unless `git verify-tag` passes against `release-signers` (SSH signatures) and the signed tag object names the requested tag and points at a commit. The name check stops an older signed release from being served under a newer tag name.
4. It runs `backup`, which needs the [backup key](#set-up-the-backup-key). If the backup fails, nothing has changed.
5. It checks out the tag (detached), then runs the **tag's own** `concord-selfhost up` and `health`.

Before an update that changes the schema, capture a [coordinated recovery set](#capturing-a-coordinated-recovery-set). If health fails, the command prints the prior checkout and restore commands. For a migration-bearing rollback, recover that prior release in a fresh database with the matched broker copy. The built-in backup made by `update` supplies the application archive only.

Once `concord-selfhost authority init` or `upgrade` has run, `up` also migrates the account-key authority's database. Backups do not include that database, so a rollback leaves the authority's schema where the newer release put it. If the older release's authority then refuses that schema, `up` warns and the rest of the stack still runs. The installer does not turn on the control plane's client for the authority, so nothing calls it.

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

To roll back to a release before 000209, recover the prior release in a fresh database using the matched pre-update database and broker captures above. Verify the prior schema and that `permission_override_strip_receipts` is absent before resuming service. The self-host image ships no `migrate` binary, and the self-host Compose overlay removes the Postgres port. So there is no supported in-place down on a self-host install. Operators who run `cmd/migrate` from the source tree cannot reach a release before 000209 in place either. No release ends at 000208. The 000208 and 000206 downs refuse if a message exists, or if one was stored or deleted after 000206 ran. The 000206 down also refuses once the message ID reservation backfill has run. Recover that release in a fresh database as above.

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

### Migration 000211 (voice any-rank permissions)

The control plane applies 000211 when it boots, like every migration. This upgrade stops the service briefly; the deploy script does not run old and new binaries together. Never apply this migration by hand while the old control plane is serving.

What it does to your data:

- On a first upgrade, every role that holds Move Members gets "Move any rank". So Move keeps its reach.
- On a first upgrade, channel and category overrides do not change, and none is given "Move any rank". So Move that an override grants reaches only members of equal or lower rank. To widen it, an Owner or Administrator turns on "Move any rank" on that override. For a channel that follows its category, turn it on in the category override.
- On a first upgrade, "Mute any rank" and "Deafen any rank" start off everywhere. The migration gives these two flags to no role or override. But this release widens some voice actions. Its release notes list each change.
- After an in-place rollback, the next upgrade puts the saved flags back instead, as the rollback notes below say.
- Any value stored in those bits before the upgrade is cleared first. Nothing read those bits before this release.
- It adds a column named `inactive_any_rank` to the role, channel override and category override tables.
- It widens the four override catalog CHECK constraints to admit the new bits. It adds CHECK constraints: a live "any rank" bit needs its base permission, and no deny holds one. Other new CHECK constraints cover the new column.
- It takes a short exclusive lock on the role and override tables (3 s lock timeout). The tables are small, so the lock is brief.

If the lock times out, the migration rolls back whole, so nothing is lost. Flags that an earlier rollback saved stay in `any_rank_rollback_state`. The control plane then refuses to boot on a dirty version. Find what held the lock while Postgres still runs, as the note after the source-tree list below says. On a self-host install, run its query with `docker compose … exec postgres psql -U concord -d concord`. Do this before `concord-selfhost stop`, which ends every session. A self-host install has no supported way to clear the dirty version in place (see below). On a self-host install, recover the prior release from its pre-update captures, as for a rollback.

Operators who run `cmd/migrate` from a source tree clear the dirty version in place:

1. Find and end what held the lock, as the note after this list says.
2. In `services/control-plane` of the checkout of this release, run `go run ./cmd/server migrations status` with `DATABASE_URL` set. If it prints `migrations status: unavailable`, it could not read the database. Fix `DATABASE_URL`, then do this step again. Otherwise, it must print `dirty 211`. If it prints `pending <p> 211` or `current 211`, the force in step 5 already ran. Step 4 says how to find `<p>`. Skip steps 3 to 5. If it prints `dirty` with another version, a different migration failed. Use the recovery notes of that migration.
3. Confirm that `roles` has no `inactive_any_rank` column. This shows that nothing of 000211 committed. If the column is there, the upgrade committed: force 211 in step 5, not `<p>`.
4. Find `<p>`, the migration just before 000211. It is the highest number below 211 among the `.up.sql` files in `services/control-plane/migrations`. In this release it is 210.
5. In `services/control-plane`, move any `.env` file aside and set the full environment. Steps 5 and 6 of the source-tree rollback below say how. Then run `go build ./cmd/migrate` and `./migrate -command=force -force-version=<p>`. If `./migrate` prints an error and ends, put back any `.env` file you moved. Fix the cause, then go back to step 2. If `./migrate` does not end and prints no result or error, another session can block it. Find that session as the note after this list says. If `./migrate` ends while you look, end no session. Put back any `.env` file you moved, then go back to step 2. Otherwise, stop the command and put back any `.env` file you moved. End the blocking session as the note says. When it has ended, go back to step 2.
6. Put the `.env` file back if you moved it. Then boot the control plane again.

To find what blocks `./migrate`, leave it running. From another terminal, run this query against the same database. It lists each session that blocks another session. That can be another migration run, a control plane that boots, a backup or an open transaction.

```sql
SELECT a.pid, a.application_name, a.client_addr, a.client_port, a.state, a.xact_start,
       left(a.query, 60) AS query
  FROM pg_stat_activity a
 WHERE a.pid IN (SELECT unnest(pg_blocking_pids(w.pid)) FROM pg_stat_activity w);
```

Run the query as a superuser of the database. Another user sees no query or client for the session of another role, and cannot end it. If the query lists no session, `./migrate` can still be trying to connect. Check the `DATABASE_URL` that you gave it.

The `application_name` and `query` columns show what each session runs. A backup shows `pg_dump`. An empty `client_addr` with a `client_port` of -1 is a client on the database host itself. Through a published Docker port, these two columns can show the Docker proxy, not the client.

A lock timeout ends the migration, so the query above then lists nothing. To find what held the role and override tables, run this query instead:

```sql
SELECT DISTINCT a.pid, a.application_name, a.state, a.xact_start, left(a.query, 60) AS query
  FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
 WHERE l.granted
   AND l.relation IN ('roles'::regclass, 'channel_permission_overrides'::regclass,
                      'category_permission_overrides'::regclass);
```

A `pid` is a process of the database server. Never stop it with `kill` from a shell. Wait for a migration run or a backup to end. For any other session, stop its client. If you cannot find or stop that client, run `SELECT pg_terminate_backend(<pid>);`.

The self-host image ships no `migrate` binary. The self-host Compose overlay removes the Postgres port that the base Compose file publishes. The control plane's `DATABASE_URL` names the host `postgres`, which resolves only on the Compose network. So there is no supported in-place down on a self-host install. To roll back past this release there, do these steps:

1. On the host of this release, run `concord-selfhost stop`. Keep that host and its volumes as they are until the recovery passes its checks.
2. Recover the prior release in a fresh database. Follow [Restoring onto a new host](#restoring-onto-a-new-host) with the matched pre-update captures from the [coordinated recovery set](#capturing-a-coordinated-recovery-set). The restore starts the stack itself. Keep ingress closed until step 5 says to open it.
3. Confirm that `roles` has no `inactive_any_rank` column.
4. If the latest migration of the prior release is below 000209, also confirm that `permission_override_strip_receipts` is absent. The 000209 notes ask for this check.
5. After steps 3 and 4 pass, review [What a restore rolls back](#what-a-restore-rolls-back). Re-apply each change that you can make, starting with any change made in response to a compromise. Then open ingress, and tell users that the instance is back. Ask each user to repeat any password or credential change made after the captures.

This loses every change made after those captures, including every "any rank" setting. The next upgrade finds no saved flags. So it again gives "Move any rank" to every role that has Move Members. Clear it again on any role that should not have it.

Operators who run `cmd/migrate` from a source tree can roll back in place. The command must reach the Postgres server, and `DATABASE_URL` must point to it. These steps roll back only to a release whose latest migration is 000209 or higher. After the first account with the new sign-in, they cannot reach a release below 000289: see [Migration 000289](#migration-000289-sign-in-without-the-password). The published v0.4.0 is the first such release. Run `git fetch --tags --force`, because the `v0.4.0` tag was moved. Then check out the older release again. A fetch does not change a checkout that already exists. Its highest `.up.sql` in `services/control-plane/migrations` must be 209 or higher.

The 000206 and 000208 downs refuse if a message exists, or if one was stored or deleted after 000206 ran. The 000206 down also refuses once the message ID reservation backfill has run. To reach a release older than 000209, recover it in a fresh database as above. This rollback is stop-start too:

1. Get the control-plane image of the older release. Steps 3, 7 and 8 run it.
2. Stop the control plane.
3. In the older image, run `./main migrations status` with `DATABASE_URL` set. If it prints `migrations status: unavailable`, it could not read the database. In a container, `localhost` names the container itself. Fix `DATABASE_URL`, then do this step again. Otherwise, it prints `ahead <current> <latest>`. `<latest>` is the latest migration of that image. If `<latest>` is below 209, compare it with the highest `.up.sql` in the older checkout. If that is 209 or higher, the image is stale. Build the image again from that checkout, then do this step again. Otherwise, put back any `.env` file you moved. Then stop, and recover that release in a fresh database, as above. If it prints `current <latest>`, the rollback is done: go to step 7. If it prints `dirty <v>` before a down of these steps ran, the upgrade failed at migration `<v>`. For `dirty 211`, do steps 1 to 5 of the list above that clears a dirty version. For another `<v>`, use the recovery notes of that migration. Then do this step again. If it prints `dirty <v>` after a down ran, follow the paragraph after step 8.
4. In `services/control-plane` of the checkout of this release, look in `migrations` for the `.up.sql` numbered `<current>`. If it is missing, use a checkout of a release that holds it. Then count `k`. It is the number of `.up.sql` files in `migrations` numbered above `<latest>` and at most `<current>`. Never run step 6 with a `k` of 0: `cmd/migrate` runs one down for it. A migration that `k` counts can have its own rollback notes. Look in the copy of this runbook in the checkout that you count from. Find the "Migration" section of that migration under "Updating to a release tag". Also do what those notes say. For 000211, the notes are these steps.
5. Look for a `.env` file in the same directory. If there is one, move it aside until step 7. `cmd/migrate` fills each variable that you did not set from it, `DATABASE_URL` included.
6. In the same directory, run `go build ./cmd/migrate`. Then run `./migrate -command=down -steps=<k>`. Give it the full environment of the control plane. `cmd/migrate` loads and checks the full control-plane configuration. With `ENVIRONMENT` unset or `production`, `DATABASE_URL` alone is not enough. If `./migrate` prints an error and ends, follow the paragraph after step 8. If `./migrate` does not end and prints no result or error, another session can block it. Find that session with the query after the list that clears a dirty version. If `./migrate` ends while you look, end no session. Start again at step 3. Otherwise, stop the command. End the blocking session as the last paragraph of that note says. When it has ended, start again at step 3.
7. In the older image, run `./main migrations status` again. If it prints `current <latest>`, put the `.env` file back if you moved it. If it prints anything else, follow the paragraph after step 8.
8. Start the older image.

If a down fails, for example on its 3 s lock timeout, check the status in the older image. If it prints `migrations status: unavailable`, fix `DATABASE_URL` and check again. For a lock timeout, find what held the tables. Use the table query in the note after the list that clears a dirty version. If the status prints `current <latest>`, the down completed. Go to step 7. If it prints `ahead`, the down did not start, or it stopped between two migrations. Fix the cause. Then start again at step 3. If it prints `dirty <v>`, `<v>` is the version below the migration whose down failed. That migration is the lowest `.up.sql` above `<v>` in `migrations`. Use the 000211 checks below only when it is 000211. Usually nothing of that down is kept, and the schema still holds that migration. Then force its own number, not `<v>`. Run `./migrate -command=force -force-version=<n>` with the environment of step 6. `<n>` is that number, or for 000211 the number that the checks below give. If it ends with an error, fix the cause and run it again. If it does not end and prints no result or error, handle the blocking session as in step 6. For 000211, look at `roles` first:

- If `roles` still has `inactive_any_rank`, force 211.
- If the column is gone and `any_rank_rollback_state` exists, the down committed, but its version write failed. Force `<v>`.

Fix the cause. Then start again at step 3, because an earlier down of the same run can have completed. If step 3 prints `current <latest>`, go to step 7.

The down saves every flag in a table named `any_rank_rollback_state` and leaves the table in place. The next upgrade puts each flag back on the role or override that it came from. Run that upgrade against the same database with the control plane's own settings. An upgrade that does not find the table gives "Move any rank" to every role that has Move Members. These steps lose no flag, with these exceptions:

- A role or override created again while the database is rolled back has a new id. Its flags do not come back.
- A role created while the database is rolled back, or given Move Members while it is rolled back, gets "Move any rank". Clear it where it is not wanted.
- A channel that follows its category takes its flags from the category override. If that category override was created again, neither gets flags back.
- On a channel that follows its category, an override can still hold the legacy Administrator permission. That override keeps fewer flags than its category. It gets the "any rank" settings of the category after two events. First, the Administrator override cleanup removes that permission. Then a change to the overrides of the category copies them to the channel again.

### Migration 000213 (retained voice sanctions)

A server mute, a server deafen and a running timeout now survive leave and rejoin. Before, a sanctioned member who left the server, or was kicked, or was banned and then unbanned, came back with no mute, deafen or timeout. So a timed-out member could end their own timeout by leaving and joining again. A group admin's hard mute or hard deafen in a group DM had the same gap. After the upgrade, the member gets the same mute, deafen or timeout back on rejoin. A mute or deafen stays until a moderator or group admin clears it. A timeout still ends at its original time.

Only members who leave after the upgrade keep a sanction. A member who left, was kicked or was banned before 000213 rejoins without it, so sanction them again after they return. A kept sanction can be cleared only after the member is back. A group admin can no longer set or clear a hard mute or hard deafen on themselves: the four hard mute and deafen routes answer 400 when the admin names their own ID. So a sanctioned member who becomes admin when the creator leaves stays sanctioned.

The control plane applies 000213 when it boots. It adds two tables, `departed_server_member_sanctions` and `departed_dm_participant_sanctions`, and four row triggers. It changes no existing row. It takes a SHARE ROW EXCLUSIVE lock on `users`, `servers`, `dm_conversations`, `server_members` and `dm_participants`, with a 3 s lock timeout. Writes to those tables wait while it runs, and reads continue. The migration changes only the catalog, so the wait is short. A long transaction on any of those tables makes the lock time out. Then the migration rolls back whole and the control plane refuses to boot on a dirty version. The recovery steps are in `.claude/rules/domains/migrations.md`, section "Departed-member voice sanctions". Apply it in a quiet period.

The triggers act on every writer. If you delete a membership row by hand, first run `SELECT 1 FROM servers WHERE id = '<server id>' FOR UPDATE` in the same transaction. For a group DM, run `SELECT 1 FROM dm_conversations WHERE id = '<conversation id>' FOR NO KEY UPDATE`. A process that still runs the previous release during a blue-green overlap is covered as soon as the migration commits. A kept row holds a user ID, a server or conversation ID, two flags and, for a server, the time a running timeout ends. The hourly cleanup removes that time once the timeout ends, and removes the whole row when it holds nothing else. A kept row holds no departure time. Server delete, group delete and account erasure remove it. A data-only restore, or any write with triggers off, can leave a kept row beside a member who is still in the server or group. The member's own row wins when they next leave. If that row has no sanction then, for example because a moderator or group admin cleared it, the kept row is deleted and the member rejoins unsanctioned.

Rolling back 000213 with its down migration is supported, but the rollback discards every kept mute, deafen and timeout. There is no in-place down on a self-host install, because the self-host image ships no `migrate` binary and publishes no Postgres port. Operators who run `cmd/migrate` from the source tree can run the 000213 down. Otherwise, recover the prior release in a fresh database using the matched pre-update database and broker captures above. Stop the control plane before you run the down. The down takes an ACCESS EXCLUSIVE lock on the same five tables, with a 3 s lock timeout, and that lock conflicts with every read. The down drops the four triggers and both tables. If it fails, it leaves the version below 213 recorded dirty with the schema still at 213: force version 213, never the lower version, then run the down again (see the migrations section named above). The roll-back loses every kept mute, deafen and timeout. A member who left while sanctioned rejoins without that sanction, as before 000213. A member who is still in the server or group keeps the flags and the timeout on the membership row.

The 000213 down returns the schema only to the previous migration. An older release cannot boot on a database at a version for which it has no migration file. To start an older release, run the down of every later migration, newest first, back to that release's last migration (`-steps=N`), and follow each migration's own rollback section: the 000210 section, for example, forbids a release before 000210 on a 000210 schema. Otherwise, recover the prior release in a fresh database.

### Migrations 000229-000230 (database roles)

The control plane no longer connects as the database owner. Migration 000229 creates a runtime login role, `concord_app_7a039460d488c46aab1a70265bf960d0`, that can read and write application data but cannot change the schema. Migration 000230 removes temporary tables, `TRUNCATE`, triggers and sequence updates from its reach. The owner `concord` applies migrations; the runtime serves requests.

The update needs one root step. After you install the new release, `up` refuses and prints `sudo ./infrastructure/deploy/selfhost-db-roles.sh init-secrets`. Run it once, then run `up` again. It does the following:

1. Copies `.env` byte for byte to `.env.pre-db-roles` (mode 0600). It never overwrites that copy.
2. Creates `/etc/concord-db/secrets` (mode 0700, owned by root) with `owner-password` (mode 0400, uid 70, read by Postgres) and `owner-pgpass` (mode 0400, uid 10006, read by the one-shot migration container).
3. Writes the fixed value `owner-password-in-secret-file` in place of `POSTGRES_PASSWORD` in `.env`, and adds one new random `POSTGRES_APP_PASSWORD`.

The owner password does not change. `up` then applies 000229 and 000230 as the owner and sets the runtime role's password. A second `up` prints `login unchanged` and applies nothing.

Check the result:

```bash
docker compose … exec postgres psql -U concord -d concord -c '\du concord_app_*'
```

The runtime role has no `Superuser`, `Create role`, `Create DB`, `Replication` or `Bypass RLS` attribute. A `CREATE TABLE` as that role fails with `42501`.

On the updated release, restore runs as root: `sudo ./infrastructure/deploy/concord-selfhost restore ARCHIVE --confirm`. Restore reads `owner-password` itself. A restore that does not run as root changes nothing and prints that line.

Restore accepts only a backup taken by the same release. To restore a backup taken before the update, roll back first.

#### Before the update: keep a rollback point

A rollback needs two things taken together on the previous release: a backup and a copy of the NATS volume. The backup does not include NATS, and the previous release's media plane does not start on NATS state that the new release wrote. Create `$HOME/rollback` with mode 0700 first. The commands here and in [Roll back](#roll-back) use `self-hosted_nats-data`, the volume name when the install directory is `self-hosted`. Check yours with `docker volume ls` and change the commands if it differs. With a wrong name, Docker makes a new empty volume and does not touch your NATS data. As the deploy user, in the install directory:

```bash
./infrastructure/deploy/concord-selfhost stop
docker run --rm --entrypoint sh -v self-hosted_nats-data:/data:ro -v "$HOME/rollback":/out \
  concordvoice-postgres:16-alpine -c 'tar -C /data -cpf /out/nats-data.tar . && chmod 600 /out/nats-data.tar'
docker start concordvoice-postgres
./infrastructure/deploy/concord-selfhost backup
```

PostgreSQL is still running after these commands. Run `stop` once more, which takes a few seconds, and then `down` before you switch to the new release. `down` keeps the volumes; never add `-v`. This order worked for v0.6.0 to v0.7.2 on a public test server.

#### Roll back

These steps are only for going back to a release from before the database roles. v0.6.0 already has the roles: to go back from v0.7.2 to v0.6.0, recover v0.6.0 in a fresh database instead ([Restoring onto a new host](#restoring-onto-a-new-host)).

The rollback discards everything users did on the new release. As the deploy user, in the install directory, on the new release:

1. `./infrastructure/deploy/concord-selfhost down`
2. `./infrastructure/deploy/concord-selfhost db-roles-rollback --confirm`. This empties the database, drops the three runtime roles, restores PostgreSQL's default grants and copies `.env.pre-db-roles` back to `.env`. It changes nothing if its SQL fails. It keeps `/etc/concord-db/secrets`.
3. Check out or install the previous release.
4. Put the NATS copy back:

   ```bash
   docker run --rm --entrypoint sh -v self-hosted_nats-data:/data -v "$HOME/rollback":/in:ro \
     concordvoice-postgres:16-alpine -c 'find /data -mindepth 1 -delete && tar -C /data -xpf /in/nats-data.tar'
   ```

5. Restore the backup taken before the update with the previous release: `./infrastructure/deploy/concord-selfhost restore ARCHIVE --confirm`, then `health`.

To update again later, run the update as before. `init-secrets` reuses the existing `.env.pre-db-roles` and secret files.

Delete `.env.pre-db-roles` and the NATS copy once you no longer need to roll back. Keep `/etc/concord-db/secrets` for as long as the install runs.

### Migration 000289 (sign-in without the password)

From 000289 on, the server creates accounts whose sign-in never sends the password. An older server cannot sign those accounts in, so it refuses to start on this schema. The migration changes no data, and the control plane applies it when it boots. Stop every older control plane first, and do not apply it by hand while one still runs.

The down refuses while an account or an unfinished sign-up uses the new sign-in, with `cannot roll back while an account or a pending sign-up has a split credential`. It changes nothing then, but leaves the version below 289 recorded dirty. Force 289, never the lower version, which would let an older server start. Then:

- If an account uses the new sign-in, no in-place rollback to a release below 000289 exists. Start this release again. Or recover the prior release in a fresh database from the captures made before the update, as in the 000211 notes. That loses every account and every change made after the captures, the moves to the new sign-in included.
- If only unfinished sign-ups block it, delete the expired ones with `DELETE FROM pending_registrations WHERE expires_at < NOW();`, and run the down again. A sign-up is valid for a short time, so with the control plane stopped the others expire soon.

A self-host install has no `migrate` binary, so it cannot run the down or the force steps. It starts this release again, or recovers the prior release in a fresh database.
