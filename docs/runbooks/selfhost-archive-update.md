# Self-host archive update and recovery

This procedure defines the update rehearsal for a specific pair of Self-Hosted
archives. Use it on a disposable host until the target's verified release guide
names the prior version, target version, storage profile, ingress configuration
and migration path that passed. The [v0.4.0 acceptance receipt](https://github.com/Concord-Voice/Self-Hosted/issues/74#issuecomment-7362976816)
covers a fresh install under its documented local and temporary-tunnel scope.
The [v0.6.0 acceptance](selfhost-release.md#v060-acceptance) covers the update from v0.5.0
and the rollback to v0.5.0 with its backup.
The [v0.7.2 acceptance](selfhost-release.md#v072-acceptance) covers the update from v0.6.0.
It does not cover going back to v0.6.0.
The [v1.0.1 acceptance](selfhost-release.md#v101-acceptance) covers the update from v0.7.2.
It does not cover going back to v0.7.2.
The migration-bearing v0.3.0 upgrade and its paired backup and restore remain unverified.

`concord-selfhost update --to TAG` is the separate
[Git-checkout update command](selfhost-backup-restore.md#updating-to-a-release-tag).
It works only from a trusted Git checkout with configured release keys. The
Host Agent checks those local requirements before WebAuthn authorization or
backup admission.

A package or extracted archive has no supported automated `update` route.
Use this runbook for a manually verified archive transition. It does not add
an archive-update action to the Host Agent or the Admin Console.

The archive procedure uses the official build attestations for both packages
and keeps the installed Compose project at its original path.

## Verify both archives

Use distinct private directories for the prior and target asset sets. Select
the canonical tag, full source SHA and official build run from the release
record for each, then verify the downloaded tarball, manifest, checksums and SBOM
against that identity. Retain both verified asset sets off the deployment host.
During rehearsal, use a maintainer-approved attested candidate from
[the release build](selfhost-release.md#what-the-tag-builds).

Run the following separately for each asset set on a verification machine
with Git, GitHub CLI, Python and jq. Set `assets`, `tag` and `source_sha` to the
selected values. Set `build_invocation` to the recorded GitHub build attempt URL,
including its `/attempts/<number>` suffix. Set `trusted_checkout` to an
independently trusted checkout of Self-Hosted that contains the official tagged
commit. Use that checkout's current verifier and export the selected commit as
source data. The recorded original v0.3.0 build predates the SBOM asset.
Verify all three attested assets for that historical tag, source and recorded
build attempt. Verify every listed asset for later releases.

```bash
set -euo pipefail
umask 077
repo=Concord-Voice/Self-Hosted
archive="concord-selfhost-${tag#v}.tar.gz"
verify_assets=("$archive" selfhost-manifest.json SHA256SUMS)
if [[ $tag != v0.3.0 ||
      $source_sha != 74935eb4edca216a3dbcfb4e30d627c3134c9384 ||
      $build_invocation != https://github.com/Concord-Voice/Self-Hosted/actions/runs/41972734558/attempts/2 ]]; then
  verify_assets+=("concord-selfhost-$tag.cdx.json")
fi
for file in "${verify_assets[@]}"; do
  gh attestation verify "$assets/$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag" --source-digest "$source_sha" --format json |
    jq -e --arg invocation "$build_invocation" \
      'any(.[]; .verificationResult.statement.predicate.runDetails.metadata.invocationId == $invocation)' >/dev/null
done
jq -e --arg tag "$tag" --arg sha "$source_sha" \
  '.tag == $tag and .source_sha == $sha' "$assets/selfhost-manifest.json" >/dev/null
source_tree=$(mktemp -d)
git -C "$trusted_checkout" archive --format=tar "$source_sha" | tar -xf - -C "$source_tree"
python3 "$trusted_checkout/scripts/release/selfhost-bundle.py" verify \
  --public-tree "$source_tree" --archive "$assets/$archive" \
  --manifest "$assets/selfhost-manifest.json" --sums "$assets/SHA256SUMS"
```

The verifier checks the full file inventory, mode and bytes, including the
manifest inside the tarball. Record the checked tag, source SHA, tarball
SHA-256 and build run for each release. Stop if any check fails or the
verified identities differ from the release record.

## Prepare the maintenance window

1. Work as the existing deployment user on the same host and Docker daemon.
   Record the physical installation path, selected Compose project, data
   volumes, storage mode, active nginx configuration and current health.
   The wrapper derives the project name from the installation directory.
   Starting the new archive from its versioned staging directory would
   select a different project. The installer refuses hosts with existing
   deployment data, so leave the fresh installer out of this cutover.
2. Confirm the target guide's migration and environment requirements before
   breaking service. Test with the current root `.env` plus any explicitly
   reviewed target-only changes on the rehearsal host. Keep the prior file
   unchanged for restore. Prepare and verify the target nginx vhost for the
   same domain and client-IP mode. Rehearse rendering in a separate,
   disposable installation if the target changes the vhost. The current
   installer has no public render-only command for an existing installation.
   Retain the active vhost and the separately managed nginx, certificate,
   renewal-hook, coturn and host security-logging configuration for recovery.
3. Stage the target tarball as the deployment user in a private directory
   on the same filesystem as the installation root. Recheck the transferred
   tarball against the digest recorded during verification before extracting.
   On GNU tar, extract with
   `(umask 022; tar --no-same-owner -xzf "$target_archive" -C "$staging_dir")`
   to retain packaged file modes inside the private directory. Leave versioned
   source files in the target tree. The runtime inputs for the basic
   procedure are the existing owned, mode-0600 root `.env` and, for an
   already activated Activity History deployment, its existing owned,
   mode-0600 `infrastructure/deploy/.env.activity-history-receipt.local` if
   the target guide confirms compatibility. An active rollback image pin,
   a different storage mode, an initialized account-key authority or special
   local configuration requires its own reviewed update and recovery path.
   Backups from the wrapper cover the main database and bundled object
   storage. BYO S3 requires a matching, independently verified bucket backup
   and recovery procedure.
4. If the prior release encrypts backups, [set up the backup key](selfhost-backup-restore.md#set-up-the-backup-key)
   before this window. Suspend application writes and automated deploys for the maintenance
   window. Check prior health before stopping services. For new-host or
   migration-bearing recovery, follow the [coordinated recovery capture](selfhost-backup-restore.md#capturing-a-coordinated-recovery-set)
   before moving either tree. It requires a stopped JetStream copy, quiesced
   bundled MinIO or BYO S3, and the required PostgreSQL cluster role metadata.
   Leave PostgreSQL running so the wrapper can capture its dump. For an
   update on the same host, use the order in
   [keep a rollback point](selfhost-backup-restore.md#before-the-update-keep-a-rollback-point):
   stop, copy NATS, start only PostgreSQL, back up. Use an independent,
   private backup destination.

   ```bash
   "$install_root/infrastructure/deploy/concord-selfhost" backup --out "$backup_dir" --json
   ```

   Check for a successful backup. For a `.sealed` archive, `backup` has
   already read the file back and checked its manifest: record the file's
   SHA-256. For an unencrypted archive, check its parts and manifest
   privately. Verify any companion capture checksums privately. Keep the
   matched set encrypted off-host with the prior archive's exact identity. The backup includes the entire
   `.env`. Keep the backup and all copies of the environment out of evidence
   and logs. See [backup and restore](selfhost-backup-restore.md).
5. If this installation uses Certbot and the pair changes coturn's accepted
   image, treat the deploy hook as part of the release pair. Identify the host's renewal
   scheduler and any currently running renewal, then pause that scheduler using
   its documented local control and wait for the active renewal to finish.
   Do not guess a unit or timer name. Keep renewal quiesced until either the
   target's hook and TURN leaf pass below, or the prior pair is restored.
   Coordinate other certificate administration for that maintenance window.
   Record the mechanism and quiescence result in the private rehearsal record.

   Before replacing it, retain the exact existing executable in a root-private
   directory on the deploy-hook filesystem. This is the rollback artifact, not
   a substitute for the archive verification above. Do not copy an unbound
   `copy-certs.sh` into Certbot's global deploy-hook directory, do not invoke
   `certbot renew`, and do not change TLS verification to make this transition
   pass. Both manual hook operations below hold two locks. The installed
   predecessor `provision-cert.sh` still locks the deploy-hook directory during
   this transition, and the target release locks a root-only file. Holding both
   excludes certificate writers from either release. The lock file is
   `.concord-renewal-hook.lock` in the parent of the host's `HOOK_DIR`. The
   commands derive it from `hook_dir`, so set `hook_dir` to the host's
   `HOOK_DIR` if it is not the default. Stop the maintenance step if either
   lock is busy or a check fails.

   ```bash
   hook_dir=/etc/letsencrypt/renewal-hooks/deploy
   hook_lock="${hook_dir%/*}/.concord-renewal-hook.lock"
   predecessor_hook_dir="$(
     sudo flock -n "$hook_dir" bash -euc '
       lock="$1"
       for dir in "${lock%/*}" "$2"; do
         [[ -d "$dir" && ! -L "$dir" ]]
         [[ "$(stat -c "%u:%g:%a" -- "$dir")" =~ ^0:0:[0-7]*[0145][0145]$ ]]
       done
       if [[ ! -e "$lock" && ! -L "$lock" ]] &&
           (umask 077; set -o noclobber; : >"$lock") 2>/dev/null; then
         chown 0:0 -- "$lock"
       fi
       [[ -f "$lock" && ! -L "$lock" ]]
       [[ "$(stat -Lc "%u:%g:%a" -- "$lock")" == "0:0:600" ]]
       exec 9>>"$lock"
       flock -n 9
       [[ "$lock" -ef /proc/self/fd/9 ]]
       hook="$2/copy-certs.sh"
       [[ -f "$hook" && ! -L "$hook" ]]
       [[ "$(stat -c "%u:%g:%a" -- "$hook")" == "0:0:755" ]]
       backup="$(mktemp -d "$2/.copy-certs.predecessor.XXXXXX")"
       install -o root -g root -m 0755 -- "$hook" "$backup/copy-certs.sh"
       cmp -- "$hook" "$backup/copy-certs.sh"
       printf "%s\n" "$backup"
     ' bash "$hook_lock" "$hook_dir"
   )"
   [[ -n "$predecessor_hook_dir" ]] ||
     echo "No predecessor backup was made. Stop the maintenance step." >&2
   ```

   If the command prints that error, stop: do not replace the hook. Retain
   `predecessor_hook_dir` through the whole update and recovery window.
   The reconciliation command below accepts only an existing ACME lineage,
   rejects a retained managed upload hook, and keeps a second private
   predecessor until its own replacement and delivery succeed.

## Switch the install

Complete the following inside the maintenance window. In the example,
`install_root` is the existing absolute path, `target_root` is the verified
staged target tree, and `prior_root` is a new path for the preserved old tree
under the private staging directory. All three are on the same filesystem.
Use real directories, with no symlinks in the installation or staging paths.

After the backup, copy the root `.env` into the staged tree with
`install -m 0600 -- "$install_root/.env" "$target_root/.env"` as the
deployment user. Carry the existing activation receipt only when required
and approved for the pair, with the same permissions. Apply any reviewed
target-only changes in the staged `.env` and retain its mode.

The `backups/` directory belongs to the old tree. Move it as the deployment
user, so that the hourly removal still finds the archives:
`[ ! -d "$install_root/backups" ] || mv -T -- "$install_root/backups" "$target_root/backups"`.
If you go back to the prior tree, move it back in the same way. If you have
run `backup-key confirm` and the prior release does not encrypt backups, first
[write the original archive](selfhost-backup-restore.md#returning-to-a-release-without-encrypted-backups)
with the target release.

If the coordinated recovery capture already completed the prior release's
stop sequence, use the same selected model to stop PostgreSQL after the
dump. Otherwise stop the stack with the prior wrapper. Continue only after
the applicable stop completes successfully. If v0.6.0's `stop` times out on
a slow server, see the [v0.7.2 update notes](selfhost-quickstart.md#existing-upgrade-instructions).

```bash
"$install_root/infrastructure/deploy/concord-selfhost" stop
```

Then use plain `down` to remove the stopped containers. Leaving the old
media container in place can make guarded startup refuse the target. Budgets
for the stop and subsequent start must account for Docker removing and
recreating the media UDP rules. Confirm the selected containers are gone
and the named volumes are unchanged before moving the trees. The next `up`
recreates the network and checks proxy trust against its measured gateway.
Keep the old directory and named volumes.

```bash
"$install_root/infrastructure/deploy/concord-selfhost" down &&
"$install_root/infrastructure/deploy/concord-selfhost" status --json
```

When the stack is confirmed stopped, run the following from a directory
outside both release trees. The move commands preserve the original
installation path and leave the old tree available for recovery. If the
second move fails, move the preserved old tree back before attempting a
start. If interrupted, inspect which tree is at the original path before
issuing further moves or running any wrapper commands.

```bash
set -euo pipefail
test -d "$install_root"
test ! -L "$install_root"
test -d "$target_root"
test ! -L "$target_root"
test ! -e "$prior_root"
test ! -L "$prior_root"
test "$(stat -c %d -- "$install_root")" = "$(stat -c %d -- "$target_root")"
test "$(stat -c %d -- "$install_root")" = "$(stat -c %d -- "$(dirname -- "$prior_root")")"
mv -T -- "$install_root" "$prior_root"
mv -T -- "$target_root" "$install_root"
```

Install the reviewed target vhost using the host's existing nginx deployment
procedure if the target changes it. Run `sudo nginx -t` before
`sudo systemctl reload nginx`. Restore the prior vhost before continuing if
validation or reload fails.

From the original installation path, use the target wrapper to start
and verify the instance.

```bash
"$install_root/infrastructure/deploy/concord-selfhost" up &&
"$install_root/infrastructure/deploy/concord-selfhost" status --json
```

For the Certbot image transition described above, reconcile the already-provisioned
lineage to the target archive's exact helper with target coturn running and
renewal still quiesced. Set `domain` to the existing Certbot lineage's deployment domain.
This performs no certificate issuance or renewal; it atomically installs the
target's lineage-bound hook, invokes that installed hook once for the existing
pair, and refuses if delivery cannot be proven.

```bash
sudo bash "$install_root/infrastructure/deploy/provision-cert.sh" renewal-hook --domain "$domain"
```

Require a healthy target after any applicable hook reconciliation succeeds.

```bash
"$install_root/infrastructure/deploy/concord-selfhost" health --json
```

The successful health result includes `coturn_tls`: it verifies a
hostname-checked loopback TLS handshake to the selected TURN listener and that
the served leaf matches the delivered leaf. Its trust anchor is the first PEM
certificate in the delivered coturn `cert.pem`, used as a partial-chain anchor;
it deliberately does not use the host's system or ambient trust store. Thus it
proves selected-material delivery and the TURN hostname check, not public CA
trust.

Collect the public served-leaf receipt separately from an authorized external
observer after public DNS is in scope. This command uses that observer's normal
system trust store (with common CA overrides removed), requires verification of
`turn.$domain`, and prints the leaf's SHA-256 fingerprint only if the pipeline
succeeds:

```bash
turn_host="turn.${domain}"
(
  set -o pipefail
  fingerprint=$(env -u SSL_CERT_FILE -u SSL_CERT_DIR openssl s_client \
    -connect "${turn_host}:5349" \
    -servername "$turn_host" \
    -verify 5 \
    -verify_hostname "$turn_host" \
    -verify_return_error \
    -showcerts </dev/null |
    openssl x509 -noout -fingerprint -sha256) || exit 1
  printf '%s\n' "$fingerprint"
)
```

Record the domain, the observer's system-trust basis, the command's successful
exit status, and its fingerprint in the private rehearsal record. This external
leaf proof still does not establish TURN allocation/relay or an actual ACME
renewal; capture those separately on the authorized disposable acceptance host.

Verify that the project and intended data volumes match the recorded values.
Check the target migration result, the nginx route and certificate through
the expected ingress, the TURN TLS listener and the affected clients. Read
back pre-update data, including a stored object when in scope. Verify external
ingress, client behavior and data retention separately from local health. After
the target checks and any paired TURN leaf verification pass, restore the
original renewal scheduler state and resume writes.

## Recover the prior release

Recovery is a release gate. After the target is down, the exact prior archive
must complete its own restore through a healthy guarded restart. Verify this
path for the selected pair before including it in a supported release guide.

If the target starts against the database or changes persistent state,
recover the prior release from the matching backup before serving traffic
again. Restore replaces the dumped database objects and covered object data
with the backup contents. Database objects created only after the backup can
remain. A prior binary may fail against that schema even after restore.
Require a reviewed, rehearsed recovery procedure for the pair's actual
migrations. Preserve newer writes separately if any were admitted.

### Migration-bearing recovery

Stop the target and run plain `down` at the original install root. Preserve
the target tree and its volumes in case you need to recover newer writes.
Prepare the matching prior release on a clean recovery host or with separate
recovery storage using the [new-host restore procedure](selfhost-backup-restore.md#restoring-onto-a-new-host).

Before restore, verify the physical recovery install root, selected Compose
project, and PostgreSQL, JetStream, and object-store identities. Verify the
recovery database is fresh and has the prior release's required roles, and use
the matched pre-update broker and object data. Keep ingress closed until the
prior stack passes the recovery checks. The archive wrapper selects its
project from the physical install root. A new directory name or a stopped stack
alone cannot establish that the selected volumes are the intended recovery set.

Before restore, confirm the recovery host uses the prior release's
certificate configuration and coturn renewal hook. When reusing the target
host after a Certbot image transition, keep renewal paused and use step 2
below to restore the saved hook before starting coturn. Verify delivery
after startup as described in step 4. Run the restore and health commands
from the verified recovery install root. Record the recovery outcomes below
before serving traffic.

### Recovery on the existing volumes

Use these steps only for a pair with a reviewed existing-volume recovery
procedure. Confirm the retained schema and broker state support that procedure
before running restore at the original install root.

1. Stop the target and run plain `down` using its wrapper while it is still
   at the original installation path. Confirm the selected containers are gone
   and the named volumes remain. Move the failed target tree to a new private
   path, return the exact prior tree to the original path, and restore its
   vhost and other changed host configuration. Validate and reload nginx.
   Preserve the prior root `.env` that matches the backup.
   Keep any paused Certbot renewal quiesced through the paired rollback.
2. For a Certbot image transition, stage the previous executable on the hook
   filesystem, verify it byte-for-byte, and atomically restore it before the
   prior restore restarts coturn. Renewal stays quiesced. As in the update,
   hold both the deploy-directory lock and the root-only lock file, so writers
   from either release are excluded.

   ```bash
   hook_dir=/etc/letsencrypt/renewal-hooks/deploy
   hook_lock="${hook_dir%/*}/.concord-renewal-hook.lock"
   sudo flock -n "$hook_dir" bash -euc '
     lock="$1"
     for dir in "${lock%/*}" "$2"; do
       [[ -d "$dir" && ! -L "$dir" ]]
       [[ "$(stat -c "%u:%g:%a" -- "$dir")" =~ ^0:0:[0-7]*[0145][0145]$ ]]
     done
     [[ -f "$lock" && ! -L "$lock" ]]
     [[ "$(stat -Lc "%u:%g:%a" -- "$lock")" == "0:0:600" ]]
     exec 9>>"$lock"
     flock -n 9
     [[ "$lock" -ef /proc/self/fd/9 ]]
     hook="$2/copy-certs.sh"
     saved="$3/copy-certs.sh"
     stage="$(mktemp -d "$2/.copy-certs.rollback.XXXXXX")"
     install -o root -g root -m 0755 -- "$saved" "$stage/copy-certs.sh"
     cmp -- "$saved" "$stage/copy-certs.sh"
     mv -T -- "$stage/copy-certs.sh" "$hook"
     rmdir -- "$stage"
     cmp -- "$saved" "$hook"
   ' bash "$hook_lock" "$hook_dir" "$predecessor_hook_dir"
   ```

3. Run the prior wrapper's restore using the independently verified backup.
   For a `.sealed` backup, have the machine with the private backup key ready.
   Restore checks the archive's release, storage
   mode, checksums and environment. It matches the packaged `VERSION`,
   so also use the recorded prior archive digest to establish that this
   is the exact prior bundle. Restore rotates `JWT_SECRET`, requires all
   other environment bytes to match, and performs its own restart and health check.
   If the update you are recovering from added the database roles (migrations
   000229-000230), first follow
   [Roll back](selfhost-backup-restore.md#roll-back): run
   `db-roles-rollback --confirm` with the new release and put the NATS copy
   back before this restore.

   ```bash
   "$install_root/infrastructure/deploy/concord-selfhost" restore "$prior_backup" --confirm &&
   "$install_root/infrastructure/deploy/concord-selfhost" status --json
   ```

4. For a Certbot image transition, invoke the restored hook only after the
   prior coturn is running. Verify delivery for the existing lineage and
   require another healthy prior stack.

   ```bash
   sudo env RENEWED_LINEAGE="/etc/letsencrypt/live/$domain" bash "$hook_dir/copy-certs.sh" &&
   "$install_root/infrastructure/deploy/concord-selfhost" health --json
   ```

   After paired delivery and local `coturn_tls` verification pass, record the
   external served-leaf result and restore the prior renewal scheduler state
   before reopening traffic.

5. Sign in again and repeat the ingress, data and client checks. Review
   [what a restore rolls back](selfhost-backup-restore.md#what-a-restore-rolls-back)
   before reopening traffic. If restore fails, stop the rehearsal and
   retain the staged trees, backup and sanitized failure evidence. Follow
   the target guide's reviewed recovery instructions for the failed stage.
   If the pair requires recovery onto a clean host, rehearse the exact prior
   release's [new-host restore procedure](selfhost-backup-restore.md#restoring-onto-a-new-host)
   before relying on it.

## Record the rehearsal

On a disposable host, seed only disposable data and record the readback
results before the backup, after the update and after recovery. For a
migration-bearing pair, also check the resulting schema and the handling of
objects introduced by the target. Bind the
private evidence to both attested tags, source SHAs and archive digests.
Record separate backup verification, update, recovery, data readback and
client results, plus the tested host and storage profile, date and attester.
Retain sanitized health and status summaries, ingress proof and pass or
failure outcomes in the private release evidence record. Keep secrets, backup
contents and raw identifying configuration separate from that record. See the
[public acceptance checklist](selfhost-public-acceptance.md).
