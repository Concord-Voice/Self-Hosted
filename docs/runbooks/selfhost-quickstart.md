# Self-host release guidance

[Self-Hosted v1.0.1](https://github.com/Concord-Voice/Self-Hosted/releases/tag/v1.0.1) is the current release and the first published 1.0 release. v1.0.0 was never published. Use the immutable published archive and this maintained guide. The tag points to `3c5bc31d5662facb27721fafb192609d0847a238` and the archive SHA-256 is `f33f6e17a207da4ffb49b5a7a4f2ae6ae1211ff05780ac7faec52ee883b9af72`. See its [acceptance record](selfhost-release.md#v101-acceptance).

## Verify the release

The copy of this guide inside an archive names the release before it. For the version, commit and checksum of a newer release, use this guide on the `main` branch or that release's page.

These commands need a signed-in GitHub CLI. If you don't want a GitHub login on the server, run them on another computer, copy the three verified files to the server, and run `sha256sum -c SHA256SUMS` there again. Start from an empty directory. Continue after all attestations and checksums pass.

```sh
(
  set -eu
  gh release download v1.0.1 --repo Concord-Voice/Self-Hosted \
    --pattern concord-selfhost-1.0.1.tar.gz --pattern selfhost-manifest.json \
    --pattern SHA256SUMS
  for asset in concord-selfhost-1.0.1.tar.gz selfhost-manifest.json SHA256SUMS; do
    gh attestation verify "$asset" --repo Concord-Voice/Self-Hosted \
      --signer-workflow Concord-Voice/Self-Hosted/.github/workflows/release.yml \
      --source-ref refs/tags/v1.0.1 \
      --source-digest 3c5bc31d5662facb27721fafb192609d0847a238
  done
  sha256sum -c SHA256SUMS
)
```

## Fresh installation

The accepted procedure used a fresh Ubuntu 24.04 amd64 host, Docker Engine and its Compose plugin, Python 3, nginx, and logrotate. Run the installer as an unprivileged user with Docker access. Use sudo only for the host preparation commands printed by the installer.

```sh
umask go-w
(
  umask 022
  tar --extract --gzip --same-permissions --no-same-owner --file concord-selfhost-1.0.1.tar.gz
)
cd concord-selfhost-1.0.1
./infrastructure/deploy/install-selfhost.sh --preflight-only
```

After preflight passes, run `./infrastructure/deploy/install-selfhost.sh` for the interactive setup. The protected run used `./infrastructure/deploy/install-selfhost.sh --env-file /path/to/answers.env` with a mode-0600 answer file, local TLS and bundled storage. Use your own values for the hostname, network and configuration. The installer prints certificate, nginx and security-event logging setup. Complete those steps before startup and keep the self-signed TLS mode on a trusted local network.

The installer asks for a mail server (SMTP) and does not continue without one. To run without email, enter a placeholder host such as `smtp.invalid`. Then change the `EMAIL_POLICY=optional` line in the root `.env` to `EMAIL_POLICY=disabled` before the first `up`. Keep the `SMTP_HOST` and `SMTP_FROM` values there, because Compose refuses empty ones. The server sends no email in that mode. See [registration and email policies](self-hosted-registration-and-recovery.md).

`ACCOUNT_RECOVERY_WINDOW` in the root `.env` is off by default. When you set it to `true`, a change of email or password from a new device needs a second factor, and the server emails a notice to the addresses the account had before. Leave it off until every app your people use supports that second step. An older app cannot finish the change. The notice has no link by default. To add one to your own help page, set `RECOVERY_PORTAL_URL` in the root `.env` to an HTTPS address without credentials, a query or a fragment.

When `ACCOUNT_RECOVERY_WINDOW=true`, the control plane also serves the standalone browser Account Recovery Portal at `/recovery/` (returning `404` while `false`). If you maintain a custom reverse proxy instead of `infrastructure/deploy/nginx/concordvoice.conf`, mirror its `location = /recovery` and `location ^~ /recovery/` blocks with **zero** `add_header` directives so the control plane owns the security headers and server-level HSTS inheritance is preserved. Operators enabling `/recovery` must also include the portal serving origin in `ALLOWED_ORIGINS`, because `middleware.LoginCSRF` validates exact `Origin` membership on same-origin `POST` requests. See the [account recovery guide](account-recovery.md).

The control plane connects to the database as a runtime role that cannot change the schema. A one-shot container runs the migrations as the database owner before each control-plane start. The owner password is not in `.env`: it is kept in two 0400 files under `/etc/concord-db/secrets`, owned by the postgres and control-plane container users. The installer runs as your user and cannot create those files, so it prints one root command for them. Run it once before the first `up`. It is safe to run again: a second run keeps the existing files and changes nothing.

```sh
sudo ./infrastructure/deploy/selfhost-db-roles.sh init-secrets
```

`up` refuses to start anything until the files exist, and prints the same command. Keep `/etc/concord-db/secrets` in your host backup. If it is lost while the database volume is kept, the command writes a new owner password that the existing database does not accept, and the migration step fails to log in.

The authenticated broker requires Python 3, `flock` and OpenSSL with Ed25519 and P-256 support. Run the installer’s broker command as root to provision the internal CA and the three service identities. Run it again when `up` requests renewal. [Internal NATS credentials](self-hosted-tls.md#internal-nats-credentials) describes the key files and recovery procedure.

```sh
./infrastructure/deploy/concord-selfhost up
./infrastructure/deploy/concord-selfhost health
```

Backups are off until you [set up the backup key](selfhost-backup-restore.md#set-up-the-backup-key). Do this before people use the server.

From v0.7.2, nobody can register without a one-time invite. Create the first owner's invite on the server, then use the code to register your own account:

```sh
docker exec concordvoice-control-plane ./main admin service-invite issue --kind owner_bootstrap --ttl 24h --note "initial owner"
```

The code is shown once. To invite other people, see [service admission invites](service-admission-invites.md).

## Acceptance scope

The [protected KVM run](https://github.com/Concord-Voice/Self-Hosted/actions/runs/53121390393) passed on the exact published v1.0.1 archive. On a disposable Ubuntu guest it covered installation, the served TLS certificate, port bindings, stopping and restarting with data kept, and the update from v0.7.2 with its sample records kept. The [acceptance record](selfhost-release.md#v101-acceptance) also lists what passed on a public test server.

These checks are unverified on the v1.0.1 archive:

- Public HTTPS, ACME issuance and calls through the TURN relay. These passed on a public test server with earlier builds. Renewal passed there only as a dry run.
- A two-client call. It passed on a test server with a build from just before the release, over UDP, TCP and TLS. Both apps ran on that server, so provider firewalls and NAT between two homes are untested.
- Public SMTP registration and packaged Desktop system-CA trust.
- A restore on a different server, and going back to v0.7.2.
- The migration-bearing v0.3.0 upgrade and its paired backup and restore recovery.

For network layout and settings, see the [architecture](../architecture.md) and the [configuration reference](https://github.com/Concord-Voice/Self-Hosted/wiki/Configuration-and-Secrets).

## Requirements

Start with the tested host and software in [Fresh installation](#fresh-installation). The packaged preflight checks operating system, Docker and Compose versions, CPU, memory, disk, log rotation and available ports.

### Environment and secret requirements

Both the control plane and media plane default `ENVIRONMENT` to `production` when unset. Secret guards run in **every** environment except explicit `development` or `test` (including `staging`, `prod`, `production`, and empty values):

- `JWT_SECRET` and `TURN_SECRET`: at least 32 bytes; example/placeholder values are refused.
- `DATABASE_URL` password (unless using `passfile=`), `REDIS_URL` password (in `legacy` mode), and `STORAGE_SECRET_KEY`: at least 16 bytes; example/placeholder values are refused.
- `MFA_ENCRYPTION_KEY`: 64 hexadecimal characters (32 decoded bytes) and not all zeros.
- `REDEMPTION_ADMIN_TOKEN` and `DIRECTORY_ADMIN_TOKEN`: at least 32 characters when set.

Generate unique values with `openssl rand -hex 32`. See `.env.example` for the full list of variables.

## Firewall and Docker publish boundary

Review the port list printed by the packaged installer against the host firewall, provider firewall and NAT for each address family you expose. Keep the database, Redis and NATS without published host ports. The API and media signaling listeners on ports 8080 and 3000 should listen on loopback.

### Firewall (UFW)

The installer prints UFW commands for the nginx host ports and the selected TURN and media ports. On IPv4, Docker's published-port rules run before UFW. Check the Docker publication and provider rules as well as UFW.

### Reserve the media and TURN ports

The media plane publishes UDP 40000-41999, and TURN relays use UDP 49152-49252. Both ranges are inside the default Linux range for automatic local ports (32768-60999). If an outgoing connection on the host takes one of these ports first, the media plane or TURN cannot bind it and fails to start. Reserve the two ranges before the first `up`:

```bash
echo 'net.ipv4.ip_local_reserved_ports = 40000-41999,49152-49252' | sudo tee /etc/sysctl.d/90-concord-ports.conf
sudo sysctl --system
cat /proc/sys/net/ipv4/ip_local_reserved_ports
```

The last command must show both ranges. If the host already reserves other ports, add them to the same line, because this setting replaces the whole list.

## Verify your exposure

Before public use, check the intended DNS records and permitted and forbidden listeners from a separate network. Use the [manual public-host checklist](selfhost-public-acceptance.md#manual-public-host-lane) for the external checks.

### Check the proxy logs

The supplied nginx virtual hosts log these four fields, for example:

```text
2026-12-30T06:08+00:00 route=api status=200 latency=lt_100ms
```

They write no address, path, header or account, and they discard nginx error lines, because those quote the request. Health checks and blocked scanner paths are not logged. A request from a known scanner can be in both `scanner.log` and `access.log`. A WebSocket is logged when it closes.

`status=502` or `status=504` means that nginx could not reach a service in time, or that the control plane reported a failed dependency. `route=signaling` is the media plane. If a request reached the control plane, its [request log](../architecture.md#routine-control-plane-output) shows the route. If that log has no matching line, check that the service is running.

If you use the Admin Console virtual host, update both files together. Each file uses log variables that the other version does not have, so `nginx -t` fails when only one is new. `concord-ctl.sh nginx-reload` replaces both and restores the old files if the test fails. If you copy files by hand and the test fails, put the old file back: nginx cannot restart with a file that fails the test.

After you update the virtual hosts and reload nginx, count all lines, the lines that do not have this shape, and the error lines that name a client:

```bash
sudo sh -c 'cd /var/log/nginx && zcat -f *access.log* scanner.log*' | awk '
  !/^[0-9T:-]+(Z|[+-][0-9:]+) route=(auth|websocket|signaling|upload|updates|api|admin_api|admin_ui|acme|unmatched) status=[0-9]+ latency=(lt_100ms|100ms_to_1s|1s_to_5s|ge_5s)$/ { other++ }
  END { print "all lines:", NR; print "not this shape:", other + 0 }'
sudo sh -c 'cd /var/log/nginx && zcat -f error.log*' | grep -c 'client:' | sed 's/^/error lines with a client: /'
```

The count of all lines must be more than `0`. The other two must be `0` once files from before the change are gone. Lines from an older version still hold paths and, for the Admin Console, addresses and account names. Copies that you forward or back up do too.

Delete the old files when you no longer need them, and within 45 days of the oldest entry. After you delete a file that nginx still writes to, run `sudo systemctl reload nginx`. Otherwise nginx keeps the old data on disk and writes new lines to a file that you cannot see.

New lines in the old format have two possible causes:

- **An nginx worker from before the reload.** It keeps its open WebSocket connections and writes the old format when they close. Wait and check again, or restart nginx, which disconnects those users.
- **Another site on this nginx.** The distribution's default site is a common source: it logs addresses and full request lines for any host name that Concord Voice does not serve, and for requests that nginx rejects before it reads the host name. Remove `/etc/nginx/sites-enabled/default` once the Concord Voice virtual host is installed, or set `access_log off;` and `error_log /dev/null;` in it.

A line with `route=admin_api` or `route=admin_ui` and status `301` or `444` is a redirect or a refused host name. It is not an administrator action.

## Object storage (bundled or BYO S3)

The acceptance run used bundled storage. If you choose your own S3-compatible storage, verify connectivity and your storage backup and recovery separately.

## If a start fails partway

### Check media startup

When you run `concord-selfhost up` or restore a backup, the wrapper uses GNU Coreutils
`timeout` to limit the media-plane Compose start to 900 seconds. It allows
10 seconds for termination and up to 6 seconds for a status query.
This limit applies to that start step. It excludes image builds, the rest
of the restore and separate readiness checks. Docker can continue work after
the client exits. Check the container state before you retry.

On one Ubuntu 24.04 arm64 guest with four virtual CPUs and 8 GiB of RAM,
Docker published the 2,000 UDP ports twice during one start. The container
reached healthy status after 230 seconds with the userland proxy off.
With the proxy enabled on a guest of the same size, the full range used
about 4,000 Docker proxy processes. The guest ran out of memory. Linux
stopped several processes, including PostgreSQL, MinIO and Docker Compose.
These tests do not establish minimum host resources or call capacity.

If several services restart during startup, check the kernel log for
out-of-memory events with `sudo journalctl -k -b`. Check available memory
and the health of PostgreSQL and MinIO before you retry the operation.
A longer timeout cannot resolve a memory shortage.

- **Created** means Docker has yet to start the process. Check available
  memory, process limits, Docker logs and [port reservations](#reserve-the-media-and-turn-ports).
  With the userland proxy enabled, publishing many ports can start many processes.
- **Running** means the process started. Check media-plane logs and readiness.
- **Exited** or **Restarting** means you should check application startup errors.
- **Unavailable** means the wrapper could not confirm the state or UDP bindings.
  Check the Docker service and access to its socket.

The reported UDP range comes from the resolved Compose configuration. It does not
prove that Docker finished binding the ports. Keep UDP 40000-41999 for media
and UDP 49152-49252 for TURN. A test call with fewer ports does not establish
capacity or a safe minimum for your host. Keep signaling on loopback and
backing services private.

### Recover from a crash or a partial start

If the media plane crashes, or the server loses power, voice can stay down: Docker restarts the media plane, but it refuses to start while the crashed process still counts as the owner of voice commands. Run `up` again:

```bash
./infrastructure/deploy/concord-selfhost up
```

`up` removes the crashed media container, releases its ownership and starts a new one. This took 20 minutes on a server with 4 CPUs, the first 10 almost without output, because Docker opens and closes about 2,000 ports. Let it finish. It never does this to a media plane that serves calls. Your volumes stay.

The same applies when an earlier `up` failed before the media plane finished starting. Fix the cause first, often the [port reservation](#reserve-the-media-and-turn-ports). If `up` still refuses with "media-plane lacks its exact retired association" or "media-plane has no retirement route", do not work around this guard, because it protects voice enforcement. Run `down`, which also keeps your volumes, and then `up`.

### Recover voice after a forced stop

If the media plane is killed, or exits with an error before it can release, it keeps its ownership of voice commands. The next media plane then refuses to start, and its log contains `voice_command_owner_held`. `up` normally clears this ([Recover from a crash](#recover-from-a-crash-or-a-partial-start)). Use these steps only if `up` could not. A restart of the container does not clear it. Ownership has no time limit, because the server cannot know that the old process is gone. You confirm that yourself:

1. Stop the media plane, then check that no media container runs. The second command must print nothing:

   ```bash
   docker stop concordvoice-media-plane
   docker ps --quiet --filter name=concordvoice-media-plane
   ```

2. Read the current owner. The control plane, PostgreSQL and NATS must be running:

   ```bash
   docker exec concordvoice-control-plane ./main voice-command-owner inspect
   ```

3. If the output says `phase=released`, nothing is held: go to step 4. If it says `phase=held`, release that exact owner with the `revision` and `node_boot_id` values from the output:

   ```bash
   docker exec concordvoice-control-plane ./main voice-command-owner recover \
     --expected-revision REVISION --expected-boot-id NODE_BOOT_ID \
     --confirm-predecessor-stopped
   ```

4. Remove the containers and start again. Your volumes stay:

   ```bash
   ./infrastructure/deploy/concord-selfhost down
   ./infrastructure/deploy/concord-selfhost up
   ```

Never run `recover` while a media plane still runs. It could keep forwarding calls that the new one no longer controls.

## Updating

### Broker authentication

When updating from a release that predates broker authentication, keep the pre-update backup and NATS volume copy. Use the **new release’s** printed root command to provision the credentials, then rerun `up`. The wrapper verifies the set before building. For rollback, use the previous release with its corresponding pre-update backup and volume copy. Rehearse the exact release pair on a disposable host.

### Backup encryption

After you update to a release that encrypts backups, `backup` and the next `update` are refused until you [set up the backup key](selfhost-backup-restore.md#set-up-the-backup-key). It takes two commands and a second machine to hold the private key. From then on, every backup is deleted before it is 30 days old, so take backups regularly.

### Collection pagination and write limits

New installations and upgrades default to `COLLECTION_LIMITS_ENABLED=false`. The installer writes this setting to the installation’s root configuration file. Both Compose configurations pass it to the control plane. A missing value also defaults to false. The server can advertise `features.collectionPagesV1` and serve paged reads while the write limits are off.

Before migrations 000271 and 000272, run the [read-only storage checks](collection-pagination-preflight.sql) against the target database. Retain only the counts. The migrations preserve existing data and can skip an incompatible check. Verify both constraints after the upgrade. Resolve any skipped check with a reviewed, data-preserving migration before enabling limits.

Leave the flag off until the operator has reviewed existing collection sizes, confirmed the workload and rollback budgets, and verified that all supported clients can page collections and move channel groups atomically. Enabling the flag on every control-plane instance limits growth to 20 distinct reactions per message, 100 permission targets per channel or category, and 500 channel groups per server. Active bans and the number of group conversations a person belongs to remain uncapped. The flag leaves group participant limits unchanged.

To suspend enforcement, restore `false` in the installation’s root configuration file and recreate all control-plane instances with that configuration. This keeps paging and stored rows intact. Storage checks remain in effect.

### Existing upgrade instructions

The migration-bearing update from v0.3.0 and its paired backup and restore are unverified. Keep the existing deployment in place while you rehearse the exact version pair on a disposable host. See [self-host archive update and recovery](selfhost-archive-update.md) for the rehearsal procedure. The `concord-selfhost update --to` command applies to Git checkouts.

The update that adds the split database roles (migrations 000229-000230) needs one root step. Before it, keep a rollback point: a backup plus a copy of the NATS volume ([how](selfhost-backup-restore.md#before-the-update-keep-a-rollback-point)). After you install the new release, `up` refuses and prints `sudo ./infrastructure/deploy/selfhost-db-roles.sh init-secrets`. That command copies `.env` byte for byte to `.env.pre-db-roles`, moves the current owner password into the secret files, writes the fixed value `owner-password-in-secret-file` in its place and adds a new `POSTGRES_APP_PASSWORD`. The database owner password does not change. Then run `up` again. Keep `.env.pre-db-roles` (mode 0600) while you might roll back or restore a backup taken before the update, and delete it after that. On the updated release, run restore as root: `sudo ./infrastructure/deploy/concord-selfhost restore ARCHIVE --confirm`. Restore reads the owner password from the secret file itself. A restore that does not run as root changes nothing and prints that line. Restore accepts only a backup taken by the same release; to restore a backup taken before the update, roll back first. For the checks and the rollback steps, see [Migrations 000229-000230](selfhost-backup-restore.md#migrations-000229-000230-database-roles).

The update from v0.5.0 to v0.6.0, and the rollback to v0.5.0 with its backup, [passed](selfhost-release.md#v060-acceptance) on a disposable guest. For v0.6.0, check two things first:

- `UPLOAD_MAX_SIZE` is now enforced as written, as the largest file each user can send: whole bytes, from `1048576` (1 MiB) to `4294967296` (4 GiB). The control plane refuses to start on any other value. Leave it unset for the 1 GiB default. Update `docker-compose.yml` together with the images, because the old file always passes `26214400`, which would now limit files to 25 MiB.
- Concord Desktop older than 0.4.4 can no longer send channel or conversation encryption keys. Ask people who use it to update.

The update from v0.6.0 to v0.7.2 [passed](selfhost-release.md#v072-acceptance) on a disposable guest. Going back to v0.6.0 was not tested. For v0.7.2, do or check these things first:

- Keep a rollback point: a backup plus a copy of the NATS volume ([how](selfhost-backup-restore.md#before-the-update-keep-a-rollback-point)). After v0.7.2 has started once, v0.6.0 refuses to start on that database. The only way back is to restore the rollback point on v0.6.0 in a fresh database, which loses everything newer ([migration 000289](selfhost-backup-restore.md#migration-000289-sign-in-without-the-password)).
- The nginx site file changes. Prepare the new one for the same domain and client-IP mode before you stop the server ([step 2](selfhost-archive-update.md#prepare-the-maintenance-window)), and install it before the first `up` of v0.7.2: `sudo nginx -t`, then `sudo systemctl reload nginx`. Keep the old file.
- Plan about 20 minutes. On a small public test server, v0.6.0's `stop` took nearly 3 minutes and the first `up` of v0.7.2 about 8. Don't interrupt them.
- Provision the broker once as root, with the command that `up` prints (see [Broker authentication](#broker-authentication)).
- Ask everyone to update to Concord Desktop 0.7.0 and the matching phone app. An account moves to the new sign-in the first time it signs in with one of them. It is then signed out on every device, and older apps can no longer sign in to it.
- Check your secrets against the [secret requirements](#environment-and-secret-requirements). The control plane and the media plane refuse to start with one that is too short or still holds a value from `.env.example`. Two of them need more than an edit of `.env`: a new database owner password must also be set in PostgreSQL (`POSTGRES_APP_PASSWORD` must be 64 lowercase hex characters, and `up` sets it for you), and a new `MFA_ENCRYPTION_KEY` needs the old one kept until [`mfa-rekey`](phone-mfa.md) finishes. Leave `owner-password-in-secret-file` as it is.
- New accounts need a one-time invite. See [service admission invites](service-admission-invites.md).
- If you use phone verification, set up the [restricted record files](phone-mfa.md#restricted-dispatch-evidence) and add the new consent fields to your privacy notice.
- On a slow server, v0.6.0's `stop` can fail before the update, because closing the 2,000 voice ports takes longer than it waits. The server then stays on v0.6.0 with its data. To be safe, run `backup` while the server still runs, before you try `stop`. If `stop` fails, run `down`, which keeps the volumes (never add `-v`), then make the [copy of the NATS volume](selfhost-backup-restore.md#before-the-update-keep-a-rollback-point) before you start v0.7.2. This order is not tested. The backup and the NATS copy are then not from the same moment, so they are a weaker rollback point.
- If accounts are bound to an account authority, keep the four `ACCOUNT_AUTHORITY_*` variables set. The first start stops without them.

The update from v0.7.2 to v1.0.1 [passed](selfhost-release.md#v101-acceptance) on a disposable guest and on a public test server. It needs no new key or secret before it starts. Going back to v0.7.2 was not tested. Before you stop the server, [verify the archive](selfhost-archive-update.md#verify-both-archives) and stage it ([step 3](selfhost-archive-update.md#prepare-the-maintenance-window)). Then make the rollback point and [switch the install](selfhost-archive-update.md#switch-the-install). Do or check these things first:

- Plan about 15 minutes of downtime, with the new release already staged. On a small public test server, the rollback point took about 3 minutes and the first `up` of v1.0.1 about 8. Don't interrupt them.
- Keep the nginx site file that v0.7.2 installed. It does not change in v1.0.1.
- Keep a rollback point: a backup plus a copy of the NATS volume ([how](selfhost-backup-restore.md#before-the-update-keep-a-rollback-point)). After v1.0.1 has started once, the way back is to restore that rollback point with v0.7.2 in a fresh database, which loses everything newer. v1.0.1 refuses a v0.7.2 backup.
- Administrator and moderation audit records now end 45 days after the event, and older ones go from the first start. Before the update, copy out what an open case still needs.
- Submitted feedback screenshots older than 45 days stop being readable when the update runs and are then deleted. Copy any that you want to keep before the update.
- After the update, `backup` and the next `update` are refused, and `health` warns `backup_key_missing`, until you [set up the backup key](selfhost-backup-restore.md#set-up-the-backup-key). Do it when you no longer expect to go back: `backup-key confirm` also encrypts the older backups in `./backups`, keeps the newest seven and deletes any that are 30 days old.
- Update the Host Agent package too, if you use it. The older one does not know encrypted backups.
- Ask everyone to update to Concord Desktop 1.0.0.

### Trusted proxy gateway provenance

For a verified release carrying this source contract, the installer owns the
root `.env` schema and fresh file publication. It writes exact loopback
placeholders for `TRUSTED_PROXY_CIDRS` and `TRUSTED_PROXIES`; the deploy-lock
`up` path then measures the Docker services bridge and atomically replaces only
those two values with its gateway's canonical IPv4 `/32` or IPv6 `/128` host route before the
application rebuild. Existing installs with the known legacy broad defaults
are migrated there. A custom broad value, ambiguous network, or unverified
gateway stops the start. Direct `restart` requires an already exact, matching
running stack and otherwise directs the operator to `concord-selfhost up`.
IPv4-mapped IPv6 trust entries (`::ffff:`) are rejected by both services.

Both application services select `concordvoice-services` as their default
gateway through Compose `gw_priority: 1`; this requires Compose 2.33.1 or
newer. `down` can remove that network, so a later `up` measures its new gateway
instead of reusing the previous route. A stopped container cannot hold a Docker
network; when needed, the locked path starts only NATS to hold the measured
bridge before updating trust. A failed live endpoint check reports failure and
leaves exact under-trust in place. `concord-selfhost health` also refuses a
running gateway or application trust mismatch; `health --json` reports the
`proxy_provenance` check with `ok: false` (see [machine-readable
output](selfhost-machine-output.md)). Verify host-nginx attribution at the edge
for the selected release.

#### Cloudflare-proxied API attribution

`direct` is the default nginx provenance mode. It ignores
`CF-Connecting-IP`, so a Cloudflare-proxied API request is safely attributed to
the Cloudflare edge address. Select `cloudflare-aop` only after creating a
custom zone-level or hostname-level Cloudflare Authenticated Origin Pull
certificate for both the API and apex hostnames. The shared Cloudflare AOP
certificate is not sufficient for client-IP restoration.
The installer records the selection as `NGINX_CLIENT_IP_MODE` in the root `.env`;
later `concord-ctl nginx-reload` uses that value. Existing files without it
remain in `direct` mode.

Before the first AOP-enabled reload, install the matching **public CA bundle**
as the root-owned regular file at the fixed nginx path documented by the
selected release. Do not place the CA private key or the Cloudflare client
private key in this checkout or `.env`. Enable Cloudflare's client certificate,
verify proxied API traffic, then enable nginx client-certificate verification.
Test that direct HTTPS to the origin fails without the client certificate and
that two external clients receive separate rate-limit and login-ban buckets.

Keep `media.<domain>` direct/DNS-only; it does not use AOP or
`CF-Connecting-IP`. Before acceptance, inventory Worker and Transform Rules
for API and apex. They must be absent or proven to overwrite client identity
from Cloudflare request context. Do not use Pseudo IPv4 header-overwrite mode.
During certificate rotation, trust the old and new public CA bundles together,
switch Cloudflare to the new client certificate, verify the probes, then remove
the old CA.

Pre-auth source controls use an IPv4 `/32` or native IPv6 `/64` identity across
nginx, control-plane Redis budgets, Admin Console lockout, and media admission.
`TRUSTED_PROXY_CIDRS` and `TRUSTED_PROXIES` must therefore be established before
those controls can safely count a forwarded address. In production the media
plane refuses startup if it has no valid exact trusted-proxy host route. A Redis
failure on `/api/v1/auth/*` returns 503 with a jittered `Retry-After` of 2 to 4 seconds rather than
admitting an uncounted credential attempt. Every address in one native IPv6
`/64` shares those budgets and bans, so one abusive host can lock out its
neighbours on the same `/64`, the same trade-off an IPv4 NAT already carries.

### WebSocket event-budget preparation

The fresh installer prepares `WS_EVENT_BUDGET_ENABLED=false` and
`WS_EVENT_BUDGET_SCALE_PERCENT=100` in its new root `.env`, so a fresh install
does not enforce budgets. The scale is a source default with **UNMEASURED**
thresholds. The production Compose layer requires
both keys and forwards them only to control-plane; the bundled and BYO S3
overlays inherit those mappings. This configuration delivery adds no
service-start action and does not authorize activation or announce a
budget-capable release.

Existing operators must prepare both keys through their established root `.env`
configuration process before adopting a verified release with the required-value
production model. Missing or explicitly
empty values fail interpolation for any selected command that renders that
model, not just startup. Through the self-host wrapper this appears as
`selfhost-storage: model resolution refused` on every verb, including `status`,
`logs`, `stop` and `down`, until both keys are present and nonempty. The installer remains fresh-only: do not rerun it to
replace an existing file or source dotenv as shell.

The control-plane in this source tree already parses both keys at process
start and enforces account budgets when enabled is `true`. With a key absent
from its environment it falls back to enabled and scale 100. The fresh installer
writes `false` and `100`, so enforcement stays off until an operator sets
`true`. Enabled accepts only lowercase `true` or `false`;
scale accepts canonical unsigned decimal 25..400, without spaces, signs, leading
zeros or fractions. Explicit empty is invalid, and scale is validated even when
disabled. An invalid nonempty value stops the control-plane at startup.
Select explicit `false` while activation prerequisites remain unmet;
verify the target release actually delivers that setting to the process. A key
in root `.env` alone does not prove container-environment delivery.

The existing selected-self-host helper clears inherited shell values for both
keys before Compose reads root `.env`. Ambient values cannot override or fill
in missing durable values on that path. Run the wrapper directly, as
`infrastructure/deploy/concord-selfhost <verb>`, not as `bash concord-selfhost`.
Its shebang starts Bash with `-p`, so shell functions and `BASH_ENV` exported
by the calling environment cannot replace the commands that clear those values.
Direct raw Compose retains its normal shell precedence. Base-only development has no new required budget mapping.
Compose checks presence only: it forwards nonempty values unchanged, including
explicit `false` and invalid nonempty grammar. The budget-capable runtime owns
semantic validation; a successful render proves neither valid runtime settings
nor delivery to a running process. Use the reviewed target-release procedure
to apply the prepared configuration and verify the actual process environment.

Activation requires the target release's configuration wiring, compatible
server/Admin metrics reader and storage catalog, compatible released clients
and validated admission floors, supported handling of existing connections,
and the reviewed workload and security evidence. Do not derive a client floor
from a repository package version. Record evidence for
the exact candidate using the [acceptance template](selfhost-public-acceptance.md).

For a budget-capable release's disable/rollback procedure, retain both keys and
a valid scale, and verify delivery of `WS_EVENT_BUDGET_ENABLED=false`. Disabling
preserves the original ingress, content and renewal guards. Retain Redis budget
debt and the compatible Admin reader and metrics storage catalog during binary
rollback; never flush or delete budget keys to restore allowance. Follow the
verified target release's procedure for applying configuration; this snapshot
supplies no restart or deployment authorization.

## TLS

Run the certificate provisioning command printed by the installer before you install the Concord Voice virtual host. For Let's Encrypt, nginx's default site must already answer on port 80: run `sudo systemctl enable --now nginx` first. Check the email address in the printed command and replace it if nobody reads that mailbox. Then check that [automatic renewal](self-hosted-tls.md#letsencrypt-acme-for-domain-holders) is on. Keep self-signed certificates on a trusted local network. Before public use, verify certificate issuance, renewal and Desktop system-CA trust separately.

## Service identity and client compatibility descriptor

Control-plane exposes the public pre-auth endpoint `GET /api/v1/service/descriptor` (rate-limited at 30 req/min/IP, `Cache-Control: no-store`). Existing `/api/v1/client/config` and `/api/v1/server/capabilities` remain available for older clients.

Optional environment variables (soft-defaulted; invalid non-empty values fail startup):

- `SERVICE_DISPLAY_NAME`: operator-chosen display name (1–64 chars, no control or bidi characters; default `"Concord Voice"`). Shown alongside the canonical origin; never grants trust.
- `CLIENT_MIN_IPC_CONTRACT`: optional minimum Desktop IPC contract (`0..1000000`, default `0` = unenforced). Distinct from SaaS's `SPA_IPC_CONTRACT`.
- `CLIENT_MIN_SPA_VERSION`: optional minimum stable `X.Y.Z` SPA version (default empty = unenforced).
