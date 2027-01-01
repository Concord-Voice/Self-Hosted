# Self-Host Release Build

This runbook covers building and attesting a self-host bundle. Pushing a tag
does not publish anything. A published release is not a supported install
until it passes the fresh-host acceptance in
[selfhost-public-acceptance.md](selfhost-public-acceptance.md): v0.3.0 was
published before that acceptance, so its docs say install is unsupported.

The original unpublished tags for `v0.4.0`, `v0.4.1-beta.1`, and `v0.4.1`
were unsigned. Their original archive assets carry verified GitHub build
attestations. The [version-tag ruleset](https://github.com/Concord-Voice/Self-Hosted/rules/26588514)
protects version refs from updates and deletion. **Publish Self-Hosted**
checks the verified asset digests and leaves the Git tag in place.

## Authenticated broker release checks

Record fresh installation, upgrade and rollback for the exact release pair on an isolated host. Check the Ed25519 and P-256 prerequisites, run the printed root provisioning command, then run `up` and `health`. Confirm the broker has no published host ports. Verify the separate service identities, test a voice join, reconnect and terminal event, and repeat after leaf renewal. A long broker outage can cause a short burst of `origin_proof` rejections as expired events arrive. Verify that current heartbeats and joins converge after recovery.

For a schema downgrade, stop new writers and drain stamped participants first. Archive and clear remaining terminal records only after confirming they are no longer needed. The migration refuses to discard either form of state. Rehearse rollback with the previous release, its pre-upgrade backup and the saved broker volume. Record public ingress, TURN and client compatibility separately. Earlier release results below do not cover this cutover.

### Managed deployment prerequisite

The self-host helper owns only the installation environment. A managed deployment must first provision the broker CA, four service leaves and three NKeys through its own configuration writer. Keep automated managed rollout paused until both environment files carry the certificate directory, four TLS revisions, three public keys, three seeds and the bus keyring. The controller compares raw Compose entries with the shell-quoted values before a production rebuild or fresh start. A mismatch stops the operation. Test both a successful render and a rejected mismatched pair before enabling rollout.

## v0.4.0 publication decision

**2026-12-02 — PUBLISHED.** The immutable [v0.4.0 release](https://github.com/Concord-Voice/Self-Hosted/releases/tag/v0.4.0)
points to `1cc26055545ff8d9d50b6e245a01c03069db10cc`. Its archive SHA-256 is
`7f62956e28639885bd5b4ad924756c9425a3590547121a651624a3a536e90f00`.
The [protected KVM run](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46990619839)
passed on that archive. The [maintainer acceptance receipt](https://github.com/Concord-Voice/Self-Hosted/issues/74#issuecomment-7362976816)
records the local and temporary-tunnel scope and the remaining public-host,
client and migration/recovery checks. Use the [current operator guidance](selfhost-quickstart.md)
with the published archive. v0.4.1 and v0.4.1-beta.1 remain separate release decisions.

### Historical v0.4.0 draft hold

**2026-12-01 — HOLD.** The first official release is v0.4.0 from the
approved cumulative source on protected `main`. Keep it unpublished until the
new signed tag, its exact attested archive, and the
[#74](https://github.com/Concord-Voice/Self-Hosted/issues/74) acceptance
receipts agree. v0.4.1 and v0.4.1-beta.1 remain unpublished and require
separate release decisions.

The original v0.4.0 tag and draft are held as historical evidence. Before
replacing that unsigned tag, preserve and verify its exact identity and
evidence. Use the reviewed rule change scoped to that one unpublished tag
and restore the normal tag protection immediately after replacement.
Keep the original draft in place during exact-archive acceptance. Treat any
instance installed from a later draft as a separate rehearsal host. The
predecessor for v0.4.0 upgrade acceptance is v0.3.0.

- The original `v0.4.0` tag pointed to `6a7dd8fa15611ca1ba6ae2e6a1ad0c6d3ea963f2`.
- The SHA-256 of `concord-selfhost-0.4.0.tar.gz` is
  `eac78c0cd14f9bc2628214c5fd8bb5af225954c6243a9b7996a141fa240e7163`.
  The archive, manifest, checksums, and SBOM passed attestation verification
  against the tagged source. The archive payload matches the tagged tree.
  [Release build `46313946757`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46313946757/attempts/1),
  artifact `15330952877`.

| Acceptance check | Result |
|---|---|
| Fresh local Ubuntu 24.04 arm64 VM | Installer preflight passed, the noninteractive installer wrote a mode-0600 `.env`, and the selected Compose model passed the port check. Local certificate provisioning succeeded. Stock `nginx -t` rejected the generated hash table. The archive's TLS guard also refused the coturn model before any Docker containers or volumes were created. All 3,718 manifest files retained their bytes and modes. |
| Protected-main Ubuntu 24.04 amd64 acceptance | The workflow at `a69d038aa4c4ff9ddc75b11184093dc85b2ff970` verified the archive. Both VM attempts stopped during guest initialization, before the installer, and produced no validated acceptance artifact. [Attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46371826169/attempts/1) · [Attempt 2](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46371826169/attempts/2) |
| Ingress | The current VM's local HTTPS health connection was refused. A 2026-11-29 temporary Cloudflare tunnel previously resolved and served nginx health over verified HTTPS after a lab-only nginx setting. Public deployment DNS, direct ingress, certificate trust, and external TURN remain unverified. |
| Firewall and NAT | Guest UFW was active with the installer-listed rules and the VM's SSH rule. The Compose port check passed. Effective Docker firewall behavior, provider rules, NAT, and external listener verification remain open. |
| Supported update | Blocked. The packaged updater refuses the unpacked archive because it requires a Git checkout. The candidate ships with an empty update trust store, the tag is unsigned, and the packaged quickstart supplies no release-specific install or update procedure. |

The [public acceptance checklist](selfhost-public-acceptance.md) lists the
required observations. Retain sanitized configuration checks separately from
live host and provider observations in the private acceptance record. Bind
each observation to the archive digest.

The installer, ingress, and firewall receipts are retained in the private
release-evidence directory under `selfhost74-v0.4.0-2026-11-30`.

The original v0.4.0 archive cannot satisfy the client-pair gate. Its source
contains the media-frame v6 constant and predates the owned-server preview
introduced by [#297](https://github.com/Concord-Voice/Self-Hosted/pull/297).
Run client acceptance again on the corrected exact archive.

After the guest bootstrap fix, the protected Ubuntu retest reached the
installer and produced a validated failure receipt for the same archive.
[Retest `46471959338`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46471959338/attempts/1) · [Validated receipt `15403753787`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46471959338/artifacts/15403753787).

## v0.4.1-beta.1 publication decision

**2026-12-01 — HOLD.** Keep the beta in draft until
[#74](https://github.com/Concord-Voice/Self-Hosted/issues/74) passes.
Release-Ops verified the candidate and created the GitHub draft.

- Tag `v0.4.1-beta.1` points to `5a13ba1ec540fdfbd39c7d8c6040ba7864f9d768`.
- The SHA-256 of the official `concord-selfhost-0.4.1-beta.1.tar.gz` is
  `b9552f4fce742b71f40dc01960df4618a69a705029ca82dd74e993e8217e16e2`.
  The archive, manifest, checksums, and SBOM passed attestation verification
  against the exact tag, source SHA, and build attempt.
  [Release build `46478904623`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46478904623/attempts/1),
  [artifact `15406238483`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46478904623/artifacts/15406238483).
- An independent build from the tagged tree reproduced the uncompressed tar
  byte for byte at SHA-256
  `cd4e5d3e1924b17895b236be134c8e2a652396d4c14ffbdd4484e14813608048`
  and the manifest at SHA-256
  `d7edb729e978358854892cc1776a954152389b4e37dcd34a15493326847b1cb2`.
  Gzip output can vary across compressor builds. Bind acceptance evidence to
  the official compressed archive digest above.

| Acceptance check | Result |
|---|---|
| Protected-main Ubuntu 24.04 amd64 acceptance with KVM | The exact attested beta passed all 28 local checks, including the installer, rendered and live port posture, nginx routes, and the served TURN TLS leaf. The shipped wrapper passed health, scoped logs, stop/up and down/up with database row retention. Plain `down` preserved the named volumes. [Run `46692867357`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46692867357/attempts/1) · [Validated receipt `15513869830`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46692867357/artifacts/15513869830) |
| First protected-main Ubuntu 24.04 amd64 attempt | Failed at `render/port_posture` with `COMMAND_FAILED` after the host prerequisites and invalid installer input checks passed. The cause is unverified. The run recorded no runtime checks. [Run `46479359118`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46479359118/attempts/1) · [Validated failure artifact `15406789905`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46479359118/artifacts/15406789905) |
| Local Ubuntu 24.04 arm64 installer | The exact archive passed preflight, rejected invalid input, wrote a mode-0600 `.env`, and refused immediate reinstall without changing it. The VM initially had a DNS client occupying a required UDP port. Reserving the media UDP ranges for application listeners and releasing the existing DNS socket cleared the conflict. |
| Local runtime and Desktop | All seven services started on a 16 GiB VM. Verified nginx API and media signaling, media readiness protocol 4, and the served coturn TLS leaf. Two isolated dev clients selected Self-Hosted and reached sign-in. |
| Fresh local Ubuntu 24.04 arm64 lifecycle | A separate VM booted from a signed stock image with no existing containers, images, or volumes. With 12 GiB, Docker 29.9.3, Compose 5.5.0, and guest-only UDP reservations, the exact archive passed install, health, status, scoped logs, and STUN. The current protocol-4 observer verified local ingress and the served TURN TLS leaf. Both restart paths preserved the test database row. Plain `down` preserved all four named volumes. Final `down` removed all seven project containers and the observed media and TURN UDP mappings. The VM shut down. |
| Local same-version backup and recovery | A disposable clone of the passing baseline used the shipped wrapper to back up the exact beta. The backup matched its manifest and the encrypted off-guest copy verified. The wrapper restored the test PostgreSQL row and bundled MinIO object, rotated the signing secret, and returned healthy control-plane and media services. Earlier attempts on a reused rehearsal clone stopped at media readiness. The separate [local archive pair rehearsal](#local-archive-pair-rehearsal) covers the update to v0.4.1. |
| Local WebSocket budget configuration | The exact beta's bundled control-plane process received one `false`/`100` pair from the durable configuration despite conflicting launcher values. Isolated runs of the same image rejected invalid nonempty values. BYO storage was checked at render time. Public activation and rollback remain open. |
| Local firewall and temporary ingress | UFW was active with the documented rules and scoped SSH. IPv4 Docker DNAT carried the expected media and TURN ports. The app HTTP ports were loopback-only, and datastore ports were unpublished. A temporary Cloudflare hostname resolved publicly and returned both nginx and control-plane HTTPS health. The tunnel was stopped. |
| Local routed ingress and firewall | With default-deny UFW active in a disposable VM, an isolated routed peer verified the expected HTTP redirect, HTTPS API and media polling, STUN, and the TURN TLS leaf. SSH, direct application ports, and datastore ports were inaccessible from that peer. Media polling passed after the readiness check. The shipped teardown removed the guest stack. |
| Local authenticated TURN relay | The installed coturn accepted authenticated allocations over UDP and TCP. Each client transport carried three UDP test datagrams and replies with zero loss after the isolated peer gained a return route to coturn's original container address. The shipped coturn configuration stayed in use. |
| Local SMTP and API sign-in | Two synthetic accounts registered over verified nginx HTTPS, received codes over authenticated STARTTLS, confirmed email, and signed in with separate sessions. The disposable control plane used its original image and binary with a test CA mount and a hostname entry for the local mail sink. |
| Local signed Desktop pair | Two signed Desktop v0.4.1 ARM64 clients chose Self-Hosted in separate Ubuntu user sessions on the exact beta. Each trusted the guest-only CA, registered through Desktop, confirmed email through the local SMTP sink, and signed out and back in. After one client redeemed a one-use invite, both joined the same two-participant voice room and showed the E2EE indicator. The receiver detected five of five synthetic audio bursts in each direction and zero of five while each sender was muted. The guest was shut down and removed. |
| Desktop and pending-email preflight | Source review identified the earlier custom API and media origins that Desktop v0.4.0 and v0.4.1 exclude from the renderer connection policy. The beta's local password registration verifies email before issuing a session, and no qualifying legacy pending-email account was available. The public Desktop checks and the authenticated pending-email preview remain open. [Desktop review](https://github.com/Concord-Voice/Desktop/pull/206) |
| Public ingress and firewall | Awaiting reviewed ingress evidence and provider firewall, NAT, DNS, and external listener observations on a disposable public host. |
| Public lifecycle | Awaiting the remaining [public acceptance checks](selfhost-public-acceptance.md), including Desktop client checks and an archive update, backup, and recovery rehearsal. |

The local Desktop pair used the ARM64 package
`concord-voice_0.4.1_linux-arm64.deb`. Its detached Ed25519 signature verified
against the release key, and the package SHA-256 was
`440b691b617c512b0643dc3dcb4e23b3a4af00c0204de634ffb31daa6eddd8b2`.
The retained private receipt is `ubuntu-arm64-packaged-desktop-pair.json`
with SHA-256 `0d8be325125d5ee1ca082576bbcbb9576b7f022284e50e94b61f5371b4042c23`.
The test CA was trusted in Ubuntu, Node, and each client's Chromium trust
store. Public system-CA trust and the selected ICE paths were unobserved.

The protected retest of the same beta archive used workflow source
`d4481d90612d7d2d42df2376cfb22b564fdd474b` after
[#499](https://github.com/Concord-Voice/Self-Hosted/pull/499) and
[#500](https://github.com/Concord-Voice/Self-Hosted/pull/500). Host and tool
checks and the invalid-answer check passed. The valid install reached the
then-current 30-second limit and recorded `render/installer_timeout` with
`COMMAND_FAILED`. The run ended before runtime checks. Public checks remain
unverified. [Retest `46501622254`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46501622254/attempts/1) · [Validated failure artifact `15419862394`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46501622254/artifacts/15419862394)

With the 180-second installer limit and 12 GiB guest, the protected retry of
the same attested beta archive passed the valid install, capacity, port posture,
coturn mount, and local render and preparation checks. Both attempts used
workflow source `68115acbd7c91833702bf2872e3ee2aedb683c74` and failed at
`observe/startup_dependencies` with `COMMAND_FAILED`. The cause remains
unverified. The validated receipts are retained privately and bind both results
to release build `46478904623`, attempt 1, and the source SHA and official
archive digest above. The first receipt came from artifact `15423019884`.
[Retest `46511340810`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46511340810/attempts/1) · [Attempt 2](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46511340810/attempts/2) · [Validated attempt 2 artifact `15424992633`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46511340810/artifacts/15424992633) · [Guest profile #501](https://github.com/Concord-Voice/Self-Hosted/pull/501)

Two runs of the same archive using workflow source
`44c20abe30a03499c588d1389d3d4f6d6ad018fb` passed the installer, Compose
checks and missing-TLS refusal. Both failed during the subsequent local
certificate provisioning command, recorded as `render/coturn_mount` with
`COMMAND_FAILED`. The receipts did not distinguish a deadline exit from
another command failure. Both runs stopped before nginx activation and
dependency startup. [First validated receipt `15430318249`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46527175513/artifacts/15430318249) · [Second validated receipt `15431917725`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46529334283/artifacts/15431917725)

With the expanded TLS provisioning allowance, protected run `46541297973`
passed local TLS preparation and stock nginx activation for the same archive.
It then stopped at `observe/startup_dependencies` with `COMMAND_FAILED`.
In a local Ubuntu amd64 rehearsal of the same archive, the same last stage
marker preceded the shipped lifecycle guard refusing a fallback deployment
lock created with mode `0664` under login umask `0002`. The local rehearsal
identified the lock mode directly. The protected receipt only names the
startup stage. [TLS harness fix #504](https://github.com/Concord-Voice/Self-Hosted/pull/504) · [Validated protected receipt `15436678982`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46541297973/artifacts/15436678982)

Protected retest `46553385894`, attempt 1, used workflow source
`efe64fab40fca9c8bf805943a9cc64c54bd0c3ce` and the same attested beta archive.
The installer, rendered port checks, local TLS provisioning, and stock nginx
activation passed. Startup advanced past the previous dependency-stage halt.
The receipt records `observe/startup_mp_liveness` as the last startup phase
and `observe/startup_timeout` when the shared guest budget expired. Media-plane
state and the cause remain unverified for that attempt.
[Protected retest](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46553385894/attempts/1) · [Validated receipt `15450608535`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46553385894/artifacts/15450608535)

Protected retest `46587547482`, attempt 1, tested the same attested beta archive
using workflow source `8b8362e989a1420402abcea3a1323d51d028c3ac`. Ten host, tool,
and preparation checks passed. The shared startup budget expired with the
media image build as the last reported phase. The receipt records
`observe/startup_mp_build` and `observe/startup_timeout`. The exact command at
timeout remains unverified for that attempt.
[Protected retest](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46587547482/attempts/1) · [Validated receipt `15466369064`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46587547482/artifacts/15466369064)

Protected retest `46615176310`, attempt 1, used workflow source
`0d78b335106829619c62230f19dd0e8f8ef8b43c` for the same attested beta archive.
Ten host, tool, and preparation checks passed. Startup exhausted its budget
with media image build as the last reported phase and `npm ci` as the last
recognized BuildKit progress line. The receipt records `observe/startup_mp_build`,
`observe/startup_mp_progress_npm_ci`, and `observe/startup_timeout`. The active
command and cause at timeout remain unverified for that attempt.
[Protected retest](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46615176310/attempts/1) · [Validated receipt `15484712905`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46615176310/artifacts/15484712905)

The successful KVM retest ran protected workflow source
`34bc89c1b200992354f1b57ecb57817b27a58f0c` with Docker 29.9.2 and Compose
5.5.0. The downloaded receipt matched all 13 expected identity fields for
the beta build and protected workflow attempt. Its `evidence.json` SHA-256
is `36ff5de50e2c4e30b0f67c3a06f6d38933886c5c5b61ad9a30b9c321892f98b4`.
The receipt records `public_checks` as `UNVERIFIED`. The beta's publication
decision remains HOLD under [#74](https://github.com/Concord-Voice/Self-Hosted/issues/74).

The beta evidence is retained in the private release-evidence directory under
`selfhost74-beta-readiness/v0.4.1-beta.1`.

## v1.0.1 acceptance

**2027-01-01: PASS; published.** Protected acceptance
[run `53121390393`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/53121390393)
tested the attested v1.0.1 archive from build `53121130277` (commit
`3c5bc31d5662facb27721fafb192609d0847a238`) on KVM. The fresh-host
receipt holds 32 rows and the upgrade receipt from v0.7.2 holds 26, all `PASS`. The
upgrade lane makes a v0.7.2 backup, updates, and checks the record counts, the
database roles and a second `up`. It does not set up the backup key, make a v1.0.1
backup, restore a backup or go back to v0.7.2.
All ten acceptance runs on this archive passed in both lanes. Release-Ops Publish
Self-Hosted published it from verify run `53121266861`. The published archive has
SHA-256 `f33f6e17a207da4ffb49b5a7a4f2ae6ae1211ff05780ac7faec52ee883b9af72`.

The same archive was also tested on a small public test server. The update
and the repeated `up` runs were made as a user in the `docker` group, without
`sudo`. Setting up the backup key and the restore need root.

- The update from v0.7.2 with its data kept: the first `up` took about 8 minutes.
- Three repeated `up` runs with nothing changed: about 11 minutes each.
- The backup key set up and confirmed, and an encrypted backup made and read back.
- A restore of that backup on the same server (about 6 minutes), then `up`. An account
  added after the backup was gone, and the older account could still sign in.
- `stop`, then `up` (about 8 minutes).

Builds from just before the release also passed there: calls with two Linux desktop
apps, directly over UDP and through the TURN relay over TCP 3478 and TLS 5349, and a
restore that was interrupted and then repeated.
With v0.7.2 or earlier builds, these passed: certificates issued for a public name, a
dry run of their renewal, public HTTPS, and a call through the TURN relay over UDP 3478.
None of these checks was repeated on the v1.0.1 archive.

Not tested: a restore on a different server, going back to v0.7.2, email sign-up and
email change, and the first deletion of a large number of records older than 45 days.
Calls across the internet between two homes, and packaged Windows and macOS apps in a
call, were not tested either.

v1.0.0 is tagged and was never published. Its fresh-host lane passed in all 20 runs,
but its upgrade lane failed in 4 of them. One of the four recorded the failing step: a
second, unchanged `up` without root rights, which stopped while voice kept running. The
run did not print the cause. It is likely the fault that was then measured on the test
server: in 1 of 20 control plane restarts on v1.0.0, the check before the voice stop
refused for 5 seconds, because the voice server had not reconnected to the control plane
yet. v1.0.1 waits up to 30 seconds for that connection (#998), and its check passed in
that same round. None of the three repeated `up` runs on v1.0.1 needed the wait.

## v0.7.2 acceptance

**2026-12-31: PASS; published.** Protected acceptance
[run `52896743677`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/52896743677)
tested the attested v0.7.2 archive from build `52893102151` on KVM. The fresh-host
receipt holds 32 rows and the upgrade receipt from v0.6.0 holds 25, all `PASS`. The
upgrade lane makes a v0.6.0 backup, updates, and checks the record counts and a
second `up`. It does not restore the backup or go back to v0.6.0. Release-Ops
Publish Self-Hosted published it from verify run `52893250705`. The published
assets have the digests in the receipts.

Both lanes cover the guest only. Public ingress, internet TURN and media UDP,
and ACME issuance and renewal were not tested.

The same files passed the fresh-host lane in runs `52893257378` and `52893259596`,
but the upgrade lane failed there. Run `52893259596` and the second attempt of
`52893257378` stopped at v0.6.0's own `stop`, before any v0.7.2 code ran. v0.6.0
stops waiting for the voice ports to close after a fixed time that a slow host can
exceed. The first attempt of `52893257378` left no evidence, so its cause is
unknown.

v0.7.0 and v0.7.1 are tagged and were never published. The v0.7.0 fresh-host lane
failed because the installing user could not read the broker files (fixed in
#972). The v0.7.1 fresh-host lane failed in four of four runs, three times at the
voice server's start and once at `stop`, because Docker needed more time for the
2,000 voice ports than the wrapper and the test allowed (fixed in #975).

The v0.7.2 tag points to `af39d02a551ff2a19f2053f56ba4b0add19fa4cd`. Its archive has
SHA-256 `066d976858ed290fea8f554a64262e44a89a7f2d5b647abcbc6973b395394ab5`.

## v0.6.0 acceptance

**2026-12-23: PASS; published.** Protected acceptance
[run `51309501297`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/51309501297)
tested the attested v0.6.0 archive from build `51309164648` on KVM. The fresh-host
receipt holds 31 rows and the upgrade receipt from v0.5.0 holds 24, all `PASS`, on
the first attempt. The upgrade lane updates, then rolls back and restores the v0.5.0
backup. Release-Ops Publish Self-Hosted published it from verify run
`51309404498`. The published assets have the digests in the receipts.

Both lanes cover the guest only. Public ingress, internet TURN and media UDP,
and ACME issuance and renewal were not tested.

## v0.5.0 acceptance

**2026-12-17 — HOLD.** Protected acceptance
[run `50180038471`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/50180038471/attempts/1)
tested the attested v0.5.0 archive from build `50178313824` on KVM. Both lanes
failed at a stop call. The fresh-host lane passed install, startup and
observation, then recorded `lifecycle/stopped_health` with `COMMAND_FAILED`
when `concord-selfhost stop` failed. The upgrade lane passed the v0.4.0 install,
seed and backup, then recorded `upgrade/archive_switch` with `COMMAND_FAILED`
when the installed v0.4.0 `stop` failed. The receipts carry no exit code or
cause, so both causes remain unverified.

Since this revision, a failed `stop`, `down` or `status` call in the lifecycle
or upgrade stage adds one diagnostic row ahead of the failing assertion:
`wrapper_<verb>_<cause>`. The cause is `timeout` for exit 124, the controller
prefix of the last stderr line from a fixed list (for example
`voice_enforcement_rollout` or `managed_egress`), `docker_daemon`, `compose`,
or `other`. The row never carries the output itself. Rerun acceptance on the
same build to read the cause before deciding on a fix.

**2026-12-18 — still HOLD.**
[Run `50222610790`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/50222610790)
repeated the test on the same build with those rows. The fresh-host lane
passed, including `lifecycle/stopped_health`, so the first fresh-host failure
did not recur. The upgrade lane again recorded `upgrade/archive_switch` with
`COMMAND_FAILED`, but with no `wrapper_` row: `stop`, `down` and `status` did
not fail. The failing command is one of the switch's file steps: the `.env`
copy into the new tree, or one of the two `mv -T` moves. The earlier reading of
the first upgrade failure as a failed `stop` was not supported by its receipt.

Since this revision, a failed file step of the switch adds one diagnostic row
ahead of `archive_switch`: `switch_<step>_<cause>`. The step is `env_copy`,
`move_prior` or `move_candidate`. The cause is `timeout` for exit 124, a fixed
class of the error text at the end of the last stderr line
(`permission_denied`, `not_permitted`, `missing`, `exists`, `cross_device`,
`read_only` or `busy`), or `other`. The row never carries a path or the output.

**2026-12-18, second rerun — still HOLD.**
[Run `50367853482`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/50367853482)
repeated the test on the same build with the switch rows. The fresh-host lane
passed again. The upgrade lane again recorded `upgrade/archive_switch` with
`COMMAND_FAILED` and no `switch_` or `wrapper_` row. A switch command that
exits with a nonzero status always adds one of those rows, so the failing
command produced no exit status at all: it could not be started, or its output
was not valid UTF-8 and could not be read. The harness reports both as exit 127.

Since this revision, a switch command that produced no exit status adds the
same `wrapper_<verb>_<cause>` or `switch_<step>_<cause>` row, with a cause taken
from the exception only: `launch_missing`, `launch_denied`, `launch_notdir` or
`launch_oserror` when the command could not be started, `output_undecodable`
when its output could not be decoded, `run_deadline` when the run deadline
passed while it ran, and `unstarted_other` otherwise.

**2026-12-18, third rerun — PASS; published.**
[Run `50383033329`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/50383033329)
repeated the test on build `50178313824` with the harness from
[#733](https://github.com/Concord-Voice/Self-Hosted/pull/733). Both lanes passed:
the fresh-host receipt holds 31 rows and the upgrade receipt 24, all `PASS`.
The harness changes since the first failure only add diagnostic rows, so the
two earlier `archive_switch` failures were not reproduced and their cause is
unknown. If a later run fails there, its new row names the cause. Release-Ops
Sign Self-Hosted published v0.5.0 from verify run `50178523362`.

## v0.4.1 publication decision

### Reviewed replacement for the permissions patch

Prepare the patched 0.4.1 from the protected main commit containing rank-aware
voice enforcement, capability advertisement, VERSION and its matching changelog.
The December 1 candidate remains on hold. Before changing its ref, preserve
the annotated tag object `9cf1d70ae129d1e7128bd92ddd1d06b4e14a91f9`,
its peeled commit, the archive and attestations, and the acceptance receipt
identified below. Verify the preserved copies against the original digests.

Use the reviewed, single-tag procedure from the
[v0.4.0 replacement](#historical-v040-draft-hold). Confirm the live ref still
matches the preserved object before the change. Restore and verify tag
protection, then read back and verify the replacement signature and commit.
Run fresh-host acceptance on the new attested archive and rehearse the update
and recovery from the published v0.4.0. Record both receipts against the new
archive digest before the separate publication decision.

**2026-12-01 — HOLD.** Keep the stable v0.4.1 draft on hold. Each candidate
requires its own protected acceptance and reviewed public evidence under
[#74](https://github.com/Concord-Voice/Self-Hosted/issues/74).

- Tag `v0.4.1` points to `3ec97651ba53ab5b8a4d0d9d77e680c28062cddf`.
  The official archive SHA-256 is
  `32c9bd1e0d4b8171584d201a585cb1ec69495fd8f9a8568e4a44545b6ebb2ffd`.
  [Build `46567093659`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46567093659/attempts/1) · [Artifact `15447778959`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46567093659/artifacts/15447778959).
- The exact archive passed host, installer, Compose, and local TLS preparation
  checks. The guest exhausted its startup budget with the media-plane image
  build as the last reported phase. Its receipt records
  `observe/startup_mp_build` followed by `observe/startup_timeout`. Public
  checks remain unverified.
  [Run `46567377272`, attempt 1](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46567377272/attempts/1) · [Validated receipt `15457208564`](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46567377272/artifacts/15457208564).
- The Media Plane production lockfile in all three held archives pins
  Engine.IO `6.6.11`. The patched dependency entered `main` after the tags
  were created.
  [Dependency fix #520](https://github.com/Concord-Voice/Self-Hosted/pull/520).

### Local archive pair rehearsal

In a disposable Ubuntu 24.04 arm64 VM, the attested `v0.4.1-beta.1` install
backed up its data, then upgraded to the attested `v0.4.1` archive at the
original path. All four build assets for each release passed attestation
verification. Both archive payloads matched their tagged trees. The host copy
of the encrypted backup matched the guest export's SHA-256.

The stable install used its pinned MinIO image and retained clean schema 209,
all four named volumes, a test PostgreSQL row, and a MinIO object. After the
test changed the row and object on stable, the exact beta's restore recovered
their original values, rotated the JWT secret, and preserved the other
environment bytes. The restored beta passed local health and ingress checks.
The shipped teardown and VM removal were verified.

The private release-evidence directory retains
`selfhost74-beta-readiness/local-beta-to-stable-archive-update-recovery.json`
and the matching pair provenance. The rehearsal covers this same-schema pair.
Public-host recovery, client sign-in after recovery, and the migration-bearing
upgrade from v0.3.0 remain open.

## Future #861 and #862 release prerequisite

The #861 and #862 work is approved only for staged implementation. No current
tag may advertise account-history Keep or Purge, recovery replay or evidence
retirement as available. Before a separate release and activation decision,
require isolated proof of the independent journal and injected outcome witness,
generation-specific file disposal, timer and cache invalidation, failed-cleanup
handling, scoped holds, copy lineage, recovery quarantine and compatible legacy
readers. Require actual service, worker, operator, live-store and client
evidence. An archive, migration, API description, disabled capability or
successful backup rehearsal does not satisfy any of those prerequisites.

## What the tag builds

`.github/workflows/release.yml` runs on a `v*` tag push. It:

1. Runs the IOC supply-chain scan.
2. Runs `scripts/release/check-release-tag.sh`. The tag must be `v` plus the
   root `VERSION` file. Use `X.Y.Z` for a stable release or `X.Y.Z-beta.N` for
   a beta, with `N` a positive integer. The version can contain up to 32
   characters. The tagged commit must be on `main`.
3. Exports the tracked files at the tagged commit with `git archive`, then runs
   `scripts/release/selfhost-bundle.py build` and `verify`. The outputs are
   `concord-selfhost-<version>.tar.gz`, `selfhost-manifest.json` and
   `SHA256SUMS`. The tar payload is deterministic, with sorted paths, owner 0:0, modes
   0644/0755, and the commit time as every member's mtime. The attestation
   identifies the compressed archive produced by the release build. The manifest
   (`selfhost-bundle/v2`) records the version, tag, source SHA and the SHA-256
   of every file.
4. In a separate job with no `id-token`, scans the same exported tree with
   syft (pinned by version and SHA-256) and writes a CycloneDX JSON SBOM,
   `concord-selfhost-v<version>.cdx.json`. Dev dependencies are included,
   because the bundle ships every lockfile whole.
   `scripts/release/check-selfhost-sbom.py` then fails the run unless the
   SBOM lists every npm package locked in a `package-lock.json` and every Go
   module a `go.mod` requires, at the locked version, and that its metadata
   names `concord-selfhost` at this version. The SBOM covers npm and Go only:
   Python tooling under `.github/` and container base images are not checked.
   The job uploads it as the intermediate artifact `selfhost-sbom`. The bundle
   job runs the same check again with its own tree and copy of the script
   before it adds the SBOM, because the SBOM job ran third-party code.
5. Uploads the bundle files and the SBOM as artifact
   `concord-selfhost-v<version>` and attests the build provenance of each
   file. `SHA256SUMS` lists only the archive and manifest. Release-Ops requires
   the SBOM at the top of this artifact and attaches it to the release as an
   asset.

The workflow holds no credential and never creates a release.

## Cutting a release build

Use [self-host archive update and recovery](selfhost-archive-update.md) to
rehearse and record the exact prior and target pair for the update gate.

1. Merge the `VERSION` change and its `CHANGELOG.md` section to `main`.
2. Dispatch **Sign Self-Hosted Tag** from protected Release-Ops `main` for the
   exact Self-Hosted `main` commit. The protected workflow signs as the
   organization release identity. Verify the
   signed annotated object using the protected Release-Ops public key pin.
   The Publisher App writes the authorized ref. Confirm the remote tag object
   and commit, and verify the signature again after readback. Release-Ops
   verifies that object before publishing the archive. The pinned verifier
   lives in Release-Ops. The
   [v0.4.0 draft hold](#historical-v040-draft-hold) records the historical tag replacement.
3. The Release Trigger App reports the successful build to Release-Ops
   **Verify**. For a new tag with no release record, Verify checks each file's
   attestation at the tag and SHA and opens a draft release. For the first
   official v0.4.0, Verify initially refused because the earlier draft still
   existed. Acceptance used the corrected build's attested artifacts.
4. Record the acceptance evidence and decision. Confirm one draft with the
   matching attested SBOM. Dispatch **Publish Self-Hosted** in Release-Ops
   only after these checks pass. The publisher verifies the uploaded asset
   digests and publishes a beta as a GitHub prerelease.

## Checking a bundle by hand

`selfhost-update.sh` accepts only SSH-format release tag signatures
(`-----BEGIN SSH SIGNATURE-----`) verified against
`infrastructure/deploy/release-signers`, and refuses OpenPGP or X.509 tag
signatures before invoking `git verify-tag`.

```bash
git archive --format=tar <sha> | tar -x -C /tmp/tree
python3 scripts/release/selfhost-bundle.py verify --public-tree /tmp/tree \
  --archive concord-selfhost-<version>.tar.gz \
  --manifest selfhost-manifest.json --sums SHA256SUMS
gh attestation verify concord-selfhost-<version>.tar.gz --repo Concord-Voice/Self-Hosted \
  --signer-workflow Concord-Voice/Self-Hosted/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
# The SBOM: same attestation check, then the completeness check.
gh attestation verify concord-selfhost-v<version>.cdx.json --repo Concord-Voice/Self-Hosted \
  --signer-workflow Concord-Voice/Self-Hosted/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
python3 scripts/release/check-selfhost-sbom.py --sbom concord-selfhost-v<version>.cdx.json --tree /tmp/tree \
  --version <version>
```

## Bumping syft

`SYFT_VERSION` and `SYFT_SHA256` in the `sbom` job of `release.yml` pin syft.
To move them, pick a release at least 14 days old and verify its
`syft_<version>_checksums.txt` against `syft_<version>_checksums.txt.sigstore.json`
with `cosign verify-blob --bundle`, requiring the signer
`https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main`
and the issuer `https://token.actions.githubusercontent.com`. Then take the
`linux_amd64` SHA-256 from that file. A digest that only matches the same
release's asset list proves the bytes did not change, not that the release is
genuine.

## Failures

The version-tag ruleset also protects failed candidates. An eligible tag has
an unused name that matches `VERSION` at the intended protected `main` commit.
Keep the failed candidate on hold if its tag is already present. Use the
version and changelog procedure above when preparing an unused version.

| Symptom | Cause | Action |
|---|---|---|
| `tag vX does not match VERSION Y` | The tag and `VERSION` differ | Hold the candidate. Check the intended release version against `VERSION` at the exact `main` commit before cutting an eligible tag. |
| `<sha> is not on main` | Tagged a branch commit | Hold the candidate. Check that the intended source commit is on protected `main` before cutting an eligible tag. |
| `VERSION must be one X.Y.Z or X.Y.Z-beta.N line` | `VERSION` uses an unsupported format or exceeds 32 characters | Fix `VERSION` through a PR. |
| `<file>.cdx.json: missing npm …` or `missing golang …` | syft did not catalog a locked package (a syft upgrade or a config change) | Hold the candidate. Fix the syft version or options in `release.yml` through a PR. The next eligible tag must include the merged fix. |
| `cannot check: … replace is not modelled` or `lockfile version … is not 2 or 3` | A `go.mod` `replace` or an old lockfile in the tree | Extend `check-selfhost-sbom.py` to model it, through a PR. |
| `sha256sum: WARNING: 1 computed checksum did NOT match` in the SBOM job | The syft download does not match the pinned checksum | Do not change the checksum to the new value. Check the syft release, then pin a version and checksum through a PR. |
| `selfhost bundle refused: unsafe payload type/link` | A tracked symlink or special file | Remove it from the tree through a PR. |
