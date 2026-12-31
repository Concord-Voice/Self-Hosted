# Self-host public acceptance checklist template

This is an **uncompleted template**, not an evidence ledger or release authorization. Do not enter completed observations here: this file may be published. Keep actual reviewed manual and ingress records exclusively in the private release-evidence directory. Never include credentials, certificate/key bytes, raw logs, raw Compose environment, host addresses, user data or identifying customer details.

Publication remains **BLOCKED** until exact-public-bundle local acceptance, every required manual observation and the reviewed ingress contract are established. Earlier source-checkout CI and synthetic fixtures do not authorize a public bundle.

**Current record:** This template records no accepted run. [Self-Hosted #74](https://github.com/Concord-Voice/Self-Hosted/issues/74) requires exact-archive fresh-host evidence. Publication also requires the reviewed ingress contract and the public-host observations below.

## Candidate identity template

For Self-Hosted's independent `v*` release channel, retain the version, immutable tag, full source SHA, exact archive SHA-256, build run and attempt, build artifact ID, and the protected acceptance workflow SHA, run and attempt. Include the manual revision, attester and date, and the reviewed ingress contract and proof reference in the private evidence record. All lanes must identify the same verified archive.

The candidate also requires two client-contract observations from that installed
archive: a Desktop v0.4 client joins media with frame-crypto version 6, and a
legitimately authenticated pending-email account receives its owned-server
erasure preview. Source tests, exported-tree inspection and archive parsing are
preflight only; they cannot substitute for either runtime observation.

The acceptance workflow checks the path, mode and byte inventory against the archived Git tree with the verifier from protected `main`. It independently verifies the provenance of the archive, manifest, checksum list and SBOM and binds each file to the successful release build attempt.

## Lane 1: Local fresh-host acceptance

Routine PR CI runs the installer, wrapper, certificate and acceptance-validator contract tests. Dispatch the exact-archive workflow on protected `main` after the official release build succeeds. Supply the numeric ID of that build.

```bash
gh workflow run selfhost-release-acceptance.yml --repo Concord-Voice/Self-Hosted \
  --ref main -f build_run_id=BUILD_RUN_ID
```

The job verifies the official build and prepares a fresh Ubuntu 24.04 guest from a signed cloud image. It uses software virtualization (TCG) by default on the GitHub-hosted Linux runner and allows up to 150 minutes for the guest lifecycle. The guest gets 12 GiB of memory. Its launcher checks available memory before starting and reserves 2 GiB for the runner. GitHub credentials and the runner checkout stay outside the guest. Its dedicated network policy allows public dependency downloads and denies guest access to runner-local services. A failed prerequisite leaves the release gate open. The workflow retains only the bounded evidence JSON from the acceptance runner.

To use hardware virtualization, add `-f guest_accelerator=kvm` to the dispatch above. This mode requires the GitHub-hosted Ubuntu runner to expose the existing KVM device. The launcher gives the QEMU process tree access through the device's existing group and keeps the same isolated identity, QEMU sandbox, firewall and deadlines. Verify the selected mode in the installation step output. A KVM prerequisite or launch failure leaves the gate open. A qualifying result requires the protected run to succeed and its validated receipt to match the exact archive.

Before package installation, the isolated guest reserves media UDP ports 40000–41999 and TURN relay UDP ports 49152–49252 from automatic local port assignment. It preserves any existing reservations and verifies the result. The installer still checks for sockets that already occupy required ports. The workflow records this as guest preparation. Provider firewall and external listener checks require the public evidence below.

| Required assertion | Template status | Next action |
|---|---|---|
| Fresh Ubuntu admission, prerequisite floors, capacity, exact selected Compose model and installer | UNVERIFIED | Review actual exact-bundle fresh-host run and safe artifact. |
| Required public security-log helper and guarded refusal/preparation | UNVERIFIED | Confirm the shipped helper, not a managed provisioner, was exercised. |
| Certificate delivery metadata | UNVERIFIED | Inspect the separate delivery check. |
| Selected coturn container's served leaf and local TLS handshake | UNVERIFIED | Inspect actual served-leaf check separately from delivery. |
| Local service health, nginx routes, rendered/live bindings | UNVERIFIED | Review the actual checks; do not infer external reachability. |
| Wrapper stop/up and down/up retention of the synthetic database row | UNVERIFIED | Establish only the tested named-volume retention scope. |
| WebSocket budget configuration preparation and delivery | UNVERIFIED | Verify the fresh writer emits exactly one false/100 pair, existing-install preparation preserves the current configuration owner, and the production model requires both keys and forwards their exact strings only to control-plane in bundled and BYO models. Verify selected-helper root-file authority despite conflicting ambient values, then verify the target candidate's actual process environment. Writer or render tests alone do not establish live delivery or activation. |

Record configuration-only render evidence separately from process observations.
For the production, bundled and BYO models, check explicit true/false and scales
25/100/400, named missing/empty-key refusals, and unchanged unrelated topology.
Exercise the actual selected-self-host helper with conflicting ambient values
and with missing/empty durable values: root `.env` remains authoritative on that
path, while direct raw Compose retains normal shell precedence. The helper's
bounded refusal need not expose the missing key name. Nonempty invalid grammar
can render unchanged; runtime parser evidence must establish its rejection.
Keep rendered configuration and synthetic credential-bearing output private;
retain only sanitized assertions in the evidence record. These checks add no
operator observation to this template.

For the independent release channel, review the `selfhost-bundle-acceptance/v3` evidence and verify its build and acceptance identities against GitHub. A qualifying run must complete the installer and lifecycle checks for the exact archive on protected `main`. Older source and mirror profiles retain their historical meanings. The loopback TLS, ingress and database readback in this job cover the guest only. Public reachability, system-CA client trust, backup and recovery each require the observations below.

Guest preparation stops the default nginx started during package installation. The v3 run installs the generated vhost and uses the stock nginx configuration for syntax, activation, reload, TLS and route checks.

The v3 guest runs `umask go-w` before invoking the acceptance harness. Ubuntu user-private-group login shells can inherit `0002`, which makes the packaged fallback deployment lock group-writable on first creation. The shipped lifecycle guard rejects that mode. The guest prevents group and other write permissions on newly created files and preserves stricter inherited settings. The archived ownership and lock checks still apply.

## Manual public-host lane

For every private observation, record exact candidate identities, date, attester, safe host label, named procedure/result and sanitized proof reference. Review actual cited proof; a self-declared status cannot prove itself.

| Required observation | Template status | Procedure |
|---|---|---|
| Public DNS | UNVERIFIED | Check apex/api/media/turn from an independent resolver and compare intended host. |
| ACME issuance | UNVERIFIED | Observe actual public issuance and served leaf following [TLS setup](selfhost-quickstart.md#tls). |
| ACME renewal | UNVERIFIED | Observe an actual successful renewal and renewed served leaf; a timer or dry run is insufficient. |
| SMTP registration/email | UNVERIFIED | Complete controlled registration, delivery and verification without retaining identifying content. |
| External TURN allocation and relay | UNVERIFIED | Observe allocation and bidirectional media relay from an external network; distinguish both results. |
| Desktop public system-CA trust | UNVERIFIED | Connect a supported desktop client to the public certificate with normal system validation. |
| Desktop v0.4 media-frame v6 | UNVERIFIED | On the installed candidate, use a supported Desktop v0.4 client to join a controlled channel call and retain a sanitized observation that the successful `join-room` response accepted frame-crypto version 6. Establish media with a second controlled participant; a source constant or local parser result is not this check. |
| Pending-email owned-server erasure preview | UNVERIFIED | Run the pending-email preview checks in [Public-host procedure details](#public-host-procedure-details) on the same installed archive. |
| Public ingress/listener/NAT/provider firewall contract | BLOCKED | Complete the reviewed ingress contract and authorized external observations of required/forbidden listeners. |
| Update | UNVERIFIED | Perform the [pinned update procedure](selfhost-quickstart.md#updating) on a disposable instance; record before/after identities and service/client result. |
| Backup | UNVERIFIED | Verify independently stored configuration, certificate, database and object-store backups. For new-host recovery or downgrade, also verify the coordinated JetStream copy and required PostgreSQL role setup. See [backup and restore](selfhost-backup-restore.md#capturing-a-coordinated-recovery-set). |
| Recovery | UNVERIFIED | Restore on a disposable host and verify the expected schema, voice transport continuity, data readback, service health and pre-restore session invalidation. |
| WebSocket event-budget activation and rollback | BLOCKED | Require exact candidate wiring and application procedure, paired Admin reader/storage catalog, compatible released clients and admission floors, supported existing-connection handling, and reviewed workload/security evidence. Verify explicit disable reaches the process with a valid scale and preserves original guards, Redis debt and compatible metrics readers/catalogs. See [preparation guidance](selfhost-quickstart.md#websocket-event-budget-preparation). |

No row records an actual observation. Configuration, local mocks, a certificate file, an issue closure or another row cannot complete a manual check.

## Local supervision and recovery guidance

Lifecycle `stop` and `down` commands have a separate 360-second phase bound, allowing the selected services' 45-second shutdown grace periods, Docker's removal of the 2,000 published media UDP ports and bounded command overhead. A nonzero or timed-out shutdown remains a failure; retention PASS still requires successful restart and database readback. A timed-out or directly signalled stopped-health probe also fails, even if it printed the expected unhealthy diagnostic before completion.

The wrapper log sample uses `logs --no-follow --tail=20 postgres` and requires completed exit status zero with nonempty stdout. Timeout or signal termination fails this assertion; partial output alone is not successful lifecycle evidence. In `--no-follow` mode the wrapper rejects explicit follow flags, including assignment and combined short forms, before any Compose query. Option values are forwarded without being mistaken for flags.

The runner shares a monotonic deadline across child commands and waits, clipping each phase to the remaining time. The limit is 150 minutes for the protected v3 run and 43 minutes for the legacy profiles. The first v3 startup reserves 320 seconds within that deadline for media diagnostics. If startup times out, the receipt records the last recognized controller phase when available. When that phase is media-plane liveness, the runner also tries the bounded media diagnostics described below. The timeout remains the terminal result. The runner signals and reaps its foreground child on timeout. Privileged preparation and nginx commands use an isolated root launcher that recomputes the remaining time before executing GNU `timeout`. The guest is disposed after the job, including any daemon work still in progress.

Exact-candidate integrity compares the complete tracked path set, file type, mode and streamed content digest before and after execution. Expected generated untracked files are allowed; tracked additions, removals or changes fail. Paths and digests remain private and do not enter the artifact. Local and hosted proof of these follow-up contracts remains pending until the exact candidate is tested; these descriptions do not record a successful run.

The valid-answer install in the protected v3 guest gets up to 180 seconds, clipped by the remaining run budget. The invalid-answer check, reinstall refusal, and read-only preflight each keep their 30-second bounds. `installer_timeout` records that the valid install reached its limit. After an unclassified failure, a read-only JSON preflight may identify one failed check as `installer_preflight_os`, `installer_preflight_docker`, `installer_preflight_resources`, `installer_preflight_logrotate`, or `installer_preflight_ports`. That check describes the follow-up observation. The original install result remains a failure. An inconclusive follow-up keeps the generic `port_posture` assertion. The receipt contains only fixed categories.

The attested v3 guest gives the packaged local certificate provisioning command up to 180 seconds to generate an RSA-4096 key and deliver the pair. The shared deadline and the privileged supervisor's reserve still apply. The missing-TLS refusal, nginx commands, and legacy profiles keep their 30-second bounds. A deadline exit records `tls_provision_timeout`; other command failures record `tls_provision_command`. Both are failure-only assertions. Certificate material and child output stay private.

For startup `COMMAND_FAILED`, `startup_*` assertions name the last captured controller progress phase: dependency startup, control/media image build or readiness, enforcement activation, remaining services, or postchecks. Media startup distinguishes the Compose liveness wait (`startup_mp_liveness`) from the later protocol-4 transport check or historical protocol-3 readiness poll (`startup_mp_protocol`); the older `startup_mp_ready` marker covers both when no newer marker was captured. They identify where to begin host-local troubleshooting, not a confirmed root cause. `startup_timeout` means the bounded startup command timed out; `selected_stack` means no recognized progress context was captured. Every result remains failed, and child output stays outside the artifact.

After a non-timeout dependency startup failure in the attested v3 guest, the runner takes one read-only Docker snapshot scoped to the selected Compose project. The snapshot has an eight-second limit within the run deadline and accepts at most 8 KiB of output. It can add one fixed observation for missing dependencies, partial coverage, one or more dependencies that are not ready, or unavailable diagnostics. The receipt ends with the original `startup_dependencies` failure and the runner preserves the startup exit status. The snapshot contains only project container metadata, which remains private.

When the first attested startup times out with media image build as its last reported phase, the runner may retain one fixed `startup_mp_progress_*` observation. It uses complete BuildKit progress lines from the bounded part of stdout after the controller's media-build marker. The observation names the last recognized dependency install, TypeScript, prune, or export line. Export completion describes a BuildKit step. Startup still fails with `startup_timeout`, and the raw build output stays private.

After a media liveness failure, read-only diagnostics inspect only the selected project's media container and may read its last 20 log lines. Each command has a 150-second timeout, because Docker answers no container query while it adds or removes the published UDP ports; combined output over 64 KiB is discarded. Validated state yields fixed contexts for OOM, unhealthy, restarting, exited, created or running. An exact structured startup-fatal record with a recognized error code yields only a fixed `startup_mp_log_*` category for permission, read-only filesystem, missing file/module, native loading, memory or resource errors. These are reported signals, not a confirmed cause. Finite `startup_mp_diag_*` contexts distinguish collection timeout, missing container, daemon/access failure, other command failure, output limit, invalid metadata, ownership mismatch and unavailable diagnostics. Once state is validated, log failures or oversized log output retain that state category. The original failed result and exit code remain authoritative; no raw state, log text, paths or error values enter the artifact.

These pointers identify recovery paths and existing issue areas; they do not imply that #1619, #1899, #2504, or #3574 is open/closed beyond the status stated here, nor do they create a new issue admission. If evidence does not identify an owner, leave the check failed or blocked until the maintainer assigns one.

## Public-host procedure details

Use a disposable public host and the procedures linked below. Record observations only in the private evidence record, including the exact identities actually installed. Record public ingress, NAT and provider firewall, and externally observed relay behavior as separate observations. The ingress row remains blocked until the reviewed contract and its public verification are complete. Every cited manual or ingress proof must match the reviewed evidence revision, approved review head and current protected main.

| Check | Status | Exact candidate SHA / date | Attester | Safe host label | Procedure and result | Sanitized evidence reference | Next action |
|---|---|---|---|---|---|---|---|
| ACME certificate issuance | **UNVERIFIED** | Pending / pending | Pending | Pending | Follow [TLS setup](selfhost-quickstart.md#tls): configure public DNS and challenge reachability, then run the documented `provision-cert.sh letsencrypt` procedure. Record issuance and the served public leaf; redact names or addresses if they identify the host. | None recorded | Perform on the disposable public host and add sanitized proof. |
| ACME renewal | **UNVERIFIED** | Pending / pending | Pending | Pending | Observe an actual successful renewal through the installed renewal process and required certificate-copy hook described in [TLS setup](selfhost-quickstart.md#tls). A configured timer or dry run alone is not a completed renewal. | None recorded | Capture the successful renewal event and confirm the renewed leaf is served. |
| Public DNS | **UNVERIFIED** | Pending / pending | Pending | Pending | Verify the apex and `api`, `media`, and `turn` records using the operator's DNS provider and an independent resolver; compare with the intended host and record the sanitized result. | None recorded | Verify all required records from outside the host. |
| SMTP registration and email path | **UNVERIFIED** | Pending / pending | Pending | Pending | Configure the documented BYO SMTP settings and complete a controlled new-account registration plus email verification. Record delivery and verification outcome without message content, address, or credentials. | None recorded | Perform with a controlled test account and retain redacted outcome only. |
| External TURN allocation and relay | **UNVERIFIED** | Pending / pending | Pending | Pending | From an external network, use the supported Concord Voice client to establish a TURN allocation and relay media through it. Record allocation and bidirectional relay outcome separately; include the host NAT/forwarding context without exposing addresses. | None recorded | Verify allocation and actual relay from outside the host. |
| Desktop trust through public system CA | **UNVERIFIED** | Pending / pending | Pending | Pending | On a supported desktop installation, connect to the public host using its publicly trusted certificate and confirm normal system-CA validation succeeds. This does not imply self-signed desktop trust. | None recorded | Test the released desktop client against the public certificate. |
| Desktop v0.4 media-frame v6 | **UNVERIFIED** | Pending / pending | Pending | Pending | Run the supported Desktop v0.4 client against this archive's disposable host and join a controlled channel call. Record the Desktop build identity, a sanitized successful `join-room` acknowledgment containing `mediaFrameCryptoVersion: 6`, and successful media with a second controlled participant. | None recorded | Perform after the exact archive passes protected fresh-host acceptance. |
| Pending-email owned-server erasure preview | **UNVERIFIED** | Pending / pending | Pending | Pending | Use a controlled account with a session issued by normal self-host authentication while its email remains unverified. Authenticated `GET /api/v1/privacy/erase-account/owned-servers` must return HTTP 200 and exactly the fixture’s qualifying owned servers. An owned server qualifies when it already has at least one other member. Expect an empty list if none qualify. `GET /api/v1/servers` must return HTTP 403. Do not mint a token or modify the account database to create this session. | None recorded | Perform against the same installed archive and retain only sanitized status/count evidence. |
| Public ingress, listener, NAT, and provider firewall contract | **BLOCKED** | Pending / pending | Pending | Pending | After the ingress contract is approved, verify its required and forbidden listeners against provider firewall/NAT configuration and an authorized external observation. | None recorded | Complete the ingress contract and perform the external verification. |
| Update | **UNVERIFIED** | Pending / pending | Pending | Pending | On the disposable host, update from a recorded prior candidate using the [quickstart update procedure](selfhost-quickstart.md#updating); record resulting exact SHA, health, and client-facing outcome. | None recorded | Perform an actual update and record its outcome. |
| Backup | **UNVERIFIED** | Pending / pending | Pending | Pending | Create an independently stored backup using the documented data-protection procedure. For new-host recovery or downgrade, capture and match the application and JetStream copies and the required PostgreSQL role setup. Record scope, date and verification without including data or credentials. | None recorded | Document and verify a backup for the disposable instance. |
| Recovery | **UNVERIFIED** | Pending / pending | Pending | Pending | Run the documented recovery on a disposable host. Record the restored schema, PostgreSQL and object readback, broker continuity, service health, rejected pre-restore credentials and fresh sign-in. Use a fresh database and the matched recovery set for a migration-bearing downgrade. | None recorded | Perform recovery and record sanitized result. |

## Current closure boundary

Keep [#74](https://github.com/Concord-Voice/Self-Hosted/issues/74) open until the exact archive has passing protected-main evidence, every required public-host observation has reviewed evidence, and the ingress and firewall contract is satisfied. Record the publication decision in the [release runbook](selfhost-release.md).
