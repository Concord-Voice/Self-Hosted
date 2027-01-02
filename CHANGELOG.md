# Changelog

All notable changes to the Concord Voice server are recorded in this file: the
control plane, the media plane, the admin portal, and the self-host bundle. The
`VERSION` file at the repository root holds the current server version. The
desktop app and the mobile app have their own versions and changelogs in the
[Desktop](https://github.com/Concord-Voice/Desktop) and
[Mobile](https://github.com/Concord-Voice/Mobile) repositories.

Until 0.3.0, all components shared one version and one changelog. The sections
up to and including 0.3.0 keep that shared history, filtered to the entries
that changed server or self-host code. Summaries before 0.3.0 describe the
whole release as it shipped.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This file names the pending section `[Prerelease]`, not `[Unreleased]`, after
the release channel that ships it first.

To add an entry, write one line under the matching `###` category in
`[Prerelease]`: Added, Changed, Deprecated, Removed, Fixed, or Security. Start
the line with a bold area tag, such as `**Voice:**`. Mark a breaking change with
`**BREAKING**` after the tag. The category sets the recommended version bump:
Added, Deprecated and Removed suggest a minor, and the rest suggest a patch. A
**BREAKING** entry suggests a major (a minor before 1.0). Keep one summary of 1-3
sentences above the categories. Release notes lead with that summary.
Do not add a paragraph for each change. Edit the summary only when your change
belongs in it, and write it if the section has none. Do not edit the
`**N Total Changes**` line. The promoter recounts it when it cuts a release.

## [Prerelease]

The API description now lists every route that takes a code in the request body. More personal records on your server now have an end date: account recovery requests, old invites and friend codes, operations metrics, and the time of a last connection. The first cleanup runs within about an hour after the update, and deleted records do not come back.

### Added

- **Redemption:** Supported permanent (`"permanent": true`, `current_period_end = NULL`) single-use `premium:subscription` codes and all bundled plans (`hypersonic_mach1..3`, `wing_mach1..3`, `squadron{4,8,12}_mach{1..3}`) in `issue-codes` (`--permanent`), `internal/redemption`, `internal/billing`, `internal/subscriptions`, and `internal/entitlements` (migrations `000315`–`000316`). Packaged the `issue-codes` CLI binary into the control-plane runtime image at `/home/appuser/issue-codes`.
- **Redemption & Promotions:** Added account-bound single-use redemption codes (`target_user_id`), `hypersonic_mach1` and exact-day (`days`) subscription grants with code-sourced boost-slot provisioning and expiry-sweep detachment, day-based code credit pricing, `CodeDTO.plan` on `GET /api/v1/subscriptions/me`, a branded promotional grant email template, and the crash-resumable `promo-campaign` operator CLI (`migrations 000311`–`000314`).
- **Connections:** Added the CVNet-only encrypted connection descriptor vault API (`GET`/`PUT`/`DELETE /api/v1/users/me/connection-vault`), migration `000310`, `connectionVaultSync` capability flag (`true` on SaaS, `false` on self-hosted), atomic password-change rotation (`sync_domains.connection_vault`), destructive key-reset cleanup, and ADR 0054. (`Desktop#91`)
- **Accounts:** Added the standalone browser Account Recovery Portal (`client/admin/recovery/` → `dist-recovery/`), served by the control plane at `/recovery/` only when `ACCOUNT_RECOVERY_WINDOW=true` (`404` when false) with strict CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, query-string rejection (`400`), zero browser storage, and nginx proxy routes. Includes a user-facing account recovery and compromised-device guide. ([#938](https://github.com/Concord-Voice/Self-Hosted/issues/938))
- **Invites & Friends:** Added versioned service-bound envelopes (`cvci1.` for community invites, `cvfc1.` for friend codes), additive `structured_code` and `service_id` response fields, issuer/kind validation before DB lookup, and JSON-body preview/claim endpoints (`POST /api/v1/invites/preview`, `POST /api/v1/friends/codes/preview`, `POST /api/v1/friends/codes/claim`) while preserving legacy bare-code compatibility. (Self-Hosted#114)
- **Accounts:** Added the self-service account recovery portal backend under `/api/v1/auth/recovery/portal/*` (tokenless Step 1 containment with up-front pre-change MFA and uniform `401` anti-enumeration, always-on fail-closed `in_recovery` lockdown, Authentication Crucible verification, 48-hour session-anomaly snapshots, remediation with E2EE key re-wrap or destructive reset, append-only IOC reporting with 45-day retention, and 72-hour `post_recovery` cooldown). Portal routes are registered only when `ACCOUNT_RECOVERY_WINDOW=true`, while `in_recovery` lockdown and expiry sweeping remain active regardless of the flag. Migrations `000305` and `000306`. ([#937](https://github.com/Concord-Voice/Self-Hosted/issues/937))
- **Self-hosted SSO:** Added CVNet OIDC authorization-code + PKCE (`S256`) identity provider (`/api/v1/oidc/*`, SaaS-only, `ES384` signing keys with zero-downtime rotation, HKDF-SHA256 service-scoped pairwise subjects, `control-plane admin oidc-client`/`oidc-key` CLI) and self-hosted-only CVNet relying-party integration (`CVNET_SSO_ENABLED`, migrations `000302`–`000304`). Keeps Google/Apple suppressed on self-hosted, blocks CVNet production from acting as its own relying party, refuses disabled accounts before MFA, enforces `EMAIL_POLICY`/`AGE_POLICY` and service invites, and adds [docs/self-hosting/cvnet-sso.md](docs/self-hosting/cvnet-sso.md) (`Self-Hosted#117`).

### Fixed

- **Airspace:** Stopped flagging the terms `official` and `offcl` in public directory descriptions while preserving bare-name/keyword squatting checks and `Concord Voice`/`Concord Support` impersonation blocks.
- **CI:** Synced the pinned NATS test broker and CI service image to `2.15.4` to match `docker-compose.yml` after `#963`.
- **MFA key rotation:** `mfa-rekey` convergence checks now count unconsumed recovery snapshots retained past 24 hours while an account is in `in_recovery`, so operators do not retire an old TOTP or phone encryption key while active recovery still depends on it.
- **Account recovery:** Unconsumed recovery snapshots now stay available past their 24-hour expiry while an account is in `in_recovery`, so the hourly cleanup no longer deletes them or ends portal re-entry before recovery finishes. Normal 24-hour expiry is unchanged for all other states, and completion now marks expired snapshots consumed so the next cleanup removes them.
- **MFA:** `GET /api/v1/mfa/status` now reports `email_phone_hardened` as `false` while phone verification is disabled on the server, and email/phone settings mutations clear any stale pairing flag instead of blocking with `409 Conflict` while existing sign-in and recovery checks stay fail-closed.
- **API description:** `docs/api/openapi.yaml` now lists the three routes that take an invite or friend code in the request body, so that the code stays out of the URL: `POST /invites/preview`, `POST /friends/codes/preview` and `POST /friends/codes/claim`. (#114)
- **Self-hosted SSO:** Default CVNet OIDC client registrations (`--allow-email-claim` omitted) can now complete sign-in when `EMAIL_POLICY` is `optional`; the server leaves `email` out of the granted scopes and omits the email claim instead of refusing the request with `invalid_scope`. Unknown scopes and requests missing `openid` are still refused, and `EMAIL_POLICY=required` still fails closed unless `--allow-email-claim` is set.

### Security

- **Presence:** The server no longer keeps the time you last went offline in its offline marker. The marker now ends within two hours. The cleanup log also reports expired activity history and pending presence clears that are late. (#881)
- **Recovery:** The server now deletes account recovery requests, the encrypted keys and shares sent for them, and used operator recovery tokens within two hours of their deadline. Before, it kept them without a limit. (#882)
- **Phone sign-in:** The hourly cleanup now removes every expired phone setup, proof and safety record in one pass. Before, it took at most 100 of each. The log now reports a count when any record is stored past its deadline. (#883)
- **Encryption:** The server now deletes signed requests to the account authority 30 days after the answer. Before, it kept them for good, also after the account was deleted. It also deletes key requests that accounts left behind in a server or group they are no longer in. Wrapped keys are not affected. (#884)
- **Servers:** Revoked, expired and used-up invites and friend codes, finished ownership transfers and passed timeouts are now deleted within about an hour. Before, the server kept them for good. A deleted code shows as not found. The code of a deleted server invite stays reserved for 45 days, so nobody else can take the old link. Active mutes and bans stay. (#885)
- **Privacy:** The time an account was last connected now ends after 45 days. Before, Redis kept it for good, also after an account was erased. An hourly check gives an end to temporary Redis keys that lost theirs and removes the last keys of erased accounts. (#886)
- **Host agent:** Revoking an administrator's key now also removes the name of the key from the host trust store. The host-agent runbook now says when the record of a retired key can be removed. (#887)
- **Admin:** Raw operations metrics now end after 24 hours and hourly ones after eight days, also when metrics are turned off or the hourly summary fails. Before, they stayed in the database in those cases. The control-plane log reports a count when any are late. (#888)
- **Recovery:** The server now deletes reports that an account holder makes in the account recovery portal ("this wasn't me") 45 days after the report. (#72)

## [1.0.1] - 2027-01-01

This is the first published release with the [1.0.0 changes](https://github.com/Concord-Voice/Self-Hosted/blob/v1.0.1/CHANGELOG.md#100---2027-01-01), because the update tests of 1.0.0 found the problem fixed here. Backups are now encrypted with a key that you keep off the server, and the server makes none after the update until you set that key up. Personal records are deleted sooner, so read the 1.0.0 changes, copy out what you still need and take a rollback point before you update.

### Fixed

- **Updates:** Running `up` again with nothing changed could end with an error that voice "cannot self-retire", while voice kept running. `up` now waits up to 30 seconds for the media plane to reconnect to the new control plane before it replaces it.

## [1.0.0] - 2027-01-01

This version was never published, and its contents shipped in 1.0.1.
This is the 1.0 release of the server behind Concord Voice, for people who want to run it on their own machine. Backups are now encrypted with a key that you keep off the server, and the server makes none after the update until you set that key up. Personal records are deleted sooner, so copy out what you still need and take a rollback point before you update.

### Added

- **Accounts:** Safer email and password changes are built in but switched off. While `ACCOUNT_RECOVERY_WINDOW` is `false`, the default, both changes work as before and the new routes answer `404`. Turn it on only when every app in use supports the second step. With it on, changing the primary email or the password from a device the account has not used for long needs a second factor that the account has had for at least 72 hours. When the account's only other factor is newer than that, or was removed within that time, the change waits. A signed-in person who forgot the password can set a new one with an email code or another factor, and keeps their messages or resets their keys (`POST /api/v1/users/me/password/forgot/send-code`). An account that signs in only with Google or Apple confirms the change there (`POST /api/v1/auth/sso/{provider}/reauth/{begin,complete}`). After each change the server keeps the previous credentials for 24 hours and emails the addresses the account had before; `RECOVERY_PORTAL_URL` sets the link in that message. Sign-in settings are also locked for 72 hours after an account recovery, but nothing starts a recovery until its page ships ([#937](https://github.com/Concord-Voice/Self-Hosted/issues/937)). Migrations `000300` and `000301`. ([#936](https://github.com/Concord-Voice/Self-Hosted/issues/936))
- **Security:** Added replacement of an authenticator app without turning MFA off, through `POST /api/v1/mfa/totp/rotate/{send-code,begin,finish}`. It takes the password and a passkey or security key, or, on an account that has neither, the password and the current code, a backup code, or an enabled email or phone code. `send-code` needs the password too, and a request repeated after a phone code was approved needs that same code. The old app works until the new one is confirmed. A replacement approved by a backup, email or phone code raises a medium security event. Also added a name and use times for the authenticator app (migration `000290`, `PATCH /api/v1/mfa/totp`), `POST /api/v1/mfa/totp/reveal` (password and current code), one registration for passkeys and security keys (`allow_passkey_login`), and `POST /api/v1/mfa/webauthn/register/fallback`, which continues a passkey registration as a security key once and needs the `challenge` that `register/begin` returned. Desktop 0.7.0 does not send the `send-code` password or this `challenge`, so update the app to use those two steps. Replacing or revealing the authenticator app emails the account. The steps in 0.7.0 for swapping your only factor are no longer needed for an authenticator app.
- **Phone verification:** Set `PHONE_MFA_US_NUMBERS_ONLY=true` to refuse numbers outside the United States when someone adds a phone, on all phone routes. The Twilio country block covers text and voice only. It is off by default. Turn phone verification off before you change it, as with every phone setting, or the control plane does not start.

### Changed

- **Backup and recovery:** Backup, restore, control-plane rebuild and server start now refuse to run when the database holds staged account-erasure records or, in the self-host wrapper, when a recovery marker is present. An interrupted restore can be retried with the same archive or another verified backup of the same release. The erasure choice itself stays disabled, so a server without staged records is not affected. [#911](https://github.com/Concord-Voice/Self-Hosted/pull/911)
- **Host Agent:** The console now explains when a tag update needs a Git checkout or release keys. A failed prerequisite check leaves the backup schedule unchanged.

### Fixed

- **Backup and recovery:** Restore and migration `000296` now set the database grants explicitly.
- **Backup and recovery:** After an interrupted restore, `up` and `backup` now tell the deployment user to run the restore again. Before, they said that the server must not be started again.
- **MFA:** Removing a passkey or security key now emails the account.
- **MFA:** Closing the app while a phone code was being sent or checked could block that phone number for a day. The server now finishes the request.
- **Phone verification:** A phone number that the server does not accept is now refused before your second factor is checked, so it no longer uses up a backup code.
- **MFA:** A request to finish adding a passkey or security key from another sign-in no longer ends the registration.
- **MFA:** Account recovery that is repeated after an approved phone code now needs that same code.
- **Email:** When the mail server refuses a message, the log now keeps only its reply code, not its text.
- **Accounts:** a wrong code when you confirm a new primary email or verify a backup email is now refused with status 400 instead of 401. The apps took the 401 for an ended session, sent the code a second time, and could sign you out after two wrong codes in a row.
- **Voice:** When someone leaves a voice channel or call, the people who stay keep their connection. Before, the server closed the connection of everyone who could see that person's activity badge, and their apps had to reconnect.
- **Voice:** A stop that arrived while the voice service was still starting was lost, so Docker killed the service after the grace period. The killed service kept its ownership of voice commands, and every later start failed. The service now completes such a stop cleanly. If an earlier process still holds ownership, the log says so and gives the values for the recovery command, which the self-host quickstart now explains.
- **Voice:** After a crash of the voice service or a power cut, voice stayed down until an operator released its ownership record by hand. `concord-selfhost up` now removes the crashed container, releases that record and starts voice again.
- **Attachments:** An uploaded file could lose its content when the database saved it but the reply to the server was lost, or when the app sent the last step of a large upload twice. The server now keeps the content, and the daily cleanup removes it if the file was not saved.
- **Attachments:** Deleting a server while a member deleted one of their files in it could make one of the two fail. They now wait for each other.
- **Host Agent:** You can configure a deployment user for restore on a root-owned installation. Restore checks the account and startup files before it stops services.

### Security

- **Self-Hosted:** **BREAKING** Backups are now encrypted to a key that you keep off the server, and each one is deleted before it is 30 days old. `backup` and `update` are refused until you run `concord-selfhost backup-key init` and `backup-key confirm` once. The first `confirm` deletes all but the newest seven backups in `./backups`, and any that are 30 days old. (#868)
- **Self-Hosted:** The Admin Console lists encrypted backups, restores one with its archive key, and shows health warnings such as a missing backup key. Update the Host Agent package too. (#868)
- **Sessions:** A signed-out session now loses its machine ID and full IP address after one hour, and its device details after 30 days, when it also leaves the list of past sessions. Before, the server kept them for 90 days. Cleanup of existing rows begins at the first start after the update and can take several hours. (#870)
- **Voice:** The server now deletes a mute, deafen or removal command after the media server has applied it. Before, the database kept who was affected, in which channel and session, without a limit. Cleanup of the old history begins at the first start after the update. Only the last published command stays. A command that is still waiting after an hour is reported in the control-plane log and never dropped. (#872)
- **Accounts:** The server no longer keeps your earlier usernames, only the time of your last change. It also removes the hold on a former email address when the hold ends, a backup address that you did not confirm, and an age declaration that a sign-in provider has replaced. Cleanup of the old records begins at the first start after the update. (#873)
- **Media:** Deleting a server now also deletes its icon and banner. Before, they stayed in storage and anyone with the old link could still load them. A daily check removes images that earlier deletions left behind. The server also no longer keeps a permanent record of every replaced avatar, banner or icon, and an account with many unfinished picture uploads can change its picture again after about a day. (#874)
- **Audit:** Administrator and moderation audit records now end 45 days after the event, and until then the server application can no longer change or delete them directly. Deleting a server still removes its moderation records. Older records go from the first start after the update, so copy out what an open case needs before you update: the host-agent runbook shows how. A hold works only after the update. A ban reason is now stored only with the ban. (#875)
- **Dependencies:** Updated the CI license checker to glob 15.0.14 and minimatch 11.0.26 to address four new vulnerabilities in glob. The server does not contain them.
- **Self-Hosted:** A submitted feedback screenshot now stops being readable 45 days after its submission, and is then deleted. Its owner can withdraw it earlier with `DELETE /api/v1/feedback/screenshots/:id`. Screenshots that are already older stop being readable as soon as the update runs, and cleanup then deletes them permanently, starting with the first pass. Copy any that you want to keep before you update. The hosted service does not change. ([#867](https://github.com/Concord-Voice/Self-Hosted/issues/867))

## [0.7.2] - 2026-12-30

This is the first published release with the [0.7.0 changes](https://github.com/Concord-Voice/Self-Hosted/blob/v0.7.2/CHANGELOG.md#070---2026-12-30), because the installation tests of 0.7.0 and 0.7.1 found the problems fixed in 0.7.1 and here. Sign-in can now work without the app ever sending the password: an account moves over at its next sign-in with Concord Desktop 0.7.0 or the matching phone app, and older apps can no longer sign in to it after that. Before you upgrade from 0.6.0, follow the upgrade steps in the self-host quickstart: keep a backup and a copy of the NATS volume (the only way back), run the one root command for the message broker, and note that new accounts now need a one-time invite.

### Fixed

- **Self-Hosted:** On a slower server, `concord-selfhost up` could stop with an error while Docker was still opening the 2,000 voice ports, and `stop` or `update` could fail while Docker was closing them. Starting the voice server now has up to 15 minutes instead of 5, and stopping it has more time too.

### Security

- **Voice server:** The WebSocket library `ws` is now 8.23.4, which fixes two denial-of-service problems (GHSA-8862-65x6-997w and GHSA-25qv-j4h4-x525).

## [0.7.1] - 2026-12-30

Version 0.7.1 was not published; 0.7.2 replaces it. It has the [0.7.0 changes](https://github.com/Concord-Voice/Self-Hosted/blob/v0.7.2/CHANGELOG.md#070---2026-12-30) and the fix below, for a problem that the installation test of 0.7.0 found.

### Fixed

- **Self-Hosted:** When the root command that provisions the message broker ran on a new host before the certificate command, it created its parent directories for root only. `concord-selfhost up` could then not verify the files and refused to start. The command now creates directories that the operator can pass through.

## [0.7.0] - 2026-12-30

This version was never published, and its contents shipped in 0.7.2.
Sign-in can now work without the app ever sending the password: an account moves over at its next sign-in with Concord Desktop 0.7.0 or the matching phone app, and older apps can no longer sign in to it after that. New accounts on a self-hosted server now need a one-time invite, and this release also adds custom server emojis and group DMs of up to 25 people. Before you upgrade, take a backup and a copy of the NATS volume, because restoring both with a fresh database is the only way back to 0.6.0, and read the breaking changes below: the message broker needs one root command before the server starts again.

### Added

- **Self-Hosted:** Added `EMAIL_POLICY` (`required|optional|disabled`, defaulting to `optional` on self-hosted and pinned `required` on SaaS) and `AGE_POLICY` (`enabled|disabled`, defaulting to `disabled` on self-hosted and pinned `enabled` on SaaS) with nullable `users.email` (migrations `000285`–`000286`), policy-aware discovery/age endpoints, username-or-email login with unified `uid:<uuid>` lockouts, zero-SMTP `EMAIL_POLICY=disabled` operation, and non-weakened host-shell local account recovery (`control-plane admin issue-user-recovery` + `POST /api/v1/auth/recovery/verify-local`).
- **Content Reporting Contract:** Added the shared `report/v1` and `msg-digest/v1` canonical signing and RSA-PSS verification package, advertised `features.contentReportingSupported` in `GET /api/v1/server/capabilities` (always `false` on standalone self-hosted instances), and mounted fail-closed `POST /api/v1/reports` and `POST /api/v1/reports/screenshots` routes that return `503 reporting_disabled` with `Cache-Control: no-store` before reading request bodies or touching storage. (#933)
- **Admin:** Added authorized age-verification account re-enablement (`#62`) via WebAuthn step-up Admin HTTP API (`POST /admin/api/v1/users/:user_id/age-reenable`) and Host-CLI (`control-plane admin reenable-age-account`) sharing one atomic service that enforces `disabled_reason = 'age_verification'`, excludes `account_erasure_jobs`, clears `age_verification_records` back to `unverified`, audits `age_account_reenabled` in `admin_audit_log`, and removes `user_disabled:<id>` from Redis post-commit.
- **Age Verification Precedence & Resync:** Added `age-claim/v2` canonical signing (with constant-time SSO subject-hash binding against `user_sso_identities`), Model A precedence enforcement on `PUT /api/v1/age/claim` (SSO assurance overwrites self-attestation; first SSO provider remains authoritative; more-restrictive wins on ingest; `v1` claims remain supported as attestation-tier), fail-closed rate-limited manual resync at `POST /api/v1/age/resync` (`3 / 24h` per user), enriched non-PII `GET /api/v1/age/status` metadata, and the shared `@concord-voice/protocol` v2 canonical helper. (#61)
- **Age & Jurisdiction Policy:** Added the public, IP-blind `GET /api/v1/age/policy` endpoint (with optional fail-closed `AGE_LEVEL2_VERIFIER_URL` validation) and the shared `@concord-voice/protocol` client-side jurisdiction obligation resolver with zero server-side location detection or storage. (#60)
- **Account erasure** now reports that the choice to keep eligible message history or delete authored messages is disabled. Existing erasure behavior stays the same.
- **Collection reads:** Clients can opt into cursor pagination. You can request reaction counts and whether you reacted to each emoji, then fetch the people who reacted on demand. [#892](https://github.com/Concord-Voice/Self-Hosted/pull/892)
- **Member management** adds account dates and permission-controlled timestamps for visible presence, server messages and accepted voice joins. Operators can opt into preview-based inactivity pruning on a single serving instance after continuous observation.
- **Auth & MFA (Passkeys, Backup Emails, Signup Enforcement, Legal Consent):** Added discoverable user-verified passkey sign-in (`POST /api/v1/auth/passkey/{begin,finish}` with single-use `passkey_token`, `migrations 000261`), verified backup emails, sessionless self-removal, Email MFA delivery target selection, and primary email change with 72-hour displaced-primary reservation (`migrations 000262`), configurable `REQUIRE_MFA_AT_SIGNUP` enforcement (`setup_completed_at` gate, `migrations 000263`, `false` default for self-hosted and `true` for hosted), and explicit `terms_accepted` / `privacy_accepted` enforcement on registration and SSO completion plus `PHONE_MFA_MOBILE_POLICY_URL` capability advertisement ([#108](https://github.com/Concord-Voice/Self-Hosted/issues/108), [#109](https://github.com/Concord-Voice/Self-Hosted/issues/109), [#110](https://github.com/Concord-Voice/Self-Hosted/issues/110)).
- **Account authority:** an account created while the authority client is configured can enroll its E2EE key with the authority after sign-in. Key reads now report `key_status`, and a key replacement is refused while the key is enrolled. To enroll, the client first decrypts a challenge sent to that key, which proves that it holds the private key.
- **Account authority:** a key enrollment that a delegation renewal overtook completes on its own, usually within 5 minutes once the control plane can read the authority. A new security event, `authority_head_rollback`, reports an authority that no longer holds an enrollment, or another key change, that it signed.
- **Account authority:** the control plane reads the authority's list of accounts whose key change is pending or disputed, and verifies each account's head. A new security event, `authority_head_refused`, reports a head that does not verify. It is raised at most once a minute, and it holds no account id.
- **Account authority:** `POST /api/v1/authority/relay` accepts a cancel of a pending root key change from a client that may be signed out, and forwards it to the authority when the account's current root signed it. The route has no session and answers every body the same way, so it does not show which accounts have a pending change. Without the account authority client it answers `404`. No key change can be pending yet, so the route forwards nothing in this release.
- **Self-hosted admission invites:** Self-hosted deployments now require one-time, service-bound admission invites for new account creation across local registration and SSO (`POST /api/v1/auth/sso/:provider/{initiate,cancel}`), managed via host-shell CLI (`service-invite`, `service-role`), `/api/v1/service/invites*`, and `/admin/api/v1/service-invites*`, with `service/descriptor` advertising `registration.mode: "invite_only"` and `server/capabilities` advertising `auth.serviceInviteRequired: true`. ([#115](https://github.com/Concord-Voice/Self-Hosted/issues/115))
- **Updates:** Added gated SaaS Pilot update ticket issuance (`POST /api/v1/updates/pilot/ticket`) and single-use presigned asset delivery (`GET /api/v1/updates/pilot/{filename}`) backed by a dedicated private R2 bucket (fails closed on self-hosted and free accounts).
- **Direct messages:** the server reports when a direct message call starts and when it is answered, so an app can show one history line that follows the call. The new `dm_call_event` WebSocket event and the `call_event` field of the voice participants route carry these states. They are not stored, and older apps ignore them. Missed, declined and canceled calls now use the call's own ID as the history row ID, so a repeated end cannot add a second row.
- **Feedback:** The server can file feedback issues as a GitHub App instead of with a personal access token. Set `FEEDBACK_APP_CLIENT_ID`, `FEEDBACK_APP_INSTALLATION_ID` and `FEEDBACK_APP_PRIVATE_KEY_B64`, and remove `FEEDBACK_PAT`; setting both, only some of the App values, or App values without `FEEDBACK_REPO`, stops startup. The self-host bundle still uses `FEEDBACK_PAT`.
- **Phone verification:** The consent record now keeps the encrypted phone number, IP address, app and app version, and a withdrawal names the consent that it ends. All of it is purged after `PHONE_MFA_CONSENT_RETENTION_DAYS`. Self-hosted operators must add these fields to their privacy notice. Run `mfa-rekey` as usual when you rotate the MFA key; it now covers these records too.
- **Servers:** Added custom server emojis (PNG, JPEG, WebP, and animated GIF across all tiers, up to 100/250/350/500 on Groundspeed/Mach 1/Mach 2/Mach 3 and uncapped on self-hosted) with downgrade disable-excess enforcement, step-up MFA on emoji mutations, and `custom:<uuid>` message reactions across channels and DMs.
- **Media:** Added opaque `ETag` and `If-None-Match` (`304 Not Modified`) conditional revalidation on avatars, banners, server icons, server banners, and group DM icons while keeping existing `Cache-Control`, erasure, and membership-check guarantees, and added the fail-closed `dm_conversation_updated` WebSocket event when a group DM's name or icon changes.
- **Self-host:** Added public pre-auth `GET /api/v1/service/descriptor` with persistent `public_service_id` (`migrations 000281`) and optional `SERVICE_DISPLAY_NAME`, `CLIENT_MIN_IPC_CONTRACT`, and `CLIENT_MIN_SPA_VERSION` configuration for safe client identity pinning and compatibility negotiation ([#112](https://github.com/Concord-Voice/Self-Hosted/issues/112)).
- **Apps:** `GET /api/v1/client/config` also reports the minimum iOS and Android app versions (`minVersionIos`, `minVersionAndroid`), so the apps can ask for an update before they send a password.
- **Accounts:** the server now supports a sign-in in which the app never sends the password. New apps prove the password with a derived value, and the key that opens the private key is derived separately, so nothing that the server receives at sign-in opens it directly. A weak password can still be guessed offline from what the server receives. An existing account moves over once, at its next sign-in with a new app or at a recovery; every device is signed out then, and older apps can no longer sign in to that account. New API routes: `POST /api/v1/auth/credential-settings`, `POST /api/v1/auth/credential-upgrade` and `POST /api/v1/users/me/credential-upgrade/ticket`. Migration 000289 stops an older server from starting on the new schema, and it cannot be rolled back once an account, new or existing, or an unfinished sign-up uses the new sign-in.

### Changed

- **Accounts:** registration, password change, key replacement and both recovery resets now refuse any `key_derivation_alg` other than `argon2id` (`400`). Every current app already sends it. In a password change, an empty `presence_override.encrypted_data` now keeps the stored document instead of answering `400`. Key reads and recovery verification also return a `credential` object, which later releases need.
- **DMs:** A group DM can now hold up to 25 people, the creator included. Before, the limit was 10. An app needs a version that knows the new limit to offer more than 10. API: `GET /api/v1/server/capabilities` now reports `features.maxGroupDMMembers`. `GET /api/v1/users/{id}/public-key` and `GET /api/v1/users/{id}/mutual-servers` now allow 75 requests a minute instead of 30, because an app reads them once per person in a group. A DM's key can now be rotated 25 times in 24 hours instead of 10, because each person who is added needs a new key. One DM key upload now takes up to 25 wrapped keys instead of 10. A person listed twice when a group DM is created now counts once; before, the request failed ([#118](https://github.com/Concord-Voice/Self-Hosted/issues/118)).
- **Media startup** now limits the Self-Hosted Compose start and reports container state and configured UDP ports when available. (#906)
- **Collection write limits:** Limits are off by default. Operators can enable them separately with `COLLECTION_LIMITS_ENABLED`. [#892](https://github.com/Concord-Voice/Self-Hosted/pull/892)
- **Account authority:** the server now has a permanent server id, which it makes on its first start after this update. That start stops when accounts are still bound to an account authority but `ACCOUNT_AUTHORITY_URLS` is not set: set the four `ACCOUNT_AUTHORITY_*` variables again and restart.
- **Phone verification:** All addresses in one IPv6 /64 network now share one limit for sending and checking codes.
- **Feedback:** The hosted service now deletes a bug report's screenshot 72 hours after upload, once the feedback repository holds its own copy. The report then shows the copy, which is public and permanent, so it also outlives the account. A screenshot that never got a copy is deleted after 180 days. This includes screenshots it already holds. Self-hosted servers keep theirs.
- **Recovery:** Setting up a new Recovery Circle, or changing a saved one, is now paused, as Recovery Circle recovery already was. A saved one is kept and still shown, and the API can still delete it. API: `PUT /api/v1/mfa/recovery-circle` answers `503` `recovery_circle_paused` and stores nothing.
- **Self-host:** The first account authority setup now uses the server's own id as its realm, and a later setup gets a new one. Setup needs the control plane of this release to have started once; until then it stops before it asks for the passphrase.

### Removed

- **Servers:** **BREAKING** Removed `POST /api/v1/servers/{id}/members` (direct member add). Users join servers only by accepting an invite.
- **Authentication:** Removed the unused credential-authority v2 codec and its test vectors. The proposal in ADR-0051 no longer lets an app send its raw password in any case, so the proof that the codec described is not needed.

### Fixed

- **Voice:** The list of people in a voice channel and their call activity update correctly again while a call is running.
- **Accounts:** Confirming a new primary email no longer signs you out of the app you used. The server now returns new session tokens with the confirmation, as it does for a password change; you still sign in again in your other apps. If you turn on multi-factor authentication after you start an email change, start the change again. Apps must store the new tokens to benefit.
- **Voice:** Raised the coturn per-user limit from 8 to 36 relay allocations. One desktop client uses 9 on each network interface, so the limit of 8 was too low for one device and left none for a second device. coturn reads this file only when it starts. The archive update procedure restarts it. After any other update, run `docker restart concordvoice-coturn`, which drops active relayed calls.
- **Encryption:** Replacing an account's encryption key now deletes its recovery key, which could only open the old one. Before, a later recovery with it brought back the old private key and lost the new one. Set up a new recovery key afterwards. A recovery key that was made before an earlier replacement is not repaired: set up a new one if you replaced your encryption key since you made it.
- **Development:** The control plane starts again when Docker Compose runs it with the default SaaS instance type. The base Compose file and `.env.example` asked for the self-hosted email and age policies, which a SaaS instance refuses. On a development stack, remove `EMAIL_POLICY=optional` and `AGE_POLICY=disabled` from your root `.env`. Self-hosted servers keep their settings.
- **Accounts:** On a self-hosted server with `EMAIL_POLICY=optional` or `disabled`, an account without an email address can open the live connection, keeps its access after a password or key change, and can erase itself. No email confirmation is asked for when none could arrive.
- **Accounts:** Password sign-in works again for an account whose email address is stored with capital letters. When two addresses differ only by case, the one that is typed exactly wins.
- **Accounts:** Registration again refuses an email address that has no real domain, such as an IP address or `localhost`.
- **Direct messages:** The event for a finished call now includes the time its history line expires, so an app can remove that line together with other expired messages. An app that opens a conversation is no longer told that a call is still ringing while it is ending, or that no call is ringing while another server process may still be ringing it during an update.
- **Host Agent** can start its audit log on Ubuntu systems where the syslog group can write to `/var/log`. Existing trusted audit records and the backup interval survive upgrades.
- **Phone verification:** When the phone routes' provider refuses to send a code, the number is no longer reserved for 24 hours. The response now has a `code` that says whether to use another number, use another route, wait, or opt in again.
- **Feedback:** The hosted service now refuses a bug report screenshot only when its main disk is 90% full, not 75%.
- **Feedback:** When saving a bug report screenshot to storage fails, the log no longer shows the screenshot's id, which opens the picture.
- **Storage:** The hosted service's disk space check for files written to MinIO can now read MinIO's own volume instead of the main disk (`STORAGE_DISK_PATH`).
- **Encryption:** A pending key request in a group DM is now deleted when its requester leaves or is removed, and the pending list no longer offers a request from someone who is not in the DM.
- **Encryption:** When the last participant who holds a DM's newest key leaves, a remaining participant can now set up the next key. Before, the DM could not get a new key.
- **Encryption:** The server now checks that an account's public key has exactly the form the apps create.
- **Encryption:** The server now checks group DM key setup more strictly.
- **DMs:** Reading a DM conversation now answers `500` when the database fails. Before, it answered `403` or `404`, as if the caller were not in the conversation.
- **Billing:** A member's included boost no longer stops a server owner from buying a Mach plan for their own server, and no longer cancels a plan the owner has paid for. When the paid plan starts, the member's boost is freed for another server with no new cooldown.
- **Billing:** Rolling back migration 000236 with the Concord migration tool (`cmd/migrate`) now keeps the check that stops a code-redeemed server subscription from carrying Stripe ids. Before, the rollback removed it.
- **Servers:** A server icon or banner sent inline is now refused with `400` when it is over 10,000 px per side or 50 megapixels, the same per-side and pixel limits as an uploaded one, or when its size cannot be read. Before, a small file could declare a very large picture that every member's app then had to open.
- **Servers:** Reading, changing or deleting a server with an id the database cannot read, such as `urn:uuid:<id>`, now answers `400` "Invalid server ID" instead of `500`.
- **Servers:** Other routes under a server, such as members, roles, invites and bans, now also answer `400` for any id the database cannot read. Before, most answered `500` and a few accepted it. Billing and Afterburner routes are unchanged.
- **Servers:** Removing a server icon or banner now deletes the stored image however the request writes the server id, and an upload always stores it under the same name. Before, a request that wrote the id in capitals or without hyphens cleared the setting but left the image in storage.
- **Messages:** Pinned messages in a DM now come with their attachments. The DM pin list returned each message without them, so a pinned picture, attached GIF or video showed as an empty pin in the app ([Desktop#14](https://github.com/Concord-Voice/Desktop/issues/14)). API: on `GET /api/v1/channels/{id}/pins`, a DM conversation's items now carry `attachments`, as a channel's items do.
- **Voice:** on a poor connection, an ordinary voice call no longer has its microphone paused, or is removed and blocked for 15 minutes, for sending too much data. The media plane counted the empty packets that the app sends to probe the network as audio packets ([#827](https://github.com/Concord-Voice/Self-Hosted/issues/827)).
- **Voice:** a caller on a poor connection who turns off their microphone or camera, leaves and rejoins within a few seconds no longer has their microphone paused, or is removed and blocked for 15 minutes, for sending too much data ([#827](https://github.com/Concord-Voice/Self-Hosted/issues/827)).

### Security

- **Accounts:** Confirming a new primary email signs out every other session and closes its live connection, as a password change does.
- **MFA:** **BREAKING** An account can no longer remove its last authenticator app or security key: `POST /api/v1/mfa/totp/disable` and `DELETE /api/v1/mfa/webauthn/credentials/{id}` answer `409` with `inline_factor_required`. This applies on every server, so an account that has one can no longer turn MFA fully off. The rule keeps `REQUIRE_MFA_AT_SIGNUP=true` in force after sign-up. To replace your only factor, add the new one first. An authenticator app cannot yet be replaced with another one directly, so add a security key before you remove it. The same steps work with backup codes if the app is lost.
- **Self-Hosted:** The nginx access logs now hold only the minute, a route class, the status and a latency bucket. The Admin Console virtual host no longer logs addresses, account names, referrers and user agents, and no longer writes request details to the host's nginx error log. Tools that parse the old log format need an update. (#866)
- **Accounts:** A sign-in guess for an unknown username or email now counts before its password is checked, the same as for a real account, so a burst of guesses cannot pass the limit or tell the two apart.
- **Admin:** When age re-enablement cannot confirm the account's state after it clears the block, it puts the block back.
- **Dependencies:** Updated `tar` to 8.2.2 in the media plane and the CI license checker, and `minimatch` to 11.0.25 in the development tooling, to close published advisories.
- **DM Expiration & Group Deletion:** Added migration `000282` (`expiration_backfill_author_id` on `dm_conversations`) to scope 1:1 DM retroactive expiration applies, pin-expiry transitions, and resumed backfills to the acting participant's own messages (leaving peer messages untouched and preserving `held_expires_at` invariants). Added `dm.expiration` and `dm.group_delete` own-rule step-up verification honoring `require_auth_before_purge` on destructive DM expiration transitions and permanent group DM deletion.
- **Config, TURN, Redemption CLI & Self-Host Update:** Enforced value-based secret checks (rejecting `.env.example`/default placeholders and short secrets) in both control-plane and media-plane for every environment except explicit `development` or `test`, and switched media-plane's unset `ENVIRONMENT` default to `production`; opened `issue-codes --csv` output with `O_CREAT|O_EXCL` mode `0600`; pinned `selfhost-update.sh` to SSH-format release tag signatures (refusing OpenPGP/X.509 signatures before `verify-tag`); and added a coturn `user-quota` with 6-hour hour-bucketed TURN REST credentials.
- **Redemption, Attestation, Email, Servers & Feedback:** Enforced `max_redemptions = 1` for single-use redemption codes (in the issuer, atomic claim query, and phased migrations `000278`–`000280`); keyed attestation tokens to one record per server-verified session with machine ID hash binding, fail-closed session checks, bounded inputs, fail-closed rate limits on `/attestation/{verify,challenge}` and `/internal/attestation/publish/{spa,binary}`, and a JWKS refresh cooldown; rejected Unicode control characters and line/paragraph separators in server names with DB sanitization and CHECK constraints; canonicalized SMTP email bodies to CRLF and stripped control characters from headers and ownership-transfer template fields; and hardened feedback inline code spans with non-empty placeholders, space padding, and separate Client details list items.
- **Messages & DMs:** Extended the delete-rate soft-lock to count the actor's own messages in all-author channel and server purges (fencing only the actor's own rows while leaving other authors' and anonymized rows unaffected) and to count edits of messages past the 10-minute grace window under dedicated `messages.edit` and `dm.message_edit` step-up purposes.
- **DM Voice:** Enforced a single lock order across DM voice handlers (`LockDMCallLifecycle` before database transactions and row locks) by moving the lifecycle mutex acquisition ahead of transaction start in `authorizeVoiceJoinTx` and `AbortDMVoiceMediaAuthorization`, preventing row-lock/mutex deadlocks across striped conversation locks.
- **Sign-in privacy** Routine control-plane request and sign-in logs omit personal details and raw errors. Before upgrading, operators using phone MFA must provision separate restricted files for dispatch recovery and provider refusals. Email sign-in codes require configured SMTP outside tests.
- **Friends & DMs:** Enforced canonical unordered-pair uniqueness on `friendships` and one personal thread per user on `dm_conversations` via deduplicating migration `000268` and concurrent unique indexes `000269`–`000270`; moved friend-request eligibility/conflict checks and insert into a single transaction with `ON CONFLICT DO NOTHING` (preserving indistinguishable block/privacy responses), hardened block inserts and friend-code claims against concurrent pair conflicts, made `GetOrCreatePersonalThread` race-safe (`201` on create, `200` on conflict), and restricted friend-request decline deletes to `addressee_id` and `status = 'pending'` returning `404` when no row matches.
- **RBAC:** Closed role-conferral gaps across category ALLOW overrides on role assignment, lifted channel/category DENY overrides on role unassignment and deletion, and copied category ALLOW overrides on channel permission sync and synced moves/reorders; added MFA enrollment parity on role unassignment.
- **RBAC:** Fenced cached permission reads with `PublishPermissionInputChange` across all permission-input writers, isolated step-up MFA grace generations (`permgen:mu:`, `permgen:ms:`), added detached retry/unlink and bounded in-process cache bypass on Redis bump failure, enforced an in-transaction permission re-check on unban and a shared-lock re-check on invite creation, and chunked voice presence capture in 64-channel batches.
- **Admin Console:** Locked admin enrollment to the body-only single-use contract: `GET /admin/enroll` rejects URL query strings with `400`, `POST /admin/api/v1/enroll/{begin,finish}` rejects URL query strings with uniform `401` without consuming tokens or lockout budget, and all enrollment responses set `Cache-Control: private, no-store`.
- **Admin Console:** Admin enrollment now opens at the clean `/admin/enroll` URL without username or token query parameters; `adminctl` prints them separately and the enrollment form accepts them only in memory-only inputs sent in the JSON begin request.
- **Authentication:** Removed the `recovery_token` URL query-parameter fallback from recovery polling; recovery bearer tokens are now accepted only from the `Authorization: Bearer` header.
- **WebSocket:** **BREAKING** Removed reusable access-JWT query parameter authentication (`?token=<jwt>`) from `GET /api/v1/ws`. Requests carrying only `?token=` now return `401 Unauthorized`; clients must authenticate with a single-use ticket from `POST /api/v1/auth/ws-ticket` (`?ticket=<ticket>`) or an `Authorization: Bearer <jwt>` upgrade header.
- **Moderation & Audit:** Member moderation (`UpdateMember`, `TimeoutMember`, `RemoveTimeout`, `UnbanMember`, `BanMember`, `RemoveMember`), ownership transfers, persistent voice enforcement (`member_server_muted`, `member_server_unmuted`, `member_server_deafened`, `member_server_undeafened`), and audited voice moves (`voice_member_moved`) now commit their audit row atomically inside the mutating database transaction via `AuditWriter.LogTx`. Control-plane startup refuses to boot without an audit writer wired for those handlers.
- **Moderation:** Timeout and ban `reason` fields are now bounded to 512 characters and reject control characters (including NUL) with `400`; timeout `duration_seconds` is validated as an integer within `60..604800` before computing the duration.
- **Invites:** `GET /api/v1/invites/{code}` now returns `200 {"valid": false}` without server metadata for revoked, expired, or exhausted invites (after any directory NSFW gate), and invite/vanity joins broadcast any restored active timeout from migration `000213`.
- **MFA:** Email MFA send claims now store a per-attempt random owner token and release the claim and stored code only when that owner token still matches, so stale failure cleanup cannot delete a newer owner's claim or code.
- **MFA:** TOTP setup verification now reserves attempt budget before judging a code and keeps the counter at the threshold if a lockout write fails, blocking subsequent valid-code retries for the attempt window; added barrier-controlled concurrency tests for single-use MFA challenge consumption.
- **Feedback:** When GitHub's answer to a feedback report cannot be parsed, the server's log line no longer includes a GitHub credential that the answer repeats.
- **Server:** The control plane and the ops agent no longer write the password or token from `NATS_URL` into their logs when they reconnect to NATS. The reconnect line now names only the server's host and port. A default install has no credentials in `NATS_URL` and was not affected. If yours had them, treat earlier control-plane and ops-agent logs as holding them, and rotate the credential.
- **Server:** A NATS server can no longer write lines of its own into the control plane's log. The disconnect, reconnect and error lines now quote the text and the address that the server supplied, on the voice command connection too.
- **Channels:** History, bulk history, pinned messages, and reaction reads now require both the channel's view permission and Read Message History (and fail closed on unknown channel types, including for owners and administrators).
- **WebSocket:** `channel_created`, `channel_updated`, `channels_reordered`, `channel_deleted`, and `key_revocation` are now filtered per recipient to channel viewers (using a delete-time viewer snapshot for `channel_deleted` and retaining `removed_user_id` for `key_revocation` while still subscribed). Channel `typing` now re-checks sender membership, timeout, view, and send permissions and delivers only to readers without unsubscribing view-only members; `dm_typing` now re-checks DM participation and block/reconciliation state off the hub loop.
- **Voice:** **BREAKING** The broker now requires mutual TLS and separate service identities. Run the root provisioning command printed by the installer or `concord-selfhost up`, then run `up` to upgrade the broker and voice services together. The control plane verifies signed voice events against call and room state before updating rosters or history.

## [0.6.0] - 2026-12-23

Server owners can now mark channels as NSFW, list a server in the public directory and set a custom invite link, and self-hosted servers can set their own file size limit. Before you upgrade, check `UPLOAD_MAX_SIZE` if you set it, because it is now enforced as written, and update `docker-compose.yml` together with the images. Also read the breaking change below: Concord Desktop older than 0.4.4 can no longer send channel or conversation encryption keys, and people who use it are asked to update.

### Added

- **Self-host:** `GET /api/v1/server/capabilities` lists the settings an operator changed from their defaults in `customizedSettings`, so apps can tell people. The first is `attachmentMaxBytes`.
- **MFA:** Email and phone verification can be managed separately. Hardened Mode offers them together as one email-first sign-in method and leaves other eligible methods available.

- **Account authority:** When `ACCOUNT_AUTHORITY_URLS` is set, the control plane starts its account authority client, which sends stored requests to the authority. It refuses to start when the client's configuration is invalid, when another `ACCOUNT_AUTHORITY_*` variable is set without `ACCOUNT_AUTHORITY_URLS`, or when the realm's delegation still grants `enroll_existing` (run the authority's `renew` first). It logs each send that must be retried by its class, and it reports a request the authority rejects (`authority_request_rejected`) or answers with a conflict (`authority_request_conflict`) as a security event. After the first 8 refusals in a second, the rest of that second's refusals are reported as one counted event per reason, so a burst cannot crowd out other security events. Unset, nothing changes.
- **Account authority:** The control plane's account authority client follows an authority renewal while it runs. It switches to the new CAK once the authority runs the new delegation, re-pins the authority's TLS keys from the trust file, and reports a refused delegation (`authority_delegation_refused`) or a halted trust (`authority_trust_halted`) as a security event. It stops signing when the trust file fails three reads in a row (`authority_trust_unreadable`), halts when two reads show different delegations at one serial, and does not follow a trust file rolled back to an older delegation.
- **Media & Entitlements:** Enabled animated GIF server icons on Mach 1+ and self-hosted servers (`AllowAnimatedServerIcon`, `animated_server_icon_mach`), raised Supersonic personal file upload limits to 1 GiB and profile banner limits to 10 MiB, and aligned the Groundspeed custom emoji cap to 100.
- **Afterburner Crowd-Funded Boosts (Phase 2):** Added the leased `afterburner_stripe_outbox` worker (`ProcessAfterburnerOutbox` in `RunOutboxWorker`) creating off-session `price_data` subscriptions with cohort-synced `billing_cycle_anchor` and cycle-aligned `trial_end` for mid-cycle joins, partial-cohort failure refund/revert (`refund_and_cancel` via `V1Refunds.Create` + `V1Subscriptions.Cancel`), the 5-minute `RunAfterburnerWorker` (`EvaluateAfterburnerCycles`) handling funded renewals and underfunded/scheduled cycle-end dissolutions with vanity-invite grace, and Afterburner pool/pledge dissolution in `DeleteServer` and `deleteAccountTx`.
- **Afterburner Crowd-Funded Boosts (Phase 1):** Added `PermInitiateAfterburnerBoost` (`1 << 37`), `servers.allow_afterburner` owner-only opt-in toggle, Afterburner schema (`afterburner_pools`, `afterburner_pledges`, `afterburner_stripe_outbox`, `server_subscriptions.afterburner_pool_id`, `migrations 000255`–`000257`), Stripe catalog products (`afterburner_mach2`, `afterburner_mach3`) with strict personal/server subscription isolation, server-wide pool status (`GET /api/v1/servers/:id/afterburner`), inline-MFA pool creation/cancellation (`POST /api/v1/servers/:id/afterburner/pools`, `DELETE /api/v1/servers/:id/afterburner/pools/:pool_id`), fee-inclusive integer-cent pledge math (`GrossChargeCents`), `mode=setup` Checkout pledge creation/withdrawal (`POST /api/v1/servers/:id/afterburner/pools/:pool_id/pledges`, `DELETE /api/v1/servers/:id/afterburner/pools/:pool_id/pledges/me`), `checkout.session.{completed,expired}` and `invoice.{paid,payment_failed}` webhook routing, and `afterburner_pool_updated` WebSocket events.
- **Squadron Group Billing & Multi-Seat Lifecycle:** Added Squadron-4/-8/-12 bundled subscriptions (`squadron4_mach1`–`squadron12_mach3`, 18 fixed prices), multi-seat roster management (`DELETE /api/v1/billing/seats/:seat_id`, `seats[]` and `grace` on `GET /api/v1/subscriptions/me`), period-end `leaving` seat state, 30-day rejoin cooldown and 3-joins/30-day anti-abuse guards, downgrade capacity guard (`409 seats_exceed_target_capacity`) with deterministic FILO trim, 7-day conversion grace (`user_conversion_graces`, `subscription_grace_started` WebSocket event) on tenure revocation, Captain cancellation, or Captain account erasure, and Supersonic grace conversion (`migrations 000250`–`000254`).
- **Bundle Billing & Boost Slots:** Added Hypersonic (`hypersonic_mach1`–`mach3`) and Wing+Mach (`wing_mach1`–`mach3`) bundled subscriptions (`migrations 000245`–`000249`), 10-key Stripe `lookup_keys` batching, generalized in-app plan switching, included server boost slot management (`PUT/DELETE /api/v1/billing/boost-slot/server`) with a 72-hour reassignment cooldown, `boost_slot` reporting on `GET /api/v1/subscriptions/me`, and boost-slot cleanup on server deletion and account erasure.
- **Airspace Directory:** Added profanity, hate-speech/slur, leet-speak/homoglyph proximity, and brand/authority anti-squatting filtering for public directory listings and listed server renames and tag updates ([#719](https://github.com/Concord-Voice/Self-Hosted/issues/719)).
- **Airspace Directory:** Added the non-curated Airspace public server directory API (`GET /api/v1/directory/servers`, `GET/PUT/DELETE /api/v1/servers/:id/directory`, `POST /api/v1/servers/:id/directory/rotate-invite`, and admin delist/reinstate endpoints), permanent system-owned directory invites, PostgreSQL 16 `simple` full-text search with allowlisted topic tags and keywords, transactional 1/3 NSFW `auto_nsfw` enforcement, fail-closed `age.CanAccessNSFW` search/join gates, and downgrade-safe server tag filtering (`migrations 000240`–`000241`) ([#719](https://github.com/Concord-Voice/Self-Hosted/issues/719)).
- **Channels & Safety:** Added per-channel `is_nsfw` flagging (synced to linked voice text channels), the account-level `nsfw_access_enabled` privacy opt-in gated fail-closed on 18+ age verification (`valid_age AND nsfw_auth`), server-enforced `403 nsfw_access_required` guards across NSFW channel messages, reactions, pins, attachments, and voice joins, and the 1/3 server NSFW channel ratio helper (`migrations 000238`–`000239`) ([#718](https://github.com/Concord-Voice/Self-Hosted/issues/718)).
- **Billing & Entitlements:** Added monotonic `users.entitlement_version` tracking (migration `000237`), HMAC-authenticated cross-replica `entitlements.tier_changed` NATS fan-out (`OnTierChangeVersioned` and control-plane subscriber with local fallback), post-commit expiry sweep notifications, and `POST /api/v1/internal/voice/entitlements/resolve` for fresh media-plane entitlement resolution.
- **Voice:** Added active media-plane voice session entitlement enforcement over NATS (`entitlements.tier_changed` + `ControlPlaneEntitlementResolver`) with fail-closed `access_revoked` eviction on downgrades, in-place cap upgrades, `InFlightJoinFence` join-race protection, and NATS recovery reconciliation.
- **Invites:** Added Mach 2+ and self-hosted custom vanity invite links (`GET / PUT / DELETE /api/v1/servers/{id}/vanity-invite`, `migrations 000243`–`000244`) with 3–32 character slug validation, profanity/anti-squatting proximity filtering, 30-day downgrade grace, 24-hour change cooldown, 7-day holdbacks, inline MFA dangerous-action gating, and `features.vanityInvitesSupported` capability discovery.
- **Airspace:** Added `features.airspaceSupported` to `GET /api/v1/server/capabilities`, so clients show the Airspace public server directory only on servers that serve `GET /api/v1/directory/servers`.

### Changed

- **Self-host:** `UPLOAD_MAX_SIZE` now sets the largest file each user can send, from 1 MiB to 4 GiB, in channels and direct messages. Before, it had an effect only above 1 GiB and only in channels. Unset, the limit stays 1 GiB. If you already set it, check the value before you upgrade: it is now enforced as written, and a value outside that range stops the control plane from starting. Update `docker-compose.yml` together with the image: the old file always passed 25 MB. The 10-minute upload budget grows with a larger limit.
- **Self-host:** The media plane image always compiles the mediasoup worker from the locked package. It no longer tries to download a prebuilt worker first.
- **Encryption:** **BREAKING** `POST /channels`, `POST /channels/{id}/keys`, `POST /e2ee/keys/{context_id}` and `POST /dm/conversations/{id}/rotate-key` now require `wrapped_key_versions` to name exactly the `wrapped_keys` recipients, each at version 1 or higher, and answer `400` (`wrapped_key_versions_invalid`) before writing anything or spending the rotation budget. Desktop older than 0.4.4 gets `403` `CLIENT_VERSION_TOO_OLD` on these routes and is prompted to update.

### Fixed

- **Media:** A 1 GiB file no longer fails with `429` "Upload byte budget exhausted" when another chunked upload came first. Each user can now start 4 GiB of chunked uploads per 10 minutes instead of 1 GiB, so one window again holds four files of the largest plan size.
- **Media:** A large attachment download is no longer cut off after 15 seconds when the reader is slower than the server.
- **Presence:** When a slow connection misses the end of someone's activity, that viewer is no longer sent the end of a later activity they were never shown.
- **Presence:** Turning activity sharing off now also removes the old badge for people who still show it after a slow connection.
- **Presence:** A user who goes offline or invisible while a call or voice channel is reconnecting no longer disconnects every connected app on that server instance. Only the people who could see that user's activity are updated, including anyone who has since lost access to it. Someone who never saw it is no longer told or disconnected when it ends.
- **Presence:** Private calls no longer disconnect every connected app on that server instance when they end, when someone hangs up, or when a participant has activity sharing turned off. Only the people who could see the call are updated, including anyone who has since lost access to it.
- **MFA:** Pairing email and phone now needs an authenticator app or security key that is not reserved for recovery, and the last one cannot be reserved or removed while they stay paired. Before, a paired account with none left could not sign in while phone delivery was unavailable. Starting authenticator setup again also no longer resets an app that was confirmed at the same moment.
- **Credential files:** A key file written by systemd's `LoadCredential=` (root-owned, mode 0400 or 0440, with a read ACL entry for the service user) now loads, where it was refused as not owned by the service user. A credential with a long ACL is now read and judged, where it was refused once the ACL passed 1024 bytes.
- **Afterburner:** A pledge that joins a server boost at a cycle rollover is now charged for the cycle it funds. Before, its first cycle was free while the pledge counted as active. A database error while loading a boost for its cycle check is now logged, where the boost was skipped without a trace.
- **Billing & Entitlements:** Applied the Founders-50 discount to Mach 2 and Mach 3 server boosts in addition to Mach 1 while founders pricing is active.
- **Invites:** Vanity invite downgrade grace windows now update only on actual Mach 2 entitlement transitions instead of resetting on replayed billing reconciles, and vanity invite updates bind through Gin's bounded JSON validator.
- **Directory:** If the database fails while a directory invite is being rotated, the server now logs the error and returns a server error. It used to say that the server was not listed.
- **Directory:** Operators now see a warning if the audit log cannot record a denied moderation request. The request still returns 403.
- **Voice:** If bandwidth limits keep changing during connection setup, the server stops retrying and closes the pending transport. It also stops applying limits when the caller leaves.
- **Voice:** Enabling NSFW on a channel during a category update now refreshes who can see existing voice activity. A plan upgrade during connection setup applies the new bandwidth limit to the pending transport.
- **Directory:** Rolling back the directory migration now preserves unpublished settings by refusing to drop a nonempty listing table.
- **Accounts:** The account deletion worker gives newer requests a turn even when an older attempt fails after its lease expires.
- **Self-host:** When `concord-selfhost authority upgrade-contract` cannot convert the revision-1 files, it now says the conversion failed instead of calling every failure a refusal, and advises re-initialising only when the conversion reports that the realm cannot be converted. Any other error, such as an unreadable key file, is fixed and the command run again.

### Security

- **Admin console:** The server now accepts browser requests to `/admin` only from the console's own address, as listed in `ADMIN_WEBAUTHN_RP_ORIGINS`. Requests from the origins in `ALLOWED_ORIGINS` get a 403. Links and bookmarks to the console still open it.
- **MFA:** A sign-in or session refresh that happens while you turn on MFA now asks for the new factor.
- **MFA:** An authenticator app or security key whose setup began before you turned on MFA now needs your existing factor before it is added, and a session that was signed out can no longer finish an MFA setup.
- **Container images:** The media plane and the admin portal build now use Node.js 26.15.1, which fixes a critical memory corruption flaw in `JSON.parse` that a remote client can trigger ([CVE-2026-143945](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability)). Update every server that runs the media plane.
- **Phone MFA:** Installations with an account policy can now block the use of a code or saved approval after the original permission expires or is withdrawn ([#700](https://github.com/Concord-Voice/Self-Hosted/issues/700)).

## [0.5.0] - 2026-12-17

You can now offer optional phone MFA through Twilio Verify while keeping email delivery independent. Servers on Mach 2+ and self-hosted deployments can also configure a short Unicode server tag with a curated badge icon and accent color. Before you upgrade, read the breaking changes below: an account-key authority set up on 0.4.0 or 0.4.1 must run `concord-selfhost authority upgrade-contract`, then `concord-selfhost authority renew`, before it starts.

### Added

- **Billing & Entitlements:** Added Stripe server-boost billing routes (`GET /api/v1/billing/server-plans`, `GET /api/v1/servers/{id}/billing/status`, `POST /api/v1/servers/{id}/billing/checkout-session`, `POST /api/v1/servers/{id}/billing/portal-session`, `POST /api/v1/servers/{id}/billing/cancel`), webhook reconciliation into `server_subscriptions`, `server_billing_cancel_outbox` processing on `DeleteServer`, and Mach 1-exclusive Founders-50 + 30-day free trial eligibility.
- **Billing & Entitlements:** Added `server_subscriptions` and `server_billing_cancel_outbox` tables (migrations `000231` and `000232`), `PermManageSubscription` (`1 << 36`, `"manage_subscription"`), live `ResolveServerTier` / `ResolveServerTiers` resolution, `OnServerTierChange` cache invalidation and `server_tier_changed` WebSocket broadcasts, ADR-0028 server upload limit parity (`256 MiB` / `512 MiB` / `1 GiB` for Mach 1–3), and the owner-only `allow_role_subscription_management` server setting (`403 owner_only_setting` for non-owners).

- **Servers:** Added opt-in user-worn server tag badges via `PATCH /api/v1/users/me` (`badge_server_id`), keeping `badge_server_id` self-only (including on self-targeted `profile_updated` WebSocket frames, never emitted to peers) while surfacing `{text, icon, color}` on profiles, member lists, channel messages, DMs, friends, `member_joined`, live WebSocket messages, and `profile_updated` events. Leaving, kicking, banning, clearing a server tag, or deleting a server revokes affected wearers' badges and broadcasts `profile_updated` updates, and every peer read path enforces membership and `AllowServerTag` fail-closed.
- **Servers:** Added Mach 2+ and self-hosted server tag storage, validation, and server-scoped display (migrations `000227` and `000228`). Servers with `AllowServerTag` can set, edit, or clear a 2–5 character Unicode tag with an allowlisted preset icon and accent color via `PATCH /api/v1/servers/{id}` (preserving `PermManageServer` and dangerous-action MFA enforcement). Tags surface on server lists, server details, `server_updated` WebSocket events, and invite previews, fail closed on tier downgrade while preserving stored values and allowing clear-to-null, and advertise `features.serverTagsSupported` on `GET /api/v1/server/capabilities`.
- **Phone MFA:** Servers can now limit enrollment and delivery by account. Operators can validate configuration before startup and pause new sends across replicas without disabling other sign-in methods ([#658](https://github.com/Concord-Voice/Self-Hosted/issues/658)).
- **Phone MFA:** MFA challenges now name only the enrolled phone routes that the account has consented to and show a masked destination. Phone delivery responses report when another code can be requested, when the current code expires, and when the send budget is spent. Recovery clients can request the remaining verification methods without receiving a new recovery credential ([#636](https://github.com/Concord-Voice/Self-Hosted/issues/636)).
- **Phone MFA:** Self-hosted operators can enable Twilio Verify enrollment and sign-in by configuring a dedicated Verify Service. Text delivery can use Twilio's RCS upgrade where available, and WhatsApp is offered only when the operator enables it. Concord Voice keeps the account, challenge and recovery decisions on the server, records consent before delivery, and never exposes phone numbers or verification codes in ordinary responses or logs ([#616](https://github.com/Concord-Voice/Self-Hosted/issues/616)).
- **Authentication:** Revised the dormant account-key authority contract: a delegation can list the capabilities it requires, and the `authority-ceremony` `show-trust` verb prints the current generation's primaries. `concord-selfhost authority renew` now checks the generation and primaries after a succession. Nothing calls the new contract yet.
- **Database:** Migrations 000229 and 000230 add per-database control-plane runtime roles: a login role that can read and write application tables but cannot change the schema, create temporary tables, truncate or change roles. `control-plane migrations apply` runs pending migrations as the database owner and refuses a schema newer than the image. In the default migrations mode the control plane now checks its role's rights at start: a role that can run migrations applies them as before, and the runtime role only verifies the schema and serves ([#220](https://github.com/Concord-Voice/Self-Hosted/issues/220)).

### Changed

- **Admin:** The operations-metrics reader's login is now enabled, renewed hourly, ended and disabled through owner-defined database functions, so the control plane needs no role-change rights. The reader's login now expires after one day unless renewed ([#220](https://github.com/Concord-Voice/Self-Hosted/issues/220)).
- **Roles:** Creating or updating a role now refuses permission bits that have no meaning yet (`400`), and migration `000231` clears any such bit already stored, so a role can never hold a permission before it exists.
- **Phone MFA:** The masked phone number always shows seven masking characters and the last four digits, so it no longer reveals how long the number is.
- **Self-host:** `concord-selfhost authority init` and `upgrade` no longer grant `enroll_existing` in the authority's delegation scope, which moves accounts made before the authority onto an account root. A later release grants it once the client-side safeguards it needs ship. `authority renew` now drops any scope value that the release no longer grants and never adds one. If you set up an authority on 0.4.x, run `concord-selfhost authority upgrade-contract`, then `concord-selfhost authority renew`, to remove the op.
- **Self-host:** **BREAKING** The account-key authority's TLS link now requires the hybrid `SecP384r1MLKEM1024` key exchange group, with no classical fallback, so an authority peer that cannot negotiate it is refused.
- **Self-host:** **BREAKING** An account-key authority set up on 0.4.0 or 0.4.1 must run `concord-selfhost authority upgrade-contract`, then `concord-selfhost authority renew`, before it starts. Its anchors and trust use a contract revision this release no longer reads. `upgrade-contract` keeps the realm and root keys, archives the original files, and prints the new anchors digest to record. A realm that ran a succession must be re-initialised. See [Authority contract upgrade](docs/self-hosting/authority-contract-upgrade.md).
- **DM:** Only a group DM's creator or an admin can start a manual (unfenced) key rotation through either rotation route, and both routes share one per-conversation budget of 10 committed rotations per 24 hours, reserved atomically and refused with 503 when it cannot be reserved. A successor epoch that a revocation row already names can be completed by any participant holding the current epoch, with no budget, and successor completeness counts only participants that have an encryption key. `POST /e2ee/validate-epochs` accepts `dm_epochs` and answers `dm_revocations`, and a WebSocket DM send at a revoked epoch answers `epoch_revoked` with the successor epoch, including when the revocation lands while the send is in flight.
- **Privacy:** Account erasure now runs as a resumable background job. **Breaking for callers:** `POST /api/v1/privacy/erase-account` still answers `204` when the job finishes within the request, but otherwise answers `202 {"status":"erasure_in_progress"}` and a background worker finishes it; the account row is deleted only then, and a request with the account's credentials afterwards answers as for an unknown account. The request disables the account at once (sign-in and refresh refuse it) and revokes its access tokens. The job leaves every server the account belongs to but does not own and advances the key epoch of each of their channels, in batches, before the final transaction deletes the account. An erasure the job could not finish is refused before any write.

### Fixed

- **Privacy:** The account-erasure worker moves on to the next queued erasure when one fails, so erasures that keep failing no longer hold back newer ones. Once an owner's erasure is queued, their servers refuse new members through invites (`404`) and member adds (`403`), so the final step never deletes a server that someone joined after the owner confirmed the erasure.
- **Billing & Entitlements:** Migration 000236 adds the server-subscription check and the role-permission cleanup to databases that ran an early build of migration 000231, which did not have them. Account deletion now locks the subscription rows it reads, and a server tier change is retried before it is reported as failed.
- **Phone MFA:** `phone-mfa close` now says whether the pause was saved and how many sends are still in flight. A new `phone-mfa resolve --revision N` command clears a send that never finished. Configuration errors name the setting without showing its value.
- **Billing & Entitlements:** A user's tier change can no longer be undone by a cache refill that read the old tier just before it, and an unrecognized cached tier is now re-read from the database. Tier-change cache invalidation now survives a cancelled request, entitlement cache failures no longer log the user ID, and creating a server no longer crashes when no server-tier resolver is configured.
- **Link previews:** The server now rejects a pending change to preview rules if the user’s session was revoked before the save. The previous rules stay in place.
- **Link previews:** Migration 000233 stores encrypted link preview rules separately so older clients can save other preferences without erasing those rules. Once a policy is saved, users need a compatible app to change their password.

## [0.4.1] - 2026-12-12

Channel management can now be delegated on a single channel, and Administrator now holds every permission when editing roles. A voice channel's chat now uses its voice channel's permissions, so a member who cannot see the voice channel can no longer read the chat or get its key. The media plane uses the patched tar 8, and the service images get patched busybox and OpenSSL. When failed payments end a subscription, invoices billed after the first unpaid one are voided, and a past-due subscriber who cancels within 7 days of the first failed payment owes nothing.

### Added

- **Voice:** Voice participation updates now stream in real time across server voice channels, 1:1 DMs, and Group DMs via `?voice_roster_v2=1` (`voice_roster_snapshot`) with per-viewer RBAC/SBAC filtering on rosters and `server_voice_counts`. Unclean disconnects now hold a 60-second database-authoritative soft-presence window (migration `000216`) that preserves temporary `move_granted` overrides until rejoin, explicit dismissal via `POST /api/v1/voice/soft-presence/dismiss`, moderator ejection, or automatic 2-second reaper expiry with atomic CSK rotation ([#595](https://github.com/Concord-Voice/Self-Hosted/pull/595)).
- **Channels:** Manage Channel Permissions (bit 30), Manage Channels (bit 3) and Move Members can now be granted on one channel. A member who holds bit 30 on a channel, without Manage Channels on the server, can write and delete that channel's overrides: only for members and roles they outrank, never their own row, never a change that gives them a permission on the channel they did not already have, changing only permissions they already hold there and never bits 3, 30 or 62. Every refusal answers the same 403, and a synced channel answers 409. Bit 3 on a channel allows `PATCH` and `DELETE /channels/:id` and setting its message expiration; deleting a voice channel also needs View Voice Channels on it, because the delete removes its chat too, and moving a channel to another group still needs it on the server. Voice Move, Disconnect and Revoke Temporary Access check Move Members on the channel. The override list GETs now return `overridable_permissions`, `overridable_permissions_by_type` on categories, and `capabilities.channel_scoped_management`. Channel updates, deletions and expiration changes now write an audit row (an update lists the names of the fields it changed, and a deletion lists the linked text channels it removed, with no channel names or values), and channel override audit rows name the authority that allowed the write ([#477](https://github.com/Concord-Voice/Self-Hosted/pull/477)).
- **Billing:** When failed payments end a subscription, invoices whose service period starts after the first unpaid invoice's period are voided; the first unpaid invoice stays owed. On a yearly plan a credit note reduces it to the days used. Migration 000214 adds the `billing_grace_settlements` outbox; the Stripe key needs Invoices, Subscriptions and Credit notes write access ([#574](https://github.com/Concord-Voice/Self-Hosted/pull/574)).
- **Billing:** A past-due subscriber can cancel in Settings. A cancel within 7 days of the first failed payment voids every open invoice and ends access at once; the answer's `grace` object reports `waived`, `owed` (with the invoice link and amount) or `pending`. Checkout answers 409 `invoice_due` while an invoice is open, naming the oldest one ([#574](https://github.com/Concord-Voice/Self-Hosted/pull/574)).
- **Voice:** Add the "any rank" permissions Mute Members (any rank), Deafen Members (any rank) and Move Members (any rank), bits 33-35. You can set them on a role, a category override or a channel override. Only the server owner or an Administrator can set or clear them on a role, on a category override or on the own override of a channel that does not sync with its category. Anyone else gets 403 `any_rank_requires_administrator` and nothing changes. On a server that enforces MFA, an Administrator who has not enrolled is refused. The same 403 applies when a member who is not the owner or an Administrator turns category sync on and that deletes a channel's own flags, or turns sync off and the channel keeps flags copied from its category. A channel that syncs with its category takes the category's flags, and loses them when it leaves the category, with no check. Deleting a role, a channel or a category removes its flags with no check. An override deny cannot carry them (400 `sub_permission_deny`). Setting one on a server that enforces MFA asks for step-up MFA. When a flag's base permission (Mute, Deafen or Move Members) is off, the flag is kept. It becomes active again when anyone who can change that base permission turns it back on. To assign a role that carries a flag, live or inactive, on the role or on its overrides, the assigner must hold that flag, unless they are the owner or an Administrator. Migration 000211 gives Move Members (any rank) to every role that has Move Members. This change stores and protects the flags. Voice moderation starts to use them with the rank-aware voice change ([#569](https://github.com/Concord-Voice/Self-Hosted/pull/569)).

- **Channels:** Two read-only endpoints, `GET /channels/{id}/overrides/effective` and `GET /categories/{id}/overrides/effective`, return what a member or a role holds on a channel or category without its own override row and with it, so the override editor can show a change before it is saved. A caller needs the same access as the override list, and the two override list responses now advertise `effective_permissions: true` ([#570](https://github.com/Concord-Voice/Self-Hosted/pull/570)).
### Changed

- **Channels:** **BREAKING** Manage Channels (bit 3) and Move Members are now checked on the channel, so a channel deny of either now blocks a member who holds it on the server, for channel update, delete and expiration and for voice Move, Disconnect and Revoke Temporary Access. Those voice actions no longer require Move Members on the server ([#477](https://github.com/Concord-Voice/Self-Hosted/pull/477)).
- **Roles:** A member who holds Administrator through a role can now create, update and assign roles carrying permissions their roles do not list, because Administrator holds every permission. On a server that enforces MFA, an Administrator who has not enrolled is still refused ([#477](https://github.com/Concord-Voice/Self-Hosted/pull/477)).
- **Voice:** A group admin can no longer hard mute, hard deafen, unmute or undeafen themselves. `POST` and `DELETE /dm/conversations/{id}/voice/{userId}/mute` and `/deafen` now answer 400 `Cannot target yourself` when the admin names their own ID. Before, these calls succeeded. A member who is not a group admin still gets 403. A hard-muted or hard-deafened admin stays sanctioned, including a sanctioned member who becomes admin when the creator leaves ([#573](https://github.com/Concord-Voice/Self-Hosted/pull/573)).

### Fixed

- **Voice:** Server voice joins and heartbeat recoveries now broadcast the participant’s stored profile, media flags, server mute and deafen state, and timestamps. If those details cannot be read, the participant update rolls back.
- **Operations:** The message ID reservation backfill can be retried after trigger cleanup times out. It releases the advisory lock by closing its PostgreSQL session, avoiding a panic during teardown ([#589](https://github.com/Concord-Voice/Self-Hosted/pull/589)). An invalid PostgreSQL connection string now fails before the pool opens.

- **Media:** The limit on unfinished avatar and banner uploads now applies on databases with a linguistic collation such as en_US. Before, it never counted pending deletes there, so it never refused an upload. The check now reads a byte-ordered index (migration 000212) instead of scanning every deletion record.
- **Roles:** On a server that enforces MFA, an owner with no MFA method enrolled is no longer refused when assigning a role whose channel overrides still hold a legacy Administrator (bit 62) allow. The assignment removes that allow, so it confers nothing ([#569](https://github.com/Concord-Voice/Self-Hosted/pull/569)).
- **Account authority:** `authority-ceremony` now refuses a delegation spec, succession spec or anchors file that has anything other than whitespace after its JSON object. Before, a stray `]` or `}` after the object was ignored.
- **Control plane:** Admin Console request bodies, the step-up grace stamp and the host agent's setup install now refuse a stray `]` or `}` after the JSON object, as they already refused other trailing data.
- **Operations:** A combined control-plane and media rebuild waits for the serving media instance to regain Protocol 4 readiness before starting the cutover.
- **Voice:** A member who leaves a server, or is kicked or banned, now gets their server mute, server deafen or timeout back on rejoin. A participant who leaves or is removed from a group DM gets their hard mute or hard deafen back when re-added. A mute or deafen stays until a moderator or group admin clears it, and a timeout still ends at its original time. Only departures after the upgrade are kept ([#573](https://github.com/Concord-Voice/Self-Hosted/pull/573)).

### Security

- **Voice moderation:** Mute, Deafen and Move Members apply to members of equal or lower rank. Moderating someone above the actor requires the corresponding any-rank grant. Supported clients can display these controls in the role, voice-channel and category editors.

- **Media Plane:** The development tooling now resolves `minimatch` to patched version 11.0.10 and no longer needs the stale override-range exceptions. This does not change server runtime dependencies or behavior.
- **Dependencies:** The control plane and its container builders use Go 1.27.5 and `golang.org/x/net` v0.64.0. This fixes vulnerabilities in `net/http`, HTTP/2, `encoding/json` and `mime/multipart` that the control plane's code can reach ([GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037), [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038), [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039), [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049), [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051), [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052)).
- **Messages:** Added opt-in isolated capacity pools for permanent message IDs. Operators can reserve finite capacity for admitted authors and servers while public traffic stays in its own pool; installation alone does not activate the protection.
- **MFA:** `mfa-rekey` now exits 1 when any TOTP seed still requires a non-active key after the run, including a row skipped because it changed concurrently, and prints a `PENDING` count. The final count waits for in-flight writes. Before, such a run could report success while a seed still needed the key about to be retired ([#552](https://github.com/Concord-Voice/Self-Hosted/pull/552)).
- **Self-hosting:** A local user can no longer hold the deploy lock to block `concord-ctl` and `concord-selfhost` commands such as restart, stop, rebuild and update. When `/var/lib/concord` does not exist, the lock file is `.deploy-transaction.lock` in the deploy directory. Before, it was readable by every user, so any local account could lock it and make each of those commands fail with "deploy transaction lock is busy". The lock file is now created with mode 0600. The first locked command that gets the lock after the update changes an existing lock to 0600 without replacing the file. It changes the lock only while holding it, so a command that started before the update finishes undisturbed. A command now refuses a lock file that is a symbolic link, is not a regular file, or is owned by another user. A process that opened the old lock before the update can keep it busy until that process stops; while it does, commands fail with steps to find the holder (`fuser -v` or `lsof` on the lock file) and clear it.
- **Host Agent:** Time out request bodies and responses after 30 seconds, and cap open connections on the agent socket, with a separate small pool for peers other than the control plane, so a local client that stalls or floods the socket cannot hold the agent's connections open or lock the control plane out.
- **Media Plane:** Screen and screen-audio copies now have their own limit of three extra consumers per participant, so they can no longer use the larger Frames Picture-in-Picture allowance, which now covers only microphones and cameras ([#551](https://github.com/Concord-Voice/Self-Hosted/pull/551)).
- **Media Plane:** Update the mediasoup worker installer to use the patched tar 8 dependency.
- **Encryption:** Joining a server by invite now records pending key requests only for channels the new member can view, and sends one `key_needed` event per channel, only to members who can view that channel. Before, a join recorded a request for every channel and broadcast every channel ID, hidden ones included, to the whole server. The join, the automatic enrollment on a first key fetch and `POST /e2ee/keys/:context_id/rewrap` now also wait for a concurrent VIEW removal instead of racing it. A key fetch or rewrap that waits more than 3 seconds on the server visibility lock gives up; the fetch still answers 404 with `pending: true`, and the rewrap answers 500 ([#459](https://github.com/Concord-Voice/Self-Hosted/pull/459)).
- **Images:** Upgrade busybox, ssl_client and OpenSSL in the control-plane, media-plane and Redis auth controller images to fix CVE-2026-140044, CVE-2026-107494 and CVE-2026-124709.
- **Channels:** A legacy channel-override allow of Administrator (bit 62) never stands in for Manage Channels, Manage Channel Permissions or Move Members on a channel; the owner and role-granted Administrator keep their bypass ([#477](https://github.com/Concord-Voice/Self-Hosted/pull/477)).
- **Roles:** Assigning a role now also requires the assigner to hold, on each channel, every permission that role's channel overrides allow there; otherwise it gets the same 403 as the server-level escalation refusal. Rows on a voice channel's chat and a legacy Administrator (bit 62) allow are not counted, because they confer nothing ([#477](https://github.com/Concord-Voice/Self-Hosted/pull/477)).
- **Self-hosting:** Stop local users from blocking certificate provisioning and renewal-hook updates by locking the Certbot hook directory. Hook writers now lock a root-only file instead.
- **Channels:** **BREAKING** A voice channel's chat now uses its voice channel's permissions. A member who cannot see the voice channel can no longer read the chat or get its encryption key, and a member who can see it can read the chat. Setting or deleting a permission override on the chat, or turning on category sync for it, answers 400 `linked_voice_chat`. Migration 000210 removes the chat's own overrides and sync, keeping receipts, so a View Text deny on a chat stops applying: to keep a member out, deny View Voice Channels on the voice channel. The self-host runbook lists the removed denies. Do not run an earlier release against this schema: it would open every chat that a chat-level deny kept private.

## [0.4.0] - 2026-12-01

The first official Self-Hosted 0.4 release includes the server and installer changes from the unpublished 0.4 drafts. It includes the bundled MinIO fixes, the media-plane dependency updates, and installer and recovery fixes. Existing operators should follow the verified release guide for the supported update path.

**152 Total Changes** | 33 Added | 10 Changed | 1 Deprecated | 2 Removed | 27 Fixed | 79 Security

### Added

- **Privacy:** The account-erasure screen can preview owned servers with other members before email verification, so users can review the servers they must acknowledge before deletion.
- **Operations:** The nightly main-branch SonarQube Cloud scan now runs dependency analysis (SCA), and a daily `sonar-container-scan.yml` sends the service images and every digest-pinned image to SonarQube Cloud container scanning (beta). Neither blocks a pull request: OSV-Scanner and Dependabot keep the pull-request dependency checks, and Trivy keeps the image gate.
- **Operations:** Added a default-off control-plane blue-green rail to `concord-ctl.sh` (`CONTROL_PLANE_DEPLOY_PROFILE=control-plane-bluegreen`, managed production and staging only, never self-host) that rebuilds the control plane without 502s when no migration is pending, plus a read-only `control-plane migrations status` subcommand and a `MIGRATIONS_MODE=verify` startup setting that refuses to start on a schema that is not current. Do not turn the rail on before Concord-Voice/Desktop#68 and Concord-Voice/Desktop#64 ship.
- **Authentication:** Added `authority-ceremony`, an operator tool that signs account-key authority delegations and successions with two hardware keys, or with two key files on a self-hosted install (`--key-file`, `--yes`). It also writes a realm's anchors file (`make-anchors`) and prints a trust file's current delegation window (`show-trust`). Nothing runs it yet.
- **Authentication:** Added dormant checks to the account-key authority contract that refuse a delegation or succession before it is signed when clients would ignore it, halt on it, or see its cutover or supersession move backward. Nothing calls them yet.
- **Self-host:** Added `concord-selfhost authority renew --rotate-tls`, which also gives the account-key authority a new TLS key. The new delegation lists the old and new keys together, the authority switches to the new one, and the next renew drops the old one. Renew also refuses to run when the key in use is not the last one listed, or when a file from a failed rollback is left behind.
- **Self-host:** Added `concord-selfhost authority upgrade --export-dir DIR`, which sets up the account-key authority on an install that already has accounts, as init does on a new one. Upgrade never seals, because sealing existing accounts needs the control plane's side, which ships with the client integration. Init now also counts accounts again just before the seal and does not seal if one has appeared. Once either verb has finished, `concord-selfhost up`, `stop` and `down` manage the authority too, and `up` (and so `update`) rebuilds it and runs its database migrations. An authority failure there is a warning while nothing calls the authority.
- **Self-host:** Added `concord-selfhost authority renew`, which signs the account-key authority's next delegation with new signing keys and a new 180-day window, then restarts the authority. If the authority does not start on the new delegation, renew keeps it and tells you to fix the cause, because the authority may already have installed it. `concord-selfhost health` and the host agent's `/v1/health` now warn from 21 days before the delegation expires, and health fails once it has.
- **Self-host:** Added `concord-selfhost authority init --export-dir DIR`, which sets up the account-key authority once on an installed stack: its keys, the first delegation and its database. It writes the two recovery keys only to DIR, encrypted with a passphrase you type twice, and never to the host's disk. It refuses an install that already has accounts. Nothing uses the authority yet.
- **Self-host:** Added a dormant compose overlay that runs the account-key authority beside its own socket-only PostgreSQL, with a contract test that keeps owner credentials, signing keys and authority settings away from the control plane. The installer does not use it yet.
- **Authentication:** Added a dormant internal store for account-change request and origin rows, with caller-owned transactions and explicit retention of other decision obligations.
- **Self-hosting:** Operators can configure separate Stable and Pre-Release SPA discovery streams. Existing clients keep Stable behavior; remote SPA serving remains off by default, and invalid live configuration updates preserve the previous settings.
- **Self-hosted setup:** Fresh installer environment files now include explicit WebSocket event-budget settings, with preparation and rollback guidance for existing installations. Runtime delivery and activation remain separate steps.
- **Self-hosted setup:** `concord-selfhost backup` writes a checksummed archive of the database, bundled file storage and `.env`, and `concord-selfhost restore ARCHIVE --confirm` puts it back after checking that it matches this install.
- **Self-hosted setup:** `concord-selfhost update --to vX.Y.Z --confirm` moves an instance to a release tag only after verifying the tag's signature against the release keys in `release-signers`, then takes a backup before switching. Until release keys are published, it refuses every tag.
- **Self-hosted setup:** The Admin Console's Server page has an Actions panel to start, stop, restart, back up, restore from a listed backup and update to a release tag, with a security-key check before stop, restart, update and restore. It shows the running job's output. On TrueNAS (`CONCORD_AGENT_MANAGED_BY=truenas`) the agent refuses these actions and the panel points to the TrueNAS UI.
- **Self-hosted setup:** The Admin Console API can run the host agent's write actions. Stop, restart, update and restore need a fresh hardware-key check, and every attempt is recorded in the admin audit log.
- **Self-hosted setup:** The Concord Host Agent can start, stop, restart, back up, restore and update the server for the Admin Console. Each write runs as a background job that the console polls, one at a time; restore accepts only an archive in the install's backups folder, and update only a signed release tag.
- **Self-hosted setup:** `scripts/release/build-selfhost-deb.sh` builds a `concord-selfhost` package for Debian 12 and Ubuntu 24.04 (amd64 and arm64). It installs the host agent, its systemd unit and the setup wizard, unpacks the release into `/opt/concord` only when that directory does not exist, and enables and starts the agent so the setup wizard is ready. Upgrades and removal never touch `/opt/concord`.
- **Self-hosted setup:** On a host with no `.env`, the Concord Host Agent serves a setup wizard over HTTPS on port 9443. It checks the host, collects the install answers in the browser, and runs the installer. A one-time token is written to a root-only file and the certificate fingerprint to the agent's journal, and the wizard closes after a successful install or 60 minutes.
- **Self-hosted setup:** The Admin Console has a Server page that shows service status, health checks and recent logs through the Concord Host Agent. Each view is recorded in the admin audit log. It is connected only when the console is on and the `concord-agent` group exists.
- **Self-hosted setup:** Added the Concord Host Agent, a root service on a unix socket that serves status, health and log reads for the Admin Console. Its six write actions are start, stop, restart, backup, restore and update, under the gates described above; it refuses other actions and services.
- **Self-hosted setup:** `concord-selfhost status --json` and `health --json` print one machine-readable object, and `install-selfhost.sh --preflight-only [--json]` runs every host check without changing the host.
- **Authentication:** Added a dormant transaction-local source marker for future account-change writers, with closed source validation and caller-owned transaction completion.
- **Authentication:** Added an internal verified-session snapshot adapter for future step-up attempt accounting. Current request handling and attempt budgets are unchanged.
- **Authentication:** Added dormant SQL receipt accounting for future separate step-up attempt budgets. Current request handling and attempt budgets are unchanged.
- **Authentication:** Added a private process proof-work tracker for future step-up cutovers. Current request handling remains unchanged.
- **Self-hosting:** Operators can set separate minimum app versions for iOS and Android with `CLIENT_MIN_VERSION_IOS` and `CLIENT_MIN_VERSION_ANDROID`. `CLIENT_MIN_VERSION` still sets the desktop minimum. API: mobile clients send `X-Concord-Client-Platform` (`ios` or `android`), or `client_platform` on the WebSocket; any other value gets a 400.
- **Self-hosting:** Each self-host release now carries a CycloneDX JSON SBOM, `concord-selfhost-v<version>.cdx.json`, as an attested release asset. It lists every npm package and Go module the bundle's lockfiles and `go.mod` files pin, dev dependencies included.
- **Self-hosting:** Pushing a `v<VERSION>` tag now builds the self-host bundle (`concord-selfhost-<version>.tar.gz`, its manifest and `SHA256SUMS`) from the tagged tree in this repository and attests each file's build provenance. The release pipeline verifies the attestations and opens an unsigned draft. A release is not a supported install until it passes fresh-host acceptance.
- **CI:** Added a protected release acceptance workflow that verifies the attested Self-Hosted archive and records its fresh Ubuntu install and lifecycle checks.
- **Authentication:** Added a dormant, pure credential-authority v2 reference codec and independently reproducible test vectors. It parses only canonical passive records and is not imported by request handling, persistence, or account migration ([#405](https://github.com/Concord-Voice/Self-Hosted/pull/405)).
- **Encryption:** Added passive stored-format metadata (`e2ee_format`) to channel and DM history, pinned-message, reply-preview and edit responses, and to attachment reads. Attachment summaries in history and WebSocket message payloads also carry candidate uploader, key-epoch and scope fields, and attachment downloads return them as `X-File-E2EE-Format`, `X-File-Uploader-ID`, `X-File-Scope` and `X-File-Scope-ID` headers; none of these values is authenticated. The reserved create-request fingerprint remains internal and is never returned in message history.

### Changed

- **Operations:** The control plane's Go module path is now `github.com/Concord-Voice/Self-Hosted/services/control-plane`. Code that imports a control-plane package must use the new path.
- **Server:** The pending key-request reader checks each server's channel permissions in a separate function. Which requests a member sees is unchanged.
- **Server:** Control-plane request handlers were restructured into smaller functions to clear code-quality findings. Responses, error messages and permission checks are unchanged.
- **Operations:** `ATTESTATION_OIDC_SUBJECT_PREFIX` now defaults to `repo:Concord-Voice@264583090/Self-Hosted@1359565266:`, the immutable subject form this repository's GitHub OIDC tokens carry. Set it to bind attestation to a different repository. The self-hosted acceptance runner checks now admit this repository too.
- **Self-hosted setup:** The production Compose model now requires both WebSocket event-budget settings and forwards them to control-plane. Selected self-host commands take these values from root `.env`, so existing installations must prepare both keys before adopting this model; rendering does not authorize activation.
- **Self-hosted setup:** Fresh installs now write `WS_EVENT_BUDGET_ENABLED=false`, so budgets stay off until an operator sets `true`. The `concord-selfhost`, `concord-ctl.sh` and installer entrypoints, and the TLS helper's reader shell, start Bash in privileged mode, so shell functions and `BASH_ENV` from the calling environment cannot bypass their environment cleanup. Run the wrapper directly, not as `bash concord-selfhost`.
- **Operations:** WebSocket budget observability groundwork now exposes read-only aggregate engine snapshots. Collector publication, database catalogs and the matching Admin reader remain pending.
- **Server:** WebSocket event budgets now include validated startup settings, dedicated Redis ownership and checked shutdown cleanup alongside dispatch, token renewal and bounded refusal responses. Activation still requires compatible clients, configuration delivery and rollout checks.
- **Self-hosting:** Self-hosted deployments now ship from the dedicated Self-Hosted repository, with the service, admin, and package checks running in its own CI.
- **Legal:** The server is now licensed under the Concord Voice Source License 1.1, effective November 30, 2026. The add-on permission ships beside `LICENSE`, and outside contributors accept the Contributor License Agreement once.

### Deprecated

- **Recovery:** The 6-digit email recovery code is deprecated. It still works for clients that do not ask for a recovery key, and operators can turn it off with `RECOVERY_LEGACY_CODE=false` once every client accepts recovery keys ([#361](https://github.com/Concord-Voice/Self-Hosted/pull/361)).

### Removed

- **Voice:** Removed the unused `POST /channels/{id}/voice/authorize-action` route. No client or service called it, and it now returns 404.
- **Authentication:** Removed the compiled `authority-ceremony` binary that was committed with the tool's source. Build the tool from source; build outputs are now ignored.

### Fixed

- **Self-hosting** updates the existing Certbot deploy hook when an attested archive changes the coturn image. Hook writers serialize replacement and delivery, and a failed transaction restores the previous hook. ([#530](https://github.com/Concord-Voice/Self-Hosted/pull/530))
- **Authentication:** Packaged Desktop clients can again sign in to an explicitly configured self-hosted server when Chromium marks the exact `app://concord` request as cross-site; other cross-site origins remain rejected.
- **Authentication:** MFA backup-code claims now consume only the matched code, so concurrent sign-ins using different codes do not invalidate each other.
- **Voice:** A Server Voice join delivered twice, for example to both control planes during a blue-green cutover, no longer disconnects the user who just joined. The participant row now records the admission and socket it consumed, so the second delivery is treated as a replay of the committed join even when the two control planes stamped it differently.
- **Redis:** With managed Redis credentials (`REDIS_CREDENTIAL_MODE=managed`), the control plane may now use the Admin Console's step-up handles for server actions, so step-up-gated server actions complete. It may also read (but not write) the voice-join pause key, so voice joins no longer log a Redis permission error on every attempt.
- **Account authority:** Recovery ceremonies can sign and add a succession that clears a delegation halt, while other commands and malformed trust inputs remain refused. Removed an obsolete private-policy citation that blocked importing the server changes downstream.
- **Voice:** `concord-ctl.sh media-legacy-pause` and `media-legacy-resume` now work with managed Redis credentials (`REDIS_CREDENTIAL_MODE=managed`). The Redis credential controller used to refuse every read and write of the voice-join pause, so a pause could not be set, given a test user or lifted.
- **Voice:** Voice room presence writes to Redis now time out like the other media-plane Redis calls, and clearing an empty room no longer removes a user who joined during the clear.
- **Self-hosted CI:** Build and configuration checks now provide explicit WebSocket budget settings, so required production inputs do not prevent those checks from rendering Compose.
- **Account authority:** Owner cancellation now lets an in-flight lock-health ping finish within its existing timeout before explicitly releasing the serve lock.
- **WebSocket:** Canceled socket and server lifetimes stop queued frames before activity tracking or handler work, including when event budgets are disabled.
- **Operations:** Required PR builds now use the reviewed CI producer with exact-revision scanner checks, four control-plane test shards, and synthetic Compose build inputs.
- **Operations:** The production-image build job now supplies synthetic WebSocket event-budget settings when it renders Compose, without changing deployment settings.
- **Connections:** WebSocket input waiting on pacing or a full server queue now stops when its connection is canceled or the server shuts down.
- **Operations:** Protected PR Semgrep, ESLint, and govulncheck scans now check out the exact merge revision selected by required CI; same-repository SARIF uploads use that revision even if GitHub regenerates another merge commit.
- **Admin Console:** A database error while saving a new hardware key at enrollment now returns 500 and logs an error, not a 401 "authentication failed" with no error log. A key that is already registered is still refused with the 401 and an audit row.
- **Admin Console:** A database error while looking up the admin on sign-in or on the enrollment page now returns 500 and logs an error. It used to return the 401 for an unknown user, which counted as a wrong password and wrote a failure audit row. Those two routes also refuse request bodies over 8 KiB.
- **Messages:** Channel and DM storage-capacity refusals now return the bounded original send nonce and the affected channel or conversation identifier, so current clients can mark exactly the rejected optimistic send as failed.
- **Self-Hosted:** Startup and TLS health checks accept the bundled coturn entrypoint and verify its read-only bind mount.
- **Self-Hosted:** The rendered nginx API host guard no longer requires larger hash buckets just to combine two hostnames.
- **Self-Hosted:** The stop command records media retirement and retains the containers so the installation can restart safely.
- **Accounts:** If you verify your email while an erasure link is pending, the server rejects the old link with a stale-confirmation response. Desktop v0.4.0 can clear that link and prompt you to start again.
- **Voice:** Fixed media startup with trusted proxies and restored support for expanded IPv6 proxy host routes with a dotted tail.
- **Self-Hosted:** Restore now preserves named volumes while clearing temporary Compose containers before guarded startup.
- **CI:** Protected Sonar analysis keeps Go coverage for matching pull-request source when the tested merge also includes changes from the base branch.
- **Host agent:** The 202 response to an action (`POST /v1/actions/<name>`) now always reports the job it just started as `running`; a job that finished quickly could be reported as `succeeded` in that response.
- **Self-host:** Host Agent exports now fit existing display labels to the importer’s UTF-8 limit, and the upgrade runbook stages the exporter and audit rotation before activation.

### Security

- **Encryption:** Added dormant stored-format and request-fingerprint metadata for the staged E2EE reader migration; no writer or fallback behavior is enabled.
- **E2EE:** Added dormant, strictly typed readers for the proposed non-media context format. They require an expected context and do not activate new ciphertext writers or change live decryption.
- **Recovery:** Email account recovery can now send a single-use recovery key that cannot be guessed, so wrong attempts by others can no longer block the account owner's email recovery. A client asks for one with `format: "token"` on `/auth/recovery/begin` and submits it as `token` on `/auth/recovery/verify-code`. Each account has one live recovery email at a time, valid until the resend wait ends (15 minutes for the first three emails in a day, then 60 minutes); a key request replaces a live 6-digit code ([#361](https://github.com/Concord-Voice/Self-Hosted/pull/361)).
- **Voice:** When a second session of the same account joins a DM or a channel, the replaced session's socket is now disconnected, and a user-wide revocation also disconnects that account's other sockets still in the room, so neither keeps receiving room events. Each account may hold at most 4 voice connections on each media-plane node, 200 of each node's 1,000 connection slots are kept for users who hold none, and a connection that stays outside a room for 30 seconds is released. `set-deafen` now requires the caller to be in the room, one member can move a room's camera layering gate at most twice in 30 seconds, media-plane log lines bound every logged value, and `consume` ids and handshake usernames are validated before use.
- **WebSocket:** Updated the control plane's `gorilla/websocket` dependency to the upstream fix for predictable client frame mask keys (GO-2026-6278).
- **Voice:** Admit media-frame v6 for a coordinated desktop upgrade. The shared client encryption module now authenticates clear codec framing, refuses unknown or older frames, and bounds missing-key work; active rooms still require one exact format version ([#384](https://github.com/Concord-Voice/Self-Hosted/pull/384)).
- **Authentication:** SSO initiation now scopes its fail-closed provider budget to the trusted client IP, so one caller cannot consume another caller's allowance. Allowed browser origins can send the required SSO client-binding header ([#382](https://github.com/Concord-Voice/Self-Hosted/pull/382)).
- **Encryption:** Reject imported RSA account public keys below 4096 bits before wrapping channel keys to them ([#379](https://github.com/Concord-Voice/Self-Hosted/pull/379)).
- **Encryption keys:** DM key distribution now clears fulfilled pending requests inside its transaction and preserves a recipient's recovery request when their key is reset concurrently.
- **Sessions:** The password-free revocation allowance is now committed atomically with session revocation. This change requires a coordinated control-plane cutover; existing accounts may need their password and enrolled MFA for up to 24 hours after migration.
- **Encryption keys:** Channel and DM key distribution no longer takes a second database connection while it holds a lock, so many concurrent distributions can no longer stall every other request. Distribution and DM key rotation now give up after a 5-second lock wait or a 15-second statement and return 503 instead of hanging, and the pool closes connections left idle inside a transaction for 60 seconds (VULN-079).
- **Encryption keys:** A key request for someone who already holds the current key is no longer stored, and such requests are cleared after a distribution. `GET /api/v1/e2ee/pending-keys` is now paged (`limit`, `cursor`, `next_cursor`; 100 per page by default, up to 200) and reads at most 1,000 rows per request. The cursor is opaque and sealed, so it reveals nothing about requests the caller cannot see. Older clients still get the first page (VULN-080, VULN-207).
- **Calls:** Clearing private-call activity now reaches only clients that received the participant state, preventing cross-tenant participant disclosure ([#305](https://github.com/Concord-Voice/Self-Hosted/pull/305)).
- **Media plane:** Updated `qs` to 6.17.1, which encodes keys when `stringify` runs with `allowEmptyArrays` (CVE-2026-110910) ([#330](https://github.com/Concord-Voice/Self-Hosted/pull/330)).
- **Development tooling:** Updated the root package and the Admin Console to patched `undici` 8.12.4 and `minimatch` 11.0.7 ([#330](https://github.com/Concord-Voice/Self-Hosted/pull/330)), and removed the second ESLint 8 copy that the root lint tooling installed ([#334](https://github.com/Concord-Voice/Self-Hosted/pull/334)).
- **Admin Console:** Enrollment reset now invalidates earlier enrollment tokens, ceremonies, and console sessions. WebAuthn sign-in persists the credential counter before issuing a session and rejects a stale nonzero counter; a failed or raced finalization issues none ([#309](https://github.com/Concord-Voice/Self-Hosted/pull/309)).
- **Admin Console:** The database now rejects zero administrator session generations, so legacy sessions that decode as zero cannot match stored administrator authority ([#371](https://github.com/Concord-Voice/Self-Hosted/pull/371)).
- **Sessions:** Concurrent revocation requests can use only one free session revocation per rolling 24-hour window ([#306](https://github.com/Concord-Voice/Self-Hosted/pull/306)).
- **Servers:** MFA policy-change notifications now reach only the server owner and Administrators who can read the setting; ordinary members no longer see when it changes ([#304](https://github.com/Concord-Voice/Self-Hosted/pull/304)).
- **Recovery:** Starting account recovery returns before account lookup and email delivery. Authentication and ownership-transfer logs no longer include email addresses, SMTP error text, or device identifiers ([#307](https://github.com/Concord-Voice/Self-Hosted/pull/307)).
- **Self-host:** Updated coturn to 4.19.0, Redis to 8.10.3, NATS to 2.15.3 and the PostgreSQL base image to 16.16, and the media-plane image now upgrades zlib. This clears the fixable OS-package and Go findings that the container scans reported in these images.
- **Voice:** Frames Picture-in-Picture can now receive every active microphone and camera while participant consumer limits still block clone-everything egress exhaustion ([#303](https://github.com/Concord-Voice/Self-Hosted/pull/303)).
- **Authorization:** Alternate UUID spellings no longer bypass the affected permission, hierarchy, channel-key, group-DM creator, voice, message, and purge checks. Those paths emit canonical IDs, and invalid write targets are rejected before mutation.
- **Voice:** Voice moderation now checks the moderator before it reveals anything about the target's voice state, and a refused caller gets the same answer whatever the target is doing. User-mute, user-deafen, disconnect and temporary-access revoke now honour channel denies of Mute Members, Deafen Members and Move Members, and a moderator can no longer act on someone in a channel the moderator cannot see. Moving a member now needs Move Members on both channels and the mover's own access to the destination, including Speak when the move gives temporary access, and every such move is audited. Server mute and server deafen stay server-wide. Several of these routes now answer 403 where they answered 400.
- **Self-host:** Restore now rotates the JWT signing secret, revokes restored refresh tokens, and clears old opaque authorization state from Redis before startup, invalidating captured credentials that an older backup could otherwise revive ([#308](https://github.com/Concord-Voice/Self-Hosted/pull/308)).
- **Privacy:** Invisible presence now stays indistinguishable from offline in server counts, member timestamps, and group-DM calls. Member `last_seen` is available only on your own row. Profile and transfer details reach only people allowed to see them, and blocking a stranger no longer notifies them.
- **Authentication:** Backup-code verification and status reads now accept only exact bare SHA-256, `v1$` SHA-256, or bounded `v2$` Argon2id hashes, and fail closed on malformed stored values. New codes still use the bare format until all serving replicas have this reader; the v2 writer and database migration follow in a separate rollout ([#290](https://github.com/Concord-Voice/Self-Hosted/pull/290)).
- **Registration:** New account requests now reject bodies over 64 KiB and oversized decoded key material before password hashing, and check existing email and username conflicts before expensive work ([Self-Hosted PR #293](https://github.com/Concord-Voice/Self-Hosted/pull/293)).
- **WebSocket:** When client attestation is required, JWT fallback upgrades now validate the session's attestation proof before admitting the socket; the single-use ticket path remains unchanged ([Self-Hosted PR #293](https://github.com/Concord-Voice/Self-Hosted/pull/293)).
- **Accounts:** Registration confirmation now binds each email code to the current normalized pending email, so a rotated address cannot be verified with an earlier code ([#298](https://github.com/Concord-Voice/Self-Hosted/pull/298)).
- **Dependencies:** Go 1.27.4 for the control plane and its container builders ([GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859), a `net/http` request-body limit race).
- **Authentication:** **BREAKING** SSO account linking now completes only after any enrolled MFA factor is verified and current password policy is rechecked. Apple and Google initiation require the Desktop client-binding header, reject bursts above 600 per minute per provider and trusted client IP, and stop allocating state on Redis errors; the six public cookie-creating auth routes require JSON and reject cross-site requests. SSO registration, linking, session creation, and Apple client-secret requests now reject bodies over 128 KiB with 413 `request_too_large`. Registration caps encoded and decoded E2EE wrapped keys and salts, while provider JWKS refreshes replace withdrawn keys and bound unknown-key fetches. In-flight SSO attempts must restart after upgrade, and older Desktop builds cannot initiate SSO once server enforcement is deployed ([#299](https://github.com/Concord-Voice/Self-Hosted/pull/299)).
- **Self-hosted setup:** Client IP limits and bans use the address nginx has authenticated: forwarding headers are overwritten, and both services trust only the measured exact proxy address. Cloudflare client addresses are restored only after a deployment-specific Authenticated Origin Pull check; direct media remains separate ([#291](https://github.com/Concord-Voice/Self-Hosted/pull/291)).
- **Accounts:** **BREAKING** MFA step-up attempts now share one per-account limit of five codes in fifteen minutes across session, security, ownership, DM purge and clear-history actions and turning off purge verification; recovery and registration code guesses keep their limits across new codes, email changes and re-registration. Exhausted budgets return 429 with a retry delay, and unavailable budget checks fail closed. API: `POST /sessions/revoke-all`, `DELETE /sessions/{id}` and `PUT /sessions/revocation-mode` now require `password` and, if MFA is enrolled, `mfa_code`; an exhausted budget is 429 with `step_up_budget_exhausted`, an unavailable one 503 with `step_up_budget_unavailable` ([#285](https://github.com/Concord-Voice/Self-Hosted/pull/285)).
- **Accounts:** WebAuthn sign-in and inline confirmation now atomically advance authenticator counters and reject clone warnings before granting access, while credential registration enforces the ten-key limit again when the final write commits ([#288](https://github.com/Concord-Voice/Self-Hosted/pull/288)).
- **Authentication:** Pre-auth source budgets now aggregate native IPv6 by `/64`
  (while IPv4 remains `/32`) across nginx, control-plane, Admin Console, and
  media admission. Authentication returns 503 with a jittered `Retry-After` of 2 to 4 seconds when Redis
  cannot count an attempt; production media refuses to start without a valid
  trusted-proxy source ([#294](https://github.com/Concord-Voice/Self-Hosted/pull/294)).
- **Container images:** The control-plane and Redis auth controller images upgrade zlib to 1.3.2-r1 for CVE-2026-85091 (heap buffer overflow in `gz_vacate()`).
- **Dependencies:** Updated media development tooling and the CI license checker to patched minimatch and glob versions while retaining dependency attribution checks.
- **Accounts:** **BREAKING** Guessing passwords on the key-reveal route now counts toward the same sign-in failure ban as the login page, and its attempt limits fail closed. Wrong passwords there, and when changing your password, resetting your encryption keys or changing your sign-in security settings, now count toward the same lockout as sign-in: five lock the account. API: a wrong `current_password` on `POST /api/v1/users/me/keys/reveal` is now 403 `invalid_current_password` instead of 401, a locked account gets 423 `account_locked`, and an account with no password gets 400 `no_password`.
- **Accounts:** Sending many wrong passwords at the same moment no longer gets more than five guesses checked before the account locks. Each guess now counts toward the lockout before its password is checked, on sign-in, linking a sign-in provider, key reveal, password change, key reset and the sign-in security settings. A correct password that finishes during such a burst no longer lifts the lock, and a sign-in for an unknown email fails safely when the lockout store is down.
- **Accounts:** Wrong passwords when revoking a session, changing the session revocation mode, removing an authenticator, regenerating backup codes, changing MFA settings, transferring ownership or confirming a purge now count toward the same five-guess lockout as sign-in. API: a locked account gets 423 `account_locked` on these routes.
- **Admin Console:** Wrong passwords and wrong enrollment tokens on the hardware-key enrollment page now count toward the same lockout as Admin Console sign-in: about five failures lock the account and the IP address. A locked account cannot start enrollment, and an admin that has already enrolled can no longer use the enrollment page to check a password. An enrollment that has already started can still finish. API: a locked account gets 429 on `POST /admin/api/v1/enroll/begin`, the same as on sign-in.
- **Admin Console:** Sending many wrong passwords at the same moment no longer gets more than five of them checked, on sign-in or on the enrollment page. Each guess now counts toward the lockout, for the account and for the IP address, before its password is checked. A lock that runs out no longer resets the penalty: repeated locks now last 1, 2, 4 ... up to 60 minutes. Failed guesses now stay counted until an hour passes with no new guess, not one minute. A completed sign-in clears the account's failed attempts and lock but keeps the penalty level, and it never lifts an IP address lock or clears the failed attempts of other guesses from that address; it gives back only the one guess its password step counted, on the address that password step came from. A correct password that never finishes the hardware-key step now counts as a guess. A rejected hardware-key response at sign-in no longer counts as a guess: only password guesses do.
- **Admin Console:** Sign-in and enrollment failure logs no longer include submitted usernames; failure classification and audit records are preserved. Challenge-store and corrupt-challenge failures now return a logged 500 rather than an unlogged 401; unknown and expired handles still return 401.
- **Admin Console:** New `control-plane admin unlock <username>` command clears an admin's lock, failed attempts and penalty level, so the next correct sign-in succeeds. Managed Redis deployments need the updated ACL manifest, which lists the new `admin_lockout:*_lock:*` and `admin_lockout:*_level:*` keys.
- **Attestation:** `ATTESTATION_OIDC_SUBJECT_PREFIX` now accepts the immutable GitHub subject form `repo:<owner>@<id>/<repo>@<id>:`, which binds release publishing to fixed owner and repository IDs, so a renamed or re-registered name cannot publish. The server warns at startup when the prefix uses the name-only form `repo:<owner>/<repo>:`, which matches no token from a repository that issues immutable subjects.
- **Voice:** Pin coturn to 4.19.2 for upstream TURN security fixes ([coturn 4.19.1](https://github.com/coturn/coturn/releases/tag/4.19.1), [coturn 4.19.2](https://github.com/coturn/coturn/releases/tag/4.19.2)).
- **Channels:** Channel and category permission overrides now accept only permissions that apply to a channel. Text and voice channels each have their own set, and a write that names any other bit answers 400 with `invalid_override_bits: true` and the refused bits in `invalid_bits`. Migration 000209 strips refused bits from existing overrides, also removes existing Manage Channels (bit 3) allows, which ends per-channel message-expiration grants, keeps a receipt of each change, and adds CHECK constraints. Administrator (bit 62) overrides are removed by a cleanup at boot and on the next write to the channel, and each removal is audited. For archive installs, recover the prior release into a fresh PostgreSQL database using the matching pre-update backup and JetStream capture.
- **Channels:** **BREAKING** A channel's type can no longer be changed. `PATCH /channels/:id` with a `type` other than the channel's current one, text to bulletin included, answers 400 `Channel type cannot be changed` and changes nothing; delete the channel and create it again instead. No current Desktop, Mobile or admin client sends a type change.
- **Messages:** Editing a channel message now requires `PermManageOwnMessages` itself inside the edit transaction; only delete still accepts `PermManageAllMessages` for your own message. Channel and DM edits refuse server-authored rows, such as expiration-policy events, even when they record the editing user as author ([#450](https://github.com/Concord-Voice/Self-Hosted/pull/450)).
- **Channels:** A channel or attachment you cannot see now answers exactly as one that does not exist. `GET /channels/:id/voice/participants` answers 403 for any channel that is not a voice channel, hidden or not, as it does for an unknown ID, instead of an empty list; a member removed mid-request gets the same 403 instead of 500. `GET /media/attachments/:file_id` answers 404 `File not found` for every refusal, the same as a missing file, instead of 403; uploads still answer 403. The participants list, channel unread counts and server unread status answer 500 when a row cannot be read, instead of returning an incomplete list ([#446](https://github.com/Concord-Voice/Self-Hosted/pull/446)).
- **Messages:** Bounded new permanent message-ID reservations with a global limit and a lifetime per-account limit that includes system events. Deleting or expiring messages does not restore capacity. A full quota refuses new channel and DM sends, and rolls back expiration-policy changes that need durable events, without reopening old IDs; operators can inspect and raise the limit after checking disk capacity.
- **Accounts:** Removing a TOTP or WebAuthn factor now requires a fresh, route-bound second-factor proof whenever the account has inline MFA; a password alone cannot remove the factor ([#297](https://github.com/Concord-Voice/Self-Hosted/pull/297)).
- **Accounts:** Unlinking an SSO identity and enabling SSO security trust now require a fresh, route-bound proof inside the protected transaction. Disabling that trust remains an ungated strengthening ([#297](https://github.com/Concord-Voice/Self-Hosted/pull/297)).
- **Accounts:** Erasing an account now requires fresh proof and explicit confirmation of any owned servers with other members. An unverified email address also requires a one-use confirmation link ([#297](https://github.com/Concord-Voice/Self-Hosted/pull/297)).
- **Servers:** Confirming an ownership transfer now requires a fresh proof ([#297](https://github.com/Concord-Voice/Self-Hosted/pull/297)).
- **Sessions:** A bearer session can log out only its own login family. Supplying another same-account family's session ID now returns 403 `invalid_logout_target` without revoking either family ([#297](https://github.com/Concord-Voice/Self-Hosted/pull/297)).
- **Encryption:** Added a dormant, permanent global reservation namespace and verified online-baseline gate for future message-v1 identifiers. No message writer or client behavior is enabled ([#403](https://github.com/Concord-Voice/Self-Hosted/pull/403)).
- **Encryption:** Added a dormant canonical message-v1 create fingerprint codec and vectors. No message writer, replay classifier, or client behavior is enabled ([#404](https://github.com/Concord-Voice/Self-Hosted/pull/404)).
- **MFA:** New backup codes are stored as salted Argon2id hashes, one random salt per code, so a database read no longer yields unsalted SHA-256 digests of them. Migration 000207 marks each existing hash with an explicit `v1$` prefix. Upgrade only from a release that already reads the versioned formats, or stop every older control-plane process before migrating. Rolling the schema back refuses once any new code has been generated.
- **MFA:** At most four backup-code Argon2id hashes run at once across the control plane, so a burst of TOTP setup, backup-code regeneration or backup-code sign-in requests can no longer exhaust its memory. A request that cannot get a slot within 5 seconds gets 503 with `Retry-After: 1` on every MFA sign-in and step-up route, and the attempt it was charged is returned, so a busy check never counts toward the 5-attempt step-up budget or the sign-in attempt limit. The attempt goes back only to the window it was counted in, so a request that waits past the end of a window cannot cancel a wrong code counted in the next one and keep the lockout from arming. A sign-in attempt refused past the limit judges no code, so it gets its attempt back too and arms no lockout: only a wrong code locks the account out. If that attempt cannot be returned, the refusal arms the lockout instead, and fails closed when it cannot.
- **MFA:** `POST /mfa/email-sms/setup` and `PUT /mfa/recovery-only` accept only their known methods, at most two and four entries, and refuse a longer list or another method with 400 before the step-up check. A repeated method is sent, coded and stored once.
- **Admin Console:** Creating an admin through `POST /admin/api/v1/admins` now needs a fresh security-key check from the acting admin, begun with `POST /admin/api/v1/admins/stepup` and sent as `stepup`; the check can be redeemed only by the session that began it, and both routes allow 5 attempts per hour for each admin from each IP, so another admin behind the same address cannot use up that budget. A new admin username must be 1 to 64 lowercase ASCII letters (`a`-`z`), digits, `.`, `_` or `-`, beginning and ending with a letter or a digit, and is refused when it reads like an existing admin's, including one created before this rule. The comparison applies NFKD normalization and Unicode case folding, drops accents, format characters and default-ignorable characters, treats whitespace, `.`, `_`, `-`, the minus sign and the middle dot as one separator (a run counts as one, and separators at either end are ignored), maps a curated set of the Cyrillic, Greek and Latin letters drawn like another Latin letter (such as the dotless i, U+0131) to that letter, folds `1`, `i`, `l` and `|` together and `0` and `o` together, and reads `m` as `rn`, `w` as `vv` and `d` as `cl`. So `alice`, `Alice`, `a1ice` and `alice` spelled with a Cyrillic `а` cannot coexist, nor `ops0` and `opso`, `zoe` and `Zoë`, `ops-team` and `Ops Team`, or `dave` and `dave.`; lookalikes outside those rules, such as letters of other scripts or letters missing from that set, are not detected. `control-plane admin unlock` now accepts `--` before the username, so `unlock -- <name>` reaches an existing admin whose name begins with `-`, and `reset-enrollment --username=<name>` takes such a name as well. A refused name is a 400, and a taken one a 409, before the security-key check is spent, `adminctl bootstrap` refuses the same names, and concurrent creations are checked one at a time. The create body is decoded strictly (no unknown fields, at most 16 KiB). A security-key check that does not verify is a 403 `stepup_failed`, and one that cannot be checked because storage failed is a 503; the begin route answers 403 `stepup_unavailable` to an admin with no enrolled key and 400 to any body other than `{}`. Existing admins keep signing in under their current usernames. Every attempt that reaches the security-key check is audited with its reason; one refused earlier as malformed, lookalike or taken is not. Each sign-in tells the admin how many admins were added, in the console or with `adminctl bootstrap`, since they last saw that notice and still exist, matched by the new admin's id, so an admin removed because its enrollment token could not be issued is not counted and a retried creation counts once; a creation row written before this release counts as one admin. The portal confirms it has shown the notice with `POST /admin/api/v1/signin-notice/ack`, and the server accepts only a cursor it showed that session, so a notice that never reached the screen is shown again at the next sign-in. The security-key sign-in returns the count only when the portal sends `signin_notice: true`, which the current portal does, so a portal tab opened before the upgrade still signs in ([#432](https://github.com/Concord-Voice/Self-Hosted/pull/432)). If the count cannot be read, the sign-in still succeeds without it, and when no sign-in of that admin has been counted yet, the next count starts at the earlier of their own creation and their first sign-in, not at the start of the log. The count is ordered by audit row, not time, so a creation that commits while a sign-in is being recorded is still reported, however long either takes, and those transactions run READ COMMITTED whatever the database default. If the creation cannot be audited, its commit outcome is unknown, or its enrollment token cannot be issued, the unenrolled admin is removed (or, if that delete fails, kept for `reset-enrollment` and audited as kept), so the request can be retried. During a rolling deploy, a replica still on the previous release does not enforce any of this; finish the deploy before relying on it. Migrations 000203 and 000204 index the admin audit log so that count stays fast on a large log; they build concurrently and must be applied after 000202.
- **Recovery:** **BREAKING** A recovery token now names the credential epoch it was issued against and lives 15 minutes instead of 25 hours. A password change or a completed recovery rotates that epoch, so every earlier or sibling token is refused, and a token issued before this release is refused too. The device-recovery routes (create, poll and complete) now refuse a token already spent on a reset. Only a session on a designated trusted device can list or answer a device-recovery request. `GET /api/v1/mfa/trusted-devices` and `GET /api/v1/sessions` no longer return `machine_id`.
- **Accounts:** Sign-in rate limits, auth bans, the Admin lockout, the nginx limits and voice connection admission now count an IPv6 client by its /64 and an IPv4 client by its address, so rotating addresses inside one /64 no longer resets a budget. When the counter backend is unavailable, these checks refuse the request with a 503 instead of letting it through. Voice admission gives a trusted proxy that sends no client address ten times the per-client limit, so one missing header cannot block voice for every user.
- **Self-hosting:** **BREAKING** Host Agent write actions (start, stop, restart, backup, restore, update) now need a fresh security-key approval, checked against root-owned authorizer records. Before the first admin login on an upgraded install, host root must export each admin's credentials, run `concord-agent authorizer import`, restart `concord-agent`, re-copy the systemd unit, run `install -d` for `/etc/concord-voice/agent-authorizers` and run `systemctl daemon-reload`. Until then admin WebAuthn login fails closed with 503. Upgrade the control plane before or with the agent. See "Upgrading an existing install" in the Host Agent runbook ([#295](https://github.com/Concord-Voice/Self-Hosted/pull/295)).
- **Self-hosting:** **BREAKING** Host Agent writes now need an out-of-band alert destination. Host root creates `/etc/concord-voice/agent-alert.json` (root-owned, mode `0600`) with an `https` `webhook_url`, restarts the agent and checks it with `concord-agent alert test`. Until then every write is refused with 503 `alerts_not_configured`. The agent reports every admitted action, and refusals, to that webhook ([#295](https://github.com/Concord-Voice/Self-Hosted/pull/295)).
- **Self-hosting:** Each admin uses the same hardware key to sign in and to approve host actions, with one root-owned sign counter per key. Register a primary and a backup key per admin; the console's Security keys page adds the backup key ([#295](https://github.com/Concord-Voice/Self-Hosted/pull/295)).
- **Self-hosting:** The Host Agent binds each approval to its own record of the action and arguments, and records the outcome in a root-only audit file before a job starts. If that record cannot be written, the write is refused.
- **Self-hosting:** The Host Agent refuses an `update` to an older release with 409 `update_downgrade_refused`, and with 409 `running_version_unknown` when it cannot read the install's `VERSION` file. Roll back as root on the host ([#295](https://github.com/Concord-Voice/Self-Hosted/pull/295)).
- **Self-hosting:** Backups now refuse when the target holds 24 archives, when free space is below twice the source size plus 1 GiB, or when a backup or update already ran in the last hour. The agent answers the last case with 429 `backup_rate_limited` and keeps the time across restarts. Nothing is pruned automatically.
- **Self-hosting:** A Host Agent refusal for a running job, the hourly backup limit or a missing alert destination no longer spends the admin's key approval.
- **Self-hosting:** The Host Agent authorizer store holds at most 64 active keys; revoked keys no longer count and are never dropped. A write past the 1 MiB file limit is refused. `concord-agent authorizer revoke` now also blocks console sign-in with that key, and `concord-agent authorizer import --reinstate` restores it. An agent that started with no usable authorizer file restarts itself within about 15 seconds of the first import, so its keys take effect without a manual restart.
- **Self-hosting:** The setup wizard admits at most four connections per source address (IPv6 sources are counted per /64).
- **Self-hosting:** Added the root-only `concord-selfhost admin reset-enrollment --username <handle> [--admin-id <uuid>]`. It revokes the admin's Host Agent trust before resetting enrollment, asks for confirmation on a terminal and needs `--admin-id` without one; the direct control-plane reset now refuses while the admin is still trusted.
- **Authentication:** Admin WebAuthn login now verifies the authenticator counter against the Host Agent's record and rejects a clone warning.
- **Authentication:** Cloudflare Access key verification now fails closed, with bounded refreshes. A cached key stops verifying once its key set is over 1 hour old unless a refresh succeeded, and a lookup with no usable key set returns 503 `jwks_unavailable`, distinct from the 403 returned when a fresh key set does not hold the key. Refreshes run at most once a second, misses are cached for 1 minute in a 256-entry cache, bodies are limited to 1 MiB, and keys refresh 10 minutes before expiry. During a Cloudflare certs outage that outlasts that window, Access-gated admin sign-in fails until a refresh succeeds.
- **Storage:** Updated bundled MinIO for new installs and upgrades. The image updates Apache Thrift, jsonparser, Go NTLMSSP, Paho MQTT, the MongoDB Go driver, Go SSH, and edwards25519 ([#505](https://github.com/Concord-Voice/Self-Hosted/pull/505)).
- **Voice:** Updated Engine.IO and its WebSocket dependencies, and patched Cross-spawn across the build workspaces.

## [0.3.0] - 2026-11-01

The server is ready for paid plans: Supersonic and Wing subscriptions, a 30-day
Supersonic trial, plan changes, and code credit. Servers can require MFA for
dangerous actions, and purges and message timers can keep pinned messages.

**84 Total Changes** | 13 Added | 14 Changed | 31 Fixed | 26 Security

### Added

- **Billing:** Settings ▸ Subscription lists each plan with its monthly and yearly price and opens a secure Stripe page to subscribe or manage billing.
- **Billing:** New subscribers get a 30-day free trial of Supersonic. The card is collected first, and billing starts when the trial ends. Wing has no trial.
- **Billing:** Subscribers can change plans in Settings, see the amount due before an immediate switch, and withdraw a change that is booked for renewal.
- **Billing:** A Wing subscription can share Supersonic with one friend. Invite the friend from Settings ▸ Subscription. You can change your +1 once every 30 days.
- **Billing:** A premium code redeemed on a paid subscription becomes account credit that your next renewals use first. A code for a different plan shows the credit and asks you to confirm.
- **Servers:** Owners can require MFA for dangerous actions from Server Settings. Members then confirm each dangerous action with a code or security key ([#3454](internal development reference omitted), [#3456](internal development reference omitted), [#3675](internal development reference omitted)). API: send `mfa_code` on a retry after a 403 `mfa_required`. `GET /api/v1/server/capabilities` reports `features.mfaEnforcedDangerousActions`.
- **Servers:** Delete Role asks you to confirm and names the role first ([#3675](internal development reference omitted)).
- **Messages:** Every purge has an "Include pinned messages" option, off by default ([#3458](internal development reference omitted), [#3552](internal development reference omitted)). API: `include_pinned` and `features.purgeKeepsPinned`.
- **Messages:** Message expiration timers can keep pinned messages, and new timers keep them by default ([#3459](internal development reference omitted)). API: `include_pinned` and `features.expirationPinnedPolicySupported`.
- **Operations:** `provision-secrets.yml` now carries `APP_ATTEST_APP_IDS`, so production can turn on iOS App Attest from a GitHub variable (ADR-0010 D17).
- **Operations:** Blue/green media deployment can move new voice rooms to a second instance while existing rooms drain. It is off by default ([#2752](internal development reference omitted)).
- **Operations:** A separate West staging deployment path is available. It stays off until its secrets, access, and checks are complete. West is not a production site ([#2751](internal development reference omitted)).
- **Operations:** Groundwork, off by default: managed ingress verification ([#3667](internal development reference omitted)), managed egress ([#4048](internal development reference omitted)), Redis credential rotation ([#3930](internal development reference omitted)), TURN credential rotation ([#3931](internal development reference omitted)), and shared media listeners. Each needs host checks and approval before activation.

### Changed

- **Voice:** Updated server voice transport dependencies.
- **Plans:** Every account can create any number of servers, search as far back as a subscriber, and customize theme colors. One account can create up to 10 servers in 24 hours ([#3861](internal development reference omitted)).
- **Web:** Opening the web address in a browser shows a link to download the desktop app, not an "Update Required" prompt.
- **Search:** Message search looks back 90 days or 600 messages at a time, loads older results as you scroll, and says when it is paused or stopped ([#3875](internal development reference omitted)).
- **Security:** Purge, purge protection, DM Clear, and Security settings prompts ask only for the methods your account uses. A passkey or security key works in one step ([#3660](internal development reference omitted), [#3673](internal development reference omitted)).
- **Privacy:** New accounts start with stricter defaults for friend requests, voice details, call presence, and notification previews. Existing choices do not change.
- **Friends:** Under Mutual Servers, people who share a server or a mutual friend with you, or who have your friend code, can send you a request. Username changes wait six months on Free and three on Premium.
- **Recovery:** Recovery Circle recovery is temporarily paused. Your saved contacts stay in Settings. Use another recovery method to regain access.
- **Voice:** Voice, camera, and screen sends use separate plan-based bitrate ceilings. If video use stays over the limit, the server pauses video for a cooldown and voice continues.
- **Voice:** When voice is paused for server maintenance, joining a call says so and suggests that you try again in a few minutes.
- **Voice:** When operators enable blue/green mode, calls recover after the old media instance stops at its two-hour drain cutoff ([#2752](internal development reference omitted)).
- **GIFs:** GIF personalization sends KLIPY an ID derived from your Personalization ID. With personalization off, GIF browsing uses a temporary ID that changes about every 30 minutes.
- **Bug reports:** Screenshots have storage allowances and expire after 72 hours if the report is abandoned.
- **Server:** The control plane builds with Go 1.27.2 ([#3823](internal development reference omitted)).

### Fixed

- **Voice:** The media server now forwards your app's attestation when it checks your voice access, a step toward letting servers require an attested app ([#4211](internal development reference omitted)).
- **Voice:** Calling someone back in a DM joins the call still open there instead of silently stopping, a failed call start now shows an error, your camera comes back after a brief connection drop, and 1:1 DMs show Join voice call during a call ([#4179](internal development reference omitted)).
- **Billing:** Blocking someone ends a Wing seat between you, whichever side blocks. Unfriending or blocking also cancels a pending seat invite at once; unfriending alone keeps an active seat ([#4172](internal development reference omitted)).
- **Billing:** Switching from a monthly to a yearly plan works again. It credits the unused part of the month and keeps your billing date.
- **Billing:** Subscribing twice at the same time no longer creates a second subscription.
- **Billing:** Opening billing no longer withdraws a booked plan change. Cancellation keeps access through the paid period, and the plan card shows your actual price.
- **Billing:** Redeeming two codes at the same time no longer fails ([#4019](internal development reference omitted)).
- **Billing:** Subscription updates apply in order, so an older downgrade cannot follow a newer upgrade ([#4079](internal development reference omitted)).
- **Billing:** Recovery changes only subscriptions that its environment owns, and canceled seat requests still notify members ([#4110](internal development reference omitted)).
- **Chat:** Chat no longer drops for everyone every 30 seconds when someone sits in a voice channel that none of their friends can see.
- **Chat:** Changing activity sharing settings in large servers no longer disconnects unrelated users.
- **Chat:** Chat stays responsive under excessive connection traffic ([#3897](internal development reference omitted)).
- **Messages:** Failed channel messages keep their text and retry controls after a brief disconnect ([#4079](internal development reference omitted)).
- **Messages:** History no longer skips messages that share a timestamp, in channels or DMs ([#3875](internal development reference omitted), [#3989](internal development reference omitted)).
- **Messages:** Attachments that scroll out of view release their decrypted data ([#4086](internal development reference omitted)).
- **Messages:** A server purge refreshes only the channels it changed ([#4052](internal development reference omitted)).
- **Invites:** Invite links keep their previews and open the selected invite after sign-in. Profile and server images load through the signed-in account ([#3942](internal development reference omitted)).
- **Roles:** Failed role and override saves show an error. A purge refused for MFA asks for a code or links to setup ([#3675](internal development reference omitted)).
- **Voice:** Calls keep your mute and deafen choices through recovery, and DM calls keep their call type ([#4086](internal development reference omitted)).
- **Voice:** Removing someone from voice during their join waits for their connection to close ([#3870](internal development reference omitted)).
- **Voice:** Disconnects wait for media cleanup before the session is released ([#3778](internal development reference omitted), [#2624](internal development reference omitted)).
- **Voice:** Voice moderation and group DM removals survive broker outages ([#3818](internal development reference omitted), [#2623](internal development reference omitted)).
- **Voice:** Voice startup waits for enforcement. If enforcement fails, new joins stop and calls close within 30 seconds ([#3852](internal development reference omitted)).
- **Voice:** Blue/green retries keep call and room ownership ([#3941](internal development reference omitted)).
- **Video:** Video stays on when someone with incompatible video support joins ([#4051](internal development reference omitted)).
- **Video:** Camera swaps keep local previews, and late media from an earlier session is closed ([#3650](internal development reference omitted)).
- **Video:** Camera recovery uses codec and HDR settings that you save during a restart ([#4079](internal development reference omitted)).
- **Server:** Animated image uploads use less memory ([#3981](internal development reference omitted)).
- **Self-hosting:** Calls through the bundled TURN relay work when the relay and media server share one public address. An IPv6 loopback rule no longer blocks IPv4 peers.
- **Self-hosting:** The offline ingress verifier refuses ambiguous NAT address and source-port pools instead of reading them as fixed translations ([#4180](internal development reference omitted)).
- **Operations:** A production deploy keeps running on the server when its SSH tunnel drops mid-rollout, and the deploy reconnects to that run instead of failing ([#4178](internal development reference omitted)).

### Security

- **Accounts:** Your encrypted key is only sent to a device that has just signed in, or that confirms your current password, so a stolen session can no longer download it. Changing your password asks for your current password as before.
- **Voice:** One account can no longer fill the voice server's connection capacity with idle connections and lock other users out of voice.
- **Accounts:** A device signed out while its account-deletion request was still processing can no longer delete the account ([#4192](internal development reference omitted)).
- **Accounts:** Signing out a device or revoking a session cuts it off everywhere at once. Its open connection and any voice call end before the change is confirmed, and a signed-out device can no longer act on your account.
- **Attestation:** iOS App Attest binds each attested key to the account that attested it, ties the attestation session header to the signed-in session, and caps the verify request size (ADR-0010 D17).
- **Attestation:** The server no longer accepts an attestation record that is not tied to an account, so such a record cannot stand in for another user ([#4211](internal development reference omitted)).
- **Dependencies:** Updated golang.org/x/net and fast-uri for security fixes ([#4181](internal development reference omitted)).
- **Accounts:** Sign-in protection accepts a key re-encryption only from the maintenance run that started it. It refuses to roll back while its state is unknown ([#4137](internal development reference omitted)).
- **Accounts:** An account with suspicious session use stays blocked until session revocation finishes.
- **Accounts:** Account recovery asks for the authenticator you reserved for recovery ([#3868](internal development reference omitted)).
- **Accounts:** Trusted-device recovery requires matching fingerprints on both devices ([#3582](internal development reference omitted)). Update both devices and start a new request.
- **Accounts:** Session refresh checks the device identifier ([#3865](internal development reference omitted)). Concurrent sign-ins cannot reuse a recovery code ([#3860](internal development reference omitted)).
- **Real time:** Control connections close when their access token expires ([#3895](internal development reference omitted)).
- **Real time:** An account can keep up to 8 WebSocket connections and a process accepts up to 10,000 ([#3892](internal development reference omitted)).
- **Real time:** Profile changes reach only people with a current relationship ([#3891](internal development reference omitted)). Account deletion clears status only for its prior viewers ([#4055](internal development reference omitted)).
- **Messages:** DMs store participant messages only as encrypted messages ([#3864](internal development reference omitted)).
- **Messages:** The server requires an explicit key version on every message. Upgrade all control-plane writers before you apply the migration ([#2844](internal development reference omitted), [#3935](internal development reference omitted)).
- **Messages:** Attachment deletion requires current access to the chat. Group DM icon uploads and reads require current admin role or membership ([#2625](internal development reference omitted), [#3779](internal development reference omitted)).
- **Messages:** Erased feedback screenshots no longer load from the image endpoint ([#3982](internal development reference omitted)).
- **Plans:** Animated avatars, banners, and server icons follow the tier rules on every route ([#3856](internal development reference omitted), [#3874](internal development reference omitted)).
- **Plans:** Voice refuses microphone streams that do not declare packet time or bitrate ([#3858](internal development reference omitted), [#3872](internal development reference omitted)). Repeated over-limit requests are flagged and resync your plan limits ([#3877](internal development reference omitted)).
- **Self-hosting:** Disabled feedback refuses submissions, and the installer rejects unsafe settings and ambiguous retained data. Release publication verifies proof and attestations.
- **Operations:** Redis health checks keep passwords out of Docker event commands. Existing deployments need the updated container configuration.
- **Operations:** CI fails on fixable high or critical vulnerabilities in server images ([#3987](internal development reference omitted)).
- **Dependencies:** Go 1.27.3 ([GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809)), Go 1.26.9 and `golang.org/x/net` 0.60.0 ([#3623](internal development reference omitted)), and Vite 8.3.3 ([GHSA-rq7h-c2jc-7f22](https://github.com/vitejs/vite/security/advisories/GHSA-rq7h-c2jc-7f22), [GHSA-vfpm-58rq-9qcg](https://github.com/vitejs/vite/security/advisories/GHSA-vfpm-58rq-9qcg), [GHSA-9jrq-w75r-8gcw](https://github.com/vitejs/vite/security/advisories/GHSA-9jrq-w75r-8gcw)).
- **Dependencies:** `source-map-js` 1.2.2 ([CVE-2026-93749](https://github.com/advisories/GHSA-68fv-2mgg-jv7q)), `shell-quote` 1.12.0 ([CVE-2026-102422](https://github.com/advisories/GHSA-pqg4-j6r4-53mv)), media-plane forwarded-address parser ([#3620](internal development reference omitted)), and `sprintf-js` removed ([#3776](internal development reference omitted)).

## [0.2.48] - 2026-10-04

Screen sharing stays steady when a capture changes, and voice pauses a stream
that sends far more than your plan allows. Security prompts ask for the right
proof in the right places, never a code your account cannot provide and never
your password twice.

**60 Total Changes** | 2 Added | 11 Changed | 36 Fixed | 11 Security

### Added

- **Bug reports:** The bug-report form accepts up to four screenshots (PNG, JPEG, or WebP, 5 MB each). Re-encoding removes camera metadata such as GPS location ([#1747](internal development reference omitted)).
- **Messages:** Deleting more than 15 messages in 30 seconds, or 100 in 24 hours, asks you to confirm it is you. API: optional `{"mfa_code", "step_up_token"}` body and new `POST /api/v1/auth/step-up/password` (migration 000162) ([#3455](internal development reference omitted), [#3509](internal development reference omitted)).

### Changed

- **Voice:** The voice server pauses a microphone, camera, or screen share that keeps sending far above your plan. A second time within an hour removes you from the call for 15 minutes ([#3413](internal development reference omitted), [#2153](internal development reference omitted)).
- **Voice:** Screen sharing with sound sends at your plan's audio quality (96 kbps on Free) ([#3413](internal development reference omitted)).
- **Messages:** API clients can hide a DM or group from one participant's list, or clear that participant's history before a server-stamped cutoff ([#3306](internal development reference omitted)).
- **Messages:** Purge Messages uses one range menu and says first that a DM purge removes only your own messages ([#3468](internal development reference omitted)).
- **Messages:** The Hide confirmation no longer uses warning styling, and Leave group has its own section in Group Info ([#3468](internal development reference omitted)).
- **Servers:** Owners and Administrators can require MFA for dangerous actions through `PUT /api/v1/servers/{id}/mfa-enforcement`. Email and text codes do not count ([#3464](internal development reference omitted), [#3453](internal development reference omitted)).
- **Security:** After you add an authenticator app, Concord says whether it created, kept, or failed to create your recovery key ([#3433](internal development reference omitted)).
- **Server:** DM-block and credential-epoch cleanup records retryable voice ejections and fences stale callbacks ([#3140](internal development reference omitted)).
- **Server:** DM writes recheck current membership before they store keys or uploads ([#3141](internal development reference omitted)).
- **Server:** Server changes serialize authority and membership at their write boundary, so stale operations fail closed ([#3142](internal development reference omitted)).
- **Voice:** Voice joins verify admission before they open a session, so an old disconnect cannot remove a newer join ([#3143](internal development reference omitted)).

### Fixed

- **Messages:** A purge target names the same author at admission and deletion. A malformed `target_user_id` returns 400 ([#3553](internal development reference omitted)).
- **Messages:** A hidden conversation comes back as soon as someone messages it ([#3468](internal development reference omitted)).
- **Messages:** Group messages from before someone left are readable again ([#3472](internal development reference omitted)).
- **Messages:** Purging a DM stops after 10 seconds, and removed messages disappear for others at once ([#3442](internal development reference omitted)).
- **Messages:** Empty conversations that everyone has hidden are cleaned up, and the last group member can leave ([#3402](internal development reference omitted), [#2821](internal development reference omitted)).
- **Self-hosting:** Self-hosted servers keep Google and Apple sign-in unavailable. Password sign-in still works ([#1619](internal development reference omitted), [#3546](internal development reference omitted)).
- **Sign-in:** Two-factor sign-in no longer hangs when your encryption keys cannot be unlocked ([#3466](internal development reference omitted), [#3453](internal development reference omitted)).
- **Security:** Email MFA can be turned on again, and SMS shows as coming soon ([#3519](internal development reference omitted)).
- **Security:** Regenerating backup codes from Settings works again ([#3466](internal development reference omitted), [#3453](internal development reference omitted)).
- **Security:** Try again on the recovery-key screen counts each attempt ([#3433](internal development reference omitted)).
- **Security:** Reset TOTP accepts a typed backup code ([#3433](internal development reference omitted)).
- **Security:** Turning on two-factor authentication no longer asks for your code twice ([#3437](internal development reference omitted)).
- **Security:** A damaged two-factor record no longer crashes sign-in checks or the `mfa-rekey` tool ([#3420](internal development reference omitted)).
- **Security:** Accounts with only email or text codes are not asked for a code they cannot check ([#3433](internal development reference omitted)).
- **Security:** Removing your last authenticator or security key while email or text codes are on is refused, with a reason ([#3433](internal development reference omitted)).
- **Security:** Purging messages no longer asks for your password twice ([#3433](internal development reference omitted)).
- **Security:** A wrong password or code marks the field that was wrong, and screen readers announce it ([#3433](internal development reference omitted)).
- **Security:** Retrying a lost recovery-key save resends the same key ([#3433](internal development reference omitted)).
- **Security:** A temporarily unavailable verification check says so instead of "too many attempts" ([#3433](internal development reference omitted)).
- **Security:** Account-security actions report a failure instead of claiming success ([#3461](internal development reference omitted)).
- **Servers:** Requests to a server that is deleted mid-request answer as for a non-member, not with a server error ([#3508](internal development reference omitted)).
- **Servers:** Channel and category permission overrides save again. API: permission bitfields now cross JSON as decimal strings (breaking change) ([#3473](internal development reference omitted), [#3406](internal development reference omitted)).
- **Servers:** Server owners can mention @all and @here again ([#3464](internal development reference omitted), [#3453](internal development reference omitted)).
- **Servers:** Text-only channel changes work on busy voice servers ([#3480](internal development reference omitted)).
- **Invites:** Inviting someone to a server they are already in is greyed out ([#2372](internal development reference omitted)).
- **Invites:** The invite button in a DM lists every server you can invite to ([#2372](internal development reference omitted)).
- **Invites:** An invite to a server you are already in says "Joined" ([#2372](internal development reference omitted)).
- **Voice:** A failed voice join no longer removes someone who joined the next call ([#3479](internal development reference omitted), [#3480](internal development reference omitted)).
- **Voice:** Voice access cleanup no longer sends an in-flight update to someone whose access was revoked ([#3480](internal development reference omitted)).
- **Voice:** Voice activity clears before a privacy change reconnects the app ([#3412](internal development reference omitted)).
- **Voice:** Moving between voice channels on different servers no longer loses the old-channel leave ([#3415](internal development reference omitted)).
- **Voice:** Voice channel lists recover after stale sessions without wrong counts or repeated leave sounds ([#3304](internal development reference omitted), [#3298](internal development reference omitted), [#3370](internal development reference omitted)).
- **Presence:** Rich Presence sharing settings save every time ([#3444](internal development reference omitted)).
- **Screen share:** Switching share sources no longer drops or leaks per-app audio ([#3369](internal development reference omitted)).
- **Accessibility:** Error text in code and security-key prompts is easier to read ([#3455](internal development reference omitted), [#3509](internal development reference omitted)).
- **Operations:** A dirty database migration stops control-plane startup until an operator recovers it ([#3138](internal development reference omitted)).

### Security

- **Accounts:** A backup code no longer signs you in past an authenticator app set to recovery only ([#3563](internal development reference omitted)).
- **Accounts:** An authenticator-app code works only once ([#3466](internal development reference omitted), [#3453](internal development reference omitted)).
- **Accounts:** A security-key confirmation counts only for the action you confirmed ([#3467](internal development reference omitted), [#3453](internal development reference omitted)).
- **Accounts:** Weakening your account's recovery asks you to prove it is you ([#3433](internal development reference omitted)).
- **Accounts:** Two-factor sign-in keeps its attempt limits, and your code, through a server fault ([#3460](internal development reference omitted)).
- **Accounts:** Account safety checks and moderation agree on one spelling of your account's identifier ([#3362](internal development reference omitted)).
- **Messages:** Once every member has cleared a DM or group's history, the server deletes those messages and attachments ([#3462](internal development reference omitted)).
- **Presence:** A dropped voice connection no longer leaves your activity visible to people you later hide it from ([#3446](internal development reference omitted)).
- **Operations:** The control plane treats an unset `ENVIRONMENT` as production, and refuses `CONCORD_ENV=test` outside development or test ([#3519](internal development reference omitted)).
- **Operations:** Identity-anomaly audit records keep the request's final authorization result ([#3369](internal development reference omitted)).
- **Dependencies:** The voice server's connection library closes GHSA-2GC4-CQFQ-P2GV ([#3507](internal development reference omitted)).

---

## [0.2.47] - 2026-09-18

Screen sharing gets tabs, a sound switch, per-app audio, and in-place source
switching. Shared chats can set message timers, and Rich Presence shows what
is shared and who may receive it.

**23 Total Changes** | 2 Added | 3 Changed | 12 Fixed | 6 Security

### Added

- **Messages:** Changing the message timer leaves a note in the conversation that says who changed it and to what ([#1351](internal development reference omitted)).
- **Messages:** The server stores message expiry policy for channels, DMs, and group DMs, and applies it in resumable batches ([#3144](internal development reference omitted), [#2195](internal development reference omitted)).

### Changed

- **Messages:** Message expiration and purging are separate controls. The timer shows next to the encryption notice, and Purge has its own header button ([#1351](internal development reference omitted)).
- **Messages:** Expired messages leave chats and pinned views together, in five-minute sweeps ([#2196](internal development reference omitted)).
- **Voice:** Busy servers give each new voice room to the least busy CPU core ([#3157](internal development reference omitted), [#3149](internal development reference omitted)).

### Fixed

- **Voice:** Voice no longer drops people who are still connected when a media server's clock runs ahead ([#3187](internal development reference omitted)).
- **Voice:** A media server with a badly wrong clock can no longer freeze the rooms it serves ([#3205](internal development reference omitted)).
- **Video:** Video drops to a smaller size before it freezes when your computer is struggling ([#3268](internal development reference omitted), [#3279](internal development reference omitted), [#3094](internal development reference omitted)).
- **Video:** Joining a call late no longer leaves your camera stuck at one quality ([#3275](internal development reference omitted)).
- **Messages:** Rotating a DM's encryption key no longer locks everyone out of the conversation ([#3343](internal development reference omitted)).
- **Messages:** A DM with only a photo or file says what it is in your DM list, not "Encrypted message" ([#2364](internal development reference omitted)).
- **Notifications:** The unread count on the app icon clears when you read the messages ([#2403](internal development reference omitted)).
- **Notifications:** The app icon stops bouncing after a notification ([#2403](internal development reference omitted)).
- **Presence:** If you drop offline, you come back on your own ([#3332](internal development reference omitted)).
- **Presence:** You no longer drop offline or lose your connection while Concord sits in the background ([#3328](internal development reference omitted)).
- **Presence:** Going invisible no longer knocks everyone else offline ([#3238](internal development reference omitted)).
- **Sign-in:** SSO sessions survive refresh when optional session metadata is missing ([#3290](internal development reference omitted)).

### Security

- **Messages:** Unread counts no longer leak from channels you can see but cannot read ([#2403](internal development reference omitted)).
- **Voice:** Voice rooms no longer stay full after everyone has left ([#3116](internal development reference omitted)).
- **Operations:** The control plane and media plane emit privacy-safe security events for Nightwatch ingestion ([#2273](internal development reference omitted)).
- **Sign-in:** Release-attestation tokens accept only the one signature algorithm GitHub uses ([#3207](internal development reference omitted)).
- **Sign-in:** Google and Apple sign-in accept only the exact signature type those providers use ([#3207](internal development reference omitted)).
- **Dependencies:** Desktop and Admin resolve patched Undici releases, and Worker deployments use the audited lockfile's Wrangler ([#3305](internal development reference omitted), [#3133](internal development reference omitted)).

---

## [0.2.46] - 2026-09-07

Voice connects on networks that block UDP, and Picture-in-Picture voice windows
get a private line and a one-time credential. Server updates no longer cut your
connection short, and a broken update can no longer pass as a success.

**9 Total Changes** | 7 Fixed | 2 Security

### Fixed

- **Voice:** Voice works on networks that block UDP, through the TCP and TLS relays the server offers ([#3104](internal development reference omitted)).
- **Voice:** Calls no longer spend setup time on a TCP route that no server accepts. Operators can still enable it ([#3105](internal development reference omitted)).
- **Voice:** Closing Picture-in-Picture voice during startup disconnects it cleanly ([#3128](internal development reference omitted)).
- **Presence:** Your voice and call status no longer disappears every hour ([#3102](internal development reference omitted)).
- **Server:** Server updates no longer cut your connection short ([#3106](internal development reference omitted)).
- **Operations:** An update that cannot reach its database fails its health check instead of passing ([#3106](internal development reference omitted)).
- **Messages:** Deleting a message retires its unshared attachment ([#3100](internal development reference omitted)).

### Security

- **Voice:** Picture-in-Picture voice windows get their own one-time credential and private channel ([#3104](internal development reference omitted)).
- **Messages:** Group deletion rechecks the administrator under lock ([#3100](internal development reference omitted)).

## [0.2.45] - 2026-09-02

Voice channels and private calls can be joined again. The desktop runtime moves
to Electron 43.5.1, and sign-in rejects extension data that Concord did not
request.

**7 Total Changes** | 4 Changed | 1 Fixed | 2 Security

### Changed

- **Messages:** Large encrypted attachments can use consistently sized upload pieces on compatible clients ([#3086](internal development reference omitted)).
- **Video:** Video forwarding keeps temporal quality at or below the requested layer ([#3055](internal development reference omitted)).
- **Dependencies:** `lucide-react` and the media-plane `qs` dependency moved to reviewed releases ([#3073](internal development reference omitted), [#3098](internal development reference omitted)).
- **Dependencies:** Development and CI tooling was refreshed without runtime changes ([#3099](internal development reference omitted), [#3097](internal development reference omitted), [#3096](internal development reference omitted), [#3065](internal development reference omitted), [#3074](internal development reference omitted), [#3071](internal development reference omitted), [#3070](internal development reference omitted), [#3085](internal development reference omitted)).

### Fixed

- **Voice:** Voice channels and calls can be joined again. The minimum-version check no longer applies to internal service calls ([#3088](internal development reference omitted)).

### Security

- **Sign-in:** WebAuthn sign-in and enrollment reject client extension output that Concord did not request ([#3090](internal development reference omitted)).
- **Dependencies:** The control plane drops the advisory-affected MongoDB driver release and updates `quic-go` and `sonic` ([#3091](internal development reference omitted)).

## [0.2.44] - 2026-09-01

You can choose who sees your voice-channel and private-call activity. The
attachment stack is ready for the hosted storage cutover, and deletions keep
the media and activity cleanup they trigger.

**13 Total Changes** | 1 Added | 6 Changed | 6 Fixed

### Added

- **Server:** The server can require a minimum desktop version before attachment format changes ([#3053](internal development reference omitted)).

### Changed

- **Messages:** Encrypted attachment uploads negotiate their storage format with the server ([#3044](internal development reference omitted)).
- **Operations:** Production validates the R2 attachment destination before cutover ([#3050](internal development reference omitted)).
- **Desktop:** Desktop utilities are organized by concern, with no behavior change ([#3045](internal development reference omitted)).
- **Dependencies:** Admin, desktop, and media-plane development tooling was refreshed ([#3068](internal development reference omitted), [#3063](internal development reference omitted), [#3064](internal development reference omitted), [#3066](internal development reference omitted), [#3067](internal development reference omitted), [#3059](internal development reference omitted), [#3056](internal development reference omitted), [#3060](internal development reference omitted)).
- **Dependencies:** Browser compatibility metadata no longer resolves to advisory-affected releases ([#3080](internal development reference omitted)).
- **Operations:** Weekly dependency triage fails closed on missing PR CI ([#3081](internal development reference omitted)).

### Fixed

- **Presence:** Deleting a server no longer leaves its voice activity visible after a restart ([#3054](internal development reference omitted)).
- **Presence:** Removing someone from a private conversation, or deleting its creator, no longer leaves stale voice activity ([#3052](internal development reference omitted)).
- **Messages:** Removing someone from a private conversation no longer deadlocks with a concurrent account deletion ([#3079](internal development reference omitted)).
- **Messages:** Encrypted attachments stay on the compatible storage format during rollouts ([#3051](internal development reference omitted)).
- **Messages:** Profile-media cleanup survives storage failures ([#3043](internal development reference omitted)).
- **Messages:** Large encrypted attachments are prepared for consistently sized upload pieces ([#3039](internal development reference omitted)).

## [0.2.43] - 2026-08-30

The app can reach the servers again after a certificate change locked every
installed copy out. Deleting your account removes the files it uploaded.

**4 Total Changes** | 1 Changed | 3 Security

### Changed

- **Desktop:** Desktop state is grouped by what it controls, with no behavior change ([#3033](internal development reference omitted)).

### Security

- **Desktop:** Switching between the app and the web version no longer leaves one unable to load your servers ([#3032](internal development reference omitted)).
- **Accounts:** Deleting your account removes the files you uploaded ([#3019](internal development reference omitted)).
- **Servers:** Changing a server's owner rechecks active voice access at once ([#2991](internal development reference omitted)).

## [0.2.42] - 2026-08-29

Interface fixes reach you again without an app update. Invite links arrive,
open, and show the server, and the GIF picker's Categories and Recent tabs
work.

**5 Total Changes** | 4 Fixed | 1 Security

### Fixed

- **Desktop:** Interface fixes reach you again without an app update ([#3014](internal development reference omitted)).
- **GIFs:** The GIF picker's Categories and Recent tabs show content ([#2976](internal development reference omitted)).
- **GIFs:** The GIF picker keeps its size when a tab is empty ([#2976](internal development reference omitted)).
- **Chat:** A burst of reconnections no longer holds up messages ([#2975](internal development reference omitted)).

### Security

- **Presence:** Someone who has just lost access can no longer be shown that you are online ([#3010](internal development reference omitted)).

## [0.2.41] - 2026-08-27

Attachments can be as large as your plan says, you can choose who may send you
a friend request, and server roles can be reordered. Encrypted voice and video
are no longer garbled on recent engine builds.

**7 Total Changes** | 3 Added | 3 Fixed | 1 Security

### Added

- **Messages:** Attachments up to 256 MiB upload in encrypted pieces ([#2157](internal development reference omitted)).
- **Friends:** Settings ▸ Privacy sets who may send you a friend request ([#2888](internal development reference omitted), [#2911](internal development reference omitted)).
- **Servers:** Server roles can be reordered by drag, keyboard, or toolbar, with Apply Order ([#2359](internal development reference omitted)).

### Fixed

- **Chat:** The connection no longer drops every few minutes ([#2873](internal development reference omitted)).
- **Voice:** A voice server queue overflow no longer disconnects everyone on that machine ([#2868](internal development reference omitted)).
- **Presence:** A restart no longer leaves your activity showing after you leave ([#2910](internal development reference omitted)).

### Security

- **Friends:** A storage fault no longer reveals which friend codes exist ([#2860](internal development reference omitted)).

---

## [0.2.40] - 2026-08-20

Friend codes have a web page of their own. It shows who the code belongs to and
offers to open Concord, and it looks the same whether the code is live or not.

**8 Total Changes** | 1 Added | 1 Changed | 5 Fixed | 1 Security

### Added

- **Friends:** Friend code links open a page with the owner's name and avatar, and a button that opens Concord. Dead codes show a neutral page of the same shape ([#945](internal development reference omitted)).

### Changed

- **Presence:** A friend or privacy change can delay a Custom Status save for up to 30 seconds, with a `Retry-After` header ([#2823](internal development reference omitted)).

### Fixed

- **Friends:** Several friend or invite links clicked quickly all open, in order ([#945](internal development reference omitted)).
- **Friends:** A brief server problem no longer reports a working friend code as dead ([#945](internal development reference omitted)).
- **Friends:** Revoking a friend code says when it fails ([#945](internal development reference omitted)).
- **Presence:** Leaving, or being kicked or banned from, a server stops your activity showing there at once ([#2447](internal development reference omitted)).
- **Presence:** Deleting a server or your account no longer leaves your activity visible to others ([#2447](internal development reference omitted)).

### Security

- **Friends:** A friend link clicked before sign-in no longer follows you into someone else's account ([#945](internal development reference omitted)).

## [0.2.39] - 2026-07-31

A self-hosted server address is checked when the app connects, not only when
you type it. A server on your own network needs your approval in a dialog that
the web layer cannot draw or click.

**1 Total Changes** | 1 Security

### Security

- **Self-hosting:** A compromised web layer can no longer make the app read your private network ([#2668](internal development reference omitted)).

## [0.2.38] - 2026-07-30

Encrypted channel keys reach every member of a busy server without stalling or
handing out a revoked key. The DM and server sidebars share one adaptive layout.

**11 Total Changes** | 1 Changed | 2 Fixed | 8 Security

### Changed

- **Dependencies:** mediasoup 3.22.0 and the current React release ([#2513](internal development reference omitted), [#2515](internal development reference omitted), [#2517](internal development reference omitted)).

### Fixed

- **Encryption:** Channel keys are delivered in batches ([#2503](internal development reference omitted)).
- **Encryption:** Key recovery resumes after a repeated rotation ([#2539](internal development reference omitted)).

### Security

- **Sign-in:** Two-step verification codes are compared in constant time ([#2654](internal development reference omitted)).
- **Encryption:** The server refuses key distribution into a revoked epoch ([#2534](internal development reference omitted)).
- **Encryption:** Manual channel rotation is fenced to the current credentials ([#2540](internal development reference omitted)).
- **Encryption:** A channel's active key epoch survives concurrent writes ([#2542](internal development reference omitted)).
- **Sign-in:** Signing out other sessions keeps the one you are using ([#2501](internal development reference omitted)).
- **Presence:** Rich Presence suppression fails closed ([#2522](internal development reference omitted)).
- **Presence:** Returning from invisible does not replay a stale suppression ([#2502](internal development reference omitted)).
- **Sign-in:** Static-analysis findings in authentication code are resolved ([#2525](internal development reference omitted)).

## [0.2.37] - 2026-07-27

A stolen or superseded token can no longer outlive the reset meant to end it,
and a disabled account is disconnected at once. Recovery keys use P-384.

**6 Total Changes** | 2 Fixed | 4 Security

### Fixed

- **Encryption:** The app bounds how many key requests it sends at once ([#2482](internal development reference omitted)).
- **Messages:** Bulk message removal records its progress, so an interrupted purge can finish ([#2483](internal development reference omitted)).

### Security

- **Sign-in:** Linking a social account is bound to the password you just verified ([#2458](internal development reference omitted)).
- **Sign-in:** Token-theft revocation and session creation cannot interleave ([#2460](internal development reference omitted), [#2457](internal development reference omitted)).
- **Sign-in:** A disabled account is disconnected from an open connection ([#2480](internal development reference omitted)).
- **Presence:** Going invisible or offline clears activity that was already published ([#2461](internal development reference omitted)).

## [0.2.34] - 2026-07-25

This release carries everything from 0.2.33, which was never published. Google
and Apple sign-in are bound to the current account state, and the "can't reach
Concord servers" warning clears itself.

**1 Total Changes** | 1 Security

### Security

- **Sign-in:** Social sign-in is bound to your current account state ([#2453](internal development reference omitted)).

## [0.2.33] - 2026-07-24

This version was never published, and its contents shipped in 0.2.34.
Sessions, encryption keys, and password changes are tied to the exact
credentials that authorized them.

**9 Total Changes** | 5 Fixed | 4 Security

### Fixed

- **Presence:** Custom Status visibility settles consistently ([#2419](internal development reference omitted)).
- **Presence:** Rich Presence cleanup resumes after an interruption ([#2408](internal development reference omitted)).
- **Voice:** Private calls appear only once both sides are admitted ([#2407](internal development reference omitted)).
- **Presence:** Hidden presence stays hidden across servers ([#2404](internal development reference omitted), [#2405](internal development reference omitted), [#2232](internal development reference omitted)).
- **Sign-in:** Sign-in and voice lifecycle code is simpler, with no behavior change ([#2421](internal development reference omitted)).

### Security

- **Encryption:** Key delivery checks the recipient against a concurrent key reset ([#2430](internal development reference omitted)).
- **Sign-in:** Grace-period session refresh follows an exact token lineage ([#2428](internal development reference omitted)).
- **Sign-in:** Every session is bound to the credentials that authorized it ([#2427](internal development reference omitted), [#2397](internal development reference omitted)).
- **Encryption:** A password change re-encrypts every encrypted setting in one transaction ([#2395](internal development reference omitted)).

---

## [0.2.32] - 2026-07-22

Sign-in and session refresh stay with the account and server you chose, even
when two sign-ins overlap or you switch servers.

**2 Total Changes** | 1 Changed | 1 Fixed

### Changed

- **Dependencies:** mediasoup, Vite, the icon set, and the media server's request parser moved to current releases ([#2379](internal development reference omitted), [#2384](internal development reference omitted), [#2380](internal development reference omitted), [#2389](internal development reference omitted)).

### Fixed

- **Sign-in:** Sign-in and refresh stay with the right account and server, and a superseded sign-in clears its keys from memory ([#2374](internal development reference omitted)).

## [0.2.31] - 2026-07-22

Groundwork for showing what your friends are doing. The server can publish
voice and call activity, and the desktop validates it without showing it yet.

**1 Total Changes** | 1 Changed

### Changed

- **Presence:** The server can publish authorized voice and call activity, and the desktop validates the new format ([#2391](internal development reference omitted)).

## [0.2.30] - 2026-07-18

Reconnecting after a network drop restores what changed while you were away.
Moderators can remove a member's messages when they kick or ban them, and Apple
sign-in works on desktop.

**5 Total Changes** | 3 Added | 1 Fixed | 1 Security

### Added

- **Servers:** Kicking or banning a member can also purge their messages in that server ([#2342](internal development reference omitted)).
- **Operations:** Operators see aggregate account activity in an Admin workspace, as counts only ([#2338](internal development reference omitted)).
- **Operations:** Operators can rotate the two-step verification encryption key safely ([#2345](internal development reference omitted)).

### Fixed

- **Sign-in:** Apple sign-in completes on desktop through the hosted bridge ([#2323](internal development reference omitted)).

### Security

- **Server:** Security headers are sent once, from one place ([#2328](internal development reference omitted)).

## [0.2.29] - 2026-07-15

Moderators can remove a member's messages in bulk. The codec in Settings is the
one in use, and H.264 calls are encrypted per access unit. Operators get an
Admin console.

**7 Total Changes** | 3 Added | 2 Fixed | 2 Security

### Added

- **Servers:** Moderators can delete a member's messages across a channel, server, or conversation. The audit record keeps counts only ([#2290](internal development reference omitted)).
- **Operations:** The Admin Portal console shows instance health and aggregate metrics ([#2268](internal development reference omitted)).
- **Presence:** Rich Presence category settings persist across restarts ([#2275](internal development reference omitted)).

### Fixed

- **Video:** H.264 video is encrypted per access unit, and HDR target selection is corrected ([#2298](internal development reference omitted)).
- **Operations:** Admin metrics stay in bounds, are labelled, and include host telemetry ([#2286](internal development reference omitted), [#2287](internal development reference omitted), [#2281](internal development reference omitted)).

### Security

- **Operations:** Desktop release signing is isolated from pull requests ([#2296](internal development reference omitted)).
- **Presence:** The server authorizes voice activity before it publishes it ([#2282](internal development reference omitted)).

## [0.2.28] - 2026-07-14

DM call previews say what happened, and Custom Status counts characters the way
you would.

**1 Total Changes** | 1 Fixed

### Fixed

- **Messages:** A DM call entry describes its outcome ([#2245](internal development reference omitted)).

## [0.2.27] - 2026-07-14

Activity History arrives: an opt-in, self-only record of your own voice and
call time. A call that drops to software encoding re-selects its codec.

**3 Total Changes** | 2 Added | 1 Fixed

### Added

- **Privacy:** Activity History is an opt-in, self-only record of your voice and call intervals, pruned on your schedule ([#1235](internal development reference omitted)).
- **Operations:** A read-only admin metrics API serves aggregate counts ([#2228](internal development reference omitted), [#2218](internal development reference omitted)).

### Fixed

- **Messages:** Edited encrypted messages display correctly ([#2217](internal development reference omitted)).

## [0.2.26] - 2026-07-12

Everyone can share their screen at once, each stream has its own volume and
mute, and viewers get the resolution their window needs. Codec selection checks
the live call for hardware encoding.

**10 Total Changes** | 3 Added | 1 Changed | 1 Fixed | 5 Security

### Added

- **Screen share:** Everyone can share at once, and each viewer gets the quality that fits their window ([#2160](internal development reference omitted), [#2185](internal development reference omitted)).
- **Screen share:** Each shared screen has its own volume and mute ([#2169](internal development reference omitted)).
- **Presence:** You can hide your Custom Status from specific people ([#2191](internal development reference omitted)).

### Changed

- **Billing:** Subscriptions return to the free tier on schedule when a plan period ends ([#2168](internal development reference omitted)).

### Fixed

- **Screen share:** Quality demand no longer flaps for AV1 and VP9 shares ([#2212](internal development reference omitted)).

### Security

- **Voice:** The media server checks permission to speak or share ([#2140](internal development reference omitted)).
- **Voice:** An empty server-supplied voice identity fails closed ([#2152](internal development reference omitted)).
- **Video:** Channel video limits follow the server's plan, not the owner's ([#2175](internal development reference omitted)).
- **Screen share:** Screen-share resolution and frame rate follow your plan as a combined pixel rate ([#2172](internal development reference omitted)).
- **Server:** Shutdown drains in-flight requests before closing live connections ([#2203](internal development reference omitted), [#2149](internal development reference omitted), [#2214](internal development reference omitted)).

## [0.2.25] - 2026-07-09

A full audit of channel and message permissions checks visibility on every path
that can reveal it. The composer adds emoji autocomplete and picker shortcuts.

**12 Total Changes** | 1 Added | 1 Fixed | 10 Security

### Added

- **Bug reports:** A preview shows the redacted diagnostic log before you send a report ([#2086](internal development reference omitted), [#2082](internal development reference omitted)).

### Fixed

- **Settings:** Privacy and Security settings no longer sign you out ([#2067](internal development reference omitted)).

### Security

- **Servers:** Channel metadata, unread counts, attachments, keys, broadcasts, and voice lists require permission to view the channel ([#2134](internal development reference omitted), [#2136](internal development reference omitted), [#2138](internal development reference omitted), [#2132](internal development reference omitted), [#2130](internal development reference omitted)).
- **Servers:** Kicked or banned members are evicted from live connections ([#2133](internal development reference omitted), [#2135](internal development reference omitted)).
- **Privacy:** Group conversation creation respects your privacy settings ([#2127](internal development reference omitted)).
- **Servers:** The database refuses to bind a channel to another server's category ([#2131](internal development reference omitted)).
- **Sign-in:** SSO state and one-time tokens are consumed atomically, and attestation tokens are bound to their account ([#2129](internal development reference omitted), [#2139](internal development reference omitted)).
- **Voice:** Voice display names and avatars come from the server ([#2143](internal development reference omitted)).
- **Operations:** Admin enrollment links keep their token out of the URL ([#2137](internal development reference omitted)).
- **Server:** The server refuses a wildcard origin in production ([#2128](internal development reference omitted)).
- **Dependencies:** The tar library update blocks malicious archives in build tooling ([#2142](internal development reference omitted)).
- **Sign-in:** Running out of verification attempts returns the same shape as other failures ([#2083](internal development reference omitted)).

## [0.2.24] - 2026-07-05

Username search, the friend-request sound, password-reset email, and the
verification-code window work again. Voice adds a stage that shows who is
talking.

**3 Total Changes** | 2 Fixed | 1 Security

### Fixed

- **Sign-in:** Password-reset email is delivered ([#2058](internal development reference omitted)).
- **Sign-in:** The email verification code window is long enough to use ([#2055](internal development reference omitted)).

### Security

- **Server:** The server refuses test-mode configuration in production ([#2060](internal development reference omitted)).

---

## [0.2.23] - 2026-07-04

You can see and manage your subscription in the app, and call quality, upload
limits, and server features follow your plan. When bandwidth is tight, Concord
drops webcam first, then screen share, so voice stays clear.

**6 Total Changes** | 4 Added | 1 Changed | 1 Fixed

### Added

- **Billing:** Settings ▸ Subscription shows your plan and status and redeems codes ([#2043](internal development reference omitted)).
- **Billing:** Call quality, per-room camera and screen-share limits, and server features follow your plan. Webcam drops first, then screen share, before audio ([#2042](internal development reference omitted), [#2039](internal development reference omitted), [#2038](internal development reference omitted)).
- **Billing:** Server-creation and search-depth limits scale with your subscription ([#2040](internal development reference omitted)).
- **GIFs:** The GIF pipeline keeps animation and guards against oversized files ([#2041](internal development reference omitted)).

### Changed

- **Operations:** Release workflows use tighter least privilege, and the build toolchain and dependencies were refreshed ([#2049](internal development reference omitted), [#2046](internal development reference omitted), [#2036](internal development reference omitted), [#2035](internal development reference omitted)).

### Fixed

- **Sign-in:** SSO sign-up gets a 15-minute token window and recovers if it expires ([#2047](internal development reference omitted)).

## [0.2.21] - 2026-07-02

Windows verifies an update's signature before it installs, and public releases
carry build provenance you can check. Pinning works again, and scroll stays
where you left it.

**3 Total Changes** | 1 Added | 2 Security

### Added

- **Billing:** Avatar, banner, and server-icon size limits scale with your plan ([#2010](internal development reference omitted)).

### Security

- **Operations:** Every publicly mirrored desktop release asset carries verifiable build provenance ([#1988](internal development reference omitted)).
- **Operations:** A misconfigured attestation deployment fails loudly ([#2024](internal development reference omitted)).

## [0.2.20] - 2026-06-30

Self-hosted servers get every feature with no plan limits. The licence, privacy
policy, and terms are one click away in About.

**1 Total Changes** | 1 Added

### Added

- **Self-hosting:** Self-hosted servers unlock every premium entitlement with no subscription ([#1985](internal development reference omitted)).

## [0.2.19] - 2026-06-30

You can sign in to a Concord Voice server that you run yourself. A client stuck
on an old interface can recover without a reinstall.

**1 Total Changes** | 1 Changed

### Changed

- **Operations:** Deployment and tooling upkeep.

## [0.2.17] - 2026-06-29

You can react to DMs with emoji. The app connects reliably at launch, and a
certificate rotation no longer locks you out.

**3 Total Changes** | 1 Added | 1 Changed | 1 Fixed

### Added

- **Messages:** DMs take emoji reactions ([#1976](internal development reference omitted)).

### Changed

- **Operations:** Tooling, CI, and dependency upkeep ([#1979](internal development reference omitted)).

### Fixed

- **Chat:** A race in the WebSocket sign-in handshake no longer leaves you disconnected after launch ([#1978](internal development reference omitted)).

## [0.2.16] - 2026-06-29

You choose how much a notification shows on screen. Custom themes are free, and
opening DMs no longer interrupts your call.

**2 Total Changes** | 1 Added | 1 Changed

### Added

- **Notifications:** A setting controls how much message content desktop notifications show ([#1970](internal development reference omitted)).

### Changed

- **Operations:** A legacy automation credential was retired, and the supply-chain list refresh is guarded ([#1968](internal development reference omitted), [#1969](internal development reference omitted)).

## [0.2.15] - 2026-06-29

Moderators can time a member out instead of removing them. Passkey registration
is stricter, and erasing your account revokes the session that asked for it.

**4 Total Changes** | 1 Added | 1 Changed | 2 Security

### Added

- **Servers:** Moderators can time a member out for a set duration ([#1967](internal development reference omitted)).

### Changed

- **Operations:** Tooling, CI, and deployment upkeep.

### Security

- **Sign-in:** Passkey registration requires platform-authenticator options ([#1963](internal development reference omitted)).
- **Accounts:** Erasing your account revokes your current access token ([#1965](internal development reference omitted)).

## [0.2.14] - 2026-06-28

A voice channel can set one audio quality for everyone in it. Usernames are
case-insensitive everywhere, and self-hosted certificate failures are reported.

**7 Total Changes** | 2 Added | 1 Changed | 2 Fixed | 2 Security

### Added

- **Voice:** A channel can set one audio quality tier for every member, bounded by the server's tier ([#1946](internal development reference omitted)).
- **Self-hosting:** One script provisions a self-signed, Let's Encrypt, or bring-your-own certificate ([#1919](internal development reference omitted)).

### Changed

- **Operations:** Tooling, CI, and dependency upkeep.

### Fixed

- **Accounts:** Usernames are case-insensitive everywhere ([#1936](internal development reference omitted)).
- **Self-hosting:** Self-hosted certificate provisioning errors are reported ([#1964](internal development reference omitted)).

### Security

- **Sign-in:** Email MFA setup is hardened for production ([#1961](internal development reference omitted)).
- **Desktop:** The cached-UI origin is on the server allowlists before the cache activates ([#1928](internal development reference omitted)).

## [0.2.13] - 2026-06-28

Invite bubbles name the person who invited you. Linux updates are verified
before they install, and the signed offline interface cache is live.

**2 Total Changes** | 1 Changed | 1 Security

### Changed

- **Operations:** A retired sign-in configuration value was removed ([#1918](internal development reference omitted), [#1920](internal development reference omitted)).

### Security

- **Desktop:** Linux AppImage, deb, and rpm updates carry Ed25519 signatures, and an unverified update does not install ([#1923](internal development reference omitted)).

## [0.2.12] - 2026-06-27

Your camera and screen share stay live when the call switches video quality
layers.

**2 Total Changes** | 1 Changed | 1 Fixed

### Changed

- **Operations:** Engineering write-ups, storage-config groundwork, and static-analysis cleanup ([#1900](internal development reference omitted), [#1901](internal development reference omitted), [#1906](internal development reference omitted)).

### Fixed

- **Accounts:** Age-verification status survives a reload ([#1904](internal development reference omitted)).

## [0.2.10] - 2026-06-26

You can run your own Concord Voice instance. AV1 video no longer goes black in
encrypted calls.

**3 Total Changes** | 1 Added | 1 Changed | 1 Fixed

### Added

- **Self-hosting:** A guided installer sets up a self-hosted instance, and `concord-selfhost` manages it ([#1892](internal development reference omitted)).

### Changed

- **Operations:** Supply-chain indicators refreshed, and macOS builds retry a transient DMG flake ([#1877](internal development reference omitted), [#1894](internal development reference omitted)).

### Fixed

- **Video:** AV1 video decrypts reliably in encrypted calls (frame crypto v4) ([#1896](internal development reference omitted)).

## [0.2.9] - 2026-06-24

Video no longer goes black after a key rotates mid-call, and the offline
interface cache is signed.

**5 Total Changes** | 2 Added | 1 Changed | 2 Fixed

### Added

- **Desktop:** The app keeps a signed last-known-good copy of the interface ([#1880](internal development reference omitted)).
- **Server:** `GET /api/v1/server/capabilities` tells a client what a server supports ([#1883](internal development reference omitted)).

### Changed

- **Operations:** Tooling and workflow upkeep ([#1884](internal development reference omitted), [#1888](internal development reference omitted)).

### Fixed

- **Video:** Video frames carry their key version, so video survives a mid-call key rotation ([#1885](internal development reference omitted)).
- **Operations:** Public release mirroring triggers only on real releases ([#1887](internal development reference omitted)).

## [0.2.8] - 2026-06-24

Audio devices switch mid-call, DM calls open with sound, and encrypted video
keeps up with layered streams. Older DM attachments decrypt again.

**2 Total Changes** | 2 Changed

### Changed

- **Invites:** The invite landing page is restyled ([#1869](internal development reference omitted)).
- **Operations:** Tooling, CI, and test upkeep, including automated contrast checks ([#1864](internal development reference omitted), [#1871](internal development reference omitted), [#1875](internal development reference omitted)).

## [0.2.7] - 2026-06-23

> Versions 0.2.4 to 0.2.6 never shipped. Everything they carried ships here.

Images open in a lightbox, and invite links can be public. Camera quality adapts
in group calls, and video recovers once a key catches up.

**8 Total Changes** | 2 Added | 1 Changed | 4 Fixed | 1 Security

### Added

- **Invites:** Public invite links open a landing page ([#1821](internal development reference omitted)).
- **Video:** SVC-first camera layers send each viewer the resolution they need ([#1831](internal development reference omitted)).

### Changed

- **Dependencies:** Electron 42.4.1, mediasoup 3.20.9, and release-pipeline upkeep.

### Fixed

- **Video:** Encrypted video recovers after a key epoch desync ([#1784](internal development reference omitted)).
- **Voice:** Output device changes apply mid-call ([#1823](internal development reference omitted)).
- **Messages:** A batch of chat and UI fixes for DMs, mentions, lists, code, menus, and voice frames ([#1798](internal development reference omitted) to [#1836](internal development reference omitted)).
- **Server:** Media uploads return "service unavailable" when storage is disabled ([#1826](internal development reference omitted)).

### Security

- **Servers:** Channel permissions are enforced on the WebSocket path as well as REST ([#1811](internal development reference omitted)).

## [0.2.3] - 2026-06-22

The composer shows how many characters you have left and keeps what you typed
when you go over.

**1 Total Changes** | 1 Changed

### Changed

- **Operations:** Build, scanning, and documentation upkeep ([#1780](internal development reference omitted), [#1781](internal development reference omitted), [#1764](internal development reference omitted), [#1783](internal development reference omitted)).

## [0.2.2] - 2026-06-22

Premium features show what they unlock and can be redeemed with a code. Voice
crackle is fixed, and the app reconnects after a server deploy.

**4 Total Changes** | 3 Added | 1 Fixed

### Added

- **Billing:** Premium lock badges, redemption codes, and server-enforced quality limits per plan ([#1724](internal development reference omitted), [#1730](internal development reference omitted), [#1737](internal development reference omitted)).
- **Operations:** Operator console sign-in needs a password and a WebAuthn hardware key ([#1703](internal development reference omitted)).
- **GIFs:** New accounts load KLIPY GIFs automatically. Existing choices do not change ([#1774](internal development reference omitted)).

### Fixed

- **Voice:** Small calls no longer clip or garble the first words of speech ([#1765](internal development reference omitted), [#1777](internal development reference omitted)).

---

## [0.2.1] - 2026-06-20

> Patch release. v0.2.0-Beta shipped the macOS client as a `.zip` only. This
> release attaches the signed and notarized `.dmg` installer as well.

Friend categories arrive: group your DMs with your own emoji and colors. The
grouping is encrypted with your key, so the server cannot read it.

**1 Total Changes** | 1 Added

### Added

- **Friends:** Friend categories group your DMs, encrypted with your key ([#1704](internal development reference omitted)).

## [0.2.0-Beta] - 2026-06-20

> Release-level rollup of Phase 2A and Phase 2B. Per-revision detail is in the
> 0.1.12 to 0.1.18 entries below.

The Beta release. Sign in with Google or Apple, add two-step verification or a
passkey, and recover a locked account. Roles and permissions arrive with GIFs,
server moderation, and end-to-end encrypted attachments.

**53 Total Changes** | 28 Added | 6 Changed | 2 Removed | 11 Fixed | 6 Security

### Added

- **Sign-in:** Google sign-in and registration ([#808](internal development reference omitted)).
- **Sign-in:** Sign in with Apple, aware of Apple's private relay ([#824](internal development reference omitted)).
- **Security:** TOTP, WebAuthn/FIDO2, backup codes, recovery circles, and trusted devices ([#202](internal development reference omitted)).
- **Accounts:** `POST /api/v1/privacy/erase-account` erases an account across every linked table ([#717](internal development reference omitted)).
- **Accounts:** Zero-knowledge account key recovery ([#328](internal development reference omitted)).
- **Servers:** Role- and server-based access control with audit logging ([#242](internal development reference omitted), [#548](internal development reference omitted)).
- **Server:** User images moved from PostgreSQL to S3-compatible storage with two-tier access ([#325](internal development reference omitted)).
- **Servers:** Server ownership transfer with MFA, email confirmation, and reversal tokens ([#351](internal development reference omitted)).
- **Sign-in:** Email verification on registration, later sent through Resend ([#273](internal development reference omitted)).
- **Sign-in:** Registrations stay pending for 15 minutes until verified ([#688](internal development reference omitted)).
- **Messages:** Reactions, replies, pinning, encrypted search, attachments, drafts, notifications, shortcuts, group DMs, and extended Markdown ([#459](internal development reference omitted), [#463](internal development reference omitted), [#465](internal development reference omitted), [#468](internal development reference omitted), [#470](internal development reference omitted), [#477](internal development reference omitted), [#478](internal development reference omitted), [#479](internal development reference omitted), [#472](internal development reference omitted), [#711](internal development reference omitted)).
- **GIFs:** KLIPY GIF search and picker through a privacy proxy ([#557](internal development reference omitted)).
- **Voice:** Server-enforced mute and deafen, applied at the media server ([#546](internal development reference omitted)).
- **Notifications:** @mention routing in encrypted channels without decryption ([#310](internal development reference omitted)).
- **Encryption:** DM key-epoch enforcement and revocation ([#298](internal development reference omitted)).
- **Encryption:** Channel keys rotate when a member is removed.
- **Desktop:** Auto-updater with rollback, splash screen, progress, and error states ([#155](internal development reference omitted)).
- **Desktop:** Hot-update SPA pipeline with a bundle-hash deploy contract ([#429](internal development reference omitted), [#773](internal development reference omitted)).
- **Chat:** WebSocket reconnect race fix and subscribe-barrier protocol ([#769](internal development reference omitted)).
- **Self-hosting:** Self-hosted coturn STUN/TURN ([#124](internal development reference omitted), [#577](internal development reference omitted)).
- **Server:** Public media proxy for public assets ([#570](internal development reference omitted)).
- **Sign-in:** Token theft detection binds sessions to machine ID and IP ([#89](internal development reference omitted), [#702](internal development reference omitted)).
- **Accounts:** Username rules, period support, and a yearly change cooldown ([#330](internal development reference omitted)).
- **Friends:** Friend requests with accept and decline ([#203](internal development reference omitted)).
- **Operations:** Docker network segmentation, request-ID propagation, and Redis auth ([#442](internal development reference omitted)).
- **Operations:** GitHub Actions CI with tests, coverage, SonarQube, and Semgrep ([#128](internal development reference omitted), [#130](internal development reference omitted), [#457](internal development reference omitted)).
- **Operations:** A supply-chain IOC scanner ([#722](internal development reference omitted), [#781](internal development reference omitted)).
- **Operations:** An AI-generated code governance framework ([#454](internal development reference omitted) to [#458](internal development reference omitted), [#500](internal development reference omitted) to [#522](internal development reference omitted)).

### Changed

- **Dependencies:** React 19.2.4, react-router-dom 7.13.1, Zustand 5.0.12, ESLint 10 flat config, and Vite 8.0.0 ([#181](internal development reference omitted), [#182](internal development reference omitted), [#183](internal development reference omitted), [#184](internal development reference omitted), [#185](internal development reference omitted), [#186](internal development reference omitted), [#287](internal development reference omitted)).
- **Dependencies:** Go 1.26.1 with `govulncheck` ([#193](internal development reference omitted)).
- **Dependencies:** Electron 41, mediasoup 3.19.18, mediasoup-client 3.18.7, and TypeScript 6.0.2.
- **Encryption:** The client derives the password key with Argon2id instead of PBKDF2 ([#117](internal development reference omitted)).
- **Operations:** Lower cognitive complexity across Go handlers and TypeScript code ([#418](internal development reference omitted), [#419](internal development reference omitted), [#498](internal development reference omitted), [#505](internal development reference omitted), [#550](internal development reference omitted) to [#553](internal development reference omitted)).
- **Operations:** MCP server config split into per-host files ([#838](internal development reference omitted)).

### Removed

- **Operations:** Sentry telemetry removed from all three services, and its MCP config removed ([#770](internal development reference omitted), [#780](internal development reference omitted), [#793](internal development reference omitted), [#796](internal development reference omitted), [#838](internal development reference omitted)).
- **Operations:** The unused Postgres MCP server config ([#838](internal development reference omitted)).

### Fixed

- **Encryption:** Channel-key OperationError reports a structured diagnostic ([#765](internal development reference omitted)).
- **Encryption:** Frame decryption recovers, and CSK rotation is hardened ([#232](internal development reference omitted), [#284](internal development reference omitted)).
- **Encryption:** DM key epochs, presence sync, and key distribution are fixed ([#298](internal development reference omitted)).
- **Messages:** DM threads update their preview and order in real time ([#541](internal development reference omitted)).
- **Messages:** Message editing works in encrypted channels and DMs ([#220](internal development reference omitted)).
- **Server:** Hub goroutine races and flaky voice tests are resolved ([#476](internal development reference omitted), [#544](internal development reference omitted)).
- **Server:** The Postgres "invalid length of startup packet" flood is fixed ([#779](internal development reference omitted)).
- **Operations:** Docker Compose passes the MFA encryption key ([#225](internal development reference omitted)).
- **GIFs:** The KLIPY media proxy no longer returns 401, and its routes sit under `/gifs` ([#687](internal development reference omitted), [#580](internal development reference omitted)).
- **Operations:** NATS config and coturn TLS and external IP are fixed ([#576](internal development reference omitted), [#577](internal development reference omitted)).
- **Operations:** Beacon verification, the `/spa/` nginx route, and a defensive sentinel ([#766](internal development reference omitted)).

### Security

- **Desktop:** The updater pins the TLS certificate for `api.concordvoice.chat` ([#719](internal development reference omitted)).
- **Operations:** nginx closes H2C smuggling and Host header injection ([#525](internal development reference omitted)).
- **Operations:** A GitHub Actions shell injection is resolved ([#523](internal development reference omitted)).
- **Server:** CORS rejects null or empty origins and validates custom headers ([#259](internal development reference omitted)).
- **Server:** Hardcoded dev credentials are removed, and production guards are added ([#260](internal development reference omitted)).
- **Operations:** Infrastructure resists brute-force probes and vulnerability scanners ([#153](internal development reference omitted), [#189](internal development reference omitted)).

**Known issues** (not counted as changes):

- The "No Internet" Retry button can stay stuck after the network returns. Quit and relaunch ([#817](internal development reference omitted)).
- The GIF picker can hit a rate limit while you scroll ([#804](internal development reference omitted)).

**Upgrading from v0.1.0-Alpha** (not counted as changes):

- No end-user breaking changes. New features are additive.
- Migrations 000054 to 000061 apply on first server run. Migration 000059 makes `refresh_tokens.user_id` cascade on delete.
- The client re-wraps legacy PBKDF2 keys with Argon2id at next login (migration 000034) ([#117](internal development reference omitted)).
- A password change revokes refresh tokens, so other devices sign out at their next refresh.
- Self-hosted operators who want Apple sign-in must set the Apple credentials in the control-plane `.env`.

---

## [0.1.39] - 2026-05-20

The release workflow publishes again after it skipped every release since
v0.1.34. This release also carries the unshipped v0.1.36 to v0.1.38 changes.

**3 Total Changes** | 3 Changed

### Changed

- **Notifications:** You can mute messages and voice separately for each server and DM ([#985](internal development reference omitted), [#84](internal development reference omitted)).
- **Messages:** The server no longer sends an `is_encrypted` field, because every room is encrypted. WebSocket messages without `key_version` 1 or higher are refused with close code 4400 ([#1042](internal development reference omitted), [#201](internal development reference omitted)).
- **Voice:** The media server drops `is_encrypted` and documents that SRTP is always on ([#1032](internal development reference omitted)).

---

## [0.1.17] - 2026-04-09

A quality pass fixes GIF routes and hardens the voice relay servers.

**4 Total Changes** | 4 Fixed

### Fixed

- **GIFs:** GIF requests reach the right server route ([#580](internal development reference omitted)).
- **Development:** Review comments from an earlier pull request are addressed ([#579](internal development reference omitted)).
- **Voice:** The voice relay server uses its own TLS certificate, covers its hostname, and renews it automatically.
- **Operations:** The message bus and voice relay settings are correct for a single server.

---

## [0.1.16] - 2026-04-08

Public images load without sign-in, and a quality pass fixes many small bugs.

**3 Total Changes** | 1 Added | 2 Fixed

### Added

- **Servers:** Public images load without sign-in ([#570](internal development reference omitted)).

### Fixed

- **Appearance:** Avatars keep a fixed 40 by 40 pixel size, so the layout no longer shifts ([#570](internal development reference omitted)).
- **Desktop:** A broad sweep fixes app, server, and infrastructure bugs ([#571](internal development reference omitted)).

---

## [0.1.15] - 2026-04-07

GIF search arrives, and the server fetches GIFs for you so the GIF provider
never sees your address.

**2 Total Changes** | 1 Added | 1 Changed

### Added

- **GIFs:** GIF search and a GIF picker. The server fetches GIFs on your behalf, and the About screen credits the provider ([#483](internal development reference omitted), [#557](internal development reference omitted)).

### Changed

- **Dependencies:** Routine updates to build, test, and sign-in libraries ([#559](internal development reference omitted), [#560](internal development reference omitted), [#561](internal development reference omitted), [#564](internal development reference omitted), [#565](internal development reference omitted)).

---

## [0.1.13] - 2026-04-04

Chat gets reactions, replies, pins, search, attachments, and group DMs.
Servers can mute and deafen members, and the voice server enforces it.

**19 Total Changes** | 9 Added | 6 Changed | 3 Fixed | 1 Security

### Added

- **Voice:** Server mute and deafen, enforced by the voice server ([#488](internal development reference omitted)).
- **Messages:** Emoji reactions that sync live ([#169](internal development reference omitted), [#459](internal development reference omitted)).
- **Messages:** Replies that quote the original message ([#170](internal development reference omitted), [#463](internal development reference omitted)).
- **Messages:** Pinned messages with a pin list for each channel ([#171](internal development reference omitted), [#465](internal development reference omitted)).
- **Messages:** Encrypted search that decrypts and searches history on your device ([#172](internal development reference omitted), [#468](internal development reference omitted)).
- **Messages:** File and image attachments with preview and download ([#178](internal development reference omitted), [#470](internal development reference omitted)).
- **Messages:** Group DMs with admin controls ([#208](internal development reference omitted)).
- **Desktop:** The SPA can update without a new desktop release ([#429](internal development reference omitted)).
- **Operations:** Services run on separate networks, requests carry an ID, and Redis requires auth ([#442](internal development reference omitted)).

### Changed

- **Messages:** The message component is split into smaller parts ([#451](internal development reference omitted)).
- **Messages:** The DM list updates live with the latest message ([#541](internal development reference omitted)).
- **Dependencies:** TypeScript 6, ESLint 10, mediasoup, Electron, and other updates ([#411](internal development reference omitted), [#414](internal development reference omitted), [#511](internal development reference omitted), [#528](internal development reference omitted), [#529](internal development reference omitted), [#532](internal development reference omitted), [#536](internal development reference omitted), [#538](internal development reference omitted), [#539](internal development reference omitted)).
- **Accounts:** Account email uses a new provider with branded templates.
- **Development:** CI adds static analysis, quality gates, test sharding, and caching ([#457](internal development reference omitted), [#471](internal development reference omitted)).
- **Development:** Server and app code is simpler to read ([#418](internal development reference omitted), [#419](internal development reference omitted), [#498](internal development reference omitted)).

### Fixed

- **Development:** WebSocket and voice tests no longer depend on timing ([#476](internal development reference omitted), [#544](internal development reference omitted)).
- **Development:** Safe database query warnings are marked as reviewed ([#524](internal development reference omitted)).
- **Voice:** The media server reaches Redis.

### Security

- **Operations:** The web server blocks request smuggling and Host header injection ([#525](internal development reference omitted)).

---

## [0.1.12] - 2026-03-27

Accounts get two-factor sign-in, security keys, and email verification.
Servers get roles and permissions, and the desktop updates itself.

**24 Total Changes** | 12 Added | 3 Changed | 6 Fixed | 3 Security

### Added

- **Accounts:** Two-factor sign-in with authenticator apps, security keys, backup codes, recovery contacts, and trusted devices ([#89](internal development reference omitted)).
- **Servers:** Roles and permissions with an audit log ([#82](internal development reference omitted)).
- **Accounts:** Email verification at sign-up ([#269](internal development reference omitted)).
- **Servers:** Images are kept in object storage, not the database ([#166](internal development reference omitted)).
- **Servers:** Ownership transfer with two-factor confirmation, email confirmation, and a way to reverse it ([#244](internal development reference omitted)).
- **Desktop:** Automatic updates with rollback, a splash screen, and progress ([#155](internal development reference omitted), [#381](internal development reference omitted), [#387](internal development reference omitted)).
- **Accounts:** A stolen sign-in token is revoked when it appears on another device or address ([#89](internal development reference omitted)).
- **Messages:** Removing a member rotates the channel key ([#96](internal development reference omitted)).
- **Messages:** Revoked DM keys are refused on the live connection ([#122](internal development reference omitted)).
- **Messages:** Mentions reach people without the server reading the message ([#118](internal development reference omitted)).
- **Voice:** A self-hosted relay helps calls connect through strict networks ([#124](internal development reference omitted)).
- **Development:** CI runs tests, coverage, and code quality checks in parallel ([#128](internal development reference omitted), [#130](internal development reference omitted)).

### Changed

- **Dependencies:** React 19, React Router 7, Zustand 5, Vite 8, Go 1.26, Electron 41, and mediasoup 3.19 ([#181](internal development reference omitted), [#182](internal development reference omitted), [#183](internal development reference omitted), [#287](internal development reference omitted), [#193](internal development reference omitted)).
- **Development:** ESLint 10 flat config and Redis client 5 ([#184](internal development reference omitted), [#185](internal development reference omitted), [#186](internal development reference omitted), [#187](internal development reference omitted)).
- **Messages:** Encryption keys are derived with Argon2id instead of PBKDF2 ([#117](internal development reference omitted)).

### Fixed

- **Voice:** Encrypted voice and video no longer mix up streams ([#291](internal development reference omitted)).
- **Video:** Codec choice and screen-share sound work ([#299](internal development reference omitted)).
- **Video:** Black screens and missing audio in calls are fixed ([#227](internal development reference omitted)).
- **Messages:** Edits save ([#161](internal development reference omitted)).
- **Appearance:** Profiles use the owner's color scheme ([#165](internal development reference omitted)).
- **Servers:** Changing a role no longer crashes the app ([#249](internal development reference omitted)).

### Security

- **Operations:** The server refuses empty or null origins and checks custom headers ([#259](internal development reference omitted)).
- **Operations:** Development credentials are removed from the code, with production guards ([#260](internal development reference omitted)).
- **Operations:** The infrastructure blocks brute-force scans ([#153](internal development reference omitted)).

---

## [0.1.0-alpha] - 2026-03-03

The first alpha: encrypted accounts, servers and text chat, voice and video,
and the desktop app.

**4 Total Changes** | 4 Added

### Added

- **Accounts:** Sign-up, sign-in, sessions, Argon2id passwords, and rate limits, with end-to-end encryption using RSA-OAEP 4096 and AES-256-GCM.
- **Servers:** Servers and channels, live encrypted messaging, presence, 12 color schemes, and an OpenAPI 3.0 reference.
- **Voice:** Voice, video, and screen sharing with 7 audio quality tiers, VP9, AV1, VP8, and H.264, channel categories, DMs, an emoji picker, a theme builder, and a mic test.
- **Operations:** Docker Compose for development, staging, and production, a relay server, cross-platform desktop builds, and pre-commit hooks.
