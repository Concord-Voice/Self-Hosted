# 0046 — Account authentication and recovery: seniority, not supremacy

**Status:** Proposed. The lead answered the Phase-2 gate on 2026-10-07 (spec §9.5). It becomes Accepted with C11 (action item 5), after #3587 PR-A freezes Δ1, Δ9 and Δ13.
**Created:** 2026-10-07.
**Decision owner:** project lead. Design panel: architect, system-engineer, platform-engineer, frontend-designer.
**Scope:** #3662 (parent #696). Couples to the #2553 account-key authority (ADR-0045, not published in this repository).
**Design:** `docs/superpowers/specs/2026-10-07-3662-account-auth-recovery-design.md`. This ADR records the decisions; the spec holds the rules, the table and the evidence.

## Context

Concord treats every credential as interchangeable, and the weakest can rebuild the rest. One emailed 6-digit code mints a 25-hour recovery token with no credential epoch, and on an MFA account that token resets the password without asking for MFA. The password alone removes security keys; on an MFA account the password alone, or the MFA code alone, signs every session out. No session or credential outranks another, and nothing waits. In the other direction, honest owners are trapped: a lost authenticator is permanent, the backup email does nothing, the primary email cannot change, and both key-recovery paths are unusable. The desktop stores the password-derived wrapping key beside the key it wraps.

**Current implementation note (2026-10-15):** the ad-hoc `recovery-only-challenge` patch closes this immediate recovery-policy bypass (Codex Security finding `csf_13551019f403b6ab218b09ef`) on this branch, pending deployment. A recovery email is atomically consumed and, where current raw policy reserves an actually enrolled TOTP or WebAuthn factor, a distinct five-minute recovery challenge must prove one before final recovery authority is issued. The final `recovery_v2` token carries signed server-verified factor provenance and every reset, device, and social-recovery consumer rechecks current policy. The patch does not implement this ADR's broader proposed hardening: universal MFA accounts, the 15-minute recovery-token TTL, credential-epoch recovery binding, recovery-key authority, or the seniority/hold model remain proposed work.

**Implementation note (2026-11-25):** decision 7's recovery token is now implemented, superseding the 2026-10-15 note for those two items. Final recovery authority is a `recovery_v3` token that names the credential epoch it was issued against and lives 15 minutes. Reset-password, reset-account and the trusted-device requester routes compare that epoch with `users.credential_epoch` under the users lock, so a password change, completed recovery or account-key replacement revokes every earlier and sibling token, and a `recovery_v2` token is refused everywhere. The requester device routes also refuse a token a reset already spent. Only a session on a designated trusted device can list or answer a device-recovery request. That check is interim hardening ahead of the device-held recovery key, not device authentication: `machine_id` is client-asserted. Any future primary-email change path must rotate the credential epoch in its own transaction. Universal MFA accounts, recovery-key authority and the seniority/hold model remain proposed.

**Implementation note (2026-12-14, independent link-preview policy):** the
password-derived link-preview-policy ciphertext is a fourth sync domain, separate
from general preferences. A password change rotates it atomically with the other
submitted domains. Once a row exists, a client that omits
`sync_domains.link_preview_policy` receives `409 client_update_required`; it
must update rather than change the password while leaving that ciphertext under
the old key. Recovery and rollback do not reconstruct policy contents: the
control plane stores opaque ciphertext, and if every decryptable copy is gone,
the owner must make a new policy choice. Keep the migration and a compatible
server binary during rollback until the stored rows are safely preserved.

**Implementation note (2027-01-01, CVNet connection descriptor vault):** the
optional CVNet-only `connection_vault` ciphertext (`b1:` envelope, migration
`000310`, [ADR 0054](0054-cvnet-connection-descriptor-vault.md)) is a fifth
sync domain, separate from general preferences and link-preview policy. Once a
row exists, a password change omitting `sync_domains.connection_vault` receives
`409 client_update_required`; destructive key resets (`replaceKeyMaterialTx`,
`RecoveryResetAccount`, and forgot-password reset) delete it atomically inside
the same transaction.

**Implementation note (2026-12-25, sensitive-action step-up and session isolation):**
destructive and security-sensitive account actions require fresh password proof
plus the account's enrolled inline MFA factor, charged pre-transaction to the
shared Redis step-up budget and verified under the `users` row lock: account
erasure (which also requires explicit confirmation of the protected
owned-server ID set and, for unverified email addresses, a bound one-use email
confirmation link consumed on both completed and queued erasure jobs), WebAuthn
credential deletion, SSO identity unlink, enabling `trust_sso_security`
(disabling trust alone remains ungated), and ownership transfer confirmation.
Logout requests that supply `X-Session-ID` with a bearer token require the
bearer to belong to the same logical login family (`403 invalid_logout_target`
otherwise). Free session-revocation allowance evaluation and updates run
atomically under the user lock, and simple-mode revocation authorization windows
are keyed per logical login family and versioned by `session_revoke_auth_gen`.

**Implementation note (2026-12-29, account email and password updates, risky-device secondary MFA, 24-hour recovery window, and SSO re-auth):**
migrations `000300` (`account_recovery_window`) and `000301`
(`validate_phone_mfa_secondary_purpose`) introduce the schema backing
`internal/accountrecovery`, `account_change_challenges`, `sso_reauth_proofs`,
and the append-only recovery snapshot tables. Primary email changes
(`/users/me/email/begin`, `/users/me/email/confirm`) and password changes
(`/users/me/password`, including inline `forgot_password` and `e2ee_reset`
modes) share a single risky-device secondary-MFA gate
(`/users/me/account-change/secondary-mfa/send`) requiring a distinct factor
family when the device signal is risky; a factor counts only 72 hours after it was added. When a caller
has no other secondary factor, for either change, the server emits a degraded
`risky_device_secondary_mfa_exhausted` event and fails open (accepted harm-reduction residual).
When the only other factor is newer than 72 hours, or the user removed one within that
time (`account_factor_removals`), the server refuses the change. Committed email and password
changes capture an append-only pre-change snapshot and transition the account to
`recovery_eligible` for 24 hours, followed by a 72-hour `post_recovery`
cooldown once recovered; sessionless T2b backup-email self-removal
(`/auth/backup-email/remove/*`) is explicitly exempt from the cooldown so a
third-party mailbox owner can always disavow an unwanted link. Notice emails are
tokenless and link to `RECOVERY_PORTAL_URL` (defaulting to
`https://concordvoice.chat/recovery` on SaaS and `""` on self-hosted).
Google and Apple fresh SSO re-authentication (`/auth/sso/{provider}/reauth/begin`,
`/auth/sso/{provider}/reauth/complete`) requires a fresh `id_token` (`iat`
within 5 minutes) bound to the caller, login family, and credential epoch, and
checks strict `(user_id, provider, provider_user_id)` ownership without ever
auto-linking by email (preserving Apple `privaterelay` non-auto-link rules).
Self-service recovery portal execution and claim redemption remain out of scope
here and are tracked in `#937`.
All of this runs only with `ACCOUNT_RECOVERY_WINDOW=true`. It ships off, because the
released apps do not yet handle `secondary_mfa_required` and the recovery page does not
exist. While it is off, the handlers have no recovery service, both changes need only the
current password and the account's own factor, and the new routes are not registered. The
schema and the record of removed factors are there in both modes, so turning it on needs
no migration.
One more change is needed before it is turned on. The device check reads the machine IDs of
older sessions, and the server now clears those one hour after a session is rotated or ended.
Most devices would therefore count as new, so an account with a second factor would be asked
for it on every change. On an account under 24 hours old, an earlier login whose machine ID
is gone counts as another device. The check errs on the strict side, but it needs its own
record of known devices. An email change begun while the switch was off cannot be confirmed
after it is turned on: the user starts again.

**Implementation note (2026-12-31, hardened containment gate, Authentication Crucible, remediation, 72-hour post-recovery, and IOCs — #937):**
migrations `000305` (`account_recovery_containment_crucible`) and `000306`
(`validate_account_recovery_containment_checks`) extend `internal/accountrecovery`
with the self-service recovery portal. Step 1 containment is tokenless
(notices link only to `RECOVERY_PORTAL_URL`) and requires up-front pre-change
MFA in a `POST` JSON body (`trust_sso_security=TRUE` never bypasses it),
anchoring on the earliest unconsumed, unexpired snapshot in the active
24-hour `recovery_eligible` window. Every Step 1 failure class (missing,
ineligible, already `in_recovery`, bad credential/MFA/SSO, or locked budget)
returns an identical `401` (`recovery_containment_failed`) with
`Cache-Control: no-store` and executes a dummy Argon2id check plus constant-time
MFA check to satisfy Principle 7. Route registration for the new `#937` portal
endpoints is asymmetrically gated on `ACCOUNT_RECOVERY_WINDOW=true`, while
`middleware.RequireInRecoveryLockdown` (HTTP, post-credential login/refresh,
WebSocket ticket issuance and upgrade, and account erasure, leaving only T2b
backup-email removal exempt) and the expiry sweeper stay always active and fail
closed (`503` on database error) so no `in_recovery` account can be stranded
across a flag rollback. During the Authentication Crucible, switching devices
forces re-verification of Step 1 credentials and pre-change MFA; channel
verification requires 2-of-3 pre-change channels (`primary_email`,
`backup_email`, `phone`), failing open to `primary_email` alone when it is the
only enrolled channel and failing closed (`409 recovery_unavailable_no_channel`)
when `users.email` is `NULL` with no backup email or phone; non-email/phone MFA
verification checks 1 vs 2+ distinct pre-change factor families (`backup_code`
maps to `totp`, never bypassed by `trust_sso_security`). To survive the
1-hour `refresh_tokens.machine_id` cleanup without changing
`sessions.SweepRevokedSignals`, `account_recovery_session_anomalies` snapshots
the preceding 48 hours of sessions (capped at 50, storing `/24` or `/48` IP
prefixes and per-snapshot salted `machine_id` HMACs) at window open and again
before containment revocation. Remediation supports E2EE key re-wrap or
destructive reset through `ResetKeyMaterialForRecoveryTx`, keeping the
four-writer invariant on `public_keys`. `"This wasn't me"` reports append to
`account_recovery_iocs` (opaque `evidence_ref` UUID, HMAC/SHA-256 digests only,
45-day TTL, `ON DELETE CASCADE` on `users` for GDPR Article 17 erasure, runtime
`REVOKE UPDATE, DELETE`). Step 6 explicit affirmation transitions `in_recovery`
to the 72-hour `post_recovery` cooldown, revokes all portal sessions, clears
the Redis marker, and requires a fresh sign-in.

**Implementation note (2027-01-01, standalone browser Account Recovery Portal — #938):**
the browser portal lives as an isolated secondary Vite SPA at
`client/admin/recovery/` (built to `dist-recovery/` without aliasing `/src`
and copied into the control-plane image at `/home/appuser/recovery-ui`).
`internal/api/recovery_portal_static.go` serves `/recovery` and `/recovery/`
only when `ACCOUNT_RECOVERY_WINDOW=true` (`404` when disabled), enforcing a
strict CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
`X-Frame-Options: DENY`, and a restrictive `Permissions-Policy`. There are no
URL tokens (query strings on `/recovery` are rejected with `400 Bad Request`)
and zero browser storage (`localStorage`, `sessionStorage`, IndexedDB, Cache
API, or Service Workers); wizard state lives strictly in React memory and
hydrates from the `HttpOnly` portal session cookie. For v1 scope (Option A),
the portal omits `username` on Step 1b (`DisallowUnknownFields()`), defers
E2EE key re-wrap to the desktop/mobile app on next sign-in (supporting
password-only update or explicit destructive `reset_e2ee: true` in the
browser), renders separate affirmation checkboxes matching `CompleteRecovery`,
and surfaces honest unavailable notices for not-yet-wired backend paths
(`RemediateMFA`, phone OTP send, unauthenticated `sso_state` issuance, and
`webauthn` pre-change MFA).

**Recovery attempt policy (revised 2026-11-18, #344):** email recovery now
sends a single-use recovery key with 256 random bits. Guessing one is
infeasible, so the key path has no attempt limit and wrong keys never count
against the account; that removes the earlier accepted trade-off, in which
anyone who knew an address could spend its budget and block email recovery
for 24 hours. The deprecated 6-digit code keeps its limits while clients still
use it: five wrong guesses delete a code, and a ten-failure, twenty-four-hour
budget keyed by normalized email bounds total guesses; only a completed
recovery clears it. Both formats share one live recovery email per account,
valid until the resend wait ends (15 minutes for the first three emails in 24
hours, then 60 minutes). A key request replaces a live code once, so a code
the owner cannot use never blocks the owner's key. Accepted residual while the
code path exists: anyone who knows an address can make its live recovery email
a key, which clients older than this change cannot enter. Such clients could
already be blocked through the code budget, and updating the app removes
both.
The per-IP limit is a separate bound.

**Registration code issuance:** each registration code admits four guesses, and
a password takeover of a pending registration carries the replaced row's
attempt count and resend state into the new row. A cancel then register leaves
no row to carry from, so every code-issuing path (register, resend, and
change-email for the new address) charges a per-address issuance limit of the
initial code plus the resend cap per pending lifetime, keyed by normalized
email. It gates issuance only: a confirm of a code already sent is never
refused because of it, and it counts only codes minted, so a request that
sends none is refunded. An unavailable store fails closed with 503. Accepted
trade-off: anyone who knows an address can spend this limit, by causing codes
to be sent to it, and delay that address's registration for up to the pending
TTL. The account-wide bound stays
for the same reason as recovery's: a limit tied to a pending row would let a
caller cancel, re-register and restart guessing.

**Registration code binding:** a registration verification code is
evidence for its canonical pending UUID and normalized recipient email. The
control plane carries that recipient through verification and compares it with
the pending row while locked before promotion. Email rotation invalidates current
code material before the row changes, preserves the pending registration's attempt
budget, and leaves a newer racing code intact. A code record with no bound
recipient is refused, so a code issued before this binding must be resent.

#2553 assumes CP user authentication is sound (ADR-0045 decision-table row D21, `0045:672`) and freezes its protocol-v1 contract at #3587 PR-A, so any factor this design needs must be named first.

Two hard constraints pull against each other. An attacker who changed the password or email must not lock the owner out or stop the owner's recovery. And an intimate-partner abuser who knows the old password or shares the mailbox must be cut off quickly, with no delay that shields the abuser. When owner and attacker hold the same credentials, no rule over credentials alone can separate them: the two cases are mirror images.

## Decision

1. **Access is fast; capability is slow unless outranked.** Anyone who meets the login floor (DoR H) may at once sign every other session out (with an epoch rotation) and rotate the password. Removing a factor, address or recovery channel is immediate only for a strictly stronger proof; otherwise it is a request that completes after Δ_cp (72 h) unless a credential of at least the opener's class cancels it.
2. **Seniority, not supremacy.** Every new credential counts for nothing until it matures (72 h). Maturity governs rank, never sign-in. A credential never acts on a request opened before it matured. Requests are bound to neither the epoch nor their origin credential.
3. **At the CP, one class per proof set, and paper is not stronger than possession.** C1: one knowledge or channel credential, a backup code, or one anchor. C2: knowledge + possession, a non-paper possession factor alone, an anchor + knowledge, an anchor + a backup code, or two anchors. C3: an anchor + a mature, non-backup-eligible possession factor. The same class applies to opening and cancelling. The one exception is decision 5's recovery key at the authority.
4. **Ties are a state.** Conflicting requests, and a reopen within 30 days of a cancel by an equal class, go to `disputed`, which never completes on its own. It exits by a C3 proof, or expires after 30 days to no change, because no support path exists at GA (decision 9).
5. **Renames and verdicts.** The lead's "Bastion Host" becomes the opt-in **Recovery device** (`keeper`): an anchor credential (a P-384 main-process key, password-wrapped, unlocked at approval), never an irrevocable session. An account may hold up to 10 (#2553 MAX_DEVICES). A **matured** one (past Δ_cp at the CP, uncontested, and mature at the authority) can lift a user suspend from its Devices list (#2553 LD-40, lead 2026-10-07); a freshly designated one cannot, so a phisher cannot designate a device and undo the owner's panic suspend. The "master recovery passkey" becomes the **Recovery key**. It is a burn-on-use 256-bit offline secret whose P-384 public key is **bound at the authority** (Option B). With a password or address code from the last 30 days, it runs `recover`, which replaces the root and resets the CP account after a hold of Δ + G (72 h 15 min) that **only the key itself can cancel**. Alone it does nothing at the authority. It escrows the EK; no root is ever escrowed. Binding it, or replacing or removing it (unbind, lead 2026-10-08) without the old sheet, waits 30 d, 72 h or nothing with one, two or three mature factors (#2553 LD-41, LD-43; the password and SSO count once together, LD-48; addresses count by mailbox, and one the SSO provider hosts counts as SSO, LD-51; on an MFA account the immediate tier needs a mature real MFA method, LD-50). A pending replacement is cancelled by the sheet plus the knowledge leg, and only a password or address that matured before it was retired counts toward that leg (LD-44). Every saved copy (paper, file, image or password manager) carries the binding proof (LD-42, LD-45). Backup email becomes verified, maturing, and removable at once by a stronger proof; no long-lived key is ever emailed. Passkeys become a UV second factor; passwordless accounts are deferred.
6. **MFA at sign-up (lead, 2026-10-07).** Every account created after C12 enrols a possession factor before it is usable; legacy accounts are exempt. Email verification stays a login convenience that never counts as a factor here, and its target may be a mature verified backup address. A verified address belongs to at most one account.
7. **Fix the live takeover now.** Recovery tokens carry the credential epoch and live 15 minutes; MFA accounts need an inline factor to recover; revocation from a session needs the login floor (the one sessionless exception: a mature authenticator alone may sign every session out, changing nothing else); Recovery Circle share serving is paused. The Circle is kept and fixed, so that a contact sees a share only after a 72 h request the owner could cancel.
8. **#2553 integration.** Before PR-A merges:
   - reserve the `cp-evidence` factor values (Δ1: four, plus `email-backup` from #2553 LD-41);
   - add the recovery-key ops `bind_recovery` and `recover`, a `recovery-key` signature role and the bound-key positions (Δ9);
   - cap `recover`'s assurance by the segment where the key was bound (Δ13).

   D-152 is unchanged: the owner's own escape is `rotate_root`, preceded in the same CP transaction by the CP cut-off. `revoke_root` stays operator-only. Two Δ windows run in sequence (CP, then authority).
9. **No human support at GA (lead, 2026-10-07).** No operator resolves a tie. `disputed` resolves only by a strong proof, or expires after 30 days to no change, and a held request cancels at its cap. #2553's operator exits are unavailable.
10. **Boundary.** These CP rules are **not** a #2553 boundary control. A CP-database writer can forge maturity, requests and notices; DoR §7 is the whole claim against it.

## Options considered

| Option | Summary | Why not chosen |
|---|---|---|
| A — ranks by seniority at the CP; a recovery key only at the CP | Smaller PR-A | **Rejected at the gate.** With no operator path, a thief who holds the root and meets S keeps the encryption identity permanently. |
| **B — A's CP ranks, plus a recovery key that outranks the root at the authority** | **Chosen** (lead, 2026-10-07) | Cost accepted: Class-F additions on PR-A's critical path; an abuser who finds the sheet and knows a recent password beats a victim holding the device. |
| C — a uniform delay with no ranks | Smallest build | An IPV victim with a strong factor cannot cut a shared mailbox at once. **Rejected at the gate** (the lead chose B). |

## Consequences

- **Easier:** an IPV victim holding their own factor cuts an abuser off in one ceremony; a takeover cannot remove a mature possession factor or stop the owner's break-glass; lost MFA has an exit for the first time.
- **Harder:** someone who finds the recovery-key sheet and knows a password from the last 30 days takes the account, and a device holder cannot stop it (accepted with Option B); an owner who has lost everything but the mailbox waits about six days and ends `unverified` at the authority; on a no-MFA account a credential stuffer keeps access until the owner's break-glass completes (new accounts cannot be no-MFA: they enrol a possession factor at sign-up, spec §6.16); with no support path, a genuine tie reverts to no change after 30 days, so a *prepared* stuffer on a **legacy** account with no MFA and no bound recovery key keeps it (the IPV mirror; spec LQ-5); a griefer who keeps a guessable cancel budget locked can cancel a request at its cap, but only one that no mature non-guessable credential could cancel: a passkey protects requests opened at C1 or C2, a recovery device only C1-origin ones (spec LQ-6, §6.2); a thief who counts three mature factors replaces a bound recovery key at once (#2553 LD-41), a narrowing of Option B's rescue the lead accepted as a residual (#2553 LD-47); a stolen copy of the sheet alone cancels the owner's pending `recover` and spends its budgets, so an owner holding only another copy and no root has no exit (spec §6.12).
- **Scope boundary (lead, 2026-10-08; #2553 LD-55).** An adversary holding three or more of the owner's independent ways in (the mailbox, the password, an MFA method or backup codes, the recovery key, a root-holding device) is out of scope. Residuals that need that many get no mechanism; adversaries holding one or two stay in scope. Option B, decided before the boundary, stays as designed; nothing further is built for such an adversary (lead, 2026-10-08).
- **Delivery becomes a security control.** Notices go through a durable outbox, and completion holds while they are undelivered.
- **To revisit:** passwordless accounts (needs a floor branch and PRF); Touch ID for the recovery device (needs a signed-build entitlements spike); a hardware security key used only for recovery.

## Current SSO authentication boundary

The account-link path proves the existing password, applies the deployment's
effective password-login policy, then either mints under a locked final policy
read or issues a signed `sso_link` MFA challenge. A five-minute Redis record
holds only target user, credential epoch and provider identity under the
challenge JTI. The verifier claims the challenge once, checks the factor and
dispatches by the signed completion kind; the SSO-link completer consumes that
pending record with `GETDEL`. The final users-row lock rechecks disabled state,
password policy, epoch and current login MFA before one transaction inserts
identity, login family and refresh row. Cookie and session response follow
commit. Factor writers and recovery-only preference writes take the same
users-row lock, so an enrollment or removal cannot cross the final read.

Desktop main binds each Apple or Google state to the initiating process with
the same canonical 32-byte client secret on initiation and session exchange;
Redis holds only a domain-separated SHA-256 digest. A missing or mismatched
binding consumes state and fails before provider token validation. Six public
cookie-establishing auth POST routes require JSON, reject cross-site Fetch
Metadata and enforce an exact configured Origin when one is supplied; native
clients may omit Origin. Provider initiation also enforces a fail-closed
10/15-minute cap per provider and client IP bucket (IPv6 /64) alongside the
route limiter; a provider-wide counter is deliberately avoided so anonymous
callers cannot deny SSO initiation to others. Registration bounds encoded
and decoded E2EE envelopes and salts. A valid JWKS fetch replaces the provider
snapshot so withdrawn keys disappear; unknown-key refresh attempts are bounded
to one per provider per minute, which can briefly delay a new provider key.

## Action items

1. [x] Lead answers Tier 1 of the spec's §9 before #3587 PR-A merges (2026-10-07, spec §9.5).
2. [ ] C1 lands Δ1, Δ2, Δ3, Δ5, Δ7 (the §7 wording), Δ9 and Δ13 inside PR-A, and records Δ4, Δ10 and Δ12 there, after a PR-A design pass on Δ9's bytes.
3. [ ] C10a and C2a ship from the gate; C2b ships with C5.
4. [x] Lead answers spec §9.6 (2026-10-07: LQ-5 MFA at sign-up, LQ-6 narrow plus a known-device budget, X6 derive with guardrails, ruled not custom cryptography).
5. [ ] This ADR moves to Accepted with C11.
