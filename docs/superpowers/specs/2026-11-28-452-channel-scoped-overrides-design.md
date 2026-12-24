# Channel-scoped permission overrides — Final Spec (Issue #452)

- **Status:** Phase 2 final spec. It is ready for the maintainer gate.
- **Base:** `origin/main` @ `a29f0615`.
- **Inputs:** the issue (#452), the architect scout and philosophy, the system-engineer approach (`docs/superpowers/specs/.draft-452-system-engineer.md`) and the maintainer decisions of 2026-11-28.
- **Paths:** paths under `internal/` are relative to `services/control-plane/`. Paths under `migrations/` are relative to `services/control-plane/migrations/`.
- **Client half:** [Concord-Voice/Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326).

## 1. Problem

Channel and category overrides accept every bit of the server-role catalog. The control plane checks most of those bits only at server scope (`channelID = ""`), so a per-channel allow or deny of them has no effect. Admins therefore configure access control that the server does not enforce.

Bit 62 (Administrator) is worse. In the Go resolver, an override allow of bit 62 makes the target a superuser in that channel (`internal/rbac/resolver.go:609-654` with `Permission.Has` at `internal/rbac/types.go:167`). The role list does not show this.

Manage Channels (bit 3) works per channel only on the expiration route (`internal/channels/expiration.go:198`). Move Members has a server-scope pre-check, so a channel allow of it does nothing (`internal/voice/handlers.go:1586`, `internal/voice/mod_authority.go:211-213`).

## 2. Goals and non-goals

### Goals
1. An override can store only bits that the control plane enforces per channel. The database refuses any other bit.
2. Manage Channel (bit 3) and a new Manage Permissions bit (bit 30) work per channel. The escalation boundary, the MFA mask and E2EE key revocation all stay intact.
3. Existing bit-62 override allows are removed through the revocation-aware path. A member who loses VIEW gets a key revocation in the same transaction.
4. A channel allow of Move Members works on Move, Disconnect and Revoke Temporary Access.
5. Clients can read the overridable catalog and a capability flag from the API.

### Non-goals
- Features Concord does not have (soundboard, stickers, polls, events, app commands, activities, slowmode, voice status, priority speaker, TTS, voice messages, per-channel webhooks).
- Separate permission bits for reactions and link embeds.
- Changing either resolver engine's bit-62 semantics. Section 5, I8 explains why.
- Changes to the category override routes' scope. They stay server-scoped.
- The Desktop editor. That is [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326).

## 3. Decisions

### 3.1 Maintainer decisions (binding)
| ID | Decision |
|---|---|
| D-M0 | Option B from the issue dossier: one catalog constant, reject on write, migration plus CHECK, and a separate bit 30. |
| D-M1 | Per-channel Manage Channel (bit 3) is in scope. A separate bit 30, "Manage Permissions", controls overrides. |
| D-M2 | A request with a non-catalog bit gets a 400 with `invalid_bits`. |
| D-M3 | Existing bit-62 allows are removed by revocation-aware cleanup. Never by a blind SQL clear. |
| D-M4 | Bit-3 allows are stripped. Bit-3 denies are kept. |
| D-M5 | Use Other Server Emojis (bit 23) is dropped from the catalog. |
| D-M6 | **M1 INCLUDE.** ServerMove, ServerDisconnect and RevokeTempAccess all drop the server-scope Move check. The per-channel checks stay. |
| D-M7 | **M2 NO-SELF-GAIN.** This replaces "no target may be the actor or a role the actor holds". The actor's own channel permissions after the write must be a subset of their permissions before it. A user target must be below the actor in the hierarchy. A role target must sit below the actor's highest role. Delegated managers may edit @everyone (`@all`). |
| D-M8 | Three PRs, all worked now. |
| D-M9 | #452 and [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326) are two linked issues. There is no epic. |
| D-M10 | **Mute (18) and Deafen (19) stay in the catalog (2026-11-28, superseding the issue's "drop").** They stay overridable and are not stripped. Per-channel enforcement on the server-mute routes, and the bypass-hierarchy flag, belong to the any-rank voice moderation issue (internal development reference omitted), which rebases on #452. The session-command path keeps its per-channel narrowing. |
| D-M11 | **Per-channel-type catalogs, enforced by the application (2026-11-28).** Text and bulletin channels refuse voice-only bits. Voice channels accept text and voice bits, because a voice channel carries an embedded text chat. Categories accept the union `C`. Mute (18) and Deafen (19) stay in the catalog (D-M10) and are voice-only. The rule lives in the application: the API returns 400, and the category-sync path masks voice-only bits. A channel's type never changes (D-P25), so no type-change path exists. The database CHECK stays the union `C`. There is no trigger. In the maintainer's words: "text chats (and bulletins) are chat-specific controls and voice get all controls (since voice contains embedded text chats)". The sets are in §6. |
| D-M12 | **View Text Channels (bit 10) is not accepted on voice channels (Mark, 2026-11-28).** Every channel-scoped view check maps a voice channel to View Voice (bit 9), including its own chat, so bit 10 on a voice override does nothing. It leaves `C_voice`, which becomes `0x5D7FFA08` (`1568668168`). The union `C` is unchanged (`0x5D7FFE08`), because bit 10 stays in `C_text`, so the CHECKs and the category set do not change. The migration strips bit 10 from voice rows; this never removes VIEW. Voice keep-masks become `494926336` (allow) and `494926344` (deny). | [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326) review question 1, 2026-11-28. |

### 3.2 Panel decisions (architect, after reconciliation)
| ID | Decision | Rationale |
|---|---|---|
| D-P1 | Channel rows keep bit-62 **allows and denies** until the Go cleanup handles that row. | Resolution is `((base|roleAllow)&~roleDeny | userAllow)&~userDeny` (`internal/rbac/channel_viewers.go:117-121`). Stripping a bit-62 deny while a bit-62 allow survives makes a member a channel superuser. The issue's migration text ("except bit-62 allows") is unsafe as written. |
| D-P2 | Category rows are stripped fully in SQL, bit 62 included. | The resolver and `channel_viewers.go` never read the category table (`backend.md` § #2445). A category row changes nobody's VIEW until a sync copies it, and the sync path is revocation-aware. |
| D-P3 | SQL may strip every non-catalog bit except bit 62. | Among non-catalog bits, only bit 62 can confer VIEW, through the `Has` short-circuit. Stripping the others removes no VIEW and needs no key revocation. This is the corollary of the atomic-VIEW rule in `backend.md` § #2445. |
| D-P4 | Pre-existing bit 30 is stripped from both override tables **and** from `roles.permissions`, with receipts. | Adopted from the system-engineer (adjudication A1). |
| D-P5 | The migration adds the CHECKs in the same file as the strip. The bit-62 CHECK is NOT VALID. PR 3 runs a conditional VALIDATE. NOT VALID is an accepted end state on installs that skip versions. | Adjudication A4. Without these CHECKs, an old binary in a blue-green overlap could write the stripped bits back. |
| D-P6 | No strip fallback for old clients or binaries. | An old binary gets a check violation (500), which fails closed. Current Stable Desktop gets a 400 only when it toggles a row that this change removes. This is the maintainer-accepted break (D-M2). It is a named exception to `backend.md` § Client compatibility (lines 16-20). |
| D-P7 | The capability and catalog appear in the two list-override GET responses only, from PR 2. No `/server/capabilities` flag. | `backend.md` § Client compatibility: "add a flag with its first feature, not a new framework". The editor already calls these GETs. A PR 1 server's GET has no capability field, and Desktop treats that as "not supported". |
| D-P8 | Delegated writes and deletes on a channel with `sync_permissions = TRUE` return 409. | A category upsert deletes every row of each synced child and re-copies it (`internal/rbac/handlers.go:2918`, `:3723-3741`). Without the 409, delegated edits would be erased silently. |
| D-P9 | The cleanup uses the delete-path shape: `withAuthorityCapture`, then `FencePostStateLossTx`, then `CompleteChannelAuthorityMutationWithRotations` (`internal/rbac/authority_tx.go:156,682,906`). | Adjudication A3. |
| D-P10 | The cleanup may delete a channel through the rotator's fail-closed rule. That deletion is audited. | Adjudication A3. This is the existing E2EE rule for every revocation path (`internal/keyrotation/rotator.go:192-211`). Skipping such channels would leave a hidden superuser grant in place. |
| D-P11 | The revocation actor is the system: `revoked_by` is NULL, `reason` is `permission_revocation`, and the audit `actor_id` is NULL. | `key_revocations.revoked_by` is nullable (`migrations/000035_rbac_system.up.sql:71`). `audit_log.actor_id` is nullable (same file, :99). `reason` is `VARCHAR(50)` with no CHECK (:70). |
| D-P12 | `canonicalPermissionIDs` stays strict. A separate internal system-actor variant carries the system actor. | `RevokeDeniedChannelKeyCandidatesTx` canonicalizes the actor (`internal/rbac/authority_tx.go:861`), and the resolver depends on rejecting an empty user. |
| D-P13 | Do not add bits 3 or 30 to `dangerousGrantPermissions` (`internal/rbac/role_gates.go:40`). PR 3 removes `categoryCopyFires` and keeps the request branch of `overrideAllowFires` (§7.3 step 2, §10). RS4 stays. Under the PR 1 catalog the override gate cannot fire, because no `dangerousGrantPermissions` bit (62, 25, 4) is in the catalog; the request branch goes live again when the any-rank voice moderation issue (internal development reference omitted) adds its bits 33-35. | Adjudication A2, as amended by §7.3 step 2. |
| D-P14 | No backfill of bit 30 into existing roles. Only the Admin and Owner presets get it. | A server-scope Manage Channels holder already manages overrides on the server-manager path. |
| D-P15 | Visibility semantics do not change. A channel is visible by its type's View bit (`internal/rbac/channel_viewers.go:123`). | The dual check at `internal/channels/handlers.go:652` exists because creating a voice channel also creates a linked text channel (`:1021-1044`). The catalog is one combined set (issue § Channel catalog). |
| D-P16 | The no-self-gain check compares **raw** (unmasked) permissions. The "actor holds every changed bit" check uses **masked** permissions. | With masked results, an unenrolled actor could gain a dangerous raw bit (for example bit 14, by removing a deny) that only shows after they enrol. Masked holdings are the fail-closed side of the subset rule. This follows I5 in `backend.md` § MFA-enforcement permission mask: decisions read raw values. |
| D-P17 | #452 claims bit 30. #120 (lobby bits) takes bits from 31 up. | The pin test fails for whichever change lands second without a decision. The coordinator posts this on #120. |
| D-P18 | The migration number is the next free number at or above `000208`, taken at implementation time against `origin/main` and open PRs. Never fill the gaps 192, 202 or 205. | The latest migration on main is `000207`. |
| D-P19 | #86 does not conflict in meaning. Both changes use the 000144 canonical lock order. The second to land renumbers. | `migrations/000144_member_roles_server_composite_fk.up.sql:39`. |
| D-P20 | **Superseded by D-P25: the server refuses every type change, so nothing is translated.** Kept for the record. **An in-place type change across the voice boundary translates the view bit on a channel's own rows (architect ruling, 2026-11-29, final review C1).** For each row except `move_granted`: the new type's view bit in `allow` is replaced by the old type's; the new type's view bit in `deny` is OR'd with the old type's; then both columns are masked to the new type's set, which also clears bit 62 on every row together. | Per-type storage keeps only the current type's view bit (D-M11, D-M12), so a private channel's deny 9 became deny 0 on text. 9 and 10 are the only bits with a twin across the boundary. Resolution is bitwise (`channel_viewers.go:117-123`), so the translation keeps each member's override-derived view. Replacing the allow means a member hidden before cannot be visible after. Deny-only was rejected: it hides the channel from its own audience and revokes their keys on every change (I3). |
| D-P21 | **Bits that were inert on the channel's type are not recovered.** With D-P25 no type change can make them live again, so this now matters only for the 000209 down and for an older binary in a blue-green overlap. | They had no effect when they were stripped (000209 or a masked copy). Goal 1 forbids storing them. The only other source is the 000209 receipts, an evidence table that PR 3 drops. The consequences are listed in I9. |
| D-P22 | **The join paths add no bit-62 strip.** | See §7.1 Cleanup runner, "Join paths". |
| D-P23 | **The runner stops on shutdown; the closer waits for it at most `AdministratorOverrideCleanupStopWait`.** | Final review I1. See §7.1 Shutdown. |
| D-P24 | **Superseded by D-P25: there is no in-place type change to merge.** Kept for the record: an in-place type change on a synced channel merged per target; only a sync move re-copies (architect ruling 2026-11-29, Phase 4 red-team E1, superseding the 2026-11-28 recopy ruling). A sync move to another group still deletes and re-copies. | The override PUT leaves sync on, so a synced channel can hold local rows. Delete-and-copy erased them, which main never did. A whole-channel exact-copy test translates every row once one local row exists, which loses a category's deny of only the new type's view bit (C1 reopened). A 409 moves the loss to the operator. The merge kept every local row, made unedited copies follow the category, and only added denies to edited copies. |
| D-P25 | **The server refuses every channel type change (Mark, 2026-11-29, Phase 8).** `UpdateChannel` answers 400 `{"error":"Channel type cannot be changed"}` whenever `type` differs from the stored type, text↔bulletin included, and checks it again against the locked row inside the write transaction, so a concurrent request cannot race past the first check. There is no translation, no merge and no type-change strip. `rbac.RewriteChannelOverridesToTypeTx` and its helpers are removed, and so are the rewrite branch of the synced-move path and the `type_change` strip cause. A move to another group keeps the synced-move path. | Mark's reason: allowing type changes overcomplicates the edge cases (D-P20, D-P21, D-P24 and the Phase 4 C1/E1 findings), and a user can delete the channel and create it again. No client sends a type change: Desktop always sends the stored type (`EditChannelModal.tsx`), and neither Mobile nor the admin client sends one. The break is a 400 on a request no shipped client makes. |
| D-P26 | **Administrator holds every other bit (Mark, 2026-12-02).** The role handlers' subset check (`subsetEscalationVerdict`, shared with the override upserts) exempts an actor whose MFA-masked permissions carry bit 62, and `CreateRole`'s Manage Roles check uses `Permission.Has`. A masked Administrator and an override-supplied bit 62 do not count. | Bit 62 bypasses permission gates by design; the mask keeps an unenrolled Administrator of an enforcing server bitwise. |
| D-P27 | **`MaskFor` reads enrollment whether or not the server enforces (Mark, 2026-12-02).** It supersedes I2 / C-1, which kept a non-enforcing server's resolve one statement shorter. A non-enforcing server gets the zero mask whatever the read returned. | The #1240 equal-work rule: a resolve's statements must not disclose the server's setting. |
| D-P28 | **`ListServers` reads the caller's enrollment on every request (Mark, 2026-12-02)** and applies the mask only to enforcing rows; with no enforcing row a read error is ignored. | Same rule as D-P27: the read must not depend on whether one of the caller's servers enforces. |
| D-P29 | **D-M7 stays as designed (Mark, 2026-12-02, "Keep D-M7").** A bit-30 delegate's deny on `@all` or on a role below them also binds members who rank above the delegate on that channel. | Bounded by R2/R3 (bits 3, 30 and 62 are out of reach), R4 (only bits the delegate holds) and A6 (a server manager can undo it); it only removes access. A deny on a view bit also revokes those members' channel keys, and undoing the deny restores access but not the revoked keys. See §9. |

## 4. Disagreement adjudication

| # | Topic | Architect (philosophy) | System-engineer | Winner and reason |
|---|---|---|---|---|
| A1 | Pre-existing bit 30 in stored values | Not addressed. | Today a stored row can hold bit 30: the upsert binds only `gte=0`, Administrators skip the allow subset check, deny is never subset-checked, and the owner's `UpdateRole` writes unmasked bits (`backend.md` § bitfields pinned non-negative). Once PR 2 gives bit 30 meaning, that garbage becomes a real Manage Permissions grant. | **System-engineer.** The strip clears bit 30 from both override tables (mask `C₀`) and from `roles.permissions`, and records receipts. The CHECK still admits bit 30, so PR 2 needs no migration. Bits 31-61 in `roles.permissions` are out of scope. #120 must make the same decision for its own bits. |
| A2 | When the conferral arm becomes dead | "Unreachable after VALIDATE; remove it in PR 3." | It is dead as soon as the 400 ships: all three `dangerousGrantPermissions` bits (62, 25, 4) are non-catalog. RS4's `roleOverrideAllowsQuery` is different and must stay. | **System-engineer on the analysis. Removal stays in PR 3.** `overrideAllowFires` keys on the request allow (`internal/rbac/override_gates.go:195`), which the 400 already limits to the catalog. `categoryCopyFires` (`:214`) reads category rows, which the PR 1 VALID CHECK limits to the catalog. RS4 (`internal/rbac/role_gates.go:214-265`) compares against `Apply(OwnerPermissions)`, which excludes every dangerous bit, so it still refuses bits 3, 14 and 30 carried on overrides. PR 3 must not touch RS4. |
| A3 | Cleanup path shape | "Per-channel transactions through the override write path." | The delete-path shape: no supersession branch, no actor gates, no MFA gate. It also inherits the rotator's fail-closed channel deletion. | **System-engineer on the shape.** The upsert completion branches on temporary-grant supersession and needs a request. The delete path's completion (`CompleteChannelAuthorityMutationWithRotations`, `internal/rbac/authority_tx.go:906`) is the exact match. **On channel deletion, the architect decides: accept it, and audit it (D-P10).** `recordInitialKeyRevocationTx` deletes a channel only when its initial key distribution is incomplete and no distributor remains (`internal/keyrotation/rotator.go:192-211`). Such a channel has no complete key set, and every human-initiated revocation in that state deletes it today. Skipping it would keep a hidden superuser grant and block validation forever. This is not a maintainer question. |
| A4 | Conditional VALIDATE for operators who skip versions | "A later conditional VALIDATE; no dirty boot." | When PR 1 and PR 3 migrations run in one boot, the cleanup has not run yet, so VALIDATE is always skipped and never retried. Treat NOT VALID as an accepted end state, with a runbook step. | **System-engineer.** A NOT VALID CHECK still refuses every new or updated row version, so new writes are equally safe. The difference is only `pg_constraint.convalidated`. Installs with no bit-62 rows validate at once. Others follow the runbook (section 8). No later migration may assume `convalidated = true`. Application code runs no DDL. |
| A5 | Disconnect pool pre-check | Not specified. M1 was pending. | The target's channel is unknown before the transaction, so the check cannot derive from the destination predicate. A new SQL over-approximation, "may hold Move somewhere", decides with no voice-state read. | **System-engineer.** It refuses only and reads no voice state, so authorize-before-reveal holds. It must follow the #2869 rule: every role join is server-qualified (`backend.md` § member_roles readers are server-qualified). |
| A6 | A channel deny of bit 3 does not block a server manager's override writes | Not raised. | Record this asymmetry. Do not fix it. | **System-engineer.** It is also the recovery path for the issue's accepted lockout. A delegated manager can never deny bit 3 (rule R2), so only a server manager can place a bit-3 deny on a channel, and any server-scope manager can remove it through the unchanged server-manager override path. Document it in `backend.md`. |
| A7 | Keep the role-position rule under M2 (system-engineer question) | — | Kept it, on the reading that M2 replaced only the "target or own role" proxy. | **Keep.** The maintainer's M2 text names it: "role targets must sit below the actor's highest role". `@all` has the lowest position, so it passes. |
| A8 | Unknowns the system-engineer left open | — | Listed eleven. | **Five are resolved by reading the code:** the category upsert sets both allow and deny (`internal/rbac/handlers.go:2812`); `tempGrantAllow = ViewVoice|JoinVoice|Speak` (`internal/voice/temp_grants.go:24`); RS4 compares against `Apply(OwnerPermissions)` (`internal/rbac/role_gates.go:261`); `decideServerMoveTx` runs the destination check (`internal/voice/handlers.go:1717`) before `findVoiceChannelsTx` (`:1722`); `audit_log.actor_id` is nullable (`migrations/000035_rbac_system.up.sql:99`). The rest are in section 12. |

## 5. Invariants

| ID | Invariant | Where it binds |
|---|---|---|
| I1 | **Escalation boundary.** A delegated actor (bit 30 at channel scope, no server-scope bit 3) passes rules R1-R7 (section 7.2) on every upsert and delete. The server-manager path is unchanged. | PR 2 |
| I2 | **Authorize before reveal.** Every delegated refusal (bit 3, bit 30, Move, Disconnect, Revoke Temporary Access) is decided on the pool before `chargeRoleGate`, `PrepareCapture`, `BeginTx`, any advisory or row lock, and any voice-state read. The 403 body is byte-identical to today's. Pool checks only refuse; a pool error falls through. The authoritative check runs inside the transaction after the visibility lock, cache-bypassing. A read that fails while composing a refusal answers 500 and never admits (amended 2026-11-29: matches `respondDelegatedPreCheck` and `refuseManageChannelsOnPool`). | PR 2 |
| I3 | **Atomic VIEW removal.** Every write that can remove VIEW runs through `withAuthorityCapture` (`internal/rbac/authority_tx.go:156`) unchanged. It records `key_revocations` and purges wrapped and pending keys in the same transaction. | PR 1, PR 2 |
| I4 | **MFA mask.** `ConcretePermissions` and `DangerousPermissions` stay `const`. The mask applies once at each resolver exit. Bypass decisions read raw values. RS5 (`mfa_enrollment_required`) is returned at channel scope through `EnrollmentDenial(…, channelID, …)`. `EnrollmentDenial` returns nil for any bit outside `DangerousPermissions` (`internal/rbac/enrollment_denial.go:50`), so bits 3 and 30 must be dangerous. | PR 1, PR 2 |
| I5 | **Wire form.** Every bitfield, including `invalid_bits` and `overridable_permissions`, crosses JSON as a decimal string (`backend.md` § #3406). | PR 1, PR 2 |
| I6 | **Client compatibility.** Response fields are only added. The 400 is the one recorded exception (D-P6). An older Desktop keeps unknown bits when it re-saves (system-engineer §15: `PermissionGrid.tsx:49-51,60-70`, `OverridePanel.tsx:243-244,299-300`). | PR 1, PR 2 |
| I7 | **No widening during the transition.** No migration step and no cleanup step may widen any member's effective permissions. There is no exception. | PR 1 |
| I8 | **One semantics after cleanup.** The Go and SQL engines disagree only on override bit 62 (Go: `internal/rbac/resolver.go:609-654`; SQL: `internal/rbac/channel_viewers.go:113-125`, `internal/rbac/resolver.go:1004-1024`). After the cleanup no override holds bit 62, and the CHECK keeps it that way. Neither engine changes. A property test pins that they agree on catalog-only rows. | PR 1 |
| I9 | **Per-type catalog (D-M11).** A channel override holds only bits from its channel's type set: `C_text` for text and bulletin, `C_voice` for voice (D-M12). A category override holds bits from `C`. The application enforces this at two points, the 400 and the category-sync copy, and keeps it true by refusing every type change (D-P25). The database CHECK enforces only the union `C`, because a CHECK cannot read `channels.type`. A voice-only bit on a text or bulletin row confers nothing: visibility there reads only bit 10 (`internal/rbac/channel_viewers.go:123`), and no other voice-only bit is checked against a non-voice channel (U12). Bit 10 on a voice row confers nothing either. So masking a row to its current type never removes VIEW and never widens access. **A channel's type never changes (D-P25),** so a row's type set is fixed for the channel's life and no translation or merge exists; the earlier D-P20/D-P24 type-change rules are superseded. A sync move to another category still deletes and re-copies, as on main. An older binary in a blue-green overlap can still change a type without translating; §8 covers that. | PR 1, PR 2 |

## 6. Catalog

`C = ChannelOverridablePermissions` (new `const` in `internal/rbac/types.go`).

| Set | Bits | Hex | Decimal |
|---|---|---|---|
| `C_text = TextChannelOverridablePermissions`, the text and bulletin set (explicit const) | 3, 10-15, 22, 24, 26, 27, 30 | `0x4D40FC08` | `1296104456` |
| `C_voice = VoiceChannelOverridablePermissions`, the voice set (explicit const) | `C_text` minus 10, plus 9, 16-21, 28 (D-M12) | `0x5D7FFA08` | `1568668168` |
| `C = ChannelOverridablePermissions = C_text \| C_voice`, the union: the category set and the CHECK set. It is `C_voice` plus bit 10. | 3, 9-22, 24, 26-28, 30 | `0x5D7FFE08` | `1568669192` |
| Voice-only bits `V = C_voice &^ C_text` (derived, not a separate const) | 9 View Voice, 16 Join, 17 Speak, 18 Mute, 19 Deafen, 20 Move, 21 Screen Share, 28 Video | `0x103F0200` | `272564736` |
| `C_text₀ = C_text &^ bit30`, accepted on text and bulletin by the PR 1 validator | as `C_text`, without 30 | `0x0D40FC08` | `222362632` |
| Text allow keep-mask for the strip (`C_text₀ &^ bit3`) | as `C_text₀`, without 3 | `0x0D40FC00` | `222362624` |
| Text deny keep-mask for the strip (`C_text₀`) | as `C_text₀` | `0x0D40FC08` | `222362632` |
| `C₀ = C &^ bit30`, accepted by the PR 1 validator | as `C`, without 30 | `0x1D7FFE08` | `494927368` |
| `C₀ &^ bit3`, the allow keep-mask for the strip | as `C₀`, without 3 | `0x1D7FFE00` | `494927360` |
| `ServerOnlyPermissions = ConcretePermissions &^ C` | 0, 1, 2, 4-8, 23, 25, 29 | `0x228001F7` | `578814455` |
| `ConcretePermissions` (new) | 0-30 | `0x7FFFFFFF` | `2147483647` |
| `DangerousPermissions` (new) | 0, 1, 3, 4, 7, 8, 14, 25, 30 | `0x4200419B` | `1107313051` |
| `PermAdministrator` | 62 | `0x4000000000000000` | `4611686018427387904` |

- New constant `PermManageChannelPermissions Permission = 1 << 30`, named `"manage_channel_permissions"`. It joins `PermissionNames`, `ConcretePermissions`, `DangerousPermissions`, `AdminPermissions` and `OwnerPermissions` (`internal/rbac/types.go:88-93`).
- Update the `MFAMask.Apply` comment from "Undefined bits 30–61" to "Undefined bits 31–61".
- Pin rules:
  - `C | ServerOnlyPermissions == ConcretePermissions`.
  - `C & ServerOnlyPermissions == 0`.
  - Every key of `PermissionNames` except bit 62 falls in exactly one of the two sets.
  - Bit 62 is in neither set.
  - Each set equals the literal above.
  - `V ⊆ C`, and `C_text | V == C`.
- **Per-type sets (D-M11).**
  - New explicit consts `TextChannelOverridablePermissions` (`C_text`) and `VoiceChannelOverridablePermissions` (`C_voice`). `ChannelOverridablePermissions = C_text | C_voice`.
  - The voice-only set is derived (`C_voice &^ C_text`) and never kept as its own literal. A future voice-only bit therefore touches only `C_voice` and `C`, and a future text-and-voice bit touches `C_text`, `C_voice` and `C`. The pin test holds one literal for each of the three sets.
  - New func `OverridablePermissionsForChannelType(channelType string) Permission`. It returns `C_voice` for `"voice"` and `C_text` for every other value.
  - Mapping an unknown type to `C_text` is the fail-closed choice: it is the smaller set, and both engines already treat any non-`voice` type as text for visibility (`internal/rbac/channel_viewers.go:123`, `internal/rbac/resolver.go:1022`). See U14.
  - In PR 1 the validator uses each set without bit 30. Bit 3 stays in it, in allow and deny. A channel bit-3 allow is not inert today: the expiration route already checks Manage Channels per channel (§1, `internal/channels/expiration.go:198`), so a bit-3 allow written on PR 1 grants that route at once, and from PR 2 it is a full channel-scope Manage Channel grant, which is intended (D-M1). D-M4's strip covers only allows written before 000209 (Phase 4 M7), and it removes live grants: a member whose only per-channel expiration right was a bit-3 allow loses it at 000209. The receipts keep the prior value, the down restores it, and an admin can grant it again on the new binary.
  - The voice-only set comes from `internal/rbac/types.go`: View Voice (9) gates visibility only for voice channels. Join (16), Speak (17), Mute (18), Deafen (19), Move (20), Screen Share (21) and Video (28) act only on voice sessions.
  - View Text (10) is a text bit. It is **accepted** on voice channels, because they carry chat. It is never **required**: an override never has to carry any bit. The dual View check at `internal/channels/handlers.go:652` is about the creating actor's own permissions, not about override contents.
  - The voice channel's linked chat is a separate `'text'` row (`internal/channels/handlers.go:1032`), so it takes `C_text`. (Superseded by #467: a linked chat takes no overrides of its own; see `2026-11-29-467-linked-chat-voice-authority-design.md`.)

## 7. Design per PR slice

### 7.1 PR 1: catalog closure and cleanup

#### Data model and migration

The migration is `migrations/0002NN_channel_override_catalog.{up,down}.sql`. `NN` follows D-P18. It is one file and therefore one transaction.

Up:

1. `SET LOCAL lock_timeout = '3s';` This follows the `000199` precedent (`migrations/000199_add_positive_admin_session_generation_check.up.sql:3`).
2. `LOCK TABLE roles, channel_permission_overrides, category_permission_overrides IN ACCESS EXCLUSIVE MODE;` This keeps the 000144 relative order (`migrations/000144_member_roles_server_composite_fk.up.sql:39`). One statement takes all three locks.
3. Create the receipt table:
   ```sql
   CREATE TABLE permission_override_strip_receipts (
     override_table TEXT NOT NULL CHECK (override_table IN ('channel','category','role')),
     row_id         UUID NOT NULL,
     prior_allow    BIGINT NOT NULL,   -- roles.permissions for 'role'
     prior_deny     BIGINT,            -- NULL for 'role'
     stripped_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
     PRIMARY KEY (override_table, row_id)
   );
   ```
   It has no FK, which is the evidence-table pattern. Fill it with every row whose value the strip below will change, before the strip runs.
4. Strip. The masks are bigint literals pinned by a Go test.
   - Channel rows, per type (D-M11, option (a); no trigger). The keep-masks are voice `494926336`/`494926344` (D-M12) and text-or-bulletin `222362624`/`222362632`. Bit 62 is kept on both (D-P1).
     ```sql
     -- receipts first, same predicate
     INSERT INTO permission_override_strip_receipts (override_table, row_id, prior_allow, prior_deny)
     SELECT 'channel', o.id, o.allow, o.deny
       FROM channel_permission_overrides o JOIN channels c ON c.id = o.channel_id
      WHERE o.allow <> (o.allow & ((CASE WHEN c.type = 'voice' THEN 494926336 ELSE 222362624 END)::bigint | 4611686018427387904::bigint))
         OR o.deny  <> (o.deny  & ((CASE WHEN c.type = 'voice' THEN 494926344 ELSE 222362632 END)::bigint | 4611686018427387904::bigint));
     UPDATE channel_permission_overrides o
        SET allow = o.allow & ((CASE WHEN c.type = 'voice' THEN 494926336 ELSE 222362624 END)::bigint | 4611686018427387904::bigint),
            deny  = o.deny  & ((CASE WHEN c.type = 'voice' THEN 494926344 ELSE 222362632 END)::bigint | 4611686018427387904::bigint)
       FROM channels c
      WHERE c.id = o.channel_id AND (<same predicate>);
     ```
     - Touch only rows that change. The `channel` receipt rows record the prior values exactly as before.
     - `channels` is read without a table lock. 000209 must not add `channels` to its `LOCK TABLE`: an app transaction can hold a `channels` row lock while it waits on the override tables, which would deadlock until the 3 s timeout.
     - A concurrent voice-to-text change committed by an old binary can leave voice-only bits on a now-text row. Those bits are inert (I9), and the cleanup or the next write masks them.
     - 000209 (renumbered from 000208, which main took for `000208_bound_message_id_reservation_growth`) is still unmerged on `feature/channel-scoped-overrides-catalog`, so it is amended in place. Once it merges it is immutable.
   - Category rows: `allow = allow & 494927360`, `deny = deny & 494927368`.
   - Roles: `permissions = permissions & ~1073741824` (clears bit 30, A1).
   - `RAISE NOTICE` the count of changed rows for each table.
5. Constraints:
   ```sql
   ALTER TABLE channel_permission_overrides
     ADD CONSTRAINT channel_permission_overrides_allow_catalog
       CHECK ((allow & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0),
     ADD CONSTRAINT channel_permission_overrides_deny_catalog
       CHECK ((deny  & ~(1568669192::bigint | 4611686018427387904::bigint)) = 0);
   ALTER TABLE channel_permission_overrides
     ADD CONSTRAINT channel_permission_overrides_allow_no_admin
       CHECK ((allow & 4611686018427387904::bigint) = 0) NOT VALID,
     ADD CONSTRAINT channel_permission_overrides_deny_no_admin
       CHECK ((deny  & 4611686018427387904::bigint) = 0) NOT VALID;
   ALTER TABLE category_permission_overrides
     ADD CONSTRAINT category_permission_overrides_allow_catalog
       CHECK ((allow & ~1568669192::bigint) = 0),
     ADD CONSTRAINT category_permission_overrides_deny_catalog
       CHECK ((deny  & ~1568669192::bigint) = 0);
   ```
   The 000144 `>= 0` constraints stay.

Down:

1. Take the same `lock_timeout` and the same lock, in the same order.
2. Drop the six constraints.
3. Restore the stripped bits from the receipts by `id`: `x = x | (prior & ~(keep_mask | bit30 | bit62))`.
   - For channel rows the masks do not depend on the channel type (M1 review, 2026-11-28): allows restore with the union of the type allow keep-masks (`494927360`) and denies with the intersection of the type deny keep-masks (`222361608`, D-M12). An allow the up kept is therefore never re-added, even on a channel whose type changed since the up, and a deny is restored whenever any type's strip could have removed it. Restoring a deny only narrows.
   - Category rows use the same rule as their strip, and bit 62 is never restored on a category row: a category bit-62 allow copied by the next sync onto a channel the cleanup already cleared would bring back the superuser case I7 prevents.
   - Rows deleted since the up migration are skipped.
   - **Bit 30 is never restored, on any table** (commit `d4c8d988`). The `role` receipts are not read and go with the table. Restoring bit 30 would recreate the garbage that A1 strips, and a binary that reads bit 30 as Manage Permissions would turn it into a real grant.
4. Drop the receipt table.

The file must state what it cannot restore:
- bit 30 anywhere;
- the bit-62 bits that the Go cleanup removed (only audit rows keep them);
- after PR 3 drops the receipts, any stripped bit at all.

NOT VALID hazard, for the migration register: PostgreSQL checks a NOT VALID CHECK on every new row version, including an UPDATE of another column. Today every writer overwrites allow and deny or deletes the row:
- `internal/rbac/handlers.go:2429-2430`, `:2812`.
- `internal/voice/temp_grants.go:181-188`.
- The sync copies at `internal/rbac/handlers.go:3541-3561` and `:3719-3744`.

A future writer that only touches metadata on a surviving bit-62 row would fail.

#### Validator and 400

- A new `internal/rbac/override_catalog.go` holds `invalidOverrideBits(allow, deny int64, accepted Permission) int64`. It returns `(allow|deny) &^ accepted`.
- `accepted` is `C₀` in PR 1 and `C` in PR 2.
- Call it right after `ShouldBindJSON` in `loadAuthorizedChannelOverride` (`internal/rbac/handlers.go`, before `loadChannelOverrideServer`) and in the category upsert loader. This is before any database read.
- Body:
  ```json
  {"error":"Override contains permissions that cannot be set on a channel","invalid_override_bits":true,"invalid_bits":"<decimal>"}
  ```
- Bits 31-61 and bit 62 are invalid. The existing `gte=0` binding and the sign probe stay (`backend.md` § #3406).
- **Per-type check (D-M11), channel route only.** This is a second stage, with the same 400 body. `invalid_bits` = `(allow|deny) &^ OverridablePermissionsForChannelType(type)`, without bit 30 in PR 1. There is no new flag: the client's remedy is the same, and Desktop renders each type from the GET.
  - Stage A, the union check above, still runs before any database read. Its AC (zero statements) is unchanged.
  - Stage B, pool (non-authoritative):
    - `loadChannelOverrideServer` (`internal/rbac/handlers.go:841`) also reads `type`.
    - The check runs **after** the pool authorization (`authorizeOverrideUpsert`), so a member without access cannot probe a channel's type by comparing a 400 with a 403.
  - Stage B, in the transaction (authoritative):
    - `lockChannelOverrideAuthority` (`:2612-2615`, `SELECT … FOR UPDATE`, called from `upsertChannelOverrideTx` at `:2572`) also returns `type`.
    - The check runs after the route's authorization verdicts and before any write.
    - It raises the typed `errOverrideBitsInvalidForChannelType{invalid}`, which `respondChannelOverrideWriteError` maps to the 400.
    - A channel's type never changes (D-P25), so the type the check reads is stable; the in-transaction check stays as defence against an older binary in a blue-green overlap.
  - The category route accepts the union `C`: Stage A only.

#### Category-sync copy mask (D-M11)
- Both copy statements mask each category row to the child's type set: `replaceChannelOverridesForSyncTx` (`internal/rbac/handlers.go:3548-3557`) and `replaceCategoryOverridesForChannelsTx` (`:3729-3740`, exported at `:3748`).
- Shape: `JOIN channels ch ON ch.id = <child>`, then `category.allow & CASE WHEN ch.type = 'voice' THEN $C ELSE $C_text END` (the same for deny). The parameters come from the Go consts.
- These two statements are the only category-to-channel writers. Their callers do not change: the category upsert (`:2918`), enabling sync, the synced move (`internal/channels/handlers.go:1599`) and the reorder (`internal/channels/groups.go:1211`).
- A row that masks to zero is kept. It is inert and keeps the target visible in the editor.
- `categoryCopyFiresQuery` needs no mask: its bits (62, 25, 4) are non-catalog today. PR 3 removes it (§7.3 step 2).

#### Type change (D-M11, refused by D-P25)
- **The server refuses every type change (Mark, 2026-11-29).** `UpdateChannel` answers 400 `{"error":"Channel type cannot be changed"}` whenever `req.Type` differs from the stored type, text↔bulletin included, and re-checks it inside the write transaction against the locked row, so a concurrent request cannot race past the 400. `rbac.RewriteChannelOverridesToTypeTx`, `typeChangeRewrites`, `mergeOverrideToType`, `translateOverrideToType`, `typeChangeViewBits`, `oldTypeFor`, `typeChangeOverrideRowsQuery`, the synced-move path's rewrite and `typeChanged` branches, and the `type_change` strip cause are removed. A move to another group keeps the synced-move path (delete and re-copy). The PATCH contract gains the 400.
- The rest of this subsection is the superseded design, kept for the record. Nothing below is built.
- `channels.type` could change before D-P25:
  - text↔bulletin goes through `executeOrdinaryChannelUpdate`. It needs no strip, because both types use `C_text`.
  - voice↔non-voice goes through `moveSyncedChannel`, the authority-capture path (`internal/channels/handlers.go:1408-1424`).
- In either direction across the voice boundary, inside that transaction and after the type `UPDATE`, a channel that is not re-copied calls `rbac.RewriteChannelOverridesToTypeTx(ctx, tx, channelID, newType, syncedCategoryID) (AdministratorOverrideStrips, error)`. It locks every row except protected move-grant rows, applies the D-P20 rule in Go, and writes the changed rows through the cleanup's unnest UPDATE:
  ```go
  // vOld/vNew: 9/10 for voice→non-voice, 10/9 for non-voice→voice.
  keep := OverridablePermissionsForChannelType(newType) &^ PermAdministrator
  allow &^= vNew                     // an inert allow of the new view bit is not activated
  if allow&vOld != 0 { allow |= vNew }
  if deny&vOld != 0 { deny |= vNew } // an existing deny of vNew stays (narrows only)
  allow, deny = allow&keep, deny&keep // also clears bit 62 on every row together
  ```
  The equivalent SQL arithmetic is `allow = ((allow & ~vNew) | CASE WHEN allow & vOld <> 0 THEN vNew ELSE 0 END) & keep` and `deny = (deny | CASE WHEN deny & vOld <> 0 THEN vNew ELSE 0 END) & keep`.
- Bit 62: `keep` excludes it, so every bit-62 row loses it in both columns in the same rewrite as every other row (D-P1, I7). The type change is the fourth inline-strip channel writer, and it audits each bit-62 row with the acting user after commit (`LogAdministratorOverrideStrips` with cause `type_change`, called from `runSyncedChannelMoveAttempt` after `CompleteChannelAuthorityMutationWithRotations`; the strips reset on each attempt, and an ambiguous commit writes no audit row and logs `administrator_override_strip_unconfirmed`). Do not split this into `stripChannelAdministratorBitsTx` plus a second statement: that helper masks to `channels.type` as it reads it, so after the type `UPDATE` it erases the old view bit before any translation.
- `move_granted` rows are skipped. The skip is unreachable here, because `prepareSyncedChannelMoveTx` refuses while one exists. It stays as defence.
- A synced channel in a category is not re-copied on an in-place type change (D-P24). `RewriteChannelOverridesToTypeTx` matches each row with the category row for its target, using the copy statements' foreign-role filter, and applies `mergeOverrideToType`. An unedited copy becomes the category row masked to the new type. An edited copy keeps its D-P20 translation and ORs in the category's deny of `C_new &^ C_old`. A local row keeps its translation. Every row loses bit 62 in the same unnest UPDATE (I7). Only a sync move deletes and re-copies: `recopy = syncMove`.
- The rewrite runs on every in-place type change across the voice boundary: `rewrite = typeChanged && !syncMove`. `syncedCategoryID` is `group_id` when `sync_permissions` is true and `group_id` is set. Otherwise it is nil, which gives the pure D-P20 translation. That covers an unsynced channel, one whose sync was disabled, and a synced one whose category was deleted.
- Did the type change remove VIEW? It could. A member lost VIEW when their base role lacked the new view bit (as on main), or when the only override showing them the channel was an inert allow of the new view bit. With D-P25 no type change runs, so neither loss can happen on the new binary.

#### System-actor revocation

- Add an internal `revokeDeniedChannelKeyCandidatesTx(…, actor revocationActor)`, where `revocationActor` is `{id string; system bool}`.
- Add an exported `FencePostStateLossAsSystemTx` beside `FencePostStateLossTx` (`internal/rbac/authority_tx.go:682`).
- Canonicalize the actor only when it is not the system. `canonicalPermissionIDs` does not change.
- The system actor writes `revoked_by` NULL (D-P11).

#### Cleanup runner

- **Inline strip in admin writers (architect ruling, 2026-11-28).** Before the runner reaches a channel, a role override's bit-62 allow can survive next to a user override's bit-62 deny (I7). An admin write that rewrites or deletes the user row would drop the deny, because the request cannot carry bit 62. That unmasks a grant the actor could not make directly. Three writers can do this: the channel upsert, the channel override delete, and the category-delete cascade. (The type change was a fourth until D-P25 refused it.)
  - Fix: add the helper `stripChannelAdministratorBitsTx(ctx, tx, channelIDs)` in `admin_override_cleanup.go`. It locks the channel's rows, clears bit 62 from allow and deny, skips `move_granted` rows, and returns the prior values for the audit row. Each of those three write closures calls it first, inside its own fenced transaction, so the revocation is recorded in the same transaction (I3). The runner reuses the same helper.
  - Role writers (architect ruling, 2026-11-28, B4a review). A role's bit-62 deny can mask another role's bit-62 allow, and a role's bit-62 allow confers 62 on assignment. So `DeleteRole`, `UnassignRole` and `AssignRole` call `stripRoleAdministratorChannelsTx(ctx, tx, roleID, lockedChannelIDs)` inside their existing `withServerChannelKeyAuthorityMutation` write. The call comes after every authorization and MFA verdict and immediately before the role DML, so an actor who is refused never causes a write. The helper strips allow and deny together, through the shared helper, on only the channels where that role has a bit-62 row. These writes are already fenced and already lock every server channel, so the strip adds no locks. The stripped channels are rechecked for every user, and the audit rows carry the acting user and the cause `role_delete`, `role_unassign` or `role_assign` (Phase 4 M5a). **Key fence (Phase 8, superseding "the capture stays bounded to the target user"):** when the strip returns any channel, the same transaction captures key candidates for every user on the stripped channels and runs `revokeDeniedChannelKeyCandidatesTx` over them, the AssignRole no-op path (`errChannelAuthorityMutationNoop`) included, and returns the resulting rotations so the completion runs. The other channels keep the target-only capture. Refusing these writes was rejected, because role removal is usually a security action.
  - Audit attribution. Every interactive writer's strip or delete audits with the acting user as `actor_id` and a `cause` naming the writer. The cleanup runner audits `actor_id` NULL with cause `cleanup_runner` (D-P11). The `cause` vocabulary is closed: `override_upsert`, `override_delete`, `category_override_delete`, `permission_sync_enable`, `category_override_upsert`, `synced_channel_move`, `channel_reorder`, `channel_group_delete`, `role_delete`, `role_unassign`, `role_assign`, `cleanup_runner`. An ambiguous commit that did commit writes no cleanup audit row, as for every interactive writer; an interactive writer logs `administrator_override_strip_unconfirmed` with the server, channel and override ids; the runner logs `admin_override_cleanup_commit_ambiguous`.
  - Safe without it: the category upsert and sync-enable delete all of a child's rows together (their bit-62 rows are audited through the M4 collector), and the supersession branch replaces a move-grant row whose deny is 0.
  - Delete-all writers audit what they delete (Phase 4 M4). Every write that removes bit 62 from an override row of a channel that still exists after the write writes one `channel_override_administrator_revoked` row per override after a confirmed commit. The sync enable, the category upsert, the synced move, the synced reorder and the group delete call `CollectAdministratorOverrideRowsForDeleteTx` in the same transaction, after their protected-row 409 check and immediately before the DELETE. It locks the bit-62 rows (`move_granted` excluded) and writes nothing; their audit rows carry `override_deleted: true`. Channel and server deletion are outside this rule: the channel is gone, and its deletion is audited.

- **File:** `internal/rbac/admin_override_cleanup.go`, `StartAdministratorOverrideCleanup(ctx, h *Handler, interval time.Duration)`.
- **Start:** after the RBAC handler is fully wired, that is, after `requirePresenceRecheckWired`.
- **Shutdown (D-P23):** cancel and await it before the presence executor's `Close` and before `hub.Shutdown`. Its post-commit effects deliver through both (`backend.md` § #2446 shutdown ordering). Discovery, the capture and the transaction run on the runner's context, capped at `administratorOverrideCleanupTransactionBudget`. A channel that has not committed rolls back, writes nothing and is retried by the next boot. A cancellation that lands before the transaction reaches `Commit` logs no `failure_class`, and a cancelled pass is never a zero-row pass. A cancellation that lands at `Commit`, including after the write callback returns, takes the ambiguous-commit path and logs `admin_override_cleanup_commit_ambiguous`, even when the driver has rolled back. That path is fail-closed, and the next boot retries the channel. After any commit, the completion and the audit run detached from cancellation, each under its own bound. The closer waits at most `AdministratorOverrideCleanupStopWait` (5 s, pinned at no more than half of `shutdownDrainBudget - shutdownHTTPBudget`), then logs `admin_override_cleanup_stop_overran` and closes the presence workers. A late tail is fail-closed: the closed executor abandons its plan. Its audit row can be lost; the revocation rows stay. The wait is `rbac.AwaitAdministratorOverrideCleanupStop`, called in the router's presence closer (`internal/api/router.go`).
- **Join paths (D-P22):** invite join (`internal/invites/handlers.go`, `addMemberToServer`) and `AddMember` (`internal/members/handlers.go`) assign the default roles with no bit-62 strip. The only default role is `@all`: `is_default` is written only at server creation (`internal/servers/handlers.go`), and no route sets it. So a joiner gets the role every member holds, and gains only what an existing member without a user override of its own holds. No actor chooses the role, and that choice was the reason AssignRole needed a strip. A strip here would need the server visibility advisory lock as the transaction's first statement, plus every channel row lock, inside the graph-presence gated transaction (`presencehook`), which is a new lock edge against the #2446/#2447 family. The exposure equals main's and ends when the runner cleans that channel. A synchronous first pass before serving was rejected: it would sit in the boot path, and it needs `hub.Run`. `TestDefaultRoleWriterCensus` pins the premise.
- **Single flight:** a session-level `pg_try_advisory_lock` on a dedicated `db.Conn`. The key domain string is `"rbac_admin_override_cleanup\x00"`, disjoint from `ServerVisibilityCaptureAdvisoryKey`. Correctness does not depend on this lock, because each transaction re-reads its rows under the visibility lock.
- **Schedule:** first pass 30 s after boot, then every 10 minutes. Stop for the process lifetime after the first pass that finds zero rows, and log `admin_override_cleanup_complete` once. The NOT VALID CHECK means no new bit-62 row can appear.
- **Discovery** (pool, no lock):
  ```sql
  SELECT DISTINCT c.server_id, o.channel_id FROM channel_permission_overrides o
  JOIN channels c ON c.id = o.channel_id
  WHERE ((o.allow | o.deny) & 4611686018427387904) <> 0
    AND NOT (o.target_type = 'user' AND o.is_temporary AND COALESCE(o.temporary_reason, '') = 'move_granted')
    AND (c.server_id, o.channel_id) > ($last_server, $last_channel)
  ORDER BY 1, 2 LIMIT 100
  ```
  The `move_granted` exclusion matches the strip helper's, so discovery never returns a row the strip cannot clean, and the runner can finish. The keyset cursor pages past a full batch within one pass.
- **Per channel:** call `withAuthorityCapture(ctx, serverID, voiceSubset([ch]), nil, write)`. Pass no principals, no `GuardFamilyTx` and no MFA gate. `write` does the following:
  1. `lockChannelOverrideAuthority` (`internal/rbac/handlers.go:2612`).
  2. `SELECT … FOR UPDATE` every row on the channel that carries bit 62. Exclude `target_type='user' AND is_temporary AND temporary_reason='move_granted'`. If none remain, return `errNothingToClean`, which rolls back with no rotation.
  3. Call `FencePostStateLossAsSystemTx(ctx, tx, serverID, [ch], update)`. Here `update` runs:
     ```sql
     UPDATE … SET allow = allow & ~4611686018427387904, deny = deny & ~4611686018427387904
     WHERE id = ANY($locked)
     ```
     It strips allow and deny together, per channel (D-P1). It also masks both columns to the channel's type set (D-M11): `allow & ~bit62 & OverridablePermissionsForChannelType(type)`, and the same for deny. It never strips a bit-3 allow, because the migration already did that once.
  4. Write one audit row per changed override with `logAudit(ctx, serverID, nil, "channel_override_administrator_revoked", "channel", &ch, {override_id, target_type, target_id, allow_before, deny_before, allow, deny, channel_deleted})`. Every bitfield is typed `Permission`.
- **After commit:** `CompleteChannelAuthorityMutationWithRotations` (`internal/rbac/authority_tx.go:906`), as `DeleteChannelOverride` does. On an ambiguous commit, run `completeAmbiguousCategoryOverrideCommit` (`internal/rbac/handlers.go:272`) for `[ch]`.
- **Channel deletion (D-P10):** a channel deleted by the rotator is audited with `channel_deleted: true`. It is delivered through the normal `DeletedChannelIDs` completion.
- **`failure_class` literals:** `admin_override_cleanup_discovery`, `admin_override_cleanup_lock` (the lock connection or the single-flight lock query failed; final review Minor 6), `admin_override_cleanup_capture`, `admin_override_cleanup_write`, `admin_override_cleanup_commit_ambiguous`, `admin_override_cleanup_audit`, `admin_override_cleanup_stop_overran`, `admin_override_cleanup_view_bit_drift` (Phase 4 M8: at the start of every pass, the §8 type-change detection query on the pool, capped at 100 channels; nothing is repaired) and `administrator_override_strip_unconfirmed` (Phase 4 M5b: an interactive writer's ambiguous commit that had strips). A failed channel is logged and the pass continues. Nothing is fatal.
- **Bound:** the capture holds one channel, so it never reaches `presenceCaptureMaxChannels`.

#### PR 1 API contract
- New 400 on `PUT /channels/{id}/overrides` and `PUT /categories/{id}/overrides`.
- New 400 on `PATCH /channels/{id}` when `type` differs from the stored type: `{"error":"Channel type cannot be changed"}` (D-P25).
- No new routes. The GET responses do not change in PR 1.

### 7.2 PR 2: channel-scoped delegation

#### Validator
Bit 30 is now accepted. Stage A accepts `C`. Stage B accepts the channel's type set, `C_text` or `C_voice` (D-M11). The category route accepts `C`.

#### Resolver simulation
- Add `Resolver.ChannelPermissionsWithCandidate(ctx, q rowQuerier, serverID, actorID, channelID string, candidate *candidateOverride) (beforeRaw, afterRaw, afterMasked Permission, err error)`.
- It reads base permissions plus the override rows on this channel that apply to the actor (the `internal/rbac/resolver.go:616-630` query). It applies `applyChannelOverrides` with and without the candidate. A delete is a nil `next` for that row.
- On the pool it runs on `h.db`. In the transaction it runs on `tx`, against the locked state, before the DML.
- `afterMasked` applies the mask once at the exit.

#### Delegated predicate
`delegatedOverrideDecision(actorMasked, actorRawBefore, actorRawAfter, prior, next, target)` in the new file `internal/rbac/override_delegation.go`. Every refusal returns the byte-identical 403 `{"error": errMsgInsufficientPermissions}`.

| Rule | Check |
|---|---|
| R1 | `changed := (prior.allow ^ next.allow) | (prior.deny ^ next.deny)` |
| R2 | `changed & (bit3|bit30) == 0` |
| R3 | `(prior.allow|prior.deny) & (bit3|bit30) == 0`. A row carrying either bit is server-manager territory. |
| R4 | `changed &^ actorMasked == 0`. The actor holds every bit that changes, in allow or deny, deletes included. |
| R5 | No self-gain: `actorRawAfter &^ actorRawBefore == 0` (D-M7, D-P16). This blocks the #2724 self-unmute and an `@all` deny removal that frees the actor. |
| R6 | User target: refuse when the target is the actor. Require `CheckHierarchyTx(actor, target)`: the actor outranks the target. |
| R7 | Role target: the role's position is strictly below the actor's highest role position. `@all` passes. |

#### Who takes the delegated path
An actor without server-scope bit 3 (`ResolveServerPermissionsTx`; the owner and Administrator bypasses read raw values inside it) who holds bit 30 in `ResolveChannelPermissionsTx` for that channel. An actor with server-scope bit 3 takes the unchanged server-manager path (A6).

#### Upsert order

Pool, before `chargeRoleGate` (`internal/rbac/handlers.go:2390`), `PrepareCapture` and `BeginTx`:
1. Shape and the 400.
2. The channel's server.
3. Cached `HasPermission(server, actor, "", bit3)`. If true, take the existing path.
4. Otherwise cached `GetEffectivePermissions(server, actor, ch)`. Without bit 30, return RS5 if it applies (see below), else 403.
5. If the channel is synced, 409.
6. Read the prior row without a lock.
7. Run R1-R7.

Transaction (inside `withAuthorityCapture`, with the principals as today):
1. `GuardFamilyTx`, then `lockRoleGateTx` (unchanged, `internal/rbac/override_gates.go:136-142`).
2. `ResolveServerPermissionsTx`. With bit 3, the existing escalation check runs unchanged.
3. Otherwise, lock the channel `FOR UPDATE` and return `sync_permissions`. Resolve channel permissions. Without bit 30, refuse (RS5 if it applies).
4. If synced, 409.
5. `isSupersededTemporaryChannelGrant`, then the prior row `FOR UPDATE`.
6. Run R1-R7 on the locked state.
7. `requireOverrideGate`, then `FencePostStateLossTx`, unchanged.

**RS5:** on a denial, return `mfa_enrollment_required` when `EnrollmentDenial(q, server, "", actor, bit3)` or `EnrollmentDenial(q, server, ch, actor, bit30)` is non-nil. On the pool `q` is the pool; in the transaction it is `tx`.

#### Delete
- Use the same predicate with `next = (0, 0)`.
- Order: the entry check (403, or RS5), then the synced channel (409 `permissions_synced`), then 404 when the row is missing (`rejectTemporaryChannelOverrideDelete`, extended to read target, allow and deny under its existing `FOR UPDATE`), then R1-R7 (403), then the temporary move grant (409). Amended 2026-11-29: matches the as-built order; a missing row has no target for R1-R7.
- On the pool, a missing row falls through to the transaction.

#### List
`ListChannelOverrides` (`internal/rbac/handlers.go:2313`) authorizes on server-scope bit 3 **or** channel-scope bit 30. Category routes stay server-scope (`:3030`, `:3099`, `:3174`).

#### UpdateChannel and DeleteChannel (bit 3 at channel scope)

A type change is refused with the PR 1 400 before this check matters (D-P25), so `serverScoped` is evaluated on the **locked** row for the group move only:
```
serverScoped = req.GroupID != nil && !sameOptionalGroupID(locked.GroupID, req.GroupID)
```
A request that resends the current `group_id` is not server-scoped.

`authorizeChannelUpdateTx(locked, req)`:
- Server-scoped change: requires server-scope bit 3 **and** channel-scope bit 3, so a channel deny blocks.
- Any other change: requires channel-scope bit 3.
- RS5: `manageChannelsDenial(ctx, tx, serverID, ch, userID)`.

The lock statement must read `type, group_id` before the permission check. Today it reads only `type = 'voice'` (`internal/channels/handlers.go:1456`), and the check comes first (`:1448-1454`). Replace `requireManageChannelsTx` in `prepareSyncedChannelMoveTx` (`:1626`). The pool check `admitUpdateChannel` (`:1296`) applies the same predicate to an unlocked read.

Delete: `DELETE FROM channels` cascades to linked text channels (`migrations/000023`, `ON DELETE CASCADE`). The actor needs channel-scope bit 3 on the channel **and** on every linked text channel:
- Lock the voice row, then the children by id, `FOR UPDATE`.
- The pool check (`internal/channels/handlers.go:1771`) and `authorizeDeleteChannelTx` (`:1928-1943`) become channel-scoped, with RS5 at channel scope.

Create, reorder, category moves, the sync toggle and every category route stay server-scoped.

#### Move, Disconnect, Revoke Temporary Access (D-M6)

`voiceModPreamble` gets `skipServerScopePerm bool`. A zero `perm` is not used, because `filterAuthorizedSessionSpecsTx` refuses a zero permission (`internal/voice/mod_authority.go:256-294`).

- **ServerMove** (`internal/voice/handlers.go:1584`):
  - The pool checks membership, then `mayHoldMoveSomewhere` (below). A self-move returns after membership and needs no Move. Amended 2026-11-29: the uniform 403 (I2) wins over the earlier order.
  - Then `preflightMoveDestination` runs after `parseMoveRequest` (`:1592`) and before `BeginTx` (`:1597`) and `lockServerMoveTx` (`:1608`). It uses cached `GetEffectivePermissions` on the destination and requires View Voice and Join, plus Move unless the move is a self-move. It refuses only.
  - In the transaction, `revalidateMoveActorTx` (`internal/voice/mod_authority.go:211-223`) and `revalidateVoiceMoveAuthorityTx` (`:233-254`) check membership only. The destination and source stages are unchanged. The destination check still runs before `findVoiceChannelsTx` (`internal/voice/handlers.go:1717` before `:1722`).
- **ServerDisconnect** (`internal/voice/handlers.go:1410`):
  - The pool checks membership, then runs the new over-approximation `mayHoldMoveSomewhere` (A5) in the server-scope permission step's slot, then hierarchy, then the body. The same order holds on ServerMove and RevokeTempAccess. Amended 2026-11-29: the uniform 403 (I2) wins over the earlier order. It passes for the owner; for raw base bit 62; for base role bits that carry Move; or when an override on a channel of this server allows Move to the actor or to one of their server-qualified roles. Otherwise it returns 403 before `BeginTx`.
  - In the transaction, membership and hierarchy only. `filterAuthorizedSessionSpecsTx` stays authoritative.
- **RevokeTempAccess** (`internal/voice/handlers.go:1488`): membership and hierarchy only. `preflightRevokeChannelScope` and `requireActorVoiceChannelPermTx(Move)` stay.

#### PR 2 API contract
- `GET /channels/{id}/overrides` and `GET /categories/{id}/overrides` add:
  ```json
  "overridable_permissions": "<decimal>",
  "capabilities": {"channel_scoped_management": true}
  ```
  **The catalog field is per type (D-M11).**
  - The channel GET returns that channel's set: `"1296104456"` for text and bulletin, `"1568668168"` for voice.
  - The category GET returns the union `"1568669192"`, plus a static map `"overridable_permissions_by_type": {"text":"1296104456","bulletin":"1296104456","voice":"1568668168"}`. The category editor can then show which bits reach which child types.
  - `GET /channels/{id}/permissions` (`GetMyChannelPermissions`) also adds `"capabilities": {"channel_scoped_management": true}`. A member who holds channel-scope Manage Channel (bit 3) but not Manage Permissions (bit 30) gets 403 on the overrides GET, so without this field Desktop could not learn the capability and would keep hiding Edit Channel and Delete Channel from them. The field is additive (I6). This amends D-P7, at the [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326) session's request (2026-11-28).
  - [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326) needs nothing more.
- New 409:
  ```json
  {"error":"Channel permissions are synced with its category","permissions_synced":true}
  ```
  It applies to delegated upserts and deletes on a synced channel.
- 403 bodies do not change. Their descriptions now name "Manage Channels at server scope, or Manage Permissions on this channel".
- PATCH and DELETE `/channels/{id}` document channel-scope Manage Channel. Move, Disconnect and Revoke Temporary Access document channel-scope Move.

#### Audit rows (#477)
Every row is written after a confirmed commit, best-effort, and emits the audit-committed security event.
- Channel override rows (`channel_override_created`, `channel_override_updated`, `channel_override_deleted`) record `authority`. The delete row also records the removed row's `override_id`, `target_type`, `target_id`, `allow` and `deny`, read under lock.
- `channel_updated` records `changed_fields`: the sorted names of the fields among `name`, `emoji`, `audio_quality_tier` and `group_id` that differ from the row the transaction locked. Names only, no values.
- `channel_deleted` records `cascaded_channel_ids`: the linked text channels the DELETE removed, read under lock. It does not record the channel's name.
- `channel_expiration_updated` records `requested_fields`.
- `authority` is one set on every row: `server` (Manage Channels or Administrator at server scope), `channel_delegate` (channel-scope authority without it), or `unknown` (a channel row whose post-commit permission read failed; the failure is logged as `channel_audit_authority_read`). An override row takes it from the path the transaction took; a channel row reads it after the commit.

### 7.3 PR 3: validation companion

1. Migration `0002MM_validate_channel_override_no_admin.{up,down}.sql`:
   ```sql
   DO $$ BEGIN
     IF NOT EXISTS (SELECT 1 FROM channel_permission_overrides
                    WHERE ((allow | deny) & 4611686018427387904) <> 0) THEN
       ALTER TABLE channel_permission_overrides VALIDATE CONSTRAINT channel_permission_overrides_allow_no_admin;
       ALTER TABLE channel_permission_overrides VALIDATE CONSTRAINT channel_permission_overrides_deny_no_admin;
     ELSE
       RAISE NOTICE 'channel_permission_overrides has bit-62 rows; constraints stay NOT VALID until the cleanup finishes (see runbook)';
     END IF;
   END $$;
   DROP TABLE permission_override_strip_receipts;
   ```
   - `VALIDATE` takes `SHARE UPDATE EXCLUSIVE` only.
   - Down: drop and re-add the two constraints as NOT VALID, which restores `convalidated` parity, and re-create the receipt table empty.
2. **Remove** `categoryCopyFires` (`internal/rbac/override_gates.go:214`) and **keep only the request branch** of `overrideAllowFires` (`:193-218`). That is the any-rank voice moderation session's call (internal development reference omitted), following Mark's 2026-11-28 decisions on set-time MFA and on synced channels following their category. The any-rank voice moderation issue (internal development reference omitted) adds its any-rank bits (33-35, inside the catalog) to `dangerousGrantPermissions`, and the request branch steps up an override write that grants them. This supersedes the earlier "keep both arms" text (and A2's removal of the request branch). **RS4 (`internal/rbac/role_gates.go:214-265`) stays unchanged.**

## 8. Rollout and operator experience

| Moment | What happens | What the operator sees |
|---|---|---|
| PR 1 boot | The migration takes ACCESS EXCLUSIVE on three tables for a short time. The old binary's reads queue behind it. If the lock times out (3 s), the boot fails and leaves a dirty version. The four CHECK validation scans run while the transaction holds ACCESS EXCLUSIVE on `roles`, and every permission resolution reads `roles`. So the server's requests wait for full scans of both override tables. `lock_timeout` bounds only lock acquisition, not the scans. | Run `migrate -command=force -force-version=<N-1>`, then boot again. This is the 000144 recovery shape (`domains/migrations.md` § 000144). |
| PR 1 running | About 30 s after boot the cleanup starts. Each cleaned channel logs a rotation. | `admin_override_cleanup_complete`, once. |
| Blue-green overlap (PR 1) | The old binary has no validator. Its non-catalog or bit-62 writes hit 23514 and return 500, which fails closed. Two old-binary writes pass the CHECKs (final review Minors 8 and 9). (1) I7: an old process can rewrite or delete a user row that holds a bit-62 deny while a role's bit-62 allow survives on the same channel. The new row version has no bit 62, so the CHECK passes, and the member resolves bit 62 until the runner cleans that channel. That is main's behaviour, not a regression: the old binary has no inline strip. (2) Bit 30: the catalog CHECK admits `C`, which holds bit 30, so an old binary can write bit 30 into an override; `roles.permissions` has no CHECK, so it can write bit 30 into a role. Both arrive after the one-time strip and confer nothing in PR 1. **Accepted (Phase 4 M6):** an overlap write of bit 30 needs an Administrator (overrides) or the owner (roles), and both can grant bit 30 on the PR 2 binary. The CHECK stays `C`, and PR 2 has no migration. To audit, run this right after cutover: `SELECT 'channel', id FROM channel_permission_overrides WHERE ((allow\|deny) & 1073741824) <> 0 UNION ALL SELECT 'category', id FROM category_permission_overrides WHERE ((allow\|deny) & 1073741824) <> 0 UNION ALL SELECT 'role', id FROM roles WHERE (permissions & 1073741824) <> 0;`. An old binary's bit-3 allow written during the overlap escapes the D-M4 strip and is live on the new binary. Its writer held server-scope bit 3 or Administrator. To review, run `SELECT id, channel_id, updated_at FROM channel_permission_overrides WHERE (allow & 8) <> 0 ORDER BY updated_at DESC;` and the same query on `category_permission_overrides`. | Admins who toggle a removed row through an old replica see an error. The runbook says to keep the overlap short. |
| Blue-green overlap (PR 1), type changes | The new binary refuses every type change (D-P25); only an old binary can still make one. An old binary's voice↔text change neither re-copies nor translates. A private channel that the 000209 strip or a masked copy left with only its own view bit becomes visible to the members its category excluded (C1 within the overlap). | The runbook says to make no type change during the overlap. After cutover, run the detection query below and re-add the view deny for the current type on each row it returns. On the new binary this query returns nothing:<br>`SELECT o.channel_id, o.id FROM channel_permission_overrides o JOIN channels c ON c.id = o.channel_id WHERE (c.type <> 'voice' AND (o.deny & 512) <> 0 AND (o.deny & 1024) = 0) OR (c.type = 'voice' AND (o.deny & 1024) <> 0 AND (o.deny & 512) = 0);`<br>The runner logs this query's matches on every pass until it completes. That catches a change committed during the migration or early in the overlap. Run the query after cutover regardless. |
| Current Stable Desktop | Toggling a removed row returns a 400. The editor shows its generic write error and stays open. | Accepted break (D-P6). [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326) shows the catalog. |
| PR 2 overlap | A PR 1 binary returns 400 for bit 30 and 403 to delegated actors. Both fail closed. | Desktop gates on `capabilities.channel_scoped_management`. |
| PR 3 boot | VALIDATE runs when the table is clean. Otherwise a NOTICE appears and the constraints stay NOT VALID. | Runbook step: after `admin_override_cleanup_complete`, run the two `VALIDATE CONSTRAINT` statements by hand. This is optional, because new writes are already refused. |
| Version-skipping install | The PR 1 and PR 3 migrations run in one boot, before any cleanup. An install with no bit-62 rows validates at once. Others get the NOTICE. | Same runbook step. NOT VALID is an accepted end state (A4). |
| Rollback past PR 1 | golang-migrate refuses a database version that the image does not embed. | Run the PR 1 down first. After PR 3, the down restores no stripped bits. |

Release rule: PR 1 and PR 2 ship in the same release. Between them, bit 30 is a named bit that nothing enforces.

## 9. Security considerations

### OWASP A01 (Broken Access Control)
- Delegation below server scope is bounded by R1-R7. Each rule has a test written as the attack it blocks (section 11).
- No delegated actor can touch bit 3 or bit 30 (R2, R3), and none can gain for themselves (R5).
- D-M7's reach (D-P29): a delegate's deny on `@all` or on a role below them binds every member who holds that role on the channel, including members who rank above the delegate, because the resolver applies role denies after role allows. It is bounded by R2/R3 (no bit 3, 30 or 62), R4 (only bits the delegate holds) and A6 (a server manager can undo it), and it only removes access. A deny on a view bit also revokes those members' channel keys, as any override write that removes VIEW does; undoing the deny restores their access but not the keys it revoked.
- Audit rows (§7.2, Audit rows) carry ids and field names only, never a channel's name or other values, because the audit log needs only View Audit Log and is not filtered by channel visibility.
- Bit-3 denies on a channel can only come from server managers. Any server manager can lift one through the override path (A6). The issue's "accepted lockout" is therefore recoverable without the owner.
- The transition cannot widen access: bit-62 denies survive until their allows are cleaned (D-P1), and pre-existing bit 30 is cleared before it gains meaning (A1).
- Authorize before reveal: delegated refusals never reach `PrepareCapture`, so a refusal cannot disclose voice occupancy (`backend.md` § #2721 pre-check).

### E2EE
- Every new channel-scoped write path uses `withAuthorityCapture` unchanged.
- The cleanup records revocations in the same transaction as the write (I3), with a system actor (D-P11, D-P12).
- The rotator's fail-closed channel deletion is accepted and audited (D-P10).
- The SQL audience does not change during cleanup (I8), so the main effect is on Go-resolved paths. The completion must invalidate caches, recheck voice and revalidate subscribers (U2).

### MFA
- Bits 3 and 30 are dangerous (`0x4200419B`).
- RS5 is returned at channel scope for both.
- The no-self-gain check reads raw values (D-P16).
- RS4 keeps counting dangerous override allows, which now include bits 3, 14 and 30 (A2).

### Mute and Deafen (D-M10)
Mute and Deafen overrides are kept, so the session-command path (`internal/voice/handlers.go:1387,1394`, `internal/voice/mod_authority.go:256-294`) keeps its per-channel narrowing. The server-mute routes still check these bits at server scope only, as the issue found. Closing that gap is the any-rank voice moderation issue's scope (internal development reference omitted), not #452's. The test `TestMuteChannelDenyStillNarrowsSessionCommand` pins that #452 does not change this.

### Protected paths
Changes under `internal/rbac/`, `internal/keyrotation/` and `internal/mfaenforce/` trip the protected-path hooks (`.claude/repo-config.json:12-13`).

## 10. Docs to update (docs ship with the code that changes them)

| Slice | File | Change |
|---|---|---|
| PR 1 | `.claude/rules/domains/backend.md` § MFA-enforcement permission mask | New literals `0x4200419B` and `0x7FFFFFFF`, and bit 30. |
| PR 1 | `.claude/rules/domains/backend.md` § permission bitfields pinned non-negative | The catalog, the 400 contract, and the I8 Go/SQL note. |
| PR 1 | `.claude/rules/domains/backend.md` | New bullet: the Administrator-override cleanup runner, the system actor, the channel-deletion rule, the `failure_class` vocabulary, and the shutdown order. Final review: the join-path decision (D-P22) and the bounded stop (D-P23). Phase 8: the type-change refusal (D-P25, replacing the D-P20 translation and the D-P24 merge), the role-writer key fence, and that the override gate cannot fire under the PR 1 catalog. Phase 4: every bit-62 removal on a surviving channel is audited with the actor and a `cause`, and the `cause` vocabulary; the classes `admin_override_cleanup_view_bit_drift` and `administrator_override_strip_unconfirmed`; the M3 classification. |
| PR 1 | `.claude/rules/domains/migrations.md` | Register entry for `0002NN`: lock order, masks, receipts, VALID/NOT VALID, the metadata-UPDATE hazard, down limits, dirty-boot recovery. Final review: the migration keeps each row's current view bit, which is safe because a type change is refused (D-P25); bits that were inert when stripped are not recovered. Phase 8: 000209 removes live bit-3 allows (per-channel expiration grants). Phase 4: a down restores a view deny with no key purge (M1), and the CHECK scans run under the `roles` lock (M3). |
| PR 1 | `docs/api/openapi.yaml` (around `:2565`, `:3477`) | `InvalidOverrideBitsError` on both PUTs, and the catalog text in `UpsertOverrideRequest`. Phase 8: the override MFA prompt is unreachable under the catalog (the budget 429/503 text stays), and the PATCH `/channels/{id}` 400 for a type change. |
| PR 1 | Self-hosted upgrade runbook (path U9) | Lock-timeout recovery and what the cleanup logs. Final review: the overlap rule (no voice↔text type change during a blue-green overlap) and the detection query. Phase 4: the bit-30 and bit-3 review queries, and the drift log. |
| PR 2 | `.claude/rules/domains/backend.md` RBAC/SBAC section | Bit 3 at channel scope, bit 30 with R1-R7, the synced 409, asymmetry A6, and Move/Disconnect/Revoke Temporary Access at channel scope. |
| PR 2 | `docs/api/openapi.yaml` (around `:2590`, `:3497-3507`, `:3574`) | GET fields, the 403 wording, the 409, PATCH/DELETE `/channels/{id}`, and the three voice-moderation routes. |
| PR 2 | `docs/api/README.md:129-130` | Auth notes only. Route counts do not change. |
| PR 2 | `docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md` | An amendment that supersedes the "narrow-only gate" decision (`:69`) and revises the ordering (`:71`): Move is decided per channel, and the pool step becomes a destination pre-check after the body parse. |
| PR 3 | `.claude/rules/domains/migrations.md` | Register entry for `0002MM`: the conditional VALIDATE, the receipt drop and the NOT VALID end state. |
| PR 3 | `.claude/rules/domains/backend.md` | `categoryCopyFires` removed, the request branch of `overrideAllowFires` kept, RS4 kept. |
| PR 3 | Self-hosted upgrade runbook | The manual VALIDATE step. |

Do not change any line that holds `[internal]`:
- `docs/api/openapi.yaml` has 7 such lines.
- `docs/api/server-capabilities.md` has 1.
- `services/control-plane/migrations/README.md` has 5.
- `internal/channels/handlers.go` has 3.
- `internal/rbac/handlers.go` has 1.

Run the check in `.claude/rules/internal-placeholders.md` before each push.

## 11. Acceptance criteria

Every slice must meet the quality gate: **0 new blocker or critical issues, 0 new high-confidence security hotspots, and at least 80 % coverage on new code.** All integration tests run on real Postgres and Redis with `-race` (`.claude/rules/domains/tests.md`).

### PR 1
- [ ] The pin test fails when a new `Perm*` is added without a catalog decision (`TestChannelOverridablePermissions_PinsCatalog`, `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B`).
- [ ] Both upserts return 400 for each non-catalog bit (bit 62, bits 31-61 and, in PR 1, bit 30), in allow or in deny. A catalog-only control row succeeds. The 400 happens with zero database statements.
- [ ] On real Postgres, the migration clears the inert bits and bit-3 allows, keeps bit-3 denies, keeps channel bit-62 allows **and** denies, fully strips the category table, clears bit 30 from overrides and roles, leaves a control row untouched, and restores everything on down with `pg_constraint` parity.
- [ ] The CHECK literals equal the Go constants.
- [ ] Per type (D-M11):
  - A channel upsert on a text or bulletin channel returns the same 400 for each voice-only bit (9, 16-21, 28) in allow or deny. `invalid_bits` names exactly those bits.
  - A voice channel accepts every bit of `C₀` (PR 1) or `C` (PR 2), View Text included.
  - A category accepts `C₀` or `C`.
  - A member who cannot manage the channel gets the 403, never the type 400.
- [ ] The migration strips voice-only bits from text and bulletin rows, leaves voice rows' voice bits in place, keeps bit 62 on both, and writes `channel` receipts. On down it restores them type-independently (one keep mask per column on every row, never reading `channels`, M1 ruling): no allow the up kept is re-added, a restored deny only narrows, and it never restores bit 30 on any table, roles included.
- [ ] A category sync copies a category's voice-only bits to voice children only. A text child gets them masked off, and no VIEW changes.
- [ ] A type change is refused (D-P25): `PATCH /channels/{id}` with a `type` other than the stored one, in every direction including text↔bulletin, answers 400 `Channel type cannot be changed` and changes no `channels` row and no override row; a type that changes between the pool read and the locked row is refused by the in-transaction re-check; a move to another group with the stored type still takes the synced-move path. (This replaces the D-P20 rewrite and D-P24 merge criteria.)
- [ ] A role writer whose strip removes bit 62 on a channel captures key candidates for every user on that channel and revokes denied keys in the same transaction, the AssignRole no-op path included.
- [ ] Shutdown (D-P23): a cancel before `Commit` rolls back a channel that has not committed, within 2 s, with no `failure_class` (a cancel at `Commit` logs `admin_override_cleanup_commit_ambiguous`) and no `admin_override_cleanup_complete`; a channel that committed before the cancel still writes its audit row; the closer waits at most `AdministratorOverrideCleanupStopWait`, then logs `admin_override_cleanup_stop_overran` and closes the presence workers; the stop wait is at most half of `shutdownDrainBudget - shutdownHTTPBudget`.
- [ ] Join paths (D-P22): `TestDefaultRoleWriterCensus` shows only server creation writes `is_default`, and an invite joiner and an added member resolve the same channel permissions as an existing `@all` member, before and after one runner pass.
- [ ] The cleanup leaves each cleaned row inside its channel's type set.
- [ ] `TestEnginesAgreeOnCatalogOnlyRows` still holds when rows are drawn from each type set, and also from `C` on a text channel (the inert residual). `TestMuteChannelDenyStillNarrowsSessionCommand` still holds, with its deny seeded on a voice channel.
- [ ] A write shaped like the old binary's fails closed with 23514.
- [ ] Cleanup: a member who loses VIEW loses it with a key revocation in the same transaction, NULL `revoked_by` and an audit row.
- [ ] Role allow 62 with user deny 62 never yields a superuser at any point.
- [ ] A second pass does no rotation.
- [ ] An ambiguous commit fails closed.
- [ ] Move-grant rows are skipped.
- [ ] A channel deleted by the rotator is audited.
- [ ] The Go and SQL engines agree on every catalog-only row (property test).
- [ ] Deleting a channel and writing an override still revoke E2EE keys (regression).
- [ ] The PR 1 docs from section 10 are updated.

### PR 2
- [ ] A channel allow of bit 3 lets a member rename or delete only that channel. The server-scope routes still refuse them.
- [ ] A channel deny of bit 3 blocks a server-scope manager.
- [ ] The owner and Administrator bypasses do not change.
- [ ] A category move needs server scope. A type change stays refused for every actor (D-P25).
- [ ] Deleting a voice channel needs bit 3 on its linked text channel too.
- [ ] Bit 30 has one test per rule, each written as the attack it blocks:
  - granting beyond one's own channel permissions;
  - granting or denying bit 3 or 30;
  - editing a row that carries bit 3 or 30;
  - targeting oneself;
  - self-gain through one's own role (#2724);
  - self-gain through `@all`;
  - a higher user;
  - a higher role;
  - another channel;
  - a synced channel (409);
  - delete under the same rules;
  - a refusal that never calls `PrepareCapture`, with a byte-identical body.
- [ ] Editing `@all` without self-gain is allowed.
- [ ] On MFA-enforcing servers, `mfa_enrollment_required` is returned at channel scope for bits 3 and 30.
- [ ] Move: a channel allow works without server-scope Move, a channel deny still blocks, and an actor with no Move anywhere is refused before `BeginTx`. Disconnect and Revoke Temporary Access work with channel-scope Move.
- [ ] The list GETs return `overridable_permissions` as a decimal string and the capability flag.
- [ ] The server-manager override path does not change.
- [ ] The PR 2 docs from section 10 are updated, including the ADR-0023 amendment.

### PR 3
- [ ] VALIDATE runs on a clean table.
- [ ] A table with bit-62 rows gets a NOTICE and a clean boot.
- [ ] Down restores NOT VALID parity.
- [ ] The receipt table is dropped, and down re-creates it empty.
- [ ] The conferral arms are removed with an unchanged gate statement trace.
- [ ] RS4 still refuses bits 3 and 30 carried on overrides.
- [ ] The PR 3 docs from section 10 are updated.

## 12. Unknowns to resolve in Phase 3

| ID | Question | Where to check |
|---|---|---|
| U1 | Where background workers start, and how shutdown awaits them. Grep found no non-test caller of `StartTempGrantSweepWorker`, `StartPendingCleanupWorker` or `StartTokenTheftRecoveryWorker`. | `internal/api/router.go` (`NewRouter` closer), the `cmd/` boot path, `TestShutdownControlPlaneWaitsForHTTPDrain` |
| U2 | Whether `CompleteChannelAuthorityMutationWithRotations` and `invalidateSyncedChannelCaches` recheck voice and revalidate WebSocket subscribers for the cleanup's channel. | `internal/rbac/authority_tx.go:906`, `internal/rbac/handlers.go:3755` |
| U3 | Whether `h.audit.Log` accepts a nil actor without dereferencing it. The column is nullable. | `internal/rbac/handlers.go:520`, the audit writer's `Log` |
| U4 | The exact signature of `FencePostStateLossTx` and how the system variant threads the actor to `insertKeyRevocationTx`. | `internal/rbac/authority_tx.go:682`, `internal/keyrotation/rotator.go:215,288` |
| U5 | Whether deleting a channel cascades `channel_keys` and records a revocation (regression AC). | `migrations/*channel_keys*`, `internal/channels/handlers.go:1739` |
| U6 | Whether any stored `roles.permissions` or override row already holds bit 30. | Seed the migration test. Read the `RAISE NOTICE` counts on a staging copy. |
| U7 | Whether Desktop branches on the revocation `reason` string, and whether it hides the editor from a delegated actor. | Desktop repo, for [Desktop#326](https://github.com/Concord-Voice/Desktop/issues/326) |
| U8 | Exact line placement of the validator in both loaders, and the `UpsertOverrideRequest` binding. | `internal/rbac/handlers.go` `loadAuthorizedChannelOverride`, the category loader, `UpsertOverrideRequest` |
| U9 | Where the self-hosted upgrade runbook lives. | `docs/` tree (for example `docs/runbooks/` or a self-hosting guide) |
| U10 | The migration numbers `0002NN` and `0002MM` at implementation time. | `migrations/` on `origin/main`, open PRs including #86 |
| U11 | Whether the ADR convention amends ADR-0023 in place or adds a superseding ADR. | `docs/adr/` index or README |
| U12 | Confirm that no voice-only bit (9, 16-21, 28) is checked against a non-voice channel ID anywhere, including the linked text channel. I9 rests on this. | Grep `Has(rbac.PermJoinVoice\|PermSpeak\|PermMuteMembers\|PermDeafenMembers\|PermMoveMembers\|PermScreenShare\|PermVideo\|PermViewVoiceChannels)` with a channel ID; `internal/voice/mod_authority.go`, `internal/channels/handlers.go` |
| U13 | (Type-change half moot under D-P25.) What the voice-to-text transition does with `move_granted` rows and live participants, so that the type-change strip's skip is correct. Also whether channel creation inside a synced category copies through one of the two masked statements. | `moveSyncedChannel` / `prepareSyncedChannelMoveTx` (`internal/channels/handlers.go:1408-1626`), `CreateChannel` |
| U14 | Whether production data holds any `channels.type` other than `text`, `voice` or `bulletin`. The column has no CHECK (`migrations/000003_create_servers_and_channels.up.sql:15`, `VARCHAR(20) DEFAULT 'voice'`). Every writer binds `oneof=text voice bulletin` (`internal/channels/handlers.go:192,208`), and the linked chat row is `'text'` (`:1032`). No stage, forum or other type exists in code. If the query finds another value, it becomes a maintainer question; until then such a row gets `C_text`, which fails closed. | `SELECT type, count(*) FROM channels GROUP BY 1` on staging and prod |
| U15 | Where `lockChannelOverrideAuthority` sits relative to `authorizeOverrideUpsertTx` inside `upsertChannelOverrideTx`, so that the type 400 follows the authorization verdicts. | `internal/rbac/handlers.go:2561-2620` |

**Cross-issue bits. These are not reserved by #452.** #452 claims only bit 30. The proposals are:
- #120 takes bits 31 and 32 (lobby).
- The any-rank voice moderation issue (internal development reference omitted) takes bits 33 to 35 (Mute, Deafen and Move of any rank: voice-only, overridable, not dangerous).

Each owner widens `C_voice` (or `C_text` as well), `C`, and the union CHECKs in its own migration, and adds its own pin-test decision. #452 does not add these bits. The §6 structure keeps a new voice-only bit to `C_voice` and `C`.

## 13. Maintainer questions

None remain. U14 becomes one only if a fourth channel type is found in data. The two questions the system-engineer raised are decided in A3 (channel deletion: accepted and audited) and A7 (role-position rule: kept).
