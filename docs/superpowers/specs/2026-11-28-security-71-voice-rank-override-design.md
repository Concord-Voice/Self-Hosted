# Voice any-rank sub-permissions — Final Spec (Concord-Voice/Security#71)

- **Status:** Phase 2 final spec (architect reconciliation). It is ready for the lead's spec gate. The lead answered the builder-check questions on 2026-11-28 (section 13); none is open.
- **Base:** Self-Hosted `main` @ `f7e7404a`, branch `feature/security-71-voice-rank-override`.
- **Stacks on:** SH#452 PR 2 (`feature/channel-scoped-delegation`, not yet written). Every #452 reference below cites the #452 final spec, not merged code.
- **Inputs:** the lead's binding decisions of 2026-11-28 (L1-L22), the #452 final spec, the system-engineer technical approach, the chosen override-editor design (option A) and its trade-off record, and the code at the base commit.
- **Paths:** paths under `internal/` are relative to `services/control-plane/`. Paths under `migrations/` are relative to `services/control-plane/migrations/`. Desktop paths are relative to `desktop/src/renderer/` in the Desktop repo.
- **Client half:** one Desktop PR stacked on Desktop#326.

## 1. Problem and intent

**The lead's why.** Owners and Administrators sometimes want to give a member wider reach for Mute, Deafen and Move without giving them a higher rank. A higher rank would also let that member override the role structure. Other chat apps make these three controls universal, with no rank check. Concord makes the reach an opt-in, granular sub-permission. The controls serve two purposes: enforcement against bad actors, and quality of life (someone takes an urgent call, or something private happens and a moderator needs to cut audio fast).

**What the code does today.**
- The original Security#71 bug (session mute and deafen ignored rank) was fixed by SH#364: `/user-mute` and `/user-deafen` now call `authorizeVoiceMod`, which sets `requireHierarchy: true` (`internal/voice/handlers.go:1013,1211-1219`).
- Rank is decided by `checkHierarchy` (`internal/rbac/resolver.go:1093-1160`). It is **strict**: `actor_max.pos > target_max.pos`. The owner passes everything, an Administrator (raw bit 62) passes everything except an owner target, and nobody else can act on the owner. Kick, ban, timeout and role assignment share it.
- Move is the one action with **no** rank check (`internal/voice/handlers.go:1566-1586`, ADR-0023 Decisions 1-2). Disconnect and Revoke Temporary Access use Move Members and **do** check rank (`:1399-1413`, `:1488-1491`).
- The persistent server mute and deafen routes ignore channel overrides by decision (ADR-0023 Decision 3; pinned by `TestServerMute_ChannelDenyMute_StillApplies`, `internal/voice/persistent_mute_scope_test.go:86`).
- A channel allow of Mute or Deafen does nothing, because every voice route first requires the bit at server scope (`authorizeVoiceModWith`, `internal/voice/mod_authority.go:59-71`).

**What changes.** Three new permission bits give "any rank" reach for each control. Without them, the rank rule for these three controls (and the two routes keyed on Move) becomes "equal or lower" and stays voice-local. Move gains a rank check, and an upgrade backfill keeps today's Move behaviour. Channel overrides start to count for session mute and deafen, and a channel deny starts to block the server mute. The override editor shows each row's value "without this override", computed by the server.

## 2. Goals, non-goals and anti-goals

### Goals
1. Bits 33 (Mute any rank), 34 (Deafen any rank) and 35 (Move any rank) exist, are voice-only, are settable on roles and on channel and category overrides, and grant reach over any member, the Owner included (L1, L3, L5).
2. Without the sub-bit, Mute, Deafen, Move, Disconnect and Revoke Temporary Access reach members of **equal or lower** rank (L2, L14, L15).
3. A channel-granted Mute or Deafen enables the session mute and deafen only; the persistent server mute stays a role-level power (L10). A channel deny blocks both kinds (L11).
4. Existing servers keep their Move behaviour after the upgrade (L15).
5. Granting a sub-bit needs a step-up where the server enforces MFA; using one never does (L7).
6. Every action that needed the sub-bit is audit-logged (L16).
7. The override editor shows each row's inherited value from a server endpoint, and voice menus hide actions the server would refuse (L17, L20).

### Non-goals
- Kick, ban, timeout and role assignment. They keep `checkHierarchy` unchanged (L2).
- DM call moderation (`dmRoutes` user-mute at `internal/api/router.go:3082`). DM calls have no roles.
- The override editor's layout: the rail, the wide modal, the tri-state radios, the target picker and the save model belong to Desktop#326 (L19, L22). This spec adds only the sub-toggle, the inherited line, the typed errors and the voice menus.
- Removing any-rank reach in one channel while still allowing the parent there. L9 accepts this edge.
- Per-source attribution ("from role Moderator") in the inherited line (L20). See A5.
- A use-time MFA requirement for the sub-bits (L7).

### Anti-goals (never do these)
- Never let a sub-bit work without its parent in the scope that decides.
- Never put bits 33-35 in `DangerousPermissions`. That set drives the use-time mask (`internal/rbac/types.go:99,136-144`, `internal/rbac/enrollment_denial.go:50`).
- Never let a temporary move grant carry any voice-moderation bit.
- Never reveal a target's voice presence through a refusal.
- Never change `checkHierarchy`. Its other callers depend on the strict rule.

## 3. Decisions

### 3.1 Lead decisions (binding; copied from the decision record)

| ID | Decision | Source |
|---|---|---|
| L1 | Each of Mute Members (bit 18), Deafen Members (19) and Move Members (20) gets a sub-permission "any rank". With it, the holder may apply that control to any member including the Owner. | Lead (Owner reach: Proposed, uncorrected) |
| L2 | Without the sub-permission: equal or lower rank. Today `checkHierarchy` is strictly lower (`rbac/resolver.go:1143`) and is shared with kick/ban/timeout/role assignment. Change only the voice-local path for these three controls; kick/ban/timeout keep strict. | Lead ("equal or lower"); voice-local scoping Proposed |
| L3 | The sub-permission is settable on RBAC role grants AND on SBAC (channel/category) overrides. Overrides can target a role or a member (already true today). | Lead |
| L4 | Precedence: in the enforcement scope, SBAC is consulted first, RBAC is the fallback. Deny stays final: a channel deny beats a role grant; a neutral override falls through to roles. Keep today's formula `((base\|roleAllow)&^roleDeny\|userAllow)&^userDeny`. | Lead (deny-final Proposed, uncorrected) |
| L5 | Storage: three NEW PERMISSION BITS, one per control (option A, not modifier columns). Agreed numbering with SH#452: #452 = bit 30, SH#120 = 31-32, Security#71 = 33 (Mute any rank), 34 (Deafen any rank), 35 (Move any rank). Voice-only: they join #452's `C_voice` and `C` (not `C_text`). | Lead (A); numbers agreed with #452 |
| L6 | Bits 33-35 must be added to `ConcretePermissions`/`PermissionNames`, or the Administrator (bit 62) expansion (`rbac/types.go:132-142`) will not grant them. | Found in recon |
| L7 | MFA: required to GRANT the sub-permission (saving a role or override that turns it on), a grant-time step-up. NOT required to USE it. Do NOT put bits 33-35 in `DangerousPermissions` if that set drives the use-time MFA mask. | Lead |
| L8 | The sub-permission is meaningless without its parent: the server refuses a role or override row that newly sets a flag bit without its parent bit in the same row (400, typed). When a write removes the parent from a row that already stores the flag bit, the server clears the flag bit and saves instead (D-P25). | Proposed; amended by lead 2026-11-28 |
| L9 | UI: the sub-toggle lives INSIDE the parent permission's row, not as a standalone toggle. It hides when the parent is off (role editor: parent switch off; override editor: parent not Allow). In an override, sub-toggle off = neutral ("use what the role says"), never deny. Accepted edge: you cannot remove any-rank reach in one channel while still allowing Mute there. | Lead (in-row, hide); off=neutral Proposed |
| L10 | A CHANNEL-granted Mute/Deafen (from an override, not the role) only allows the SESSION mute/deafen (`/user-mute`, `/user-deafen`: exact registered sessions, no persistent policy). The persistent server mute/deafen (`/mute`, `/deafen`: `server_members` flags) stays a role-level (server-scope) power. | Lead |
| L11 | A channel DENY of Mute/Deafen blocks both kinds (session and server mute) against members in that channel. Today the server-mute routes ignore channel denies. | Proposed |
| L12 | Which channel decides: the target's current voice channel (for Move: source and destination, as today). Must respect ADR-0023 authorize-before-reveal (no presence leak on refusal). | Proposed (from scout) |
| L13 | Unmute/undeafen follow the same rule as mute/deafen (whoever can mute can unmute). | Proposed |
| L14 | Disconnect and Revoke Temporary Access are keyed on Move today; they follow Move's any-rank bit. | Proposed |
| L15 | Move becomes rank-checked (today ServerMove is the single no-hierarchy exception, `handlers.go:1554-1574`; `mod_authority.go:213`). Upgrade backfill: every role that holds Move gets Move-any-rank (bit 35) so existing servers keep their behaviour. Whether override rows that allow Move also get bit 35 is the architect's call (D-P7: no). Temporary move grants (`is_temporary` rows, `voice/temp_grants.go` `tempGrantAllow`) must NEVER confer any-rank bits. | Proposed |
| L16 | Every action on a higher-ranked member (the any-rank bit was actually needed) is audit-logged; today only moves are audited (`handlers.go:1899-1920`, `rbac/audit.go:88-92`). | Proposed |
| L17 | The client hides voice actions the server would refuse (rank-aware menus; `VoiceParticipantContextMenu.tsx:150-152` uses server-scope permissions only and no rank). The server stays authoritative. | Proposed |
| L18 | Working labels "Mute any rank", "Deafen any rank", "Move any rank" (wire names `mute_members_any_rank` and so on). | Proposed |
| L19 | Override editor layout: option A, a two-pane rail in a widened modal (about 880px, a new wide modal size capped at 92vw), collapsing to a top target switcher on narrow windows. | Lead |
| L20 | The editor's per-row "value without this override" line is SERVER-COMPUTED: a new read-only endpoint returns, for a target (role or member) in a channel, each permission's effective value with and without the override being edited. No per-source attribution; for a role target it shows that role's own baseline. It must define who may call it (at least channel Manage Permissions or server Manage Channels) and must not leak more than the caller could already see. | Lead (server computes); details Proposed |
| L21 | Text and bulletin channels get chat-only controls; voice channels get all controls; categories accept the union; the SERVER enforces (400 on mismatch; strip on type change and category sync). Implemented in SH#452, not here. | Lead, owned by #452 |
| L22 | Sequencing: Security#71 STACKS on SH#452. Self-Hosted work builds on #452 PR 2 and amends ADR-0023 after #452's amendment. Desktop work stacks on Desktop#326, and the editor design feeds Desktop#326 rather than a parallel rewrite. | Lead ("stack") |

Every Proposed row is kept. Three of them combine into consequences the lead should see stated plainly; they are recorded as accepted in D-P14, D-P15 and D-P16, not changed.

### 3.2 Panel decisions (architect)

| ID | Decision | Rationale (code-grounded) |
|---|---|---|
| D-P1 | **Bit placement.** Add `PermMuteMembersAnyRank = 1<<33`, `PermDeafenMembersAnyRank = 1<<34`, `PermMoveMembersAnyRank = 1<<35`, named `mute_members_any_rank`, `deafen_members_any_rank`, `move_members_any_rank`. All three join `PermissionNames`, `ConcretePermissions`, `OwnerPermissions`, `VoiceChannelOverridablePermissions` (`C_voice`) and therefore `C`. None joins `C_text` or `DangerousPermissions`. None joins `ModeratorPermissions` or `AdminPermissions` (D-P22). | `ConcretePermissions` is what bit 62 expands into (`types.go:105-111,140`), so L6 needs it there. The owner resolves to exactly `OwnerPermissions` (`resolver.go:493`), and the override escalation check subtracts actor permissions from the request, so the owner could not grant the bits otherwise. No preset gets them: nothing in production seeds roles from the presets (server creation inserts only `@all` with `BasePermissions`, `internal/servers/handlers.go:426-429`), and the sub-toggle is opt-in (D-P22). |
| D-P2 | **Grant-time step-up.** `dangerousGrantPermissions` (`internal/rbac/role_gates.go:40`) becomes `PermAdministrator \| PermManageDevResources \| PermManageCryptoRotation \| bits 33-35`. Nothing else changes. The gate keeps its class: it asks for a code only on servers that enforce MFA on dangerous actions. | `grantsDangerous` already fires on role create and update (`handlers.go:888,1241`), on the override request arm and on the category-copy arm (`override_gates.go:193-218`), and only for bits **newly** conferred, so re-saving a backfilled role does not prompt. `DangerousPermissions`, which drives the use-time mask, is a different constant and stays as it is (L7). Q1 asks the lead to confirm "enforcing servers only". |
| D-P3 | **#452 PR 3 must keep the request-side conferral arms.** #452 §7.3 step 2 removes `overrideAllowFires`' request branch and `categoryCopyFires` because their bits (62, 25, 4) are outside the catalog. Bits 33-35 are inside it, so D-P2 makes both arms live again. | The coordinator posts this on #452 now. If #452 PR 3 merges first with the removal, SH PR 1 restores both arms verbatim, with the statement-trace test #452 kept. |
| D-P4 | **Parent rule (L8), application side.** New `internal/rbac/sub_permission.go` holds `anyRankParent = {33:18, 34:19, 35:20}` and `subPermissionsWithoutParent(p Permission) Permission`. `CreateRole` returns a typed 400 when a sub-bit is set without its parent in the same value; that check runs right after `ShouldBindJSON`, before any database read. `UpdateRole` (when `permissions` is present) and both override upserts decide a lone sub-bit from the stored row (D-P25): one the row already stores is cleared, any other is the typed 400. That check runs inside the write transaction, after the route's verdicts and before its grant gate, reading the stored value with the gate's own locking statement. No owner path skips either check: `CreateRole`'s runs before any bypass, and the in-transaction check runs after the owner's subset-check bypass (`role_guard.go:466`), unconditionally. | A shape-only check reads nothing, so it cannot leak and it costs zero statements, the same placement as #452's Stage A. Telling a parent removal from a new orphan needs the stored row (D-P25), so the update paths check at the read they already make, after authorization and before any write. |
| D-P5 | **An override deny of bits 33-35 is refused** (typed 400, plus a database CHECK). | L9 says the editor never writes such a deny. A stored one would be hidden state: the editor would show "off (follows the role)" while the channel actually removes the reach. A deny is never needed, because authorization tests `parent \| sub` together, so denying the parent already removes the reach. This keeps the "accepted edge" of L9 exactly as accepted. |
| D-P6 | **Database backstop.** CHECKs on `roles.permissions`, `channel_permission_overrides.allow` and `category_permission_overrides.allow` (each sub-bit implies its parent in the same value), and on both override `deny` columns (no sub-bit). | Direct SQL writes and an old binary in the blue-green overlap (whose role writes have no parent check) can otherwise store a lone sub-bit. D-P10's over-approximation depends on the rule holding for every stored row. |
| D-P7 | **Migration.** One file, one transaction, 000144 lock order: strip stored bits 33-35 from `roles.permissions` first, then backfill bit 35 into every role holding bit 20, then widen #452's catalog CHECKs and add the D-P6 CHECKs. **No backfill of override rows** (the architect call L15 left open). | **Strip:** `roles.permissions` is bound only `gte=0`, and the owner's `UpdateRole` writes it unmasked (`internal/rbac/handlers.go:452`, comment). #452 A1 left bits 31-61 in roles out of its scope and said each bit owner must decide for its own bits. Stored 33/34 values have no reader today; once PR 2 gives them meaning they would become real grants nobody chose. **No override backfill:** before #452 PR 2, a channel allow of Move did nothing on any route, because every route required server-scope Move first (`mod_authority.go:59-71,211-213`). There is no reach to preserve, and a backfill would hand any-rank reach to rows whose authors never had it. |
| D-P8 | **Voice rank is a new function; `checkHierarchy` is untouched.** `(*Resolver).VoiceRankTx(ctx, q, serverID, actorID, targetID) (VoiceRank, error)` in new `internal/rbac/voice_rank.go`, returning `RankAtOrAbove`, `RankBelow` or `RankSelf`, decided in this order: (1) actor is owner → `AtOrAbove`; (2) actor's raw role permissions carry bit 62 → target is owner ? `Below` : `AtOrAbove`; (3) actor is target → `Self`; (4) target is owner → `Below`; (5) server-qualified `actor_max >= target_max` → `AtOrAbove`, else `Below`. | The order keeps today's self semantics exactly: the owner and Administrators may act on themselves (they pass `checkHierarchy(actor, actor)` today), everyone else may not (strict `>` fails today). Under "equal or lower" without step (3), a server-muted moderator could `DELETE /mute` on themselves, because `ServerUnmute` has no self check (only `userLevelAction` has one, `handlers.go:1212`). Steps (1)-(2) and (4) copy `checkHierarchy`'s owner and Administrator handling (`resolver.go:1106-1126`); step (5) copies its query with `>=`. |
| D-P9 | **The rank rule.** `AtOrAbove` needs the parent bit; `Below` needs `parent \| sub`; `Self` is refused (403 hierarchy body) except on a self-move, which keeps its existing path. Every test uses `hasAllPerms` (`mod_authority.go:89-91`), never `Has`. | `Has` is any-of and short-circuits on bit 62. A sub-bit standing alone after a channel deny of its parent must do nothing (I4). |
| D-P10 | **Pool over-approximation.** Generalize #452's `mayHoldMoveSomewhere` (A5) into `mayHoldVoicePermSomewhere(ctx, q, serverID, actorID, bits)`: true for the owner, for raw bit 62, when the actor's server-qualified role bits contain all of `bits`, or when any override on one of this server's voice channels allows all of `bits` to the actor, to one of their server-qualified roles, or to `@all`. Refuse-only; a query error falls through to the transaction. | It reads roles and overrides only, never voice state (I2). It is exact enough because the parent rule (D-P4, D-P6) guarantees any row that carries a sub-bit carries its parent, so "some source allows `parent\|sub`" never refuses an actor the transaction would admit. Ask #452 to build the helper parameterized; if it lands Move-only, SH PR 2 generalizes it in place. |
| D-P11 | **Which scope decides, per route.** See the table in section 7.2. Session mute/deafen: the target's visible channels (channel scope). Server mute/deafen and their DELETE routes: server scope, then a deny in any visible channel the target occupies refuses. Move: destination and every visible source. Disconnect: every visible channel the target occupies. Revoke Temporary Access: the named channel. | L10, L11, L12, L13 and L14, mapped onto the existing helpers (`filterAuthorizedSessionSpecsTx`, `authorizeMoveDestinationTx`, `authorizeMoveSourcesTx`, `requireActorVoiceChannelPermTx`). |
| D-P12 | **Hidden channels do not block.** A deny on a channel the actor cannot VIEW does not block a server mute, and such channels are dropped from every check, as today. | L12 binds authorize-before-reveal. Honouring a hidden deny would make 403 versus 200 reveal that the target is in a channel the actor cannot see. This matches `filterAuthorizedSessionSpecsTx` today ("hidden is absent"). |
| D-P13 | **Effective-permissions endpoints (L20).** `GET /channels/{id}/overrides/effective` and `GET /categories/{id}/overrides/effective`, query `target_type=role\|user&target_id=<uuid>`. Authorized exactly like the matching list GET, before any target read. Values are **raw** (no MFA mask), ANDed with the channel type's set (or `C` for a category). No draft parameters. No attribution. | Masked values would reveal the target's MFA enrolment and the server's `enforce_mfa_dangerous_actions` setting, which only the owner and Administrators may read (`internal/servers/handlers.go:169-173`). The client can compute "with draft" exactly from `without_override` (section 7.3), so draft parameters add attack surface and buy nothing. |
| D-P14 | **Accepted: Administrators reach the Owner** for mute, deafen, move, disconnect and revoke. | L1 says any-rank reaches the Owner; L6 says Administrators hold the any-rank bits. Today `checkHierarchy` blocks this for everything except move (`resolver.go:1117-1120`). The Owner can always undo it: the Owner passes `VoiceRank` step (1) on themselves, so they can unmute and undeafen themselves, and they can remove the Administrator's role. |
| D-P15 | **Accepted: on upgrade, Move holders gain any-rank Disconnect and Revoke Temporary Access.** | L14 + L15 together. Today both routes are strictly rank-checked; after the backfill every Move holder holds bit 35. A Move holder can already move the Owner into an empty channel today, which has the same practical effect as a disconnect, so the widening adds no new class of harm. The alternative (Disconnect and Revoke get no reach from bit 35) contradicts L14, and a fourth bit contradicts L5. Release notes state it (section 8). |
| D-P16 | **Accepted: strict becomes equal.** Equal-rank members can now mute, deafen, disconnect and revoke each other, where today `>` refuses. This undoes part of SH#364's strictness for session mute, as L2 intends. | L2 is the lead's own words. Self stays refused (D-P8), so no one can lift a mute on themselves. |
| D-P17 | **Slicing.** Three Self-Hosted PRs and one Desktop PR, all worked now. The three Self-Hosted PRs ship together, at least one release after #452 PR 1 and PR 2 (D-P23, section 7.0). | PR 1 is inert without PR 2, and the capability flag that turns the client on ships with PR 2, so no release can show a toggle that does nothing. |
| D-P18 | **Migration number:** the next free number after #452's migrations, taken at implementation time against `origin/main` and open PRs. Never fill a gap. | `000208` is already taken on main (`migrations/000208_bound_message_id_reservation_growth.*`), so the decision record's "#452 = 000208" is stale. #452's own D-P18 already says "next free number at or above 000208". |
| D-P19 | **Temporary grants:** pin `tempGrantAllow & (bits 18,19,20,33,34,35) == 0`, and assert that the grant writer stores exactly `tempGrantAllow`. | `tempGrantAllow = View \| Join \| Speak` (`internal/voice/temp_grants.go:24`), and the writer overwrites `allow` with that mask and `deny` with 0 (`:181-188`). The pin keeps any future widening a test failure. |
| D-P20 | **Capability flags.** PR 2 adds `"capabilities": {"voice_any_rank": true}` to both override list GETs (beside #452's `channel_scoped_management`) and to `GET /servers/{id}/roles`. PR 3 adds `"effective_permissions": true` to both override list GETs. | `GET /servers/{id}/roles` returns an object (`{"roles": …, "viewer": …}`, `internal/rbac/handlers.go:588-606`), so a field there is additive. Each flag ships with its first feature (`backend.md` § Client compatibility). |
| D-P21 | **Audit.** New action `voice_moderation_any_rank`, written post-commit and best-effort (the `auditVoiceMove` shape, `handlers.go:1900-1934`) whenever an action succeeded with `VoiceRank == Below`. Moves keep `voice_member_moved` and add `any_rank_used`. The new action joins the security-event allowlist (`internal/rbac/audit.go:86-92`). | `Below` always implies `checkHierarchy != nil`, so every any-rank move already writes a move row; only the field is new. |
| D-P22 | **Opt-in default for new grants.** When an admin turns on Mute, Deafen or Move (role switch on, or override set to Allow), its any-rank sub-toggle starts **off**. No preset carries bits 33-35. Only roles that already hold Move at upgrade time get bit 35 (D-P7). After the upgrade, every new Move grant is rank-checked unless the admin also turns on "Move any rank". | The lead's request: the flag is "optionally added to the permission". Starting it on would also add an MFA step-up to every ordinary Move grant on enforcing servers (bit 35 is in `dangerousGrantPermissions`, D-P2). Builder check Q1; Claude's call, recorded for the lead's review. |
| D-P23 | **Release ordering.** Security#71's SH PRs ship at least one release after #452 PR 1 and PR 2 (section 7.0). | A binary from before #452 has no override catalog check (the upsert binds only `gte=0`), so in a same-release overlap it would store `parent+sub` override rows and category copies without the step-up. One release of separation limits accepted consequence 5 to role writes. Builder check Q2; Claude's call. |
| D-P24 | **Catalog literals vs #120.** The `C_voice`, `C` and CHECK literals in the migration and the pin test are computed from `origin/main` at implementation time. Whichever of #120 and Security#71 lands second recomputes them, and its down migration restores the literal it found on main. | Same rule #452 uses for migration numbers (#452 D-P19). If #120's lobby bits are overridable and land first, hardcoded literals would refuse their rows. Builder check Q4; Claude's call. |
| D-P25 | **Parent removal clears the any-rank bit (L8 as amended).** When a role update (`UpdateRole` with `permissions` present) or an override upsert that updates an existing row carries an any-rank bit without its parent, and the stored value already holds that any-rank bit, the server clears that bit from the written value and saves. The write only narrows: the grant gate does not fire for the cleared bit, and the 200 body and the audit carry the final stored value. When the any-rank bit is not already stored (`CreateRole`, a new override row, or an update that newly adds the bit without its parent), the typed `sub_permission_without_parent` 400 still applies and nothing is written; one such bit refuses the whole write. The deny refusal (D-P5) is unchanged. Because the check needs the stored row, for `UpdateRole` and the upserts it runs inside the transaction after the route's verdicts and before its grant gate, not before any database read. It reads the stored value with the gate's own locking statement (`requireRoleUpdateGate`'s, `channelOverridePriorAllowQuery`, `categoryOverridePriorAllowQuery`) whenever the request carries a lone sub-bit, so the rule never depends on `dangerousGrantPermissions`. The verdicts before it evaluate the request as sent. The role subset check and the server-manager override check test the raw request, which holds every bit of the write, and #452 R5 can only shrink when an allow narrows, so those hold for the write too. #452 R4 compares against the stored row, so on the delegated path the bits the clear removes must also be bits the actor holds (`cleared &^ actorMasked == 0`, R4 on the written value); otherwise #452's byte-identical delegated 403, and nothing is written. Without that check a delegated manager holding 18 but not 33 could remove an `18\|33` grant by sending 33 alone, which R4 refuses when they send 0. The grant gate, the write, the audit and the 200 body use the cleared value. The "400 before any database read" guarantee still holds for `CreateRole`, for the deny refusal and for #452's catalog 400. | After the backfill a role holds `20\|35`. A released Desktop that preserves unknown bits sends bit 35 alone when an admin turns Move off, and the old L8 rule answered with a typed 400 that client cannot explain. The database CHECK (D-P6) forbids a stored lone sub-bit, so "the stored value holds the sub-bit" means its parent was stored too: the request is exactly a parent removal. The lead's call, 2026-11-28 (section 13). |

## 4. Disagreement adjudication

| # | Topic | System-engineer | Decision record or architect | Winner and reason |
|---|---|---|---|---|
| A1 | Self handling | "Self is refused on every route except a self-move", listed after "Owner actor: AtOrAbove" with no stated order. | Order fixed in D-P8: owner, then Administrator, then Self. | **Architect.** Read with Self first, the rule would stop the Owner unmuting themselves after an any-rank holder server-mutes them, and would change today's Administrator self behaviour. The security fix the system-engineer found (a non-admin self-unmute under "equal") is kept by step (3). |
| A2 | Disconnect and Revoke widen on upgrade | Lead must accept, or bit 35 gives Disconnect and Revoke no reach. | L14 and L15 are Proposed rows. | **Keep L14 and L15; accept the widening (D-P15).** It adds no new class of harm over today's unranked Move, and both alternatives break a binding row. Stated in release notes. |
| A3 | Strict to equal | Should be stated. | L2. | **Agreed; stated as D-P16.** |
| A4 | Administrators reach the Owner | Accept explicitly, or require an explicit bit for owner targets. | L1 + L6. | **Accept (D-P14).** "Bit 62 means every concrete bit" is the resolver's model (`MFAMask.Apply`, `Permission.Has`); an owner-only carve-out would be a second meaning of bit 62. The Owner can always undo the action. |
| A5 | Attribution in the inherited line | L20's "no attribution" contradicts the editor's "Allowed, from role Moderator". | L20 (lead, details Proposed) vs editor copy (design input to L19). | **L20 wins.** The decision row is more specific than the design artifact, and attribution needs a per-bit layer model that a member with several roles makes ambiguous (the trade-off record already dropped "Overrides role default" for that reason). Copy becomes "Allowed" / "Denied" / "Without this override: Denied" (section 7.4). A later coarse `source` map can be added to the response without breaking it. |
| A6 | #452 PR 3 removes the conferral arms | Raise with #452. | — | **System-engineer (D-P3).** |
| A7 | Migration number | "#452 = 000208" is stale. | — | **System-engineer (D-P18).** |
| A8 | Refuse an override deny of 33-35 | Proposed, unconfirmed. | — | **Adopt (D-P5).** |
| A9 | Stored garbage bits 33-35 in `roles` | Not raised. | Found by reading `UpdateRole`'s binding and #452 A1. | **Architect (D-P7 strip).** Without the strip, the parent CHECK could also fail the migration on such a row. |
| A10 | Draft `allow`/`deny` on the effective endpoint | Included. | — | **Drop (D-P13).** The client computes "with" exactly. |
| A11 | Category baseline line (SE Q4) | Role baseline only, or no line. | — | **Category endpoint, computed as a synced child would resolve** (section 7.3). A synced child's rows are copies of the category rows, so this is the value the category edit will actually produce, and it reuses the channel formula. |
| A12 | Where the role editor reads the capability (SE Q5) | Open. | — | **`GET /servers/{id}/roles`** (D-P20). |
| A13 | MFA scope (SE Q1) | Enforcing servers only (today's gate class). | L7 says "required to grant". | **Enforcing servers only (lead, 2026-11-28).** "Always" would be a new gate class stricter than the one guarding bit 62, and it would lock owners without MFA out of granting. The editor copy reuses Desktop's existing `MFA_NOTE` ("on servers that enforce MFA", `PermissionGrid.tsx:28`), which is correct for both kinds of server and for a delegated manager who cannot read the setting. |
| A14 | Hidden-channel deny for server mute (SE Q3) | Visible-only. | L11 + L12. | **Visible-only (D-P12).** L12 binds no presence leak, which settles it. |
| A15 | 403 body when the parent is held but the sub-bit is not | Not specified. | — | **The existing hierarchy body** (`errMsgHierarchyViolation`), the same answer a higher target gets today. Lacking the parent gives `errMsgInsufficientPerms`. Both depend only on the actor's own permissions in a visible scope, so the split leaks nothing, and Desktop can say which one happened. |

## 5. Invariants

| ID | Invariant | Enforced by |
|---|---|---|
| I1 | **Rank rule.** Mute, deafen (both kinds and their undo), move, disconnect and revoke on a target need the parent bit for an `AtOrAbove` target and `parent \| sub` for a `Below` target, in the deciding scope (D-P11), tested with `hasAllPerms`. `Self` is refused except the owner's and Administrators' self actions and a self-move. Kick, ban, timeout and role assignment are unchanged. | SH PR 2 |
| I2 | **Authorize before reveal.** Every refusal before `BeginTx` reads roles and overrides only, never voice state. Every refusal inside the transaction is on a channel the actor can VIEW. 403 bodies stay byte-identical to today's. Pool checks only refuse; a pool error falls through. | SH PR 2 |
| I3 | **A sub-bit never stands alone in storage.** A role or override `allow` carrying a sub-bit carries its parent; no override `deny` carries a sub-bit. 400 at the API (a parent removal clears the stored sub-bit instead, D-P25), CHECK in the database. | SH PR 1 |
| I4 | **A sub-bit without its parent confers nothing.** Every authorization tests `parent \| sub` together, so a sub-bit left standing after a deny of its parent in another row does nothing. | SH PR 2 |
| I5 | **MFA split.** Newly conferring bits 33-35 through a role write, an override allow or a category copy asks for a step-up on enforcing servers. Bits 33-35 are outside `DangerousPermissions`, so using them is never masked; they are inside `ConcretePermissions`, so an unenrolled Administrator keeps them through the expansion. | SH PR 1 |
| I6 | **No escalation.** The unchanged subset checks (server-manager override path, role writes, #452 R4 and R5 on raw values) cover bits 33-35: a holder of 18 without 33 cannot grant 33, and a delegated manager cannot give 33 to `@all` and gain it themselves. On the delegated path R4 is also checked on the value D-P25 writes, so a clear never removes a sub-bit the actor does not hold. | SH PR 1 (tests) |
| I7 | **Temporary grants never confer moderation bits** (D-P19). | SH PR 2 |
| I8 | **The migration changes no effective permission except Move's preservation.** After it, every role that held bit 20 holds bit 35; the strip removes bits nothing reads yet; override rows are unchanged. Behaviour changes (D-P14, D-P15, D-P16, L11) come from PR 2's code, not from the data change. | SH PR 1 |
| I9 | **Wire form.** Every bitfield crosses JSON as a decimal string. Desktop handles bits as `BigInt` and never passes a bit above 31 through a `Number` bitwise operator. | All PRs |
| I10 | **The effective endpoint shows nothing the caller could not already see.** Authorization runs before any target read. Values are raw and ANDed with the type set. Every input (role bitfields, which all members can list; this channel's override rows, which the caller can list; the owner) is already visible to an authorized caller. | SH PR 3 |
| I11 | **Client compatibility.** Responses only gain fields. The new 400s fire only for requests that add bits 33-35 to a row that does not store them, or that deny them, which no released client sends, except a stale re-send: a client loaded `20\|35`, another admin then turned the sub-bit off, and the client re-sends 35 alone (the typed 400; reloading and saving again succeeds). A released client that preserves unknown bits can remove a parent from a backfilled role or override: it re-sends the stored sub-bit alone, and the server clears it and saves (D-P25). | SH PR 1-3 |
| I12 | **Audit completeness.** Every successful voice action with `VoiceRank == Below` writes exactly one audit row; an `AtOrAbove` action writes none. | SH PR 2 |

## 6. Bits and catalogs

`S = AnyRankPermissions = bits 33 | 34 | 35` (new const in `internal/rbac/types.go`).

| Set | Bits | Hex | Decimal |
|---|---|---|---|
| `PermMuteMembersAnyRank` | 33 | `0x200000000` | `8589934592` |
| `PermDeafenMembersAnyRank` | 34 | `0x400000000` | `17179869184` |
| `PermMoveMembersAnyRank` | 35 | `0x800000000` | `34359738368` |
| `S` | 33-35 | `0xE00000000` | `60129542144` |
| Parent pairs (`18\|33`, `19\|34`, `20\|35`) | — | `0x200040000`, `0x400080000`, `0x800100000` | `8590196736`, `17180393472`, `34360786944` |
| `C_text` (text, bulletin), **unchanged** | 3, 10-15, 22, 24, 26, 27, 30 | `0x4D40FC08` | `1296104456` |
| `C_voice` after widening | #452's `C_voice` (`0x5D7FFA08`; #452 D-M12 dropped bit 10 from voice) plus 33-35 | `0xE5D7FFA08` | `61698210312` |
| `C = C_text \| C_voice` after widening (category set and CHECK set) | `C_voice` plus bit 10 | `0xE5D7FFE08` | `61698211336` |
| Channel catalog CHECK literal (`C \| bit 62`) | — | `0x4000000E5D7FFE08` | `4611686080125599240` |
| Voice-only `V = C_voice &^ C_text` (derived) | 9, 16-21, 28, 33-35 | `0xE103F0200` | `60402106880` |
| `ConcretePermissions` if #120 has **not** landed bits 31-32 | 0-30, 33-35 | `0xE7FFFFFFF` | `62277025791` |
| `ConcretePermissions` if #120 **has** landed 31-32 | 0-35 | `0xFFFFFFFFF` | `68719476735` |
| `ServerOnlyPermissions = ConcretePermissions &^ C` (without #120; #120 sets its own) | 0, 1, 2, 4-8, 23, 25, 29 | `0x228001F7` | `578814455` |
| `DangerousPermissions` (#452 value), **unchanged** | 0, 1, 3, 4, 7, 8, 14, 25, 30 | `0x4200419B` | `1107313051` |
| `dangerousGrantPermissions` after D-P2 | 4, 25, 33-35, 62 | `0x4000000E02000010` | `4611686078590484496` |
| `tempGrantAllow`, **unchanged** | 9, 16, 17 | `0x30200` | `197120` |

Pin rules (extend #452's pin test; rename `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B` to match the new literal):
- `S ⊆ C_voice`, `S & C_text == 0`, `S & DangerousPermissions == 0`, `S ⊆ ConcretePermissions`, `S ⊆ OwnerPermissions`.
- `ModeratorPermissions & S == 0`, `AdminPermissions & S == 0`, `OwnerPermissions & S == S`.
- `dangerousGrantPermissions & S == S`.
- `tempGrantAllow & (bits 18,19,20 | S) == 0`.
- `anyRankParent` maps exactly 33→18, 34→19, 35→20.
- The `MFAMask.Apply` comment's "undefined bits" range is updated to exclude every named bit.
- The `ConcretePermissions` literal is whichever row above matches main at implementation time (U2).

## 7. Design per PR slice

### 7.0 Slices and order

| Slice | Content | Stacks on | Parallel with |
|---|---|---|---|
| SH PR 1 | Bits, catalogs, parent rule, deny refusal, grant gate, migration | #452 PR 2 | SH PR 3 |
| SH PR 2 | Voice rank and scope, audit, temp-grant pin, ADR-0023 amendment, `voice_any_rank` flag | SH PR 1 | SH PR 3 |
| SH PR 3 | Effective-permissions endpoints, `effective_permissions` flag | #452 PR 2 | SH PR 1, PR 2 |
| Desktop PR | Constants, sub-toggle, inherited line, typed errors, rank-aware voice menus | Desktop#326 | Starts against the contracts here; merges after SH PR 2 and PR 3 are on main |

Release rule (D-P23): SH PR 1, PR 2 and PR 3 ship together, in a release **at least one release after** the one that carries #452 PR 1 and PR 2. During a blue-green overlap the old binary then already enforces #452's catalog, so it refuses bits 33-35 on override writes and category copies (section 8). Do not release SH PR 1 without SH PR 2: PR 1 alone is inert (stored sub-bits have no reader, and no client shows them because the capability flag is absent).

### 7.1 SH PR 1: bits, parent rule, grant gate, migration

#### Files
- `internal/rbac/types.go`: the three constants, `S`, `PermissionNames` entries, `ConcretePermissions`, `OwnerPermissions` (add 33-35), `VoiceChannelOverridablePermissions` (add `S`), the `Apply` comment.
- `internal/rbac/sub_permission.go` (new): `anyRankParent`, `subPermissionsWithoutParent(p Permission) Permission` (returns the sub-bits whose parent is missing), `subPermissionsInDeny(deny int64) Permission`, `resolveSubPermissionOrphans(requested, stored Permission) (write, invalid Permission)` and its in-transaction caller `resolveStoredSubPermissionOrphansTx` (D-P25), the two typed error writers.
- `internal/rbac/handlers.go`: the parent check in `CreateRole`; the deny check in `loadAuthorizedChannelOverride` and the category upsert loader, after #452 Stage A; the stored-row parent check (D-P25) in `UpdateRole` (when `Permissions != nil`) and both upsert transactions, after the verdicts and before the grant gate.
- `internal/rbac/role_gates.go`: `dangerousGrantPermissions` (D-P2).
- `internal/rbac/override_gates.go`: keep (or restore) both request-side arms (D-P3).
- `migrations/0002NN_voice_any_rank_permissions.{up,down}.sql` (D-P18).
- Tests: pin tests, handler tests, migration test (section 11).

#### Validation order on a write
1. `ShouldBindJSON` (existing `gte=0`, sign probe, decimal string).
2. #452 Stage A (`invalid_bits` outside `C`).
3. **New:** overrides: `subPermissionsInDeny(deny)` → 400; `CreateRole` only: `subPermissionsWithoutParent(permissions)` → 400.
4. Unchanged: authorization, #452 Stage B (bits 33-35 on a text or bulletin channel fail it with `invalid_bits`, after authorization), escalation.
5. **New**, inside the transaction, for `UpdateRole` (when `permissions` is present) and both upserts: `resolveStoredSubPermissionOrphansTx` (D-P25) clears a stored lone sub-bit or answers the parent 400; on #452's delegated path the cleared bits must be held (R4 on the written value).
6. Unchanged: the grant gate, the write.

Category sync and the voice-to-text type change need no new code: both mask with `C_text` for non-voice children (#452 §7.1), which removes 18 and 33 (and 19/34, 20/35) together, so the parent CHECK still holds.

#### Migration (up), one transaction
```sql
SET LOCAL lock_timeout = '3s';
LOCK TABLE roles, channel_permission_overrides, category_permission_overrides IN ACCESS EXCLUSIVE MODE;
-- 1. Strip bits that have no reader yet (D-P7). Overrides cannot hold them (#452 catalog CHECK).
UPDATE roles SET permissions = permissions & ~60129542144::bigint
 WHERE permissions & 60129542144::bigint <> 0;            -- RAISE NOTICE the count
-- 2. Keep Move behaviour (L15).
UPDATE roles SET permissions = permissions | 34359738368::bigint
 WHERE permissions & 1048576::bigint <> 0;                -- RAISE NOTICE the count
-- 3. Widen #452's four catalog CHECKs (names as #452 merged them, U4).
ALTER TABLE channel_permission_overrides
  DROP CONSTRAINT channel_permission_overrides_allow_catalog,
  DROP CONSTRAINT channel_permission_overrides_deny_catalog,
  ADD CONSTRAINT channel_permission_overrides_allow_catalog
    CHECK ((allow & ~(61698211336::bigint | 4611686018427387904::bigint)) = 0),
  ADD CONSTRAINT channel_permission_overrides_deny_catalog
    CHECK ((deny  & ~(61698211336::bigint | 4611686018427387904::bigint)) = 0);
ALTER TABLE category_permission_overrides
  DROP CONSTRAINT category_permission_overrides_allow_catalog,
  DROP CONSTRAINT category_permission_overrides_deny_catalog,
  ADD CONSTRAINT category_permission_overrides_allow_catalog CHECK ((allow & ~61698211336::bigint) = 0),
  ADD CONSTRAINT category_permission_overrides_deny_catalog  CHECK ((deny  & ~61698211336::bigint) = 0);
-- 4. Parent rule and no sub-bit in deny (D-P6). <col> is permissions / allow.
--    (<col> & 8589934592 = 0 OR <col> & 262144 <> 0)
--    AND (<col> & 17179869184 = 0 OR <col> & 524288 <> 0)
--    AND (<col> & 34359738368 = 0 OR <col> & 1048576 <> 0)
ALTER TABLE roles ADD CONSTRAINT roles_permissions_any_rank_parent CHECK (<parent rule on permissions>);
ALTER TABLE channel_permission_overrides
  ADD CONSTRAINT channel_permission_overrides_allow_any_rank_parent CHECK (<parent rule on allow>),
  ADD CONSTRAINT channel_permission_overrides_deny_no_any_rank CHECK ((deny & 60129542144::bigint) = 0);
ALTER TABLE category_permission_overrides
  ADD CONSTRAINT category_permission_overrides_allow_any_rank_parent CHECK (<parent rule on allow>),
  ADD CONSTRAINT category_permission_overrides_deny_no_any_rank CHECK ((deny & 60129542144::bigint) = 0);
```
- Do not touch #452's NOT VALID bit-62 CHECKs or the `>= 0` CHECKs.
- Never add `channels` to the lock (#452's deadlock note).
- All new CHECKs are VALID: after steps 1-2 no row can violate them.

#### Migration (down)
Same `lock_timeout` and lock. Drop the five D-P6 CHECKs. Strip `S` from `roles.permissions` and from both override `allow` columns (`deny` cannot hold it). Restore #452's four catalog CHECKs with `1568669192`. The file states what it cannot restore: every grant of 33 or 34, the backfill (harmless to an older binary, which ignores bit 35), and the step-1 garbage (never restored, the same rule #452 applies to bit 30).

#### API contract (PR 1)
Role writes (`POST /api/v1/servers/{id}/roles`, `PATCH /api/v1/servers/{id}/roles/{role_id}`), shape unchanged:
```json
{"permissions": "35383148160", "mfa_code": "123456"}
```
Override writes (`PUT /api/v1/channels/{id}/overrides`, `PUT /api/v1/categories/{id}/overrides`), shape unchanged (field names as today, U9):
```json
{"target_type": "role", "target_id": "8b1c…", "allow": "8590196736", "deny": "0", "mfa_code": "123456"}
```
New 400 bodies (decimal strings; the two parent bodies apply only when the sub-bit is not already stored, D-P25):
```json
{"error": "An \"any rank\" permission needs its parent permission in the same role", "sub_permission_without_parent": true, "invalid_bits": "8589934592"}
{"error": "An \"any rank\" permission needs its parent permission in the same override", "sub_permission_without_parent": true, "invalid_bits": "8589934592"}
{"error": "\"Any rank\" permissions cannot be denied", "sub_permission_deny": true, "invalid_bits": "8589934592"}
```
Unchanged bodies Desktop must also handle on these writes: #452's `invalid_override_bits` 400 (bits 33-35 on a text or bulletin channel), the grant gate's MFA errors from `mfaenforce.WriteError` (code required, code invalid, budget, `mfa_enrollment_required`), `errMsgCannotGrantPerms` (escalation), #452's byte-identical delegated 403 and its `permissions_synced` 409.

### 7.2 SH PR 2: rank-aware voice authorization

#### Files
- `internal/rbac/voice_rank.go` (new): `VoiceRank`, `VoiceRankTx` (D-P8), and a pool wrapper on `r.db` for the preamble. Server-qualified joins (`r.server_id = mr.server_id`), copied from `checkHierarchy`.
- Wherever #452 puts `mayHoldMoveSomewhere`: generalize to `mayHoldVoicePermSomewhere(bits)` (D-P10).
- `internal/voice/mod_authority.go`: `voiceModPreamble` replaces `requireHierarchy` with `parent`, `sub` and a `scope` (`scopeSession`, `scopeServer`, `scopeMove`, `scopeDisconnect`, `scopeRevoke`). A helper `voiceNeed(rank, parent, sub) (rbac.Permission, error)` returns `parent`, `parent|sub`, or `errVoiceModHierarchy` for `Self`. `filterAuthorizedSessionSpecsTx` and `requireActorVoiceChannelPermTx` take `(parent, need)` so they can return the hierarchy error when the parent is held and the sub-bit is not (A15). `authorizeMoveDestinationTx` and `authorizeMoveSourcesTx` take `need` instead of the fixed Move bit. `revalidateVoiceMoveAuthorityTx` gains `targetID` and recomputes rank and `need` inside the grant transaction.
- `internal/voice/handlers.go`: the routes below; `revalidateVoiceModAuthorityTx` becomes rank- and scope-aware; a new `refuseVisibleChannelDenyTx(ctx, tx, serverID, actorID, targetID, parent, need)` for the server routes (reads the target's channels with `findVoiceChannelsTx`, resolves the actor per channel with `resolveActorVoiceChannelTx`, skips hidden channels); the ADR comment block at `:1564-1574` is rewritten; `auditVoiceAnyRank` beside `auditVoiceMove`; `voiceMoveAudit` gains `anyRankUsed`.
- `internal/rbac/audit.go`: `voice_moderation_any_rank` in the allowlist.
- `internal/rbac/handlers.go`: `capabilities.voice_any_rank` on both override list GETs and on `ListRoles`.
- `docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md`: Decision 5 (section 10).

#### Route table

Every route keeps its path, its 400 checks and its success bodies. "Pool" is before `BeginTx` and reads no voice state. "Tx" is inside the effect transaction, after `LockServerVisibilityCapture` and `GuardFamilyTx`, uncached, on `tx`. `P` is the parent, `need` is `P` for `AtOrAbove` and `P|sub` for `Below`.

| Route | Pool | Tx |
|---|---|---|
| `POST /servers/{id}/voice/{userId}/user-mute`, `/user-deafen` (L10) | Self → existing 400 `errMsgCannotTargetSelf`. Membership. Rank. `mayHoldVoicePermSomewhere(P)` else 403 insufficient; if `Below`, `mayHoldVoicePermSomewhere(P\|sub)` else 403 hierarchy. **The server-scope `HasPermission(P)` is removed** (it blocked channel-granted Mute). | Membership; rank again. Capture specs; `filterAuthorizedSessionSpecsTx(P, need)`. The server-scope revalidation is removed. No spec left → existing 400 not-in-voice. |
| `POST` and `DELETE /servers/{id}/voice/{userId}/mute`, `/deafen` (L10, L11, L13) | Membership. Server-scope permissions contain `P` else 403 insufficient. Rank: `Self` → 403 hierarchy; `Below` and server scope lacks `sub` → 403 hierarchy. | Membership; `ResolveServerPermissionsTx` contains `need` (`hasAllPerms`); rank again. Then `refuseVisibleChannelDenyTx`: for each **visible** voice channel the target is in, the actor's channel permissions must contain `need`. Not in voice → server scope decides. Then the existing write and snapshot. |
| `POST /servers/{id}/voice/{userId}/move` (L15) | As #452 PR 2 (membership; destination pre-check after body parse). Self-move unchanged. Otherwise rank (`Self` cannot occur here); `preflightMoveDestination` requires View Voice, Join and `need`. | `revalidateMoveActorTx` plus rank. Destination stage and every visible source with `need`. Grant closure `revalidateVoiceMoveAuthorityTx(…, targetID, …)` repeats rank and `need`. `decision.crossed` keeps its `CheckHierarchyTx` meaning; `decision.anyRankUsed = rank == Below`. |
| `POST /servers/{id}/voice/{userId}/disconnect` (L14) | Membership. Rank: `Self` → 403 hierarchy. `mayHoldVoicePermSomewhere(Move)` else 403 insufficient; if `Below`, `mayHoldVoicePermSomewhere(Move\|35)` else 403 hierarchy. | Membership; rank again; `filterAuthorizedSessionSpecsTx(Move, need)`. |
| `/servers/{id}/voice/{userId}/temp-access` revoke (L14) | Membership. Rank: `Self` → 403 hierarchy. `preflightRevokeChannelScope` requires `need` on the named channel. | Membership; rank again; `requireActorVoiceChannelPermTx(Move, need)` on the named channel. |

Unchanged: kick, ban, timeout and role routes; `authorizeVoiceMod`'s remaining callers outside these routes, if any (U13); DM call routes.

#### Behaviour this produces (examples for tests)
- A moderator (Mute from role, no 33) mutes an equal-rank member: allowed. A higher member or the Owner: 403 hierarchy. With 33: allowed.
- A member with Mute only from an override on channel X (role without Mute) can session-mute a lower or equal member in X. `/mute` on the same member: 403 insufficient. A target in channel Y: 403 (visible Y without Mute) or not-in-voice (Y hidden).
- A channel deny of Mute on X: `/mute` of a member in X → 403; `/user-mute` → 403 (today's behaviour). Target in a hidden channel with a deny: `/mute` succeeds (D-P12).
- A server-muted non-admin moderator calls `DELETE /mute` on themselves: 403 hierarchy (regression lock). The Owner does it after being muted: 200.
- After the migration, a role that held Move can move, disconnect and revoke the Owner (bit 35).

#### Audit
`h.audit.Log(ctx, serverID, &actor, "voice_moderation_any_rank", "member", &target, metadata)` after a confirmed commit, best-effort, errors logged with a fixed message, never failing the response. Metadata:
```json
{"action": "server_mute", "channel_ids": ["…"], "target_is_owner": true, "permission": "8589934592"}
```
- `action` ∈ `server_mute`, `server_unmute`, `server_deafen`, `server_undeafen`, `user_mute`, `user_deafen`, `disconnect`, `temp_access_revoked`.
- `channel_ids`: visible channels only (never a hidden one).
- `permission`: the sub-bit as a `Permission`, so `auditMetadataForStorage` writes a decimal string.
- Moves: `voice_member_moved` gains `"any_rank_used": true|false`.

#### Capability (PR 2)
Both override list GETs gain `"voice_any_rank": true` inside the existing `capabilities` object; `GET /servers/{id}/roles` gains `"capabilities": {"voice_any_rank": true}`.

### 7.3 SH PR 3: effective-permissions endpoints (L20)

#### Routes
- `GET /api/v1/channels/{id}/overrides/effective?target_type=user|role&target_id=<uuid>`
- `GET /api/v1/categories/{id}/overrides/effective?target_type=user|role&target_id=<uuid>`

Read-only, same middleware and rate limiting as the matching list GET.

#### Order
1. Path ID parse (400), then the query: `target_type` ∈ {`user`, `role`}, `target_id` canonical UUID, else 400 `{"error": "Invalid target"}`. No database read yet.
2. Channel or category lookup (404, existing body).
3. Authorization, exactly as the matching list GET after #452 PR 2: channel = server-scope Manage Channels **or** channel-scope Manage Permissions (bit 30); category = server-scope Manage Channels. Refusal = the list GET's 403 body. **Nothing about the target is read before this step.**
4. Target lookup: a user must be a server member, a role must belong to this server; else 404 `{"error": "Target not found", "target_not_found": true}`.

#### Computation (no new precedence code)
`set` is `OverridablePermissionsForChannelType(type)` for a channel and `C` for a category.
- **User target T:** owner → `overrides_ignored: true`, both values `OwnerPermissions & set`. Raw role bits (`RawRolePermissions`) carry bit 62 → `overrides_ignored: true`, both values `set`. Otherwise `o := readChannelOverrides(q, server, T, ch)` (server-qualified), `without = channelOverrides{o.roleAllow, o.roleDeny, 0, 0}.apply(raw) & set`, `with = o.apply(raw) & set`.
- **Role target R:** `R.permissions` carries bit 62 → `overrides_ignored: true`, both values `set`. Otherwise `without = R.permissions & set` (the role's own baseline, L20), `with = ((R.permissions | row.allow) &^ row.deny) & set`, where `row` is R's override on this channel or zero.
- **Category:** the same formulas over `category_permission_overrides`, with a new aggregate query that mirrors `batchChannelOverrideQuery`'s predicate (server-qualified roles, `@all`). This is what a synced child resolves to before its type mask.
- Values are raw: no `MFAMask` (D-P13). The endpoint writes no cache entry.

The client derives a draft's effect exactly: for a member target, `with_draft = (without | draft.allow) &^ draft.deny`; for a role target, the same over the role baseline. That holds because the edited row is the last layer applied (`channelOverrides.apply`, `internal/rbac/resolver.go:394-399`).

#### Response
```json
{
  "target_type": "user",
  "target_id": "5f0e…",
  "overridable_permissions": "61698210312",
  "without_override": "34837887488",
  "with_override": "43427822080",
  "overrides_ignored": false
}
```
(Example: a member with the Moderator preset plus bit 35 on a voice channel, whose own override allows `18|33`.)

#### Capability (PR 3)
Both override list GETs gain `"effective_permissions": true` in `capabilities`.

### 7.4 Desktop PR (stacked on Desktop#326)

#### Constants (`utils/policy/permissions.ts`)
- `MUTE_MEMBERS_ANY_RANK = 1n << 33n`, `DEAFEN_MEMBERS_ANY_RANK = 1n << 34n`, `MOVE_MEMBERS_ANY_RANK = 1n << 35n`, and `ANY_RANK_PARENT: ReadonlyMap<bigint, bigint>`.
- Labels from L18. All arithmetic in `BigInt`; parse with the existing decimal-string parser. Never use `Number` bitwise operators on these values.
- Do not add bits 33-35 to the `MODERATOR_PERMISSIONS`/`ADMIN_PERMISSIONS` presets (D-P22). When a parent switch or Allow is turned on, its sub-toggle starts off (D-P22).

#### Sub-toggle (in-row, L9; from editor option A)
- Renders inside the parent row for Mute Members, Deafen Members and Move Members, below the description. Override editor: mounted only when the parent is Allow. Role editor: mounted only when the parent switch is on. Not rendered for text or bulletin channels (the voice group is absent there), or when the capability `voice_any_rank` is missing (role editor: from `GET /roles`; override editor: from the list GET).
- Control: the small switch (`role=switch`, 28x16), label "Mute any rank" (and so on), helper "Also act on members ranked above them, including the Owner." In the override editor the helper adds "Off follows the role; it never denies." Then the existing `MFA_NOTE` line ("Turning this on needs MFA confirmation on servers that enforce MFA.", `PermissionGrid.tsx:28`). It replaces the design's unconditional "Needs two-factor confirmation when you save" (A13).
- In the override editor, the Mute and Deafen parent rows add "In a channel this is a session mute or deafen only, not the server-wide one." (L10).
- Off clears the sub-bit from `allow`. It never sets `deny` (D-P5).
- When the parent leaves Allow (or its switch turns off), the draft sub-bit is cleared. If it was on, a polite live region says "Mute any rank turned off". On appearing it says "Mute any rank option available". Focus does not move. Expand is 150 ms on `grid-template-rows`, none under `prefers-reduced-motion`.
- Unknown bits from a newer server are preserved on save, as today.

#### Inherited line (L20)
- When the list GET carries `effective_permissions`, fetch the effective endpoint for the selected target; refetch after each save and on target switch.
- Inherit selected: "✓ Allowed" or "✕ Denied" from `without_override`. When both the parent and its sub-bit are allowed, append ", any rank".
- Allow or Deny selected: "Without this override: Allowed" or "…: Denied".
- `overrides_ignored`: one pane-level line, "Owners and Administrators are not affected by channel overrides.", and no per-row lines.
- Loading, an error, or no capability: "Inherited value unavailable". Never a guess, and no "from role X" (A5).

#### Typed errors (one sentence on what happened, one on what to do)
| Response | Message | UI |
|---|---|---|
| 400 `sub_permission_without_parent` | "Mute any rank needs Mute Members in the same role. Turn on Mute Members, then save again." (name the bits from `invalid_bits`) | Mark the rows; focus the first. Fires only when a save newly adds a sub-bit without its parent; turning a parent off clears its sub-bit on the server (D-P25). |
| 400 `sub_permission_deny` | "Any rank can't be denied. Turn it off instead." | Should not occur from this client; generic slot. |
| 400 `invalid_override_bits` | #452/Desktop#326 copy | Unchanged. |
| 403 grant-gate MFA (code required) | `DangerousActionStepUpDialog` with intro "Granting \"any rank\" needs your second factor." | Re-send the frozen payload, as `handleSaveRole` does (`RoleEditorPanel.tsx:218-224`). |
| 403 `mfa_enrollment_required` | "Granting this needs two-factor sign-in. Set it up in Account settings, then save again." | Link via `openVerificationSetup`. |
| 403 `errMsgCannotGrantPerms` | "You can only grant permissions you hold yourself. Remove Mute any rank, then save again." | Mark the row. |

#### Rank-aware voice menus (L17)
- New pure function `voiceActionReach(input) → {sessionMute, sessionDeafen, serverMute, serverDeafen, move, disconnect, revokeTemp}` in `utils/policy/`, unit-tested, used by `VoiceParticipantContextMenu.tsx` (replacing `:150-152`) and `EnforcementMenuItems.tsx`.
- Inputs: the viewer's server permissions, the viewer's channel permissions for the target's current channel (`fetchChannelPermissions`), the viewer block from `GET /roles` (`owner` or `max_role_position`), the target's roles and their positions, the owner ID, and the capability flag.
- Rank mirrors D-P8: viewer is owner → at or above; viewer holds bit 62 → below only for an owner target; self → hidden (as today); target is owner → below; else `viewerMax >= targetMax`.
- Needs mirror the route table: session actions use the channel permissions; server mute and deafen use server permissions **and** the channel permissions for the target's visible channel; move, disconnect and revoke use the channel permissions. `need = parent` or `parent | sub`.
- Without the capability flag (an older server), keep today's gating. When rank inputs are unknown, show the action and let the server decide.
- A 403 hierarchy body on a voice action shows "That member is ranked above you." A 403 insufficient body keeps today's message.

## 8. Rollout, upgrade backfill and operator experience

| Moment | What happens | What the operator sees |
|---|---|---|
| PR 1 boot | ACCESS EXCLUSIVE on three tables for a short time; strip, backfill, CHECK swap. A lock timeout (3 s) fails the boot with a dirty version. | Two `RAISE NOTICE` counts (stripped roles, backfilled roles). Recovery: `migrate -command=force -force-version=<N-1>`, then boot again (the 000144 recovery shape). |
| PR 1 + PR 2 running | Move holders keep moving anyone (bit 35). Equal-rank reach starts for mute, deafen, disconnect and revoke. Channel denies start to block the server mute. Move holders can now disconnect higher-ranked members and the Owner (D-P15). Administrators can now mute and deafen the Owner (D-P14). | Release notes list each change and how to narrow it: turn off "Move any rank" on a role to make Move rank-checked again. |
| Blue-green overlap (old = #452 PR 2 binary) | Old override writes with 33-35 → 400 `invalid_bits` (fails closed). Old role writes have no parent check: a lone sub-bit hits the CHECK → 500 (fails closed); `parent+sub` is written **without** the step-up (accepted for the overlap window only). Old voice routes keep today's rules and ignore bits 33-35. A role or server created through the old binary gets Move without bit 35, so after cutover it is rank-checked (narrower, fail-safe). | Admins who save roles through an old replica during the overlap may see a 500 for a lone sub-bit. That includes a Stable Desktop turning Move off on a backfilled role, since the D-P25 clear needs the new binary; retrying after cutover succeeds. Re-saving a narrowed role restores bit 35. |
| Current Stable Desktop (no Desktop#326) | Never adds bits 33-35. Where it preserves unknown bits it re-sends stored ones; turning a parent off then clears the sub-bit on the server (D-P25; new binary only, see the overlap row). Preserves unknown bits on override re-save (#452 I6). Role re-save preservation is U8. Menus keep server-scope gating; a refused move shows its existing error. | No change until Desktop updates. |
| Desktop with this PR, older server | No `voice_any_rank` → no sub-toggles; no `effective_permissions` → "Inherited value unavailable". | Nothing breaks. |
| Rollback past PR 1 | The down migration strips bits 33-35 and restores #452's literals. Grants of 33 and 34 are lost. | Run the down first; golang-migrate refuses an unknown version. |

Self-hosted operators: the upgrade notes (runbook path is #452's U9) say what the backfill does, that bits 33 and 34 start off everywhere, and that the migration takes a short exclusive lock.

## 9. Security considerations

### OWASP A01 (Broken Access Control)
- Reach is bounded by I1 on every route, decided again in the effect transaction without the cache.
- A sub-bit can only be granted by someone who holds it (I6), only beside its parent (I3), and on enforcing servers only with a step-up (I5).
- Self-unmute escapes stay closed (D-P8 step 3), including under "equal or lower".
- The rank check never changes the role structure: any-rank bits give no power over kick, ban, timeout, roles or channels.
- Temporary grants cannot carry moderation bits (I7).

### Presence leak (ADR-0023 authorize-before-reveal)
- Pool refusals read roles and overrides only (I2). The rank query and the over-approximation never touch voice state.
- In-transaction refusals happen only on channels the actor can VIEW, whose occupants the actor can already see. Hidden channels are dropped (D-P12).
- The effective endpoint authorizes before it reads anything about the target (I10).

### MFA
- Grant-time only, through the existing gate class (D-P2). Bits 33-35 never enter the use-time mask. An unenrolled Mute+33 holder on an enforcing server can still act on a higher member; an unenrolled Administrator keeps bits 33-35 through the expansion.

### Audit
- Every `Below` action is audited (I12) and raises the committed-audit security event.

### Escalation
- Unchanged subset checks cover bits 33-35. #452's R5 (no self-gain on raw values) stops a delegated manager granting 33 to `@all` or to their own role.

### Accepted consequences (each a recorded decision)
1. Equal-rank members can moderate each other in voice (D-P16).
2. Move holders gain any-rank Disconnect and Revoke on upgrade (D-P15). Lead accepted on 2026-11-28.
3. Administrators reach the Owner (D-P14). Lead accepted on 2026-11-28.
4. A deny on a channel the actor cannot see does not block a server mute (D-P12).
5. During the blue-green overlap, an old binary writes `parent+sub` on roles without the step-up. D-P23 keeps override writes and category copies out of this window.
6. Assigning a role that carries bits 33-35 is not gated (Manage Roles Assign stays ungated, and the owner-conferral check compares against `Apply(OwnerPermissions)`, which keeps bits 33-35, `role_gates.go:258-263`). L7 names role and override saves only.
7. Any-rank reach cannot be removed in one channel while the parent stays allowed there (L9).

### Reviewers
Changes under `internal/rbac/` and `internal/voice/` and the migration trip the protected-path hooks. ADR-0023 names `rbac-reviewer` and `security-reviewer`; dispatch both on SH PR 1 and PR 2, plus the migration reviewer on PR 1.

## 10. Docs to update (docs ship with the code that changes them)

| Slice | File | Change |
|---|---|---|
| PR 1 | `.claude/rules/domains/backend.md` § MFA-enforcement permission mask | Bits 33-35 are concrete and not dangerous; the new `ConcretePermissions` literal. |
| PR 1 | `.claude/rules/domains/backend.md` § permission bitfields pinned non-negative | Widened catalog literals, the parent rule and its parent-removal clear (D-P25), the deny refusal and both 400 bodies. |
| PR 1 | `.claude/rules/domains/backend.md` RBAC role-mutation escalation bullet | `dangerousGrantPermissions` now includes bits 33-35; the conferral arms are live again (D-P3). |
| PR 1 | `.claude/rules/domains/migrations.md` | Register entry for `0002NN`: lock order, strip, backfill, CHECK swap, new CHECKs, the lossy down. |
| PR 1 | `docs/api/openapi.yaml` | Role and override write 400s; the catalog text for overrides. |
| PR 1 | Self-hosted upgrade notes (#452 U9 path) | Backfill, lock, recovery. |
| PR 2 | `docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md` | **Decision 5**, after #452's amendment, in the ADR's existing in-place "Decision N" style: Move is no longer the hierarchy exception; the voice rank rule (D-P8, D-P9); the route table; the server-mute channel step (reversing Decision 3's "stay at server scope" bullet); the reviewer note ("multi-bit checks use `hasAllPerms`; `checkHierarchy` stays strict for kick, ban, timeout and roles"). |
| PR 2 | `.claude/rules/domains/backend.md` § Voice moderation authority | Replace "do not add a channel step to them" with the L11 rule; replace "`ServerMove` is the only `requireHierarchy=false` call" with the rank rule and `VoiceRankTx`; add the over-approximation and the audit action. |
| PR 2 | `docs/api/openapi.yaml` (voice routes from `:17705`; override and role GETs) | Rank rule per route, the 403 split (A15), the capability fields. |
| PR 3 | `docs/api/openapi.yaml`, `docs/api/README.md` | The two new routes and their errors; route counts (+2). |
| PR 3 | `CLAUDE.md` Key Counts (if the counts script covers routes) | Route count. |

Do not change any line that holds `[internal]` (see `.claude/rules/internal-placeholders.md`; `docs/api/openapi.yaml` has several). Run the check there before each push.

## 11. Acceptance criteria

Every slice meets the quality gate: **0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage on new code.** Integration tests run on real Postgres and Redis with `-race` and `-p 1`. Each authorization test is written as the attack it blocks.

### SH PR 1
- [ ] Pin tests hold every literal and rule in section 6, and fail when a new `Perm*` lacks a catalog decision.
- [ ] A role create carrying 33 without 18 returns the typed 400 with zero database statements; a role update, a channel override and a category override that add 33 without 18 to a row not storing 33 each return the typed 400 and write nothing; the same for 34/19 and 35/20.
- [ ] Parent removal (D-P25): a role storing `20|35` updated to `35` alone, and a channel or category override storing `18|33` upserted to allow `33` alone, each return 200 and store neither bit, with no step-up prompt on an enforcing server; the audit records the stored value. One sub-bit not already stored refuses the whole write. On #452's delegated path, a clear of a sub-bit the actor does not hold gets #452's byte-identical delegated 403 and writes nothing.
- [ ] An override `deny` carrying any of 33-35 returns the `sub_permission_deny` 400.
- [ ] On a text or bulletin channel, an allow of `18|33` returns #452's `invalid_override_bits` 400, and only after authorization.
- [ ] A direct SQL insert of a lone sub-bit, or a sub-bit in `deny`, violates the CHECK (23514) on each of the five columns.
- [ ] Category sync into a text child and a voice-to-text type change remove 18 and 33 together; the CHECK holds.
- [ ] Escalation: a holder of 18 without 33 who grants 33 (role or override) gets 403; a delegated manager who grants 33 to `@all` they belong to gets #452's R5 403.
- [ ] MFA: on an enforcing server, adding 35 to a role without a code gets the step-up error and with a code succeeds; an override allow of `18|33` behaves the same; a category upsert whose copy newly confers 33 on a synced child behaves the same; re-saving a role that already holds 35 does not prompt. On a non-enforcing server none prompts.
- [ ] Migration on real Postgres: stored 33/34 in `roles` are stripped; every role with bit 20 gains 35 and no other row changes; the CHECKs accept 33-35 on voice rows and refuse bit 36; down strips 33-35 and restores #452's literals with `pg_constraint` parity; the lock order is asserted through `pg_locks`.
- [ ] The PR 1 docs in section 10 are updated.

### SH PR 2
- [ ] `VoiceRank`/`checkHierarchy` parity property: for any actor and target, `checkHierarchy == nil` implies `AtOrAbove`, and `AtOrAbove` with unequal positions implies `checkHierarchy == nil`; `Self` occurs exactly when `checkHierarchy(actor, actor)` refuses.
- [ ] Equal and self: equal-rank session mute 202; higher or Owner target 403 hierarchy, and 202 with 33; non-admin `DELETE /mute` on self 403 hierarchy; Owner self-unmute 200.
- [ ] L10: Mute from an override on X only: `/user-mute` of a target in X 202, `/mute` 403 insufficient, a target in a visible Y 403.
- [ ] L11: a channel deny of Mute on X blocks `/mute` and `DELETE /mute` of a target in X. `TestServerMute_ChannelDenyMute_StillApplies` is inverted and renamed. A target in a hidden channel with a deny: 200. A target not in voice: 200.
- [ ] Reveal: for an actor without VIEW on H, every route answers a target in H byte-identically to an absent target; every pool refusal runs zero voice-state statements (statement trace).
- [ ] Move: without 35, moving a higher member is refused before `BeginTx`; a source with 20 but not 35 refuses a `Below` move; after the backfill, a Move role moves the Owner; the grant closure re-checks rank. Disconnect and Revoke behave the same.
- [ ] Temporary grant: the stored allow equals `tempGrantAllow`; the moved target gains no moderation bit.
- [ ] I4: a role with `18|33` and a channel user-deny of 18 cannot session-mute anyone in that channel.
- [ ] MFA: an unenrolled Mute+33 holder on an enforcing server acts on a higher member; an unenrolled Administrator does too.
- [ ] Audit: a `Below` action writes one `voice_moderation_any_rank` row (with visible `channel_ids` only) and emits the security event; an `AtOrAbove` action writes none; a `Below` move's row carries `any_rank_used: true`.
- [ ] Race: the actor loses 33 between the pool check and the transaction; the transaction refuses.
- [ ] Both override GETs and `GET /roles` carry `voice_any_rank`.
- [ ] ADR-0023 Decision 5 and the PR 2 docs are updated.

### SH PR 3
- [ ] A caller without the list GET's authority gets its 403, and no statement reads the target (statement trace).
- [ ] An unknown member or a role of another server returns the typed 404, only after authorization.
- [ ] An unenrolled target on an enforcing server returns the same values as an enrolled one.
- [ ] Owner and bit-62 targets return `overrides_ignored: true`.
- [ ] No value carries a bit outside the type's set; a text channel never returns bits 33-35.
- [ ] For a synced voice child and the same target, the channel endpoint's values equal the category endpoint's values ANDed with `C_voice` (the category set `C` keeps bit 10, which `C_voice` drops).
- [ ] The client formula `(without | allow) &^ deny` equals `with_override` for every stored row (property test).
- [ ] The PR 3 docs are updated.

### Desktop PR
- [ ] The sub-toggle mounts only when the parent is Allow (override) or on (role); hiding clears the draft bit and announces it; off never writes `deny`.
- [ ] No sub-toggle without `voice_any_rank` or on text and bulletin channels.
- [ ] A save request carries bits above 31 as exact decimal strings (asserted on the request body at the MSW seam).
- [ ] Each typed error in section 7.4 renders its message and marks the right row.
- [ ] The inherited line reads from the endpoint, shows "Inherited value unavailable" on error or without the capability, and never shows a source name.
- [ ] `voiceActionReach` is tested over the rank cases (owner, Administrator, self, owner target, equal, lower, higher) and over channel-only grants; the menus hide refused actions and keep today's gating on an older server.
- [ ] Visual check of the sub-toggle and the inherited line in every shipped theme, dark and light, with captures attached to the PR.

## 12. Unknowns for Phase 3

| ID | Question | Where to check |
|---|---|---|
| U1 | #452 PR 2's final names and placement: `mayHoldMoveSomewhere`, `preflightMoveDestination`, `skipServerScopePerm`, the revised `revalidateMoveActorTx`. | #452 PR 2 branch once it exists |
| U2 | Whether #120 has landed bits 31-32, which picks the `ConcretePermissions` literal and the `Apply` comment range. | `internal/rbac/types.go` on `origin/main` |
| U3 | The migration number. | `migrations/` on `origin/main` and open PRs |
| U4 | #452's catalog CHECK constraint names as merged. | #452 PR 1 migration |
| U5 | How `@all` is represented in `member_roles` and in override `target_id`, so the category aggregate matches `batchChannelOverrideQuery`. | `internal/rbac/resolver.go` (`batchChannelOverrideQuery`), role seeding |
| U6 | Whether Gin accepts `GET /:id/overrides/effective` beside the existing override routes without a wildcard conflict. | `internal/api/router.go` override route group |
| U7 | Whether the security-event route map (`internal/api/router.go:3478-3480`) must list the two new GET routes, and whether a completeness test enforces it. | that map and its tests |
| U8 | Whether current Stable Desktop's role editor preserves bits it does not know on re-save. If it strips them, a re-save drops bit 35 (narrowing only, fail-safe); release notes then say so. | Desktop `RoleEditorPanel.tsx` on the Stable tag |
| U9 | The exact override request field for the step-up code and the role list route's middleware. | `UpsertOverrideRequest` (`internal/rbac/handlers.go:~2300`), router |
| U10 | Where Desktop's `permissionStore` keeps the role list `viewer` block and member role IDs for `voiceActionReach`. | `stores/chat/permissionStore.ts`, member store |
| U11 | `findVoiceChannelsTx`'s signature and lock behaviour when called before the `server_members` UPDATE in `applyServerEnforcement` and in `ServerUnmute`. | `internal/voice/handlers.go:1155-1205`, `:1286` |
| U12 | Answered by the builder check: server creation seeds only `@all` with `BasePermissions` (`internal/servers/handlers.go:426-429`); no preset is seeded (D-P22). | — |
| U13 | Every remaining caller of `authorizeVoiceMod`/`authorizeVoiceModWith` and of `revalidateVoiceModAuthorityTx`, including DM paths, so the refactor changes only the five route families. | `grep -rn` in `internal/voice` |

## 13. Questions for the lead

None remain. The lead answered on 2026-11-28:

| Question | Answer |
|---|---|
| Does "MFA required to grant" (L7) apply only on servers that enforce MFA on dangerous actions, or always? | **Enforcing servers only**, the same gate class as granting Administrator (D-P2). |
| Move holders gain any-rank Disconnect and Revoke on upgrade (D-P15). Accept? | **Accept.** |
| Administrators reach the Owner (D-P14). Accept? | **Accept.** |
| After the backfill a role holds Move and Move any rank. A released Desktop that preserves unknown bits sends Move any rank alone when an admin turns Move off, and L8 answered with a 400 that client cannot explain. Refuse or clear? | **Auto-clear on parent removal** (D-P25; L8 amended). |

Equal-rank reach (D-P16) is the lead's own rule (L2). The builder check's other questions were settled as recorded calls: D-P22 (sub-toggle starts off), D-P23 (release ordering) and D-P24 (catalog literals vs #120).
