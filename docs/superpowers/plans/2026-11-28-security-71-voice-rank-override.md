# Voice any-rank sub-permissions (Security#71) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give Mute, Deafen and Move an opt-in "any rank" sub-permission (bits 33-35), make those controls plus Disconnect and Revoke Temporary Access reach "equal or lower" rank without it, and give the override editor a server-computed "without this override" value.

**Architecture:** Three Self-Hosted PRs. SH PR 1 adds the bits, the `inactive_any_rank` column with the split that keeps a set flag whose base permission is off out of every live value (LB, D-P4, D-P25), the Owner/Admin verdict on every write path that can change bits 33-35 (LA, D-P26), the wire merge (D-P31), bits 33-35 in the grant gate and the set-time step-up on merged values (D-P2, LD, D-P32), database CHECKs, the strip-and-backfill migration, and the pin that the upgrade across it stays stop-start (LG); it changes no voice route. SH PR 2 adds a voice-local `VoiceRankTx` (leaving `checkHierarchy` untouched), splits every voice check into "parent" and "rank need", adds the deny expansion (D-P29), the visible-channel deny step to the server mute, the any-rank audit row and the `voice_any_rank` capability. SH PR 3 adds two read-only effective-permissions endpoints and the `effective_permissions` capability. The Desktop half (spec §7.4) is a separate Desktop PR with its own plan and is out of scope here.

**Tech Stack:** Go control plane (`services/control-plane`, Gin, `database/sql`), PostgreSQL migrations (golang-migrate), Redis; tests on real Postgres and Redis with `testify` and `internal/testhelpers` (`stmthook` statement traces).

**Spec:** `docs/superpowers/specs/2026-11-28-security-71-voice-rank-override-design.md`. Read it with this plan; § numbers below refer to it. #452 PR 1 is SH #460, on `main` since 2026-11-29. #452 PR 2 is SH #477, open and still changing; this plan names #477 code by function and file, never by line. #452 names that are on neither cite the #452 plan (`docs/superpowers/plans/` of the #452 session).

## Global Constraints

**Bits and literals (spec §6), copied verbatim:**
- `PermMuteMembersAnyRank` = bit 33 = `0x200000000` = `8589934592`, wire name `mute_members_any_rank`, label "Mute any rank".
- `PermDeafenMembersAnyRank` = bit 34 = `0x400000000` = `17179869184`, `deafen_members_any_rank`, "Deafen any rank".
- `PermMoveMembersAnyRank` = bit 35 = `0x800000000` = `34359738368`, `move_members_any_rank`, "Move any rank".
- `S = AnyRankPermissions` = bits 33-35 = `0xE00000000` = `60129542144`.
- Parent pairs: `18|33` = `0x200040000` = `8590196736`; `19|34` = `0x400080000` = `17180393472`; `20|35` = `0x800100000` = `34360786944`. Parents: bit 18 = `262144`, bit 19 = `524288`, bit 20 = `1048576`.
- `C_text` (text, bulletin) **unchanged**: `0x4D40FC08` = `1296104456`.
- `C_voice` after widening = `0xE5D7FFA08` = `61698210312` (#452 D-M12 dropped bit 10 from voice). `C = C_text | C_voice` = `0xE5D7FFE08` = `61698211336`, unchanged by D-M12. Channel catalog CHECK literal `C | bit 62` = `0x4000000E5D7FFE08` = `4611686080125599240`. Voice-only `V = C_voice &^ C_text` = `0xE103F0200` = `60402106880` (derived, never its own literal).
- `ConcretePermissions`: `0xE7FFFFFFF` = `62277025791` if #120 has **not** landed bits 31-32; `0xFFFFFFFFF` = `68719476735` if it has (U2). Derived test literal `concreteMinusDangerous`: `0xE3DFFBE64` or `0xFBDFFBE64` respectively.
- `ServerOnlyPermissions` = `0x228001F7` = `578814455` (without #120). `DangerousPermissions` **unchanged** `0x4200419B` = `1107313051`. `tempGrantAllow` **unchanged** `0x30200` = `197120`.
- `dangerousGrantPermissions` after D-P2 = bits 4, 25, 33-35, 62 = `0x4000000E02000010` = `4611686078590484496`.
- #452's catalog literal that the down migration re-adds: `1568669192` (or whatever is on `main`, D-P24). Bit 62 = `4611686018427387904`.
- Split (D-P4): `inactive = p & (((^p >> 18) & 7) << 33)`, `live = p &^ inactive`; merge `live | inactive`. Examples: `34359738368` → live `0`, inactive `34359738368`; `34360786944` → live `34360786944`, inactive `0`; `8589934592` → live `0`, inactive `8589934592`.
- Verdict (D-P26): `changed = (requestMerged ^ storedMerged) & 60129542144`. Inactive CHECK (D-P6), per table: `(inactive_any_rank & ~60129542144::bigint) = 0` and `(inactive_any_rank & 8589934592 = 0 OR <col> & 262144 = 0) AND (inactive_any_rank & 17179869184 = 0 OR <col> & 524288 = 0) AND (inactive_any_rank & 34359738368 = 0 OR <col> & 1048576 = 0)`.
- Deny expansion (D-P29, SH PR 2): `d | (((d >> 18) & 7) << 33)`.
- 403 body (exact): `{"error":"Only the server owner or an Administrator can change \"any rank\" permissions","any_rank_requires_administrator":true,"invalid_bits":"<changed, decimal>"}`. Deny 400 body (exact): `{"error":"\"Any rank\" permissions cannot be denied","sub_permission_deny":true,"invalid_bits":"<decimal>"}`.

**Rules:**
- Bits 33-35 join `PermissionNames`, `ConcretePermissions`, `OwnerPermissions` and `VoiceChannelOverridablePermissions` (so `C`). Never `C_text`, `DangerousPermissions`, `ModeratorPermissions`, `AdminPermissions` or `BasePermissions` (D-P1, D-P22).
- **Literal rule (D-P24):** the `C_voice`, `C` and CHECK literals in the migration and the pin test are computed from `origin/main` at implementation time. Whichever of #120 and Security#71 lands second recomputes them, and its down migration re-adds the literal it found on main.
- **Migration number (D-P18):** the next free number after #452's migrations, taken at implementation time against `origin/main` and open PRs. Never fill a gap. `000208` is taken. Written `<N>` below.
- **MFA rule (L7, LD, LF, D-P2, A13, D-P32):** setting a sub-bit (role write, override allow) needs a step-up only on servers that enforce MFA on dangerous actions, whether its base permission is on or off. The gate compares merged values (`live | inactive`), so turning a base permission on or off never prompts, and neither does clearing a flag. Copying a category's rows onto synced children never prompts. Using one never does. Bits 33-35 never enter the use-time mask.
- **Owner/Admin rule (LA, LC, LE, LF, D-P26-D-P28):** only the Owner (`res.IsOwner`, `g.OwnerID`, or an unlocked `servers.owner_id` read) or an actor whose MFA-masked server-scope permissions (`ResolveServerPermissionsTx`, never a channel-scope value) hold `PermAdministrator` may change bits 33-35 on a role, a category's own rows or an unsynced channel's own rows, in either direction and in every base-permission state. Exempt: `DeleteRole`, channel deletion, temporary move grants, and every copy onto or removal of a synced channel's rows (category cascades, the sync-enable copy-in, synced moves and reorders, group delete). An unsynced channel's own rows that a sync enable or a sync-turning move or reorder would delete take the own-rows read. No type change takes the verdict: since SH #460 every type change is refused, so no strip and no type-change copy runs (D-P27). A change that re-enables type changes must take the own-rows read before the flip and re-apply D-P27. Anyone may change a base permission under today's rules; a set flag then takes effect or stops taking effect with it. Every subset check, #452 R4's final bits (masked after the supersession OR) and #452 R5's gain exclude S; for an assigner who is neither the Owner nor an Administrator, `AssignRole` counts the role's merged S and its override rows' merged S. An Administrator whose masked permissions carry bit 62 passes every role subset check (#477 Fix F) and is skipped on every channel by the per-channel `AssignRole` check (#477 Fix 1), by the lead's model of Administrator; Security#71's checks keep both passes (Claude's call). The hierarchy still applies, so such an Administrator writes or assigns only roles below their highest role. An MFA-masked Administrator is checked bit by bit against `ConcretePermissions &^ DangerousPermissions` (D-P28).
- **Validation order (§7.1, Claude's call):** on every route the route permission check answers first, the escalation check second and the Owner/Admin verdict third. On an enforcing server the route permission refuses an unenrolled Administrator with RS5's `mfa_enrollment_required`, unchanged from today (D-P26). `AssignRole` is the exception: its route permission, `ManageRolesAssign`, is outside the mask, so an MFA-masked Administrator reaches its subset checks and is checked bit by bit (Task 1.2's `adminMasked`).
- **Storage rule (D-P25):** no permission computation reads `inactive_any_rank`. Every write of a role `permissions` or override `allow` splits; every response and event merges (D-P31). The merged value is the flag state.
- **Wording (lead, 2026-11-28):** in code comments, docs, test names, commit messages and UI copy, describe the flag only as "the flag stays set; it takes effect only while its base permission is on in the same row". The spec's §13 historical note names the words not to use.
- **Release rule (D-P23, §7.0):** SH PR 1, PR 2 and PR 3 ship together, in the release that carries #477 (#452 PR 2) (U16, the lead, 2026-12-02). Do not release SH PR 1 without SH PR 2. No Self-Hosted release is cut from a `main` that holds #477 but not SH PR 2; the PR 1 and PR 2 descriptions say so.
- **Cutover rule (LG, §8):** the upgrade, and a rollback past SH PR 1, are stop-start: the deploy script stops the old control plane before the new one starts and migrates, so no old binary serves against the migrated schema. The blue-green rail's migration gate already refuses to overlap while a migration is pending (Task 1.9); never add a path that runs an older binary beside the migrated schema.
- **Stacking (§7.0):** SH PR 1 stacks on #452 PR 2 (`feature/channel-scoped-delegation`); SH PR 2 stacks on SH PR 1; SH PR 3 stacks on #452 PR 2 and is parallel with SH PR 1 and PR 2. Rebase each onto `main` when its base merges.
- **Branches:** SH PR 1 `feature/security-71-voice-rank-override` (carries the spec commit); SH PR 2 `feature/security-71-voice-rank-authz`; SH PR 3 `feature/security-71-effective-permissions`.
- **Authorization:** every multi-bit check on a server-scope value uses `hasAllPerms` (`internal/voice/mod_authority.go:89`), never `Permission.Has` (D-P9, I4). Every check on a channel-scope value uses `voiceChannelHasAll` (Task 2.2), `actorAdmin || (p&^PermAdministrator)&need == need`, so a legacy channel row allowing bit 62 never satisfies a voice check, while an actor whose raw role permissions carry bit 62 passes as today. `checkHierarchy` is never changed. Kick, ban, timeout and role routes are untouched.
- **Bodies:** every 403 stays byte-identical to today's. Parent held, sub-bit missing → `errMsgHierarchyViolation` (`{"error":"Cannot moderate a member with equal or higher role position"}`); parent missing → the existing insufficient-permissions body (A15).
- **Wire form (I9):** every bitfield crosses JSON as a decimal string. Responses only gain fields (I11).
- **Names from #452** that are not on `main` are cited as "#452 PR N (planned `X`)". Check each against the #452 PR 2 branch before use (U1, U4, U14); if #452 lands another name, use the landed name and keep the behaviour here.
- **Paths:** relative to `services/control-plane/` unless they start with `../../` (repo root: `docs/`, `.claude/`, `scripts/`). Line numbers are from the spec base `f7e7404a` and will move; find each spot by its symbol. #477 code is named by function and file only, because its head still moves.
- **Test runs:** from the repo root, `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres redis`. Run every `go test` from `services/control-plane` as `go test -race -p 1 -count=1 -tags integration …` (CI runs with `-tags integration`, `.github/workflows/build.yml:611`; several `internal/rbac` fixture files carry `//go:build integration`, so any new file using `rgFixture`, `ogFixture` or their helpers carries it too). `DATABASE_URL` falls back to `testdb.DatabaseURL()`'s dev DSN; a second worktree running tests at the same time sets its own database (`../../.claude/rules/domains/tests.md` § Test isolation). `REDIS_URL` is optional and must carry `//`. Never set `GOCACHE`, `GOMODCACHE` or `GOLANGCI_LINT_CACHE`.
- **Decoded JSON in tests:** never a single-return type assertion; use typed structs or `testhelpers.JSONField` (`scripts/check-no-single-return-json-assertion.sh`).
- **Public repo:** no competitor names and no private Hosted references in code, docs, commits or PR bodies. Never change a line holding `[internal]`; run the check in `../../.claude/rules/internal-placeholders.md` before each push. Backtick agent names (`` `rbac-reviewer` ``) in PR text.
- **Commits:** Conventional Commits, bare `type:` with no scope, ending with the session's co-author trailer. PR bodies reference the private tracker issue with `Refs`, never `Closes`.
- **Quality gate, every PR:** 0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage on new code.
- **Protected paths:** `internal/rbac/`, `internal/voice/` and the migration trip the hooks; get approval in the session. Reviewers: `rbac-reviewer` and `security-reviewer` on SH PR 1 and PR 2, plus the migration reviewer on SH PR 1 (§9).

## Review Focus

1. **A non-admin turns a base permission off and on in a client that preserves unknown bits.** After the backfill a role holds `20|35`; a Manage Roles holder without 35 unticks Move and sends `34359738368` alone, then ticks it again and sends `34360786944` (the same for an override holding `18|33`, including Allow → Deny → Allow). Expected (LB, LC, LD): 200 both times; the first stores live `0` and inactive `34359738368`, the second live `34360786944` and inactive `0`; every response shows the merged value; neither prompts for MFA on an enforcing server. Tests: `TestAnyRankInactive_RoleRoundTrip`, `TestAnyRankInactive_OverrideRoundTrip`, `TestAnyRankEscalation_NonAdminTogglesParentOnRoleStoring35` (Task 1.2), `TestAnyRankGate_BasePermissionToggleNeverPrompts` (Task 1.3).
2. **An inactive flag beside the same parent from another row.** Role A live `20`, role B with 35 in `inactive_any_rank`; or an override holding an inactive 33 beside a role granting 18. Expected (I13): no resolver entry point and no effective-endpoint value reports the sub-bit. Tests: `TestAnyRankInactive_NoCrossRowPairing` (Task 1.2), `TestEffectiveOverrides_Channel_InactiveFlagNeverPairs` (Task 3.2).
3. **An emitter that forgets the merge.** A new route or event returns a role or override with only the live column; a client then re-sends the flag as cleared and a non-admin gets a 403 for a change they never made. Expected: the census test fails. Tests: `TestWireMerge_EveryRoleAndOverridePayload`, `TestWireMerge_CensusCoversEveryEmitter` (Task 1.8).
4. **Stored garbage at upgrade.** A role holds `1<<35` without bit 20, or bit 62 without bit 20. Expected: bit 35 is stripped and not backfilled, so no parent-less row remains and the boot never fails on the new CHECK. Test: `TestMigration<N>_StripsStoredAnyRankBitsThenBackfillsMove` (Task 1.4).
5. **A category re-save whose copy would set S on synced children.** A Manage Channels holder who is not an Administrator re-saves a category row carrying `18|33` (its own S unchanged) over a voice synced child that lacks the row. Expected (LF): 200 with no step-up and no verdict, and the child holds the copy; a text child ends with no bit of S. A `categoryCopyFires` left over from #452 that still counted S would prompt here. Test: `TestAnyRankGate_CategoryCopyNeverPrompts` (Task 1.3).
6. **A target in a visible channel with a deny and also in a hidden channel.** Expected: the visible deny refuses the server mute (403), and on success paths the audit row lists only visible channels. Tests: `TestServerMute_TwoChannels_VisibleDenyRefuses` (Task 2.4), `TestAnyRankAudit_HiddenChannelNeverListed` (Task 2.6).
7. **The effective endpoint for a target with no row on the channel, or whose only row is a temporary move grant.** Expected: 200 (never 404) with `with_override == without_override` for no row; for the grant, `with_override == without_override | 197120` and the client formula holds. Tests: `TestEffectiveOverrides_Channel_UserTargetLayers` case 2 and `TestEffectiveOverrides_Channel_TemporaryMoveGrantIsTheUserLayer` (Task 3.2).
8. **A delegated manager supersedes a temporary move grant with a request that carries S.** M holds `459264` (`tempGrantAllow|1<<18`) on voice channel C but not 33, and upserts member T's move-grant row with allow `8590393856`. Expected (D-P26, D-P28): the any-rank 403 with `"invalid_bits":"8589934592"`, not #452's delegated 403, and T's row is still the move grant. The verdict runs once, in `decideDelegatedUpsertTx`, on the merged locked prior, and R4 masks S after the supersession OR. Tests: `TestAnyRankVerdict_DelegatedSupersessionRefused` (Task 1.2), `TestAnyRankEscalation_DelegatedSupersessionCarryingS` (Task 1.3).

## Execution notes

- **Approach (already chosen): Dynamic.** The executing-plans skill is the spine; for each task the orchestrator decides whether to implement inline or dispatch a subagent.
- **Test authoring goes to a separate test-writer dispatch.** In every TDD task, the "Write the failing test(s)" step and its failing run are a test-writer dispatch; the implementation steps go to the backend developer (Task 1.4's SQL to the database-migration role). Task 2.7 is tests only. This keeps #452's ownership split.
- **Phase 3 stacks on SH #477 (#452 PR 2).** All three slices stack on #477, which is open and still changing (the ninth amendment reviewed `ac5a3d5ff`). Start from `213c16981f393a7151cdfba1d989f538167b26e9`, its head on 2026-12-02, and rebase onto its final head before the PRs open. First resolve U1 (planned names), U2 (#120 bits 31-32), U3 (migration number), U4 (#452 constraint names) and the rest of U14 (that no move or reorder on #477's final head turns sync on) against that head and `origin/main`, and record the answers in the PR 1 description. Re-check every #477 function this plan names against the final head, including #452's per-channel `AssignRole` check: `roleChannelOverrideAllowsQuery`, `roleChannelConferredBits`, and `readRoleChannelConferralsTx`, which #477 `4e917c66` renamed to `readRoleChannelConferrals(ctx, q rowsQuerier, serverID, roleID)` so that the pooled pre-check `preCheckRoleChannelConferrals` can share it. The comparison and Fix 1's bit-62 skip now live in `roleChannelConferralsHeld`, which `requireRoleChannelConferralsHeldTx` and that pre-check both call. All of these are present at `dd2239f0`. The rename does not mean the check is gone. If the check is gone, stop and reopen U15. U15 is resolved, as amended by #477 Fix 1 and Fix F (§ Open items). Re-verify Fix 1, Fix F and Fix E and re-check the statement-count tests listed under § Open items, "#477 review-fix round". U16 is resolved: same release, no override backfill (§ Open items).
- **Task order in SH PR 1: 1.1, 1.4, 1.9, 1.2, 1.3, 1.6, 1.7, 1.8, 1.5.** Tasks 1.2 and later seed and upsert override rows carrying bits 33-35, which #452 PR 1's catalog CHECKs (`*_allow_catalog`, literal `1568669192`) refuse until Task 1.4 widens them, and they write `inactive_any_rank`, which Task 1.4 adds. Task 1.4 needs only Task 1.1's constants; Task 1.9 needs only Task 1.4's migration files. **Task order in SH PR 2: 2.1-2.8, 2.10, 2.9.**
- **Lead scope change of 2026-11-28 (LA-LE, then LF).** This plan replaces the earlier designs recorded in the spec's §13 historical note, including the second pass's cascade helpers. None of their helpers is written; if a branch already carries one, delete it in Task 1.2 (or Task 1.6 for the cascade helpers and their tests).
- **Parallelism.** SH PR 3 may run in parallel with SH PR 1-2. SH PR 2 starts after SH PR 1's Task 1.1 (it needs the constants) and needs Task 1.4's backfill statement for one test.
- Each PR is opened as a draft against its base branch by the orchestrator (Tasks 1.5, 2.9, 3.5).

## Open items

These are not decided. Each names who answers, the options and the evidence. The spec rows that depend on them point here (spec §12 lists the IDs).

### U15: #452's per-channel `AssignRole` check and an Administrator assigner without raw 35 (review finding A2), resolved and amended

- **Amended on 2026-12-02 by #477 Fix 1 and Fix F (spec §13, eleventh amendment).** The lead ruled on Fix 1: "The administrator bit is suppose to be an implicit 'I have all other bits' and bypasses other permission gates on purpose and by design." #477 Fix 1 skips, in the per-channel check (`requireRoleChannelConferralsHeldTx` at `213c1698`), every channel whose masked held set carries bit 62, and Fix F (the lead: "Yes, in #477") passes the role subset checks for an actor whose masked permissions carry bit 62. Claude's call: Security#71 follows. An Administrator whose masked permissions carry bit 62 gets 200 for every case below with no raw 35. An MFA-masked Administrator is checked bit by bit against `ConcretePermissions &^ DangerousPermissions`, which holds S (spec I5): 200 for every S case, and the escalation 403 for a role-target channel row allowing bit 30, which the mask withholds. The option (1) outcome below is superseded. Task 1.2 and Task 2.10 carry the amended cases.
- **Resolved on 2026-12-02 from #452's answer (#477 at `213c1698`). Claude's call: option (1) below, consistent with "no Administrator bypass is added" (spec D-P28, §13). Superseded by the amendment above.**
  - #452's check is bitwise. It refuses when `conferral.bits &^ held[channelID] != 0`, with the existing escalation 403 `{"error":"Cannot grant permissions you do not have"}`. A channel missing from `held` counts as 0 and refuses. The bits each row requires are `roleChannelConferredBits(allow) = allow &^ PermAdministrator`. The rows come from `roleChannelOverrideAllowsQuery` (`o.channel_id` and `o.allow` of role-target rows on the server's channels), and `readRoleChannelConferralsTx` scans them and drops deny-only rows.
  - `held` comes from `(*Resolver).ConferrableChannelPermissionsTx`, masked, with no exemption. The Owner gets `OwnerPermissions`, which holds S after Task 1.1. A base Administrator gets the raw role bits. Everyone else gets the base with the channel overrides applied and bit 62 dropped.
  - Outcome (option 1, superseded): an Administrator assigner keeps that check on the live allow. Without raw 35 they get 200 for an inactive 35 on the role, on a role-target channel row or on a category row, and for a live 35 on a category row that has no synced voice child. They get the escalation 403 for a live 35 on the role, on a role-target channel row or on a synced voice child's copy. With raw 35, every case is 200. Task 1.2's `TestAnyRankAssign_CountsOverrideRowFlags` carries these cases. In SH PR 2, Task 2.10 extends the check to `allow | inactive_any_rank` for an assigner who is neither the Owner nor an Administrator, and an Administrator keeps the live read.
  - Final-head check (review finding A1's dependency): confirm the check, its three names and Fix 1's skip on #477's final head. If the check is gone, SH PR 2 has nothing to extend: stop and reopen U15.
- **Original question, kept for the record:** does #452's per-channel `AssignRole` check (planned in #477 after `authorizeRoleMutationTx`; absent at `ac5a3d5ff`) exempt Administrators, or test with `Permission.Has`?
- **Question (as posed before the eleventh amendment; superseded by the amendment above):** spec §11 SH PR 1 ("`AssignRole` counts set flags") gives an Administrator assigner without raw 35 a 200 for a role whose only 35 is on a role-target channel or category override row, live or inactive. Spec D-P28 and §13 ("No Administrator bypass in the role guard") give an Administrator today's live-bit subset, with no new bypass. #452's per-channel check can make the two disagree.
- **Evidence:** `ResolveChannelPermissionsTx` and #477's `ChannelPermissionsWithCandidate` (`internal/rbac/resolver.go`) return an Administrator's raw base, masked, not the bit-62 expansion. So bit 62 adds no bit to a bitwise test; only `Permission.Has` treats bit 62 as every bit. Take Task 1.2's `admin` fixture (position 20, raw `PermAdministrator|ManageRoles|ManageRolesAssign|1<<18|1<<19|1<<20`, no 35). Target role R stores `0`, and its role-target row on voice channel C allows `34360786944`. A bitwise per-channel check with no Administrator exemption refuses 35 on C: the escalation 403, where §11 expects 200. A live 35 on a category row with a synced voice child gets the same, because the child's copy carries it. A live 35 on a category row with no synced voice child, or an inactive 35 anywhere, gets 200.
- **Options:**
  - (0) #452's check already exempts Administrators or uses `Has`. Nothing changes, and §11 stands.
  - (1) Administrators get #452's check unchanged, on the live allow only. This matches "an Administrator falls back to today's live-bit subset" and "no Administrator bypass is added". §11 then reads: without raw 35, 200 for an inactive 35 on the role, on a channel row and on a category row, and for a live 35 on a category row with no synced voice child; the escalation 403 for a live 35 on the role, on a role-target channel row, or on a synced child's copy; with raw 35, 200 for all. `TestAnyRankAssign_CountsOverrideRowFlags` (Task 1.2) gains those `admin` cases.
  - (2) Administrators get `&^ AnyRankPermissions` in #452's check, and §11 stands. This adds an S bypass to #452's check, so it needs the lead's call as well as #452's.
  - The review finding recommended (1). #452's answer rules out (0): the check is bitwise and has no Administrator exemption. (1) was chosen on 2026-12-02 and is superseded by the amendment above: #477 Fix 1 now skips every channel whose masked held set carries bit 62, and Security#71 keeps that pass (Claude's call, spec D-P28), so D-P28 no longer rules out an Administrator pass.
- **Affects:** spec D-P28, §11 SH PR 1, §13; plan Task 1.2 (`TestAnyRankAssign_CountsOverrideRowFlags`) and Task 2.10 (the per-channel read).

### U16: Move granted by an override row under #477 (review finding F3), resolved

- **Resolved by the lead on 2026-12-02: option (a).** #477 and SH PR 1-3 ship in one Self-Hosted release. No override row is backfilled, and Task 1.4's override snapshots stay identical. No Self-Hosted release is cut from a `main` that holds #477 but not SH PR 2; the PR 1 and PR 2 descriptions say so.
- **Question:** D-P7 backfills 35 into roles only. Its reason for leaving override rows alone is that on `main` before #477 a channel allow of Move does nothing. #477 changes that.
- **Evidence:** on #477, `ServerMove` (`internal/voice/handlers.go`) runs `voiceModPreamble` with `skipServerScopePerm` and no `requireHierarchy`; its pool step is `mayHoldMoveSomewhere`, and the header of `internal/voice/mod_authority.go` says a channel allow of Move Members authorizes the move. On `main`, the preamble's server-scope step and `revalidateMoveActorTx` require server-scope Move. D-P17 and D-P23 let SH PR 1-3 ship in the release that carries #452 PR 1 and PR 2 "or in a later one". In a release with #477 and without SH PR 1-2, a role-target row on voice channel X that allows `1048576` lets the role's members move any member, higher-ranked ones included. Under #477 a delegated manager who holds 20 on X may also write that row (R4). At SH PR 2 Move becomes rank-checked, and D-P7 gives 35 to roles only, so the same move of a higher-ranked member gets 403. Only the Owner or an Administrator can then add 35 to that row, through the verdict. This fails closed, but it contradicts goal 4 and L15 ("existing servers keep their behaviour"), and the spec records no reason for it.
- **Options:**
  - (a) #477 and SH PR 1-2 ship in one Self-Hosted release. No window exists, and no override backfill is needed. D-P23 and §7.0 tighten to "the release that carries #477", and the release notes say so.
  - (b) Separate releases stay allowed, and the migration backfills 35 into every channel and category override row whose `allow` holds 20. The parent is present, so the live CHECK passes, and the migration is exempt from the verdict. I8, the §11 migration criterion and `TestMigration<N>_StripsStoredAnyRankBitsThenBackfillsMove` (Task 1.4: override snapshots identical) change. Rows that a delegated manager holding only 20 wrote under #477 also gain any-rank Move.
  - (c) Accept the narrowing as accepted consequence 10: Move granted by a channel or category row under #477 narrows to equal or lower rank at SH PR 2. The release notes say how to widen it again.
- **Affects:** spec D-P7, D-P23, §7.0, I8, §9 (option c) and the §11 migration criterion; plan Task 1.4 and the release rule in Global Constraints.

### #477 review-fix round: Fix 1, Fix F and Fix E (rebase checks)

- **Status (2026-12-02):** #477's final head is not pushed. Fix 1 follows the lead's ruling, and Fix F follows the lead's answer "Yes, in #477"; Security#71 follows both (Claude's call, spec §13, eleventh amendment). I verified Fix 1, Fix F and Fix E at #477 `dd2239f0` (main merged in), and the names below are those at `dd2239f0`. #477 also added a refuse-only pooled per-channel pre-check, `preCheckRoleChannelConferrals` (`4e917c66`), which `AssignRole` runs after `preCheckRoleMutation` and before the transaction. It also added a raw probe resolver, `RawChannelPermissions` (`0fb16808`), which the bit 3 and bit 30 refusal probes use. If #477's head moves again, re-verify at the final head. If the final head names them differently, use the landed names and keep the behaviour in this plan.
- **Re-verify at #477's final head:**
  - Fix F: `authorizeCreateRoleTx` (`internal/rbac/handlers.go`), `preCheckRoleMutation` and `evaluateRoleGuard` (reached through `authorizeRoleMutationTx`, `internal/rbac/role_guard.go`) pass the bit-subset comparison when the actor's masked permissions carry bit 62. An MFA-masked Administrator is still compared bit by bit, the hierarchy still runs, and the owner on `CreateRole` stays bounded (#3407). Task 1.2 applies `&^ AnyRankPermissions` and the merged-S rule only where that pass does not answer.
  - Fix 1 (verified at `dd2239f0`): `roleChannelConferralsHeld` (`internal/rbac/handlers.go`) skips a channel whose masked held set carries bit 62. Two callers share that comparison: `requireRoleChannelConferralsHeldTx` (the transaction) and #477's pooled pre-check `preCheckRoleChannelConferrals`. Both take held from `(*Resolver).conferrableChannelPermissions` (`ConferrableChannelPermissionsTx` is its tx wrapper), which still drops override-derived bit 62 (pinned by the legacy bit-62 cases in Tasks 1.2 and 2.10). Task 2.10's merged read runs in both callers, only on the channels the skip leaves.
  - Fix E: `MaskFor` (`internal/rbac/types.go`) reads enrollment on every call, enforcing or not, and a non-enforcing server ignores a read error.
- **Statement counts (Fix E).** The statement count of a masked resolve changes on every server. Re-run each test below at the rebase. Each pins a statement count, a query's absence or a statement sequence on a path that resolves masked permissions. Each counts a statement class that the enrollment read is not, so each is expected to pass unchanged; a failure means Fix E moved or added a read on that path:
  - Task 1.2 `TestAnyRankVerdict_UpdateRoleRefusedBeforeBeginTx` (`pg_advisory_xact_lock`, `seen == 0`; the pooled pre-check calls `MaskFor`).
  - Task 1.2 `TestAnyRankAssign_CountsSetFlagWhateverBaseState`, the `adminMasked` `PermKick` case (`pg_advisory_xact_lock`, `seen == 0`; the pooled pre-check calls `MaskFor`).
  - Task 1.2 `TestAnyRankAssign_CountsOverrideRowFlags`, its statement trace (no `roleOverrideAllowsQuery` read; the guard resolves masked permissions).
  - Task 2.3 `TestUserMute_LosesAnyRankBeforeTx_Refused` (`pg_advisory_xact_lock`, `seen == 1`).
  - Task 2.7 `TestVoiceRankRoutes_PoolRefusalsReadNoVoiceState` (`voice_participants` and `voice_enforcement_sessions`, `seen == 0`).
  - Task 3.2 `TestEffectiveOverrides_Channel_UnauthorizedCallerRefusedBeforeTargetRead` (`ArmArg` on the target id: `seen == 0` for the refused member, `seen == 1` for the owner).
  - Task 3.3 `TestEffectiveOverrides_Category_UnauthorizedCallerRefusedBeforeTargetRead` (the same shape).
  - Not affected, because the pinned path resolves no masked permissions: `TestSubPermissionDeny400BeforeAnyDBRead` (Task 1.2), `TestUnsyncedChannelAnyRankTx_Matrix` (Task 1.6), `TestMayHoldVoicePermSomewhere` (Task 2.2) and `TestEffectiveOverrides_Channel_InvalidQueryIs400WithNoRead` (Task 3.2).
- **Affects:** spec D-P28, D-P29, §7.1, §7.2, §9, §10, §11, U15; plan Global Constraints, Tasks 1.2, 1.5 and 2.10, and the tests above.

---

## SH PR 1: bits, inactive-flag column, Owner/Admin verdict, grant gate, migration (§7.1)

Inert on its own: the bits have no reader until SH PR 2 (I8, §7.0).

### Task 1.1: Any-rank bits, catalogs and pin tests

**Files:**
- Modify: `internal/rbac/types.go` (const block `:24-72`, `OwnerPermissions` `:93`, `ConcretePermissions` `:106-111`, the `Apply` comment `:130-135`, `PermissionNames` `:185-216`)
- Modify: `internal/rbac/mfa_mask_test.go` (`:30-32`, `:54`, `:131-132`), `internal/servers/mfa_mask_list_servers_test.go` (`:20-24`)
- Modify: `internal/rbac/types_test.go` (#452 PR 1 planned `TestChannelOverridablePermissions_PinsCatalog`, `TestChannelTypeCatalogs_PinLiterals`, `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B`)
- Create: `internal/rbac/any_rank_pin_test.go` (`package rbac`), `internal/voice/temp_grant_allow_pin_test.go` (`package voice`)
- Modify: `internal/rbac/role_gates.go:40` (`dangerousGrantPermissions` gains `AnyRankPermissions`, D-P2, Step 3)
- Modify: `../../.claude/rules/domains/backend.md` § MFA-enforcement permission mask (`:453-470`)

**Interfaces:**
- Consumes: #452 PR 1 (planned) `TextChannelOverridablePermissions`, `VoiceChannelOverridablePermissions`, `ChannelOverridablePermissions`, `ServerOnlyPermissions`, `OverridablePermissionsForChannelType(channelType string) Permission`, `PermManageChannelPermissions = 1 << 30`.
- Produces: `PermMuteMembersAnyRank`, `PermDeafenMembersAnyRank`, `PermMoveMembersAnyRank Permission` (bits 33-35); `const AnyRankPermissions = PermMuteMembersAnyRank | PermDeafenMembersAnyRank | PermMoveMembersAnyRank`. All later tasks use these names. `role_gates.go`: `dangerousGrantPermissions = PermAdministrator | PermManageDevResources | PermManageCryptoRotation | AnyRankPermissions` = `0x4000000E02000010` (D-P2).

- [ ] **Step 1: Write the failing pin tests**

`any_rank_pin_test.go`:
- `TestAnyRankPermissions_PinLiterals`: `AnyRankPermissions == 0xE00000000`; the three bits equal `8589934592`, `17179869184`, `34359738368`; `PermissionNames` maps them to the three wire names.
- `TestAnyRankPermissions_PinCatalogRules`: `S&^VoiceChannelOverridablePermissions == 0`, `S&TextChannelOverridablePermissions == 0`, `S&DangerousPermissions == 0`, `S&^ConcretePermissions == 0`, `OwnerPermissions&S == S`, `ModeratorPermissions&S == 0`, `AdminPermissions&S == 0`, `BasePermissions&S == 0`; `VoiceChannelOverridablePermissions == 0xE5D7FFA08`, `ChannelOverridablePermissions == 0xE5D7FFE08`, `TextChannelOverridablePermissions == 0x4D40FC08`, `VoiceChannelOverridablePermissions&^TextChannelOverridablePermissions == 0xE103F0200`, `DangerousPermissions == 0x4200419B`; `MFAMask{Enforcing: true}.Apply(PermAdministrator)&S == S` (I5).
- `TestDangerousGrantPermissions_PinsAnyRank` (D-P2): `dangerousGrantPermissions == 0x4000000E02000010` and `dangerousGrantPermissions&AnyRankPermissions == AnyRankPermissions`.
- `TestAnyRankPermissions_ApplyCommentNamesNoNamedBit`: parse the `Apply` doc comment with `go/parser`, extract the "Undefined bits" range; it equals `31–32 and 36–61` without #120 (`36–61` with it), and no bit in it is in `PermissionNames`.

Existing pins: `mfa_mask_test.go:131-132` takes the U2 `ConcretePermissions` literal; `concreteMinusDangerous` (both files) takes the U2 value and comment; the row at `mfa_mask_test.go:54` uses `1<<40` instead of `1<<33`; rename #452's `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B` to `TestMaskLiterals_ConcreteE7FFFFFFF_Dangerous4200419B` (`…FFFFFFFFF…` with #120); in `TestChannelTypeCatalogs_PinLiterals`, `C_voice` becomes `0xE5D7FFA08`, `C` `0xE5D7FFE08` and voice-only `0xE103F0200`. `linked_chat_test.go:23` (`TestVoiceOnlyChannelPermissions_Literal`) becomes `0xE103F0200`.

`temp_grant_allow_pin_test.go` — `TestTempGrantAllow_CarriesNoModerationBits` (D-P19): `tempGrantAllow&(rbac.PermMuteMembers|rbac.PermDeafenMembers|rbac.PermMoveMembers|rbac.AnyRankPermissions) == 0` and `tempGrantAllow == 197120`.

- [ ] **Step 2: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ ./internal/servers/ ./internal/voice/ -run 'AnyRank|Mask|Catalog|PinsCatalog|TempGrantAllow_Carries'`
Expected: FAIL to compile, `undefined: AnyRankPermissions`.

- [ ] **Step 3: Implement the bits in `internal/rbac/types.go`**

Add the consts, `AnyRankPermissions` and the three `PermissionNames` entries; OR `S` into `ConcretePermissions`, `OwnerPermissions` and #452's `VoiceChannelOverridablePermissions`; the `Apply` comment's undefined range becomes `31–32 and 36–61` (or `36–61`). In `internal/rbac/role_gates.go`, OR `AnyRankPermissions` into `dangerousGrantPermissions` (D-P2); stage `role_gates.go` in Step 6.

- [ ] **Step 4: Run and confirm pass, then prove the catalog decision is enforced**

Run the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEveryPermConstIsNamedAndConcrete|TestMFAMask'`.
Expected: PASS. Then temporarily remove `PermMoveMembersAnyRank` from `ConcretePermissions`: `TestEveryPermConstIsNamedAndConcrete` and `TestChannelOverridablePermissions_PinsCatalog` both FAIL (§11 "fail when a new `Perm*` lacks a catalog decision"). Revert.

- [ ] **Step 5: Docs** — `backend.md` § MFA-enforcement permission mask: the U2 `ConcretePermissions` literal; bits 33-35 are concrete and not dangerous, never masked at use, kept by an unenrolled Administrator (I5).

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/types.go internal/rbac/role_gates.go internal/rbac/any_rank_pin_test.go internal/rbac/types_test.go internal/rbac/mfa_mask_test.go internal/servers/mfa_mask_list_servers_test.go internal/voice/temp_grant_allow_pin_test.go ../../.claude/rules/domains/backend.md
git commit -m "feat: add voice any-rank permission bits"
```

### Task 1.2: Inactive-flag split, wire merge helper, the Owner/Admin verdict, subset checks without S, and the deny refusal (D-P4, D-P5, D-P25, D-P26, D-P28)

**Files:**
- Create: `internal/rbac/sub_permission.go`, `internal/rbac/sub_permission_test.go` (`package rbac`), `internal/rbac/sub_permission_integration_test.go` (`//go:build integration`, `package rbac_test`)
- Modify: `internal/rbac/role_guard.go`: `roleGuardSelect` (`:182-195`; `roleGuardQuery` appends `FOR SHARE OF r` at `:199`) selects `r.inactive_any_rank` beside `r.permissions` into `roleGuardResult.InactiveAnyRank` (and `evaluateRoleGuard`'s Scan at `:408-411` gains it). Since #477 `dd2239f0`, both role subset checks end in a `subsetEscalationVerdict` call: `evaluateRoleGuard`'s `return res, subsetEscalationVerdict(actorPerms, conferredBits)` (`:490`) and `preCheckRoleMutation`'s `return subsetEscalationVerdict(actorPerms, conferred)` (`:340`). For `confersRequested`, each passes `int64(Permission(conferred) &^ AnyRankPermissions)` as that call's second argument (D-P28). Split each `return` so that a non-nil subset verdict returns first and the any-rank verdict runs after it. In `evaluateRoleGuard` (`:396`) that is after its owner short-circuit at `:452-454`. In its mirror `preCheckRoleMutation` (`:280`) that is after the owner branch at `:316-318`, on the masked `actorPerms` of `:333`. Each runs as `anyRankChangeVerdict(anyRankChanged(requested, mergeAnyRank(res.Permissions, res.InactiveAnyRank)), false, actorPerms)`. **`AssignRole` (RBACD 1, 2):** for `confersTargetRole` and an actor who is neither the owner nor `actorPerms.Has(PermAdministrator)`, the conferred value at `:335-338` (pre-check) and `:484-487` (guard), which each then passes to `subsetEscalationVerdict` with S kept, becomes `res.Permissions | res.InactiveAnyRank`, ORed with `roleOverrideAllows(ctx, q, serverID, roleID) & AnyRankPermissions` unless `AnyRankPermissions &^ actorPerms == 0`; the pre-check reads it on `h.db`, the guard on its transaction, and a failed read is a 500 in the guard and falls through in the pre-check. **#477 Fix F** (verified at `dd2239f0`) is `subsetEscalationVerdict(actorPerms Permission, conferred int64) error` in `override_gates.go`. It passes an actor whose masked permissions carry bit 62. It is called by `authorizeCreateRoleTx`, `preCheckRoleMutation`, `evaluateRoleGuard` and, through `overrideUpsertEscalationVerdict`, every override escalation check. Leave it unchanged. Apply the S exclusion to the `conferred` argument at each call site that is `confersRequested`, `CreateRole` or an override. Apply the merged-S rule to the `confersTargetRole` value before it is passed, only for an actor who is neither the owner nor `actorPerms.Has(PermAdministrator)`, so an Administrator pays no `roleOverrideAllowsQuery` read. Never put either rule inside `subsetEscalationVerdict`: `AssignRole`'s `confersTargetRole` calls share it and must keep counting S (`TestAnyRankAssign_CountsSetFlagWhateverBaseState`).
- Modify: `internal/rbac/role_gates.go`: `roleOverrideAllowsQuery` (`:214-223`) selects `o.allow | o.inactive_any_rank` in both arms (RS4 is unaffected: the masked owner set keeps S).
- Modify: `internal/rbac/handlers.go`:
  - The deny check in `loadAuthorizedChannelOverride` (`:2453`) after #452 Stage A (planned `invalidOverrideBits`/`respondInvalidOverrideBits`) and before `loadChannelOverrideServer`, and in `UpsertCategoryOverride` (`:3110`) after Stage A and before `getCategoryServerID`.
  - `authorizeCreateRoleTx` (`:921`) gains `ownerID` (`g.OwnerID` from `lockRoleGateTx`, `:872`). Leave its ManageRoles check as it is: `:939`, `!actorPerms.Has(PermManageRoles)` since #477 `e93088dc`. Its final `return subsetEscalationVerdict(actorPerms, requested)` (`:947`) becomes a call with `int64(Permission(requested)&^AnyRankPermissions)` whose non-nil result is returned. After that call it runs `anyRankChangeVerdict(anyRankChanged(requested, 0), userID == ownerID, actorPerms)` (stored = 0) and returns `anyRankRefusal` when the result is non-zero. `CreateRole` and `UpdateRole` map `anyRankRefusal` to the 403 after rollback.
  - `CreateRole`'s INSERT (`:898-904`) and `buildRoleUpdateClauses` (`:1268`) write `permissions = live` and `inactive_any_rank = inactive`; the role `UPDATE … RETURNING` (`:1062`) returns `inactive_any_rank` and the response role's `Permissions` is the merge.
  - `requireRoleUpdateGate` (`:1231-1242`) selects `permissions, inactive_any_rank` (`:1236`) and returns the merged stored value; it keeps passing the live column to `grantsDangerous` until Task 1.3. `updateRoleTx` (`:1162`) returns that value, `UpdateRole`'s `writeRole` closure (`:1086`) keeps it, and `auditRoleUpdate` (`:1319-1331`, called at `:1107`) writes it as `old_permissions` when `req.Permissions != nil`.
  - **Category upsert** (`upsertCategoryOverrideTx`): read the stored row with `categoryOverridePriorRowQuery` after the temporary-grant lock and before `requireOverrideGate`, keep its merge in `categoryOverrideWriteState.priorMerged`, run the verdict after `authorizeOverrideUpsertTx`'s escalation check with the `actorPerms` it returns, and write both columns.
  - **Channel upsert, server-manager path** (`upsertChannelOverrideTx`, when `authorizeChannelOverrideUpsertTx` returns `delegated == false`): read the stored row with `channelOverridePriorRowQuery` after `isSupersededTemporaryChannelGrant` and before `requireOverrideGate`, keep its merge in `channelOverrideWriteState.priorMerged`, and run the verdict there with the `actorPerms` that `authorizeChannelOverrideUpsertTx` now returns.
  - **Channel upsert, delegated path** (#477, review findings F1, B1, B3): run the verdict once, inside `decideDelegatedUpsertTx`, after `decideDelegatedOverride` and before that function's `requireOverrideGate`. Both callers reach it, the supersession branch and `stripDecideWriteDelegatedUpsertTx`, so one call covers both; put it nowhere else on this path. Call `requireAnyRankChangeTx(ctx, tx, serverID, userID, actorPerms, anyRankChanged(req.Allow, prior.allow))`, where `prior.allow` is that function's locked prior read, already merged (`override_delegation.go` below), and `actorPerms` comes from `ResolveServerPermissionsTx` on `tx`, resolved only when the changed S is not 0 (RBACD 7). Never pass the channel-scope value the branch resolves for #452's own checks. This path adds no `channelOverridePriorRowQuery` read. `decideDelegatedUpsertTx` sets `state.priorMerged` from the merged `prior.allow` it reads, so the audit's `old_allow` is right on this path too.
  - Every override upsert INSERT writes both columns (`… DO UPDATE SET allow = EXCLUDED.allow, deny = EXCLUDED.deny, inactive_any_rank = EXCLUDED.inactive_any_rank`): `channelOverrideInsertQuery`, which both channel paths share, and the category INSERT.
  - Each route maps `anyRankRefusal` to the 403 after rollback.
  - The audit metadata (`CreateRole`'s audit, `auditChannelOverrideWrite`, the category override audit) records merged values, and the override audits add `old_allow` from `state.priorMerged` (on the delegated path, from the merged prior read).
- Modify: `internal/rbac/override_delegation.go` (#477): `channelOverridePriorBitsSelect`, and so its `FOR UPDATE` form, and `channelOverridePriorRowPreCheckQuery` select `allow | inactive_any_rank` in place of `allow`; `readChannelOverridePriorBits` and `readChannelOverridePriorRowPreCheck` scan the same shape. R1 then compares merged values in the pool and in the transaction alike. R2, R3 and R4 give the same result either way, because `inactive_any_rank` holds only S and R4 masks S (Task 1.3); the locked read must be merged for the verdict (an unchanged re-save is never a change), and the pre-check read is merged so the two agree (Claude's call).
- Modify: `internal/rbac/override_gates.go` (review findings B6, F10): S leaves the override escalation check: `overrideUpsertEscalationVerdict` passes `int64(Permission(allow) &^ AnyRankPermissions)` to `subsetEscalationVerdict`. Since #477 `dd2239f0`, that one helper serves all three override sites: the pooled check in `authorizeOverrideUpsert` (`override_gates.go:121`), `authorizeOverrideUpsertTx` and `authorizeChannelOverrideUpsertTx`. Masking it there masks all three. Put the mask in `overrideUpsertEscalationVerdict` and never in `subsetEscalationVerdict`. The role checks share `subsetEscalationVerdict`, including `AssignRole`'s `confersTargetRole` check, and that check must keep counting S. `authorizeOverrideUpsertTx` (category) returns `(mfaenforce.Gate, Permission, error)` and `authorizeChannelOverrideUpsertTx` (channel) returns `(mfaenforce.Gate, Permission, bool, error)`; the `Permission` is the masked server-scope `actorPerms` from `resolveManageChannelsTx`, and 0 when `delegated` is true
- Modify: `../../.claude/rules/domains/backend.md` (pinned non-negative bitfields bullet `:414`; the RBAC role-mutation escalation bullet); `../../docs/api/openapi.yaml` (`/servers/{id}/roles` `:16753`, `/servers/{id}/roles/{role_id}` `:16939`, `/channels/{id}/overrides` `:3483`, `/categories/{id}/overrides` `:2565`)

**Interfaces:**
- Consumes: Task 1.1 constants; Task 1.4's widened catalog CHECKs and `inactive_any_rank` column; `UpsertOverrideRequest` (`handlers.go:2299`); `mfaenforce.Gate.OwnerID`; #452 PR 1 Stage A call sites; #452 PR 2's delegated decision (planned `delegatedOverrideDecision`).
- Produces (`sub_permission.go`):
  - `func splitAnyRank(p int64) (live, inactive int64)` — `inactive = p & (((^p >> 18) & 7) << 33)`, `live = p &^ inactive`. It is the one place the application pairs 33→18, 34→19, 35→20.
  - `func mergeAnyRank(live, inactive int64) int64` — `live | inactive`. Every response and event uses it (Task 1.8).
  - `func anyRankChanged(requested, stored int64) Permission` — `Permission(requested^stored) & AnyRankPermissions`; both arguments are merged values.
  - `func anyRankChangeVerdict(changed Permission, isOwner bool, actorPerms Permission) Permission` — returns `changed` when it is non-zero and the actor is neither the owner nor `actorPerms.Has(PermAdministrator)`; otherwise 0. Pure.
  - `type anyRankRefusal struct{ Invalid Permission }`; `func (e anyRankRefusal) Error() string`.
  - `func respondAnyRankRequiresAdministrator(c *gin.Context, invalid Permission)` — the exact 403 body in Global Constraints, `invalid_bits` via `strconv.FormatInt(int64(invalid), 10)`.
  - `func requireAnyRankChangeTx(ctx context.Context, tx *sql.Tx, serverID, actorID string, actorPerms, changed Permission) error` — nil when `changed == 0` or `actorPerms.Has(PermAdministrator)`; otherwise reads `SELECT owner_id FROM servers WHERE id = $1` on `tx` with no locking clause, nil for the owner, else `anyRankRefusal{Invalid: changed}`. It serves routes that hold no owner identity: #477's delegated upsert (this task) and the deletes and sync enable (Task 1.6). `actorPerms` is always the masked server-scope value from `ResolveServerPermissionsTx` (`resolveManageChannelsTx` returns it); a caller holding only channel-scope permissions, such as #452's delegated branch, resolves `ResolveServerPermissionsTx` on `tx` for the verdict, and only when `changed != 0` (RBACD 7).
  - `func rejectOverrideSubPermissionDeny(c *gin.Context, req UpsertOverrideRequest) bool` — masks `req.Deny` with `AnyRankPermissions`. When that is not 0 it writes the deny 400 and returns false.
  - `const channelOverridePriorRowQuery`, `const categoryOverridePriorRowQuery` — `SELECT allow, inactive_any_rank … FOR NO KEY UPDATE`, with the same arguments and lock as the gate's `channelOverridePriorAllowQuery` / `categoryOverridePriorAllowQuery` (`override_gates.go`), so they add no lock strength. The channel one serves the server-manager path only.
  - `type overridePriorRow struct{ allow, inactive int64 }`; `func readOverridePriorRowTx(ctx context.Context, tx *sql.Tx, query string, args ...any) (overridePriorRow, error)` — a missing row is all zero.
- Produces (`role_guard.go`): `roleGuardResult.InactiveAnyRank int64`.
- Produces (`handlers.go`):
  - `func (h *Handler) authorizeCreateRoleTx(ctx context.Context, tx *sql.Tx, serverID, userID, ownerID string, requested int64) error`.
  - `func (h *Handler) requireRoleUpdateGate(ctx context.Context, tx *sql.Tx, g mfaenforce.Gate, req roleUpdateTxRequest) (mfaenforce.Outcome, int64, error)` — the `int64` is `mergeAnyRank(permissions, inactive_any_rank)` of the stored row.
  - `func (h *Handler) updateRoleTx(ctx context.Context, tx *sql.Tx, req roleUpdateTxRequest, query string, args []interface{}) (Role, mfaenforce.Outcome, int64, error)` — the merged stored value, 0 when the request writes no permissions.
  - `func (h *Handler) auditRoleUpdate(c *gin.Context, serverID, userID, roleID string, req UpdateRoleRequest, priorMerged int64)`.
  - `channelOverrideWriteState.priorMerged int64` and `categoryOverrideWriteState.priorMerged int64`, set from `readOverridePriorRowTx`.
- #452 R4 and R5 inputs (applied in Task 1.3): R4's prior is the stored `allow | inactive_any_rank` (the merged delegated prior reads above), and its next is the merged request. R1's `changed` stays `next ^ prior`, unmasked. In `delegatedOverrideDecision` the R4 bits start as `changed`, take `proposed.allow | proposed.deny` when `supersedesTemporaryGrant` holds, and only then lose S: `r4Bits &^= AnyRankPermissions` (review findings F4, B2). R5's `actorRawAfter` uses the row's live half (`splitAnyRank(next)` live), and its gain is `&^ AnyRankPermissions`.
- Produces (`override_gates.go`): `func (h *Handler) authorizeOverrideUpsertTx(ctx context.Context, tx *sql.Tx, serverID, userID, tokenEpoch string, allow int64, confirm roleGateConfirm) (mfaenforce.Gate, Permission, error)` and `authorizeChannelOverrideUpsertTx(…) (mfaenforce.Gate, Permission, bool, error)`, each keeping #477's parameters.
- Bodies (§7.1, exact; `invalid_bits` via `strconv.FormatInt(int64(invalid), 10)`): the 403 and the deny 400 in Global Constraints.

- [ ] **Step 1: Write the failing unit tests** (`sub_permission_test.go`)
- `TestSplitAnyRank_Matrix`: `1<<33` → (`0`, `1<<33`); `1<<18|1<<33` → (`1<<18|1<<33`, `0`); `1<<19|1<<34` → (`1<<19|1<<34`, `0`); `1<<18|1<<34` → (`1<<18`, `1<<34`), a sub-bit beside the wrong parent; `1<<20|1<<35|1<<33` → (`1<<20|1<<35`, `1<<33`); `S` → (`0`, `S`); `ConcretePermissions` → (`ConcretePermissions`, `0`); `PermAdministrator|1<<34` → (`PermAdministrator`, `1<<34`); `0` → (`0`, `0`).
- `TestSplitMergeAnyRank_RoundTripProperty`: 10 000 values from `rand.New(rand.NewPCG(71, 25))`, non-negative: `mergeAnyRank(splitAnyRank(p)) == p`; `inactive &^ S == 0`; `((inactive >> 33) & (live >> 18) & 7) == 0`; the live half has no sub-bit without its parent.
- `TestAnyRankChangeVerdict_Matrix`: `changed = 0` → 0 for every actor; `changed = 1<<35` → `1<<35` for a non-admin, 0 for the owner, 0 for an actor holding `PermAdministrator`.
- `TestAnyRankChanged_MergedValues`: `anyRankChanged(1<<20|1<<35, 1<<35) == 0` (a base-permission toggle); `anyRankChanged(1<<20, 1<<20|1<<35) == 1<<35` (a clear).
- `TestRejectOverrideSubPermissionDeny_Matrix`: deny `1<<33` → false and the 400 with `"invalid_bits":"8589934592"`. Deny `1<<18` → true and no body. Deny `S|1<<18` → false and the 400 with `"invalid_bits":"60129542144"`.

- [ ] **Step 2: Write the failing integration tests** (`sub_permission_integration_test.go`; bodies compared with `rgSameJSON`; rows counted with `rgCount`)
Fixture: `mgr` holds `ManageRoles|ManageChannels|1<<18|1<<19|1<<20` (no bit of S, no bit 62) at position 10; target roles at position 5; `admin` holds `PermAdministrator|ManageRoles|ManageRolesAssign|1<<18|1<<19|1<<20` raw through a role at position 20, above the targets (`setupAdministratorAndTarget`, then that role rewritten by direct SQL), with no bit of S: its masked permissions carry bit 62, so #477 Fix F passes the role subset checks for it and Fix 1 skips it in the per-channel `AssignRole` check (D-P28); `adminMasked`, the same `admin` on a server that enforces MFA, not enrolled (`testhelpers.SetServerMFAEnforcement(t, db, server, true)`), whose mask strips bit 62 and expands it to `ConcretePermissions &^ DangerousPermissions`, so it is checked bit by bit, holds S (I5) and lacks bits 7 and 30; the owner. Seed stored rows with direct SQL that writes both columns.
- `TestAnyRankVerdict_RoleWrites_NonAdminRefused`: `mgr` `POST` a role `34360786944` → 403 with `"invalid_bits":"34359738368"`, no row; `PATCH` a role storing `1<<20` to `34360786944` (set) → 403, row unchanged; `PATCH` a role storing `34360786944` to `1048576` (clear) → 403, row unchanged; `PATCH` a role storing live `0`, inactive `34359738368` to `0` (clear a flag whose base permission is off) → 403, row unchanged. Bodies compared with `rgSameJSON`.
- `TestAnyRankVerdict_RoleWrites_OwnerAndAdministratorAllowed`: the owner and `admin` make each write above → 201 / 200, rows as sent after the split (`admin` holds no raw S: #477 Fix F passes the subset checks for it, and the verdict passes it, D-P28). The owner's `POST` of `34360786944` → 201, because `OwnerPermissions` holds S (Task 1.1) and the subset check excludes it; on an enforcing server it asks for the step-up first (Task 1.3).
- `TestAnyRankVerdict_UnenrolledAdministratorRefused`: `testhelpers.SetServerMFAEnforcement(t, db, server, true)`, `admin` not enrolled → the role `PATCH` set and the voice channel override upsert set each get RS5's `mfa_enrollment_required` body (`stepup.EnrollmentRequired()`) from the route permission, unchanged from today, because Manage Roles and Manage Channels are in `DangerousPermissions`; nothing written.
- `TestAnyRankVerdict_UpdateRoleRefusedBeforeBeginTx` (F3): the `mgr` set case through a router pool from `stmthook.Open` armed `[]string{"pg_advisory_xact_lock"}` → the 403 and `seen == 0` (the pooled pre-check answered).
- `TestAnyRankVerdict_EscalationAnswersFirst` (§7.1 order): take `x` as the lowest set bit of `VoiceChannelOverridablePermissions &^ AnyRankPermissions &^ mgrPerms` (`p & -p`) in the test. `mgr` `POST` a role `x|34360786944`, `PATCH` a role storing `1<<20` to `x|34360786944`, and upserts a voice channel row and a category row with allow `x|8590196736` → each `{"error":"Cannot grant permissions you do not have"}`, never the any-rank body; nothing written.
- `TestAnyRankVerdict_OverrideUpserts`: both routes (voice channel; category with a voice synced child), `mgr`: a new row `allow:"8590196736"` → 403; a row storing `8590196736` upserted to `allow:"262144"` → 403, row unchanged; the same row upserted to `allow:"8590262272"` (`18|33|16`, S unchanged) → 200. The owner and `admin` → 200 for each.
- `TestAnyRankVerdict_DelegatedManagerRefused`: a delegated manager (channel bit 30 only) who holds `18|33` in the channel sets allow `8590196736` on a role-target row below them → the any-rank 403, not #452's delegated 403; nothing written.
- `TestAnyRankVerdict_DelegatedSupersessionRefused` (review finding B1; the verdict in `decideDelegatedUpsertTx` on the supersession branch): delegated manager M (channel bit 30 on voice channel C, no server-scope bit 3, not an Administrator) whose channel permissions on C hold `8590393856` (`tempGrantAllow|1<<18|1<<33`); member T ranks below M and holds a temporary move grant on C (`allow 197120`, `deny 0`, `inactive_any_rank 0`, `is_temporary`, `temporary_reason 'move_granted'`). M upserts T's row with allow `"8590131712"` (`197120|1<<33`) → `{"error":"Only the server owner or an Administrator can change \"any rank\" permissions","any_rank_requires_administrator":true,"invalid_bits":"8589934592"}`, compared with `rgSameJSON`; T's row is unchanged, still the move grant. M holds every bit R4 tests, so R4 passes whatever its mask placement, and only the verdict can answer.
- `TestAnyRankVerdict_ChannelScopeAdministratorIsNotAdministrator` (RBACD 7): a delegated manager (channel bit 30 only) whose own user row on the channel allows bit 62, seeded as a legacy row from before #452's NOT VALID `*_no_admin` CHECK (in one committed transaction: drop that CHECK, insert the row, re-add it `NOT VALID` with #452's definition, U4), sets allow `8590196736` on a role-target row below them → the any-rank 403; nothing written.
- `TestAnyRankAssign_CountsSetFlagWhateverBaseState` (RBACD 1, D-P28): an assigner with `ManageRolesAssign|1<<20` (no 35, not admin) assigns a role below storing live `34360786944` → 403 `{"error":"Cannot grant permissions you do not have"}`; a role storing live `0`, inactive `34359738368` → the same 403; no `member_roles` row in either case. An assigner who also holds `1<<35` and the owner → 200 for both roles. `admin` (no raw S) → 200 for both roles (#477 Fix F; the U15 option-1 call gave the live one the escalation 403). `adminMasked` → 200 for both, because its masked set holds S (I5); for a role below storing live `128` (`PermKick`, which the mask withholds) → the escalation 403 and no `member_roles` row, while `admin` gets 200 for that role (Fix F). That refusal also runs through a router pool from `stmthook.Open` armed `[]string{"pg_advisory_xact_lock"}` → the 403 and `seen == 0`: the pooled pre-check must answer it on the masked value (#3453), because a pass keyed on the raw `ActorBasePermissions` would let the request into the transaction, where only the guard refuses it.
- `TestAnyRankAssign_CountsOverrideRowFlags` (RBACD 2): the same assigner; a role storing `0` whose role-target voice channel row stores live `0`, inactive `34359738368` → 403; one whose category row stores `34360786944` → 403; one whose channel row stores `1048576` only → 200. The server clause is not redundant (review finding A1, T2b): the same assigner, whose own user row on that voice channel allows `34360786944`, assigns the role whose row there stores live `0`, inactive `34359738368` → still 403, no `member_roles` row. An assigner holding `1<<35` → 200 for each. Administrator cases (U15, amended: #477 Fix 1 skips every channel whose masked held set carries bit 62): `admin` (no raw 35) → 200 for a role whose only 35 is inactive on a role-target voice channel row (live `0`, inactive `34359738368`), on a category row (live `0`, inactive `34359738368`) or on a category row over a synced voice child that holds the copy (live `0`, inactive `34359738368`), for a role whose category row stores live `34360786944` with no synced voice child, for a role whose role-target voice channel row stores live `34360786944`, and for a role whose category row stores live `34360786944` over a synced voice child that holds the copy (the U15 option-1 call gave the last two the escalation 403). `adminMasked` → 200 for each of those six, because its masked set holds S (I5). Bitwise control: a role storing `0` whose role-target voice channel row allows `1073741824` (bit 30, which the mask withholds) → `adminMasked` gets the escalation 403 `{"error":"Cannot grant permissions you do not have"}` and no `member_roles` row; `admin` gets 200 (Fix 1). Legacy channel-scope bit 62 (D-P9, RBACD 7): the non-admin assigner (`ManageRolesAssign|1<<20`) whose own user row on voice channel C is a legacy row allowing only `4611686018427387904` (bit 62), seeded as in `TestAnyRankVerdict_ChannelScopeAdministratorIsNotAdministrator`, assigns a role storing `0` whose role-target row on C allows `1073741824` → the escalation 403 `{"error":"Cannot grant permissions you do not have"}` and no `member_roles` row: #477 Fix 1 keys on `ConferrableChannelPermissionsTx`, which drops an override's bit 62, so C is not skipped. The role-level `admin` cases are in `TestAnyRankAssign_CountsSetFlagWhateverBaseState`. The statement trace runs with an assigner holding all of S live (`ManageRolesAssign|1<<18|1<<19|1<<20|S`, S = `60129542144`, parents included so the role meets the live CHECK): 200 for each and no `roleOverrideAllowsQuery` read, because the read is skipped only when `AnyRankPermissions &^ actorPerms == 0`. The trace arms `COALESCE(BIT_OR(allow), 0) FROM (`, which only `roleOverrideAllowsQuery` carries: its `WHERE o.target_type = 'role' AND o.target_id = $1 AND c.server_id = $2` also appears in `roleChannelOverrideAllowsQuery`, which runs on every `AssignRole` (twice since #477 `dd2239f0`, pool pre-check and transaction).
- `TestAnyRankEscalation_NonAdminTogglesParentOnRoleStoring35` (D-P28, Review Focus 1): `mgr` (`ManageRoles|1<<20`, no 35, not admin) on a role below storing `34360786944`: `PATCH` `34359738368` → 200; `PATCH` `34360786944` → 200; `PATCH` `34360786944|PermSendMessages` with `mgr` holding `PermSendMessages` → 200. Without D-P28 each answered `{"error":"Cannot grant permissions you do not have"}`.
- `TestAnyRankEscalation_HolderOf18Without33GetsVerdict`: role `ManageRoles|ManageChannels|1<<18` above the target; creating a role `1<<18|1<<33` and a channel override allow `1<<18|1<<33` each → the any-rank 403 with `"invalid_bits":"8589934592"`, not the escalation 403; no row written.
- `TestAnyRankInactive_RoleRoundTrip` (Review Focus 1): role storing `34360786944`; `mgr` `PATCH {"permissions":"34359738368"}` → 200, SQL `permissions = 0`, `inactive_any_rank = 34359738368`, body `role.permissions == "34359738368"`; then `PATCH {"permissions":"34360786944"}` → 200, SQL `34360786944` and `0`. The two `role_updated` audit rows carry `old_permissions` / `new_permissions` `"34360786944"` → `"34359738368"` and back.
- `TestAnyRankInactive_OverrideRoundTrip`: channel and category rows storing `8590196736`; `mgr` upserts allow `8589934592` deny `0` → live `0`, inactive `8589934592`; allow `8589934592` deny `262144` (parent Deny) → live `0`, inactive `8589934592`, deny `262144`; allow `8590196736` deny `0` → live `8590196736`, inactive `0`. Each 200, each body `allow` equal to the request, each audit row's `old_allow` the previous merged value.
- `TestAnyRankInactive_OwnerSetsFlagWithBaseOff` (LE): the owner `POST` a role `34359738368` → 201, live `0`, inactive `34359738368`, body `"34359738368"`; the owner upserts a voice channel row allow `8589934592` → 200, live `0`, inactive `8589934592`.
- `TestAnyRankInactive_NoCrossRowPairing` (I13, Review Focus 2): member `m` with role A live `1<<20` and role B live `0`, inactive `34359738368`: `GET /servers/{id}/permissions`, `GET /channels/{voice}/permissions`, `ResolveServerPermissionsTx`, `ResolveChannelPermissionsTx` and `GetEffectivePermissions` all have bit 20 and not bit 35. Then `m`'s user row on the voice channel storing live `0`, inactive `8589934592` beside a role granting `1<<18`; then a role holding an inactive 33 beside a user row allowing `1<<18`: channel values have 18 and not 33. The effective endpoint's case is Task 3.2's.
- `TestSubPermissionDeny_Refused`: both override routes, `deny` of each sub-bit (`allow:"0"`) → the deny 400; `deny` = `S` → `"invalid_bits":"60129542144"`; no row written.
- `TestSubPermissionDeny400BeforeAnyDBRead`: reuse #452 PR 1's planned `TestUpsert400BeforeAnyDBRead` harness, or a `stmthook.Open` pool armed `Arm([]string{""}, nil, errStatementIssued)`: both override routes with `allow:"0"` and deny `8589934592`, random nonexistent channel and category IDs → the deny 400 and `hook.Report()` `seen == 0`.
- `TestSubPermission_TextAndBulletinChannelRefuseAfterAuthorization`: on a text channel and a bulletin channel (insert `type = 'bulletin'`), `allow` `8590196736`: a member without Manage Channels or channel Manage Permissions → the existing 403 body (not 400); the owner → #452's `{"error":"Override contains permissions that cannot be set on a channel","invalid_override_bits":true,"invalid_bits":"8590196736"}`.

- [ ] **Step 3: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'SplitAnyRank|SplitMerge|AnyRankChangeVerdict|AnyRankChanged_MergedValues|SubPermission|AnyRankVerdict|AnyRankInactive|AnyRankEscalation_(NonAdminToggles|HolderOf18)|AnyRankAssign'`
Expected: unit tests fail to compile; integration tests get the escalation 403 or 200/201 where the any-rank 403 is expected, and the round trips find a lone sub-bit refused by the live CHECK (500). `TestAnyRankVerdict_UnenrolledAdministratorRefused` already passes (a regression lock).

- [ ] **Step 4: Implement `sub_permission.go` and the call sites** — both loaders check `req.Deny` before any `h.db`, `h.redis` or `chargeRoleGate` call. The split is pure and runs where the value is bound: `CreateRole`'s INSERT, `buildRoleUpdateClauses` (two clauses, `permissions` then `inactive_any_rank`), and both upsert INSERTs. **On every route the route permission check answers first, the escalation check second and the verdict third:** `evaluateRoleGuard` runs the verdict after its `subsetEscalationVerdict` call (`:490`), and `preCheckRoleMutation` after its `subsetEscalationVerdict` call (`:340`). Each runs after its owner short-circuit (`:452-454` in the guard, `:316-318` in the pre-check), with that `return` split so a subset refusal answers first, as `anyRankChangeVerdict(anyRankChanged(requested, mergeAnyRank(res.Permissions, res.InactiveAnyRank)), false, actorPerms)`; `authorizeCreateRoleTx` runs `anyRankChanged(requested, 0)` with `isOwner = userID == ownerID` after its `subsetEscalationVerdict` call (`:947`), with that `return` split; the category upsert and the channel server-manager path run `anyRankChanged(req.Allow, mergeAnyRank(prior.allow, prior.inactive))` with `isOwner = userID == g.OwnerID` after `authorizeOverrideUpsertTx` or `authorizeChannelOverrideUpsertTx` (whose escalation check is `overrideUpsertEscalationVerdict`) has returned; the delegated path runs `requireAnyRankChangeTx` in `decideDelegatedUpsertTx`, after #452's R1-R7, as **Files** says. The verdict always takes the request as sent (merged). The override response state is built from the request before the transaction (the channel write state and `newCategoryOverrideWriteState`); the request is already the merged value, so it needs no change. Delete every helper of the earlier designs (spec §13 historical note) if the branch carries one.

- [ ] **Step 5: Run and confirm pass** — the Step 3 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/`. Expected: PASS, package green.

- [ ] **Step 6: Docs** — `backend.md :414`: `C = 61698211336`; the inactive-flag column, the split and the merge (D-P4, D-P25, D-P31); the deny refusal and its body; the Owner/Admin verdict, the 403 body, the validation order and where the role and upsert verdicts run (D-P26). The RBAC role-mutation escalation bullet: the subset checks exclude S and the verdict governs it (D-P28); for an assigner who is neither the Owner nor an Administrator, AssignRole counts the role's merged S and its role-target override rows' merged S (D-P28); an Administrator whose masked permissions carry bit 62 passes the role subset checks and the per-channel `AssignRole` check (#477 Fix F and Fix 1, which #477 documents), and an MFA-masked Administrator is checked bit by bit. `openapi.yaml`: the deny 400 and the 403 on each role write and override write; `permissions` and `allow` described as the merged value, which is the flag state, a lone sub-bit meaning "flag set, base permission off"; override catalog text `C = 61698211336` naming bits 33-35. Then the `[internal]` check: no output.

- [ ] **Step 7: Commit**

```bash
git add internal/rbac/sub_permission.go internal/rbac/handlers.go internal/rbac/role_guard.go internal/rbac/role_gates.go internal/rbac/override_gates.go internal/rbac/override_delegation.go internal/rbac/sub_permission_test.go internal/rbac/sub_permission_integration_test.go ../../.claude/rules/domains/backend.md ../../docs/api/openapi.yaml
git commit -m "feat: store inactive any-rank flags and limit flag changes to owners and administrators"
```

### Task 1.3: Grant gate on merged values, and #452 R4 and R5 without S (D-P2, D-P3, D-P28, D-P32, I5, I6)

**Files:**
- Modify: `internal/rbac/handlers.go`: `CreateRole`'s gate (`:888`) keeps `grantsDangerous(0, req.Permissions)` on the merged request; `requireRoleUpdateGate` (`:1241`) takes `grantsDangerous(priorMerged, req.guardRequested)`, `priorMerged` being the merged stored value Task 1.2 reads. (`dangerousGrantPermissions` already carries S from Task 1.1.)
- Modify: `internal/rbac/override_gates.go`: `channelOverridePriorAllowQuery` and `categoryOverridePriorAllowQuery` select `allow | inactive_any_rank`, so `overrideAllowFires` compares the merged prior with the merged `req.Allow`; both channel paths (the server-manager `requireOverrideGate` and the one in `decideDelegatedUpsertTx`) read the same query. Keep its request branch, and if a rebase finds it removed by #452 PR 3, re-add it verbatim (D-P3). Copies never prompt (LF, D-P32): `categoryCopyFiresQuery` gets no `inactive_any_rank`, and if `categoryCopyFires` is still on the branch, its dangerous-mask argument becomes `int64(dangerousGrantPermissions &^ AnyRankPermissions)`; #452 PR 3 may remove it.
- Modify: `internal/rbac/override_delegation.go` (#477), `delegatedOverrideDecision`: R1's `changed` stays unmasked (R2 reads it). The R4 test masks the final value, after the supersession OR (review findings F4, B2): `r4Bits := changed; if supersedesTemporaryGrant { r4Bits |= proposed.allow | proposed.deny }; r4Bits &^= AnyRankPermissions`, then `r4Bits &^ actorMasked != 0` refuses as today. R5's gain becomes `(actorRawAfter &^ actorRawBefore) &^ AnyRankPermissions` (D-P28).
- Modify: `internal/rbac/sub_permission_test.go`; Create: `internal/rbac/any_rank_gate_integration_test.go` (`//go:build integration`)
- Modify: `internal/rbac/role_gates_test.go`: `rgBusyRoutes` gets its two override routes back, on a voice channel and on a category with a voice synced child, with body allow `8590196736`. In `internal/rbac/override_gates_test.go` (`:159`, `:316`, `:418`, `:513`) and `role_gates_test.go:1071`, the comments that say the gate cannot fire through the override routes now say it cannot fire for bits 62, 25 and 4, and that bits 33-35 reach the request arm. The copy-arm comment at `:590` stays as it is: copies never prompt (LF).
- Modify: `../../.claude/rules/domains/backend.md` § Dangerous-action gates (the `D` definition `:816` and the census rows for CreateRole, UpdateRole and both override upserts) and the RBAC role-mutation escalation bullet (#452 R4 and R5 exclude S)

**Interfaces:**
- Consumes: Task 1.1; Task 1.2 `mergeAnyRank`, `requireRoleUpdateGate`'s merged prior, the merged delegated prior reads; #452 PR 1 per-type sets and copy mask; #477's R4/R5 in `delegatedOverrideDecision`.
- Produces: `grantsDangerous(prior, next int64) bool`, `requireOverrideGate` and `overrideAllowFires` keep their signatures; callers pass merged values. `dangerousGrantPermissions` carries S from Task 1.1 (`TestDangerousGrantPermissions_PinsAnyRank`).

- [ ] **Step 1: Write the failing tests**
- Integration (`newRGFixture`/`newOGFixture(t, ts, enforcing, enrolled)`, `classifyRoleGate`, `rgMintToken`, `ogClassify`; each case also asserts the stored row; at most 5 role writes per fresh fixture, the route limit at `internal/api/router.go:2529-2545`):
  - `TestAnyRankGate_RoleAddBit35`: enforcing, enrolled owner; `PATCH` `1<<20` → `1<<20|1<<35`: no code → `rgRequired`, row unchanged; valid code → `rgOK`, row `34360786944`. `POST` a role `1<<20|1<<35`: no code → `rgRequired`; code → 201.
  - `TestAnyRankGate_ResaveBackfilledRoleDoesNotPrompt`: role `1<<20|1<<35` re-sent as `…|PermSendMessages`, no code → 200.
  - `TestAnyRankGate_OverrideAllow18And33`: both override routes on a voice channel (category with a voice synced child), allow `8590196736`: no code → `rgRequired`; code → `rgOK`; same allow re-sent with no code → `rgOK`.
  - `TestAnyRankGate_SetWhileBaseOffPrompts` (LD, D-P32): enforcing, enrolled owner; `PATCH` a role `0` → `34359738368`: no code → `rgRequired`, row unchanged; valid code → `rgOK`, live `0`, inactive `34359738368`. A new voice channel row with allow `8589934592`: no code → `rgRequired`; code → `rgOK`, live `0`, inactive `8589934592`.
  - `TestAnyRankGate_BasePermissionToggleNeverPrompts` (LC, LD, Review Focus 1): enforcing; an enrolled non-admin with `ManageRoles|1<<20` above a role storing live `0`, inactive `34359738368`: `PATCH` `34360786944` with no code → `rgOK`, live `34360786944`; `PATCH` `34359738368` with no code → `rgOK`, inactive `34359738368`. The same for a voice channel row storing live `0`, inactive `8589934592`, upserted to allow `8590196736` and back to allow `8589934592` deny `262144` by an enrolled Manage Channels holder who also holds `18`. An unenrolled non-admin doing the same also gets `rgOK`.
  - `TestAnyRankGate_ClearNeverPrompts`: enforcing, enrolled owner, no code: role `34360786944` → `1048576` → 200; a role storing live `0`, inactive `34359738368` → `0` → 200.
  - `TestAnyRankGate_CategoryCopyNeverPrompts` (LF, Review Focus 5): enforcing; category row seeded `8590196736`, a voice synced child without the row; re-send the same upsert with no code, once as the enrolled owner and once as an enrolled Manage Channels holder who is not an Administrator → `rgOK` both times, and the child holds `8590196736`. Second case: the category row seeded live `0`, inactive `8589934592`, deny `262144` → `rgOK` with no code, and the child holds inactive `8589934592`. Third case: the same seed over one text synced child → `rgOK`, and the child row holds no bit of `S`. Control: the owner upserting a category row from `262144` to `8590196736` with no code → `rgRequired` (the request arm).
  - `TestAnyRankGate_OverrideRequestArmPins` (D-P3): #452 PR 1 (`f34403c7`) rewrote four request-arm pins around the catalog refusal, because no dangerous bit reached the override routes then. S reaches them again. Port each one from `git show f34403c7^:services/control-plane/internal/rbac/override_gates_test.go`, with allow `8590196736` on a voice channel and on a category with a voice synced child:
    - (a) `BudgetIsChargedOnlyWithACode`: no code → `rgRequired`, budget unchanged; a wrong code charges once.
    - (b) `FiresOnlyOnANewDangerousAllow`: a row storing `8590196736`, re-sent with `PermSendMessages` added and no code → `rgOK`; a row storing `262144`, raised to `8590196736` with no code → `rgRequired`, row unchanged.
    - (c) `CategoryForcedRetryVerifiesOncePerGateAttempt`: one verification per gate attempt, and the token is spent once.
    - (d) `PriorAllowReadWaitsOnAConcurrentDelete`: the prior read still takes `FOR NO KEY UPDATE` after it selects `allow | inactive_any_rank`.
    - The busy-verifier case from `rgBusyRoutes`, on both override routes: 503 with `Retry-After: 1`, nothing written, budget unchanged.
  - `TestAnyRankGate_NonEnforcingNeverPrompts`: every case above on a non-enforcing server answers ok without a code.
  - `TestAnyRankEscalation_DelegatedBaseToggleOnRowStoringFlag` (R4): a delegated manager (channel bit 30 and `18`, no 33) on a role-target row below them storing `8590196736` sends allow `8589934592` (base off) → 200, live `0`, inactive `8589934592`; then allow `8590196736` → 200. A regression lock: R4 compares merged values (Task 1.2 Interfaces), so neither save changes S and R4 sees only bit 18.
  - `TestAnyRankEscalation_DelegatedParentOnSelfCoveringRow` (R5, D-P28, consequence 8): a delegated manager (channel bit 30 only) holding `18` turns `18` on for the `@all` row in their channel, which holds an inactive `33` (allow becomes `8590196736`, S unchanged) → 200; the row holds live `8590196736`, and `ResolveChannelPermissionsTx` for the manager on that channel carries `18|33`: the set flag takes effect. Control: a delegated manager who does not hold `18` sending the same → #452 PR 2's byte-identical delegated 403 (R5: they would gain `18`); no row written.
  - `TestAnyRankEscalation_DelegatedSupersessionCarryingS` (R4 mask placement, review findings F4, B2): delegated manager M (channel bit 30 on voice channel C) whose channel permissions on C hold `459264` (`tempGrantAllow|1<<18`) and not 33; member T ranks below M and holds a temporary move grant on C (`allow 197120`, `deny 0`, `inactive_any_rank 0`). M upserts T's row with allow `"8590393856"` (`197120|1<<18|1<<33`) → the any-rank 403 with `"invalid_bits":"8589934592"`, not #452's delegated 403; T's row is still `is_temporary`, `temporary_reason 'move_granted'`, `allow 197120`. With the mask on R1's `changed` only, the supersession OR adds 33 back to the R4 bits and this case gets the delegated 403. Control: M upserts allow `"459264"` → 200, the row is permanent (`is_temporary` false), `allow 459264`, `inactive_any_rank 0`.
- [ ] **Step 2: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'AnyRankGate|AnyRankEscalation_Delegated'`
Expected: the base-off set cases FAIL (`rgOK` where `rgRequired` is expected, because the gate reads the live column only); `CategoryCopyNeverPrompts` gets `rgRequired` while `categoryCopyFires` still counts S; `DelegatedParentOnSelfCoveringRow` gets #452's delegated 403 (R5 counts the live 33 as a gain until its gain excludes S); `DelegatedBaseToggleOnRowStoringFlag` may already pass (regression lock); `DelegatedSupersessionCarryingS` gets #452's delegated 403 until the R4 bits lose S after the supersession OR.

- [ ] **Step 3: Implement** — pass merged values to every `grantsDangerous` and to `overrideAllowFires`; give `categoryCopyFires`, if present, the S-free mask in **Files**. Exclude `AnyRankPermissions` from #452's final R4 bits, after the supersession OR, and from R5's gain.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'RoleGate|OverrideGate|RoleGuard|Delegated'`. Expected: PASS, including the existing `TestOverrideGate_CategoryCopy*` and #452's delegated attack tests.

- [ ] **Step 5: Docs** — `backend.md :816`: `D` includes `AnyRankPermissions`; the gate compares merged values, so it prompts when a flag is set and never on a base-permission toggle (LD, D-P32); copies onto synced children never prompt (LF), and the request arm is live (D-P3); gate class unchanged (enforcing servers only). The RBAC role-mutation escalation bullet: #452 R4's changed bits and R5's gain exclude S (D-P28).

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/override_gates.go internal/rbac/override_delegation.go internal/rbac/handlers.go internal/rbac/sub_permission_test.go internal/rbac/any_rank_gate_integration_test.go internal/rbac/override_gates_test.go internal/rbac/role_gates_test.go ../../.claude/rules/domains/backend.md
git commit -m "feat: step up any-rank grants when a flag is set and leave S out of the delegated checks"
```

### Task 1.4: Migration — strip, backfill and CHECKs (D-P6, D-P7, I3, I8)

**Files:**
- Create: `migrations/<N>_voice_any_rank_permissions.up.sql`, `.down.sql` (D-P18, U3); `internal/database/migration_<N>_test.go`; `internal/migrationrunner/voice_any_rank_rollback_schema_test.go`
- Modify: #452 PR 1's sync test files (the `internal/rbac/` sync tests on `main` since SH #460). No type-change test: every type change is refused (D-P27), and Task 1.7 pins that.
- Modify: `../../.claude/rules/domains/migrations.md` (new section after `## Cross-server role assignment and permission-bitfield sign (migration 000144)` and #452's catalog section); the self-hosted upgrade notes at #452 PR 1's chosen path (#452 U9)

**Interfaces:**
- Consumes: #452 PR 1 constraint names `channel_permission_overrides_{allow,deny}_catalog`, `category_permission_overrides_{allow,deny}_catalog` (U4), its `*_no_admin` NOT VALID CHECKs and 000144's `*_non_negative` CHECKs; `rbac.ChannelOverridablePermissions`, `rbac.AnyRankPermissions`; `migrationReadFile`, `migrationRequirePQError`, `migration000194Fresh`; in `internal/migrationrunner`, `freshSchemaDB` (`runner_test.go:36`) and `controlPlaneMigrations` (`runner_test.go:25`).
- Produces: column `inactive_any_rank BIGINT NOT NULL DEFAULT 0` on `roles`, `channel_permission_overrides` and `category_permission_overrides`. Live CHECKs `roles_permissions_any_rank_parent`, `channel_permission_overrides_allow_any_rank_parent`, `channel_permission_overrides_deny_no_any_rank`, `category_permission_overrides_allow_any_rank_parent`, `category_permission_overrides_deny_no_any_rank`. Inactive CHECKs `roles_inactive_any_rank_subset`, `roles_inactive_any_rank_parent_off`, `channel_permission_overrides_inactive_any_rank_subset`, `channel_permission_overrides_inactive_any_rank_parent_off`, `category_permission_overrides_inactive_any_rank_subset`, `category_permission_overrides_inactive_any_rank_parent_off`. Data invariant: every role holding bit 20 holds bit 35; no stored bit 33 or 34; override rows unchanged; every `inactive_any_rank` is 0. Task 2.5 reuses the backfill statement (the no-table branch). Table `any_rank_rollback_state (kind TEXT, parent_id UUID, row_id UUID, target_type VARCHAR(10), target_id UUID, merged_any_rank BIGINT)`, `row_id` the override row's `id`: the down creates it in `current_schema()`, fills it and leaves it; the next up reads it back from `current_schema()` and drops it.

- [ ] **Step 1: Write the failing migration tests** (read files with `migrationReadFile`, run `down`, seed, run `up` in one transaction as in `migration000194Fresh`; errors via `migrationRequirePQError`). The down now leaves `any_rank_rollback_state`, so every test of a first upgrade runs `DROP TABLE any_rank_rollback_state` after its `down`; only the rollback tests keep it.
- `TestMigration<N>_StripsStoredAnyRankBitsThenBackfillsMove` (Review Focus 4): roles `1<<18|1<<33`→`1<<18`; `1<<34`→`0`; `1<<20`→`34360786944`; `1<<20|1<<35`→`34360786944`; `1<<35`→`0`; `PermAdministrator`→`PermAdministrator`; `BasePermissions` unchanged. A voice override and a category override with `allow` `1<<20`: full `(id, allow, deny)` snapshots of both override tables are identical before and after; no other role changes.
- `TestMigration<N>_ChecksAcceptVoiceRowsAndRefuseBit36`: both override tables accept `allow = 8590196736`; `allow = 1<<36` → 23514 on `*_allow_catalog`; `deny = 1<<36` → 23514 on `*_deny_catalog`.
- `TestMigration<N>_ParentAndDenyChecksOnFiveColumns`: `roles.permissions` = `1<<33`, `1<<34`, `1<<35` → 23514 `roles_permissions_any_rank_parent`; override `allow = 1<<33` → `*_allow_any_rank_parent` on both tables; override `deny = 1<<35` → `*_deny_no_any_rank` on both. Control: `parent|sub` in roles and in override allow is accepted.
- `TestMigration<N>_CheckLiteralsMatchGoConsts`: each catalog CHECK's `pg_get_constraintdef` contains `strconv.FormatInt(int64(rbac.ChannelOverridablePermissions), 10)` (`61698211336`); each `deny_no_any_rank` contains `60129542144`; the five new CHECKs have `convalidated = true`; #452's `*_no_admin` CHECKs keep their `convalidated`.
- `TestMigration<N>_DownStripsAndKeepsCatalogParity`: capture the four catalog `pg_get_constraintdef` after one `down` (D1); `up`; seed role `1<<18|1<<33`, voice override `allow 1<<20|1<<35`, category override `allow 1<<19|1<<34`; `down` (D2). D2 == D1, D1 contains `1568669192` (or main's literal, D-P24); none of the three tables has a constraint named `%any_rank%`; no table has an `inactive_any_rank` column; the rows hold `1<<18`, `1<<20`, `1<<19`; `any_rank_rollback_state` holds one `'role'` row for every role (the seeded role's with `8589934592`), a `'channel'` row with `34359738368` and a `'category'` row with `17179869184` for the two seeded overrides, each with `row_id` equal to that override's `id`, and no row for an override without S; `up` after `down` succeeds.
- `TestMigration<N>_RollbackRoundTripKeepsFlags` (I8): after `up`, seed roles `cleared` live `1048576` (Move on, 35 cleared), `moveAny` live `34360786944`, `baseOff` live `0` with inactive `34359738368`, `toggled` live `34360786944`; a voice override `allow 8590196736`, a voice override `allow 0` with inactive `17179869184`, a category override `allow 17180393472`. `down`; while rolled back set `baseOff`'s `permissions` to `1048576` and `toggled`'s to `0`; `up`. Live/inactive: `cleared` `1048576`/`0` (not backfilled), `moveAny` `34360786944`/`0`, `baseOff` `34360786944`/`0`, `toggled` `0`/`34359738368`; the three overrides as seeded; `to_regclass(format('%I.any_rank_rollback_state', current_schema()))` is NULL; no 23514.
- `TestMigration<N>_RollbackRoleCreatedBetweenGetsBackfill`: `up`, `down`, then insert roles `newMove` `1048576` and `newPlain` `262144`; `up` → `newMove` `34360786944`, `newPlain` `262144`; every role the table listed holds its saved flags, not the backfill.
- `TestMigration<N>_RollbackSkipsDeletedOverrideRow`: `up`, seed three voice overrides `allow 8590196736` on one unsynced voice channel; `down`; delete one; delete the second and insert a new row (new `id`) under the same target with `allow 262144`; `up` succeeds, the deleted row stays absent, the recreated row holds `262144` with `inactive_any_rank 0` (a target-key match would put 33 back), and the third holds `8590196736`.
- `TestMigration<N>_RollbackSyncToCategoryWithoutFlagDropsOwnFlag` (LF): `up`; an unsynced voice channel X in category C with its own row for role R `allow 34360786944`, and C's row for R `allow 1048576`; `down`; while rolled back, sync X to C as `replaceChannelOverridesForSyncTx` does (`internal/rbac/handlers.go:3541-3557`: `sync_permissions = TRUE`, delete X's rows, insert copies of C's rows under `gen_random_uuid()` ids); `up` → X's R row `allow 1048576`, `inactive_any_rank 0`; C's R row `1048576`; no 23514.
- `TestMigration<N>_RollbackSyncToCategoryWithSavedFlagCopiesIt` (LF, D-P30): `up`; category C with a row for role R `allow 34360786944` and a row for role R2 `allow 0`, inactive `34359738368`; an unsynced voice channel V and an unsynced text channel T in C, with no rows; `down`; while rolled back sync V and T to C the same way, T's copies masked to `allow & 1296104456` as #452's per-type copy leaves them; `up` → C's rows as seeded; V's R row live `34360786944`, inactive `0`; V's R2 row live `0`, inactive `34359738368`; both T rows `allow 0`, `inactive_any_rank 0`; no 23514.
- `TestVoiceAnyRankRollback_RespectsCurrentSchema` (`internal/migrationrunner/voice_any_rank_rollback_schema_test.go`), shaped like `TestVoiceTransportRollback_RespectsCurrentSchema` (`voice_transport_rollback_schema_test.go:19-110`): one subtest per schema, `public` (`testhelpers.SetupTestDB`), `non_public` and `non_public_with_stale_public_copy` (both `freshSchemaDB`). Each runs in one outer transaction rolled back at cleanup, which restores the shared `public` tables. On a `freshSchemaDB` handle it first runs `SELECT set_config('search_path', quote_ident(current_schema()) || ', public', true)`, so `current_schema()` is the throwaway schema while the RBAC tables resolve in `public`. The real `<N>` down and up files are each executed whole, read through `controlPlaneMigrations` as `voiceTransportMigrationSQL` does. Seed an owner, a server and role `cleared` with `permissions = 1048576`, then run the down; require `to_regclass(format('%I.any_rank_rollback_state', current_schema()))` not NULL, and in `non_public` `to_regclass('public.any_rank_rollback_state')` NULL. In `non_public_with_stale_public_copy`, then drop the current-schema table (a first upgrade) and create `public.any_rank_rollback_state` with the down's columns, holding a `'role'` row for `cleared` with `0`. Run the up. In `public` and `non_public`, `cleared` holds `1048576` (not backfilled) and the current-schema table is gone. In `non_public_with_stale_public_copy`, `cleared` holds `34360786944` (the first-upgrade backfill), nothing errors, and the `public` copy still exists with its one row. Mutation: `'public.any_rank_rollback_state'` in the up's lookups turns `non_public` red (35 backfilled, table left behind); an unqualified lookup in the up (`to_regclass('any_rank_rollback_state')`) turns the stale cell red: it finds the public copy, and the run either fails 42P01 or skips the backfill. Unqualified reads behind the qualified lookup resolve the same way through `search_path` and need no mutation. If migrations above `<N>` have landed by then, restore the `<N>` boundary first, as `voiceTransportHistorical167Boundary` does (`:116-139`).
- `TestMigration<N>_RollbackChannelTurnedTextGetsZero`: `up`, an unsynced voice channel's override `allow 8590196736`; `down`; set the channel's `type` to `'text'` and the row's `allow` to `allow & 1296104456` by direct SQL (no route on this release reaches that state, because every type change is refused, D-P27, but the up must still handle it); `up` → `allow 0`, `inactive_any_rank 0`, no 23514.
- `TestMigration<N>_AddsInactiveColumnAtZero`: after `up`, `information_schema.columns` shows `inactive_any_rank bigint NOT NULL DEFAULT 0` on the three tables, and every seeded row (roles and both override tables) holds 0.
- `TestMigration<N>_InactiveChecksOnThreeTables`: on each table, `inactive_any_rank = 1<<36` → 23514 on `*_inactive_any_rank_subset`; an inactive `1<<35` beside a live `1<<20` (role `permissions`, override `allow`) → 23514 on `*_inactive_any_rank_parent_off`; the same for 33/18 and 34/19. Control: inactive `1<<35` with live `0` is accepted, and so is inactive `0` with live `34360786944`. All six CHECKs have `convalidated = true`.
- `TestMigration<N>_LockOrderAndNoChannelsLock` (the `migration_000145_test.go` pattern: commit `down`, with a deferred `up` that puts the schema back): a blocker holds `LOCK TABLE category_permission_overrides IN ROW EXCLUSIVE MODE`; run `up` on a second connection; `require.Eventually` that `pg_locks` for its pid shows `AccessExclusiveLock` granted on `roles` and `channel_permission_overrides`, not granted on `category_permission_overrides`, and no lock on `channels`; release the blocker; `up` completes.
- In #452's files: `TestCategorySync_TextChildDropsParentAndAnyRankTogether` (category `allow 8590196736` synced into a text child leaves no bit of `1<<18|S`; a voice child gets `8590196736`; no 23514).

- [ ] **Step 2: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/database/ -run 'TestMigration<N>_'`, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TextChildDropsParentAndAnyRank'`, then `go test -race -p 1 -count=1 ./internal/migrationrunner/ -run TestVoiceAnyRankRollback_RespectsCurrentSchema`
Expected: FAIL (`migrationReadFile`, and the `internal/migrationrunner` reader, cannot find the file). The sync test may already pass (#452's per-type mask); it is a regression lock.

- [ ] **Step 3: Write the up migration** — the §7.1 SQL, in order: `SET LOCAL lock_timeout = '3s'`; one `LOCK TABLE roles, channel_permission_overrides, category_permission_overrides IN ACCESS EXCLUSIVE MODE` (never `channels`); the role strip `& ~60129542144::bigint` (no override strip: #452's catalog CHECKs, added VALID, keep S out of override rows; RBACD 5 withdrawn, U4), then the backfill `| 34359738368::bigint WHERE permissions & 1048576::bigint <> 0`, each in a `DO` block that `RAISE NOTICE`s its row count; drop and re-add #452's four catalog CHECKs with `61698211336` (channel tables `61698211336 | 4611686018427387904`); the five VALID CHECKs, parent rule `(<col> & 8589934592 = 0 OR <col> & 262144 <> 0) AND (<col> & 17179869184 = 0 OR <col> & 524288 <> 0) AND (<col> & 34359738368 = 0 OR <col> & 1048576 <> 0)`, deny rule `(deny & 60129542144::bigint) = 0`; then `ADD COLUMN inactive_any_rank BIGINT NOT NULL DEFAULT 0` on the three tables (one `ALTER TABLE` each); then the six VALID inactive CHECKs (Global Constraints). The backfill's `DO` block takes §7.1 step 2's two branches: when `to_regclass(format('%I.any_rank_rollback_state', current_schema()))` is not NULL it skips every role the table lists. Every reference to the table, here and in step 7, is `%1$I.any_rank_rollback_state` in `EXECUTE format(…, migration_schema)` with `migration_schema TEXT := current_schema()`, the 000170 shape (`migrations.md` § Down guards; never `public.`); the RBAC tables stay unqualified. Last, §7.1 step 7, in one `DO` block that runs only when the table exists: each saved `merged_any_rank` goes back on its role, or on the override row whose `id` equals its `row_id` (a row deleted, or deleted and recreated, has no match and is skipped), live `merged & (((<col> >> 18) & 7) << 33)` and inactive `merged & ~(((<col> >> 18) & 7) << 33)` over the row's current base bits, the channel table masked by `CASE WHEN ch.type = 'voice' THEN 60129542144 ELSE 0 END` (`channels` read, never locked) and skipping synced channels; then, after the category restore, every row of a channel with `sync_permissions = TRUE` takes `(c.allow | c.inactive_any_rank) & 60129542144` from its category's row for the same `(target_type, target_id)` (`c.category_id = ch.group_id`), split by its own base bits under the same voice mask (LF, D-P30); then `DROP TABLE` the current-schema table. Do not touch `*_no_admin` or `*_non_negative`.

- [ ] **Step 4: Write the down migration** — same timeout and lock; first, before any strip, in a `DO` block of the same shape, create `%1$I.any_rank_rollback_state` in `current_schema()` and fill it (§7.1): one `'role'` row for every role with `(permissions | inactive_any_rank) & 60129542144`, and one `'channel'` or `'category'` row, with its parent id, its `id` as `row_id`, `target_type` and `target_id`, for each override row whose merged S is not 0; then drop the six inactive CHECKs and the `inactive_any_rank` column on the three tables; drop the five live CHECKs and the four widened catalog CHECKs; strip `60129542144` from `roles.permissions` and both override `allow` columns; re-add the catalog CHECKs with `1568669192` (channel tables `| 4611686018427387904`). Leave the table in place. A header comment says the down loses no flag: it leaves `any_rank_rollback_state`, an older binary ignores it, and the next up puts the flags back; it loses only the up's step-1 garbage.

- [ ] **Step 5: Run and confirm pass** — the Step 2 commands, then `go test -race -p 1 -count=1 -tags integration ./internal/database/`. Expected: PASS; changing `61698211336` in the up file fails `TestMigration<N>_CheckLiteralsMatchGoConsts`. If squawk is configured (`migrations.md` § Migration linting), both files lint clean.

- [ ] **Step 6: Docs** — `migrations.md` `## Voice any-rank permission bits (migration <N>)`: lock order and never-`channels`; strip-then-backfill and why (D-P7, no override backfill because #477 ships in the same release, U16); the CHECK swap and five VALID CHECKs; the inactive column and its six CHECKs; the down that saves every flag in `any_rank_rollback_state` and leaves the table, and the up that puts the flags back by saved row id, copies a synced channel's flags from its category and backfills only the roles the table does not list; that both files name the table only through `current_schema()` (§ Down guards, never `public.`, #2624); the stop-start cutover and the four rollback steps below (LG, §8); D-P24. Upgrade notes: the backfill gives every Move role "Move any rank"; bits 33 and 34 start off everywhere; the short exclusive lock; on a 3 s lock timeout the boot fails dirty — a self-host install recovers the prior release from its pre-update captures; from a source tree, recover with `migrate -command=force -force-version=<p>` (the highest migration below `<N>`, 210 in this release) when `roles` has no `inactive_any_rank`, or force `<N>` when it has the column (the up committed and only its clean version write failed), and boot again. This upgrade stops the service briefly; the deploy script does not run old and new binaries together (LG). Never apply this migration by hand while the old control plane serves. A self-host rollback recovers the prior release in a fresh database from its pre-update captures and loses every change made after them, every flag included. A source-tree rollback is stop-start too and loses no flag: (1) stop the control plane; (2) from a checkout of this release, in `services/control-plane`, run `go build ./cmd/migrate`, then `./migrate -command=down -steps=<k>`, with the control plane's environment (`cmd/migrate` loads the full config, so outside development `DATABASE_URL` alone is not enough), where `k` counts the `.up.sql` files above the older image's latest, up to the database's version, and each counted migration's own rollback notes apply. Only a release at 000209 or higher is reached in place, and an older one is recovered in a fresh database; (3) confirm the older image's `migrations status` reads `current <n>`; (4) start the older image. The `migrations.md` entry carries the same four steps.

- [ ] **Step 7: Commit**

```bash
git add migrations/<N>_voice_any_rank_permissions.up.sql migrations/<N>_voice_any_rank_permissions.down.sql internal/database/migration_<N>_test.go internal/migrationrunner/voice_any_rank_rollback_schema_test.go internal/rbac/ ../../.claude/rules/domains/migrations.md <upgrade-notes path>
git commit -m "feat: backfill move any-rank and pin the parent rule in the database"
```

### Task 1.6: The verdict on override deletes and sync enable, the own-rows read, and the inactive column in copies (D-P26, D-P27, D-P30, LF)

**Files:**
- Modify: `internal/rbac/sub_permission.go` (the own-rows read)
- Modify: `internal/rbac/handlers.go`:
  - `channelOverrideByIDSelect` and `readChannelOverrideByID` (review findings F8, B10) select `allow | inactive_any_rank` in place of `allow`. Every reader then sees the merged value: `rejectTemporaryChannelOverrideDelete`, #477's `decideDelegatedDeleteTx` and the delegated pool pre-check `preCheckDelegatedDelete`.
  - `deleteChannelOverrideTx` keeps the `actorPerms` of `resolveManageChannelsTx` and, after `rejectTemporaryChannelOverrideDelete` and its 409, calls `requireAnyRankChangeTx` with `changed = Permission(merged) & AnyRankPermissions` before `FencePostStateLossTx`.
  - #477's delegated delete, `decideDelegatedDeleteTx`: after #452's delegated verdicts (R1-R7 with `next = nil`) and its 409, and before the delete, `requireAnyRankChangeTx` with the merged S of the row `readChannelOverrideByID` returns and `ResolveServerPermissionsTx` on `tx` (masked, server scope, resolved only when that S is not 0), never the channel-scope permissions the branch resolves (RBACD 7).
  - `deleteCategoryOverrideWithCapture` (review finding B5): `lockCategoryOverrideForDeleteTx`'s locked SELECT also selects `allow | inactive_any_rank` into `lockedCategoryOverride` (today it scans only the target); `deleteCategoryOverrideWithCapture` keeps the `actorPerms` of `resolveManageChannelsTx`, which it discards today; `changed` is that row's merged S. The verdict runs after the temporary-move-grant 409 (`hasTemporaryMoveGrantForChannelsTx`), as on the channel delete, and before `FencePostStateLossTx`. The child cascade deletes copies and adds nothing (LF).
  - `enableChannelPermissionSyncTx`: `unsyncedChannelAnyRankTx(ctx, tx, []string{req.channelID})` and `requireAnyRankChangeTx` after the temporary-grant check and before `FencePostStateLossTx`, with the `actorPerms` that function resolves. The copy-in adds nothing (LF).
  - The category upsert cascade gets no verdict and no step-up (LF): `upsertCategoryOverrideTx` decides the request row only (Task 1.2).
  - The two copy INSERTs (`replaceChannelOverridesForSyncTx`, `replaceCategoryOverridesForChannelsTx`) copy `inactive_any_rank` with #452 PR 1's per-type mask, the same `CASE` as `allow`.
  - Each route maps `anyRankRefusal` to `respondAnyRankRequiresAdministrator` after rollback.
- No strip changes: `StripChannelOverridesToTypeTx` exists neither on `main` nor on #477, because every type change is refused (D-P27, review findings F2, B9).
- Delete: any second-pass cascade helper or its tests the branch carries (spec §13 historical note).
- Create: `internal/rbac/any_rank_own_rows_integration_test.go` (`//go:build integration`, `package rbac_test`)

**Interfaces:**
- Consumes: Task 1.2 `mergeAnyRank`, `requireAnyRankChangeTx`, `anyRankRefusal`, `respondAnyRankRequiresAdministrator`; #452 PR 1 per-type copy mask; #477's delegated delete, `decideDelegatedDeleteTx`.
- Produces:
  - `const unsyncedChannelAnyRankQuery` — one statement, a compile-time constant (gosec G201/G202): `SELECT COALESCE(BIT_OR((cpo.allow | cpo.inactive_any_rank) & $2::bigint), 0) FROM channel_permission_overrides cpo JOIN channels ch ON ch.id = cpo.channel_id WHERE cpo.channel_id = ANY($1::uuid[]) AND NOT ch.sync_permissions`, with `$2 = 60129542144`.
  - `func unsyncedChannelAnyRankTx(ctx context.Context, tx *sql.Tx, channelIDs []string) (Permission, error)` — the merged S on the own rows of the unsynced channels among `channelIDs`; 0 without a statement when `channelIDs` is empty. Callers take it before the operation flips sync or type.

- [ ] **Step 1: Write the failing tests** (`mgr` = Manage Channels, not admin; each refusal also asserts the rows are unchanged)
- `TestUnsyncedChannelAnyRankTx_Matrix`: an unsynced channel with a row live `8590196736` → `8589934592`; a row live `0`, inactive `34359738368` → `34359738368`; a synced channel with the same rows → 0; a row with no S → 0; one unsynced and one synced channel → the unsynced one's S only; an empty list → 0 and no statement.
- `TestAnyRankVerdict_ChannelOverrideDelete`: `mgr` deletes a voice row storing `8590196736` → 403 `"invalid_bits":"8589934592"`; one storing live `0`, inactive `8589934592` → 403; one storing `262144` → 200. The owner → 200 on the first.
- `TestAnyRankVerdict_DelegatedOverrideDeleteRefused` (review finding B4): the rows are role-target rows on the manager's voice channel, for a role below the manager that the manager does not hold. A delegated manager with channel bit 30 who also holds `262144` (18) on the channel, and not 33, deletes a row storing `8590196736`: R4 tests `262144`, which they hold, so R4 passes and the verdict answers → the any-rank 403 with `"invalid_bits":"8589934592"`, row kept. A delegated manager with channel bit 30 only deletes a row storing live `0`, inactive `8589934592` (wire `8589934592`) → the same 403, row kept; this pins the merged `readChannelOverrideByID`, because a live-only read sees no change and deletes the row. Control where R4 answers first: the bit-30-only manager deletes the `8590196736` row → #452's byte-identical delegated 403, not the any-rank 403, row kept. The 18-holding manager deletes a row storing `262144` → 200, row gone.
- `TestAnyRankVerdict_CategoryOverrideDelete`: category row `8590196736` with a voice synced child holding the copy → `mgr` 403, both rows kept; category row `262144` whose synced child row was set to `8590196736` by direct SQL → `mgr` 200, both gone (the child row is a copy, LF); the owner → 200 on the first.
- `TestAnyRankVerdict_SyncEnable`: the channel's own row `8590196736` and no category row → `mgr` 403, `sync_permissions` still false, the row kept; an own row live `0`, inactive `8589934592` → 403; an own row equal to a category row `8590196736` → 403 (the own row is deleted first); an own row `262144` beside a category row `8590196736` → `mgr` 200, and the channel holds the copy (LF); the owner → 200 in each.
- `TestAnyRankExempt_CategoryUpsertCascade` (LF): category row `262144` for role R, a voice synced child whose R row was set to `8590196736` by direct SQL; `mgr` upserts another target on the category → 200, and the child's R row holds `262144`. On an enforcing server with `mgr` enrolled, the same upsert without a code → 200, and the shared step-up budget key is unchanged.
- `TestAnyRankSyncDisable_KeepsCopiedFlags` (consequence 9): a synced voice child holding a copied row `8590196736`; `mgr` turns sync off → 200 and the row is kept; `mgr` then deletes that row → the any-rank 403; the owner → 200.
- `TestAnyRankCopy_InactiveFollowsPerTypeMask` (D-P30): category row live `0`, inactive `8589934592`, deny `262144`; after the owner re-saves it, a voice synced child holds live `0`, inactive `8589934592`, and a text synced child holds inactive `0`; no 23514.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'UnsyncedChannelAnyRankTx|AnyRankVerdict_(ChannelOverrideDelete|DelegatedOverrideDelete|CategoryOverrideDelete|SyncEnable)|AnyRankExempt_CategoryUpsertCascade|AnyRankSyncDisable|AnyRankCopy'`. Expected: build failure, then 200 where 403 is expected, and an inactive value lost on copy.

- [ ] **Step 3: Implement** the helpers, the call sites and the copy columns listed in **Files**.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/`. Expected: PASS.

- [ ] **Step 5: Docs** — `backend.md` RBAC role-mutation escalation bullet: the verdict on deletes (the delegated delete included, server-scope Administrator test), the category delete's own row, and sync enable's own-rows read; copies onto synced children are exempt and never prompt (LF, D-P27); sync disable keeps copied flags (consequence 9); the copies carry the inactive column; no type change takes the verdict, because every type change is refused (D-P27). `openapi.yaml`: the 403 on both override deletes and sync enable.

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/ ../../.claude/rules/domains/backend.md ../../docs/api/openapi.yaml
git commit -m "feat: apply the any-rank owner verdict to override deletes and sync enable"
```

### Task 1.7: Type changes stay refused, and synced moves, reorders and group delete stay exempt (D-P27, LF, U14), tests only

**Files:**
- No production change. Since SH #460, `main` refuses every channel type change with `errChannelTypeChangeRefused` (`internal/channels/handlers.go`), mapped to the 400 "Channel type cannot be changed". The update preflight in `executeChannelUpdate`, the plain update under its lock and `prepareSyncedChannelMoveTx` each refuse it, and #477 keeps all three. `StripChannelOverridesToTypeTx` and `stripToType` exist on neither, so this task adds no verdict, no `requireManageChannelsTx` change, no error mapping and no openapi change (review findings F2, B9).
- No move or reorder turns `sync_permissions` on at the base commit: `syncMove` in `prepareSyncedChannelMoveTx` needs a channel that is already synced, and the reorder (`internal/channels/groups.go`) rewrites only synced channels. Confirm both on #477's final head (U14). If either turns sync on there, it takes Task 1.6's own-rows read before the flip.
- Create: `internal/channels/any_rank_type_change_test.go` (`//go:build integration`)

**Interfaces:**
- Consumes: Task 1.4's column and CHECKs; Task 1.6's inactive column in the copies.
- Produces: nothing.

- [ ] **Step 1: Write the tests** (`mgr` = Manage Channels, not admin)
- `TestTypeChange_RefusedKeepsAnyRankRows` (D-P27, U14): (a) an unsynced voice channel whose own role-target row stores live `0`, inactive `8589934592`; (b) a synced voice child of a category whose row for role R stores `8590196736`, so the child holds the copy `8590196736`. For each channel, `PATCH {"type":"text"}` and `PATCH {"type":"bulletin"}`, sent by `mgr` and by the owner, get #460's existing 400 "Channel type cannot be changed", byte-identical to the body on `main`. The channel stays `voice`, `sync_permissions` does not change, and every row keeps its `allow`, `deny` and `inactive_any_rank` (`0`/`0`/`8589934592` and `8590196736`/`0`/`0`). (c) A move of the synced child into another category with `"type":"text"` in the same request gets the same 400, and no row changes. On an enforcing server, no case asks for a code.
- `TestAnyRankExempt_SyncedMovesReordersAndGroupDelete` (LF): a synced voice child moved by `mgr` into a category whose rows carry `8590196736` → 200, and the child holds the copy; moved to no category → 200, rows gone, sync off; both through the bulk reorder route → 200; a group whose synced voice child carries S, deleted by `mgr` → 200. On an enforcing server with `mgr` enrolled, none asks for a code.
- `TestAnyRankExempt_UnsyncedMoveKeepsRowsAndSyncOff`: an unsynced voice channel with own row `8590196736` moved by `mgr` into a category → 200, `sync_permissions` still false, the row kept (a lock that no move turns sync on).
- The earlier type-change tests (`TestAnyRankVerdict_UnsyncedVoiceToTextRefused`, `TestAnyRankVerdict_UnsyncedTypeRoundTripKeepsFlag`, `TestAnyRankExempt_SyncedMoveThatBecomesText`, `TestTypeChange_SyncedChildCopiesCategoryRowsBothWays`) are not written: each needs a type change to succeed.

- [ ] **Step 2: Run** — `go test -race -p 1 -count=1 -tags integration ./internal/channels/ -run 'TypeChange_RefusedKeepsAnyRankRows|AnyRankExempt_'`. Expected: PASS at once, because these are regression locks. A FAIL means the base now allows a type change or a move turns sync on: stop and reopen U14.

- [ ] **Step 3: Run the package** — `go test -race -p 1 -count=1 -tags integration ./internal/channels/`. Expected: PASS, including `delete_channel_lock_order_test.go`.

- [ ] **Step 4: Commit**

```bash
git add internal/channels/any_rank_type_change_test.go
git commit -m "test: pin that channel type changes stay refused and keep any-rank rows"
```

### Task 1.8: Merged values on every role and override payload (D-P31)

**Files:**
- Modify: `internal/rbac/handlers.go`: `ListRoles`' SELECT (`:536`), `ListChannelOverrides`' (`:2348`) and `ListCategoryOverrides`' (`:3062`) select `inactive_any_rank` and set `Permissions` / `Allow` to `mergeAnyRank(live, inactive)`. `role_created` (`:980-984`) and `broadcastRoleUpdated` (`:1334-1343`) carry the `Role` that Task 1.2 already merges.
- Create: `internal/rbac/wire_merge_integration_test.go` (`//go:build integration`), `internal/rbac/wire_merge_census_test.go` (`package rbac`)

**Interfaces:**
- Consumes: Task 1.2 `mergeAnyRank`; the `Role` (`handlers.go:382`), `ChannelOverride` (`:2287`) and `CategoryOverride` (`:2787`) types.
- Produces: nothing new; `permissions` and `allow` on the wire are merged.

- [ ] **Step 1: Write the failing tests**
- `TestWireMerge_EveryRoleAndOverridePayload` (Review Focus 3): seed a role live `0`, inactive `34359738368`, a role live `34360786944`, and a voice channel and a category row live `0`, inactive `8589934592`. One case per emitter, asserting the decimal string: `GET /servers/{id}/roles` (each role's `permissions`); `POST /servers/{id}/roles` and `PATCH /servers/{id}/roles/{role_id}` (the returned role); the `role_created` and `role_updated` events (`data.role.permissions`, captured from the hub); `GET /channels/{id}/overrides` and `GET /categories/{id}/overrides` (each row's `allow`); `PUT` on both (the returned `allow`). Expected values `"34359738368"`, `"34360786944"`, `"8589934592"`.
- `TestWireMerge_CensusCoversEveryEmitter`: parse every non-test `.go` file under `internal/` with `go/parser`; collect each function that builds a composite literal of `Role`, `ChannelOverride` or `CategoryOverride`, or scans into one of their fields; the set must equal the list of functions the payload test covers. A new emitter fails here until it is merged and covered.
- `TestWireMerge_ComputedPermissionsStayLive`: a member whose only roles are `@all` and a role storing live `0`, inactive `34359738368`: `GET /servers/{id}/permissions` and `GET /channels/{voice}/permissions` carry no bit of S, while `GET /servers/{id}/roles` shows that role's `permissions` as `"34359738368"`.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestWireMerge_'`. Expected: the list GETs return `"0"` for the rows whose flag is inactive.

- [ ] **Step 3: Implement** the three SELECTs and their merges.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/`. Expected: PASS.

- [ ] **Step 5: Docs** — `backend.md` § permission bitfields: every emitter merges, and the census test is the check (D-P31). `openapi.yaml`: the role and override schemas describe `permissions` / `allow` as `live | inactive`, the flag state.

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/handlers.go internal/rbac/wire_merge_integration_test.go internal/rbac/wire_merge_census_test.go ../../.claude/rules/domains/backend.md ../../docs/api/openapi.yaml
git commit -m "feat: return merged any-rank flags on every role and override payload"
```

### Task 1.9: The stop-start cutover pin (LG)

The blue-green rail already has the hook; this task pins it for this migration and changes no deploy script.

**Files:**
- Modify: `internal/database/migration_<N>_test.go` (Task 1.4's file, `package database_test`)
- Modify: `../../docs/architecture.md` § Control-plane blue-green deploys, "The cutover" step 1 (`:1857`)
- Unchanged, read for the design: `../../infrastructure/deploy/concord-ctl.sh`. `control_plane_bluegreen_schema_current` (`:5707`, status read at `:5709`); likewise `control_plane_bluegreen_cutover` (`:6044-6051`) becomes (`:6062`, `return 10` arms from `:6071`), the drained path (`:7149-7154`) becomes (`:7174-7182`), and `control_plane_bluegreen_resume` (`:5885-5902`) becomes (`:5914`, drained gate at `:5927`) returns 0 only when `control-plane migrations status` in a fresh container of the built image exits 0 with the one line `current <n>`, and 3 when it exits 3; `control_plane_bluegreen_cutover` (`:6044-6051`) returns 10 on either failure, and `rebuild` then takes the drained path (`:7149-7154`): `activity_history_stop_control_plane` stops home, `privacy_defaults_require_local_control_plane_drained` (`:1911-1920`) refuses while any control plane runs on the daemon, and only then does the new image start and migrate at boot. `control_plane_bluegreen_resume` (`:5885-5902`) checks the same gate and removes green before that start. `migrations status` exits 3 for `pending`, `ahead`, `dirty` and `uninitialised` (`cmd/server/main.go:1495-1497`); green boots with `MIGRATIONS_MODE=verify` and `database.VerifyMigrations` (`internal/database/postgres.go:104-113`) refuses a schema that is not current.

**Interfaces:**
- Consumes: Task 1.4's migration files; `database.MigrationStatus(ctx, db) (migrationrunner.Status, error)`, `database.VerifyMigrations(ctx, db) error`; the `setRecordedVersions` / `readRecordedVersions` helpers and the `t.Chdir("../..")` shape of `internal/database/postgres_verify_test.go:22-45`, `:55-84`; `github.com/golang-migrate/migrate/v4/source` with the `file` driver.
- Produces: nothing new.

- [ ] **Step 1: Write the test** — `TestMigration<N>_CutoverGateSeesMigration` (LG): `db, _ := testhelpers.SetupTestDB(t)`; read `latest` from `schema_migrations`; `t.Cleanup` restores `{version: latest}`; `t.Chdir("../..")`.
  - The source the gate reads carries `<N>`: `source.Open("file://migrations")`, then `ReadUp(<N>)` and `ReadDown(<N>)` return no error (close each reader and the source); `latest >= <N>`.
  - With the version table set to `<N>-1`: `database.MigrationStatus` returns `Initialised`, `Version == <N>-1`, `Latest == latest` and `Current() == false`; `database.VerifyMigrations` returns exactly `schema not current for this binary (verify mode): pending <N-1> <latest>`; the version table still holds only `<N>-1`.
  - With it back at `latest`: `MigrationStatus` reports `Current() == true`.

- [ ] **Step 2: Prove it by mutation** — run `go test -race -p 1 -count=1 -tags integration ./internal/database/ -run 'TestMigration<N>_CutoverGateSeesMigration'`: PASS. Rename `migrations/<N>_voice_any_rank_permissions.up.sql` to `migrations/<N>_voice_any_rank_permissions.sql` and run again: FAIL on `ReadUp(<N>)`. Restore the name; PASS.

- [ ] **Step 3: Run the rail and status locks** — from the repo root, `bash infrastructure/deploy/tests/test-control-plane-bluegreen.sh`. Expected: `gate_status_exit_3` passes (`test-control-plane-bluegreen.sh:1540`: exit 3 takes the drained path with no green and no nginx flip, and the run ends with `DRAINED_TAIL`, home stopped before the new home starts, `:1382`, `:1423-1429`), and so does `err_home_not_ready_status_changed` (`:1777-1790`: the status turns `pending` after green is ready, and home is not started beside green). Where `/usr/bin/flock` is absent the suite skips these cases; `pr-ci.yml` runs every `infrastructure/deploy/tests/test-*.sh` (`.github/workflows/pr-ci.yml:513`). Then `go test -race -p 1 -count=1 -tags integration ./cmd/server/ -run TestMigrationsCtl_ExitCodeTable` (`cmd/server/main_migrations_test.go:58-83`): PASS.

- [ ] **Step 4: Docs** — `architecture.md` "The cutover" step 1: one added sentence saying that a migration which must never run beside an older binary needs nothing beyond this gate, that Security#71's migration `<N>` relies on it, and that `TestMigration<N>_CutoverGateSeesMigration` pins it. The upgrade notes and `migrations.md` are Task 1.4's.

- [ ] **Step 5: Commit**

```bash
git add internal/database/migration_<N>_test.go ../../docs/architecture.md
git commit -m "test: pin the stop-start cutover across the any-rank migration"
```

### Task 1.5: SH PR 1 verification and PR boundary

**Files:** none changed.

- [ ] **Step 1:** Run `go test -race -p 1 -count=1 -tags integration ./...`. Expected: PASS. Watch for fixtures that seed a lone sub-bit or a sub-bit in a deny (for example `migration_000144_test.go` CONTROL rows narrowed by #452 to `C`: narrowed deny values must not carry `S`).
- [ ] **Step 2:** Run `go vet ./... && golangci-lint run ./internal/rbac/... ./internal/voice/... ./internal/database/... ./internal/channels/...`, then the `[internal]` check. Expected: clean, no placeholder output.
- [ ] **Step 3:** Map every §11 "SH PR 1" box to a passing test (pins 1.1; the verdict on role and upsert writes, #477's delegated upsert on both branches included (`TestAnyRankVerdict_DelegatedManagerRefused`, `TestAnyRankVerdict_DelegatedSupersessionRefused`), the validation order, escalation without S on the subset checks, stale re-sends, the inactive-flag round trip, no cross-row pairing on the resolver and the permission routes, the deny 400 and text/bulletin order 1.2; `AssignRole` counting set flags, its server clause (the T2b case of `TestAnyRankAssign_CountsOverrideRowFlags`), the Administrator assigner's cases (U15 as amended: `admin` 200 under Fix F and Fix 1, `adminMasked` checked bit by bit, and the legacy bit-62 case) and the server-scope Administrator test 1.2; #452 R4 and R5 without S (R4 masked after the supersession OR, `TestAnyRankEscalation_DelegatedSupersessionCarryingS`), MFA on merged values and copies never prompting 1.3; CHECKs, migration and sync 1.4, with the inactive column in the copies 1.6; the stop-start cutover 1.9; the verdict on deletes (delegated included), sync enable's own-rows read, the category cascades as copies, sync disable and the copies 1.6; type changes refused with every row unchanged (`TestTypeChange_RefusedKeepsAnyRankRows`), and synced moves, reorders and group delete as exempt 1.7; the wire merge 1.8; docs 1.1-1.9). The effective endpoint's half of no cross-row pairing is SH PR 3's (Task 3.2). Record new-code coverage (≥ 80 %) and the SonarCloud result.
- [ ] **Step 4:** The orchestrator pushes and opens the draft PR against `feature/channel-scoped-delegation`. Title `feat: add voice any-rank permission bits, the inactive-flag column and the owner/administrator verdict`; body carries a `Refs` line for the tracker issue, the U1-U4 and U14 answers, the U15 resolution and the U16 answer, "must not release without SH PR 2", and "the upgrade is stop-start; the deploy script does not run old and new binaries together". Reviewers: `rbac-reviewer`, `security-reviewer`, the migration reviewer.

---

## SH PR 2: rank-aware voice authorization (§7.2)

### Task 2.1: `VoiceRankTx`, the voice-local rank (D-P8)

**Files:**
- Create: `internal/rbac/voice_rank.go`, `internal/rbac/voice_rank_test.go` (`package rbac_test`)
- Modify: `internal/rbac/cross_server_row_test.go` (the hierarchy subtest near `:91`)

**Interfaces:**
- Consumes: `canonicalPermissionIDs`, `RawRolePermissions`, `rowQuerier` (`internal/rbac/resolver.go`).
- Produces: `type VoiceRank uint8`; `const ( RankAtOrAbove VoiceRank = iota + 1; RankBelow; RankSelf )` (zero is invalid, never returned with a nil error); `func (r *Resolver) VoiceRankTx(ctx context.Context, q rowQuerier, serverID, actorID, targetID string) (VoiceRank, error)`; `func (r *Resolver) VoiceRank(ctx context.Context, serverID, actorID, targetID string) (VoiceRank, error)` (pool wrapper on `r.db`). `checkHierarchy` unchanged.

- [ ] **Step 1: Write the failing tests**
- `TestVoiceRankTx_Table`. Fixture: owner; admin (position 50, `PermAdministrator`); `modA`, `modB` (both position 5); `senior` (position 10); `base`, `base2` (`@all` only). Rows: owner→owner, owner→admin `AtOrAbove`; admin→owner `Below`; admin→admin, admin→senior `AtOrAbove`; modA→modB `AtOrAbove`; modA→modA `Self`; modA→base `AtOrAbove`; modA→senior, modA→owner `Below`; base→base2 `AtOrAbove`; base→base `Self`; modA→owner ID in upper case `Below`.
- `TestVoiceRank_CheckHierarchyParity`: over every ordered pair (self included): `CheckHierarchyTx == nil` ⇒ `RankAtOrAbove`; `RankAtOrAbove` with unequal max positions ⇒ `CheckHierarchyTx == nil`; `VoiceRankTx(a,a) == RankSelf` ⇔ `CheckHierarchyTx(a,a) != nil`.
- `TestVoiceRank_PoolEqualsTx`: `VoiceRank` equals `VoiceRankTx` on a `ts.DB` transaction for every pair.
- `cross_server_row_test.go`, subtest "hierarchy ceiling ignores the foreign role's position": `res.VoiceRank(ctx, serverA, holder.ID, above.ID) == rbac.RankBelow` and the reverse `== rbac.RankAtOrAbove`.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run '^(TestVoiceRankTx_Table|TestVoiceRank_CheckHierarchyParity|TestVoiceRank_PoolEqualsTx|TestCrossServerMemberRoleRowGrantsNothing)$'`. Expected: build failure `undefined: rbac.VoiceRankTx`.

- [ ] **Step 3: Implement in `voice_rank.go`** — order (D-P8): (1) actor is owner → `AtOrAbove`; (2) `RawRolePermissions(actor)` has bit 62 → target is owner ? `Below` : `AtOrAbove`; (3) actor is target → `Self`; (4) target is owner → `Below`; (5) `checkHierarchy`'s `actor_max`/`target_max` query with `>=` and server-qualified joins `r.server_id = mr.server_id` → `AtOrAbove` else `Below`. Canonicalize IDs with `canonicalPermissionIDs`; wrap errors with `errMsgHierarchyCheckFailed`. File comment: kick, ban, timeout and roles keep `checkHierarchy`.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/rbac/voice_rank.go internal/rbac/voice_rank_test.go internal/rbac/cross_server_row_test.go
git commit -m "feat: add voice-local rank with equal-or-lower reach"
```

### Task 2.2: Rank-aware channel helpers and the pool over-approximation (D-P9, D-P10, A15)

**Files:**
- Modify: `internal/voice/mod_authority.go` (`filterAuthorizedSessionSpecsTx` `:256`, `requireActorVoiceChannelPermTx` `:297`, `authorizeMoveDestinationTx` `:155`, `authorizeMoveSourcesTx` `:177`, #452 PR 2 planned `mayHoldMoveSomewhere`); `internal/voice/handlers.go` (callers compile, behaviour unchanged); `internal/voice/mod_authority_export_test.go` (shims; export `ErrVoiceModHierarchyForTest`)
- Test: `internal/voice/mod_authority_test.go` (`package voice`, unit), `internal/voice/mod_authority_integration_test.go`

**Interfaces:**
- Consumes: Task 2.1 `VoiceRank` constants.
- Produces:
  - `func voiceNeed(rank rbac.VoiceRank, parent, sub rbac.Permission) (rbac.Permission, error)` — `parent` for `AtOrAbove`, `parent|sub` for `Below`, `errVoiceModHierarchy` for `Self`, a non-sentinel error for zero.
  - `func voiceChannelHasAll(p, need rbac.Permission, actorAdmin bool) bool` — `actorAdmin || (p&^rbac.PermAdministrator)&need == need`, the test for every channel-scope value (D-P9). Each helper below sets `actorAdmin` once per call from `rbac.RawRolePermissions(ctx, tx, serverID, actorID)` carrying bit 62 (VoiceRank step 2's test) and runs every per-channel check through it.
  - `func filterAuthorizedSessionSpecsTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, parent, need rbac.Permission, specs []voicecommand.CommandSpec) ([]voicecommand.CommandSpec, error)` — per visible channel: no `parent` → `errVoiceModPermission`; `parent` without `need` → `errVoiceModHierarchy`; zero `parent` or `need` → `errVoiceModZeroPermission`.
  - `func requireActorVoiceChannelPermTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string, parent, need rbac.Permission) error` — same split.
  - `func authorizeMoveDestinationTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, destID string, need rbac.Permission) (rbac.Permission, error)` — `need == 0` is a self-move (VIEW and JOIN only); missing VIEW, JOIN or `PermMoveMembers` → `errVoiceModPermission`; Move without `need` → `errVoiceModHierarchy`.
  - `func authorizeMoveSourcesTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, need rbac.Permission, sources []string) ([]string, error)` — same split per visible source.
  - `func mayHoldVoicePermSomewhere(ctx context.Context, db *sql.DB, serverID, actorID string, bits rbac.Permission) (bool, error)` — #452's `mayHoldMoveSomewhere` renamed and parameterized (keep #452's querier type if it differs). True for the owner, raw bit 62, server-qualified role `BIT_OR` holding all of `bits`, or an override on a voice channel of this server with `allow & bits = bits` for the actor, one of their server-qualified roles, or `@all`. Reads only `servers`, `member_roles`, `roles`, `channels` and the override table.

- [ ] **Step 1: Write the failing tests**
- `TestVoiceNeed`: `(AtOrAbove,18,33) == 262144`; `(Below,18,33) == 8590196736`; `Self` → `errVoiceModHierarchy`; `VoiceRank(0)` → non-nil, not the hierarchy sentinel.
- `TestVoiceChannelHasAll`: `(262144|1<<62, 8590196736, false)` false; `(1<<62, 262144, false)` false; `(8590196736, 8590196736, false)` true; `(1<<62, 8590196736, true)` true.
- Extend `TestFilterAuthorizedSessionSpecsTx` (channel holds `18`, `need = 18|33` → `ErrVoiceModHierarchyForTest`; lacks `18` → `ErrVoiceModPermissionForTest`; holds `18|33` → spec kept; role `18` plus a legacy user row on the channel allowing `PermAdministrator`, seeded as in `TestAnyRankVerdict_ChannelScopeAdministratorIsNotAdministrator` (Task 1.2), `need = 18|33` → `ErrVoiceModHierarchyForTest`; an actor whose role holds `PermAdministrator` only, on a server that does not enforce MFA → spec kept) and `TestRequireActorVoiceChannelPermTx`, `TestAuthorizeMoveDestinationTx`, `TestAuthorizeMoveSourcesTx` with the same rows on `20`/`20|35`; destination `need = 0` passes with VIEW and JOIN only.
- `TestMayHoldVoicePermSomewhere` subtests: role `18`, `bits 18` → true, `bits 18|33` → false; role `18|33` → true for `18|33`; no role bit and a voice-channel user override allowing `18|33` → true, the same on a **text** channel → false; `@all` override allowing `18` → true for `18`; owner and raw bit 62 → true for all `bits`; a foreign server's role holding `18|33` (planted as in `cross_server_row_test.go`) → false; `stmthook.Open` pool armed `[]string{"voice_participants"}` reports `seen == 0` after every call.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^(TestVoiceNeed|TestVoiceChannelHasAll|TestFilterAuthorizedSessionSpecsTx|TestRequireActorVoiceChannelPermTx|TestAuthorizeMoveDestinationTx|TestAuthorizeMoveSourcesTx|TestMayHoldVoicePermSomewhere)$'`. Expected: build failure.

- [ ] **Step 3: Implement** — every channel-scope check calls `voiceChannelHasAll` and every server-scope check `hasAllPerms`. Existing callers pass `parent = need =` today's bit (and `need = PermMoveMembers` for a non-self move) so behaviour is unchanged until Tasks 2.3-2.5.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/voice/...`. Expected: PASS, package green.

- [ ] **Step 5: Commit**

```bash
git add internal/voice/mod_authority.go internal/voice/handlers.go internal/voice/mod_authority_export_test.go internal/voice/mod_authority_test.go internal/voice/mod_authority_integration_test.go
git commit -m "feat: split voice channel checks into parent and rank need"
```

### Task 2.3: Rank-aware preamble, session mute and deafen, and Disconnect (L2, L10, L14, I1, I4)

**Files:**
- Modify: `internal/voice/mod_authority.go` (`voiceModPreamble` `:28`, `authorizeVoiceModWith` `:45`, package comment `:16-25`: the server-scope bit is no longer required for every action)
- Modify: `internal/voice/handlers.go` (`voiceModContext` `:926`, `revalidateVoiceModAuthorityTx` `:944`, `guardVoiceModEffectTx` `:988`, `authorizeVoiceMod` `:1012` removed or a thin wrapper, `userLevelAction` `:1211`, `UserMute`/`UserDeafen` `:1386-1398`, `ServerDisconnect` `:1410`)
- Modify: `internal/voice/mod_authority_export_test.go` (`AuthorizeVoiceModWithForTest(parent, sub rbac.Permission, scope int, allowSelf bool)`); `internal/voice/disconnect_test.go`, `internal/voice/handlers_test.go` where they assert the old rule
- Create: `internal/voice/voice_rank_routes_test.go` (`package voice_test`)
- Modify: `../../docs/api/openapi.yaml` (`/user-mute` near `:17956`, `/user-deafen` `:17902`, `/disconnect` `:17564`): rank rule, the A15 403 split, channel-granted session mute

**Interfaces:**
- Consumes: Tasks 2.1, 2.2.
- Produces:
  - `type voiceModScope uint8` with `scopeSession`, `scopeServer`, `scopeMove`, `scopeDisconnect`, `scopeRevoke`.
  - `type voiceModPreamble struct { parent, sub rbac.Permission; scope voiceModScope; allowSelf bool }` — replaces `perm`, `requireHierarchy` and #452's planned `skipServerScopePerm`.
  - `voiceModContext` gains `parent, sub, need rbac.Permission`, `scope voiceModScope`, `rank rbac.VoiceRank`, `targetIsOwner bool` (set in the transaction, only when `rank == RankBelow`).
  - `func revalidateVoiceModAuthorityTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, mod *voiceModContext, actorID string) error` — membership, then `VoiceRankTx` and `voiceNeed` again into `mod.rank`/`mod.need`; for `scopeServer` only, `ResolveServerPermissionsTx` without `parent` → `errVoiceModPermission`, without `need` → `errVoiceModHierarchy`.
  - `func (h *Handler) guardVoiceModEffectTx(c *gin.Context, tx *sql.Tx, mod *voiceModContext, failMsg string) bool`
  - `func targetIsServerOwnerTx(ctx context.Context, tx *sql.Tx, serverID, targetID string) (bool, error)` (canonical `servers.owner_id` compare)
  - `func (h *Handler) userLevelAction(c *gin.Context, parent, sub rbac.Permission, action, successMsg, failMsg string)`
  - Fixture `rankFixture`, `newRankFixture(t *testing.T, tag string, actorPerms rbac.Permission) rankFixture`: users `owner`, `admin` (position 50, `PermAdministrator`), `actor` (position 5, `actorPerms`), `peer` (position 5, no voice bits), `senior` (position 10, no voice bits), `lower` (`@all` only); voice channel `chX` joined by `peer`, `senior`, `lower`, `owner`, `admin` with seeded outbox sessions; `do(t, actor testhelpers.TestUser, method, suffix, targetID string, body any) (int, string)`; `const hierarchyBody = `{"error":"Cannot moderate a member with equal or higher role position"}``. Reuses `insufficientBody` and `notMemberBody` from `moderation_preamble_test.go`.

Pool order (before `BeginTx`, §7.2 route table): **`scopeSession`** — existing self 400, membership, `VoiceRank`; no `mayHoldVoicePermSomewhere(parent)` → 403 insufficient; `Below` and no `mayHoldVoicePermSomewhere(parent|sub)` → 403 hierarchy; no server-scope `HasPermission`. **`scopeDisconnect`** — membership, rank (`Self` → 403 hierarchy), the same two checks with `PermMoveMembers`/`PermMoveMembersAnyRank`. A `VoiceRank` or `mayHold` error is logged and skips that pool check (I2); an unknown rank uses `need = parent` in the pool. In the transaction: `guardVoiceModEffectTx`, then `filterAuthorizedSessionSpecsTx(parent, mod.need)`; the server-scope revalidation of these routes is removed.

- [ ] **Step 1: Write the failing tests** (`voice_rank_routes_test.go`, each written as the attack it blocks)
- `TestUserMute_EqualRank_Queued`: actor `18` → `peer`: 202 with an outbox command for `chX`.
- `TestUserMute_HigherAndOwner_HierarchyWithoutAnyRank`: actor `18` → `senior`, → `owner`: 403 `JSONEq(hierarchyBody)`, no outbox rows.
- `TestUserMute_HigherAndOwner_QueuedWithAnyRank`: actor `8590196736` → `senior`, → `owner`: 202.
- `TestUserDeafen_RankRule`: the three cases with `19` and `17180393472`.
- `TestUserMute_ChannelGrantedMuteOnly` (L10): role without Mute, `chX` role override allows `18`: `/user-mute` of `lower` 202; `/mute` of `lower` 403 `insufficientBody`; target in a visible `chY` without Mute → `/user-mute` 403 `insufficientBody`; same target with `chY` hidden (user deny of VIEW) → 400 `{"error":"Target user is not in a voice channel"}`.
- `TestUserMute_SubBitWithoutParentConfersNothing` (I4): role `18|33`, `chX` user deny of `18` on the actor: `/user-mute` of `lower` and of `senior` → 403 `insufficientBody`.
- `TestUserMute_LosesAnyRankBeforeTx_Refused` (race): router pool `stmthook.Open`, armed `[]string{"pg_advisory_xact_lock"}` with a `between` running `UPDATE roles SET permissions = 262144 WHERE id = $actorRole` on `ts.DB`; actor `18|33` → `senior`: 403 `hierarchyBody`, no outbox rows, `seen == 1`.
- `TestAnyRank_UnenrolledOnEnforcingServer_StillActs`: `testhelpers.SetServerMFAEnforcement(t, db, server, true)`, nobody enrolled; actor `18|33` session-mutes `senior` 202; `admin` session-mutes `owner` 202 (D-P14, I5).
- `TestDisconnect_RankRule`: actor `20` → `peer` 202, → `senior` 403 `hierarchyBody`; actor `34360786944` → `senior`, → `owner` 202; actor `20` → self 403 `hierarchyBody`; `owner` → self 202.
- `TestDisconnect_NoMoveAnywhere_InsufficientBeforeBeginTx`: actor `0` → `lower` 403 `insufficientBody`, finishing within 2 s while a test transaction holds `rbac.LockServerVisibilityCapture` (the `TestVoiceModeration_RefusedCallersTakeNoVisibilityLock` shape).
- `TestServerDisconnect_HierarchyBlocked` (`disconnect_test.go:67`) also asserts `JSONEq(hierarchyBody)`. `TestServerModeration_UppercaseOwnerStillProtectedByHierarchy` is unchanged and must still pass.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^(TestUserMute_|TestUserDeafen_|TestDisconnect_|TestAnyRank_|TestServerDisconnect_HierarchyBlocked)'`. Expected: FAIL (`EqualRank` 403, `ChannelGrantedMuteOnly` 403 on `/user-mute`, `QueuedWithAnyRank` 403).

- [ ] **Step 3: Implement** — `UserMute` passes `(PermMuteMembers, PermMuteMembersAnyRank)`, `UserDeafen` `(PermDeafenMembers, PermDeafenMembersAnyRank)`, `ServerDisconnect` `scopeDisconnect` with `(PermMoveMembers, PermMoveMembersAnyRank)`. U13: the only callers are the server routes in `internal/voice/handlers.go`; no DM path uses these helpers (confirm with `grep -rn 'authorizeVoiceMod\|revalidateVoiceModAuthorityTx' internal/`).

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/voice/...`. Expected: PASS; each updated old-rule test is named in the commit body.

- [ ] **Step 5: Commit**

```bash
git add internal/voice/ ../../docs/api/openapi.yaml
git commit -m "feat: rank-aware session mute, deafen and disconnect"
```

### Task 2.4: Server mute and deafen with the visible-channel deny step (L10, L11, L13, D-P11, D-P12)

**Files:**
- Modify: `internal/voice/handlers.go` (`ServerMute`, `ServerUnmute`, `ServerDeafen`, `ServerUndeafen` `:1272-1383` on `scopeServer`; `applyServerEnforcement` `:1156`; `enforcementParams` gains `sub rbac.Permission` and `auditAction string`; new `refuseVisibleChannelDenyTx`)
- Modify: `internal/voice/persistent_mute_scope_test.go:86` (invert `TestServerMute_ChannelDenyMute_StillApplies`, rename `TestServerMute_ChannelDenyMute_Blocks`); `internal/voice/voice_rank_routes_test.go`
- Modify: `../../.claude/rules/domains/backend.md` § Voice moderation authority (`:1227`): replace "stay at server scope by decision; do not add a channel step to them" with the L11 rule (server scope holds `need`, and every **visible** voice channel the target occupies holds `need`; hidden channels skipped)
- Modify: `../../docs/api/openapi.yaml` (`/mute` and `/deafen` POST and DELETE near `:17705`, `:17443`)

**Interfaces:**
- Consumes: Task 2.3 (`rankFixture`, `scopeServer` revalidation, `guardVoiceModEffectTx`); `resolveActorVoiceChannelTx` (`mod_authority.go:112`), `findVoiceChannelsTx` (`:136`).
- Produces: `func (h *Handler) refuseVisibleChannelDenyTx(ctx context.Context, tx *sql.Tx, serverID, actorID, targetID string, parent, need rbac.Permission) (visible []string, err error)` — skips absent or non-VIEW channels; no `parent` → `errVoiceModPermission`; no `need` → `errVoiceModHierarchy`; target not in voice → `nil, nil`. Task 2.6 audits `visible`.

Pool for `scopeServer`: membership; cached `GetEffectivePermissions(server, actor, "")` holds `parent` (`hasAllPerms`) else 403 insufficient (a read error keeps today's 500 `errMsgFailedCheckPerms`); rank: `Self` → 403 hierarchy, `Below` without `parent|sub` at server scope → 403 hierarchy. Transaction: `guardVoiceModEffectTx`, `refuseVisibleChannelDenyTx`, then the existing write and snapshot. In `ServerUnmute` the step runs before the `FOR UPDATE` read of `server_deafened`; `findVoiceChannelsTx` takes no row lock (U11).

- [ ] **Step 1: Write the failing tests**
- `TestServerMute_ChannelDenyMute_Blocks`: `chX` user deny of `18` on the actor → `/mute` 403 `insufficientBody`, `serverMuted` false.
- `TestServerUnmute_ChannelDenyMute_Blocks`: `server_muted = true`, add the deny → `DELETE /mute` 403, still muted.
- `TestServerDeafen_ChannelDenyDeafen_Blocks`: POST and DELETE `/deafen` with a deny of `19`.
- `TestServerMute_HiddenChannelDeny_Applies`: target only in `chH`, actor user deny `9|18` there → `/mute` 200, `serverMuted` true.
- `TestServerMute_TargetNotInVoice_ServerScopeDecides`: no participant row → 200.
- `TestServerMute_AdminWithChannelDeny_Applies`: `admin` with a `chX` user deny of `18` → `/mute` of `lower` 200.
- `TestServerMute_RankRule`: actor `18`: `peer` 200, `senior`/`owner` 403 `hierarchyBody`; actor `18|33`: `senior` 200.
- `TestServerUnmute_NonAdminSelf_Hierarchy`: owner server-mutes the actor (role `18`); actor `DELETE /mute` on self → 403 `hierarchyBody`, still muted.
- `TestServerUnmute_OwnerSelfAfterAdminMute`: `admin` `POST /mute` on `owner` 200; `owner` `DELETE /mute` on self 200, `serverMuted` false.
- `TestServerMute_TwoChannels_VisibleDenyRefuses` (Review Focus 6): target in `chX` (visible, deny of `18`) and `chH` (hidden) → 403; control without the `chX` deny → 200.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^(TestServerMute_|TestServerUnmute_|TestServerDeafen_)'`. Expected: FAIL (`ChannelDenyMute_Blocks` 200, `NonAdminSelf_Hierarchy` 200).

- [ ] **Step 3: Implement** — `ServerMute`/`ServerUnmute` pass `(PermMuteMembers, PermMuteMembersAnyRank)`; `ServerDeafen`/`ServerUndeafen` pass `(PermDeafenMembers, PermDeafenMembersAnyRank)` (L13).

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/voice/...`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/voice/ ../../.claude/rules/domains/backend.md ../../docs/api/openapi.yaml
git commit -m "feat: apply visible channel denies to server mute and deafen"
```

### Task 2.5: Rank-checked Move and Revoke Temporary Access, and ADR-0023 Decision 5 (L14, L15, D-P19, I7)

**Files:**
- Modify: `internal/voice/handlers.go` (`ServerMove` `:1584` and its ADR comment block `:1565-1583`; #452 PR 2 planned `preflightMoveDestination` gains `need rbac.Permission`, 0 for a self-move; `decideServerMoveTx` `:1707`; `serverMoveDecision` `:1689`; `prepareModeratedMove` `:1811`; `RevokeTempAccess` `:1488`; `preflightRevokeChannelScope` `:1937`)
- Modify: `internal/voice/mod_authority.go` (`revalidateMoveActorTx` `:211`, `revalidateVoiceMoveAuthorityTx` `:233`)
- Modify: `internal/voice/temp_grants.go`: the grant writer's `ON CONFLICT … DO UPDATE SET`, which runs only on a temporary row, also sets `inactive_any_rank = 0` (D-P19, review finding F8).
- Modify: `../../docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md`: **Decision 5** after #452's amendment, in the in-place "Decision N" style — Move is no longer the hierarchy exception; the rank rule (D-P8, D-P9); the §7.2 route table; the server-mute channel step (mark Decision 3's "stay at server scope" bullet "Superseded by Decision 5"); the reviewer note "multi-bit checks use `hasAllPerms`; `checkHierarchy` stays strict for kick, ban, timeout and roles"; accepted consequences D-P12, D-P14, D-P15, D-P16; add `internal/rbac/voice_rank.go` to Implementation references
- Modify: `../../.claude/rules/domains/backend.md:1232`: replace "`ServerMove` is the only `requireHierarchy=false` call" with the rank rule (`VoiceRankTx`; parent for `AtOrAbove`, `parent|sub` for `Below`; `Self` refused except owner, Administrators and self-move) and the `mayHoldVoicePermSomewhere` over-approximation (refuse-only, no voice-state read)
- Modify: `../../docs/api/openapi.yaml` (`/move` near `:17628`, `/temp-access` `:17828`)
- Test: `internal/voice/move_test.go`, `internal/voice/temp_access_revoke_test.go`, `internal/voice/move_authority_internal_test.go`, `internal/voice/voice_rank_routes_test.go`

**Interfaces:**
- Consumes: Task 2.2 move and channel helpers with `need`; Task 2.3 `scopeMove`, `scopeRevoke`, `revalidateVoiceModAuthorityTx`; Task 1.1 `TestTempGrantAllow_CarriesNoModerationBits` (the constant pin, not repeated here); Task 1.4 backfill statement.
- Produces:
  - `func revalidateVoiceMoveAuthorityTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, targetID, sourceID, destID string) error` — recomputes rank and `need` in the grant transaction.
  - `serverMoveDecision.anyRankUsed bool` = `mod.rank == rbac.RankBelow`; `decision.crossed` keeps its `CheckHierarchyTx` meaning.
  - `func (h *Handler) preflightRevokeChannelScope(c *gin.Context, serverID, actorID, channelID string, parent, need rbac.Permission) bool`

Pool: **Move** — membership (#452), rank for a non-self move, `preflightMoveDestination(need)` after `parseMoveRequest` and before `BeginTx`; self-move path unchanged. **Revoke** — membership, rank (`Self` → 403 hierarchy), `preflightRevokeChannelScope(PermMoveMembers, need)`. Transaction: destination and every visible source use `mod.need`; the grant closure repeats them; Revoke runs `revalidateVoiceModAuthorityTx` then `requireActorVoiceChannelPermTx(PermMoveMembers, mod.need)`.

- [ ] **Step 1: Write the failing tests**
- Rename `TestServerMove_HierarchyBypass_AuditsCrossing` (`move_test.go:225`) to `TestServerMove_HigherTargetNeedsAnyRank`: mover role `20` → 403 `hierarchyBody`, `auditMoveCount == 0`; after `UPDATE roles SET permissions = 34360786944` → 200, `auditMoveCount == 1`, `moveAuditMeta(…, "hierarchy_crossed") == "true"`. `TestServerMove_HierarchyCrossNoGrant_Audited` (`:574`) uses a mover role `20|35`.
- `TestServerMove_HigherTarget_RefusedBeforeBeginTx`: mover `20` → `senior` 403 `hierarchyBody` within 2 s while a test transaction holds `LockServerVisibilityCapture`.
- `TestServerMove_SourceWithoutAnyRank_RefusesBelowMove`: mover role `20`; destination role allow `9|16|17|20|35`; target `senior` in `from` where the mover holds `20` only → 403 `hierarchyBody`, no outbox or broadcast change.
- `TestServerMove_AfterBackfill_MoveRoleMovesOwner`: mover role `20`; run Task 1.4's backfill scoped to this server (`UPDATE roles SET permissions = permissions | 34359738368 WHERE permissions & 1048576 <> 0 AND server_id = $1`); moving `owner` → 200.
- `TestServerMove_EqualRank_NoAnyRankNeeded`: mover `20` → `peer` 200.
- Existing self-move tests pass unedited (run by name).
- `TestModeratedMove_GrantClosureRechecksRank` (`move_authority_internal_test.go`): mover `20|35`, target `senior`, destination the target cannot VIEW (grant path); `f.h.beforeTemporaryGrantForTest` strips `35` from the mover's role → 403 `hierarchyBody`, `moveTempOverrideExists` false.
- `TestModeratedMove_TempGrantStoresExactlyTempGrantAllow` (D-P19 writer half): after a `Below` move that writes a grant (mover `20|35`), the stored row has `allow = 197120`, `deny = 0`, `inactive_any_rank = 0`, `is_temporary = true`. Refresh case: set the temporary row's `inactive_any_rank` to `8589934592` by direct SQL (the inactive CHECK allows it, because `197120` has no bit 18), then call the grant writer again for the same target and channel → `allow 197120`, `deny 0`, `inactive_any_rank 0`, `is_temporary` true; the target's `ResolveEffectivePermissionsUncached` on the destination has none of bits 18, 19, 20, 33, 34, 35 (I7).
- `TestRevokeTempAccess_RankRule`: mover `20` → `peer` 200; → `senior` 403 `hierarchyBody` (keep `TestRevokeTempAccess_HierarchyBlocked`, add the body assertion); mover `20|35` → `senior`, → `owner` 200 with `revoked: true`; mover `20` → self 403 `hierarchyBody`.
- `TestVoiceAuthz_LegacyChannelBit62NeverSatisfies` (D-P9, in `voice_rank_routes_test.go`): `newRankFixture` with actor role `1310720` (`18|20`); voice channels `chX` and `chZ` each carry a user row for the actor allowing `PermAdministrator`, seeded as a legacy row as in `TestAnyRankVerdict_ChannelScopeAdministratorIsNotAdministrator` (Task 1.2: in one committed transaction drop #452's `*_no_admin` CHECK on `channel_permission_overrides`, insert the rows, re-add it `NOT VALID` with #452's definition, U4); a third voice channel `chY`, which no target occupies, carries a user row for the actor allowing `42950983680` (`18|33|20|35`), so the pool's over-approximation admits each request and the transaction decides on `chX` and `chZ`. `/user-mute`, `/move` from `chX` to `chZ` and `/disconnect`, each of `senior` and of `owner` → 403 `JSONEq(hierarchyBody)`, no outbox rows, no move. Control: `admin` (role `PermAdministrator` only, the server not enforcing MFA) session-mutes `senior` in `chX` → 202.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^(TestServerMove_|TestModeratedMove_|TestRevokeTempAccess_|TestVoiceAuthz_LegacyChannelBit62NeverSatisfies)'`. Expected: FAIL (`HigherTargetNeedsAnyRank` 200 at `20`; `LegacyChannelBit62NeverSatisfies` 200 on the move; `GrantClosureRechecksRank` writes the grant).

- [ ] **Step 3: Implement** — Move passes `(PermMoveMembers, PermMoveMembersAnyRank)` with `scopeMove`, `allowSelf: true`; Revoke uses `scopeRevoke`. `tempGrantAllow` is not changed. The grant writer changes only in its refresh, which also sets `inactive_any_rank = 0` (D-P19). Write the ADR, `backend.md` and openapi edits listed above.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/voice/...`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/voice/ ../../docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md ../../.claude/rules/domains/backend.md ../../docs/api/openapi.yaml
git commit -m "feat: rank-check move and temp-access revoke"
```

### Task 2.6: The any-rank audit row (L16, D-P21, I12)

**Files:**
- Modify: `internal/voice/handlers.go` (`const auditActionVoiceAnyRank = "voice_moderation_any_rank"` beside `auditActionVoiceMoved` `:1557`; `auditVoiceAnyRank` beside `auditVoiceMove` `:1911`; `voiceMoveAudit` `:1905` gains `anyRankUsed bool` → metadata `"any_rank_used"`; post-commit call sites in `userLevelAction`, `applyServerEnforcement`, `ServerUnmute`, `ServerDisconnect`, `RevokeTempAccess`)
- Modify: `internal/rbac/audit.go:86-97` (add `"voice_moderation_any_rank"` to the `emitAuditCommitted` allowlist); `internal/rbac/audit_test.go:96` (registered list)
- Modify: `../../.claude/rules/domains/backend.md` § Voice moderation authority: one bullet — every successful `Below` action writes one `voice_moderation_any_rank` row after commit, best-effort; moves record `any_rank_used`
- Test: `internal/voice/voice_rank_routes_test.go`, `internal/voice/move_test.go`

**Interfaces:**
- Consumes: `voiceModContext.rank`, `.sub`, `.targetIsOwner` (2.3); `refuseVisibleChannelDenyTx`'s `visible` (2.4); `serverMoveDecision.anyRankUsed` (2.5).
- Produces: `type voiceAnyRankAudit struct { serverID, actorID, targetID, action string; channelIDs []string; targetIsOwner bool; permission rbac.Permission }`; `func (h *Handler) auditVoiceAnyRank(ctx context.Context, m voiceAnyRankAudit)` — returns at once when `h.audit == nil`; else `h.audit.Log(ctx, serverID, &actor, auditActionVoiceAnyRank, "member", &target, {"action", "channel_ids", "target_is_owner", "permission"})`; a failure logs a fixed message and never changes the response.

Call only when `mod.rank == rbac.RankBelow` and the route returned 2xx (Revoke included when `revoked` is false, per I12's "every successful action"). `action` ∈ `server_mute`, `server_unmute`, `server_deafen`, `server_undeafen`, `user_mute`, `user_deafen`, `disconnect`, `temp_access_revoked`. `channel_ids`: distinct `ChannelID`s of the kept specs (session routes, Disconnect); `visible` (server routes); `[channel_id]` (Revoke). Never a hidden channel. `permission` is `mod.sub` (written as a decimal string by `auditMetadataForStorage`).

- [ ] **Step 1: Write the failing tests**
- `TestAnyRankAudit_BelowWritesOneRow`: table over the eight actions; actor holds `parent|sub`, target `senior`; each 2xx writes exactly one `audit_log` row with `action = 'voice_moderation_any_rank'`, `metadata->>'action'` the route's value, `metadata->>'permission'` `"8589934592"`/`"17179869184"`/`"34359738368"`, `metadata->'channel_ids'` `["<chX>"]`; with target `owner`, `metadata->>'target_is_owner' == "true"`.
- `TestAnyRankAudit_HiddenChannelNeverListed` (Review Focus 6): target in `chX` (visible) and `chH` (hidden); a `Below` server mute writes `channel_ids == ["<chX>"]`.
- `TestAnyRankAudit_AtOrAboveWritesNone`: actor `parent|sub` → `peer`: 2xx, zero rows.
- `TestAnyRankAudit_EmitsSecurityEvent`: the capture used by `TestAuditMirrorOnlyAfterAuthoritativeWrite` (`internal/rbac/audit_test.go:63`) sees one `EventAudit`/`ReasonAuditCommitted` for the row.
- `TestServerMove_BelowMove_RecordsAnyRankUsed`: mover `20|35` → `senior`: `moveAuditMeta(…, "any_rank_used") == "true"`; a crossed-grant move of an `AtOrAbove` target into a hidden channel records `"false"`.
- `TestAuditMirrorRegisteredActionsHaveExactEvents` includes `voice_moderation_any_rank`.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ ./internal/rbac/ -run '^(TestAnyRankAudit_|TestServerMove_BelowMove_RecordsAnyRankUsed|TestAuditMirrorRegisteredActionsHaveExactEvents)'`. Expected: FAIL, no rows.

- [ ] **Step 3: Implement** `auditVoiceAnyRank`, the call sites, the move field and the allowlist entry.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/voice/ internal/rbac/audit.go internal/rbac/audit_test.go ../../.claude/rules/domains/backend.md
git commit -m "feat: audit voice actions that needed any-rank reach"
```

### Task 2.7: Authorize-before-reveal regression across every route (I2, L12) — tests only

**Files:**
- Create: `internal/voice/voice_rank_reveal_test.go` (`package voice_test`), reusing `preambleRoutes` (`moderation_preamble_test.go:27`)

**Interfaces:**
- Consumes: Tasks 2.3-2.5 route behaviour; `testhelpers.SetupTestServerWithRouterDB` with `stmthook.Open`.
- Produces: nothing in production; a reviewer gates I2 on its own.

- [ ] **Step 1: Write the tests**
- `TestVoiceRankRoutes_HiddenTargetReadsAsAbsent`: for each `preambleRoutes` entry, actor holds `parent|sub` and a user deny of VIEW on `chH`; a target only in `chH` and a member not in voice get byte-identical status and `strings.TrimSpace` body (self-move excluded, as today).
- `TestVoiceRankRoutes_PoolRefusalsReadNoVoiceState`: for each route, both pool refusals (no parent anywhere → `insufficientBody`; parent without sub on `senior` → `hierarchyBody`) through a router pool armed `[]string{"voice_participants"}`, and again `[]string{"voice_enforcement_sessions"}`: `seen == 0`.
- `TestVoiceRankRoutes_RefusalBodiesUnchanged`: every refusal body equals one of `insufficientBody`, `hierarchyBody`, `notMemberBody`, or the existing not-in-voice and self bodies, with no new keys.

- [ ] **Step 2: Run** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^TestVoiceRankRoutes_'`. Expected: PASS. A failure is fixed in the owning route's file in this commit, named in the commit body.

- [ ] **Step 3: Commit**

```bash
git add internal/voice/voice_rank_reveal_test.go
git commit -m "test: lock authorize-before-reveal for rank-aware voice routes"
```

### Task 2.8: The `voice_any_rank` capability flag (D-P20, I11)

**Files:**
- Modify: `internal/rbac/handlers.go`: `ListRoles` sets `resp["capabilities"] = gin.H{"voice_any_rank": true}`. `ListChannelOverrides` and `ListCategoryOverrides` take `capabilities` from a new list-only helper, `overrideListCapabilities()`, which carries `channel_scoped_management` and `voice_any_rank`. `GetMyChannelPermissions` stays on #452's `channelScopedManagementCapability()` (D-P20, review finding B8).
- Modify: `internal/rbac/override_catalog.go`: add `overrideListCapabilities()` beside `channelScopedManagementCapability()`. If SH PR 3's Task 3.4 created it first, add `voice_any_rank` to it.
- Modify: `../../docs/api/openapi.yaml` (`GET /servers/{id}/roles`, `GET /channels/{id}/overrides`, `GET /categories/{id}/overrides` response schemas)
- Create: `internal/rbac/voice_any_rank_capability_test.go` (`package rbac_test`)

**Interfaces:**
- Consumes: #477's `capabilities` object on both override list GETs and `channelScopedManagementCapability()` (`internal/rbac/override_catalog.go`).
- Produces: `func overrideListCapabilities()`, with the return type of `channelScopedManagementCapability()`; wire field `capabilities.voice_any_rank` (JSON `true`) on the three GETs and never on `GET /channels/{id}/permissions`. Task 3.4 adds `effective_permissions` to `overrideListCapabilities()`.

- [ ] **Step 1: Write the failing test** — `TestCapabilities_VoiceAnyRank`: `GET /api/v1/servers/{id}/roles` as a plain member, `GET /api/v1/channels/{voice}/overrides` and `GET /api/v1/categories/{id}/overrides` as the owner, decoded into `struct{ Capabilities struct{ VoiceAnyRank *bool `json:"voice_any_rank"`; ChannelScopedManagement *bool `json:"channel_scoped_management"` } `json:"capabilities"`; Roles json.RawMessage `json:"roles"`; Viewer json.RawMessage `json:"viewer"` }`: `VoiceAnyRank` non-nil and true on all three; `ChannelScopedManagement` non-nil and true on the override GETs; `Roles` and `Viewer` non-empty on the roles GET. `GET /api/v1/channels/{voice}/permissions` as the owner, decoded the same way: `ChannelScopedManagement` true and `VoiceAnyRank` nil.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run '^TestCapabilities_VoiceAnyRank$'`. Expected: FAIL, `VoiceAnyRank` nil.

- [ ] **Step 3: Add the three fields and the openapi schema entries.**

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'ListRoles|ListChannelOverrides|ListCategoryOverrides|TestListOverrides_CatalogAndCapabilityDecimal'`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/rbac/handlers.go internal/rbac/override_catalog.go internal/rbac/voice_any_rank_capability_test.go ../../docs/api/openapi.yaml
git commit -m "feat: advertise voice_any_rank capability"
```

### Task 2.10: A deny of a parent removes its sub-bit at that level (D-P29, I4)

Runs after Task 2.8 and before Task 2.9.

**Files:**
- Modify: `internal/rbac/sub_permission.go` (`expandAnyRankDeny`)
- Modify: `internal/rbac/resolver.go`: `channelOverrides.apply` applies `expandAnyRankDeny` to `o.roleDeny` and `o.userDeny`. This covers `applyChannelOverrides`, the batched path, `readChannelOverrides`, and #477's `ChannelPermissionsWithCandidate` and `RawChannelPermissions`, which both fold `readChannelResolveInputs`' rows through `foldChannelOverrideRows`, so #452 R5's before and after values get the expansion with no extra site (review finding F9). The two deny aggregates of `sbacChannelOverrideColumns` become `(x | (((x >> 18) & 7) << 33))` with `x` the existing `COALESCE(BIT_OR(cpo.deny) FILTER (…), 0)`, fully parenthesized (PostgreSQL evaluates `&`, `|`, `#`, `<<`, `>>` left to right at one level), which covers the SQL formulas of `visibleChannelIDs` and `allVisibleChannelIDs`. Applying it in both places is idempotent.
- Modify: #452's per-channel `AssignRole` check (#477, `internal/rbac/`; present at `213c1698`, absent at `ac5a3d5ff`; use the names on the final head) (D-P28, D-P29, review finding A1, U15). `roleChannelOverrideAllowsQuery` selects `o.inactive_any_rank` after `o.allow` (`SELECT o.channel_id, o.allow, o.inactive_any_rank`). That keeps the prefix #477's `dgRoleChannelAllowsFragment` (`override_delegation_integration_test.go:1059`) arms in `TestAssignRole_ChannelConferralPreCheckFaultFallsThroughToTransaction`. Any other column order must update that fragment in the same commit. `readRoleChannelConferrals` is #477's rename of `readRoleChannelConferralsTx` (`4e917c66`); at `dd2239f0` it is `readRoleChannelConferrals(ctx context.Context, q rowsQuerier, serverID, roleID string)`. It scans both columns and takes a merged-read flag, set for an assigner who is neither the Owner nor an Administrator by SH PR 1's test (masked server-scope `actorPerms.Has(PermAdministrator)`). It has two callers, and both take the merged read under the same flag rule: `requireRoleChannelConferralsHeldTx` on tx, and #477's refuse-only `preCheckRoleChannelConferrals` on `h.db`, which `AssignRole` runs after `preCheckRoleMutation` and before `withServerChannelKeyAuthorityMutation`. Neither caller holds `actorPerms`, and both read the conferrals before they resolve held. Derive the flag in one of two ways. The first is from the owner and masked-base facts `conferrableChannelPermissions` already resolves: return them beside held. The second is through `ResolveServerPermissionsTx(ctx, q, …)`, which accepts the pool. Either way, decide the merge before `roleChannelConferralsHeld` compares, and keep a row whenever its merged bits are non-zero. In the pre-check, a read or resolve error returns nil and falls through, like its other reads. A live-only pre-check would let a merged-S refusal reach `PrepareCapture` and the advisory lock. That gives a 403 below the capture bound and a 500 above it, which is the oracle #477's pre-check closes. `roleChannelConferredBits` returns `(allow | inactive_any_rank) &^ PermAdministrator` under the merged read and today's `allow &^ PermAdministrator` otherwise, and a row is dropped only when that value is 0. The Owner keeps the live read. #477 Fix 1's skip applies under both reads: once the held set is read, a channel whose masked held set carries bit 62 is skipped before its bits are compared (at `dd2239f0` the skip is `if have&PermAdministrator != 0 { continue }` in `roleChannelConferralsHeld` (`internal/rbac/handlers.go`), the comparison that `requireRoleChannelConferralsHeldTx` and `preCheckRoleChannelConferrals` share; leave it unchanged, and compute the merged bits before the comparison), so an Administrator whose masked permissions carry bit 62 is never checked per channel, and an MFA-masked Administrator gets the merged read, which its masked set covers for S (U15, amended). The held side is `(*Resolver).conferrableChannelPermissions(ctx, q rowsQuerier, …)`, which `ConferrableChannelPermissionsTx` (tx) and `preCheckRoleChannelConferrals` (pool) both call. It reaches `channelOverrides.apply` through `applyBatchedChannelOverrides(ctx, q rowsQuerier, …)` (`permsByChannel[channelID] = o.apply(basePerms)`, resolver.go:555 at `dd2239f0`), so the deny expansion there covers both callers with no extra site.
- Modify: `internal/rbac/channel_viewers.go`: the same expression on the deny columns (`:83`, `:98`).
- Modify: `internal/rbac/cache.go`: `permValueVersion` (`:65`) `"2"` → `"3"`, so an entry an older binary computed without the expansion is never served.
- Modify: whichever of this task and SH PR 3 lands second: `effectiveRoleValues` (Task 3.1) uses `expandAnyRankDeny(rowDeny)`, and the PR 3 formula tests (`TestEffectiveValues_ClientDraftFormula_Property`, `TestEffectiveOverrides_Channel_ClientFormulaHoldsForEveryStoredRow`) assert `(without | live(allow)) &^ expandAnyRankDeny(deny) == with`. Their seeds already meet SH PR 1's CHECKs (Task 3.2), so only the formula changes here.
- Modify: `../../.claude/rules/domains/backend.md` § Voice moderation authority: the deny expansion, its sites and the cache version.
- Create: `internal/rbac/deny_expansion_test.go` (`package rbac`), `internal/rbac/deny_expansion_integration_test.go` (`//go:build integration`); Modify: `internal/voice/voice_rank_routes_test.go`

**Interfaces:**
- Consumes: Task 1.1 constants; Task 2.3 `rankFixture`.
- Produces: `func expandAnyRankDeny(d Permission) Permission` — `d | (((d >> 18) & 7) << 33)`.

- [ ] **Step 1: Write the failing tests**
- `TestExpandAnyRankDeny_Matrix`: `1<<18` → `1<<18|1<<33`; `1<<19|1<<20` → `1<<19|1<<20|1<<34|1<<35`; `1<<33` → `1<<33`; `0` → `0`. Property over 10 000 values from `rand.New(rand.NewPCG(71, 29))`: `E(E(d)) == E(d)` and `E(a|b) == E(a)|E(b)`.
- `TestDenyExpansion_EveryResolverEntryPoint`: member `m` with role A `34360786944`; voice channel X with a role-target row for A denying `1048576` and a user row for `m` allowing `1048576`. `GetEffectivePermissions(server, m, X)`, `ResolveEffectivePermissionsFresh`, `ResolveEffectivePermissionsUncached`, `ResolveChannelPermissionsTx`, `ResolveEffectivePermissionsForChannelsFresh` and `RawChannelPermissions(ctx, ts.DB, server, m, X)` (#477's raw probe resolver) each return bit 20 without bit 35; `ResolveServerPermissionsTx` (no channel layer) returns both. The same table for 18/33 and 19/34. With SH PR 3 in the stack, `/overrides/effective` for `m` on X has bit 20 and not bit 35 in `with_override`. The existing batched-versus-single parity test gains this fixture.
- `TestServerMove_ChannelDeniedParentRemovesAnyRank` (`voice_rank_routes_test.go`): mover role `34360786944`, `chX` role-deny `1048576` for that role and a user allow `1048576` for the mover; target `senior` in `chX`: move out of `chX` and disconnect → 403 `hierarchyBody`; an equal-rank target → 200.
- `TestPermCache_PriorVersionEntryIsAMiss`: an entry written as `"2|<value>|…"` is not served; the resolver recomputes.
- `TestAnyRankAssign_PerChannelReadsMergedRow` (D-P28, D-P29, review finding A1; in `deny_expansion_integration_test.go`): a non-admin assigner whose role holds `ManageRolesAssign|1<<20|1<<35` at server scope, and whose role's row on voice channel C denies `1048576`, assigns a role below them that stores `0` and whose role-target row on C stores live `0`, inactive `34359738368` → the escalation 403 `{"error":"Cannot grant permissions you do not have"}`, and no `member_roles` row. Run it through `hook, hookedDB := stmthook.Open(t)` and `testhelpers.SetupTestServerWithRouterDB(t, hookedDB)` (package `rbac_test`, beside #477's `dgRoleChannelAllowsFragment`). With the hook armed `[]string{"pg_advisory_xact_lock"}`, the refusal has `seen == 0`, because the pooled pre-check refuses on the merged read. On a fresh fixture armed `[]string{dgRoleChannelAllowsFragment}` with `stmthook.ErrInjected`, the pre-check's role-row read faults and falls through (`seen == 1`), and the transaction's merged read gives the same 403 with no `member_roles` row. The control without the deny on C gives 200 with `seen == 1` on `pg_advisory_xact_lock`. Without the deny on C → 200. Control (U15, amended): Task 1.2's `admin` fixture (no raw 35) assigns the same role → 200, because #477 Fix 1 skips every channel whose masked held set carries bit 62; `adminMasked` → 200 under the merged read, because its masked set on C holds 35 (I5). Legacy bit 62: the same non-admin assigner, with the deny on C and also a legacy user row on C allowing only `4611686018427387904` (seeded as in Task 1.2's RBACD 7 test), assigns the same role → still the escalation 403 and no `member_roles` row: the held set drops an override's bit 62, so Fix 1 does not skip C and the merged read runs (D-P9, RBACD 7).
- `TestDelegatedDenyRemoval_FlagTakesEffect` (consequence 8, D-P29, review finding F5; in `deny_expansion_integration_test.go`): M holds role A (server scope `8590196736`, position 5) and role B (position 10), whose row on voice channel X allows `1073741824` (bit 30). M's user row on X allows `262144`, and role A's row on X denies `262144`, so M holds 18 and not 33 on X. M sets role A's deny on X to 0 through the delegated path → 200, and `ResolveChannelPermissionsTx` for M on X carries `8590196736`. Control: without M's user-row allow, the same request gets #452's byte-identical delegated 403 (R4), and the row is unchanged.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ ./internal/voice/ -run 'ExpandAnyRankDeny|DenyExpansion|ChannelDeniedParentRemovesAnyRank|PriorVersionEntryIsAMiss|AnyRankAssign_PerChannelReadsMergedRow|DelegatedDenyRemoval'`. Expected: build failure, then bit 35 present where it must be absent, and 200 where the per-channel 403 is expected.

- [ ] **Step 3: Implement** the helper, the four sites, the per-channel `AssignRole` read and the version bump.

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/... ./internal/voice/...`. Expected: PASS, including the visibility parity tests.

- [ ] **Step 5: Commit**

```bash
git add internal/rbac/ internal/voice/voice_rank_routes_test.go ../../.claude/rules/domains/backend.md
git commit -m "feat: let a channel deny of a parent remove its any-rank bit"
```

### Task 2.9: SH PR 2 verification and PR boundary

**Files:** none changed.

- [ ] **Step 1:** `go test -race -p 1 -count=1 -tags integration ./internal/voice/... ./internal/rbac/...`, then `go test -race -p 1 -count=1 -tags integration ./...`. Expected: PASS.
- [ ] **Step 2:** `go vet ./... && golangci-lint run ./...`; record new-code coverage for `internal/voice/` and `internal/rbac/voice_rank.go`. Expected: no new findings, ≥ 80 %.
- [ ] **Step 3:** The `[internal]` check over `origin/main...HEAD`. Expected: no output (output from #452 or SH PR 1 commits while stacked is confirmed with `git log origin/main..HEAD`).
- [ ] **Step 4:** §11 "SH PR 2" map — parity `TestVoiceRank_CheckHierarchyParity`; equal and self `TestUserMute_EqualRank_Queued`, `TestUserMute_HigherAndOwner_*`, `TestServerUnmute_NonAdminSelf_Hierarchy`, `TestServerUnmute_OwnerSelfAfterAdminMute`; L10 `TestUserMute_ChannelGrantedMuteOnly`; L11 `TestServerMute_ChannelDenyMute_Blocks`, `TestServerUnmute_ChannelDenyMute_Blocks`, `TestServerMute_HiddenChannelDeny_Applies`, `TestServerMute_TargetNotInVoice_ServerScopeDecides`; reveal `TestVoiceRankRoutes_*`; Move, Disconnect, Revoke Task 2.5 tests and `TestDisconnect_RankRule`; temporary grant `TestTempGrantAllow_CarriesNoModerationBits` (Task 1.1), `TestModeratedMove_TempGrantStoresExactlyTempGrantAllow` (refresh case included); I4 `TestUserMute_SubBitWithoutParentConfersNothing`; deny expansion `TestDenyExpansion_EveryResolverEntryPoint`, `TestServerMove_ChannelDeniedParentRemovesAnyRank`, `TestPermCache_PriorVersionEntryIsAMiss` (Task 2.10); delegated deny removal `TestDelegatedDenyRemoval_FlagTakesEffect` (Task 2.10); `AssignRole` per channel `TestAnyRankAssign_PerChannelReadsMergedRow` (Task 2.10); MFA `TestAnyRank_UnenrolledOnEnforcingServer_StillActs`; audit `TestAnyRankAudit_*`, `TestServerMove_BelowMove_RecordsAnyRankUsed`; race `TestUserMute_LosesAnyRankBeforeTx_Refused`, `TestModeratedMove_GrantClosureRechecksRank`; capability `TestCapabilities_VoiceAnyRank`; docs Tasks 2.3-2.6, 2.8.
- [ ] **Step 5:** The orchestrator pushes `feature/security-71-voice-rank-authz` and opens the draft PR against the SH PR 1 branch. Title `feat: rank-aware voice moderation with any-rank sub-permissions`; body has a `Refs` line for the tracker issue and a "Release notes" section (§8) listing: equal-rank members can moderate each other in voice (D-P16); Move holders keep moving anyone and gain any-rank Disconnect and Revoke (D-P15); Administrators can mute, deafen, move, disconnect and revoke the Owner (D-P14); channel denies of Mute/Deafen now block the server mute (L11); to make Move rank-checked again, turn off "Move any rank" on the role; Stable Desktop keeps bit 35 on role re-save (U8, answered). Reviewers: `rbac-reviewer`, `security-reviewer`, `code-reviewer`, `docs-reviewer`.

---

## SH PR 3: effective-permissions endpoints (§7.3)

Independent of SH PR 1 and PR 2. Tests assert against the per-type set constants, never the post-PR-1 literals, and seed no bit of S (Task 3.2), so they pass on either side of SH PR 1's widening and its CHECKs.

### Task 3.1: Effective-value computation and the category aggregate reader

**Files:**
- Create: `internal/rbac/effective_overrides.go`, `internal/rbac/effective_overrides_test.go` (`package rbac`, pure)
- Modify: `internal/rbac/resolver.go` (query const after `batchChannelOverrideQuery` `:749-766`; reader after `readChannelOverrides` `:406-418`)

**Interfaces:**
- Consumes: `channelOverrides{roleAllow, roleDeny, userAllow, userDeny}` and `.apply` (`resolver.go:387-399`), `sbacChannelOverrideColumns` (`:740-745`), `rowQuerier` (`:73`), `OwnerPermissions`, `PermAdministrator`, #452 PR 1 per-type sets.
- Produces:
  - `func effectiveUserValues(isOwner bool, raw Permission, o channelOverrides, set Permission) (without, with Permission, ignored bool)`
  - `func effectiveRoleValues(rolePerms, rowAllow, rowDeny, set Permission) (without, with Permission, ignored bool)`
  - `const categoryOverrideAggregateQuery` (`$1` category, `$2` server, `$3` user; always exactly one row of the four `sbacChannelOverrideColumns`)
  - `func readCategoryOverrides(ctx context.Context, q rowQuerier, serverID, userID, categoryID string) (channelOverrides, error)`

- [ ] **Step 1: Write the failing pure tests** (`vset` = `VoiceChannelOverridablePermissions`)
- `TestEffectiveUserValues_OwnerIgnoresOverrides`: `(true, PermSpeak, {userDeny: PermMuteMembers}, vset)` → ignored, both `== OwnerPermissions&vset`.
- `TestEffectiveUserValues_RawAdministratorIgnoresOverrides`: `(false, PermAdministrator|PermSpeak, {userDeny: PermSpeak}, vset)` → ignored, both `== vset`.
- `TestEffectiveUserValues_Layers`: `o = {roleAllow: Speak, roleDeny: Mute, userAllow: Deafen, userDeny: Join}`, raw `ViewVoice|Join|Mute` → not ignored, `without == ViewVoice|Join|Speak`, `with == ViewVoice|Speak|Deafen`.
- `TestEffectiveRoleValues_OwnBaselineMaskedToSet`: `(ViewVoice|Join|Kick, Speak, Join, vset)` → `without == ViewVoice|Join` (Kick outside the set), `with == ViewVoice|Speak`.
- `TestEffectiveRoleValues_AdministratorRoleIgnoresOverrides`: `(PermAdministrator, 0, Speak, vset)` → ignored, both `== vset`.
- `TestEffectiveValues_ClientDraftFormula_Property`: 10 000 cases from `rand.New(rand.NewPCG(71, 3))`; `set` ∈ {text, voice, union}; every override field `rand & set`; `raw` and `rolePerms` random non-negative with bit 62 cleared. Assert `without&^set == 0`, `with&^set == 0`, user `(without|o.userAllow)&^o.userDeny == with`, role `(without|rowAllow)&^rowDeny == with`.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEffective(User|Role)Values|TestEffectiveValues_'`. Expected: FAIL to compile, `undefined: effectiveUserValues`.

- [ ] **Step 3: Implement the two pure functions** per §7.3 "Computation"; user `without = channelOverrides{roleAllow: o.roleAllow, roleDeny: o.roleDeny}.apply(raw) & set`; no MFA mask anywhere (D-P13).

- [ ] **Step 4: Add the query and reader** — copy `batchChannelOverrideQuery`'s `user_roles` CTE verbatim (including `r.server_id = mr.server_id`, #2869); select from `category_permission_overrides cpo` where `cpo.category_id = $1::uuid`, `cpo.category_id IN (SELECT id FROM channel_groups WHERE server_id = $2)` and the channel query's target predicate; no `GROUP BY`; a compile-time constant (gosec G201/G202, semgrep `concord-go-sql-sprintf`). `@all` is an ordinary `member_roles` row (`internal/servers/handlers.go:424-437`), so the CTE covers it (U5).

- [ ] **Step 5: Run and confirm pass** — the Step 2 command and `go vet ./internal/rbac/`. Expected: PASS, clean.

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/effective_overrides.go internal/rbac/effective_overrides_test.go internal/rbac/resolver.go
git commit -m "feat: compute override-effective permission values"
```

### Task 3.2: `GET /channels/{id}/overrides/effective`

**Files:**
- Modify: `internal/rbac/effective_overrides.go` (handler, parser, loader, response type)
- Modify: `internal/rbac/handlers.go` (move `ListChannelOverrides`' authorization block, as #452 PR 2 leaves it, into `authorizeChannelOverrideRead` and call it from `ListChannelOverrides`; add `errMsgInvalidTarget = "Invalid target"` and `errMsgTargetNotFound = "Target not found"` to the const block `:30-38`)
- Modify: `internal/api/router.go` (`pathIDOverridesEffective = "/:id/overrides/effective"` beside `pathIDOverrides` `:82`; GET after the channel list GET `:2739-2742` with `middleware.RateLimitByUser(redis, 30, 1*time.Minute)`)
- Modify: `../../docs/api/openapi.yaml` (`/channels/{id}/overrides/effective` `get`, operationId `getChannelOverrideEffective`, tag `Channels`, after `:3483`)
- Create: `internal/rbac/effective_overrides_integration_test.go` (`//go:build integration`, `package rbac_test`)

**Interfaces:**
- Consumes: Task 3.1; `readChannelOverrides`, `RawRolePermissions` (`resolver.go:583`); #452 PR 1 `OverridablePermissionsForChannelType`; #452 PR 2 (planned Task 2.7) list GET authorization (server-scope bit 3 **or** channel-scope bit 30).
- Produces:
  - `type effectiveOverridesResponse struct { TargetType string `json:"target_type"`; TargetID string `json:"target_id"`; OverridablePermissions Permission `json:"overridable_permissions,string"`; WithoutOverride Permission `json:"without_override,string"`; WithOverride Permission `json:"with_override,string"`; OverridesIgnored bool `json:"overrides_ignored"` }`
  - `type effectiveTargetQuery struct{ targetType, targetID string }`; `func parseEffectiveTargetQuery(c *gin.Context) (effectiveTargetQuery, bool)` (writes 400 `{"error":"Invalid target"}` on failure; no database read)
  - `type effectiveScope struct{ category bool; id string; set Permission }`; `var errEffectiveTargetNotFound = errors.New("effective target not found")`
  - `func loadEffectiveValues(ctx context.Context, q rowQuerier, serverID string, t effectiveTargetQuery, s effectiveScope) (effectiveOverridesResponse, error)`
  - `func (h *Handler) authorizeChannelOverrideRead(c *gin.Context, serverID, channelID, userID string) bool` (writes the list GET's 403 or 500 on refusal)
  - `func (h *Handler) GetChannelOverrideEffective(c *gin.Context)`
  - 404 body `{"error":"Target not found","target_not_found":true}`; 500 reuses `errMsgFailedFetchOverrides`.
  - Test const `anyRankSeedMask = 0xE00000000` (bits 33-35) in the integration test file; once SH PR 1 is in the stack it may be replaced by `AnyRankPermissions`.

- [ ] **Step 1: Write the failing integration tests** (seed with `ts.CreateTestServer`, `CreateVoiceChannel`/`CreateTestChannel`, `CreateTestRole`, `AssignRoleToUser`, `AddMemberToServer`, `CreateChannelOverride`; decode into the response type)
- `TestEffectiveOverrides_Channel_UnauthorizedCallerRefusedBeforeTargetRead`: `hook, hookedDB := stmthook.Open(t)`, `testhelpers.SetupTestServerWithRouterDB(t, hookedDB)`; per target type `hook.ArmArg([]string{""}, targetID, nil, nil)`, request as a plain member: status and body byte-identical to the list GET's for the same caller (403), `seen == 0`. Control: owner on the same armed hook → 200, `seen == 1`.
- `TestEffectiveOverrides_Channel_DelegatedManagerAuthorizedOnItsChannelOnly`: role with a channel-X override allowing `PermManageChannelPermissions` → 200 on X, list GET's 403 on Y.
- `TestEffectiveOverrides_Channel_InvalidQueryIs400WithNoRead`: missing `target_type`; `target_type=everyone`; `target_id=not-a-uuid`; upper-case UUID; `{<uuid>}`; `urn:uuid:<uuid>`; `target_type=user&target_type=role` → each 400 `{"error":"Invalid target"}` with `ArmArg([]string{""}, channelID, …)` `seen == 0`. Malformed path ID → 400 `errMsgInvalidChannelID`; absent channel → 404 `errMsgChannelNotFound`.
- `TestEffectiveOverrides_Channel_UnknownTargetIs404AfterAuthorization`: random user UUID, non-member user, former member (removed from `server_members`, their row on X kept), another server's role → owner gets 404 `target_not_found`; a plain member gets the list GET's 403 for all four.
- `TestEffectiveOverrides_Channel_UserTargetLayers`: voice X; T's role R = `ViewVoice|Join|Mute`; R's row allows `Speak`, denies `Mute`; T's row allows `Deafen`, denies `Join`; `B` = `@all` stored permissions read in the test: `without == ((B|R|Speak)&^Mute)&vset`, `with == (without|Deafen)&^Join`, `overrides_ignored == false`, `overridable_permissions == strconv.FormatInt(int64(VoiceChannelOverridablePermissions), 10)`. Case 2 (Review Focus 7): T has no row on Z → 200 and `with == without`.
- `TestEffectiveOverrides_Channel_RoleTargetUsesOwnBaseline`: R's row allows `Speak`, denies `Join`; `@all` row on X denies `ViewVoice`: `without == R.permissions&vset`, `with == ((R.permissions|Speak)&^Join)&vset`; the `@all` deny appears in neither.
- `TestEffectiveOverrides_Channel_OwnerAndAdministratorIgnoreOverrides`: each with a user deny of `Speak` on X: owner target → ignored, both `OwnerPermissions&vset`; member with a bit-62 role → ignored, both `vset`; bit-62 role target → ignored, both `vset`.
- `TestEffectiveOverrides_Channel_RawValuesIgnoreMFAMask`: `SetServerMFAEnforcement(…, true)`; two targets with the same role `PermManageChannels|PermViewTextChannels`, one enrolled (`EnrollInlineTOTP`): responses equal except `target_id`; on a text channel `without & PermManageChannels != 0`.
- `TestEffectiveOverrides_Channel_ValuesStayInsideTypeSet`: text X, target role `ViewText|Mute|Deafen|Move|1<<33|1<<34|1<<35` (`60131378176`, satisfies SH PR 1's parent CHECK either way): `overridable_permissions == "1296104456"`, `(without|with)&^TextChannelOverridablePermissions == 0`, `(without|with)&60129542144 == 0`.
- `TestEffectiveOverrides_Channel_TemporaryMoveGrantIsTheUserLayer` (Review Focus 7): T's only row on X is a temporary grant (`allow = 197120`, `deny = 0`, `is_temporary = true`): `without == (B|R)&vset`, `with == without|197120`.
- `TestEffectiveOverrides_Channel_ClientFormulaHoldsForEveryStoredRow`: seed with `rand.New(rand.NewPCG(71, 452))` the `@all` row, 3 role rows and 6 member rows on X, each `allow` and `deny` `(rand & vset) &^ anyRankSeedMask`, members holding random subsets of the 3 roles. Clearing bits 33-35 is a no-op before SH PR 1 widens `vset`; after it, every seeded row meets SH PR 1's live and deny CHECKs. For every row in `SELECT target_type, target_id, allow, deny FROM channel_permission_overrides WHERE channel_id = $1`, GET it and assert `(without|allow)&^deny == with`. As built, after SH PR 1 landed: `TestEffectiveOverrides_ClientFormulaHoldsForEveryStoredRow` runs it on a voice channel and a category, seeds allows that may carry bits 33-35 (split into `inactive_any_rank` as the write paths store them), reads `allow` from the list GET, and asserts `(without|live(allow))&^deny == with`.
- `TestEffectiveOverrides_Channel_InactiveFlagNeverPairs` (I13, Review Focus 2; added by whichever of SH PR 1 and this task lands second, since it needs `inactive_any_rank`): member T with role A live `1048576` and role B live `0`, inactive `34359738368`; T's user row on voice X allows `PermSpeak`: `without_override` and `with_override` carry bit 20 and not bit 35. Role target B: both values carry no bit of S.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEffectiveOverrides_Channel_'`. Expected: FAIL (route unregistered, 404).

- [ ] **Step 3: Implement `parseEffectiveTargetQuery`** — exactly one value each for `target_type` and `target_id` (`c.QueryArray`); `target_type` ∈ {`user`, `role`}; `uuid.Parse(target_id)` succeeds and `parsed.String() == target_id`.

- [ ] **Step 4: Implement `loadEffectiveValues`** — (1) existence: user `SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`, role `SELECT permissions FROM roles WHERE id = $1 AND server_id = $2`; a miss → `errEffectiveTargetNotFound`. (2) user: `SELECT owner_id FROM servers WHERE id = $1`, `RawRolePermissions`; unless owner or raw bit 62, `readChannelOverrides` (or `readCategoryOverrides` when `s.category`). (3) role: its own row (`SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'role' AND target_id = $2`, or the category table); no row = zero. Channel and category variants are separate constant queries.

- [ ] **Step 5: Implement `authorizeChannelOverrideRead` and `GetChannelOverrideEffective`** — the helper is #452 PR 2's list block moved verbatim; `ListChannelOverrides`' response is unchanged and `TestListOverrides_*`/`TestListChannelOverrides_*` stay green. Handler order (§7.3): `uuid.Parse` path ID → 400 `errMsgInvalidChannelID`; `parseEffectiveTargetQuery`; `SELECT server_id, type FROM channels WHERE id = $1` → 404 `errMsgChannelNotFound`; `authorizeChannelOverrideRead`; `h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})` (one snapshot) and `loadEffectiveValues` with `effectiveScope{id: channelID, set: OverridablePermissionsForChannelType(type)}`. No cache write, no audit row.

- [ ] **Step 6: Register and document** — no Gin conflict (`/:id/overrides/:override_id` is DELETE-only, U6); `nightwatchRoutes` (`router.go:3470-3483`) lists only writes, so no entry (U7). openapi: required query params; 200 schema with bitfields `type: string`, `pattern: '^[0-9]+$'`; 400s, 403 (list GET body), 404s, 429; description: authorization equals `GET /channels/{id}/overrides`, raw values ANDed with the type set, client formula `(without_override | allow) &^ deny`, no attribution.

- [ ] **Step 7: Run and confirm pass** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEffectiveOverrides_Channel_|TestListChannelOverrides_|TestListOverrides_' && (cd ../.. && scripts/api/check-openapi-coverage.sh)`. Expected: PASS, no drift.

- [ ] **Step 8: Commit**

```bash
git add internal/rbac/effective_overrides.go internal/rbac/handlers.go internal/rbac/effective_overrides_integration_test.go internal/api/router.go ../../docs/api/openapi.yaml
git commit -m "feat: add channel override effective-permissions endpoint"
```

### Task 3.3: `GET /categories/{id}/overrides/effective`

**Files:**
- Modify: `internal/rbac/effective_overrides.go` (handler); `internal/rbac/handlers.go` (move `ListCategoryOverrides`' server-scope `PermManageChannels` check `:3047-3056` into `authorizeCategoryOverrideRead`); `internal/api/router.go` (GET after the category list GET `:2767-2770`, same rate limit); `../../docs/api/openapi.yaml` (`/categories/{id}/overrides/effective` `get`, operationId `getCategoryOverrideEffective`, tag `ChannelGroups`, after `:2565`)
- Test: `internal/rbac/effective_overrides_integration_test.go`, `internal/rbac/cross_server_row_test.go`

**Interfaces:**
- Consumes: Task 3.1 `readCategoryOverrides`; Task 3.2 parser, loader, scope, response, errors; `getCategoryServerID` (`handlers.go:2799`); `createTestCategory`, `assignChannelToCategory(t, ts, channelID, categoryID, syncPerms bool)` (`handlers_integration_test.go:2861,2873`).
- Produces: `func (h *Handler) authorizeCategoryOverrideRead(c *gin.Context, serverID, userID string) bool`; `func (h *Handler) GetCategoryOverrideEffective(c *gin.Context)`.

- [ ] **Step 1: Write the failing tests**
- `TestEffectiveOverrides_Category_UnauthorizedCallerRefusedBeforeTargetRead`: as the channel test, against `GET /categories/{id}/overrides`; a holder of channel-scope bit 30 on a child channel still gets the 403.
- `TestEffectiveOverrides_Category_InvalidAndUnknown`: malformed path → 400 `errMsgInvalidCategoryID`; absent → 404 `errMsgCategoryNotFound`; Task 3.2's query cases → the same 400; non-member user or foreign role (owner caller) → 404 `target_not_found`.
- `TestEffectiveOverrides_Category_SyncedVoiceChildMatchesCategory` (A11): voice child attached with `assignChannelToCategory(…, true)`; owner `PUT /categories/{id}/overrides` an `@all`, a role and a user row (each within `vset`) so the real sync copies them; for the user and role targets the child's `without_override` and `with_override` equal the category's ANDed with `VoiceChannelOverridablePermissions` (the category set keeps bit 10, which the voice set drops, #452 D-M12), and `overrides_ignored` is equal; category `overridable_permissions == strconv.FormatInt(int64(ChannelOverridablePermissions), 10)`.
- `TestEffectiveOverrides_Category_ValuesInsideUnion`: role `PermKick|PermBan` → `(without|with)&^ChannelOverridablePermissions == 0`.
- Extend `TestCrossServerMemberRoleRowGrantsNothing` (`cross_server_row_test.go:33`) on a voice channel and a category of server A: an override allowing `PermPinMessages` to `foreignRole` does not appear in `holder`'s `with_override`; the planted `PermAdministrator` does not set `overrides_ignored`; CONTROL: the same allow on `ownRole` appears.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEffectiveOverrides_Category_|TestCrossServerMemberRoleRowGrantsNothing'`. Expected: FAIL (404 from the unregistered route).

- [ ] **Step 3: Implement** — order as Task 3.2: path ID → query → `getCategoryServerID` (404) → `authorizeCategoryOverrideRead` → read-only REPEATABLE READ → `loadEffectiveValues` with `effectiveScope{category: true, id: categoryID, set: ChannelOverridablePermissions}`. `ListCategoryOverrides`' response unchanged.

- [ ] **Step 4: Register and document** — same fields as Task 3.2; the description says values use `C` and equal what a synced voice child resolves to.

- [ ] **Step 5: Run and confirm pass** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEffectiveOverrides_|TestCrossServerMemberRoleRowGrantsNothing|TestListCategoryOverrides|TestListOverrides_' && (cd ../.. && scripts/api/check-openapi-coverage.sh)`. Expected: PASS, no drift.

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/effective_overrides.go internal/rbac/handlers.go internal/rbac/effective_overrides_integration_test.go internal/rbac/cross_server_row_test.go internal/api/router.go ../../docs/api/openapi.yaml
git commit -m "feat: add category override effective-permissions endpoint"
```

### Task 3.4: The `effective_permissions` capability and the README counts

**Files:**
- Modify: `internal/rbac/override_catalog.go`: `overrideListCapabilities()` gains `"effective_permissions": true`. If SH PR 2's Task 2.8 has not landed, create the helper here with `channel_scoped_management` and `effective_permissions`, and point `ListChannelOverrides` and `ListCategoryOverrides` (`internal/rbac/handlers.go`) at it. `GetMyChannelPermissions` stays on `channelScopedManagementCapability()` (D-P20, review finding B8).
- Modify: `../../docs/api/openapi.yaml` (`effective_permissions: {type: boolean}` in both list GET `capabilities` schemas); `../../docs/api/README.md` (Endpoint Groups: `Channels` 14→15, `ChannelGroups` 8→9, the two new representative paths; re-measure the totals line `:115-117` with `scripts/api/extract-routes.py --list` and update its date). Self-Hosted `CLAUDE.md` has no Key Counts section, so §10's conditional row needs no edit.
- Test: `internal/rbac/effective_overrides_integration_test.go`

**Interfaces:**
- Consumes: Tasks 3.2 and 3.3 (the flag advertises only existing endpoints).
- Produces: `capabilities.effective_permissions` (JSON `true`) on `GET /api/v1/channels/{id}/overrides` and `GET /api/v1/categories/{id}/overrides`.

- [ ] **Step 1: Write the failing test** — `TestListOverrides_EffectivePermissionsCapability`: for a text channel, a voice channel and a category, the owner's list GET decoded into `struct{ Capabilities struct{ EffectivePermissions *bool `json:"effective_permissions"`; ChannelScopedManagement *bool `json:"channel_scoped_management"` } `json:"capabilities"` }` has both pointers non-nil and true. `GET /api/v1/channels/{id}/permissions` decoded the same way has `EffectivePermissions` nil and `ChannelScopedManagement` true. The commit also stages `internal/rbac/override_catalog.go`.
- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run TestListOverrides_EffectivePermissionsCapability`. Expected: FAIL, `EffectivePermissions` nil.
- [ ] **Step 3: Add the field to both handlers; update openapi and the README.**
- [ ] **Step 4: Run and confirm pass** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestListOverrides_|TestListChannelOverrides_|TestListCategoryOverrides' && (cd ../.. && scripts/api/check-openapi-coverage.sh && scripts/api/extract-routes.py --check)`. Expected: PASS, both scripts exit 0.
- [ ] **Step 5: Commit**

```bash
git add internal/rbac/handlers.go internal/rbac/override_catalog.go internal/rbac/effective_overrides_integration_test.go ../../docs/api/openapi.yaml ../../docs/api/README.md
git commit -m "feat: advertise the effective_permissions override capability"
```

### Task 3.5: SH PR 3 verification and PR boundary

**Files:** none changed.

- [ ] **Step 1:** `go test -race -p 1 -count=1 -tags integration -coverprofile=<scratchpad>/sh-pr3-cover.out ./internal/rbac/... ./internal/api/...`; `go tool cover -func=<that file> | grep effective_overrides.go` shows ≥ 80 % per function. Expected: `ok` for every package.
- [ ] **Step 2:** `go vet ./... && (cd ../.. && scripts/check-no-single-return-json-assertion.sh && scripts/api/check-openapi-coverage.sh)`, then the `[internal]` check over `origin/main...HEAD` (output while stacked must come from #452 commits, confirmed with `git log origin/main..HEAD`). Expected: each exits 0, no placeholder output.
- [ ] **Step 3:** §11 "SH PR 3" map — 403 with no target read: `TestEffectiveOverrides_{Channel,Category}_UnauthorizedCallerRefusedBeforeTargetRead`; typed 404 after authorization: `TestEffectiveOverrides_Channel_UnknownTargetIs404AfterAuthorization`, `TestEffectiveOverrides_Category_InvalidAndUnknown`; unenrolled equals enrolled: `TestEffectiveOverrides_Channel_RawValuesIgnoreMFAMask`; `overrides_ignored`: `TestEffectiveOverrides_Channel_OwnerAndAdministratorIgnoreOverrides` and Task 3.1; type set and no 33-35 on text: `TestEffectiveOverrides_Channel_ValuesStayInsideTypeSet`, `TestEffectiveOverrides_Category_ValuesInsideUnion`; synced child equals category: `TestEffectiveOverrides_Category_SyncedVoiceChildMatchesCategory`; client formula: `TestEffectiveValues_ClientDraftFormula_Property`, `TestEffectiveOverrides_Channel_ClientFormulaHoldsForEveryStoredRow`; no cross-row pairing: `TestEffectiveOverrides_Channel_InactiveFlagNeverPairs` (when SH PR 1 is in the stack); docs: Tasks 3.2-3.4.
- [ ] **Step 4:** The orchestrator pushes `feature/security-71-effective-permissions` and opens the draft PR against `feature/channel-scoped-delegation`. Title `feat: add effective-permissions endpoints for channel and category overrides`; body has a `Refs` line for the tracker issue, the stack base, and the release rule (SH PR 1-3 ship together, in the release that carries #452 PR 1 and PR 2 or in a later one).
