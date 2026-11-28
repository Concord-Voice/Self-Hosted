# Voice any-rank sub-permissions (Security#71) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give Mute, Deafen and Move an opt-in "any rank" sub-permission (bits 33-35), make those controls plus Disconnect and Revoke Temporary Access reach "equal or lower" rank without it, and give the override editor a server-computed "without this override" value.

**Architecture:** Three Self-Hosted PRs. SH PR 1 adds the bits, the parent rule (API 400 plus database CHECKs), the grant-time step-up and the strip-and-backfill migration; it changes no voice route. SH PR 2 adds a voice-local `VoiceRankTx` (leaving `checkHierarchy` untouched), splits every voice check into "parent" and "rank need", adds the visible-channel deny step to the server mute, the any-rank audit row and the `voice_any_rank` capability. SH PR 3 adds two read-only effective-permissions endpoints and the `effective_permissions` capability. The Desktop half (spec §7.4) is a separate Desktop PR with its own plan and is out of scope here.

**Tech Stack:** Go control plane (`services/control-plane`, Gin, `database/sql`), PostgreSQL migrations (golang-migrate), Redis; tests on real Postgres and Redis with `testify` and `internal/testhelpers` (`stmthook` statement traces).

**Spec:** `docs/superpowers/specs/2026-11-28-security-71-voice-rank-override-design.md`. Read it with this plan; § numbers below refer to it. #452 names cite the #452 plan (`docs/superpowers/plans/` of the #452 session) because #452 PR 2 is not written yet.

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
- #452's catalog literal that the down migration restores: `1568669192` (or whatever is on `main`, D-P24). Bit 62 = `4611686018427387904`.

**Rules:**
- Bits 33-35 join `PermissionNames`, `ConcretePermissions`, `OwnerPermissions` and `VoiceChannelOverridablePermissions` (so `C`). Never `C_text`, `DangerousPermissions`, `ModeratorPermissions`, `AdminPermissions` or `BasePermissions` (D-P1, D-P22).
- **Literal rule (D-P24):** the `C_voice`, `C` and CHECK literals in the migration and the pin test are computed from `origin/main` at implementation time. Whichever of #120 and Security#71 lands second recomputes them, and its down migration restores the literal it found on main.
- **Migration number (D-P18):** the next free number after #452's migrations, taken at implementation time against `origin/main` and open PRs. Never fill a gap. `000208` is taken. Written `<N>` below.
- **MFA rule (L7, D-P2, A13):** granting a sub-bit (role write, override allow, category copy that newly confers it) needs a step-up only on servers that enforce MFA on dangerous actions. Using one never does. Bits 33-35 never enter the use-time mask.
- **Release rule (D-P23, §7.0):** SH PR 1, PR 2 and PR 3 ship together, in a release at least one release after the one that carries #452 PR 1 and PR 2. Do not release SH PR 1 without SH PR 2.
- **Stacking (§7.0):** SH PR 1 stacks on #452 PR 2 (`feature/channel-scoped-delegation`); SH PR 2 stacks on SH PR 1; SH PR 3 stacks on #452 PR 2 and is parallel with SH PR 1 and PR 2. Rebase each onto `main` when its base merges.
- **Branches:** SH PR 1 `feature/security-71-voice-rank-override` (carries the spec commit); SH PR 2 `feature/security-71-voice-rank-authz`; SH PR 3 `feature/security-71-effective-permissions`.
- **Authorization:** every multi-bit check uses `hasAllPerms` (`internal/voice/mod_authority.go:89`), never `Permission.Has` (D-P9, I4). `checkHierarchy` is never changed. Kick, ban, timeout and role routes are untouched.
- **Bodies:** every 403 stays byte-identical to today's. Parent held, sub-bit missing → `errMsgHierarchyViolation` (`{"error":"Cannot moderate a member with equal or higher role position"}`); parent missing → the existing insufficient-permissions body (A15).
- **Wire form (I9):** every bitfield crosses JSON as a decimal string. Responses only gain fields (I11).
- **Names from #452** that are not on `main` are cited as "#452 PR N (planned `X`)". Check each against the #452 PR 2 branch before use (U1, U4); if #452 lands another name, use the landed name and keep the behaviour here.
- **Paths:** relative to `services/control-plane/` unless they start with `../../` (repo root: `docs/`, `.claude/`, `scripts/`). Line numbers are from the spec base `f7e7404a` and will move; find each spot by its symbol.
- **Test runs:** from the repo root, `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres redis`. Run every `go test` from `services/control-plane` as `go test -race -p 1 -count=1 -tags integration …` (CI runs with `-tags integration`, `.github/workflows/build.yml:611`; several `internal/rbac` fixture files carry `//go:build integration`, so any new file using `rgFixture`, `ogFixture` or their helpers carries it too). `DATABASE_URL` falls back to `testdb.DatabaseURL()`'s dev DSN; a second worktree running tests at the same time sets its own database (`../../.claude/rules/domains/tests.md` § Test isolation). `REDIS_URL` is optional and must carry `//`. Never set `GOCACHE`, `GOMODCACHE` or `GOLANGCI_LINT_CACHE`.
- **Decoded JSON in tests:** never a single-return type assertion; use typed structs or `testhelpers.JSONField` (`scripts/check-no-single-return-json-assertion.sh`).
- **Public repo:** no competitor names and no private Hosted references in code, docs, commits or PR bodies. Never change a line holding `[internal]`; run the check in `../../.claude/rules/internal-placeholders.md` before each push. Backtick agent names (`` `rbac-reviewer` ``) in PR text.
- **Commits:** Conventional Commits, bare `type:` with no scope, ending with the session's co-author trailer. PR bodies say `Refs https://github.com/Concord-Voice/Security/issues/71`, never `Closes`.
- **Quality gate, every PR:** 0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage on new code.
- **Protected paths:** `internal/rbac/`, `internal/voice/` and the migration trip the hooks; get approval in the session. Reviewers: `rbac-reviewer` and `security-reviewer` on SH PR 1 and PR 2, plus the migration reviewer on SH PR 1 (§9).

## Review Focus

1. **A client that preserves unknown bits turns a parent off.** After the backfill a role holds `20|35`; an admin unticks Move in a client that keeps bits it does not know and sends `34359738368` alone (the same for an override holding `18|33`). Expected (D-P25): the server clears the orphaned any-rank bit and saves; the stored row holds neither bit, the grant gate does not prompt, and there is never a 500 or a partial write. A request that adds a sub-bit the row does not store still gets the typed `sub_permission_without_parent` 400. Tests: `TestSubPermission_ParentRemovedSubKeptIsCleared`, `TestSubPermission_NewOrphanStillRefused` (Task 1.2).
2. **Stored garbage at upgrade.** A role holds `1<<35` without bit 20, or bit 62 without bit 20. Expected: bit 35 is stripped and not backfilled, so no parent-less row remains and the boot never fails on the new CHECK. Test: `TestMigration<N>_StripsStoredAnyRankBitsThenBackfillsMove` (Task 1.4).
3. **A category re-save whose only synced children are text.** The copy masks bit 33 away, so nothing is newly conferred and no MFA prompt appears. Without a per-child-type mask in `categoryCopyFiresQuery`, every such re-save prompts. Test: `TestAnyRankGate_CategoryCopyToTextChildOnlyIsUngated` (Task 1.3).
4. **A target in a visible channel with a deny and also in a hidden channel.** Expected: the visible deny refuses the server mute (403), and on success paths the audit row lists only visible channels. Tests: `TestServerMute_TwoChannels_VisibleDenyRefuses` (Task 2.4), `TestAnyRankAudit_HiddenChannelNeverListed` (Task 2.6).
5. **The effective endpoint for a target with no row on the channel, or whose only row is a temporary move grant.** Expected: 200 (never 404) with `with_override == without_override` for no row; for the grant, `with_override == without_override | 197120` and the client formula holds. Tests: `TestEffectiveOverrides_Channel_UserTargetLayers` case 2 and `TestEffectiveOverrides_Channel_TemporaryMoveGrantIsTheUserLayer` (Task 3.2).

## Execution notes

- **Approach (already chosen): Dynamic.** The executing-plans skill is the spine; for each task the orchestrator decides whether to implement inline or dispatch a subagent.
- **Test authoring goes to a separate test-writer dispatch.** In every TDD task, the "Write the failing test(s)" step and its failing run are a test-writer dispatch; the implementation steps go to the backend developer (Task 1.4's SQL to the database-migration role). Task 2.7 is tests only. This keeps #452's ownership split.
- **Phase 3 waits for #452 PR 2.** All three slices stack on #452 PR 2, which does not exist yet. Start implementation only when the #452 session pushes `feature/channel-scoped-delegation`. First resolve U1 (planned names), U2 (#120 bits 31-32), U3 (migration number) and U4 (#452 constraint names) against that branch and `origin/main`, and record the answers in the PR 1 description.
- **Task order in SH PR 1: 1.1, 1.4, 1.2, 1.3, 1.5.** Tasks 1.2 and 1.3 seed and upsert override rows carrying bits 33-35, which #452 PR 1's catalog CHECKs (`*_allow_catalog`, literal `1568669192`) refuse until Task 1.4 widens them. Task 1.4 needs only Task 1.1's constants.
- **Parallelism.** SH PR 3 may run in parallel with SH PR 1-2. SH PR 2 starts after SH PR 1's Task 1.1 (it needs the constants) and needs Task 1.4's backfill statement for one test.
- Each PR is opened as a draft against its base branch by the orchestrator (Tasks 1.5, 2.9, 3.5).

---

## SH PR 1: bits, parent rule, grant gate, migration (§7.1)

Inert on its own: the bits have no reader until SH PR 2 (I8, §7.0).

### Task 1.1: Any-rank bits, catalogs and pin tests

**Files:**
- Modify: `internal/rbac/types.go` (const block `:24-72`, `OwnerPermissions` `:93`, `ConcretePermissions` `:106-111`, the `Apply` comment `:130-135`, `PermissionNames` `:185-216`)
- Modify: `internal/rbac/mfa_mask_test.go` (`:30-32`, `:54`, `:131-132`), `internal/servers/mfa_mask_list_servers_test.go` (`:20-24`)
- Modify: `internal/rbac/types_test.go` (#452 PR 1 planned `TestChannelOverridablePermissions_PinsCatalog`, `TestChannelTypeCatalogs_PinLiterals`, `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B`)
- Create: `internal/rbac/any_rank_pin_test.go` (`package rbac`), `internal/voice/temp_grant_allow_pin_test.go` (`package voice`)
- Modify: `../../.claude/rules/domains/backend.md` § MFA-enforcement permission mask (`:453-470`)

**Interfaces:**
- Consumes: #452 PR 1 (planned) `TextChannelOverridablePermissions`, `VoiceChannelOverridablePermissions`, `ChannelOverridablePermissions`, `ServerOnlyPermissions`, `OverridablePermissionsForChannelType(channelType string) Permission`, `PermManageChannelPermissions = 1 << 30`.
- Produces: `PermMuteMembersAnyRank`, `PermDeafenMembersAnyRank`, `PermMoveMembersAnyRank Permission` (bits 33-35); `const AnyRankPermissions = PermMuteMembersAnyRank | PermDeafenMembersAnyRank | PermMoveMembersAnyRank`. All later tasks use these names.

- [ ] **Step 1: Write the failing pin tests**

`any_rank_pin_test.go`:
- `TestAnyRankPermissions_PinLiterals`: `AnyRankPermissions == 0xE00000000`; the three bits equal `8589934592`, `17179869184`, `34359738368`; `PermissionNames` maps them to the three wire names.
- `TestAnyRankPermissions_PinCatalogRules`: `S&^VoiceChannelOverridablePermissions == 0`, `S&TextChannelOverridablePermissions == 0`, `S&DangerousPermissions == 0`, `S&^ConcretePermissions == 0`, `OwnerPermissions&S == S`, `ModeratorPermissions&S == 0`, `AdminPermissions&S == 0`, `BasePermissions&S == 0`; `VoiceChannelOverridablePermissions == 0xE5D7FFA08`, `ChannelOverridablePermissions == 0xE5D7FFE08`, `TextChannelOverridablePermissions == 0x4D40FC08`, `VoiceChannelOverridablePermissions&^TextChannelOverridablePermissions == 0xE103F0200`, `DangerousPermissions == 0x4200419B`; `MFAMask{Enforcing: true}.Apply(PermAdministrator)&S == S` (I5).
- `TestAnyRankPermissions_ApplyCommentNamesNoNamedBit`: parse the `Apply` doc comment with `go/parser`, extract the "Undefined bits" range; it equals `31–32 and 36–61` without #120 (`36–61` with it), and no bit in it is in `PermissionNames`.

Existing pins: `mfa_mask_test.go:131-132` takes the U2 `ConcretePermissions` literal; `concreteMinusDangerous` (both files) takes the U2 value and comment; the row at `mfa_mask_test.go:54` uses `1<<40` instead of `1<<33`; rename #452's `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B` to `TestMaskLiterals_ConcreteE7FFFFFFF_Dangerous4200419B` (`…FFFFFFFFF…` with #120); in `TestChannelTypeCatalogs_PinLiterals`, `C_voice` becomes `0xE5D7FFA08`, `C` `0xE5D7FFE08` and voice-only `0xE103F0200`.

`temp_grant_allow_pin_test.go` — `TestTempGrantAllow_CarriesNoModerationBits` (D-P19): `tempGrantAllow&(rbac.PermMuteMembers|rbac.PermDeafenMembers|rbac.PermMoveMembers|rbac.AnyRankPermissions) == 0` and `tempGrantAllow == 197120`.

- [ ] **Step 2: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ ./internal/servers/ ./internal/voice/ -run 'AnyRank|Mask|Catalog|PinsCatalog|TempGrantAllow_Carries'`
Expected: FAIL to compile, `undefined: AnyRankPermissions`.

- [ ] **Step 3: Implement the bits in `internal/rbac/types.go`**

Add the consts, `AnyRankPermissions` and the three `PermissionNames` entries; OR `S` into `ConcretePermissions`, `OwnerPermissions` and #452's `VoiceChannelOverridablePermissions`; the `Apply` comment's undefined range becomes `31–32 and 36–61` (or `36–61`).

- [ ] **Step 4: Run and confirm pass, then prove the catalog decision is enforced**

Run the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestEveryPermConstIsNamedAndConcrete|TestMFAMask'`.
Expected: PASS. Then temporarily remove `PermMoveMembersAnyRank` from `ConcretePermissions`: `TestEveryPermConstIsNamedAndConcrete` and `TestChannelOverridablePermissions_PinsCatalog` both FAIL (§11 "fail when a new `Perm*` lacks a catalog decision"). Revert.

- [ ] **Step 5: Docs** — `backend.md` § MFA-enforcement permission mask: the U2 `ConcretePermissions` literal; bits 33-35 are concrete and not dangerous, never masked at use, kept by an unenrolled Administrator (I5).

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/types.go internal/rbac/any_rank_pin_test.go internal/rbac/types_test.go internal/rbac/mfa_mask_test.go internal/servers/mfa_mask_list_servers_test.go internal/voice/temp_grant_allow_pin_test.go ../../.claude/rules/domains/backend.md
git commit -m "feat: add voice any-rank permission bits"
```

### Task 1.2: Parent rule and deny refusal at the API (D-P4, D-P5, D-P25)

**Files:**
- Create: `internal/rbac/sub_permission.go`, `internal/rbac/sub_permission_test.go` (`package rbac`), `internal/rbac/sub_permission_integration_test.go` (`//go:build integration`, `package rbac_test`)
- Modify: `internal/rbac/handlers.go`: the parent check in `CreateRole` after `ShouldBindJSON` (`:778`); the deny check in `loadAuthorizedChannelOverride` (`:2453`) after #452 Stage A (planned `invalidOverrideBits`/`respondInvalidOverrideBits`) and before `loadChannelOverrideServer`, and in `UpsertCategoryOverride` (`:3110`) after Stage A and before `getCategoryServerID`; the stored-row parent check (D-P25) inside each write transaction, after the route's verdicts and immediately before its gate (`updateRoleTx` before `requireRoleUpdateGate` `:1200`, when `req.Permissions != nil`; the channel upsert after the temporary-grant lock and before `requireOverrideGate` `:2583`; the category upsert before `requireOverrideGate` `:2887`); `requireRoleUpdateGate`'s prior read (`:1236`) moved to the const `rolePriorPermissionsQuery`; each route's in-transaction error mapping for the parent 400
- Modify: `../../.claude/rules/domains/backend.md` (pinned non-negative bitfields bullet `:414`); `../../docs/api/openapi.yaml` (`/servers/{id}/roles` `:16753`, `/servers/{id}/roles/{role_id}` `:16939`, `/channels/{id}/overrides` `:3483`, `/categories/{id}/overrides` `:2565`)

**Interfaces:**
- Consumes: Task 1.1 constants; Task 1.4's widened catalog CHECKs; `UpsertOverrideRequest` (`handlers.go:2299`); #452 PR 1 Stage A call sites; #452 PR 2 R4 on the delegated path (planned `delegatedOverrideDecision`).
- Produces (`sub_permission.go`):
  - `var anyRankParent = map[Permission]Permission{PermMuteMembersAnyRank: PermMuteMembers, PermDeafenMembersAnyRank: PermDeafenMembers, PermMoveMembersAnyRank: PermMoveMembers}`
  - `func subPermissionsWithoutParent(p Permission) Permission` — sub-bits in `p` whose parent is absent; raw bits, never `Has`.
  - `func subPermissionsInDeny(deny int64) Permission` — `Permission(deny) & AnyRankPermissions`.
  - `func resolveSubPermissionOrphans(requested, stored Permission) (write, invalid Permission)` — D-P25: `invalid` = lone sub-bits of `requested` that `stored` does not hold; when `invalid == 0`, `write` = `requested` with the lone sub-bits `stored` holds cleared.
  - `func resolveStoredSubPermissionOrphansTx(ctx context.Context, tx *sql.Tx, priorQuery string, requested int64, container string, args ...any) (int64, error)` — returns `requested` with no statement when `subPermissionsWithoutParent(Permission(requested)) == 0`; otherwise reads the stored value with `priorQuery` (a missing row is 0) and returns `write`, or a `subPermissionWithoutParentError` when `invalid != 0`. It reads whenever the request carries a lone sub-bit, so the rule holds before Task 1.3 adds bits 33-35 to `dangerousGrantPermissions` and never depends on that mask. `priorQuery` is `rolePriorPermissionsQuery` (args `roleID, serverID`), `channelOverridePriorAllowQuery` or `categoryOverridePriorAllowQuery` (args `parentID, targetType, targetID`), the gate's own `FOR NO KEY UPDATE` statement, so it adds no lock strength.
  - `type subPermissionWithoutParentError struct{ invalid Permission; container string }` — the in-transaction refusal; the route maps it to the parent 400 after rollback.
  - `func respondSubPermissionWithoutParent(c *gin.Context, invalid Permission, container string)` (`container` is `"role"` or `"override"`), `func respondSubPermissionDeny(c *gin.Context, invalid Permission)`.
  - `func rejectOverrideSubPermissionDeny(c *gin.Context, req UpsertOverrideRequest) bool` — the deny check only (the allow's parent check needs the stored row, D-P25); writes the 400 and returns false on refusal.
- Bodies (§7.1, exact; `invalid_bits` via `strconv.FormatInt(int64(invalid), 10)`):
  - `{"error":"An \"any rank\" permission needs its parent permission in the same role","sub_permission_without_parent":true,"invalid_bits":"<decimal>"}` (and `…same override`)
  - `{"error":"\"Any rank\" permissions cannot be denied","sub_permission_deny":true,"invalid_bits":"<decimal>"}`

- [ ] **Step 1: Write the failing unit tests** (`sub_permission_test.go`)
- `TestAnyRankParent_MapsExactly`: exactly 3 entries, 33→18, 34→19, 35→20.
- `TestSubPermissionsWithoutParent_Matrix`: `1<<33`→`1<<33`; `1<<18|1<<33`→`0`; `1<<34`→`1<<34`; `1<<35`→`1<<35`; `1<<19|1<<35`→`1<<35`; `PermAdministrator|1<<33`→`1<<33`; `S`→`S`; `ConcretePermissions`→`0`; `0`→`0`.
- `TestSubPermissionsInDeny_Matrix`: `1<<33`→`1<<33`; `1<<18`→`0`; `S|1<<18`→`S`.

- [ ] **Step 2: Write the failing integration tests** (`sub_permission_integration_test.go`; bodies compared with `rgSameJSON`; rows counted with `rgCount`)
- `TestSubPermissionWithoutParent_FourRoutesThreePairs`: {CreateRole, UpdateRole, channel upsert on `CreateVoiceChannel`, category upsert} × {33/18, 34/19, 35/20}, owner actor, sub-bit alone on a role that holds neither bit or as a new override row (overrides: in `allow`, `deny:"0"`) → 400 with the role or override body and `invalid_bits` = the sub decimal; no row written. Control: `parent|sub` → 201 (CreateRole) / 200 on a non-enforcing server.
- `TestSubPermissionDeny_Refused`: both override routes, `deny` of each sub-bit (`allow:"0"`) → the deny 400; `deny` = `S` → `"invalid_bits":"60129542144"`; no row written.
- `TestSubPermission400BeforeAnyDBRead`: reuse #452 PR 1's planned `TestUpsert400BeforeAnyDBRead` harness, or a `stmthook.Open` pool armed `Arm([]string{""}, nil, errStatementIssued)`. `CreateRole` (mounted without `RequirePermission`, `user_id` set by a stub middleware) with permissions `8589934592`, and both override routes with `allow:"0"` and deny `8589934592`, random nonexistent server/channel/category IDs → the parent or deny 400 and `hook.Report()` `seen == 0`. `UpdateRole` and the override parent rule are left out: D-P25 decides them from the stored row, and the upsert cannot tell a new row without a read (its write is one `INSERT … ON CONFLICT DO UPDATE` and `is_insert` is known only after it), so their 400 follows the transaction's prior read.
- `TestSubPermission_OwnerUpdateRoleBypassStillRefused`: owner `PATCH {"permissions":"8589934592"}` on a role seeded `0` (it holds neither 18 nor 33) → role 400; stored `permissions` unchanged (the owner's unmasked write, `handlers.go:452`, still gets the check).
- `TestSubPermission_AdministratorLoneSubBitIs400Not500`: owner `PATCH {"permissions":"4611686027017322496"}` (bit 62 | 33) on a role holding neither 18 nor 33 → role 400 with `"invalid_bits":"8589934592"`; an Administrator member (`setupAdministratorAndTarget`) sends a new channel override row with `allow` = bit 33 alone → override 400.
- `TestSubPermission_ParentRemovedSubKeptIsCleared` (Review Focus 1, D-P25), MFA-enrolled owner (`newOGFixture(t, ts, true, true)`, `enrollWebAuthn`) on a server with `enforce_mfa_dangerous_actions` on, no `mfa_code`: role seeded `1<<20|1<<35`, `PATCH {"permissions":"34359738368"}` → 200, stored `permissions == 0`; voice channel override seeded `allow 1<<18|1<<33`, upsert `allow:"8589934592"`, `deny:"0"` → 200, stored `allow == 0` and the row remains (the upsert is `INSERT … ON CONFLICT DO UPDATE` and never deletes, so a `0/0` row stays); the same for a category override seeded `allow 1<<18|1<<33`. None gets a step-up error; each 200 body carries the stored value (`role.permissions` and `override.allow` are `"0"`), and so does each write's audit row.
- `TestSubPermission_NewOrphanStillRefused` (D-P25): role seeded `1<<20` (no 35), `PATCH {"permissions":"34359738368"}` → role 400 `sub_permission_without_parent` with `"invalid_bits":"34359738368"`, stored unchanged; voice channel override seeded `allow 1<<18` (no 33), upsert `allow:"8589934592"` → override 400, stored unchanged; role seeded `1<<20|1<<35`, `PATCH {"permissions":"42949672960"}` (33 | 35) → role 400 with `"invalid_bits":"8589934592"`, stored unchanged (one new orphan refuses the whole write).
- `TestSubPermission_DelegatedClearOfUnheldSubBitRefused` (D-P25, R4): a delegated manager (channel bit 30 only, holding 18 but not 33 in the channel), a role-target voice channel override below them seeded `allow 1<<18|1<<33`, upsert `allow:"8589934592"` → #452's byte-identical delegated 403, stored row unchanged. Control: the same actor holding `18|33` → 200, stored `allow == 0`.
- `TestSubPermission_TextAndBulletinChannelRefuseAfterAuthorization`: on a text channel and a bulletin channel (insert `type = 'bulletin'`), `allow` `8590196736`: a member without Manage Channels or channel Manage Permissions → the existing 403 body (not 400); the owner → #452's `{"error":"Override contains permissions that cannot be set on a channel","invalid_override_bits":true,"invalid_bits":"8590196736"}`.

- [ ] **Step 3: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'AnyRankParent|SubPermission'`
Expected: unit tests fail to compile; integration tests get 201/200 where 400 is expected, and `ParentRemovedSubKeptIsCleared` finds the sub-bit still stored.

- [ ] **Step 4: Implement `sub_permission.go` and the call sites** — `CreateRole` checks `*req.Permissions` and both loaders check `req.Deny`, each before any `h.db`, `h.redis` or `chargeRoleGate` call. `UpdateRole` and both upserts call `resolveStoredSubPermissionOrphansTx` inside the transaction, after the route's verdicts and immediately before its gate (placement in **Files**): a refusal returns `subPermissionWithoutParentError` and nothing is written. Otherwise `write` replaces the request value for everything after it: `req.guardRequested` and the permissions argument `buildRoleUpdateClauses` binds before the transaction (`:1051`; it now also returns that argument's index, carried in `roleUpdateTxRequest`, and `updateRoleTx` writes `write` into a copy of `args` at that index), or `req.Allow` for the gate, `categoryCopyFires` and the upsert. The override response state is built from the request before the transaction (channel `:2393-2396`, category `newCategoryOverrideWriteState` `:2833`), so each transaction sets `state.override.Allow = write`, and both override audits (`auditChannelOverrideWrite` `:2539`, the category audit `:3165`) read the state, not the request; `auditRoleUpdate` (`:1328`) records the stored `role.Permissions` from `RETURNING`. The verdicts before it (`authorizeRoleMutationTx`'s subset check, #452 R4/R5) keep the request as sent; on #452's delegated path the cleared bits must also be held, `cleared &^ actorMasked == 0` (R4 on the written value), else #452's byte-identical delegated 403 and nothing is written. #452 Stage B stays after authorization.

- [ ] **Step 5: Run and confirm pass** — the Step 3 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/`. Expected: PASS, package green.

- [ ] **Step 6: Docs** — `backend.md :414`: `C = 61698211336`, the parent rule, the deny refusal, both bodies, and the order (`CreateRole` and the deny refusal after the sign probe and Stage A, before any database read; `UpdateRole` and the upserts at the stored-row read, clearing a stored lone sub-bit, D-P25; owner included). `openapi.yaml`: the typed 400s on each role write (parent) and override write (parent, deny), and the parent-removal clear on role update and override upsert (D-P25); override catalog text `C = 61698211336` naming bits 33-35. Then the `[internal]` check: no output.

- [ ] **Step 7: Commit**

```bash
git add internal/rbac/sub_permission.go internal/rbac/handlers.go internal/rbac/sub_permission_test.go internal/rbac/sub_permission_integration_test.go ../../.claude/rules/domains/backend.md ../../docs/api/openapi.yaml
git commit -m "feat: refuse any-rank bits without their parent or in a deny"
```

### Task 1.3: Grant-time step-up and no-escalation tests (D-P2, D-P3, I5, I6)

**Files:**
- Modify: `internal/rbac/role_gates.go:40` (`dangerousGrantPermissions`)
- Modify: `internal/rbac/override_gates.go`: keep `overrideAllowFires`' request branch (`:193-205`) and `categoryCopyFires` (`:209-218`) — #452 PR 3 Task 3.3 now keeps them; if a rebase finds them removed, restore them verbatim. Mask `categoryCopyFiresQuery` (`:68-82`) per child type.
- Modify: `internal/rbac/sub_permission_test.go`; Create: `internal/rbac/any_rank_gate_integration_test.go` (`//go:build integration`)
- Modify: `../../.claude/rules/domains/backend.md` § Dangerous-action gates (the `D` definition `:816` and the census rows for CreateRole, UpdateRole and both override upserts)

**Interfaces:**
- Consumes: Task 1.1; #452 PR 1 per-type sets and copy mask (planned Task 1.18); #452 PR 2 R5 refusal (planned `delegatedOverrideDecision`).
- Produces: `dangerousGrantPermissions = PermAdministrator | PermManageDevResources | PermManageCryptoRotation | AnyRankPermissions`. `grantsDangerous` and `requireOverrideGate` keep their signatures.

- [ ] **Step 1: Write the failing tests**
- Unit `TestDangerousGrantPermissions_PinsAnyRank`: `dangerousGrantPermissions == 0x4000000E02000010` and `dangerousGrantPermissions&AnyRankPermissions == AnyRankPermissions`.
- Integration (`newRGFixture`/`newOGFixture(t, ts, enforcing, enrolled)`, `classifyRoleGate`, `rgMintToken`, `ogClassify`; each case also asserts the stored row; at most 5 role writes per fresh fixture, the route limit at `internal/api/router.go:2529-2545`):
  - `TestAnyRankGate_RoleAddBit35`: enforcing, enrolled owner; `PATCH` `1<<20` → `1<<20|1<<35`: no code → `rgRequired`, row unchanged; valid code → `rgOK`, row `34360786944`. `POST` a role `1<<20|1<<35`: no code → `rgRequired`; code → 201.
  - `TestAnyRankGate_ResaveBackfilledRoleDoesNotPrompt`: role `1<<20|1<<35` re-sent as `…|PermSendMessages`, no code → 200.
  - `TestAnyRankGate_OverrideAllow18And33`: both override routes on a voice channel (category with a voice synced child), allow `8590196736`: no code → `rgRequired`; code → `rgOK`; same allow re-sent with no code → `rgOK`.
  - `TestAnyRankGate_CategoryCopyNewlyConfersOnSyncedChild`: category row seeded `8590196736`, voice synced child without the row; re-send the same upsert: request arm silent, copy arm fires: no code → `rgRequired`; code → `rgOK`; child holds `8590196736`.
  - `TestAnyRankGate_CategoryCopyToTextChildOnlyIsUngated` (Review Focus 3): same seed, one text synced child → `rgOK` with no code; child row holds no bit of `S`.
  - `TestAnyRankGate_NonEnforcingNeverPrompts`: every case above on a non-enforcing server answers ok without a code.
  - `TestAnyRankEscalation_HolderOf18Without33`: role `ManageRoles|ManageChannels|1<<18` above the target; creating a role `1<<18|1<<33` and a channel override allow `1<<18|1<<33` each → 403 `{"error":"Cannot grant permissions you do not have"}`; no row written.
  - `TestAnyRankEscalation_DelegatedGrantToEveryoneSelfGain`: a delegated manager (channel bit 30 only) holding `18|33` through a role puts `18|33` on `@all` in that channel → #452 PR 2's byte-identical delegated 403 (R5; planned `TestDelegated_UnenrolledRawSelfGainRefused` shape); no row written.

- [ ] **Step 2: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'DangerousGrantPermissions_PinsAnyRank|AnyRankGate|AnyRankEscalation'`
Expected: pin and `rgRequired` cases FAIL. The escalation tests may already pass (I6 predicts it); they are regression locks.

- [ ] **Step 3: Implement** — OR `AnyRankPermissions` into `dangerousGrantPermissions` (extend its comment). In `categoryCopyFiresQuery` add `JOIN channels AS ch ON ch.id = child.channel_id` and compare `((post.allow & CASE WHEN ch.type = 'voice' THEN $7 ELSE $8 END) & ~COALESCE(cur.allow, 0)) & $6`, with `$7 = VoiceChannelOverridablePermissions`, `$8 = TextChannelOverridablePermissions` (the shape of #452's copy mask).

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'RoleGate|OverrideGate'`. Expected: PASS, including the existing `TestOverrideGate_CategoryCopy*`.

- [ ] **Step 5: Docs** — `backend.md :816`: `D` includes `AnyRankPermissions`; both request-side arms are live (D-P3); the copy arm masks per child type; gate class unchanged (enforcing servers only). (§10 calls this "the escalation bullet"; the `D` definition lives here and the bullet at `:411` needs no change.)

- [ ] **Step 6: Commit**

```bash
git add internal/rbac/role_gates.go internal/rbac/override_gates.go internal/rbac/sub_permission_test.go internal/rbac/any_rank_gate_integration_test.go ../../.claude/rules/domains/backend.md
git commit -m "feat: step up grants of voice any-rank permissions"
```

### Task 1.4: Migration — strip, backfill and CHECKs (D-P6, D-P7, I3, I8)

**Files:**
- Create: `migrations/<N>_voice_any_rank_permissions.up.sql`, `.down.sql` (D-P18, U3); `internal/database/migration_<N>_test.go`
- Modify: #452 PR 1's sync and type-change test files (planned, from #452 Task 1.21: the `internal/rbac/` sync tests and the `internal/channels/` type-change test)
- Modify: `../../.claude/rules/domains/migrations.md` (new section after `## Cross-server role assignment and permission-bitfield sign (migration 000144)` and #452's catalog section); the self-hosted upgrade notes at #452 PR 1's chosen path (#452 U9)

**Interfaces:**
- Consumes: #452 PR 1 constraint names `channel_permission_overrides_{allow,deny}_catalog`, `category_permission_overrides_{allow,deny}_catalog` (U4), its `*_no_admin` NOT VALID CHECKs and 000144's `*_non_negative` CHECKs; `rbac.ChannelOverridablePermissions`, `rbac.AnyRankPermissions`; `migrationReadFile`, `migrationRequirePQError`, `migration000194Fresh`.
- Produces: CHECKs `roles_permissions_any_rank_parent`, `channel_permission_overrides_allow_any_rank_parent`, `channel_permission_overrides_deny_no_any_rank`, `category_permission_overrides_allow_any_rank_parent`, `category_permission_overrides_deny_no_any_rank`. Data invariant: every role holding bit 20 holds bit 35; no stored bit 33 or 34; override rows unchanged. Task 2.5 reuses the backfill statement.

- [ ] **Step 1: Write the failing migration tests** (read files with `migrationReadFile`, run `down`, seed, run `up` in one transaction as in `migration000194Fresh`; errors via `migrationRequirePQError`)
- `TestMigration<N>_StripsStoredAnyRankBitsThenBackfillsMove` (Review Focus 2): roles `1<<18|1<<33`→`1<<18`; `1<<34`→`0`; `1<<20`→`34360786944`; `1<<20|1<<35`→`34360786944`; `1<<35`→`0`; `PermAdministrator`→`PermAdministrator`; `BasePermissions` unchanged. A voice override and a category override with `allow` `1<<20`: full `(id, allow, deny)` snapshots of both override tables are identical before and after; no other role changes.
- `TestMigration<N>_ChecksAcceptVoiceRowsAndRefuseBit36`: both override tables accept `allow = 8590196736`; `allow = 1<<36` → 23514 on `*_allow_catalog`; `deny = 1<<36` → 23514 on `*_deny_catalog`.
- `TestMigration<N>_ParentAndDenyChecksOnFiveColumns`: `roles.permissions` = `1<<33`, `1<<34`, `1<<35` → 23514 `roles_permissions_any_rank_parent`; override `allow = 1<<33` → `*_allow_any_rank_parent` on both tables; override `deny = 1<<35` → `*_deny_no_any_rank` on both. Control: `parent|sub` in roles and in override allow is accepted.
- `TestMigration<N>_CheckLiteralsMatchGoConsts`: each catalog CHECK's `pg_get_constraintdef` contains `strconv.FormatInt(int64(rbac.ChannelOverridablePermissions), 10)` (`61698211336`); each `deny_no_any_rank` contains `60129542144`; the five new CHECKs have `convalidated = true`; #452's `*_no_admin` CHECKs keep their `convalidated`.
- `TestMigration<N>_DownStripsAndRestoresCatalogParity`: capture the four catalog `pg_get_constraintdef` after one `down` (D1); `up`; seed role `1<<18|1<<33`, voice override `allow 1<<20|1<<35`, category override `allow 1<<19|1<<34`; `down` (D2). D2 == D1, D1 contains `1568669192` (or main's literal, D-P24); no constraint named `%any_rank%`; the rows hold `1<<18`, `1<<20`, `1<<19`; `up` after `down` succeeds.
- `TestMigration<N>_LockOrderAndNoChannelsLock` (the `migration_000145_test.go` commit-down-and-restore pattern): commit `down` with a deferred `up` restore; a blocker holds `LOCK TABLE category_permission_overrides IN ROW EXCLUSIVE MODE`; run `up` on a second connection; `require.Eventually` that `pg_locks` for its pid shows `AccessExclusiveLock` granted on `roles` and `channel_permission_overrides`, not granted on `category_permission_overrides`, and no lock on `channels`; release the blocker; `up` completes.
- In #452's files: `TestCategorySync_TextChildDropsParentAndAnyRankTogether` (category `allow 8590196736` synced into a text child leaves no bit of `1<<18|S`; a voice child gets `8590196736`; no 23514) and `TestTypeChange_VoiceToText_StripsParentAndAnyRankTogether` (voice override `allow 1<<18|1<<33|1<<16` → `0` after voice-to-text; no 23514).

- [ ] **Step 2: Run and confirm failure**

Run: `go test -race -p 1 -count=1 -tags integration ./internal/database/ -run 'TestMigration<N>_'`, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ ./internal/channels/ -run 'TextChildDropsParentAndAnyRank|StripsParentAndAnyRankTogether'`
Expected: FAIL (`migrationReadFile` cannot find the file). The sync and type-change tests may already pass (#452's per-type mask); they are regression locks.

- [ ] **Step 3: Write the up migration** — the §7.1 SQL, in order: `SET LOCAL lock_timeout = '3s'`; one `LOCK TABLE roles, channel_permission_overrides, category_permission_overrides IN ACCESS EXCLUSIVE MODE` (never `channels`); the strip `& ~60129542144::bigint` then the backfill `| 34359738368::bigint WHERE permissions & 1048576::bigint <> 0`, each in a `DO` block that `RAISE NOTICE`s its row count; drop and re-add #452's four catalog CHECKs with `61698211336` (channel tables `61698211336 | 4611686018427387904`); the five VALID CHECKs, parent rule `(<col> & 8589934592 = 0 OR <col> & 262144 <> 0) AND (<col> & 17179869184 = 0 OR <col> & 524288 <> 0) AND (<col> & 34359738368 = 0 OR <col> & 1048576 <> 0)`, deny rule `(deny & 60129542144::bigint) = 0`. Do not touch `*_no_admin` or `*_non_negative`.

- [ ] **Step 4: Write the down migration** — same timeout and lock; drop the five new CHECKs and the four widened catalog CHECKs; strip `60129542144` from `roles.permissions` and both override `allow` columns; re-add the catalog CHECKs with `1568669192` (channel tables `| 4611686018427387904`). A header comment states what it cannot restore: grants of 33 and 34, the backfill (an older binary ignores bit 35), the step-1 garbage.

- [ ] **Step 5: Run and confirm pass** — the Step 2 commands, then `go test -race -p 1 -count=1 -tags integration ./internal/database/`. Expected: PASS; changing `61698211336` in the up file fails `TestMigration<N>_CheckLiteralsMatchGoConsts`. If squawk is configured (`migrations.md` § Migration linting), both files lint clean.

- [ ] **Step 6: Docs** — `migrations.md` `## Voice any-rank permission bits (migration <N>)`: lock order and never-`channels`; strip-then-backfill and why (D-P7, no override backfill); the CHECK swap and five VALID CHECKs; the lossy down; the blue-green overlap (an old role write with a lone sub-bit gets a 500 from the CHECK, §8); D-P24. Upgrade notes: the backfill gives every Move role "Move any rank"; bits 33 and 34 start off everywhere; the short exclusive lock; on a 3 s lock timeout the boot fails dirty — recover with `migrate -command=force -force-version=<N-1>` and boot again. During the blue-green overlap, turning Move off on a backfilled role from a client that re-sends unknown bits can get a 500 from an old replica (it has no D-P25 clear); it succeeds after cutover.

- [ ] **Step 7: Commit**

```bash
git add migrations/<N>_voice_any_rank_permissions.up.sql migrations/<N>_voice_any_rank_permissions.down.sql internal/database/migration_<N>_test.go internal/rbac/ internal/channels/ ../../.claude/rules/domains/migrations.md <upgrade-notes path>
git commit -m "feat: backfill move any-rank and pin the parent rule in the database"
```

### Task 1.5: SH PR 1 verification and PR boundary

**Files:** none changed.

- [ ] **Step 1:** Run `go test -race -p 1 -count=1 -tags integration ./...`. Expected: PASS. Watch for fixtures that seed a lone sub-bit or a sub-bit in a deny (for example `migration_000144_test.go` CONTROL rows narrowed by #452 to `C`: narrowed deny values must not carry `S`).
- [ ] **Step 2:** Run `go vet ./... && golangci-lint run ./internal/rbac/... ./internal/voice/... ./internal/database/...`, then the `[internal]` check. Expected: clean, no placeholder output.
- [ ] **Step 3:** Map every §11 "SH PR 1" box to a passing test (pins 1.1; 400s, zero statements, text/bulletin order 1.2; escalation and MFA 1.3; CHECKs, migration, sync and type change 1.4; docs 1.1-1.4). Record new-code coverage (≥ 80 %) and the SonarCloud result.
- [ ] **Step 4:** The orchestrator pushes and opens the draft PR against `feature/channel-scoped-delegation`. Title `feat: add voice any-rank permission bits, parent rule and grant gate`; body carries `Refs https://github.com/Concord-Voice/Security/issues/71`, the U1-U4 answers, and "must not release without SH PR 2". Reviewers: `rbac-reviewer`, `security-reviewer`, the migration reviewer.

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
  - `func filterAuthorizedSessionSpecsTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, parent, need rbac.Permission, specs []voicecommand.CommandSpec) ([]voicecommand.CommandSpec, error)` — per visible channel: no `parent` → `errVoiceModPermission`; `parent` without `need` → `errVoiceModHierarchy`; zero `parent` or `need` → `errVoiceModZeroPermission`.
  - `func requireActorVoiceChannelPermTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string, parent, need rbac.Permission) error` — same split.
  - `func authorizeMoveDestinationTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, destID string, need rbac.Permission) (rbac.Permission, error)` — `need == 0` is a self-move (VIEW and JOIN only); missing VIEW, JOIN or `PermMoveMembers` → `errVoiceModPermission`; Move without `need` → `errVoiceModHierarchy`.
  - `func authorizeMoveSourcesTx(ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, need rbac.Permission, sources []string) ([]string, error)` — same split per visible source.
  - `func mayHoldVoicePermSomewhere(ctx context.Context, db *sql.DB, serverID, actorID string, bits rbac.Permission) (bool, error)` — #452's `mayHoldMoveSomewhere` renamed and parameterized (keep #452's querier type if it differs). True for the owner, raw bit 62, server-qualified role `BIT_OR` holding all of `bits`, or an override on a voice channel of this server with `allow & bits = bits` for the actor, one of their server-qualified roles, or `@all`. Reads only `servers`, `member_roles`, `roles`, `channels` and the override table.

- [ ] **Step 1: Write the failing tests**
- `TestVoiceNeed`: `(AtOrAbove,18,33) == 262144`; `(Below,18,33) == 8590196736`; `Self` → `errVoiceModHierarchy`; `VoiceRank(0)` → non-nil, not the hierarchy sentinel.
- Extend `TestFilterAuthorizedSessionSpecsTx` (channel holds `18`, `need = 18|33` → `ErrVoiceModHierarchyForTest`; lacks `18` → `ErrVoiceModPermissionForTest`; holds `18|33` → spec kept) and `TestRequireActorVoiceChannelPermTx`, `TestAuthorizeMoveDestinationTx`, `TestAuthorizeMoveSourcesTx` with the same rows on `20`/`20|35`; destination `need = 0` passes with VIEW and JOIN only.
- `TestMayHoldVoicePermSomewhere` subtests: role `18`, `bits 18` → true, `bits 18|33` → false; role `18|33` → true for `18|33`; no role bit and a voice-channel user override allowing `18|33` → true, the same on a **text** channel → false; `@all` override allowing `18` → true for `18`; owner and raw bit 62 → true for all `bits`; a foreign server's role holding `18|33` (planted as in `cross_server_row_test.go`) → false; `stmthook.Open` pool armed `[]string{"voice_participants"}` reports `seen == 0` after every call.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^(TestVoiceNeed|TestFilterAuthorizedSessionSpecsTx|TestRequireActorVoiceChannelPermTx|TestAuthorizeMoveDestinationTx|TestAuthorizeMoveSourcesTx|TestMayHoldVoicePermSomewhere)$'`. Expected: build failure.

- [ ] **Step 3: Implement** — every check calls `hasAllPerms`. Existing callers pass `parent = need =` today's bit (and `need = PermMoveMembers` for a non-self move) so behaviour is unchanged until Tasks 2.3-2.5.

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
- `TestServerMute_TwoChannels_VisibleDenyRefuses` (Review Focus 4): target in `chX` (visible, deny of `18`) and `chH` (hidden) → 403; control without the `chX` deny → 200.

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
- Modify: `../../docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md`: **Decision 5** after #452's amendment, in the in-place "Decision N" style — Move is no longer the hierarchy exception; the rank rule (D-P8, D-P9); the §7.2 route table; the server-mute channel step (mark Decision 3's "stay at server scope" bullet "Superseded by Decision 5"); the reviewer note "multi-bit checks use `hasAllPerms`; `checkHierarchy` stays strict for kick, ban, timeout and roles"; accepted consequences D-P12, D-P14, D-P15, D-P16; add `internal/rbac/voice_rank.go` to Implementation references
- Modify: `../../.claude/rules/domains/backend.md:1232`: replace "`ServerMove` is the only `requireHierarchy=false` call" with the rank rule (`VoiceRankTx`; parent for `AtOrAbove`, `parent|sub` for `Below`; `Self` refused except owner, Administrators and self-move) and the `mayHoldVoicePermSomewhere` over-approximation (refuse-only, no voice-state read)
- Modify: `../../docs/api/openapi.yaml` (`/move` near `:17628`, `/temp-access` `:17828`)
- Test: `internal/voice/move_test.go`, `internal/voice/temp_access_revoke_test.go`, `internal/voice/move_authority_internal_test.go`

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
- `TestModeratedMove_TempGrantStoresExactlyTempGrantAllow` (D-P19 writer half): after a `Below` move that writes a grant (mover `20|35`), the stored row has `allow = 197120`, `deny = 0`, `is_temporary = true`; the target's `ResolveEffectivePermissionsUncached` on the destination has none of bits 18, 19, 20, 33, 34, 35 (I7).
- `TestRevokeTempAccess_RankRule`: mover `20` → `peer` 200; → `senior` 403 `hierarchyBody` (keep `TestRevokeTempAccess_HierarchyBlocked`, add the body assertion); mover `20|35` → `senior`, → `owner` 200 with `revoked: true`; mover `20` → self 403 `hierarchyBody`.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/voice/ -run '^(TestServerMove_|TestModeratedMove_|TestRevokeTempAccess_)'`. Expected: FAIL (`HigherTargetNeedsAnyRank` 200 at `20`; `GrantClosureRechecksRank` writes the grant).

- [ ] **Step 3: Implement** — Move passes `(PermMoveMembers, PermMoveMembersAnyRank)` with `scopeMove`, `allowSelf: true`; Revoke uses `scopeRevoke`. `tempGrantAllow` and the grant writer are not changed. Write the ADR, `backend.md` and openapi edits listed above.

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
- `TestAnyRankAudit_HiddenChannelNeverListed` (Review Focus 4): target in `chX` (visible) and `chH` (hidden); a `Below` server mute writes `channel_ids == ["<chX>"]`.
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
- Modify: `internal/rbac/handlers.go` (`ListRoles` `:527-606`: `resp["capabilities"] = gin.H{"voice_any_rank": true}`; `ListChannelOverrides` `:2313` and `ListCategoryOverrides` `:3030`: `"voice_any_rank": true` inside #452 PR 2's `capabilities` object beside `channel_scoped_management`)
- Modify: `../../docs/api/openapi.yaml` (`GET /servers/{id}/roles`, `GET /channels/{id}/overrides`, `GET /categories/{id}/overrides` response schemas)
- Create: `internal/rbac/voice_any_rank_capability_test.go` (`package rbac_test`)

**Interfaces:**
- Consumes: #452 PR 2 (planned Task 2.13) `capabilities` object on both override list GETs.
- Produces: wire field `capabilities.voice_any_rank` (JSON `true`) on the three GETs. Task 3.4 adds `effective_permissions` to the same override objects.

- [ ] **Step 1: Write the failing test** — `TestCapabilities_VoiceAnyRank`: `GET /api/v1/servers/{id}/roles` as a plain member, `GET /api/v1/channels/{voice}/overrides` and `GET /api/v1/categories/{id}/overrides` as the owner, decoded into `struct{ Capabilities struct{ VoiceAnyRank *bool `json:"voice_any_rank"`; ChannelScopedManagement *bool `json:"channel_scoped_management"` } `json:"capabilities"`; Roles json.RawMessage `json:"roles"`; Viewer json.RawMessage `json:"viewer"` }`: `VoiceAnyRank` non-nil and true on all three; `ChannelScopedManagement` non-nil and true on the override GETs; `Roles` and `Viewer` non-empty on the roles GET.

- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run '^TestCapabilities_VoiceAnyRank$'`. Expected: FAIL, `VoiceAnyRank` nil.

- [ ] **Step 3: Add the three fields and the openapi schema entries.**

- [ ] **Step 4: Run and confirm pass** — the Step 2 command, then `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'ListRoles|ListChannelOverrides|ListCategoryOverrides|TestListOverrides_CatalogAndCapabilityDecimal'`. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/rbac/handlers.go internal/rbac/voice_any_rank_capability_test.go ../../docs/api/openapi.yaml
git commit -m "feat: advertise voice_any_rank capability"
```

### Task 2.9: SH PR 2 verification and PR boundary

**Files:** none changed.

- [ ] **Step 1:** `go test -race -p 1 -count=1 -tags integration ./internal/voice/... ./internal/rbac/...`, then `go test -race -p 1 -count=1 -tags integration ./...`. Expected: PASS.
- [ ] **Step 2:** `go vet ./... && golangci-lint run ./...`; record new-code coverage for `internal/voice/` and `internal/rbac/voice_rank.go`. Expected: no new findings, ≥ 80 %.
- [ ] **Step 3:** The `[internal]` check over `origin/main...HEAD`. Expected: no output (output from #452 or SH PR 1 commits while stacked is confirmed with `git log origin/main..HEAD`).
- [ ] **Step 4:** §11 "SH PR 2" map — parity `TestVoiceRank_CheckHierarchyParity`; equal and self `TestUserMute_EqualRank_Queued`, `TestUserMute_HigherAndOwner_*`, `TestServerUnmute_NonAdminSelf_Hierarchy`, `TestServerUnmute_OwnerSelfAfterAdminMute`; L10 `TestUserMute_ChannelGrantedMuteOnly`; L11 `TestServerMute_ChannelDenyMute_Blocks`, `TestServerUnmute_ChannelDenyMute_Blocks`, `TestServerMute_HiddenChannelDeny_Applies`, `TestServerMute_TargetNotInVoice_ServerScopeDecides`; reveal `TestVoiceRankRoutes_*`; Move, Disconnect, Revoke Task 2.5 tests and `TestDisconnect_RankRule`; temporary grant `TestTempGrantAllow_CarriesNoModerationBits` (Task 1.1), `TestModeratedMove_TempGrantStoresExactlyTempGrantAllow`; I4 `TestUserMute_SubBitWithoutParentConfersNothing`; MFA `TestAnyRank_UnenrolledOnEnforcingServer_StillActs`; audit `TestAnyRankAudit_*`, `TestServerMove_BelowMove_RecordsAnyRankUsed`; race `TestUserMute_LosesAnyRankBeforeTx_Refused`, `TestModeratedMove_GrantClosureRechecksRank`; capability `TestCapabilities_VoiceAnyRank`; docs Tasks 2.3-2.6, 2.8.
- [ ] **Step 5:** The orchestrator pushes `feature/security-71-voice-rank-authz` and opens the draft PR against the SH PR 1 branch. Title `feat: rank-aware voice moderation with any-rank sub-permissions`; body `Refs https://github.com/Concord-Voice/Security/issues/71` and a "Release notes" section (§8) listing: equal-rank members can moderate each other in voice (D-P16); Move holders keep moving anyone and gain any-rank Disconnect and Revoke (D-P15); Administrators can mute, deafen, move, disconnect and revoke the Owner (D-P14); channel denies of Mute/Deafen now block the server mute (L11); to make Move rank-checked again, turn off "Move any rank" on the role; if Stable Desktop strips unknown bits on role re-save (U8), a re-save drops bit 35 (narrowing only). Reviewers: `rbac-reviewer`, `security-reviewer`, `code-reviewer`, `docs-reviewer`.

---

## SH PR 3: effective-permissions endpoints (§7.3)

Independent of SH PR 1 and PR 2. Tests assert against the per-type set constants, never the post-PR-1 literals, so they pass on either side of SH PR 1's widening.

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

- [ ] **Step 1: Write the failing integration tests** (seed with `ts.CreateTestServer`, `CreateVoiceChannel`/`CreateTestChannel`, `CreateTestRole`, `AssignRoleToUser`, `AddMemberToServer`, `CreateChannelOverride`; decode into the response type)
- `TestEffectiveOverrides_Channel_UnauthorizedCallerRefusedBeforeTargetRead`: `hook, hookedDB := stmthook.Open(t)`, `testhelpers.SetupTestServerWithRouterDB(t, hookedDB)`; per target type `hook.ArmArg([]string{""}, targetID, nil, nil)`, request as a plain member: status and body byte-identical to the list GET's for the same caller (403), `seen == 0`. Control: owner on the same armed hook → 200, `seen == 1`.
- `TestEffectiveOverrides_Channel_DelegatedManagerAuthorizedOnItsChannelOnly`: role with a channel-X override allowing `PermManageChannelPermissions` → 200 on X, list GET's 403 on Y.
- `TestEffectiveOverrides_Channel_InvalidQueryIs400WithNoRead`: missing `target_type`; `target_type=everyone`; `target_id=not-a-uuid`; upper-case UUID; `{<uuid>}`; `urn:uuid:<uuid>`; `target_type=user&target_type=role` → each 400 `{"error":"Invalid target"}` with `ArmArg([]string{""}, channelID, …)` `seen == 0`. Malformed path ID → 400 `errMsgInvalidChannelID`; absent channel → 404 `errMsgChannelNotFound`.
- `TestEffectiveOverrides_Channel_UnknownTargetIs404AfterAuthorization`: random user UUID, non-member user, former member (removed from `server_members`, their row on X kept), another server's role → owner gets 404 `target_not_found`; a plain member gets the list GET's 403 for all four.
- `TestEffectiveOverrides_Channel_UserTargetLayers`: voice X; T's role R = `ViewVoice|Join|Mute`; R's row allows `Speak`, denies `Mute`; T's row allows `Deafen`, denies `Join`; `B` = `@all` stored permissions read in the test: `without == ((B|R|Speak)&^Mute)&vset`, `with == (without|Deafen)&^Join`, `overrides_ignored == false`, `overridable_permissions == strconv.FormatInt(int64(VoiceChannelOverridablePermissions), 10)`. Case 2 (Review Focus 5): T has no row on Z → 200 and `with == without`.
- `TestEffectiveOverrides_Channel_RoleTargetUsesOwnBaseline`: R's row allows `Speak`, denies `Join`; `@all` row on X denies `ViewVoice`: `without == R.permissions&vset`, `with == ((R.permissions|Speak)&^Join)&vset`; the `@all` deny appears in neither.
- `TestEffectiveOverrides_Channel_OwnerAndAdministratorIgnoreOverrides`: each with a user deny of `Speak` on X: owner target → ignored, both `OwnerPermissions&vset`; member with a bit-62 role → ignored, both `vset`; bit-62 role target → ignored, both `vset`.
- `TestEffectiveOverrides_Channel_RawValuesIgnoreMFAMask`: `SetServerMFAEnforcement(…, true)`; two targets with the same role `PermManageChannels|PermViewTextChannels`, one enrolled (`EnrollInlineTOTP`): responses equal except `target_id`; on a text channel `without & PermManageChannels != 0`.
- `TestEffectiveOverrides_Channel_ValuesStayInsideTypeSet`: text X, target role `ViewText|Mute|Deafen|Move|1<<33|1<<34|1<<35` (`60131378176`, satisfies SH PR 1's parent CHECK either way): `overridable_permissions == "1296104456"`, `(without|with)&^TextChannelOverridablePermissions == 0`, `(without|with)&60129542144 == 0`.
- `TestEffectiveOverrides_Channel_TemporaryMoveGrantIsTheUserLayer` (Review Focus 5): T's only row on X is a temporary grant (`allow = 197120`, `deny = 0`, `is_temporary = true`): `without == (B|R)&vset`, `with == without|197120`.
- `TestEffectiveOverrides_Channel_ClientFormulaHoldsForEveryStoredRow`: seed with `rand.New(rand.NewPCG(71, 452))` the `@all` row, 3 role rows and 6 member rows on X, each `rand & vset`, members holding random subsets of the 3 roles; for every row in `SELECT target_type, target_id, allow, deny FROM channel_permission_overrides WHERE channel_id = $1`, GET it and assert `(without|allow)&^deny == with`.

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
- Modify: `internal/rbac/handlers.go` (`ListChannelOverrides`, `ListCategoryOverrides`: `"effective_permissions": true` in the `capabilities` object, beside `channel_scoped_management` and, once SH PR 2 is in, `voice_any_rank`)
- Modify: `../../docs/api/openapi.yaml` (`effective_permissions: {type: boolean}` in both list GET `capabilities` schemas); `../../docs/api/README.md` (Endpoint Groups: `Channels` 14→15, `ChannelGroups` 8→9, the two new representative paths; re-measure the totals line `:115-117` with `scripts/api/extract-routes.py --list` and update its date). Self-Hosted `CLAUDE.md` has no Key Counts section, so §10's conditional row needs no edit.
- Test: `internal/rbac/effective_overrides_integration_test.go`

**Interfaces:**
- Consumes: Tasks 3.2 and 3.3 (the flag advertises only existing endpoints).
- Produces: `capabilities.effective_permissions` (JSON `true`) on `GET /api/v1/channels/{id}/overrides` and `GET /api/v1/categories/{id}/overrides`.

- [ ] **Step 1: Write the failing test** — `TestListOverrides_EffectivePermissionsCapability`: for a text channel, a voice channel and a category, the owner's list GET decoded into `struct{ Capabilities struct{ EffectivePermissions *bool `json:"effective_permissions"`; ChannelScopedManagement *bool `json:"channel_scoped_management"` } `json:"capabilities"` }` has both pointers non-nil and true.
- [ ] **Step 2: Run and confirm failure** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run TestListOverrides_EffectivePermissionsCapability`. Expected: FAIL, `EffectivePermissions` nil.
- [ ] **Step 3: Add the field to both handlers; update openapi and the README.**
- [ ] **Step 4: Run and confirm pass** — `go test -race -p 1 -count=1 -tags integration ./internal/rbac/ -run 'TestListOverrides_|TestListChannelOverrides_|TestListCategoryOverrides' && (cd ../.. && scripts/api/check-openapi-coverage.sh && scripts/api/extract-routes.py --check)`. Expected: PASS, both scripts exit 0.
- [ ] **Step 5: Commit**

```bash
git add internal/rbac/handlers.go internal/rbac/effective_overrides_integration_test.go ../../docs/api/openapi.yaml ../../docs/api/README.md
git commit -m "feat: advertise the effective_permissions override capability"
```

### Task 3.5: SH PR 3 verification and PR boundary

**Files:** none changed.

- [ ] **Step 1:** `go test -race -p 1 -count=1 -tags integration -coverprofile=<scratchpad>/sh-pr3-cover.out ./internal/rbac/... ./internal/api/...`; `go tool cover -func=<that file> | grep effective_overrides.go` shows ≥ 80 % per function. Expected: `ok` for every package.
- [ ] **Step 2:** `go vet ./... && (cd ../.. && scripts/check-no-single-return-json-assertion.sh && scripts/api/check-openapi-coverage.sh)`, then the `[internal]` check over `origin/main...HEAD` (output while stacked must come from #452 commits, confirmed with `git log origin/main..HEAD`). Expected: each exits 0, no placeholder output.
- [ ] **Step 3:** §11 "SH PR 3" map — 403 with no target read: `TestEffectiveOverrides_{Channel,Category}_UnauthorizedCallerRefusedBeforeTargetRead`; typed 404 after authorization: `TestEffectiveOverrides_Channel_UnknownTargetIs404AfterAuthorization`, `TestEffectiveOverrides_Category_InvalidAndUnknown`; unenrolled equals enrolled: `TestEffectiveOverrides_Channel_RawValuesIgnoreMFAMask`; `overrides_ignored`: `TestEffectiveOverrides_Channel_OwnerAndAdministratorIgnoreOverrides` and Task 3.1; type set and no 33-35 on text: `TestEffectiveOverrides_Channel_ValuesStayInsideTypeSet`, `TestEffectiveOverrides_Category_ValuesInsideUnion`; synced child equals category: `TestEffectiveOverrides_Category_SyncedVoiceChildMatchesCategory`; client formula: `TestEffectiveValues_ClientDraftFormula_Property`, `TestEffectiveOverrides_Channel_ClientFormulaHoldsForEveryStoredRow`; docs: Tasks 3.2-3.4.
- [ ] **Step 4:** The orchestrator pushes `feature/security-71-effective-permissions` and opens the draft PR against `feature/channel-scoped-delegation`. Title `feat: add effective-permissions endpoints for channel and category overrides`; body `Refs https://github.com/Concord-Voice/Security/issues/71`, the stack base, and the release rule (SH PR 1-3 ship together, at least one release after #452 PR 1 and PR 2).
