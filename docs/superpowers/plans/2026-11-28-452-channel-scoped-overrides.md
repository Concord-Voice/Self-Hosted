# Channel-scoped permission overrides — Implementation Plan (Issue #452)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

- **Goal:** Channel and category overrides store only the bits the control plane enforces per channel. Manage Channel (bit 3) and a new Manage Permissions bit (bit 30) work per channel. Existing bit-62 override grants are removed through the revocation-aware path.
- **Architecture:** three PRs.
  - PR 1 closes the catalog: constants, the 400, a migration with receipts and CHECKs, and a background cleanup with a system actor.
  - PR 2 adds the delegated authorization paths.
  - PR 3 validates the bit-62 constraint where it can, and removes dead gate arms.
- **Tech stack:** Go control plane (`services/control-plane`), PostgreSQL migrations (golang-migrate), Redis. Tests run on real Postgres and Redis with `-race`.
- **Spec:** `docs/superpowers/specs/2026-11-28-452-channel-scoped-overrides-design.md`. Read it with this plan. Section numbers below (§) refer to the spec.

## Global constraints

- **Catalog literals** (spec §6):
  - `C = 0x5D7FFE08 = 1568669192`.
  - `C₀ = 0x1D7FFE08 = 494927368`.
  - Allow keep-mask = `0x1D7FFE00 = 494927360`.
  - Per type (D-M11, spec §6):
    - `C_text = 0x4D40FC08 = 1296104456`.
    - `C_voice = 0x5D7FFA08 = 1568668168` (D-M12: no bit 10). `C = C_text | C_voice = 0x5D7FFE08 = 1568669192`.
    - Voice-only `V = C_voice &^ C_text = 0x103F0200 = 272564736`, derived and never its own literal.
    - PR 1 text set `C_text₀ = 0x0D40FC08 = 222362632`.
    - Text allow keep-mask `0x0D40FC00 = 222362624`. Text deny keep-mask `222362632`.
  - Bits 31-35 are **not** #452's. #120 and the voice any-rank sub-permissions work (bits 33-35) widen `C` in their own migrations.
  - `ServerOnlyPermissions = 0x228001F7 = 578814455`.
  - `ConcretePermissions = 0x7FFFFFFF`.
  - `DangerousPermissions = 0x4200419B`.
  - Bit 62 = `4611686018427387904`.
- **Wire form:** every bitfield crosses JSON as a decimal string, both directions (`backend.md` § #3406).
- **Delegated refusals** return the existing 403 body byte-for-byte, decided before `chargeRoleGate`, `PrepareCapture`, `BeginTx`, any lock and any voice-state read.
- **E2EE:** every write that can remove VIEW goes through `withAuthorityCapture` unchanged.
- **Ownership:** test files change only in test-writer tasks, and production files only in backend-developer or database-migration tasks.
- **Commits:** Conventional Commits with a bare `type:` (no scope).
- **Placeholders:** never change a line that holds `[internal]`. Run the check in `.claude/rules/internal-placeholders.md` before each push.
- **Protected paths:** edits under `internal/rbac/`, `internal/keyrotation/` and `internal/mfaenforce/` trip the protected-path hooks. Get approval in the session.
- **Quality gate, every PR:** 0 new blocker or critical issues, 0 new high-confidence security hotspots, and at least 80 % coverage on new code.
- **Issue linkage:**
  - A `feature/452-*` branch name makes GitHub treat #452 as closed by the PR, so no branch carries the issue number.
  - PR 1 and PR 2 bodies use `Refs #452`. Only PR 3 uses `Closes #452`.
  - After PR 1 and PR 2 merge, check that #452 is still open. Reopen it with a comment if auto-close fired.

## Review focus

The inputs most likely to break a real user. Each line names the test that pins it.

1. A stored override that already holds bit 30, or a role that does. The migration must not promote either to a real grant. Pinned by `TestMigrationStrip_PreexistingBit30NotPromoted` (1.8).
2. A channel with a role allow of bit 62 and a user deny of bit 62. At no point may the user become a superuser. Pinned by `TestMigrationStrip_ChannelBit62AllowAndDenySurvive` (1.8) and `TestCleanup_RoleAllow62UserDeny62_NoSuperuserWindow` (1.13).
3. A delegated manager removing a deny that restricts themselves, through their own role or through `@all`. Pinned by `TestDelegated_RemoveDenyOnOwnRole_Refused` and `TestDelegated_RemoveEveryoneDenyThatFreesSelf_Refused` (2.8).
4. A delegated edit on a channel synced to its category, which the next sync would silently erase. Pinned by `TestDelegated_SyncedChannel_409` (2.8).
5. A PATCH that resends the current `type` and `group_id`, as current clients do. It must not be treated as a server-scoped change. Pinned by `TestUpdateChannel_ResentSameGroupIDIsChannelScoped` (2.10).

---

## PR 1: catalog closure and cleanup

- **Branch:** `feature/channel-scoped-overrides-catalog`. This is the current worktree branch.
- **Landing condition:** all of the following.
  - Tasks 1.1-1.15 and the D-M11 tasks 1.16-1.21 are done.
  - Every PR 1 acceptance criterion in spec §11 passes.
  - CI is green, including real-Postgres migration tests.
  - The quality gate is met.
  - The migration number is confirmed free against `origin/main` and open PRs, #86 included.
  - security-reviewer, migration-reviewer, code-reviewer, docs-reviewer and scope-reviewer findings each have a recorded decision.

### Task 1.1: Permission constants and catalog
- **Goal:** add bit 30 and the catalog sets.
- **Files:** `services/control-plane/internal/rbac/types.go`
- **Owner:** backend-developer
- **Depends on:** none
- **Work:**
  - Add `PermManageChannelPermissions Permission = 1 << 30` with the name `"manage_channel_permissions"`.
  - Add it to `ConcretePermissions`, `DangerousPermissions`, `AdminPermissions` and `OwnerPermissions`.
  - Add the `const ChannelOverridablePermissions` (`C`) and `const ServerOnlyPermissions`.
  - Add the unexported `const acceptedOverrideBitsPR1 = C &^ PermManageChannelPermissions`.
  - Change the `Apply` comment to say "Undefined bits 31–61".
- **Tests:** added by Task 1.2.
- **Evidence:** `go build ./...` passes. `go vet ./internal/rbac/...` is clean.

### Task 1.2: Pin tests and literal updates
- **Goal:** make a forgotten catalog decision fail the build, and move the existing literals.
- **Files:**
  - `internal/rbac/types_test.go`
  - `internal/rbac/mfa_mask_test.go` (`:30`, `:131-132`)
  - `internal/servers/mfa_mask_list_servers_test.go` (`:20`)
- **Owner:** test-writer
- **Depends on:** 1.1
- **Tests:**
  - `TestChannelOverridablePermissions_PinsCatalog`: literal `0x5D7FFE08`; every `PermissionNames` key except bit 62 is in exactly one set; the union equals `ConcretePermissions`.
  - `TestMaskLiterals_Concrete7FFFFFFF_Dangerous4200419B`.
  - Updated `concreteMinusDangerous` literals.
- **Evidence:** `go test -race ./internal/rbac/ ./internal/servers/ -run 'Pin|Mask'` passes. Removing bit 30 from `C` makes the pin test fail.

### Task 1.3: Override bit validator and 400
- **Goal:** refuse non-catalog bits before any database read.
- **Files:**
  - New `internal/rbac/override_catalog.go`: `invalidOverrideBits(allow, deny int64, accepted Permission) int64` and `respondInvalidOverrideBits(c *gin.Context, invalid int64)`.
  - `internal/rbac/handlers.go`: call it right after `ShouldBindJSON` in `loadAuthorizedChannelOverride` and in the category upsert loader.
- **Owner:** backend-developer
- **Depends on:** 1.1
- **Work:** the 400 body is `{"error":"Override contains permissions that cannot be set on a channel","invalid_override_bits":true,"invalid_bits":"<decimal>"}`, using `strconv.FormatInt`.
- **Tests:** added by Task 1.4.
- **Evidence:** build passes. A manual `curl` with `allow:"4611686018427387904"` returns the 400.

### Task 1.4: Validator tests and fixture migration
- **Goal:** prove the 400 matrix, and move fixtures that seed non-catalog bits.
- **Files:**
  - New `internal/rbac/override_catalog_test.go`.
  - `internal/rbac/handlers_integration_test.go`, or a new `override_catalog_integration_test.go`.
  - `internal/testhelpers/testserver.go`, at the fixture the system-engineer cites (`:696`) and any other seed of a non-catalog override bit.
- **Owner:** test-writer
- **Depends on:** 1.3
- **Tests:**
  - `TestValidateOverrideBits_Matrix`: every non-catalog bit, bit 62, bits 31-61 and bit 30 (refused in PR 1), plus a catalog-only control.
  - `TestUpsert400BeforeAnyDBRead`: an unknown channel with bit 62 returns 400 with zero statements.
  - `TestCategoryUpsert400Matrix`.
- **Evidence:** `go test -race ./internal/rbac/...` is green. The 400 body's `invalid_bits` is a JSON string.

### Task 1.5: Migration up and down
- **Goal:** strip, record receipts and add the six constraints (spec §7.1).
- **Files:** `services/control-plane/migrations/0002NN_channel_override_catalog.up.sql` and `.down.sql`.
- **Owner:** database-migration
- **Depends on:** 1.1, for the literals.
- **Work:**
  - `SET LOCAL lock_timeout = '3s'`.
  - `LOCK TABLE roles, channel_permission_overrides, category_permission_overrides IN ACCESS EXCLUSIVE MODE`.
  - The receipt table, filled before the strip.
  - Channel strip `allow & (494927360|bit62)` and `deny & (494927368|bit62)`.
  - Category strip `allow & 494927360` and `deny & 494927368`.
  - `roles.permissions & ~1073741824`.
  - `RAISE NOTICE` counts.
  - Constraints: `*_allow_catalog` and `*_deny_catalog` (VALID), `channel_permission_overrides_{allow,deny}_no_admin` (NOT VALID).
  - Down: same lock; drop the constraints; restore from receipts; drop the receipt table. A header comment states what is not restorable.
- **Tests:** added by Task 1.6.
- **Evidence:** `migrate up`, `down` and `up` succeed on a scratch Postgres. A `pg_constraint` diff shows exactly the six constraints. squawk or migration lint is clean.

### Task 1.6: Migration tests
- **Goal:** seed-and-verify on real Postgres.
- **Files:** new `services/control-plane/internal/migrations_test/migration_0002NN_test.go`. Use the path of the existing migration tests, such as `TestMigration000144_UpGuardsAndDenyNormalisation`.
- **Owner:** test-writer
- **Depends on:** 1.5
- **Tests:**
  - `TestMigrationStrip_InertBitsBit3AllowsBit3DeniesKept_ControlUntouched`
  - `TestMigrationStrip_PreexistingBit30NotPromoted` (overrides and roles)
  - `TestMigrationStrip_ChannelBit62AllowAndDenySurvive`
  - `TestMigrationStrip_CategoryFullyStrippedValid`
  - `TestChecksRefuseNonCatalogWrite_WithControl`
  - `TestNotValidBit62BlocksNewRowToleratesLegacy`
  - `TestMigrationDown_RestoresBitsAndPgConstraintParity`
  - `TestCheckLiteralMatchesGoConst`: `pg_get_constraintdef` against `C` and bit 62.
  - `TestOldBinaryNonCatalogWriteFailsClosed`: a raw INSERT returns 23514.
- **Evidence:** all pass with `-race`. Changing one mask literal in the migration fails `TestCheckLiteralMatchesGoConst`.

### Task 1.7: System-actor revocation seam
- **Goal:** let a background job record revocations with a NULL `revoked_by`, without relaxing `canonicalPermissionIDs`.
- **Files:** `internal/rbac/authority_tx.go`.
- **Owner:** backend-developer
- **Depends on:** none
- **Work:**
  - Add the internal `revokeDeniedChannelKeyCandidatesTx(…, actor revocationActor)`. `RevokeDeniedChannelKeyCandidatesTx` delegates to it with a user actor.
  - Add the exported `FencePostStateLossAsSystemTx` beside `FencePostStateLossTx` (`:682`).
  - Resolve spec unknown U4 first.
- **Tests:** added by Task 1.8.
- **Evidence:** build passes. `RevokeDeniedChannelKeyCandidatesTx` behaves the same for user actors, and its existing tests are green.

### Task 1.8: System-actor tests
- **Files:** `internal/rbac/authority_tx_test.go`, or a new `authority_tx_system_actor_test.go`.
- **Owner:** test-writer
- **Depends on:** 1.7
- **Tests:**
  - `TestCanonicalPermissionIDsStillRejectsEmptyUser`.
  - `TestFencePostStateLossAsSystem_NullRevokedByReasonPermissionRevocation`.
- **Evidence:** both pass. The `key_revocations` row has `revoked_by IS NULL`.

### Task 1.9: Cleanup runner (per-channel transaction)
- **Goal:** remove bit-62 allows and denies from channel rows through the delete-path shape (spec §7.1, D-P9).
- **Files:** new `internal/rbac/admin_override_cleanup.go`.
- **Owner:** backend-developer
- **Depends on:** 1.5, 1.7
- **Work:**
  - `cleanChannelAdministratorOverrides(ctx, serverID, channelID) error`:
    1. `withAuthorityCapture` with no principals.
    2. `lockChannelOverrideAuthority`.
    3. The locked bit-62 row read, excluding `move_granted` rows. If none remain, return `errNothingToClean`.
    4. `FencePostStateLossAsSystemTx` with the UPDATE.
    5. Audit rows `channel_override_administrator_revoked`, with `Permission`-typed bitfields and `channel_deleted`.
    6. After commit, `CompleteChannelAuthorityMutationWithRotations`. On an ambiguous commit, `completeAmbiguousCategoryOverrideCommit`.
  - Use the five `failure_class` literals from spec §7.1.
  - Factor steps 3-5 into `stripChannelAdministratorBitsTx(ctx, tx, channelIDs)`, and call it first inside the fenced closures of the channel upsert, the channel override delete and the category-delete cascade in `handlers.go` (spec §7.1 "Inline strip in admin writers").
  - Add `stripRoleAdministratorChannelsTx(ctx, tx, roleID, lockedChannelIDs)`, and call it first inside the `write` closures of `DeleteRole`, `UnassignRole` and `AssignRole` (spec §7.1 "Role writers").
- **Tests:** added by Task 1.13, plus `TestUnassignRole_Bit62DenyRole_NoSuperuser`, `TestDeleteRole_Bit62DenyRole_NoSuperuser`, `TestAssignRole_Bit62AllowRole_NoConferral`, `TestUpsert_RemovingBit62DenyNeverUnmasksRoleAllow62`, `TestDeleteChannelOverride_Bit62DenyStripsPairInline` and `TestCategoryDeleteCascade_Bit62DenyStripsPairInline`.
- **Evidence:** build passes. Resolve U2 and U3 before marking this done, and write the findings in the PR body.

### Task 1.10: Cleanup runner (discovery loop and single flight)
- **Goal:** run 1.9 over every affected channel, bounded and resumable.
- **Files:** `internal/rbac/admin_override_cleanup.go`.
- **Owner:** backend-developer
- **Depends on:** 1.9
- **Work:**
  - `StartAdministratorOverrideCleanup(ctx, h *Handler, interval time.Duration) (wait func())`.
  - A session `pg_try_advisory_lock` on a dedicated `db.Conn`, with key domain `"rbac_admin_override_cleanup\x00"`.
  - The discovery query with `LIMIT 100`.
  - First pass at 30 s, then every 10 minutes.
  - Stop after the first pass that finds zero rows, and log `admin_override_cleanup_complete` once.
- **Tests:** added by Task 1.13.
- **Evidence:** build passes. In a local boot the log shows one `admin_override_cleanup_complete` on a clean database.

### Task 1.11: Boot and shutdown wiring
- **Goal:** start the runner after RBAC wiring, and await it before the presence executor's `Close` and `hub.Shutdown`.
- **Files:** `internal/api/router.go` (the `NewRouter` closer) and the boot site found for U1.
- **Owner:** backend-developer
- **Depends on:** 1.10
- **Tests:** added by Task 1.13.
- **Evidence:** a graceful shutdown in a local run logs the runner stop before the presence executor stops.

### Task 1.12: Regression and property tests
- **Files:** `internal/rbac/` (new `engines_agree_test.go`) and `internal/voice/` (session-command test file).
- **Owner:** test-writer
- **Depends on:** 1.5
- **Tests:**
  - `TestEnginesAgreeOnCatalogOnlyRows`: property test of the Go resolver against `filterVisibleUserIDsForChannel` over random catalog-only override sets.
  - `TestOverrideWriteAndChannelDeleteStillRevokeKeys`. Resolve U5 first.
  - `TestMuteChannelDenyStillNarrowsSessionCommand`: pins that Mute and Deafen overrides keep working (spec D-M10). Seed the deny on a voice channel, because 18 and 19 are voice-only (D-M11).
  - `TestEnginesAgreeOnCatalogOnlyRows` draws rows from each type set, and also from `C` on text channels (the inert residual).
- **Evidence:** all pass with `-race`.

### PR 1 additions for D-M11 (per-channel-type catalogs)

These tasks follow spec D-M11, I9, §6 and §7.1. Tasks 1.16-1.19 depend on 1.1-1.5. They may land in the same commits as the tasks they extend, but each keeps its own review gate.

### Task 1.16: Per-type sets and validator stage B
- **Goal:** add `C_text` and `C_voice`, and refuse voice-only bits on text and bulletin channels.
- **Files:**
  - `internal/rbac/types.go`: explicit consts `TextChannelOverridablePermissions` and `VoiceChannelOverridablePermissions`; `ChannelOverridablePermissions = C_text | C_voice`; `OverridablePermissionsForChannelType`.
  - `internal/rbac/override_catalog.go`: the typed error `errOverrideBitsInvalidForChannelType`.
  - `internal/rbac/handlers.go`:
    - `loadChannelOverrideServer` (`:841`) also reads `type`.
    - Stage B on the pool, after `authorizeOverrideUpsert`.
    - `lockChannelOverrideAuthority` (`:2612`) returns `type`.
    - Stage B in `upsertChannelOverrideTx`, after the verdicts (U15).
    - `respondChannelOverrideWriteError` maps the typed error to the same 400 body.
- **Owner:** backend-developer
- **Depends on:** 1.1, 1.3
- **Tests:** added by Task 1.20.
- **Evidence:** build passes. A `curl` with `allow:"65536"` (Join) on a text channel returns the 400 with `invalid_bits:"65536"`. The same request on a voice channel succeeds.

### Task 1.17: Amend 000209 to strip per type
- **Goal:** per-type channel strip, receipts and down restore (spec §7.1). Keep the union CHECKs. No trigger. Do not lock `channels`.
- **Files:** `services/control-plane/migrations/000209_channel_override_catalog.up.sql` and `.down.sql`. They are unmerged, so they are edited in place.
- **Owner:** database-migration
- **Depends on:** 1.5, 1.16 (literals)
- **Work:**
  - Up: the receipt predicate and the channel `UPDATE` join `channels` and use `CASE WHEN c.type = 'voice' THEN 494926336/494926344 ELSE 222362624/222362632 END`, each OR'd with bit 62. The category and role strips do not change.
  - Down: restore `x | (prior & ~(type_keep | bit30 | bit62))`, with the type read at down time. Keep `d4c8d988`: bit 30 is never restored, and the role receipts are unread.
  - Update the header comment.
- **Tests:** added by Task 1.20.
- **Evidence:** `up`, `down` and `up` on a scratch Postgres. squawk is clean.

### Task 1.18: Mask the category-sync copies
- **Files:** `internal/rbac/handlers.go`:
  - `replaceChannelOverridesForSyncTx` (`:3548-3557`) and `replaceCategoryOverridesForChannelsTx` (`:3729-3740`) join `channels` and mask allow and deny with `CASE WHEN ch.type = 'voice' THEN $C_voice ELSE $C_text END`, with Go-const parameters.
  - Callers do not change.
- **Owner:** backend-developer
- **Depends on:** 1.16
- **Tests:** added by Task 1.21.
- **Evidence:** build passes. `grep -n "INSERT INTO channel_permission_overrides" internal/rbac/handlers.go` shows only the upsert and these two masked copies.

### Task 1.19: Strip on a voice-to-text type change, and mask in the cleanup
- **Superseded in part by spec D-P25 (Mark, 2026-11-29).** The server refuses every type change, so the type-change strip and rewrite (`StripChannelOverridesToTypeTx`, later `RewriteChannelOverridesToTypeTx` and its helpers) are removed and the `moveSyncedChannel` call is dropped. Only the cleanup mask below stands. The Phase 8 fix wave replaces this task's type-change half with: `UpdateChannel` answers 400 `{"error":"Channel type cannot be changed"}` when `req.Type` differs from the stored type, re-checked against the locked row inside the write transaction.
- **Files (original):**
  - `internal/rbac/override_catalog.go`: exported `StripChannelOverridesToTypeTx(ctx, tx, channelID, channelType string) (int64, error)`. It skips bit-62 rows and `move_granted` rows.
  - `internal/channels/handlers.go`: call it inside the `moveSyncedChannel` transaction, after the type `UPDATE`, whenever the type crosses the voice boundary (voice to non-voice, or non-voice to voice, D-M12) and the request does not re-copy the rows from a category (`!syncMove`), masking to the new type's set. Resolve U13 first.
  - `internal/rbac/admin_override_cleanup.go`: the cleanup `UPDATE` also masks to `OverridablePermissionsForChannelType(type)`.
- **Owner:** backend-developer
- **Depends on:** 1.9, 1.16
- **Tests:** added by Task 1.21.
- **Evidence:** build passes. Text↔bulletin and text-to-voice updates issue no override `UPDATE`.

### Task 1.20: Per-type validator and migration tests
- **Files:** `internal/rbac/override_catalog_test.go`, `override_catalog_integration_test.go`, `types_test.go`, and the 000208 migration test file.
- **Owner:** test-writer
- **Depends on:** 1.16, 1.17
- **Tests:**
  - `TestChannelTypeCatalogs_PinLiterals`: `C_text`, `C_voice` and `C` literals; `C == C_text | C_voice`; voice-only `== 0x103F0200`.
  - `TestValidateOverrideBits_TextChannelRefusesVoiceOnly`: each of bits 9, 16-21 and 28, in allow and in deny.
  - `TestValidateOverrideBits_VoiceChannelAcceptsTextAndVoice`.
  - `TestValidateOverrideBits_CategoryAcceptsUnion`.
  - `TestTypeBits400_UnauthorizedGets403NotTypeLeak`.
  - `TestTypeBits400_DecidedUnderChannelLock`: a concurrent voice-to-text change serializes, and the loser gets the 400. Under spec D-P25 the new binary makes no type change, so this pins the in-transaction check against the locked row only.
  - `TestMigrationStrip_TextChannelVoiceBitsStripped_VoiceChannelKept`.
  - `TestMigrationDown_PerTypeRestore_NeverRestoresBit30`.
- **Evidence:** all pass with `-race`.

### Task 1.21: Sync, type-change and cleanup tests
- **Type-change tests superseded by spec D-P25.** The `TestTypeChange_*` items and the `internal/channels/type_change_strip_452_test.go` rewrite tests go away with the code they tested; the replacements are a type-change 400 test (every direction, text↔bulletin included, nothing written), a locked-row re-check test, and a group move that keeps the synced-move path. The sync and cleanup items stand.
- **Files:** the `internal/rbac/` sync and cleanup test files, and an `internal/channels/` type-change test file.
- **Owner:** test-writer
- **Depends on:** 1.18, 1.19
- **Tests:**
  - `TestCategorySync_MasksVoiceOnlyForTextChildren_NoViewChange`.
  - `TestCategorySync_VoiceChildKeepsVoiceBits`: a voice child keeps the voice-only bits and loses bit 10 from the category copy (D-M12).
  - `TestTypeChange_VoiceToText_StripsVoiceOnlyNoKeyRevocation`.
  - `TestTypeChange_SkipsBit62AndMoveGrantRows`.
  - `TestTypeChange_TextToVoiceStripsBit10Only` (D-M12: bit 10 cleared, every other row bit kept) and `TestTypeChange_TextToBulletin_NoRowChange`. B4b already added `TestUpdateChannel_TextToVoiceMasksBit10AndKeepsVoiceBits`, `TestUpdateChannel_SyncedInPlaceTypeChangeRecopiesCategoryForNewType` and `TestUpdateChannel_TextToBulletinLeavesOverridesUntouched` in internal/channels/type_change_strip_452_test.go; extend those rather than duplicate them.
  - `TestCleanup_MasksRowToChannelType`.
- **Evidence:** all pass with `-race`.

### Task 1.13: Cleanup tests
- **Files:** new `internal/rbac/admin_override_cleanup_test.go`, and the shutdown-order test file next to `TestShutdownControlPlaneWaitsForHTTPDrain`.
- **Owner:** test-writer
- **Depends on:** 1.9, 1.10, 1.11
- **Tests:**
  - `TestCleanup_MemberLosesViewRevokedInSameTx`: seed a durable key recipient. Assert `key_revocations`, the purge, NULL `revoked_by`, the audit row, cache invalidation and the access-revoked broadcast.
  - `TestCleanup_NoViewLossRotatesOnce`
  - `TestCleanup_SecondPassNoRotation`
  - `TestCleanup_RoleAllow62UserDeny62_NoSuperuserWindow`
  - `TestCleanup_TwoRunnersOneRotation`
  - `TestCleanup_AmbiguousCommitFailsClosed`
  - `TestCleanup_SkipsMoveGrantRow`
  - `TestCleanup_CancelMidTxCommitsNothing`
  - `TestCleanup_IncompleteInitialDistributionDeletesChannelAudited`
  - `TestCleanup_StopsAfterZeroPass`
  - `TestShutdownOrdering_CleanupBeforePresenceClose`
- **Evidence:** all pass with `-race`. New-code coverage for `admin_override_cleanup.go` is at least 80 %.

### Task 1.14: PR 1 docs
- **Files:**
  - `.claude/rules/domains/backend.md`: MFA literals, the bitfield section, a new cleanup bullet.
  - `.claude/rules/domains/migrations.md`: register entry.
  - `docs/api/openapi.yaml`: `InvalidOverrideBitsError` on both PUTs and the catalog text.
  - The self-hosted upgrade runbook (U9).
- **Owner:** docs-writer
- **Depends on:** 1.3, 1.5, 1.10
- **Tests:** none
- **Evidence:** docs-reviewer pass. The `[internal]` check prints nothing. Every literal in the docs equals spec §6.

### Task 1.15: PR 1 verification
- **Goal:** confirm the landing condition.
- **Owner:** test-writer
- **Depends on:** 1.1-1.14
- **Work:** run the full control-plane suite with `-race` on real Postgres and Redis. Record the coverage report and the migration lint output in the PR body.
- **Evidence:** green suite output, a coverage figure of at least 80 % on new code, and SonarCloud with no new blocker, critical or hotspot.

---

## PR 2: channel-scoped delegation

- **Branch:** `feature/channel-scoped-delegation`, from `main` after PR 1 merges.
- **Landing condition:** all of the following.
  - PR 1 has merged.
  - Tasks 2.1-2.16 are done.
  - Every PR 2 acceptance criterion in spec §11 passes.
  - The quality gate is met.
  - The ADR-0023 amendment is merged in the same PR.
  - Reviewer findings each have a recorded decision.
  - PR 2 ships in the same release as PR 1 (spec §8).

### Task 2.1: Accept bit 30
- **Files:** `internal/rbac/override_catalog.go` and `types.go`. The validator's accepted set becomes `C`; remove `acceptedOverrideBitsPR1`.
- **Owner:** backend-developer
- **Depends on:** none
- **Tests:** added by Task 2.3.
- **Evidence:** build passes.

### Task 2.2: Resolver simulation
- **Goal:** a no-self-gain simulation shared by the pool and the transaction.
- **Files:** `internal/rbac/resolver.go`. Add `ChannelPermissionsWithCandidate(ctx, q rowQuerier, serverID, actorID, channelID string, candidate *candidateOverride) (beforeRaw, afterRaw, afterMasked Permission, err error)`. It reuses the `:616-630` override query and `applyChannelOverrides`.
- **Owner:** backend-developer
- **Depends on:** none
- **Tests:** added by Task 2.3.
- **Evidence:** build passes. The function issues no writes.

### Task 2.3: Simulation and validator tests
- **Files:** `internal/rbac/resolver_candidate_test.go` (new) and `override_catalog_test.go`.
- **Owner:** test-writer
- **Depends on:** 2.1, 2.2
- **Tests:**
  - `TestChannelPermissionsWithCandidate_MatchesPostWriteResolve`: property test; the simulated result equals the real result after the write, for upserts and deletes.
  - `TestValidatorAcceptsBit30`.
- **Evidence:** both pass.

### Task 2.4: Delegated predicate
- **Files:** new `internal/rbac/override_delegation.go`, with `delegatedOverrideDecision(actorMasked, actorRawBefore, actorRawAfter Permission, prior, next overrideBits, target overrideTarget) error` implementing R1-R7 (spec §7.2).
- **Owner:** backend-developer
- **Depends on:** 2.2
- **Tests:** added by Task 2.5.
- **Evidence:** build passes. The function is pure; hierarchy facts are passed in.

### Task 2.5: Predicate unit tests
- **Files:** new `internal/rbac/override_delegation_test.go`.
- **Owner:** test-writer
- **Depends on:** 2.4
- **Tests:** `TestDelegatedOverrideDecision_Table`, with one row per rule R1-R7 plus passing controls.
- **Evidence:** passes. Removing any rule fails at least one row.

### Task 2.6: Delegated upsert path
- **Goal:** wire the pool pre-check and the transaction order (spec §7.2) into `UpsertChannelOverride`. Add RS5 for bits 3 and 30, and the synced 409.
- **Files:** `internal/rbac/override_gates.go` (`authorizeOverrideUpsert`, `authorizeOverrideUpsertTx`) and `internal/rbac/handlers.go`.
- **Owner:** backend-developer
- **Depends on:** 2.1, 2.4
- **Tests:** added by Task 2.8.
- **Evidence:** build passes. The server-manager path is unchanged.

### Task 2.7: Delegated delete and list
- **Files:** `internal/rbac/handlers.go`: `DeleteChannelOverride`, `rejectTemporaryChannelOverrideDelete` (`:3317`, which now reads allow and deny), and `ListChannelOverrides` (`:2313`).
- **Owner:** backend-developer
- **Depends on:** 2.4
- **Tests:** added by Task 2.8.
- **Evidence:** build passes. The order is 403, then 409, then 404.

### Task 2.8: Delegated attack tests
- **Files:** new `internal/rbac/override_delegation_integration_test.go`.
- **Owner:** test-writer
- **Depends on:** 2.6, 2.7
- **Tests:**
  - `TestDelegated_GrantBeyondOwnChannelPerms_Refused`
  - `TestDelegated_GrantOrDenyBit3Or30_Refused`
  - `TestDelegated_EditRowCarryingBit3Or30_Refused`
  - `TestDelegated_TargetSelf_Refused`
  - `TestDelegated_RemoveDenyOnOwnRole_Refused`
  - `TestDelegated_RemoveEveryoneDenyThatFreesSelf_Refused`
  - `TestDelegated_EditEveryoneWithoutSelfGain_Allowed`
  - `TestDelegated_HigherUser_Refused`
  - `TestDelegated_HigherRole_Refused`
  - `TestDelegated_RefusalNeverCallsPrepareCapture_ByteIdentical`
  - `TestDelegated_PoolErrorFallsThrough`
  - `TestDelegated_OtherChannel_Refused`
  - `TestDelegated_SyncedChannel_409`
  - `TestDelegated_DeleteSameRules`
  - `TestDelegated_MFAEnrollmentRequiredAtChannelScope_Bit30`
  - `TestDelegated_UnenrolledRawSelfGainRefused` (D-P16)
  - `TestServerManagerOverridePathUnchanged`
  - `TestOverrideWriteStillRevokesKeys_DelegatedPath`
- **Evidence:** all pass with `-race`.

### Task 2.9: UpdateChannel and DeleteChannel at channel scope
- **Files:** `internal/channels/handlers.go`:
  - `admitUpdateChannel` (`:1296`)
  - `executeOrdinaryChannelUpdate` (the lock at `:1456` reads `type, group_id` before the check at `:1448-1454`)
  - `prepareSyncedChannelMoveTx` (`:1626`)
  - the new `authorizeChannelUpdateTx`
  - the `DeleteChannel` pool check (`:1771`) and `authorizeDeleteChannelTx` (`:1928-1943`), with the linked-text lock order
- **Owner:** backend-developer
- **Depends on:** none in PR 2
- **Tests:** added by Task 2.10.
- **Evidence:** build passes. Create, reorder and the category routes are unchanged.

### Task 2.10: Channel-scope bit-3 tests
- **Files:** `internal/channels/` (a new `channel_scope_manage_test.go`).
- **Owner:** test-writer
- **Depends on:** 2.9
- **Tests:**
  - `TestUpdateChannel_ChannelBit3RenamesOnlyThatChannel`
  - `TestUpdateChannel_TypeTextBulletin_VoiceText_GroupMove_RequireServerScope`
  - `TestUpdateChannel_ResentSameGroupIDIsChannelScoped`
  - `TestUpdateChannel_ChannelDenyBit3BlocksServerManager`
  - `TestUpdateChannel_OwnerAdminBypassUnchanged`
  - `TestUpdateChannel_MFAEnrollmentRequiredBit3ChannelScope`
  - `TestDeleteVoice_RequiresBit3OnLinkedText`
  - `TestDeleteChannel_ChannelBit3DeletesOnlyThatChannel`
- **Evidence:** all pass with `-race`.

### Task 2.11: Move, Disconnect and Revoke Temporary Access
- **Files:**
  - `internal/voice/mod_authority.go`: `voiceModPreamble.skipServerScopePerm`, `revalidateMoveActorTx` (`:211-223`), `revalidateVoiceMoveAuthorityTx` (`:233-254`), and the new `mayHoldMoveSomewhere`, with server-qualified role joins.
  - `internal/voice/handlers.go`: `ServerMove` (`:1584`) with `preflightMoveDestination` after `parseMoveRequest`, `ServerDisconnect` (`:1410`), `RevokeTempAccess` (`:1488`).
- **Owner:** backend-developer
- **Depends on:** none in PR 2
- **Tests:** added by Task 2.12.
- **Evidence:** build passes. The destination check still runs before `findVoiceChannelsTx`.

### Task 2.12: Voice-moderation tests
- **Files:** `internal/voice/` (a new `channel_scoped_move_test.go`).
- **Owner:** test-writer
- **Depends on:** 2.11
- **Tests:**
  - `TestMove_ChannelAllowWithoutServerMove`
  - `TestMove_ChannelDenyBlocks`
  - `TestMove_NoMoveAnywhereRefusedBeforeBeginTx`
  - `TestMove_SelfMoveUnchanged`
  - `TestDisconnect_ChannelScopedMove`
  - `TestDisconnect_InvisibleChannelReads409`
  - `TestDisconnect_NoMoveAnywhereRefusedBeforeBeginTx`
  - `TestRevokeTempAccess_ChannelScopedMove`
- **Evidence:** all pass with `-race`.

### Task 2.13: GET catalog and capability
- **Files:** `internal/rbac/handlers.go`: `ListChannelOverrides` and `ListCategoryOverrides` (`:3030`) add `overridable_permissions` (decimal string) and `capabilities.channel_scoped_management`.
  - Per type (D-M11): the channel GET returns its type's set (`"1296104456"` for text and bulletin, `"1568668168"` for voice).
  - The category GET returns the union `"1568669192"` plus `overridable_permissions_by_type` `{text, bulletin, voice}`.
  - Task 2.14's `TestListOverrides_CatalogAndCapabilityDecimal` asserts each value, for one channel of each type.
  - `GetMyChannelPermissions` (`GET /channels/{id}/permissions`) also adds `capabilities.channel_scoped_management`. Task 2.14 adds `TestGetMyChannelPermissions_AdvertisesCapabilityToBit3OnlyHolder`.
- **Owner:** backend-developer
- **Depends on:** 2.1
- **Tests:** added by Task 2.14.
- **Evidence:** build passes.

### Task 2.14: GET contract test
- **Files:** `internal/rbac/` list-overrides test file.
- **Owner:** test-writer
- **Depends on:** 2.13
- **Tests:** `TestListOverrides_CatalogAndCapabilityDecimal`, for the channel and category GETs.
- **Evidence:** passes. The fields are JSON strings and booleans.

### Task 2.15: PR 2 docs
- **Files:**
  - `.claude/rules/domains/backend.md`: bit 3 and bit 30 at channel scope, R1-R7, the 409, A6, voice moderation.
  - `docs/api/openapi.yaml`: GET fields, 403 text, the 409, `/channels/{id}` PATCH and DELETE, the three voice routes.
  - `docs/api/README.md:129-130`: auth notes.
  - `docs/adr/0023-temporary-sbac-and-move-hierarchy-exception.md`: an amendment that supersedes `:69` and revises `:71` (U11).
- **Owner:** docs-writer
- **Depends on:** 2.6, 2.9, 2.11, 2.13
- **Tests:** none
- **Evidence:** docs-reviewer pass. The `[internal]` check prints nothing.

### Task 2.16: PR 2 verification
- **Owner:** test-writer
- **Depends on:** 2.1-2.15
- **Work:** run the full suite with `-race`. Record coverage and SonarCloud results.
- **Evidence:** green suite, at least 80 % new-code coverage, and no new blocker, critical or hotspot.

---

## PR 3: validation companion

- **Branch:** `feature/validate-override-catalog`, from `main` after PR 2 merges.
- **Landing condition:** all of the following.
  - PR 1 and PR 2 have merged.
  - Tasks 3.1-3.6 are done.
  - Every PR 3 acceptance criterion in spec §11 passes.
  - The quality gate is met.
  - The PR body uses `Closes #452`.

### Task 3.1: Conditional VALIDATE and receipt drop
- **Files:** `services/control-plane/migrations/0002MM_validate_channel_override_no_admin.up.sql` and `.down.sql` (spec §7.3).
- **Owner:** database-migration
- **Depends on:** none in PR 3
- **Tests:** added by Task 3.2.
- **Evidence:** `up`, `down` and `up` succeed on a clean scratch database (validated) and on a seeded database (NOTICE, clean boot).

### Task 3.2: Validation migration tests
- **Files:** the migration test file next to Task 1.6's.
- **Owner:** test-writer
- **Depends on:** 3.1
- **Tests:**
  - `TestValidateMigration_ValidatesWhenClean`
  - `TestValidateMigration_NoticeAndCleanBootWhenViolators`
  - `TestValidateMigration_DownConvalidatedParity`
  - `TestReceiptTableDropped_DownRecreatesEmpty`
- **Evidence:** all pass.

### Task 3.3: Remove `categoryCopyFires`, keep the request branch of `overrideAllowFires`
- **Files:** `internal/rbac/override_gates.go`: remove `categoryCopyFires` and the statement it runs, and keep only the request branch of `overrideAllowFires` (spec §7.3 step 2, D-P13). The voice any-rank sub-permissions work makes that branch live again when it adds its in-catalog bits 33-35 to `dangerousGrantPermissions`. RS4 (`internal/rbac/role_gates.go`) is not touched.
- **Owner:** backend-developer
- **Depends on:** none in PR 3
- **Tests:** added by Task 3.4.
- **Evidence:** build passes. `grep -rn categoryCopyFires internal/` finds nothing.

### Task 3.4: Gate regression test
- **Files:** the `internal/rbac/` gate test files.
- **Owner:** test-writer
- **Depends on:** none in PR 3
- **Tests:**
  - `TestRS4StillCountsBits3And30OnOverrides`
  - The category upsert's gate statement trace is unchanged apart from the removed copy-arm read (spec §11 PR 3: "the conferral arms are removed with an unchanged gate statement trace").
- **Evidence:** passes.

### Task 3.5: PR 3 docs
- **Files:**
  - `.claude/rules/domains/migrations.md`: register entry with the NOT VALID end state.
  - `.claude/rules/domains/backend.md`: `categoryCopyFires` removed, the request branch of `overrideAllowFires` kept for in-catalog dangerous bits, RS4 kept (spec §10).
  - The self-hosted upgrade runbook: the manual VALIDATE step after `admin_override_cleanup_complete`.
- **Owner:** docs-writer
- **Depends on:** 3.1
- **Tests:** none
- **Evidence:** docs-reviewer pass. The `[internal]` check prints nothing.

### Task 3.6: PR 3 verification
- **Owner:** test-writer
- **Depends on:** 3.1-3.5
- **Work:** run the full suite with `-race`. Record coverage and SonarCloud results.
- **Evidence:** green suite, at least 80 % new-code coverage, and no new blocker, critical or hotspot.
