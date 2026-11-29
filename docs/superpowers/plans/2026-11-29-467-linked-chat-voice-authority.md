# Linked voice chat follows its voice channel — Implementation Plan (Issue #467)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

- **Goal:** a voice channel's linked chat has no authority of its own. Every resolver derives it from the voice channel through T, writes that would give the chat its own authority return 400, and every loss of voice access revokes the chat key.
- **Architecture:** a remap at the resolver entry points (option C). The chat's cache entry is keyed by its voice channel. The key-revocation fence adds linked chats centrally. Migration 000210 deletes the chat's rows with receipts. A cleanup step in the existing admin runner removes bit-62 chat rows and purges chat keys the upgrade took away.
- **Tech stack:** Go control plane (`services/control-plane`), PostgreSQL (golang-migrate), Redis. Tests run on real Postgres and Redis.
- **Spec:** `docs/superpowers/specs/2026-11-29-467-linked-chat-voice-authority-design.md`. Read it with this plan. § numbers refer to the spec.

## Global constraints

- **Lead decisions open at the plan gate.** This plan is written for **Q1 = strict** and **Q2 = count** (spec §3.2). If the lead picks intersect, apply the "Intersect delta" lines in Tasks 1 and 4. If the lead picks exclude, drop Tasks 10 and 11 and run Task 10-X and 11-X instead.
- **Literals:**
  - `VoiceOnlyChannelPermissions = 0x103F0200 = 272564736` (bits 9, 16-21, 28).
  - Bit 9 = `512`, bit 10 = `1024`, bit 12 = `4096`, bit 62 = `4611686018427387904`.
  - Derived cache key: `perm:{server}:{user}:{voice}:linked`.
  - `channelLinkMemoMax = 65536`.
  - Refusal: 400 `{"error":"A voice channel's chat uses its voice channel's permissions","linked_voice_chat":true}`.
  - New strip cause: `linked_chat_cleanup`.
- **Migration number:** `000210`. Confirm it is free against `origin/main`, PR #460 and open PRs before writing the file (#452 D-P18).
- **Base:** this branch stacks on PR #460 (`feature/channel-scoped-overrides-catalog`). Do not push to or edit PR #460. Rebase onto `main` once #460 merges.
- **Ownership:** test files change only in test-writer tasks. Production files change only in backend-developer or database-migration tasks. Docs change only in docs-writer tasks.
- **Protected paths:** edits under `internal/rbac/` need the lead's bypass marker before Task 1. The plan touches nothing under `internal/keyrotation/` or `internal/mfaenforce/`. The exact `internal/rbac/` file list is at the end of this plan.
- **Commits:** Conventional Commits with a bare `type:` (no scope). One commit per task at least.
- **Tests:** every database test file carries `//go:build integration`. Run from `services/control-plane` with `go test -race -tags integration -p 1`.
- **Placeholders:** never change a line that holds `[internal]`. Run the check in `.claude/rules/internal-placeholders.md` before each push.
- **Public repo:** no private-repo or hosted-service references in code, comments, docs or the PR body. Write reviewer names in backticks.
- **Quality gate:** 0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage on new code.
- **Issue linkage:** the PR body says `Closes #467` and `Refs #452`.

## Review focus

The inputs most likely to hurt a real user. Each line names the test that pins it.

1. A voice channel changed to text while it has a chat. The chat must follow the text parent's view bit in Go and in SQL. Pinned by `TestLinkedChat_ParentTypeChangeToText_FollowsParentViewBit` (Task 5).
2. A member whose chat permission is cached when a voice deny lands. The next check must refuse at once, not after the TTL. Pinned by `TestLinkedChat_VoiceDenyDropsCachedChatGrant` (Task 5).
3. A fenced write on a voice channel whose initial key distribution is incomplete. The rotator deletes the voice channel and its chat. The write must still succeed. Pinned by `TestRevokeDenied_SkipsChatDeletedWithItsVoice` (Task 9).
4. A member who received the chat key before the upgrade but cannot see the voice channel. They must lose it. Pinned by `TestLinkedChatCleanup_PurgesPreUpgradeChatKey` (Task 15).
5. A rollback after the cleanup step deleted a bit-62 chat row that also carried a deny. The down must restore the deny without bit 62. Pinned by `TestMigration000210_DownRestoresCleanupRowsWithoutBit62` (Task 13).

---

### Task 1: Mapping T, remap statement, memo and refusal helper
- **Goal:** the pure pieces every later task uses (spec §6.1-§6.3, §6.6).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/types.go`
  - Create: `services/control-plane/internal/rbac/linked_chat.go`
- **Owner:** backend-developer
- **Depends on:** the bypass marker.
- **Interfaces (produces):**
  - `const VoiceOnlyChannelPermissions = VoiceChannelOverridablePermissions &^ TextChannelOverridablePermissions`
  - `func LinkedChatPermissions(parent Permission, parentType string) Permission`
  - `type channelAuthority struct { authorityID string; linked bool; parentType string }`
  - `func resolveChannelAuthority(ctx context.Context, q rowQuerier, serverID string, channelIDs []string) (map[string]channelAuthority, error)`, keyed by canonical channel ID. Returns `ErrChannelNotInServer` for a missing channel, or for a linked channel whose parent is not in `serverID`.
  - `type channelLinkMemo` with `get(channelID, serverID string) (parentID string, ok bool)` and `put(channelID, serverID, parentID string)`. `parentID` is `""` for an unlinked channel. `const channelLinkMemoMax = 65536`.
  - `var errLinkedVoiceChat = errors.New("linked voice chat has no own permissions")` and `func respondLinkedVoiceChat(c *gin.Context)`.
- **Work:**
  - [ ] T body as spec §6.1: view bit 9 for a `"voice"` parent, else bit 10; result `parent &^ (VoiceOnlyChannelPermissions | PermViewTextChannels)`, plus bit 10 when `parent.Has(view)`.
  - [ ] Intersect delta (only if Q1 = intersect): add bit 10 when `parent.Has(view) && parent.Has(PermViewTextChannels)`.
  - [ ] `resolveChannelAuthority` runs the one statement in spec §6.2 with `pq.Array`.
  - [ ] The memo is a `sync.Mutex` plus map. `put` at capacity replaces the map with an empty one, then stores.
  - [ ] `respondLinkedVoiceChat` writes the exact body from Global constraints.
- **Evidence:** `go build ./...` and `go vet ./internal/rbac/...` pass.
- [ ] **Commit:** `feat: add the linked voice chat permission mapping`

### Task 2: Unit tests for Task 1
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_test.go`
  - Modify: `services/control-plane/internal/rbac/types_test.go`, `services/control-plane/internal/rbac/export_test.go` (a seam to read the memo's size and to set a small cap)
- **Owner:** test-writer
- **Depends on:** 1
- **Tests:**
  - [ ] `TestVoiceOnlyChannelPermissions_Literal`: equals `0x103F0200`, and `VoiceOnlyChannelPermissions | TextChannelOverridablePermissions == ChannelOverridablePermissions`.
  - [ ] `TestLinkedChatPermissions_Table`: the seven rows of spec §6.1, strict column. Add `OwnerPermissions` with a voice parent: the result has bit 10.
  - [ ] `TestChannelLinkMemo_ResetsAtCap`: with cap 2, a third `put` leaves one entry.
  - [ ] `TestChannelLinkMemo_OtherServerIgnored`: an entry stored for server A returns `ok == false` for server B.
  - [ ] `TestChannelLinkColumnsWrittenOnlyByInsert`: walk every non-test `.go` file under `services/control-plane` (find files relative to the package directory, not with `runtime.Caller`). No SQL string contains an `UPDATE channels` that assigns `server_id` or `linked_voice_channel_id`. A sibling case feeds the scanner a planted string with such an UPDATE and requires it to be reported, so the scan cannot pass by finding nothing.
  - [ ] `TestRespondLinkedVoiceChat_Body`: 400 and the exact JSON.
- **Evidence:** `go test -race ./internal/rbac/ -run 'LinkedChat|VoiceOnly|ChannelLink|RespondLinked'` passes. Changing T's view bit for a text parent to bit 9 turns `TestLinkedChatPermissions_Table` red.
- [ ] **Commit:** `test: pin the linked voice chat mapping and memo`

### Task 3: Resolver entry points and the derived cache key
- **Goal:** every Go entry point returns T of the parent (spec §6.3, §6.4).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/resolver.go`, `services/control-plane/internal/rbac/cache.go`, `services/control-plane/internal/rbac/enrollment_denial.go`
- **Owner:** backend-developer
- **Depends on:** 1
- **Interfaces (produces):**
  - `func (c *PermissionCache) GetLinkedChat(ctx context.Context, serverID, userID, parentID string) (Permission, bool, GenTags)`
  - `func (c *PermissionCache) SetLinkedChat(ctx context.Context, serverID, userID, parentID string, perm Permission, tags GenTags) error`
- **Work:**
  - [ ] `NewResolver` creates the memo.
  - [ ] `GetEffectivePermissions` and `ResolveEffectivePermissionsFresh`: for a channel ID, look in the memo. On a memo miss, run `resolveChannelAuthority` on `r.db` and `put` each found row. A linked channel uses `GetLinkedChat` / `SetLinkedChat`; any other channel keeps the current key. A lookup error is returned (fail closed). A channel the statement did not find is not remapped, and the compute refuses it.
  - [ ] `computeEffectivePermissions`: `resolveChannelAuthority` replaces `requireChannelsInServer`, still before the owner short-circuit. `applyChannelOverrides` reads `authorityID`. After `mask.Apply`, a linked channel returns `LinkedChatPermissions(masked, parentType)`.
  - [ ] `ResolveChannelPermissionsTx`: the same, on `tx`.
  - [ ] `ResolveEffectivePermissionsForChannelsFresh`: one `resolveChannelAuthority` call in the snapshot. Pass the deduplicated authority IDs to `applyBatchedChannelOverrides`. Fan out: each requested ID gets its authority's masked value, then T if linked. Result keys stay the requested canonical IDs.
  - [ ] Delete `requireChannelsInServer` and `channelsInServerQuery` once nothing calls them.
  - [ ] `cache.go`: share `Get`/`Set`'s body through an unexported key-taking helper. `InvalidateChannel` scans `perm:{s}:*:{ch}` and `perm:{s}:*:{ch}:linked`.
  - [ ] `enrollment_denial.go:127`: resolve the channel through `resolveChannelAuthority` on `q`, read overrides of `authorityID`, and apply T before testing the bit.
- **Evidence:** build passes. `go test -race -tags integration -p 1 ./internal/rbac/...` is green except the new gap assertions that Task 4 finishes.
- [ ] **Commit:** `fix: resolve a linked voice chat through its voice channel`

### Task 4: SQL viewers and lists
- **Goal:** the SQL engine gives the same answers as Task 3 (spec §6.5).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/channel_viewers.go`, `services/control-plane/internal/rbac/resolver.go` (`visibleChannelIDs`, `allVisibleChannelIDs`)
- **Owner:** backend-developer
- **Depends on:** 3 (same file)
- **Work:**
  - [ ] `filterVisibleUserIDsForChannel`: add the `target` CTE; override joins and the type read use `target.id`; the target row must be in server `$1`.
  - [ ] Both list queries: inner-join the authority row `p` on `COALESCE(c.linked_voice_channel_id, c.id)` within the same server; overrides join on `p.id`; the required mask uses `p.type`.
  - [ ] Intersect delta (only if Q1 = intersect): for a linked `c` with `p.type = 'voice'`, the required mask is bits 9 and 10 plus `alsoRequired`.
  - [ ] No new query parameters. `sbacChannelOverrideColumns` does not change.
- **Evidence:** build passes. `TestLinkedVoiceChat_FollowsVoiceVisibility` (`internal/channels`) passes unchanged.
- [ ] **Commit:** `fix: compute linked voice chat viewers from the voice channel`

### Task 5: Resolver agreement tests
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_integration_test.go`
  - Modify: `services/control-plane/internal/rbac/cache_test.go`, `services/control-plane/internal/rbac/cross_server_row_test.go`
  - Unchanged, must pass: `services/control-plane/internal/channels/linked_chat_visibility_gap_test.go`
- **Owner:** test-writer
- **Depends on:** 3, 4
- **Tests:**
  - [ ] `TestLinkedChat_EveryEntryPointFollowsVoice`: members owner, Administrator, voice-denied (user deny 9 on the voice channel), control, no-View-Text (a role without bit 10) and no-View-Voice. For the chat, assert each entry point of spec §6.4 against the expected strict answer: `HasPermission(bit 10)`, `GetEffectivePermissions`, `ResolveEffectivePermissionsFresh`, `ResolveEffectivePermissionsUncached`, `ResolveChannelPermissionsTx`, `ResolveEffectivePermissionsForChannelsFresh([voice, chat])`, `FilterVisibleUserIDsForChannelFresh` and `Tx`, `CanDistributeChannelKeyTx`, and the four list methods. Expected: no-View-Text sees the chat, no-View-Voice does not.
  - [ ] `TestLinkedChat_ReadHistoryFollowsVoice`: a deny of bit 12 on the voice channel removes the chat from both readable lists and from `HasPermission(bit 12)`.
  - [ ] `TestLinkedChat_ChatOwnRowsIgnored`: plant, by raw SQL, an allow of bit 10 on the chat for the voice-denied member and a deny of bit 10 for the control member. Every answer stays as in the first test.
  - [ ] `TestLinkedChat_VoiceDenyDropsCachedChatGrant`: warm `HasPermission(chat, bit 10)` to true, then PUT a deny of bit 9 on the voice channel through the API. The next `HasPermission` is false.
  - [ ] `TestLinkedChat_ParentTypeChangeToText_FollowsParentViewBit`: PATCH the voice channel to `text`, then PUT a user deny of bit 10 on it. The chat is hidden from that member in `HasPermission` and in `FilterVisibleUserIDsForChannelFresh`, and visible to the control member in both.
  - [ ] `TestLinkedChat_CrossServerChatNotRemapped`: `HasPermission(serverA, ownerOfA, chatOfB, bit 10)` is false, and `ResolveChannelPermissionsTx` returns `ErrChannelNotInServer`.
  - [ ] In `cross_server_row_test.go`: plant a chat in server A whose `linked_voice_channel_id` names a voice channel in server B. Every entry point refuses or hides it.
  - [ ] `TestInvalidateChannel_RemovesLinkedChatKey` (`cache_test.go`): `SetLinkedChat` then `InvalidateChannel(voice)` leaves no key.
- **Evidence:** all pass with `-race -tags integration -p 1`. Mutation proofs, each reverted after:
  - Drop the `:linked` pattern from `InvalidateChannel`: `TestLinkedChat_VoiceDenyDropsCachedChatGrant` goes red.
  - Make T ignore `parentType` (always bit 9): the type-change test goes red.
  - Make `applyChannelOverrides` read the requested ID again: `TestLinkedChat_ChatOwnRowsIgnored` goes red.
- [ ] **Commit:** `test: prove every resolver treats a linked chat as its voice channel`

### Task 6: Write refusals
- **Goal:** no request can give a chat its own authority (spec §6.6, D7-D9).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/handlers.go`, `services/control-plane/internal/channels/handlers.go`
- **Owner:** backend-developer
- **Depends on:** 1
- **Interfaces (produces):** `func lockChannelOverrideAuthority(ctx context.Context, tx *sql.Tx, channelID, serverID string) (channelType string, linkedChat bool, err error)`, using the statement in spec §6.7. Task 8 relies on it locking both rows.
- **Work:**
  - [ ] Override upsert: `loadChannelOverrideServer` also reads `linked_voice_channel_id IS NOT NULL`. Refuse right after the pool authorization, before `chargeRoleGate`, `PrepareCapture` and `BeginTx`. In the transaction, refuse with `errLinkedVoiceChat` after the authorization verdicts and before any write. `respondChannelOverrideWriteError` maps it.
  - [ ] Override delete (`DeleteChannelOverride`, `:2743`): the same two stages (U2 for exact placement).
  - [ ] Sync enable: `getChannelSyncInfo` reads the flag (pool stage); `revalidateChannelPermissionSyncTx` reads it under `FOR UPDATE` (locked stage).
  - [ ] `syncedChannelsForCategory` and `syncedChannelsForCategoryTx`: add `AND linked_voice_channel_id IS NULL`.
  - [ ] `replaceCategoryOverridesForChannelsTx`: the copy skips linked chats.
  - [ ] `internal/channels/handlers.go`: `admitUpdateChannel` (pool) and the locked channel read in the update path also read the flag. A request whose `type` differs from the locked type on a linked chat gets `respondLinkedVoiceChat`, after the route's authorization. Other fields still update.
- **Evidence:** build passes. A manual PUT on a chat ID returns the 400 body.
- [ ] **Commit:** `fix: refuse permission writes on a linked voice chat`

### Task 7: Refusal tests
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_refusal_integration_test.go`, `services/control-plane/internal/channels/linked_chat_update_integration_test.go`
  - Modify: `services/control-plane/internal/rbac/export_test.go` (a seam that skips the pool stage, so a test reaches the locked stage)
- **Owner:** test-writer
- **Depends on:** 6
- **Tests:**
  - [ ] `TestUpsertChannelOverride_LinkedChat_400`: exact body; the chat has no row afterwards; no presence capture was prepared.
  - [ ] `TestUpsertChannelOverride_LinkedChat_UnauthorizedGets403`: a member without Manage Channels gets the existing 403 body, not the 400.
  - [ ] `TestUpsertChannelOverride_LinkedChat_LockedStage400`: with the pool stage skipped, the same 400 comes from the transaction.
  - [ ] `TestDeleteChannelOverride_LinkedChat_400` and its locked-stage twin.
  - [ ] `TestEnableChannelSync_LinkedChat_400` and its locked-stage twin.
  - [ ] `TestUpdateChannel_LinkedChatTypeChange_400` and the control `TestUpdateChannel_LinkedChatRename_200`.
  - [ ] `TestCategoryUpsert_SkipsLinkedChat`: force the chat's `sync_permissions` to TRUE by raw SQL, PUT a category override. The chat has no rows afterwards. The voice channel, if synced, gets its copy (control).
- **Evidence:** all pass. Deleting each locked-stage check turns its locked-stage test red. The pool and locked stages of one rule share one body on purpose: they are the same rule decided twice (#452 Stage B precedent). Record this in the test file's header.
- [ ] **Commit:** `test: cover every linked voice chat refusal`

### Task 8: Key-revocation fence
- **Goal:** every write that changes a voice audience also fences its chat (spec §6.7, §6.11, D6, D13).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/linked_chat.go`, `services/control-plane/internal/rbac/authority_tx.go`, `services/control-plane/internal/rbac/handlers.go`, `services/control-plane/internal/channels/groups.go`, `services/control-plane/internal/channels/handlers.go`
- **Owner:** backend-developer
- **Depends on:** 6
- **Interfaces (produces):**
  - `func LockLinkedChatsTx(ctx context.Context, tx *sql.Tx, serverID string, channelIDs []string) ([]string, error)`
  - `func LinkedChatIDs(ctx context.Context, q interface{ QueryContext(context.Context, string, ...any) (*sql.Rows, error) }, serverID string, channelIDs []string) ([]string, error)` (pool, post-commit)
- **Work:**
  - [ ] `LockLinkedChatsTx` with the statement in spec §6.7. It returns the sorted, deduplicated union.
  - [ ] `fencePostStateLossTx`: call it first and use the union for `CaptureChannelKeyCandidatesTx` and `revokeDeniedChannelKeyCandidatesTx`.
  - [ ] `revokeDeniedChannelKeyCandidatesTx`: skip any channel already in an earlier rotation's `DeletedChannelIDs` in the same call (D13).
  - [ ] `invalidateSyncedChannelCaches`: after its loop, call `LinkedChatIDs` on `h.db` and `revalidateChannelSubscribers` for each chat. Log a lookup error with a fixed message; it must not fail the completion.
  - [ ] `internal/channels/groups.go:643` and `:1143`, and `internal/channels/handlers.go:1709`: call `rbac.LockLinkedChatsTx` before `CaptureChannelKeyCandidatesTx`, and pass the same union to `RevokeDeniedChannelKeyCandidatesTx` (`groups.go:650`, `:1150`; `handlers.go:1664`).
- **Evidence:** build passes. `go test -race -tags integration -p 1 ./internal/rbac/... ./internal/channels/...` is green.
- [ ] **Commit:** `fix: revoke a linked chat's key when its voice channel access is lost`

### Task 9: Fence tests
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_fence_integration_test.go`, `services/control-plane/internal/channels/linked_chat_fence_integration_test.go`
- **Owner:** test-writer
- **Depends on:** 8
- **Tests:** each fixture gives the losing member and a control member a chat `channel_keys` row. Each test asserts the losing member's chat key and pending request are gone, a `key_revocations` row exists for the chat, and the control member's chat key remains.
  - [ ] `TestVoiceOverrideDeny9_RevokesChatKey`
  - [ ] `TestVoiceOverrideDelete_RevokesChatKey` (delete the allow of bit 9 that was the member's only view)
  - [ ] `TestCategoryUpsertCascade_RevokesSyncedVoiceChatKey`
  - [ ] `TestCategoryDeleteCascade_RevokesSyncedVoiceChatKey`
  - [ ] `TestEnableSync_RevokesChatKey`
  - [ ] `TestRoleUnassign_RevokesChatKey`
  - [ ] `TestRevokeDenied_SkipsChatDeletedWithItsVoice`: an incomplete-distribution voice channel whose creator can no longer distribute; a fenced write over `[voice, chat]` returns no error, and the rotation lists both in `DeletedChannelIDs`.
  - [ ] `TestOverrideWrite_RevalidatesChatSubscribers`: through the hub seam, `revalidateChannelSubscribers` is called for the chat.
  - [ ] In `internal/channels`: `TestVoiceToTextTypeChange_RevokesChatKeyWhenParentHidden`, `TestSyncedMove_RevokesChatKey`, `TestReorder_RevokesChatKey`, `TestGroupDelete_RevokesChatKey`.
- **Evidence:** all pass. Removing the `LockLinkedChatsTx` call from `fencePostStateLossTx` turns `TestVoiceOverrideDeny9_RevokesChatKey` red. Removing the D13 skip turns the skip test red. Removing one `internal/channels` call turns its test red.
- [ ] **Commit:** `test: prove each voice authority writer fences its linked chat`

### Task 10: Temporary move grants (Q2 = count)
- **Goal:** removing a move grant revokes the chat key too (spec §6.8).
- **Gate:** the orchestrator posts a heads-up on PR #459 naming `deleteTemporaryGrantAlreadyLocked`, `deleteTemporaryGrantFenceAlreadyLocked`, `completeTemporaryGrantRevocation`, `completeAmbiguousTemporaryGrantRevocation` and the `internal/voice/nats.go` call sites, and records it in the PR body. Do not start before that is done.
- **Files:**
  - Modify: `services/control-plane/internal/rbac/linked_chat.go`, `services/control-plane/internal/rbac/handlers.go`, `services/control-plane/internal/voice/temp_grants.go`, `services/control-plane/internal/voice/nats.go`
- **Owner:** backend-developer
- **Depends on:** 8
- **Interfaces (produces):** `func (r *Resolver) RevokeLinkedChatKeyIfDeniedTx(ctx context.Context, tx *sql.Tx, voiceChannelID, reason, actorID, userID string) (*keyrotation.Rotation, error)`
- **Work:**
  - [ ] The helper as spec §6.8: lock the chat `FOR UPDATE` and read its server; no chat → nil; still visible → nil; else `keyrotation.RecordKeyRevocationAndPurgeUserTx` on the chat.
  - [ ] `deleteTemporaryGrantAlreadyLocked` and `deleteTemporaryGrantFenceAlreadyLocked` return `([]keyrotation.Rotation, bool, error)`, voice first, then the chat's if any.
  - [ ] `completeTemporaryGrantRevocation` takes the slice. It broadcasts each rotation, revalidates the chat's subscribers, and sends `channel_access_revoked` for the chat when a chat rotation exists.
  - [ ] `completeAmbiguousTemporaryGrantRevocation` revalidates the chat's subscribers through `rbac.LinkedChatIDs`.
  - [ ] Update the call sites in `temp_grants.go` and `nats.go` (`:285, 297, 4395, 4411, 4423, 6887, 8729`). No other behaviour changes.
  - [ ] `recordSupersededTemporaryGrantTx`: when `targetLostView`, call the helper with reason `temp_access_revoked`. Keep the chat rotation in `channelOverrideWriteState` and broadcast it in the same completion as the voice rotation.
- **Evidence:** build passes. `go test -race -tags integration -p 1 ./internal/voice/... ./internal/rbac/...` is green.
- [ ] **Commit:** `fix: revoke a linked chat key when a temporary voice grant ends`

### Task 11: Temporary move grant tests (Q2 = count)
- **Files:**
  - Create: `services/control-plane/internal/voice/temp_grants_linked_chat_test.go`
  - Modify: `services/control-plane/internal/rbac/linked_chat_fence_integration_test.go`
- **Owner:** test-writer
- **Depends on:** 10
- **Tests:**
  - [ ] `TestTempGrant_MovedMemberCanReadChat`: a member hidden from the voice channel is moved in; `HasPermission(chat, bit 10)` is true.
  - [ ] `TestTempGrantRevoke_RevokesChatKey`
  - [ ] `TestTempGrantRevoke_KeepsChatKeyWhenStillVisible`: the member also sees the voice channel through a role; their chat key stays.
  - [ ] `TestTempGrantFencedRevoke_RevokesChatKey` (the ambiguous-grant recovery path)
  - [ ] `TestTerminalCleanup_RevokesChatKey` (the `nats.go` terminal path)
  - [ ] `TestPermanentOverrideSupersedingMoveGrant_RevokesChatKey` (rbac file)
- **Evidence:** all pass. Removing the helper call from `deleteTemporaryGrantAlreadyLocked` turns `TestTempGrantRevoke_RevokesChatKey` red, and the "still visible" control stays green.
- [ ] **Commit:** `test: cover linked chat keys across temporary voice grants`

### Task 10-X and 11-X: Exclude variant (only if Q2 = exclude)
- **Owner:** backend-developer (10-X), test-writer (11-X). **Depends on:** 4.
- **Files:** `services/control-plane/internal/rbac/resolver.go`, `services/control-plane/internal/rbac/channel_viewers.go`; tests in `services/control-plane/internal/rbac/linked_chat_integration_test.go`.
- **Work:** for a linked chat only, the override reads skip `target_type = 'user' AND is_temporary AND temporary_reason = 'move_granted'`: `batchChannelOverrideQuery` (a second const), `applyChannelOverrides`, `filterVisibleUserIDsForChannel`, and both list queries (a second set of FILTERed aggregate columns, used only for linked rows).
- **Tests:** `TestTempGrant_MovedMemberCannotReadChat` across every entry point of Task 5's first test; a control where the voice channel itself is visible to the moved member.
- **Commits:** `fix: ignore temporary voice grants for a linked chat`, `test: prove a moved member cannot read the linked chat`.

### Task 12: Migration 000210
- **Goal:** remove the chat's own rows and sync flags, reversibly (spec §6.9).
- **Files:** Create `services/control-plane/migrations/000210_linked_chat_voice_authority.up.sql` and `.down.sql`.
- **Owner:** database-migration
- **Depends on:** none (parallel with Task 1)
- **Work:**
  - [ ] Up, in this order: `SET LOCAL lock_timeout = '3s'`; create `linked_chat_override_receipts (LIKE channel_permission_overrides INCLUDING DEFAULTS)` and `linked_chat_sync_receipts (channel_id UUID PRIMARY KEY)`; record and clear TRUE `sync_permissions` on linked chats; record and delete every linked-chat override row with `((allow | deny) & 4611686018427387904) = 0`; `RAISE NOTICE` both counts.
  - [ ] No `LOCK TABLE`. Channels before overrides.
  - [ ] Down: `SET LOCAL lock_timeout = '3s'`; restore sync TRUE from receipts; re-insert receipt rows whose channel exists, skipping `target_type = 'user'` rows whose user no longer exists, `ON CONFLICT DO NOTHING`; drop both tables.
  - [ ] Header comment: what the down cannot restore (bit 62 on rows the Go step deleted), and that receipts hold IDs and bitfields only.
- **Evidence:** `migrate up`, `down`, `up` on a scratch database succeed. Migration lint is clean.
- [ ] **Commit:** `feat: remove linked chat permission rows with receipts`

### Task 13: Migration tests
- **Files:** Create `services/control-plane/internal/database/migration_000210_test.go`, following `migration_000209_test.go`.
- **Owner:** test-writer
- **Depends on:** 12
- **Tests:**
  - [ ] `TestMigration000210_DeletesChatRowsKeepsBit62Rows`
  - [ ] `TestMigration000210_ClearsChatSyncOnly` (a synced text channel and a synced voice channel keep TRUE)
  - [ ] `TestMigration000210_LeavesVoiceAndTextRows`
  - [ ] `TestMigration000210_DownRestoresRowsAndSync`: exact column-for-column equality with the pre-up rows.
  - [ ] `TestMigration000210_DownRestoresCleanupRowsWithoutBit62`: insert a receipt row as the Go step writes it (bit 62 cleared, deny bit 10 kept); after down, the chat has that row with deny bit 10.
  - [ ] `TestMigration000210_DownSkipsDeletedChannelAndErasedUser`
- **Evidence:** all pass with `-race -tags integration -p 1`.
- [ ] **Commit:** `test: cover migration 000210 up and down`

### Task 14: Linked-chat cleanup step
- **Goal:** delete bit-62 chat rows and purge chat keys the upgrade took away (spec §6.10).
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_cleanup.go`
  - Modify: `services/control-plane/internal/rbac/admin_override_cleanup.go`
- **Owner:** backend-developer
- **Depends on:** 8, 12
- **Interfaces (produces):**
  - `const StripCauseLinkedChatCleanup AdministratorStripCause = "linked_chat_cleanup"`
  - `func (h *Handler) cleanLinkedChats(ctx context.Context) (found, cleaned, failed int, err error)`
  - `func (h *Handler) cleanLinkedChat(ctx context.Context, serverID, chatID string) error`
- **Work:**
  - [ ] Discovery, pre-check, per-chat transaction and completion exactly as spec §6.10.
  - [ ] `runAdministratorOverrideCleanupPass` runs `cleanLinkedChats` after the bit-62 step. The pass is empty only when both found nothing.
  - [ ] `discoverAdministratorOverrideChannelsQuery` adds `AND c.linked_voice_channel_id IS NULL`.
  - [ ] Reuse `classifyAdministratorOverrideCleanupErr` and the existing `failure_class` literals, with a `step` field of `linked_chat`. Reuse `auditAdministratorStrips` for the audit rows.
- **Evidence:** build passes. The runner's existing tests stay green.
- [ ] **Commit:** `fix: purge linked chat keys and rows the voice authority change removed`

### Task 15: Cleanup tests
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_cleanup_test.go`
  - Modify: `services/control-plane/internal/rbac/admin_override_cleanup_test.go`
- **Owner:** test-writer
- **Depends on:** 14
- **Tests:**
  - [ ] `TestLinkedChatCleanup_PurgesPreUpgradeChatKey`: the voice-denied member's chat key is gone; the `key_revocations` row has `revoked_by IS NULL` and reason `permission_revocation`; the control member's key stays.
  - [ ] `TestLinkedChatCleanup_DeletesBit62ChatRowsWithAudit`: the row is gone, its receipt has bit 62 cleared in both columns, and the audit row has cause `linked_chat_cleanup`, a NULL actor and `override_deleted: true`.
  - [ ] `TestLinkedChatCleanup_NoWorkNoRotation`: a chat whose key holders all see the voice channel gets no `key_revocations` row.
  - [ ] `TestAdministratorCleanupDiscovery_SkipsLinkedChats`
  - [ ] `TestCleanupPass_EmptyOnlyWhenBothStepsFindNothing`
  - [ ] `TestLinkedChatCleanup_StopsOnShutdown`: the #452 D-P23 shape, for this step.
- **Evidence:** all pass. Making the pre-check always false turns the first test red.
- [ ] **Commit:** `test: cover the linked chat cleanup step`

### Task 16: Docs
- **Files:** `.claude/rules/domains/backend.md`, `.claude/rules/domains/migrations.md`, `services/control-plane/migrations/README.md`, `docs/api/openapi.yaml`, `docs/runbooks/selfhost-backup-restore.md`
- **Owner:** docs-writer
- **Depends on:** 6, 8, 10 (or 10-X), 12, 14
- **Work:** the changes in spec §9. Plain, short sentences. In `README.md` and `openapi.yaml`, check each edited line for `[internal]` first.
- **Evidence:** the placeholder check prints nothing. Every function and path the docs name exists.
- [ ] **Commit:** `docs: record linked voice chat authority`

### Task 17: Verification
- **Owner:** test-writer
- **Depends on:** all
- **Work:**
  - [ ] `go test -race -tags integration -p 1 ./...` from `services/control-plane` is green.
  - [ ] `golangci-lint run` is clean.
  - [ ] Re-run every mutation proof named in Tasks 2, 5, 7, 9, 11 and 15, and record each red/green result in the PR body.
  - [ ] The placeholder check prints nothing.
  - [ ] Coverage on new code is at least 80 %.
- **Evidence:** the PR body lists the commands, the mutation results and the coverage figure.

## Parallel lanes

- **Lane A:** 1 → 2; 1 → 3 → 4 → 5.
- **Lane B:** 12 → 13, from the start.
- **Lane C:** 1 → 6 → 7; 6 → 8 → 9; 8 → 10 → 11 (after the gate); 8 + 12 → 14 → 15.
- **Then:** 16, then 17.

Tasks 3 and 6 can run together: they share no file. Tasks 6, 8, 10 and 14 all edit `internal/rbac/handlers.go` or `admin_override_cleanup.go`, so they run in that order.

## Files under protected paths (bypass marker)

`services/control-plane/internal/rbac/`:
- `services/control-plane/internal/rbac/types.go`
- `services/control-plane/internal/rbac/linked_chat.go` (new)
- `services/control-plane/internal/rbac/linked_chat_cleanup.go` (new)
- `services/control-plane/internal/rbac/resolver.go`
- `services/control-plane/internal/rbac/channel_viewers.go`
- `services/control-plane/internal/rbac/cache.go`
- `services/control-plane/internal/rbac/enrollment_denial.go`
- `services/control-plane/internal/rbac/authority_tx.go`
- `services/control-plane/internal/rbac/handlers.go`
- `services/control-plane/internal/rbac/admin_override_cleanup.go`
- `services/control-plane/internal/rbac/export_test.go`
- `services/control-plane/internal/rbac/types_test.go`
- `services/control-plane/internal/rbac/cache_test.go`
- `services/control-plane/internal/rbac/cross_server_row_test.go`
- `services/control-plane/internal/rbac/admin_override_cleanup_test.go`
- `services/control-plane/internal/rbac/linked_chat_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_integration_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_refusal_integration_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_fence_integration_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_cleanup_test.go` (new)

`services/control-plane/internal/keyrotation/`: none.
`services/control-plane/internal/mfaenforce/`: none.
