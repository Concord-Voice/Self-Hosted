# Linked voice chat follows its voice channel — Implementation Plan (Issue #467)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

- **Goal:** a voice channel's linked chat has no authority of its own. Every resolver derives it from the voice channel through T, writes that would give the chat its own authority return 400, every loss of voice access revokes the chat key, and account deletion cannot deadlock with the chat fence.
- **Architecture:** a remap at the resolver entry points (option C). A chat reads its voice channel's cache entry and applies T. The key-revocation fence adds linked chats centrally. Every multi-row channel lock uses one order. Migration 000210 deletes the chat's rows with receipts. A cleanup step in the existing admin runner removes bit-62 chat rows and purges chat keys the upgrade took away.
- **Tech stack:** Go control plane (`services/control-plane`), PostgreSQL (golang-migrate), Redis. Tests run on real Postgres and Redis.
- **Spec:** `docs/superpowers/specs/2026-11-29-467-linked-chat-voice-authority-design.md`. Read it with this plan. § numbers refer to the spec.

## Global constraints

- **Lead decisions (spec §3.1), all made at the plan gate:** L7 strict, L8 count, L9 PR #460 refuses every channel type change, L10 fix the account-deletion lock order in this PR. Nothing is open.
- **Literals:**
  - `VoiceOnlyChannelPermissions = 0x103F0200 = 272564736` (bits 9, 16-21, 28).
  - Bit 9 = `512`, bit 10 = `1024`, bit 12 = `4096`, bit 62 = `4611686018427387904`.
  - Cache key: a chat uses its voice channel's key, `perm:{server}:{user}:{voice}`. There is no new key.
  - `channelLinkMemoMax = 65536`.
  - Refusal: 400 `{"error":"A voice channel's chat uses its voice channel's permissions","linked_voice_chat":true}`.
  - New strip cause: `linked_chat_cleanup`.
  - Channel lock order: `ORDER BY (linked_voice_channel_id IS NOT NULL), id`.
- **Migration number:** `000210`. Confirm it is free against `origin/main`, PR #460 and open PRs before writing the file (#452 D-P18).
- **Base:** this branch stacks on PR #460 (`feature/channel-scoped-overrides-catalog`). Do not push to or edit PR #460. Rebase onto `main` once #460 merges. This PR depends on #460's type-change refusal. Task 7's stack test pins it, and blocks merge if the refusal is missing.
- **Ownership:** test files change only in test-writer tasks. Production files change only in backend-developer or database-migration tasks. Docs change only in docs-writer tasks.
- **Protected paths:** the lead's bypass marker exists and lists 20 `internal/rbac/` paths. This plan now needs 18 of them: `cache.go` and `cache_test.go` dropped out with D3. It adds no protected path. It touches nothing under `internal/keyrotation/` or `internal/mfaenforce/`. If a task finds it must edit an `internal/rbac/` file that is not in the list at the end, it stops and asks the lead.
- **Commits:** Conventional Commits with a bare `type:` (no scope). One commit per task at least.
- **Tests:** every database test file carries `//go:build integration`. Run from `services/control-plane` with `go test -race -tags integration -p 1`.
- **Placeholders:** never change a line that holds `[internal]`. Run the check in `.claude/rules/internal-placeholders.md` before each push.
- **Public repo:** no private-repo or hosted-service references in code, comments, docs or the PR body. Write reviewer names in backticks.
- **Quality gate:** 0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage on new code.
- **Issue linkage:** the PR body says `Closes #467` and `Refs #452`.

## Review focus

The inputs most likely to hurt a real user. Each line names the test that pins it.

1. A member deletes their account while a moderator denies View Voice on the member's incomplete voice channel, and the chat's id sorts before the voice channel's. Both must finish, with no 40P01. Pinned by `TestDeleteAccount_IncompleteVoiceChat_NoDeadlockWithChatFence` (Task 17).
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
- **Depends on:** the bypass marker (exists).
- **Interfaces (produces):**
  - `const VoiceOnlyChannelPermissions = VoiceChannelOverridablePermissions &^ TextChannelOverridablePermissions`
  - `func LinkedChatPermissions(parent Permission) Permission`
  - `type channelAuthority struct { authorityID string; linked bool }`
  - `func resolveChannelAuthority(ctx context.Context, q rowQuerier, serverID string, channelIDs []string) (map[string]channelAuthority, error)`, keyed by canonical channel ID. Returns `ErrChannelNotInServer` for a missing channel, or for a linked channel whose parent is not a voice channel in `serverID` (D15).
  - `type channelLinkMemo` with `get(channelID, serverID string) (parentID string, ok bool)` and `put(channelID, serverID, parentID string)`. `parentID` is `""` for an unlinked channel. `const channelLinkMemoMax = 65536`.
  - `var errLinkedVoiceChat = errors.New("linked voice chat has no own permissions")` and `func respondLinkedVoiceChat(c *gin.Context)`.
- **Work:**
  - [ ] T body as spec §6.1: `parent &^ (VoiceOnlyChannelPermissions | PermViewTextChannels)`, plus `PermViewTextChannels` when `parent.Has(PermViewVoiceChannels)`.
  - [ ] `resolveChannelAuthority` runs the one statement in spec §6.2 with `pq.Array`, including `p.type = 'voice'` on the parent join.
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
  - [ ] `TestLinkedChatPermissions_Table`: the five rows of spec §6.1. Add `OwnerPermissions`: the result has bit 10 and no bit of `VoiceOnlyChannelPermissions`.
  - [ ] `TestChannelLinkMemo_ResetsAtCap`: with cap 2, a third `put` leaves one entry.
  - [ ] `TestChannelLinkMemo_OtherServerIgnored`: an entry stored for server A returns `ok == false` for server B.
  - [ ] `TestChannelLinkColumnsWrittenOnlyByInsert`: walk every non-test `.go` file under `services/control-plane` (find files relative to the package directory, not with `runtime.Caller`). No SQL string contains an `UPDATE channels` that assigns `server_id` or `linked_voice_channel_id`. A sibling case feeds the scanner a planted string with such an UPDATE and requires it to be reported, so the scan cannot pass by finding nothing.
  - [ ] `TestRespondLinkedVoiceChat_Body`: 400 and the exact JSON.
- **Evidence:** `go test -race ./internal/rbac/ -run 'LinkedChat|VoiceOnly|ChannelLink|RespondLinked'` passes. Making T test bit 10 instead of bit 9 turns `TestLinkedChatPermissions_Table` red.
- [ ] **Commit:** `test: pin the linked voice chat mapping and memo`

### Task 3: Resolver entry points and the shared cache entry
- **Goal:** every Go entry point returns T of the parent (spec §6.3, §6.4).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/resolver.go`, `services/control-plane/internal/rbac/enrollment_denial.go`
- **Owner:** backend-developer
- **Depends on:** 1
- **Interfaces (produces):** none new. `cache.go` does not change.
- **Work:**
  - [ ] `NewResolver` creates the memo.
  - [ ] `GetEffectivePermissions` and `ResolveEffectivePermissionsFresh`: for a channel ID, look in the memo. On a memo miss, run `resolveChannelAuthority` on `r.db` and `put` each accepted row. A linked channel calls the cache's `Get` and `Set` with the parent ID, stores the parent's masked value, and returns `LinkedChatPermissions` of it. Any other channel keeps the current path. A lookup error is returned (fail closed). A channel the statement did not accept is not remapped, and the compute refuses it.
  - [ ] `computeEffectivePermissions`: `resolveChannelAuthority` replaces `requireChannelsInServer`, still before the owner short-circuit. `applyChannelOverrides` reads `authorityID`. It returns the authority's masked value and applies no T.
  - [ ] `ResolveChannelPermissionsTx`: the remap on `tx`; T at the exit for a linked channel.
  - [ ] `ResolveEffectivePermissionsForChannelsFresh`: one `resolveChannelAuthority` call in the snapshot. Pass the deduplicated authority IDs to `applyBatchedChannelOverrides`. Fan out: each requested ID gets its authority's masked value, then T if linked. Result keys stay the requested canonical IDs.
  - [ ] Delete `requireChannelsInServer` and `channelsInServerQuery` once nothing calls them.
  - [ ] `enrollment_denial.go:127`: resolve the channel through `resolveChannelAuthority` on `q`, read overrides of `authorityID`, and apply T before testing the bit.
- **Evidence:** build passes. `go test -race -tags integration -p 1 ./internal/rbac/...` is green except the new gap assertions that Task 4 finishes.
- [ ] **Commit:** `fix: resolve a linked voice chat through its voice channel`

### Task 4: SQL viewers and lists
- **Goal:** the SQL engine gives the same answers as Task 3 (spec §6.5).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/channel_viewers.go`, `services/control-plane/internal/rbac/resolver.go` (`visibleChannelIDs`, `allVisibleChannelIDs`, `getAllChannelIDs`)
- **Owner:** backend-developer
- **Depends on:** 3 (same file)
- **Work:**
  - [ ] `filterVisibleUserIDsForChannel`: add the `target` CTE from spec §6.5; override joins and the type read use `target.id`. An invalid link yields no viewers.
  - [ ] Both list queries: inner-join the authority row `p` on `COALESCE(c.linked_voice_channel_id, c.id)` within the same server and with `(c.linked_voice_channel_id IS NULL OR p.type = 'voice')`; overrides join on `p.id`; the required mask uses `p.type`.
  - [ ] `getAllChannelIDs` and the owner arm of `allVisibleChannelIDs` (`resolver.go:1008`) skip a chat whose link is invalid, with the same predicate.
  - [ ] No new query parameters. `sbacChannelOverrideColumns` does not change.
- **Evidence:** build passes. `TestLinkedVoiceChat_FollowsVoiceVisibility` (`internal/channels`) passes unchanged.
- [ ] **Commit:** `fix: compute linked voice chat viewers from the voice channel`

### Task 5: Resolver agreement tests
- **Files:**
  - Create: `services/control-plane/internal/rbac/linked_chat_integration_test.go`
  - Modify: `services/control-plane/internal/rbac/cross_server_row_test.go`
  - Unchanged, must pass: `services/control-plane/internal/channels/linked_chat_visibility_gap_test.go`
- **Owner:** test-writer
- **Depends on:** 3, 4
- **Tests:**
  - [ ] `TestLinkedChat_EveryEntryPointFollowsVoice`: members owner, Administrator, voice-denied (user deny 9 on the voice channel), control, no-View-Text (a role without bit 10) and no-View-Voice. For the chat, assert each entry point of spec §6.4 against the strict answer (L7): `HasPermission(bit 10)`, `GetEffectivePermissions`, `ResolveEffectivePermissionsFresh`, `ResolveEffectivePermissionsUncached`, `ResolveChannelPermissionsTx`, `ResolveEffectivePermissionsForChannelsFresh([voice, chat])`, `FilterVisibleUserIDsForChannelFresh` and `Tx`, `CanDistributeChannelKeyTx`, and the four list methods. Expected: no-View-Text sees the chat, no-View-Voice does not.
  - [ ] `TestLinkedChat_ReadHistoryFollowsVoice`: a deny of bit 12 on the voice channel removes the chat from both readable lists and from `HasPermission(bit 12)`.
  - [ ] `TestLinkedChat_ChatOwnRowsIgnored`: plant, by raw SQL, an allow of bit 10 on the chat for the voice-denied member and a deny of bit 10 for the control member. Every answer stays as in the first test.
  - [ ] `TestLinkedChat_VoiceDenyDropsCachedChatGrant`: warm `HasPermission(chat, bit 10)` to true, then PUT a deny of bit 9 on the voice channel through the API. The next `HasPermission` is false.
  - [ ] `TestLinkedChat_SharesVoiceCacheEntry`: on a cold cache, `HasPermission(chat, bit 10)` leaves `perm:{s}:{u}:{voice}` in Redis and no key that contains the chat's ID. Seeding the voice key through `PermissionCache.Set` with bits 9 and 12 makes `GetEffectivePermissions(chat)` return bits 10 and 12.
  - [ ] `TestLinkedChat_NonVoiceParentRefused`: plant, by raw SQL, a chat whose `linked_voice_channel_id` names a text channel in the same server. For the owner and a control member: `HasPermission(bit 10)` is false, `ResolveChannelPermissionsTx` returns `ErrChannelNotInServer`, and `FilterVisibleUserIDsForChannelFresh` and the four list methods omit it.
  - [ ] `TestLinkedChat_CrossServerChatNotRemapped`: `HasPermission(serverA, ownerOfA, chatOfB, bit 10)` is false, and `ResolveChannelPermissionsTx` returns `ErrChannelNotInServer`.
  - [ ] In `cross_server_row_test.go`: plant a chat in server A whose `linked_voice_channel_id` names a voice channel in server B. Every entry point refuses or hides it, for the owner too.
- **Evidence:** all pass with `-race -tags integration -p 1`. Mutation proofs, each reverted after:
  - Give the chat its own cache key: `TestLinkedChat_VoiceDenyDropsCachedChatGrant` and `TestLinkedChat_SharesVoiceCacheEntry` go red.
  - Drop `p.type = 'voice'` from the remap statement: the Go arms of `TestLinkedChat_NonVoiceParentRefused` go red.
  - Drop the fast-path predicate from `getAllChannelIDs`: the owner arm of `TestLinkedChat_NonVoiceParentRefused` goes red.
  - Make `applyChannelOverrides` read the requested ID again: `TestLinkedChat_ChatOwnRowsIgnored` goes red.
- [ ] **Commit:** `test: prove every resolver treats a linked chat as its voice channel`

### Task 6: Write refusals
- **Goal:** no request can give a chat its own authority (spec §6.6, D7, D8).
- **Files:**
  - Modify: `services/control-plane/internal/rbac/handlers.go`
- **Owner:** backend-developer
- **Depends on:** 1
- **Interfaces (produces):** `func lockChannelOverrideAuthority(ctx context.Context, tx *sql.Tx, channelID, serverID string) (channelType string, linkedChat bool, err error)`, using the statement in spec §6.7, voice row first (D16). Task 8 relies on it locking both rows.
- **Work:**
  - [ ] Override upsert: `loadChannelOverrideServer` also reads `linked_voice_channel_id IS NOT NULL`. Refuse right after the pool authorization, before `chargeRoleGate`, `PrepareCapture` and `BeginTx`. In the transaction, refuse with `errLinkedVoiceChat` after the authorization verdicts and before any write. `respondChannelOverrideWriteError` maps it.
  - [ ] Override delete (`DeleteChannelOverride`, `:2743`): the same two stages (U2 for exact placement).
  - [ ] Sync enable: `getChannelSyncInfo` reads the flag (pool stage); `revalidateChannelPermissionSyncTx` reads it under `FOR UPDATE` (locked stage).
  - [ ] `syncedChannelsForCategory` and `syncedChannelsForCategoryTx`: add `AND linked_voice_channel_id IS NULL`.
  - [ ] `replaceCategoryOverridesForChannelsTx`: the copy skips linked chats.
- **Evidence:** build passes. A manual PUT on a chat ID returns the 400 body.
- [ ] **Commit:** `fix: refuse permission writes on a linked voice chat`

### Task 7: Refusal tests and the #460 stack test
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
  - [ ] `TestCategoryUpsert_SkipsLinkedChat`: force the chat's `sync_permissions` to TRUE by raw SQL, PUT a category override. The chat has no rows afterwards. The voice channel, if synced, gets its copy (control).
  - [ ] `TestUpdateChannel_TypeChangeRefused_DependsOn460` (`internal/channels`). The file header says: this test depends on PR #460 refusing every channel type change (#452, spec L9); if #460 lacks the refusal the test fails, and that blocks merge; do not skip it. Subtest 1: PATCH a voice channel that has a chat to `type: "text"`. Subtest 2: PATCH the chat to `type: "voice"`. Each returns 400, and afterwards both rows keep their type and the chat keeps its `linked_voice_channel_id`. Assert the status, not the body: the body is #460's.
- **Evidence:** all pass. Deleting each locked-stage check turns its locked-stage test red. The pool and locked stages of one rule share one body on purpose: they are the same rule decided twice (#452 Stage B precedent). Record this in the rbac test file's header. If the stack test fails because #460's refusal is absent, stop and report it to the lead (spec R10). Do not change the test.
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
  - [ ] `LockLinkedChatsTx` with the statement in spec §6.7, in the D16 order. It returns the deduplicated union in D16 order: the given non-chat IDs first, then the chats, each by id. Callers walk it in that order, so a voice channel is always rotated before its chat and the D13 skip holds whichever id sorts first.
  - [ ] `fencePostStateLossTx`: call it first and use the union for `CaptureChannelKeyCandidatesTx` and `revokeDeniedChannelKeyCandidatesTx`.
  - [ ] `revokeDeniedChannelKeyCandidatesTx`: skip any channel already in an earlier rotation's `DeletedChannelIDs` in the same call (D13).
  - [ ] `invalidateSyncedChannelCaches`: after its loop, call `LinkedChatIDs` on `h.db` and `revalidateChannelSubscribers` for each chat. Log a lookup error with a fixed message; it must not fail the completion.
  - [ ] `internal/channels/groups.go:643` and `:1143`, and the synced move at `internal/channels/handlers.go:1709`: call `rbac.LockLinkedChatsTx` before `CaptureChannelKeyCandidatesTx`, and pass the same union to `RevokeDeniedChannelKeyCandidatesTx` (`groups.go:650`, `:1150`; `handlers.go:1664`).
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
  - [ ] In `internal/channels`: `TestSyncedMove_RevokesChatKey`, `TestReorder_RevokesChatKey`, `TestGroupDelete_RevokesChatKey`.
- **Evidence:** all pass. Removing the `LockLinkedChatsTx` call from `fencePostStateLossTx` turns `TestVoiceOverrideDeny9_RevokesChatKey` red. Removing the D13 skip turns the skip test red. Removing one `internal/channels` call turns its test red.
- [ ] **Commit:** `test: prove each voice authority writer fences its linked chat`

### Task 10: Temporary move grants (L8)
- **Goal:** removing a move grant revokes the chat key too (spec §6.8).
- **Gate:** met. This session sent the heads-up on PR #459 on 2026-11-29, naming `deleteTemporaryGrantAlreadyLocked`, `deleteTemporaryGrantFenceAlreadyLocked`, `completeTemporaryGrantRevocation`, `completeAmbiguousTemporaryGrantRevocation` and the `internal/voice/nats.go` call sites. Record it in the PR body. Expect rebase conflicts with #459 in `temp_grants.go` and `nats.go`, and resolve them by keeping both changes.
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

### Task 11: Temporary move grant tests (L8)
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

### Task 12: Migration 000210
- **Goal:** remove the chat's own rows and sync flags, reversibly (spec §6.9).
- **Files:** Create `services/control-plane/migrations/000210_linked_chat_voice_authority.up.sql` and `.down.sql`.
- **Owner:** database-migration
- **Depends on:** none (parallel with Task 1)
- **Work:**
  - [ ] Up, in this order: `SET LOCAL lock_timeout = '3s'`; create `linked_chat_override_receipts (LIKE channel_permission_overrides INCLUDING DEFAULTS)` and `linked_chat_sync_receipts (channel_id UUID PRIMARY KEY)`; record and clear TRUE `sync_permissions` on linked chats; record and delete every linked-chat override row with `((allow | deny) & 4611686018427387904) = 0`; `RAISE NOTICE` both counts and the count of linked chats whose parent is not `voice` (D15).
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
  - [ ] Discovery, pre-check, per-chat transaction and completion exactly as spec §6.10. Step 1 locks the parent and the chat in one statement in the D16 order.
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

### Task 16: One channel lock order (L10)
- **Goal:** account deletion cannot deadlock with a fenced writer (spec §6.12, D16).
- **Files:**
  - Modify: `services/control-plane/internal/users/delete_account.go` (`deleteIncompleteChannelsTx`, `:1300-1329`)
  - Modify: `services/control-plane/internal/rbac/authority_tx.go` (`serverChannelAuthorityTarget` `:468`, `serverChannelAuthorityTargetTx` `:503`)
  - Modify: `services/control-plane/internal/rbac/handlers.go` (`syncedChannelsForCategoryTx` `:178`, `syncedChannelsForCategory` `:3854`)
  - Modify: `services/control-plane/internal/channels/groups.go` (`groupedChannelStates` `:194`, `groupedChannelStatesTx` `:219`, `requestedChannelStatesTx` `:271`)
  - Modify: `services/control-plane/internal/servers/handlers.go` (`lockServerVoiceChannelParents`, `:1272`)
- **Owner:** backend-developer
- **Depends on:** 14. Tasks 6, 8, 10 and 14 edit `internal/rbac/handlers.go` first, and Task 8 edits `authority_tx.go` and `groups.go` first.
- **Interfaces (produces):** none new. The lock statement in `deleteIncompleteChannelsTx` is spec §6.12 fix 1, verbatim.
- **Work:**
  - [ ] `deleteIncompleteChannelsTx`: after the listing query and before the DELETE, run the §6.12 lock statement with `pq.Array(channelIDs)`. Close the rows and check `rows.Err()`. Wrap errors as `delete account: lock incomplete channels: %w`. Take no advisory lock.
  - [ ] Each statement in the §6.12 table: replace `ORDER BY id` with `ORDER BY (linked_voice_channel_id IS NOT NULL), id`. A pool twin and its locked statement change in the same commit.
  - [ ] Grep the callers of `ChannelAuthorityMutation.ChannelIDs`, `LockServerAuthorityChannelsTx` and the two group-state lists for any dependence on id order. Sort at the caller if one exists (spec R12). If an existing `internal/rbac` test pins id order, stop: that file is not on the marker.
- **Evidence:** build passes. `go test -race -tags integration -p 1 ./internal/users/... ./internal/rbac/... ./internal/channels/... ./internal/servers/...` is green.
- [ ] **Commit:** `fix: lock channel rows in one order so account deletion cannot deadlock`

### Task 17: Lock-order tests (L10)
- **Files:**
  - Create: `services/control-plane/internal/users/delete_account_lock_order_integration_test.go` (`//go:build integration`)
  - Create: `services/control-plane/internal/users/channel_lock_order_scan_test.go` (unit, no build tag)
- **Owner:** test-writer
- **Depends on:** 16
- **Tests:**
  - [ ] `TestDeleteAccount_IncompleteVoiceChat_NoDeadlockWithChatFence`: a member who is not the owner has an incomplete voice channel V and its chat C. Insert them with fixed ids so C sorts before V, both in `channel_initial_key_distributions`. A blocker transaction locks V `FOR UPDATE`. Start the erasure. Wait until the erasure's backend shows `wait_event_type = 'Lock'` in `pg_stat_activity` (the pattern of `delete_account_dmblock_test.go`). The blocker then runs `SET LOCAL lock_timeout = '5s'` and locks C `FOR UPDATE`: no error. Commit the blocker. The erasure succeeds, and V and C are gone. No error anywhere carries SQLSTATE `40P01`.
  - [ ] `TestDeleteAccount_IncompleteChats_LockParentsBeforeChats`: the member has chats C1 and C2 (C1 sorts first). Each chat's own distribution is incomplete, and its voice channel's (V1, V2) is complete. The blocker locks V1 and C2. Start the erasure and wait as above. The blocker locks C1 under the same timeout: no error. Commit. The erasure succeeds; C1 and C2 are gone, and V1 and V2 remain.
  - [ ] `TestChannelRowLocksUseCanonicalOrder`: parse every non-test `.go` file under `services/control-plane/internal` with `go/parser` (path `filepath.Join("..")` from the package directory, never `runtime.Caller`). Every string literal holding `FROM channels`, `ORDER BY`, and `FOR UPDATE` or `FOR NO KEY UPDATE` contains `ORDER BY (linked_voice_channel_id IS NOT NULL), id`. The hits include `users/delete_account.go`, `rbac/authority_tx.go`, `rbac/handlers.go`, `rbac/linked_chat.go`, `channels/groups.go` and `servers/handlers.go`, so the scan cannot pass by finding nothing.
  - [ ] `TestChannelRowLockScan_FlagsPlainIDOrder`: fed `SELECT id FROM channels WHERE server_id = $1 ORDER BY id FOR UPDATE`, the scanner reports it.
- **Evidence:** all pass. Mutation proofs, each reverted after:
  - The lock statement's `ORDER BY` back to `id`: the first test fails with `40P01`.
  - The lock statement removed (the old DELETE alone): the first test fails with `40P01`.
  - The parent clause removed from the lock statement: the second test fails with `40P01`, and the first stays green.
  - `serverChannelAuthorityTargetTx` back to `ORDER BY id`: the scan test fails and names that file.
- [ ] **Commit:** `test: prove account deletion and the chat fence share one lock order`

### Task 18: Docs
- **Files:** `.claude/rules/domains/backend.md`, `.claude/rules/domains/migrations.md`, `services/control-plane/migrations/README.md`, `docs/api/openapi.yaml`, `docs/runbooks/selfhost-backup-restore.md`
- **Owner:** docs-writer
- **Depends on:** 6, 8, 10, 12, 14, 16
- **Work:** the changes in spec §9. Plain, short sentences. In `README.md` and `openapi.yaml`, check each edited line for `[internal]` first.
- **Evidence:** the placeholder check prints nothing. Every function and path the docs name exists.
- [ ] **Commit:** `docs: record linked voice chat authority`

### Task 19: Verification
- **Owner:** test-writer
- **Depends on:** all
- **Work:**
  - [ ] `go test -race -tags integration -p 1 ./...` from `services/control-plane` is green, including Task 7's stack test.
  - [ ] `golangci-lint run` is clean.
  - [ ] Re-run every mutation proof named in Tasks 2, 5, 7, 9, 11, 15 and 17, and record each red/green result in the PR body.
  - [ ] The placeholder check prints nothing.
  - [ ] Coverage on new code is at least 80 %.
- **Evidence:** the PR body lists the commands, the mutation results and the coverage figure.

## Parallel lanes

- **Lane A:** 1 → 2; 1 → 3 → 4 → 5.
- **Lane B:** 12 → 13, from the start.
- **Lane C:** 1 → 6 → 7; 6 → 8 → 9; 8 → 10 → 11; 8 + 12 → 14 → 15; 14 → 16 → 17.
- **Then:** 18, then 19.

Tasks 3 and 6 can run together: they share no file. Tasks 6, 8, 10, 14 and 16 all edit `internal/rbac/handlers.go` or `admin_override_cleanup.go`, so they run in that order. Task 16 also follows Task 8 in `authority_tx.go` and `internal/channels/groups.go`.

## Files under protected paths (bypass marker)

The marker was created with 20 paths. This plan now needs the 18 below. `cache.go` and `cache_test.go` are no longer edited (D3). No path is added: Task 16 edits only `authority_tx.go` and `handlers.go` here, and Task 17's tests live in `internal/users`.

`services/control-plane/internal/rbac/`:
- `services/control-plane/internal/rbac/types.go`
- `services/control-plane/internal/rbac/linked_chat.go` (new)
- `services/control-plane/internal/rbac/linked_chat_cleanup.go` (new)
- `services/control-plane/internal/rbac/resolver.go`
- `services/control-plane/internal/rbac/channel_viewers.go`
- `services/control-plane/internal/rbac/enrollment_denial.go`
- `services/control-plane/internal/rbac/authority_tx.go`
- `services/control-plane/internal/rbac/handlers.go`
- `services/control-plane/internal/rbac/admin_override_cleanup.go`
- `services/control-plane/internal/rbac/export_test.go`
- `services/control-plane/internal/rbac/types_test.go`
- `services/control-plane/internal/rbac/cross_server_row_test.go`
- `services/control-plane/internal/rbac/admin_override_cleanup_test.go`
- `services/control-plane/internal/rbac/linked_chat_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_integration_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_refusal_integration_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_fence_integration_test.go` (new)
- `services/control-plane/internal/rbac/linked_chat_cleanup_test.go` (new)

`services/control-plane/internal/keyrotation/`: none.
`services/control-plane/internal/mfaenforce/`: none.

Not protected, edited by this plan: `internal/users/delete_account.go`, `internal/servers/handlers.go`, `internal/channels/groups.go`, `internal/channels/handlers.go`, `internal/voice/temp_grants.go`, `internal/voice/nats.go`.
