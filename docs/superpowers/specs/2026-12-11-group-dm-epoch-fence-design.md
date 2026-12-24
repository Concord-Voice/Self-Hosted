# Group DM departure advances the key epoch; manual group DM rotation is owner/admin only

- **Intended path:** `docs/superpowers/specs/2026-12-11-group-dm-epoch-fence-design.md`
- **Repos:** this repository (control plane, code owner) and Desktop (renderer). This document describes behavior only.
- **Base:** control plane `origin/main` @ `1ade9fc1`; Desktop `origin/main` @ `0cce42bf6`. All `file:line` references below are at those commits. Control-plane paths are under `services/control-plane/` unless they start with `docs/`.

## 1. Background

Server channels advance the key epoch on the server when a member leaves. Group DMs advance it on the client, after a client receives the departure event. This change makes every group DM departure advance the epoch on the server, makes account erasure advance the epoch of every conversation the account could read, and aligns the two manual rotation routes.

Current behavior:

- **Server channels.** Member removal calls `FenceKnownLossTx` in the same transaction as the membership delete (`internal/members/handlers.go:1370-1383`, `internal/rbac/authority_tx.go:830-841`). The send paths then answer `epoch_revoked` for the old epoch.
- **Group DM leave and removal.** `removeMemberRows` deletes the participant rows and returns `MAX(key_version)` (`internal/dm/handlers.go:2192-2223`). After commit, `broadcastMemberRemoved` sends a `key_revocation` event with reason `member_removed` or `member_left` (`internal/dm/handlers.go:2334-2341`). The event is a rotation cue; the server writes no `dm_key_revocations` row (`internal/dm/handlers.go:1710-1727`).
- **Send paths.** REST sends check `dm_key_revocations` in `enforceDMMessageEpoch` (`internal/dm/handlers.go:3469-3512`). WebSocket sends check it in `enforceDMEpoch` (`internal/websocket/hub.go:5804-5840`) and again under lock (`internal/websocket/hub.go:5904-5913`). An epoch with no row is accepted.
- **Reconnect.** `ValidateEpochs` reads `key_revocations` only, so it covers server channels (`internal/channels/handlers.go:5636-5704`). Desktop sends it server-channel IDs only (`desktop/src/renderer/hooks/messaging/useWebSocket.ts:75-90`).
- **Block.** `POST /friends/:user_id/block` (`internal/api/router.go:3212-3216`) writes the `blocked` friendship and a `dm_block_reconciliations` obligation in one transaction (`internal/friends/handlers.go:1063-1112`, `:1086`). The obligation marks the **blocker** for removal (`internal/dmblock/dmblock.go:755`; test `TestRecordBlockPreservesOneWayAndMutualRemovalEvidence`). The reconciler then, per shared conversation, 1:1 included (`dmblock.go:1057-1063`):
  - removes the blocker's participant row, wrapped keys and pending key requests (`dmblock.go:1220-1246`; keys at `:1239`);
  - deletes the conversation if nobody remains (`dmblock.go:1147-1162`);
  - otherwise sends a `user_blocked` `key_revocation` cue after commit, with no ledger row (`dmblock.go:1209-1213`, `internal/api/dmblock_wiring.go:109-129`; test `TestReconcileDue_EmitsCommittedKeyRevocationCueWithoutPrematureLedger`).
- **Unblock.** No unblock route exists. The friend routes are list, requests, request, respond, remove and block (`router.go:3183-3216`). `RemoveFriend` deletes only `accepted` rows (`friends/handlers.go:718-722`). Desktop calls only the block route (`desktop/src/renderer/stores/chat/friendStore.ts:381-395`), although its block dialog says the user can unblock later (`desktop/src/renderer/components/DirectMessages/ConversationList.tsx:1371`).
- **Re-entry after a removal.**
  - A 1:1 open looks for a 1:1 that holds both users, so after a block it creates a new conversation (`internal/dm/handlers.go:1043-1074`).
  - A group re-add is an admin `AddMember` (`dm/handlers.go:1448-1466`), which sends a `member_added` cue (`:1704-1706`).
  - A participant without a wrap gets 404 `NO_KEY_YET` and is enrolled in `dm_pending_key_requests` (`internal/channels/handlers.go:4705-4738`). Holders are paged with `key_needed` (`internal/channels/dm_rotation.go:340-354`) and served the queue only when they hold the current epoch (`internal/channels/pending_keys_page.go:183-190`). A rewrap at the current epoch needs only that a holder sends it (`channels/handlers.go:5355-5368`).
  - Desktop runs the queue on `key_needed` and whenever it is ready and connected (`useWebSocketMessages.ts:2376-2392`, `useWebSocket.ts:442-456`).
  - Desktop purges a conversation's key material when the user is removed from it (`useWebSocketMessages.ts:2926-2932`, `desktop/src/renderer/stores/chat/dmStore.ts:47-52`).
- **Account erasure** (`internal/users/delete_account.go:796-1015`) is one transaction:
  1. It locks the user row `FOR UPDATE` (`:1185-1215`; `internal/loginfamily/authority.go:121-122`) and then the conversations the account created (`:836`, `:1217-1238`).
  2. It deletes the user (`:994-1007`), and the cascades do the rest:
     - `dm_conversations.created_by` cascades, so every conversation the account created is deleted for everyone (`migrations/000026_create_dm_system.up.sql:24`; positive control at `internal/users/delete_account_active_plan_test.go:195`);
     - in every other conversation, the account's participant and key rows cascade (`000026:32`, `:67`), and no epoch advances;
     - owned servers cascade (`migrations/000003_create_servers_and_channels.up.sql:5`);
     - in non-owned servers, `server_members` and `channel_keys` cascade (`000003:23`, `migrations/000014_create_channel_keys.up.sql:6`). `FenceKnownLossTx` is never called, so the cascade bypasses the channel fence.
- **Manual rotation routes.**
  - `RotateDMKey` accepts a group rotation from the creator or an `admin` participant (`channels/dm_rotation.go:126-141`, `:199-214`), with a budget of 10 committed rotations per 24 h per conversation (`:18-20`, `:156-168`, `:242-249`). The budget read treats a Redis error as "available" (`:216-240`).
  - The unified `POST /e2ee/keys/:context_id` DM branch accepts a successor claim from any participant who holds the current key (`channels/handlers.go:5232-5240`, `:5395-5451`). It uses the route's request rate limit (`:59-60`, `:4894-4904`), not the rotation budget.
- **Desktop** shows the group DM rotate action to the creator only (`desktop/src/renderer/components/DirectMessages/DMConversationContextMenu.tsx:47`). The server also accepts admins.

## 2. Decisions applied

Maintainer decisions of 2026-12-11.

| ID | Decision | Applied in |
|---|---|---|
| D1 | A member who leaves a group DM, or is removed from it, MUST advance the epoch automatically. Later messages exclude the departed member. Nothing is promised about content the member already saw. | §4.1, §4.2 |
| D2 | Only the group owner (creator) or an admin can start a manual group DM rotation. | §4.4, §4.6 |
| D3 | Interval rotation (server timer, buckets, manual rotation resets the timer) is tracked separately and is **not** in this change. | §5 |
| D4 | Mobile rotation parity is tracked separately and is **not** in this change. | §5 |
| D5 | This change does not depend on the account-key authority work and can ship now. | whole spec |
| D6 (OQ-1) | The block reconciler fences too. Unblocking must never hard-lock a chat because two sides disagree on the epoch. | §4.1, §4.7 |
| D7 (OQ-2) | `member_added` stays an unfenced successor: a new viewer, no forward-secrecy change. | §3, §4.4 |
| D8 (OQ-3) | Fenced successors are budget-exempt. The transient over-reservation 429 stays, as fail-closed. | §4.5 |
| D9 (OQ-4) | Ship now. An all-Mobile group DM that cannot send after a departure until Mobile rotation ships is accepted. | §7 |
| D10 (OQ-5) | Successor completeness counts only participants that have a public key. | §4.4, §4.6 |
| D11 (OQ-6) | Account erasure is a voluntary global revocation. Before the account row is deleted, the erasure advances the epoch of every conversation the account can read. | §4.8 |

## 3. Vocabulary

- **Fenced successor:** the epoch `N+1` of a conversation when a `dm_key_revocations` row `(revoked_epoch=N, successor_epoch=N+1)` exists and no wrapped key at `N+1` exists yet. A departure creates this row.
- **Unfenced successor:** a claim of `N+1` when no such row exists. This is a manual rotation, or the successor that the `member_added` cue asks for (D7).
- **Current-epoch rewrap:** a wrap of the existing current epoch for a participant who has none. It never changes the epoch.

## 4. Design

### 4.1 Departure writes the fence in the removal transaction

Add one helper in `internal/keyrotation` (imported by `dm` today; importable by `dmblock` and `users`):

```go
// RecordDMFenceTx revokes the conversation's newest wrapped epoch in
// tx and names its successor. It records any DM epoch fence, not only
// departures. It is a no-op when no epoch exists (0) or when no
// participant other than the departing users remains. ON CONFLICT keeps an
// earlier fence's row.
//
// RecordDMFenceTx takes no lock. The caller holds the dm_conversations row
// FOR NO KEY UPDATE or stronger in tx before calling, so the ledger
// trigger's FOR SHARE never waits.
func RecordDMFenceTx(ctx context.Context, tx *sql.Tx, conversationID string,
	departing []string, reason, actorID string) (revoked, successor int, err error)
```

- The helper reads `COALESCE(MAX(key_version),0)` from `dm_channel_keys` and `EXISTS(... dm_participants WHERE conversation_id=$1 AND user_id <> ALL($departing))`, both on `tx`. If an epoch and a remaining participant exist, it runs `INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason, revoked_by) VALUES ($1,$N,$N+1,$reason,$actor) ON CONFLICT (conversation_id, revoked_epoch) DO NOTHING`.
- A nil `departing` slice is treated as empty before `pq.Array`. lib/pq sends a nil slice as NULL, and `user_id <> ALL(NULL)` is NULL, which would skip the fence silently. With an empty slice the filter keeps every participant.
- `departing` lets a caller fence before its participant rows are gone (erasure, §4.8). The removal paths call it after their delete, so the filter changes nothing there.
- `actorID == ""` writes `revoked_by` NULL, as the channel system actor does (`internal/rbac/authority_tx.go:996-1014`).
- No migration. The table, its `UNIQUE(conversation_id, revoked_epoch)` and its `CHECK (successor_epoch > revoked_epoch)` exist (`migrations/000041_dm_key_revocations.up.sql:2-12`). `reason` is free text.
- The `BEFORE INSERT` trigger takes `dm_conversations ... FOR SHARE` (`migrations/000085_...up.sql:19-32`). Every caller already holds that row at `NO KEY UPDATE` or stronger in the same transaction, so the trigger adds no new lock order.

Call sites:

1. **Leave and removal.** `removeMemberRowsTx` (`internal/dm/handlers.go:2069-2130`) calls the helper right after `removeMemberRows` and before `ValidateConversationResolvedTx`. It passes the removed user as `departing`, reason `member_left` for a self-leave or `member_removed` otherwise, and actor `callerUserID`. This covers both the active and the inactive removal transactions (`:1925-1958`, `:1999-2056`). `removeMemberRows` keeps returning `maxVersion` for the event.
2. **Block reconciler (D6).** `reconcileConversationTx` calls the helper after `reconcileNonEmptyConversationTx` (`internal/dmblock/dmblock.go:1168`) with the removed IDs, reason `user_blocked` and the system actor. The conversation is already locked `FOR NO KEY UPDATE` (`dmblock.go:647`). A conversation the reconciler deletes is not fenced. The post-commit cue (`dmblock.go:1209-1213`) is unchanged.
3. **Account erasure (D11).** See §4.8.

The removal path already takes `dm_conversations` `FOR NO KEY UPDATE` (`dmblock.PrepareResolutionConversationAfterUserLocksTx ... LockNoKeyUpdate`, `dm/handlers.go:1987`, `:2036`). Successor claims take it `FOR UPDATE` (`channels/handlers.go:5203`, `dmblock.LockUpdate`). The two therefore serialize:
- If a claim commits first, the removal reads the new `MAX` and fences that epoch.
- If the removal commits first, the claim's completeness check runs against the reduced participant set, and `distributeOneDMKey` skips the departed user as a non-participant (`channels/handlers.go:5017-5030`).

Either way, the departed member never holds a wrap at an epoch later than the fenced one.

### 4.2 What the fence changes for remaining members

These are all existing paths; only the ledger row is new.

- **Sends at `N`.**
  - REST answers 409 `epoch_revoked` with `current_epoch = MAX(successor_epoch)` (`dm/handlers.go:3505-3513`).
  - The WebSocket pre-check answers `epoch_revoked`. Today its `current_epoch` is `MAX(dm_channel_keys.key_version)` (`hub.go:5823-5838`), which names `N` while the successor is still unminted. **Change:** report `keyrotation.IssuedDMEpoch` (`internal/keyrotation/issued_epoch.go:21-23,36-40`). That value is `N+1` here, and in every other case it equals today's value or the ledger successor.
  - A WebSocket send can pass the pre-check and then meet the fence under lock, when a departure commits between the two. `persistDMMessageWithExpiry` returns `errDMKeyEpochRevoked` (`hub.go:5912`), but the caller maps every error other than `errDMNotParticipant` and the quota error to the generic `errMsgFailedSaveMessage` (`hub.go:6058-6077`). **Change:** the caller maps `errors.Is(err, errDMKeyEpochRevoked)` to the same `epoch_revoked` reply, with the same data shape and `current_epoch = IssuedDMEpoch`, as the pre-check. Both refusals share one helper so their payloads cannot drift.
  - Desktop already dispatches a rotation with `newEpoch = current_epoch` on this error (`useWebSocketMessages.ts:3132-3143`).
- **Current-key fetch** answers 404 `REVOKED_EPOCH` with `successor_epoch = N+1` (`channels/handlers.go:4620-4628`, `:4756-4768`). Desktop turns this into a rotation cue (`e2eeService.ts:881-913`).
- **History reads.** Versioned fetches of `N` are still served (`channels/handlers.go:4620-4628`; test `TestGetDMKey_VersionedFetchOfRevokedEpochIsServed`).
- **Minting.** A remaining holder of `N` claims `N+1` through the unified route. Holder and stale-recipient checks are unchanged (`channels/handlers.go:5395-5451`, `:5324-5333`); completeness changes per D10 (§4.4). `recordDMSuccessorRevocationTx` meets the existing row and does nothing (`ON CONFLICT ... DO NOTHING`, `:5334-5341`).

Update the doc comments that state "no ledger row is written on membership change": `dm/handlers.go:1653-1660` (add path, still true), `:1710-1716`, `:2190-2191`, `channels/handlers.go:5310-5323` and `internal/api/dmblock_wiring.go:109-111`. They must say that a departure writes the row ahead of the successor, and an add does not.

### 4.3 Reconnect epoch check covers DMs

`ValidateEpochs` (`channels/handlers.go:5640-5704`) gains an optional `dm_epochs` map (conversation_id → cached epoch), bounded by the same 500-entry and 32 KiB limits.

- `epochs` stops being `binding:"required"`. At least one of the two maps must be non-empty, otherwise 400.
- For each canonical DM ID, if the caller is a participant (`dm_participants` lookup), read `dm_key_revocations WHERE conversation_id=$1 AND revoked_epoch=$2`. Report `successor_epoch = GREATEST(row.successor_epoch, IssuedDMEpoch)` in a new `dm_revocations` array that has the same item shape.
- A non-participant or unknown ID is omitted. It never enters `access_lost`, which purges *channels* on the client (`useWebSocket.ts:150-155`).

Old-server compatibility: `bindStrictJSONBody` (`channels/handlers.go:421-440`) does not reject unknown fields. An older server therefore answers 400 to a DM-only body (because `epochs` is required there) and would silently ignore `dm_epochs` in a combined body. Desktop therefore sends DM epochs in **separate** DM-only requests and treats a 400 as "no DM result". Channel validation is unaffected.

### 4.4 Unified route: fenced vs unfenced successor claims

Inside `distributeDMKeysTx`, in the `successorClaim` branch (`channels/handlers.go:5234-5237`), after `admitDMSuccessorClaimTx` succeeds:

1. Classify the claim. `fenced := EXISTS(SELECT 1 FROM dm_key_revocations WHERE conversation_id=$1 AND revoked_epoch=$prev AND successor_epoch=$claimed)`, read on `tx`.
2. **Fenced:** any participant who holds `N` may complete it. No rotation budget is checked or spent. Classification ignores `reason`: a fenced successor is open to any holder of N and budget-exempt for every ledger reason.
3. **Unfenced and `previousVersion > 0`** (a rotation, not the initial epoch). This includes the `member_added` successor (D7):
   - The authority is read on `tx`: the existing `dmRotationAuthority` query (`dm_rotation.go:199-214`) becomes `dmRotationAuthorityQuery`, which the claim calls with `tx`, so 1:1 conversations are still allowed for either party.
   - Refuse with `errDMRotationNotAuthorized` (403, existing message `errMsgRotationGroupAdminOnly`) unless the actor is the creator or `admin`, or the conversation is not a group.
   - Then apply the budget reservation that the handler made before the transaction (§4.5): `reserved` → proceed; `exhausted` → `errDMRotationBudgetExhausted` (429 with `Retry-After`); `unavailable` **or the zero value** → `errDMRotationBudgetUnavailable` (503).
4. `dmDistributionOutcome` gains `unfencedRotation bool`. The batch gains `budget dmRotationBudgetReservation`, whose zero value means "not reserved" and fails closed (§4.5).
5. The initial epoch (`previousVersion == 0`) and current-epoch rewraps are unchanged. A rewrap needs neither authority nor budget.
6. **Completeness (D10).** `admitDMSuccessorClaimTx` (`:5414-5443`) requires a wrap only for participants that have a `public_keys` row, as the initial epoch already does (`admitInitialDMEpochCompleteTx`, `:5453-5488`).

### 4.5 One budget for both routes, fail-closed for unfenced rotations

- **Key.** Both routes use the existing key, `ratelimit:dm_rotate:<canonical conversation id>` (`dm_rotation.go:164`), with 10 per 24 h.
- **Check and spend are one atomic step.** Today the budget is read before the transaction (`dm_rotation.go:165`) and spent after commit (`:184`). Two concurrent unfenced rotations can both read 9 and both commit, which ends at 11. The change replaces the read and the spend with a **reservation**:
  - `reserveDMRotateBudget(ctx, key) dmRotationBudgetReservation` runs one Lua script: `INCR`; if the result is above 10, `DECR` and return `exhausted` with the key's TTL; if the result is 1, or the key has no TTL, set the 24 h `EXPIRE`. No two callers can both take the tenth slot.
  - States: `reserved`; `exhausted` (with `retryAfter`); `unavailable` (any Redis error, a 250 ms timeout, or a nil client). The Go zero value is `dmRotationBudgetNotReserved`, which every check treats as `unavailable`. A batch built without a reservation therefore fails closed for an unfenced claim; a fenced claim or rewrap never reads the budget.
  - `releaseDMRotateBudget(key)` runs `DECR` (floored at 0 by the script) after the transaction when the slot was `reserved` and the outcome is **not** a committed unfenced rotation: a refusal, a rollback, a fenced claim, or a rewrap. A failed release is logged and leaves the counter one high, which errs toward refusing a later rotation.
- **When the reservation runs.** The unified DM branch reserves only when the request carries `key_version` (`DistributeChannelKeysRequest.KeyVersion != nil`), because only an explicit version can be a successor claim (`resolveTargetKeyVersionDM`, `channels/handlers.go:4950-4983`). `RotateDMKey` always reserves. Neither route calls Redis between `BEGIN` and `COMMIT`.
- **Exhausted is not a pre-check.** The reservation is passed into the transaction, because only the transaction knows whether the claim is fenced, and a fenced claim must succeed with an exhausted or unavailable budget (D8).
- **Transient over-reservation (D8).** A fenced claim or rewrap that carries `key_version` holds a slot until its transaction ends. A concurrent unfenced rotation at count 9 can then get a 429 that a retry seconds later would not get. That errs closed and is accepted.
- **Refusals** still spend nothing: their slot is released (`TestRotateDMKey_RefusalsDoNotSpendTheConversationBudget` keeps passing).
- **Pre-check removed.** `RotateDMKey`'s pre-transaction `if blocked` (`:165-168`) and `consumeDMRotateBudget` (`:245-249`) are replaced by reserve and release. `dmRotateBudgetExhausted` is deleted.
- `go-redis` returns `redis.Nil` for a missing key and a distinct error for transport faults, and `Eval`/`Script.Run` runs a Lua script atomically (Context7 `/redis/go-redis`).

### 4.6 Desktop

- **Menu.** `DMConversationContextMenu.tsx:47` becomes `!isGroup || createdBy === currentUserId || myParticipant?.role === 'admin'`, the same role read the file already does at `:83`.
- **Reconnect.** `validateEpochsOnReconnect` (`useWebSocket.ts:75-156`) returns early when no channel epoch is cached (`:87`) and on a non-OK channel batch (`:108-111`), so DM validation placed after the channel loop would be skipped. The function is split:
  - `validateChannelEpochs(validationIsCurrent)` is the existing channel body. Its early returns now end only the channel part.
  - `validateDMEpochs(validationIsCurrent)` collects `e2eeService.getCurrentKeyVersion(conv.id) > 0` for every `useDMStore` conversation and posts DM-only bodies `{ dm_epochs }` in batches of `maxEpochsPerValidationRequest`. Each `dm_revocations` entry invalidates the key and dispatches `e2ee-key-rotation` with `newEpoch: successor_epoch`, as for channels (`:127-147`). A non-OK response ends only the DM batches. `access_lost` is never read for DMs.
  - `validateEpochsOnReconnect` captures the generation, auth and server-selection guard once, then runs both parts with `Promise.allSettled`.
- **Keyless participants (D10).** `performDMKeyRotation` (`useWebSocket.ts:222-286`) stops aborting when a participant's public key is missing (`:232-238`). It wraps for every participant whose key it fetched, still requires a key version for each of them, and skips only when no key was fetched. This also covers a participant erased since the local list was loaded (§4.8).
- **Minting.** No other change: `performDMKeyRotation` already claims through the unified route.

### 4.7 Block re-entry never hard-locks a chat (D6)

The epoch is server state: `MAX(dm_channel_keys.key_version)` plus the ledger. A client holds only wraps the server stored for it. The block reconciler deletes the blocker's participant row and **every** wrap (`dmblock.go:1236-1243`), and Desktop purges the conversation's keys on the removal event (§1). So after a block there is no "blocker side" epoch left to disagree with:

1. **Block.** The reconciler removes the blocker and fences `N` (§4.1 call site 2). Remaining holders mint `N+1` as a fenced claim, with no admin or budget (§4.4).
2. **Unblock.** No unblock route exists today (§1). This spec defines the re-entry contract that any unblock route must keep. Unblocking removes the `blocked` row; it does not restore membership or wraps.
3. **1:1 re-entry.** Opening a 1:1 after an unblock creates a new conversation (`dm/handlers.go:1043-1074`). Both parties start at its initial epoch, so they cannot disagree.
4. **Group re-entry.** An admin re-adds the user. The user then reaches the current epoch by one of two paths:
   - **Path (a):** a current-epoch rewrap from the pending queue. It needs neither admin nor budget. On its first key fetch the user is enrolled in the pending queue, any holder of the current epoch rewraps it, and the user then holds the same epoch as everyone else. If that epoch is still fenced (no successor minted yet), the user's current-key fetch answers `REVOKED_EPOCH`. The user is then a holder of `N` and may complete the fenced successor like anyone else.
   - **Path (b):** the `member_added` cue's successor. It is unfenced, so it needs an admin and budget (D7). If the cue names a still-fenced `N+1`, the successor is fenced and needs neither. A refused or failed path (b) leaves path (a) intact.
5. **Stale local state.** A client that missed the removal event can still hold a cached key for `N`. Its first send at `N` gets `epoch_revoked`, and its key fetch gets `NO_KEY_YET`, which enrolls it in path (a). A successor claim from that client is refused as a non-holder (`errDMEpochClaimNotHolder`, `channels/handlers.go:5413`), which writes nothing.

No step depends on two clients agreeing locally. Every send at an old epoch is refused with the server's current epoch, and every participant without a wrap is served the current epoch by path (a).

### 4.8 Account erasure advances every readable epoch (D11)

Erasure is a resumable job (OQ-8, `internal/users/delete_account_job.go`), not one transaction. The request transaction disables the account and enqueues the job. The job fences the channels of every non-owned server in committed batches (step 4). Its final transaction, the existing erasure transaction, runs steps 1-3, fences any non-owned membership the job recorded no channel for (`fenceErasedServerChannelsTx`), and then runs `DELETE FROM users` (`delete_account.go:994-1007`). The final transaction holds the user row `FOR UPDATE`. That blocks any new `dm_participants` or `server_members` row for the account through its foreign key, so the sets it reads cannot change before commit. While the batches run, the account is disabled and cannot join a server.

1. **Lock.** `lockErasureConversations` (`delete_account.go:1217-1238`) also locks, `FOR UPDATE` and in the same `ORDER BY id`, every conversation the account participates in. It returns each ID with a "created by the account" flag. DM paths lock participant user rows before the conversation (`dmblock.go:474-533`). They therefore wait on the account's row before they reach a conversation the erasure wants, and no cycle forms.
2. **Placement.** In the final transaction, `fenceErasedDMConversationsTx` and then the `fenceErasedServerChannelsTx` fallback run after the media capture and the staged-screenshot clear, and **before** `deleteIncompleteChannelsTx` (`delete_account.go:917-933`). This order has three reasons:
   - the presence capture (`:854`) has already read the audience that the explicit `server_members` delete below removes, exactly as the cascade would remove it;
   - the media capture precedes any channel the fence deletes;
   - each server's full channel set is locked in the D16 order before `deleteIncompleteChannelsTx` locks a subset of it.
3. **DM conversations (group and 1:1) not created by the account.** Call `RecordDMFenceTx(conv, departing=[account], "account_erased", actor "")`. Collect `(conv, revoked)` for the post-commit cue.
   - Conversations the account created are not fenced. The cascade deletes them with their keys and ledger, so no epoch survives (`000026:24`). Changing that cascade is out of scope.
   - **1:1 decision.** A 1:1 created by the peer survives with the peer alone. It **is** fenced, for three reasons:
     - the erasure is a global revocation, and the account's devices can still hold that epoch;
     - the helper treats it like any departure with one remaining participant;
     - the cost is one fenced successor that the peer mints for itself, with no admin or budget.

     The peer's client can wrap for itself because the server counts only current participants (D10). Desktop skips a participant whose key it cannot fetch (§4.6).
4. **Server channels.** For each server the account belongs to but does not own, in server-ID order:
   - `LockServerAuthorityChannelsTx`, which locks the channel set `FOR UPDATE` in the D16 order the erasure already uses (`internal/rbac/authority_tx.go:505-515`, `delete_account.go:1345-1364`);
   - `DELETE FROM server_members` for the account in that server;
   - `FenceKnownLossTx(server, actor=account, denied=account, channels)`, as member removal does (`internal/members/handlers.go:1370-1383`).

   Collect the rotations for post-commit delivery.
   - No server visibility lock is taken. It must be a transaction's first statement (`authority_tx.go:70-77`). The erasure already orders users before channels without it, and documents why taking it here would form a cycle (`delete_account.go:1360-1364`).
   - `revoked_by` is the account; the users delete sets it to NULL (`migrations/000059_account_deletions_and_cascade_fix.up.sql:11`).
   - Owned servers are not fenced: the cascade deletes them with every channel and key (`000003:5`).
5. **Fail closed.** An error in the final transaction rolls back its fences together with the account delete. A failed batch leaves the account disabled and the job queued, with earlier batches committed; the worker retries it and, from the 12th attempt, logs `Account erasure job keeps failing` at Error. Rolling back the job migration refuses while a job is pending. The erasure needs a channel fencer, a narrow interface over the `rbac.Handler` methods that `members` already declares (`members/handlers.go:98-103`). With no fencer wired:
   - an account with a non-owned server membership is refused (500), with nothing written;
   - the router boot guard (`internal/api/router.go:476-488`) asserts the fencer, as it does for the other erasure collaborators.
6. **After commit** (best effort; the ledger is authoritative):
   - a `key_revocation` cue with reason `account_erased` to the remaining participants of each fenced conversation, through a broadcaster wired in `internal/api/privacy_wiring.go` (the hub already has `BroadcastToDMParticipantsExceptContext`, `internal/websocket/hub.go:6742`);
   - `CompleteChannelAuthorityMutationWithRotations` per fenced server (`authority_tx.go:1091-1098`), as `members` does after a removal (`members/handlers.go:1773-1775`);
   - any channel that the fence deleted because its initial distribution can no longer finish (`authority_tx.go:1025-1027`) joins the existing `channel_deleted` fan-out (`delete_account.go:725-731`).

## 5. Out of scope

- Interval rotation (D3) and Mobile rotation (D4).
- An unblock route. None exists today. §4.7 is the contract it must keep.
- Deleting a departed member's old wrapped keys on leave or removal. History access is unchanged, per D1.
- The creator cascade that deletes every conversation an erased account created.
- Channel (server) rotation paths other than the erasure call in §4.8.
- Key-authority, post-quantum, or wrap-format changes.

## 6. Acceptance criteria

From the issue:

1. With every remaining participant offline, a group DM removal leaves the old epoch fenced. The first send attempt after reconnect gets `epoch_revoked`, and the successor is minted.
2. A non-admin participant's unfenced successor claim is refused; the same participant's claim of a fenced successor succeeds.
3. Rotations through either route draw on one per-conversation budget. Read as "every **unfenced** rotation" (D8).
4. Removed members' wrapped keys for the new epoch never exist.
5. Tests cover happy path, offline remainder, race, and refusal paths.

Added by the 2026-12-11 decisions:

6. **Block (D6).** A block that removes a participant fences the epoch. After the block, an unblock and a re-add, the re-added user and a remaining member both send at the same epoch and each reads the other's message. This holds with the rotation budget exhausted and with no admin online.
7. **Erasure (D11).** After an erasure commits, every surviving group DM, 1:1 and non-owned server channel the account could read has its newest epoch revoked before the account row is deleted. Server channels are revoked in the erasure job's committed batches, and conversations in its final transaction with the account delete. A failed final transaction leaves no conversation revoked; a failed batch leaves the account disabled and the job queued for retry. A remaining member's send at the old epoch is refused, and the remaining members can mint and use the successor.

Notes: AC1's client half needs a Desktop holder (D9). Mobile mints after Mobile rotation ships.

## 7. Security considerations

- **Exclusion boundary.** After a departure commits (leave, removal, block or erasure):
  - no send at `N` is accepted on either path;
  - the departed account has no participant row, so the key routes return not-found (`lockDMKeyParticipantTx`, `channels/handlers.go:4648-4658`);
  - it can receive no wrap at `>N` (`distributeOneDMKey` participant check; completeness counts only current participants).
- **Liveness.** A ledger row written ahead of its successor previously left conversations unusable, because no client could mint a DM successor (`dm_rotation.go:85-97`; `useWebSocket.ts:215-221`). Desktop now mints DM successors through the unified route. Every remaining holder can complete a fenced successor without admin rights or budget, keyless participants no longer block it (D10), a re-entering user always has the current-epoch rewrap path (§4.7), and history stays readable. The remaining gap is a conversation with no Desktop holder, until Mobile mints (D9).
- **Authorization.** The unfenced-claim check runs inside the claim transaction, on locked rows. `UpdateMemberRole` takes the conversation lock before writing `dm_participants` (`internal/dm/group_handlers.go:304-353`, lock at `:314`), so a role change cannot pass between check and write.
- **Fail-closed, atomic budget** for discretionary rotations only (§4.5). Fenced completion and rewraps keep today's fail-open availability posture (`channels/handlers.go:4878-4902`).
- **Erasure ordering.** Every fence commits before the account delete or with it: the job's channel batches commit first, and the final transaction's DM and fallback channel fences commit or roll back with the delete. No new lock precedes the users lock, and channels and conversations are locked in the orders that the erasure and the DM paths already use (§4.8).
- **No new oracle.** `dm_epochs` answers only for participants, and a non-participant ID is omitted silently. The unified route still returns the same 404 for non-participants (`channels/handlers.go:4852-4876`).
- **Abuse.** A fenced successor can be claimed only by a holder of `N`, and only as `N+1`. Two departures before a mint collapse into one fence. A departure after a mint fences the new epoch.

## 8. Open questions: decisions

- **OQ-1: Block reconciler.** DECIDED 2026-12-11: the block reconciler also fences (Task 8), on the condition that an unblock never hard-locks a chat over an epoch disagreement. Design: §4.1 call site 2 and §4.7. Tests: §9 "Block".
- **OQ-2: `member_added` cue.** DECIDED 2026-12-11: accepted. It stays an unfenced successor: a new viewer, no forward-secrecy change. Only an admin completes it (every adder is one, `dm/handlers.go:1463-1466`), and it draws on the budget. The new member does not depend on it (§4.7 path (a)). A member who departed and is re-added is treated as a new viewer: they receive the current epoch, including messages sent at it while they were away, the same as any new member; this is intended.
- **OQ-3: AC3 reading.** DECIDED 2026-12-11: fenced successors are budget-exempt. The transient over-reservation 429 stays, as fail-closed (§4.5).
- **OQ-4: Ship order.** DECIDED 2026-12-11: ship now. An all-Mobile group DM waiting on Mobile rotation is accepted.
- **OQ-5: Participants without a public key.** DECIDED 2026-12-11: successor completeness counts participants that have a public key, on the server and in Desktop (Tasks 9, 14).
- **OQ-6: Account erasure.** DECIDED 2026-12-11 (reversed): erasure is a voluntary global revocation. It fences every surviving conversation and non-owned server channel the account could read before the account row is deleted: channels in the erasure job's committed batches, conversations in its final transaction (OQ-8). Owned servers and conversations the account created are deleted by the cascade and need no fence. 1:1 conversations are fenced (§4.8 step 3). Tasks 10, 11.

- **OQ-7 (N1): Desktop block dialog copy.** DECIDED 2026-12-11: the Desktop PR corrects the block confirmation. `ConversationList.tsx:1371` says "You can unblock them later from Settings." The friends routes expose only `POST /:user_id/block` (`internal/api/router.go:3213`) and Desktop has no unblock call, so the promise is false. The copy promises nothing that does not exist (Task 18). A real unblock path is out of scope.
- **OQ-8 (N2): Erasure fence cost.** DECIDED 2026-12-11: measure the worst case first (Task 19), then batch if it exceeds the threshold below.
  - **Bounds from the code.** A server holds at most 500 channels (`channels/handlers.go:207`, `rbac/authority_tx.go:442`). No cap on servers joined per account exists (entitlements are unlimited for joins). The test therefore measures a realistic case (N=20 servers, M=50 channels, 1,000 channels) and a stress case (N=100, M=500, 50,000 channels).
  - **Threshold.** The fence step (§4.8 steps 3-4) may hold its locks for at most 2 s on the stress case, and 500 ms on the realistic case, measured on the test Postgres. Above either figure, batching is required.
  - **Batching design (used only if the threshold is exceeded).** Servers are processed in server-ID order in batches of 10. Each batch is its own transaction: lock channels (D16 order), delete the account's `server_members` row, `FenceKnownLossTx`. Each batch commits before the next starts. The final erasure transaction first re-reads the non-owned memberships and fences any that remain (a join during the run), then deletes the account row.
  - **Fail closed.** Every epoch advance has committed before the account row is deleted. If any batch fails, the erasure returns the error and the account row is not deleted. Earlier batches stay committed: the account has already left those servers and their epochs are advanced, which is the intended revocation. A retry resumes, because a left server is no longer in the membership read and the fence is idempotent per epoch. The DM fences (§4.8 step 3) stay in the final transaction.
  - **Post-commit cues** are delivered per batch after its commit, best effort.
  - **Measured 2026-12-11 (single transaction, test Postgres in a local container).** Realistic 1,000 channels: 7.5 s. Stress 50,000 channels: 6 min 58 s. Both exceed the threshold by more than 10x. Cost is linear, about 5-8 ms per channel.
  - **Profile of `FenceKnownLossTx` (100 channels, `pg_stat_statements` with planning tracked).** Wall time 480 ms. Server execution is 20 ms in total and planning 93 ms, of which 76 ms is the per-channel visibility filter (re-planned on every call, 0.76 ms each). The rest is client round trips. Each channel issues 7 parameterized statements (channel lock, initial-distribution lock, epoch read, ledger insert, visibility filter, two purges), and the driver sends each as prepare plus execute, so about 14 round trips per channel. The cause is per-channel statement count, not a slow plan.
  - **Planned fix inside `rbac/authority_tx.go` (with a set-based helper in `keyrotation`).** For a known departed user who is no longer a server member, the visibility filter is answered once per batch (a non-member sees no channel of the server), and the rotation is set-based per batch: one epoch and initial-distribution read `FOR UPDATE` for all channels, one multi-row ledger insert, one purge per key table. Channels whose initial distribution is incomplete keep the per-channel path, since their rotation can delete the channel. Target: a constant number of statements per batch instead of 7 per channel.
  - **Lead decision 2026-12-11.** Batches of at most 50 channels per committed transaction, run by a background job: the request records the erasure, the job runs the batches and then deletes the account. Open design points before that lands: (1) a server with more than 50 channels spans batches after its membership row is gone, so batch progress must be persisted (a per-account fence queue) for a retry to resume; (2) the presence and custom-text audience capture in the final transaction reads server co-membership, so servers left in earlier batches need their own capture, or the membership delete must move into a request-time transaction that captures it; (3) the account must be disabled at request time so login and refresh refuse it while the job runs, and the response must say how completion is learned. The route already answers 202 for the email-confirmation step.
  - **Decided 2026-12-11 (as built, migration 000235, `internal/users/delete_account_job.go`).**
    - **Request transaction (one).** Takes the final transaction's subject locks, checks the actor and the fresh proof, sets `users.disabled` with reason `account_erasure` (login and refresh refuse it), terminates every login family (sockets close at commit), stores the Custom Status audience it computes (server co-members included) on the `account_erasure_jobs` row, and enqueues the job. It records no channel, so its users lock covers a fixed amount of work.
    - **Enumeration.** The job records one `account_erasure_fence_progress` row per channel of every non-owned server in committed chunks, outside the users lock. A chunk takes whole servers in server-ID order after the job's cursor (`enumerated_through`) while the channels of the servers before each one stay under 1,000, so a chunk records fewer than 1,500 rows; the rows are inserted server by server in the D16 order. An empty chunk sets `enumerated`. The account is disabled, so it cannot join a server; a server it leaves before its chunk (a removal by the server) is not recorded, and that removal fenced it. The account's own incomplete channels are not recorded: the final transaction deletes them after it captures their media.
    - **Batches.** At most 50 pending channels per committed transaction, grouped by server in server order and D16 order within a server: lock the channels, delete the membership row (idempotent), `FenceKnownLossTx` (set-based for a departed non-member), mark the rows done. The batch that deletes a server's membership row locks every channel of that server in the D16 order and records the channels created after the server's chunk, so a later batch fences them. Key revocation cues and channel deletions go out after each commit. A retry resumes from the cursor and the pending rows (design point 1).
    - **Final transaction.** The existing erasure transaction, authorized by the committed job instead of the request. It refuses until `enumerated` is set and while any row is pending, re-fences any non-owned membership that remains (a server with no recorded channel), clears the stored audience together with the live one, so servers left in earlier batches are covered (design point 2), and deletes the account row last; the delete cascades the job.
    - **Response.** The request runs the job before it answers: 204 when it finished, as before. When the job has not finished, the account is already disabled and de-authorized and the route answers 202 `{"status":"erasure_in_progress"}`; a worker (`RunErasureWorker`, 30 s tick, 5-minute lease) resumes it. Completion is observed when the account no longer exists (design point 3).
    - **Measured 2026-12-11 (`TestEraseJobScale`, post-commit cues excluded), with the request writing the progress rows.** Stress request transaction 3.9 s (50,000 progress rows under the account's users lock), over the 2 s limit. Moving the enumeration into the job (the `enumerated` and `enumerated_through` cursor of migration 000235) fixed it; the measurement after that change is in the PR body, and the test asserts the request transaction under 500 ms realistic and 2 s stress, and every chunk and batch under 2 s.
    - **Graph presence (`graph_presence_audience`, migration 000235).** The request also stores the graph-presence audience: the Custom Status audience when the account shows a Custom Status, otherwise empty. The final step hands it to the graph-presence capture (`FamilyMemberRemove`) as `Subject.PriorAudience`, which only adds viewers to the audience the capture reads in its transaction, and only while the account's Custom Status is active there. So graph presence reaches the co-members of servers left in earlier batches, as the stored Custom Status audience clear does.

## 9. Test strategy

Go tests are integration tests against the test Postgres and Redis (`testhelpers.TestServer`, `go test -p 1`). Desktop tests use vitest.

- **Fence:** leave or removal writes exactly one row `(N, N+1, member_left|member_removed, actor)` in the removal transaction. Writes none for an epoch-less conversation, when the last participant leaves, or when only departing users remain. A failed removal rolls back both writes. Two removals give one row.
- **Send refusal:** REST 409 and WebSocket `epoch_revoked` with `current_epoch=N+1`, including a WebSocket send that passes the pre-check and meets the fence under lock.
- **Offline remainder (AC1):** remove with no WebSocket clients connected, then reconnect a holder: send is refused, `validate-epochs` with `dm_epochs` reports it, the claim of `N+1` succeeds, and a send at `N+1` is accepted.
- **Authorization (AC2):** non-admin unfenced claim gets 403 with nothing written. The same user's fenced claim gets 200. Creator, admin and 1:1 parties each get 200.
- **Budget (AC3):** shared counter across routes; the 11th unfenced claim gets 429; fenced claims leave the counter unchanged; a Redis fault gives 503 for an unfenced claim and 200 for a fenced claim and for a rewrap; two concurrent reservations at count 9 give one `reserved`; a refused or rolled-back claim releases its slot; a zero-value reservation gets 503.
- **No successor wrap for the departed member (AC4):** a claim batch that includes the removed user stores no row for them at `N+1`.
- **Races (AC5):** removal first then a fenced claim (`afterUsersLockHook`, `dm/handlers.go:1994`); an admin's unfenced claim first then the removal (new seam `afterDMSuccessorAdmitHook`); removal against `rotate-key`; two concurrent removals. Each ends with a consistent ledger and no departed wrap above the fence.
- **Keyless participant (D10):** a fenced claim that omits a participant without a public key gets 200. Omitting a keyed participant still gets 400.
- **Block (AC6):**
  - the reconciler writes `(N, N+1, 'user_blocked', NULL)` for a surviving group and a surviving 1:1, and none for a conversation it deletes;
  - re-entry by path (a), the canonical test: block → fence → a member mints `N+1` → unblock (fixture) → admin re-adds → the re-added user gets `NO_KEY_YET`, a non-admin holder rewraps `N+1` with the budget exhausted, and both users send at `N+1` and read each other's message;
  - re-entry while the fence is still unminted: the re-added user gets `N` by rewrap, then `REVOKED_EPOCH`, then completes `N+1` itself;
  - a re-added client with a stale cached key gets `epoch_revoked`, then `NO_KEY_YET`, and its successor claim is refused with nothing written;
  - a 1:1 opened after unblock is a new conversation at epoch 1, and both send and read.
- **Erasure (AC7):**
  - fences for a participated group DM and a peer-created 1:1, and none for created conversations, which are deleted;
  - one `key_revocations` row per channel of a non-owned server, with the membership gone;
  - remaining members' sends at the old epoch refused, and the successor minted and used;
  - a wrong step-up factor writes nothing: no ledger row, the memberships intact and the account enabled;
  - a failure injected in the final transaction after the fences rolls back its DM fences and the account delete: the account stays present and disabled and the job stays queued, while the server memberships and channel fences that earlier batches committed stay;
  - refused when no fencer is wired and a non-owned membership exists;
  - worst-case duration and locks (N2, Task 19);
  - lock-order runs against a concurrent DM claim and a concurrent server member removal (extend `delete_account_lock_order_integration_test.go`).
- **`ValidateEpochs`:** DM-only body, both maps, empty body 400, a non-participant omitted, and a channel-only body unchanged (`TestValidateEpochsAllPaths`).
- **Desktop:**
  - the menu is shown for an admin non-creator and hidden for a member;
  - reconnect posts DM epochs in a separate request and dispatches per `dm_revocations` entry;
  - each part survives the other's failure, and a DM-only user still posts `dm_epochs`;
  - rotation proceeds past a keyless participant;
  - a self-removal event purges the cached conversation key.

## 10. Docs to update

- `docs/api/openapi.yaml`:
  - `/dm/conversations/{id}/rotate-key` (`:6564-6590`): shared budget, fenced exemption, 503;
  - `/e2ee/validate-epochs` (`:7867-7920`): `dm_epochs`, `dm_revocations`;
  - the unified distribute route: 403/429/503 for an unfenced claim;
  - the account erasure route: a 500 when the channel fencer is unavailable.
- `docs/api/README.md:134`, if the counts or descriptions change.
- `docs/threat-model.md`: group DM departure exclusion (leave, removal, block), erasure as a global epoch advance, and the re-entry contract. Check for an existing DM row first.
- `CHANGELOG.md` entries in both repos.

## 11. Review notes

Design review of 2026-12-11. Each finding was checked against the base commits, confirmed, and applied.

| Finding | Decision |
|---|---|
| Problem section wording | Accepted. §1 describes current and new behavior only. |
| Desktop reconnect early returns skip DM validation | Accepted. §4.6 splits channel and DM validation. |
| Old-server compatibility reasoning | Accepted. §4.3 corrected. |
| `issued_epoch.go` citation; test helper file citation; race test file missing from the file map | Accepted. Corrected here and in the plan. |
| Race test with a non-admin first claimant | Accepted. §9 uses an admin claimant and a claim-side seam. |
| Budget check and spend not atomic; fail-open zero value | Accepted. §4.5 atomic reservation; zero value fails closed. |
| WebSocket under-lock fence maps to the generic error | Accepted. §4.2 maps it to `epoch_revoked`. |
| Account deletion as a departure path | Accepted; scope reversed by D11 (§4.8). |
| Release tracking for downstream deployments | Accepted. Recorded outside this public document. |
