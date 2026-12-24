# Group DM Departure Epoch Fence and Owner/Admin Manual Rotation: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

- **Intended path:** `docs/superpowers/plans/2026-12-11-group-dm-epoch-fence-plan.md`
- **Spec:** `docs/superpowers/specs/2026-12-11-group-dm-epoch-fence-design.md`

**Goal:** When a member leaves, is removed from, or is removed by a block from a group DM, the old key epoch is revoked in the same transaction, so sends at it are refused and the departed member never gets a later wrap. Account erasure revokes the newest epoch of every surviving conversation and non-owned server channel the account could read before the account row is deleted: channels in committed batches of a resumable erasure job, conversations in its final transaction. Only an owner or admin can start a manual (unfenced) group DM rotation, and both rotation routes share one fail-closed budget.

**Architecture:**
- A new `keyrotation.RecordDMFenceTx` writes the `dm_key_revocations` row inside the removal, block-reconcile and erasure transactions.
- Account erasure is a resumable job (`internal/users/delete_account_job.go`). The request disables the account and enqueues the job. The job calls the existing channel fence (`FenceKnownLossTx`) for each non-owned server's channels in committed batches; its final transaction fences the DM conversations and deletes the account.
- The unified DM distribution transaction classifies each successor claim as fenced or unfenced. It applies authority and budget only to unfenced claims, using an atomic budget reservation made before the transaction and released after it unless an unfenced rotation committed.
- `ValidateEpochs` gains a `dm_epochs` map.
- Desktop shows the rotate action to admins and sends DM epochs on reconnect.

**Tech stack:** Go (`gin`, `database/sql` + `lib/pq`, `go-redis/v9`), PostgreSQL. Desktop uses React, TypeScript and vitest.

## Global constraints

- **Neutral wording.** Commits, comments, test names and docs describe behavior neutrally ("group DM member removal advances the key epoch"). Do not refer to other trackers, findings, or other products.
- **Transactions.**
  - Every read inside an open transaction goes through `tx` (backend rule `.claude/rules/domains/backend.md` § Database).
  - Make no Redis call between `BEGIN` and `COMMIT`.
  - Check every error; never use `_ =` discards.
- **No migration.** `dm_key_revocations` and its trigger already exist (`migrations/000041`, `000085`).
- **Test the outermost effect.** Assert the Postgres rows and HTTP/WS payloads, not internal hand-offs (`.claude/rules/domains/tests.md`).
- **Commits.** Use bare Conventional Commits (`fix:`, `feat:`, `test:`, `docs:`) and never `--no-verify`.
- **Decided scope.** The lead decided every open question on 2026-12-11 (spec §8). Tasks 8, 9, 10, 11 and 14 carry those decisions and are not optional.

## File map

**Control plane** (`services/control-plane/`)

| File | Change |
|---|---|
| `internal/keyrotation/dm_fence.go` (new) | `RecordDMFenceTx` |
| `internal/keyrotation/dm_fence_test.go` (new) | helper tests |
| `internal/dm/handlers.go` | call the fence in `removeMemberRowsTx`; doc comments at `:1653-1660`, `:1710-1716`, `:2190-2191` |
| `internal/dm/remove_member_fence_test.go` (new) | fence-on-removal tests, races |
| `internal/websocket/hub.go` | `enforceDMEpoch` reports `IssuedDMEpoch` (`:5823-5838`); the persist caller maps `errDMKeyEpochRevoked` to `epoch_revoked` (`:6058-6077`) |
| `internal/websocket/hub_epoch_test.go` | WS `current_epoch` assertions, pre-check and under-lock |
| `internal/channels/dm_rotation.go` | `reserveDMRotateBudget` / `releaseDMRotateBudget` (atomic Lua); `dmRotationAuthorityQuery` (the authority read, callable with `tx`); new errors; `RotateDMKey` drops its pre-check and post-commit spend |
| `internal/channels/handlers.go` | batch `budget`, outcome `unfencedRotation`, classification in `distributeDMKeysTx`, unified-route reserve and release, `distributeDMKeys` signature (reservation in, outcome out), test seam `afterDMSuccessorAdmitHook`, error mapping in `keyDistributionErrorResponse` (`:3506`), `ValidateEpochs` `dm_epochs` |
| `internal/channels/dm_rotation_fence_test.go` (new) | AC2, AC3, AC4, AC1 server half |
| `internal/channels/dm_rotation_integration_test.go` | adjust budget tests whose expectations change |
| `internal/channels/dm_key_distribution_race_test.go` | update the 5 direct `h.distributeDMKeys` calls (`:53`, `:116`, `:170`, `:215`, `:279`) to the new signature |
| `internal/channels/handlers_integration_2_test.go` | `ValidateEpochs` DM cases |
| `internal/dmblock/dmblock.go` | fence in `reconcileConversationTx` (Task 8) |
| `internal/dmblock/reconciler_notifications_test.go` | fence assertions; rewrite `TestReconcileDue_EmitsCommittedKeyRevocationCueWithoutPrematureLedger` (`:35-59`) |
| `internal/api/dmblock_wiring.go` | doc comment `:109-111` |
| `internal/dm/block_reentry_test.go` (new, package `dm_test`) | block → fence → unblock → re-entry (AC6) |
| `internal/users/delete_account.go` | `lockErasureConversations` (`:1217-1238`) returns the participated set; new `fenceErasedDMConversationsTx` and the `fenceErasedServerChannelsTx` fallback before `deleteIncompleteChannelsTx` (`:933`), with server channels fenced by the job's batches (`delete_account_job.go`); fencer and broadcaster setters; post-commit delivery in `runPostCommitObligations` (`:711-732`) |
| `internal/users/delete_account_key_fence_test.go` (new) | erasure fence tests (AC7) |
| `internal/users/delete_account_lock_order_integration_test.go` | erasure vs DM claim, erasure vs member removal |
| `internal/api/privacy_wiring.go`, `internal/api/router.go` (`:476-488`) | wire the fencer and the DM cue; boot guard |
| `docs/api/openapi.yaml`, `docs/api/README.md`, `docs/threat-model.md`, `CHANGELOG.md` | docs |

**Desktop** (`desktop/`)

| File | Change |
|---|---|
| `src/renderer/components/DirectMessages/DMConversationContextMenu.tsx` | `canRotateKey` admits admins |
| `tests/unit/components/DirectMessages/DMConversationContextMenu.test.tsx` | admin and member cases |
| `src/renderer/hooks/messaging/useWebSocket.ts` | DM epochs on reconnect |
| `tests/unit/hooks/useWebSocket.extended.test.ts` | reconnect DM cases; keyless rotation |
| `tests/unit/hooks/useWebSocketMessages.test.ts` | self-removal purges the cached key |
| `CHANGELOG.md` | entry |

**Shared or conflict-prone files:**
- `internal/channels/handlers.go` (≈5.7k lines; other batch work edits the key routes),
- `internal/dm/handlers.go`,
- `internal/users/delete_account.go` (≈1.6k lines, lock-order sensitive),
- `internal/websocket/hub.go`,
- `docs/api/openapi.yaml`,
- both `CHANGELOG.md` files.

No lockfiles change.

## Environment

```bash
cd services/control-plane
# Test DB and Redis per docs/development.md "Testing"; -p 1 is required.
export DATABASE_URL=postgres://concord:concord_dev_password@localhost:5432/concord?sslmode=disable  # pragma: allowlist secret
```

---

### Task 1: `RecordDMFenceTx`

**Files:** create `internal/keyrotation/dm_fence.go` and `internal/keyrotation/dm_fence_test.go` (package `keyrotation_test`; reuse `krSetupDB` (`rotator_test.go:71`) and, if needed, `krSeedServerChannel` (`rotator_test.go:119`); both files are package `keyrotation_test`).

- [ ] **Step 1: Write failing tests.**
  - `TestRecordDMFence_WritesSuccessorRow`: create a conversation and two participants. Seed `dm_channel_keys` at versions 1 and 2. Delete one participant. In a tx, call the helper with `"member_removed"` and the actor, then commit. Assert the result `(2,3)` and exactly one row `(2,3,'member_removed',actor)`.
  - `TestRecordDMFence_NoEpochNoRow`: no keys gives `(0,0)` and 0 rows.
  - `TestRecordDMFence_NoRemainingParticipantNoRow`: 0 rows, and the result is `(0,0)`.
  - `TestRecordDMFence_NilDepartingFencesWhenParticipantsRemain`: pass a nil `departing` slice with participants remaining. The result is `(1,2)` and there is one row.
  - `TestRecordDMFence_SecondDepartureKeepsFirstRow`: two calls give 1 row, and the reason stays that of the first call.
  - `TestRecordDMFence_SystemActorWritesNullRevokedBy`: `actorID ""` writes `revoked_by IS NULL`.
  - `TestRecordDMFence_RollbackLeavesNoRow`.
  - `TestRecordDMFence_DepartingUsersDoNotCountAsRemaining`: the departing user's participant row still exists (the erasure case). With no other participant, 0 rows. With one other participant, 1 row.
- [ ] **Step 2: Run and confirm the failure.**
  `go test -p 1 ./internal/keyrotation/ -run TestRecordDMFence -v`
  Expected: build failure `undefined: keyrotation.RecordDMFenceTx`.
- [ ] **Step 3: Implement.** Signature as in spec §4.1.
  - Treat a nil `departing` as an empty slice before `pq.Array` (lib/pq sends a nil slice as NULL, and `user_id <> ALL(NULL)` is NULL, which would skip the fence silently).
  - Doc comment: "RecordDMFenceTx takes no lock. The caller holds the dm_conversations row FOR NO KEY UPDATE or stronger in tx before calling, so the ledger trigger's FOR SHARE never waits." The helper records any DM epoch fence, not only departures.
  - Run the `MAX(key_version)` read, then `SELECT EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id=$1 AND user_id <> ALL($2::uuid[]))` with `pq.Array(departing)`, both on `tx`.
  - Insert with `ON CONFLICT (conversation_id, revoked_epoch) DO NOTHING`, passing `sql.NullString` for an empty actor.
  - Wrap errors with `fmt.Errorf("record dm fence: %w", err)`.
- [ ] **Step 4: Run.** The same command gives `PASS` for all eight tests.
- [ ] **Step 5: Commit.** `feat: record a key-epoch fence when a group DM member departs`

### Task 2: Fence on leave and removal

**Files:** modify `internal/dm/handlers.go`; create `internal/dm/remove_member_fence_test.go` (package `dm`; reuse `seedMemberRemovalFixture`, `invokeRemoveMember`).

- [ ] **Step 1: Write failing tests.**
  - `TestRemoveMemberFencesCurrentEpoch`: seed keys at epoch 1 for all participants. The admin removes the target (inactive path, `voice=false`). Expect 200 and one `dm_key_revocations` row `(1,2,'member_removed',admin)`.
  - `TestRemoveMemberActivePathFencesCurrentEpoch`: the same with `voice=true`.
  - `TestSelfLeaveFencesWithMemberLeft`: reason `member_left`, `revoked_by` = the leaver.
  - `TestRemoveMemberWithoutKeysWritesNoFence`.
  - `TestRemoveMemberRollbackLeavesNoFence`: force the existing capture-failure path (pattern of `TestRemoveMemberCaptureFailureRollsBackBothRows`). Expect the participant to remain and 0 ledger rows.
  - `TestRemoveMemberThenSendAtOldEpochIsRefused`: after removal, call `enforceDMMessageEpoch` through the REST send handler at `key_version=1`. Expect 409 `epoch_revoked` with `current_epoch=2`.
- [ ] **Step 2: Run and confirm the failure.**
  `go test -p 1 ./internal/dm/ -run 'TestRemoveMember.*Fence|TestSelfLeaveFences|TestRemoveMemberThenSend' -v`
  Expected: the fence tests FAIL (`expected 1 row, got 0`).
- [ ] **Step 3: Implement.**
  - In `removeMemberRowsTx` (`:2069-2130`), after `removeMemberRows` and before `dmblock.ValidateConversationResolvedTx`, call `keyrotation.RecordDMFenceTx(ctx, tx, convID, []string{targetID.String()}, reason, callerUserID)`. Set `reason := "member_removed"` and use `"member_left"` when `targetID.String() == callerUserID`. Return its error.
  - Update the doc comments at `:1653-1660`, `:1710-1716` and `:2190-2191`: a departure writes the ledger row ahead of its successor, and an add still only cues.
- [ ] **Step 4: Run** the Step 2 command, then the whole package: `go test -p 1 ./internal/dm/`.
  Expected: PASS, including the existing `remove_member_reconciliation_test.go` and `credepoch_race_test.go`.
- [ ] **Step 5: Commit.** `feat: advance the key epoch in the group DM member removal transaction`

### Task 3: WebSocket `epoch_revoked` names the successor

**Files:** modify `internal/websocket/hub.go` and `internal/websocket/hub_epoch_test.go`.

- [ ] **Step 1: Write failing tests.**
  - `TestHandleDMMessageRevokedEpochReportsLedgerSuccessor`: seed key epoch 1 and a ledger row `(1,2)` with no epoch-2 wraps. Send a WS DM message at `key_version=1`. Expect an `epoch_revoked` error whose `current_epoch == 2`.
  - `TestHandleDMMessageFenceUnderLockReportsEpochRevoked`: seed epoch 1 with no ledger row, so the pre-check passes. Insert the `(1,2)` row between the pre-check and the persist lock (use an existing hub test seam if one exists between `enforceDMEpoch` and `persistDMMessageWithExpiry`; otherwise add a nil-in-production hook field in the same style as the `dm` hooks). Expect `epoch_revoked` with `current_epoch == 2`, not `errMsgFailedSaveMessage`, and no stored message.
- [ ] **Step 2: Run** `go test -p 1 ./internal/websocket/ -run 'TestHandleDMMessageRevokedEpochReportsLedgerSuccessor|TestHandleDMMessageFenceUnderLock' -v`.
  Expected: FAIL (`current_epoch` 1, want 2; and the generic save error for the under-lock case).
- [ ] **Step 3: Implement.**
  - In `enforceDMEpoch`, replace the `MAX(key_version)` query (`:5823-5832`) with `keyrotation.IssuedDMEpoch(context.Background(), h.db, convUUID.String())`. Keep the fail-closed branch on error.
  - Extract the `epoch_revoked` reply into one helper used by the pre-check and by the persist caller (`:6058-6077`). In the caller, before the generic branch, handle `errors.Is(err, errDMKeyEpochRevoked)` with that helper.
- [ ] **Step 4: Run.** Expect PASS. Then `go test -p 1 ./internal/websocket/ -run 'Epoch' -v`, including `TestEnforceDMEpoch_CurrentEpochLookupFailureFailsClosed`.
- [ ] **Step 5: Commit.** `fix: report epoch_revoked with the ledger successor for DM socket sends`

### Task 4: Atomic rotation budget reservation

**Files:** modify `internal/channels/dm_rotation.go`; add the tests to `internal/channels/dm_rotation_fence_test.go` (new, package `channels`, internal test, so the unexported functions are reachable).

- [ ] **Step 1: Write failing tests** `TestReserveDMRotateBudget_*` with a real test Redis client and a client pointed at a closed port:
  - a missing key gives `reserved`, count 1, TTL about 24 h;
  - count 9 gives `reserved`, count 10;
  - count 10 gives `exhausted` with `retryAfter > 0`, and the count stays 10;
  - count 10 with no TTL gives `exhausted`, and the TTL is re-armed;
  - at count 9, 20 concurrent reservations give exactly one `reserved` and end at count 10;
  - `releaseDMRotateBudget` after a reservation returns the count to its start, and never takes it below 0;
  - a closed-port client gives `unavailable`; a nil client gives `unavailable`;
  - the zero value `dmRotationBudgetReservation{}` returns `errDMRotationBudgetUnavailable` from `unfencedRotationErr()` (nil means allowed).
- [ ] **Step 2: Run** `go test -p 1 ./internal/channels/ -run TestReserveDMRotateBudget -v`. Expected: `undefined: reserveDMRotateBudget`.
- [ ] **Step 3: Implement**:
  - `type dmRotationBudgetStatus int` with `dmRotationBudgetNotReserved` as the zero value (`iota`), then `reserved`, `exhausted`, `unavailable`. `type dmRotationBudgetReservation struct{ status dmRotationBudgetStatus; retryAfter time.Duration; key string }`.
  - One `redis.NewScript` Lua script: `INCR`; if above the limit, `DECR` and return the TTL; if the result is 1 or `TTL < 0`, `EXPIRE` 24 h. A second script for release: `DECR` only if the value is above 0.
  - `(h *Handler) reserveDMRotateBudget(ctx, key)` with a 250 ms timeout; `errors.Is(err, redis.Nil)` cannot occur for `INCR`, so any error means `unavailable`.
  - `(h *Handler) releaseDMRotateBudget(r dmRotationBudgetReservation)`: a no-op unless `r.status == reserved`; logs on error.
  - The errors `errDMRotationNotAuthorized`, `errDMRotationBudgetExhausted` (carrying `retryAfter`) and `errDMRotationBudgetUnavailable`.

  Delete `dmRotateBudgetExhausted` and `consumeDMRotateBudget` only in Task 5, together with their callers.
- [ ] **Step 4: Run.** Expect PASS.
- [ ] **Step 5: Commit.** `feat: reserve the DM rotation budget atomically`

### Task 5: Classify successor claims; authority and shared budget for unfenced claims

**Files:** modify `internal/channels/handlers.go`, `internal/channels/dm_rotation.go`, `internal/channels/dm_rotation_integration_test.go` and `internal/channels/dm_key_distribution_race_test.go`; extend `internal/channels/dm_rotation_fence_test.go` with integration cases (use `testhelpers.TestServer` in a `channels_test` file if HTTP-level helpers are needed: `dm_rotation_fence_integration_test.go`).

- [ ] **Step 1: Write failing tests.** Group: owner O (admin), member M, member R. All hold epoch 1.
  - `TestUnifiedDM_UnfencedClaimByMemberRefused`: M POSTs `/api/v1/e2ee/keys/<conv>` with `key_version:2`, wrapping all three. Expect 403 `errMsgRotationGroupAdminOnly`, no epoch-2 rows, and no ledger row.
  - `TestUnifiedDM_FencedClaimByMemberSucceeds`: O removes R (HTTP), then M claims 2, wrapping O and M. Expect 200, epoch-2 rows for O and M only, R has no epoch-2 row (AC4), and the budget key is absent.
  - `TestUnifiedDM_FencedClaimIncludingRemovedMemberStoresNoWrapForThem`: M's batch also includes R. Expect 200 and no R row at 2 (AC4).
  - `TestUnifiedDM_UnfencedClaimByAdminAndOneToOneAllowed`: admin non-creator gets 200; the 1:1 peer gets 200.
  - `TestDMRotationBudget_SharedAcrossRoutes`: set the counter to 9. O rotates through `rotate-key` (200, count 10). O's unified unfenced claim gets 429 with `Retry-After` (AC3).
  - `TestDMRotationBudget_FencedClaimNeitherCheckedNorSpent`: counter 10, remove R, M claims the fenced successor. Expect 200 and the counter still 10.
  - `TestDMRotationBudget_FencedClaimExemptForAnyReason`: seed ledger row `(1,2,'scheduled_rotation',NULL)` with no departure and the counter at 10. Non-admin M claims 2 through the unified route: 200, counter still 10. Repeat with an unreachable Redis client: 200.
  - `TestDMRotationBudget_UnfencedFailsClosedOnRedisFault`: a handler with an unreachable Redis client. O's unfenced claim gets 503 with nothing written, while a fenced claim and a current-epoch rewrap get 200.
  - `TestDMRotationBudget_RefusedAndFencedClaimsReleaseTheirSlot`: counter 5. M's refused unfenced claim (403), a claim refused for incompleteness (400), and M's fenced claim (200) each leave the counter at 5.
  - `TestDMRotationBudget_ConcurrentUnfencedClaimsCannotOvershoot`: counter 9. O claims `N+1` through the unified route while the admin A claims through `rotate-key`, both concurrently. Exactly one commits; the other gets 429 or a stale-claim 409; the counter ends at 10.
  - `TestDistributeDMKeys_ZeroValueReservationFailsClosed`: call `distributeDMKeys` directly with `dmRotationBudgetReservation{}` for an unfenced claim by O. Expect `errDMRotationBudgetUnavailable` and nothing written.
  - `TestRotateDMKey_FencedClaimDoesNotSpend`: O completes a fenced successor through `rotate-key`. Expect 200 and the counter unchanged.
- [ ] **Step 2: Run** `go test -p 1 ./internal/channels/ -run 'TestUnifiedDM_|TestDMRotationBudget_|TestRotateDMKey_FencedClaim' -v`. Expected: FAIL. In particular, the member claim succeeds today, and the budget is not shared.
- [ ] **Step 3: Implement.**
  - `dmDistributionBatch` gains `budget dmRotationBudgetReservation`. `dmDistributionOutcome` gains `unfencedRotation bool`. Both batch builders (`handlers.go:5092`, `dm_rotation.go:265`) must set `budget` from a caller argument; there is no default.
  - In `distributeDMKeysTx` `case successorClaim:` (`:5234`), after `admitDMSuccessorClaimTx`, when `previousVersion > 0`, read `fenced` on `tx` (spec §4.4 query). If unfenced:
    1. check `dmRotationAuthorityQuery(ctx, tx, conversationID, actorID)` (the query from `dm_rotation.go:199-214`, run on `tx`);
    2. map `budget.status`: `reserved` proceeds; `exhausted` gives the exhausted error; `unavailable` and the zero value give the unavailable error;
    3. set `outcome.unfencedRotation = true`.
  - `distributeDMKeys` (`:5091`) takes the reservation as a parameter and returns the outcome. Update its callers: the handler (`:4919`) and the 5 direct calls in `dm_key_distribution_race_test.go` (`:53`, `:116`, `:170`, `:215`, `:279`). Those tests exercise rewraps and initial epochs, so they pass the zero value and keep their assertions; if one of them reaches an unfenced successor claim, give it an explicit `reserved` value and say so in the test.
  - `DistributeUnifiedKeys` DM branch (`:4917-4925`): when `req.KeyVersion != nil`, `budget := h.reserveDMRotateBudget(ctx, "ratelimit:dm_rotate:"+contextID)` before `distributeDMKeys`. After it returns, `defer`-style: if `!(err == nil && outcome.unfencedRotation)`, call `releaseDMRotateBudget(budget)`. Without `key_version`, pass the zero value; an unfenced successor claim on that path would fail closed (503).
  - Add the test seam `afterDMSuccessorAdmitHook func(*sql.Tx)` to `Handler`, called right after `admitDMSuccessorClaimTx` when non-nil. It is nil in production, like `dm.Handler.afterUsersLockHook`.
  - `RotateDMKey`:
    - keep the pre-transaction `dmRotationAuthority` 403, because this route is manual by definition;
    - replace `:164-168` with `budget := h.reserveDMRotateBudget(...)` passed into `rotateDMKeyTx`;
    - replace the post-commit `consumeDMRotateBudget` (`:184`) with: release unless the rotation committed as unfenced;
    - delete `dmRotateBudgetExhausted` and `consumeDMRotateBudget`.
  - `keyDistributionErrorResponse` (`:3506`) maps:
    - `errDMRotationNotAuthorized` → 403 `errMsgRotationGroupAdminOnly`;
    - `errDMRotationBudgetUnavailable` → 503 `{"error":"Key rotation is temporarily unavailable"}`.

    The exhausted error is answered in the handlers with `middleware.RespondRateLimited(c, retryAfter, dmRotateLimit)`, because it needs the gin context.
  - Update the comments at `dm_rotation.go:156-163` and `channels/handlers.go:5310-5323` to the new budget and fence rules.
- [ ] **Step 4: Run** the Step 2 command (expect PASS), then `go test -p 1 ./internal/channels/`.
  - Adjust only those existing budget tests whose stated expectation changes (`TestDMRotateKeyRateLimitBlocks11th`, `TestRotateDMKey_RefusalsDoNotSpendTheConversationBudget`), plus the signature-only update in `dm_key_distribution_race_test.go`.
  - Keep their refusal-does-not-spend assertions.
  - Record each adjusted test in the PR body.
- [ ] **Step 5: Commit.** `feat: require owner or admin for unfenced group DM rotation and share one fail-closed budget`

### Task 6: `ValidateEpochs` covers DM conversations

**Files:** modify `internal/channels/handlers.go` (`:5636-5728`) and `internal/channels/handlers_integration_2_test.go`.

- [ ] **Step 1: Write failing tests.**
  - `TestValidateEpochs_DMRevocationReported`: ledger `(1,2)`; participant posts `{"dm_epochs":{conv:1}}`. Expect 200 with `dm_revocations[0] = {channel_id:conv, revoked_epoch:1, successor_epoch:2, reason:"member_removed"}`, and `access_lost` empty.
  - `TestValidateEpochs_DMNonParticipantOmitted`: expect 200 with `dm_revocations` empty and `access_lost` empty.
  - `TestValidateEpochs_EmptyBodyRejected`: `{}` gives 400.
  - `TestValidateEpochs_DMEntryCapEnforced`: 501 entries give 400.
  - `TestValidateEpochs_ChannelOnlyUnchanged`: an existing-shape request gets the same response as today. Leave `TestValidateEpochsAllPaths` untouched; it must keep passing.
- [ ] **Step 2: Run** `go test -p 1 ./internal/channels/ -run 'TestValidateEpochs' -v`. Expected: the DM-only tests FAIL with 400, because `epochs` is `binding:"required"`. (The binder does not reject unknown fields; a body with both maps would pass and ignore `dm_epochs`.)
- [ ] **Step 3: Implement.**
  - Request: `Epochs map[string]int json:"epochs"` and `DMEpochs map[string]int json:"dm_epochs"`.
  - Return 400 if both maps are empty, or if either exceeds `maxEpochValidationEntries`.
  - Canonicalize DM IDs as for channels.
  - Per DM ID: run a participant `EXISTS`, then the ledger row lookup `GREATEST(successor_epoch, issued)`.
  - Respond with `dm_revocations` (always present, `[]` when empty).
- [ ] **Step 4: Run.** Expect PASS for all `TestValidateEpochs*` tests.
- [ ] **Step 5: Commit.** `feat: report DM key-epoch revocations to reconnecting clients`

### Task 7: Race and offline-remainder coverage (AC1, AC5)

**Files:** extend `internal/dm/remove_member_fence_test.go` and `internal/channels/dm_rotation_fence_integration_test.go`.

- [ ] **Step 1: Write the tests.**
  - `TestRemovalFirstThenFencedClaim`: use `afterUsersLockHook` (`dm/handlers.go:1994`) to start M's unified claim of epoch 2 (wrapping O, M and R) while the removal holds its locks. The claim waits on the conversation lock. Expect: removal 200; ledger `(1,2,'member_removed')`; M's claim 200 as a fenced claim; R has no epoch-2 row; the budget counter is unchanged.
  - `TestUnfencedClaimFirstThenRemoval`: admin O claims epoch 2 (wrapping O, M and R). Use `afterDMSuccessorAdmitHook` to start O's removal of R while the claim holds the conversation lock. The removal waits. Expect: claim 200 as an unfenced rotation (counter +1); then removal 200 with ledger `(2,3,'member_removed')`; R's epoch-2 row exists (it was a participant at that commit) and R has no row above 2. A member M cannot be the first claimant in this ordering: with no fence yet, M's claim is unfenced and refused (covered by `TestUnifiedDM_UnfencedClaimByMemberRefused`).

    In both orderings, R holds no wrap above the newest fenced epoch.
  - `TestTwoConcurrentRemovalsOneFence`: two goroutines remove two different members. Expect exactly one ledger row per revoked epoch, and both participants gone.
  - `TestRemovalRacesUnfencedRotation`: O's `rotate-key` concurrent with R's self-leave. Same invariant as above.
  - `TestOfflineRemainderRecoversOnReconnect`: no WS clients. O removes R. M (offline at removal) sends at 1 over REST and gets 409 `epoch_revoked current_epoch=2`. `validate-epochs` with `dm_epochs` reports `(1→2)`. M claims 2 and gets 200. M sends at 2 and gets 201.
- [ ] **Step 2: Run** `go test -race -p 1 ./internal/dm/ ./internal/channels/ -run 'RemovalFirstThenFencedClaim|UnfencedClaimFirstThenRemoval|RemovalRacesUnfencedRotation|ConcurrentRemovals|OfflineRemainder' -count=5 -v`. Expected: PASS on all 5 runs. Any failure here is a real defect: fix the production code, not the assertion.
- [ ] **Step 3: Commit.** `test: cover group DM departure races and offline recovery`

### Task 8: Block reconciler fences; re-entry never hard-locks (spec §4.7, AC6)

**Files:** modify `internal/dmblock/dmblock.go`, `internal/dmblock/reconciler_notifications_test.go`, `internal/api/dmblock_wiring.go` (comment only); create `internal/dm/block_reentry_test.go` (package `dm_test`, `testhelpers.TestServer`, so the block, add, key and send routes run over HTTP).

- [ ] **Step 1: Write failing reconciler tests.**
  - `TestReconcilerRemovalFencesEpoch`: block-reconcile a group with a key at 1. Expect one row `(1,2,'user_blocked', NULL)`.
  - `TestReconcilerRemovalFencesSurvivingOneToOne`: the same for a 1:1 the reconciler leaves with one participant.
  - `TestReconcilerDeletedConversationWritesNoFence`: no survivor, so no conversation and no row.
  - Rewrite `TestReconcileDue_EmitsCommittedKeyRevocationCueWithoutPrematureLedger` (`reconciler_notifications_test.go:35-59`) as `TestReconcileDue_EmitsCueAfterCommittedFence`. Keep the cue and "no callback before commit" assertions. Replace the zero-row assertion with exactly one row `(1,2,'user_blocked')`. Record the changed expectation in the PR body.
- [ ] **Step 2: Run** `go test -p 1 ./internal/dmblock/ -run 'TestReconcilerRemoval|TestReconcilerDeleted|TestReconcileDue_EmitsCue' -v`. Expected: FAIL (0 rows).
- [ ] **Step 3: Implement.**
  - Confirm no import cycle first: `go list -deps ./internal/keyrotation | grep dmblock` must print nothing.
  - In `reconcileConversationTx`, after `reconcileNonEmptyConversationTx` (`:1168`), call `keyrotation.RecordDMFenceTx(ctx, tx, conversationID, removedStrings, "user_blocked", "")`, where `removedStrings` is the existing `removed` slice.
  - Update the comment at `dmblock_wiring.go:109-111`: the cue now follows a committed fence.
- [ ] **Step 4: Run** `go test -p 1 ./internal/dmblock/`. Expect PASS.
- [ ] **Step 5: Commit.** `feat: advance the key epoch when a block removes a DM participant`
- [ ] **Step 6: Write the re-entry tests** in `block_reentry_test.go`. "Unblock" is a fixture: no route exists (spec §1). The fixture removes the `blocked` friendship row after the reconciler has acknowledged the obligation (`dmblock.go:1519-1565`). Name it `unblockForTest` and comment that a future unblock route must keep these tests passing.
  - `TestBlockFenceUnblockReaddBothSidesShareEpoch`. Fixture: group with O (admin), M (member), B (member), all at epoch 1, all with public keys; O is friends with B and M, so the re-add passes `validateAddMemberTarget`.
    1. B blocks M (`POST /friends/M/block`); run `ReconcileDue`. Expect B gone, no B wraps, ledger `(1,2,'user_blocked')`.
    2. M sends at 1 and gets 409 `epoch_revoked current_epoch=2`. M claims 2 (fenced, non-admin) and gets 200.
    3. `unblockForTest`. Set the rotation budget counter to 10. O re-adds B (200).
    4. O's unfenced claim of 3 gets 429.
    5. B fetches the current key: 404 `NO_KEY_YET`, pending row present.
    6. M (non-admin) rewraps epoch 2 for B (`key_version:2`) and gets 200; the counter is still 10.
    7. B fetches key version 2. B sends at 2 and M sends at 2 (both 201). Each `GET` of messages returns both messages at `key_version 2`.
  - `TestReaddWhileFenceUnmintedCompletesFencedSuccessor`: as above, but M does not claim 2 before the re-add. B is rewrapped at 1, then its current-key fetch gets `REVOKED_EPOCH successor_epoch=2`. B (non-admin) claims 2, wrapping O, M and B, and gets 200. Both send at 2.
  - `TestStaleReaddedClientIsRefusedWithoutSideEffects`: after the re-add, B sends at 1 (409 `epoch_revoked`). B's claim of 3 gets the not-holder refusal with nothing written. The pending path then succeeds as in the first test.
  - `TestUnblockedOneToOneOpensFreshConversation`: B and M had a 1:1 at epoch 1. After block, reconcile and unblock (the fixture also restores the accepted friendship, so DM privacy admits the open), the open route (`OpenConversation`, `dm/handlers.go:564`) returns a new ID. Both establish epoch 1 there, send, and read.
- [ ] **Step 7: Run** `go test -p 1 ./internal/dm/ -run 'TestBlockFence|TestReaddWhileFence|TestStaleReadded|TestUnblockedOneToOne' -v`. Expected: PASS. A failure is a liveness defect: fix production code, not the assertion.
- [ ] **Step 8: Commit.** `test: cover DM re-entry after a block at the server's current epoch`

### Task 9: Successor completeness counts only participants with a public key

**Files:** modify `internal/channels/handlers.go` (`admitDMSuccessorClaimTx`, `:5414-5443`) and `dm_rotation_fence_integration_test.go`.

- [ ] **Step 1: Write failing tests.**
  - `TestFencedClaimSucceedsWithKeylessParticipant`: a group with one participant who has no `public_keys` row. After a removal, M's claim wraps only keyed participants and gets 200.
  - `TestClaimStillRefusedWhenKeyedParticipantOmitted`: 400 `missing:1`.
- [ ] **Step 2: Run** and confirm the first test FAILS with 400 `missing:1`.
- [ ] **Step 3: Implement.** Add `AND EXISTS (SELECT 1 FROM public_keys pk WHERE pk.user_id = dp.user_id)` to the participant query, matching `admitInitialDMEpochCompleteTx` (`:5453-5488`).
- [ ] **Step 4: Run** `go test -p 1 ./internal/channels/`. Expect PASS.
- [ ] **Step 5: Commit.** `fix: let a group DM successor skip participants that have no encryption key`

### Task 10: Erasure fences DM conversations (spec §4.8 steps 1-3, AC7)

**Files:** modify `internal/users/delete_account.go`, `internal/api/privacy_wiring.go`; create `internal/users/delete_account_key_fence_test.go` (package `users`, using `DeleteAccountForTest`, `delete_account_legacy_test.go:16`, and the proof-carrying path for the step-up case).

- [ ] **Step 1: Write failing tests.**
  - `TestEraseFencesParticipatedGroupDM`: U is a member (not creator) of a group at epoch 1. After erasure there is one row `(1,2,'account_erased',NULL)` and U has no participant row. A remaining member's REST send at 1 gets 409 `epoch_revoked current_epoch=2`. Their claim of 2 gets 200, and their send at 2 gets 201.
  - `TestEraseFencesPeerCreatedOneToOne`: the peer created the 1:1. One row; the peer claims 2 wrapping only itself (200) and sends at 2.
  - `TestEraseLeavesCreatedConversationsToTheCascade`: a group U created is gone, with no ledger row (positive control).
  - `TestEraseWithStepUpFailureWritesNoFence`: wrong password. No ledger row, U still a participant.
  - `TestEraseRollbackDiscardsFences`: force a failure after the fence step (fail `captureErasedSeats` through a test seam, or drop the audit insert target in a fixture). No ledger row, account present.
- [ ] **Step 2: Run** `go test -p 1 ./internal/users/ -run 'TestErase(Fences|Leaves|WithStepUp|Rollback)' -v`. Expected: FAIL (0 rows).
- [ ] **Step 3: Implement.**
  - `lockErasureConversations` (`:1217-1238`): query `SELECT id, created_by = $1 FROM dm_conversations WHERE created_by = $1 OR id IN (SELECT conversation_id FROM dm_participants WHERE user_id = $1) ORDER BY id FOR UPDATE`. Return the IDs not created by the account. Thread them to the fence step through `deleteAccountTx`.
  - New `fenceErasedDMConversationsTx(ctx, tx, userID, conversations)`, called between the staged-screenshot clear and `deleteIncompleteChannelsTx` (`:933`). Per conversation: `keyrotation.RecordDMFenceTx(ctx, tx, conv, []string{userID}, "account_erased", "")`. Collect `(conv, revoked)` where `revoked > 0`.
  - Add the collected cues to `committedAccountDeletion`. In `runPostCommitObligations` (`:711-732`) call a new `dmKeyRevoked func(conversationID string, revokedEpoch int, reason string)`, set by `SetDMKeyRevocationBroadcaster`. Skip it when the commit is unresolved.
  - `privacy_wiring.go`: wire it to `hub.BroadcastToDMParticipantsExceptContext` with the `key_revocation` shape that `dmblock_wiring.go:117-125` uses.
- [ ] **Step 4: Run** the Step 2 command, then `go test -p 1 ./internal/users/ ./internal/privacy/`. Expected: PASS.
- [ ] **Step 5: Commit.** `feat: advance DM key epochs when an account is erased`

### Task 11: Erasure fences non-owned server channels (spec §4.8 steps 4-6, AC7)

**Files:** modify `internal/users/delete_account.go`, `internal/api/privacy_wiring.go`, `internal/api/router.go`; extend `delete_account_key_fence_test.go` and `delete_account_lock_order_integration_test.go`.

- [ ] **Step 1: Verify the lock assumptions before writing code.** Report and stop if any check fails:
  - `serverChannelAuthorityTargetTx` (`rbac/authority_tx.go:505-515`) locks only `channels`, in the D16 order; it takes no advisory or `servers` lock.
  - `go list -deps ./internal/rbac | grep internal/users` prints nothing. If it prints something, declare the interface with types from `keyrotation` only and adapt in `api`.
  - How `members` announces a channel that `FenceKnownLossTx` deleted (`authority_tx.go:1025-1027`). Reuse that path, or feed those IDs into the erasure's `channel_deleted` fan-out (`delete_account.go:725-731`).
- [ ] **Step 2: Write failing tests.**
  - `TestEraseFencesNonOwnedServerChannels`: U is a member of server S (owner V) with a text channel at epoch e. After erasure there is one `key_revocations` row per S channel (successor e+1) and no U `server_members` row. V's send at e is refused with `epoch_revoked`.
  - `TestEraseDoesNotFenceOwnedServers`: S owned by U is gone, with no rows written for it.
  - `TestEraseRefusedWithoutChannelFencer`: fencer nil and a non-owned membership. The erasure errors, U and the membership remain, and there are no rows. With no non-owned membership, a nil fencer does not block.
  - `TestEraseChannelFenceRollsBackWithErasure`: as `TestEraseRollbackDiscardsFences`, for `key_revocations`.
  - In `delete_account_lock_order_integration_test.go`, two new lock-order tests:
    - `TestDeleteAccount_ConcurrentDMClaim_NoDeadlock`: erasure concurrent with a unified DM claim on a shared conversation;
    - `TestDeleteAccount_ConcurrentMemberRemoval_NoDeadlock`: erasure concurrent with a removal of another member from a shared server.

    Both finish within 5 s under `-race -count=5`, each in either order.
- [ ] **Step 3: Run** `go test -p 1 ./internal/users/ -run 'TestErase.*Server|TestEraseRefused|TestEraseChannel|TestDeleteAccount_Concurrent' -v`. Expected: FAIL.
- [ ] **Step 4: Implement.**
  - Interface `erasureChannelFencer` with `LockServerAuthorityChannelsTx`, `FenceKnownLossTx` and `CompleteChannelAuthorityMutationWithRotations`: the subset of `members/handlers.go:98-103`. Add `SetChannelKeyFencer` and `HasChannelKeyFencer`.
  - New `fenceErasedServerChannelsTx(ctx, tx, userID)`, called right after `fenceErasedDMConversationsTx` (as built, the final transaction's fallback; the job's batches fence the recorded channels first):
    1. read `SELECT server_id FROM server_members sm JOIN servers s ON s.id = sm.server_id WHERE sm.user_id = $1 AND s.owner_id <> $1 ORDER BY server_id` on `tx`;
    2. if the set is non-empty and the fencer is nil, return an error;
    3. per server: `LockServerAuthorityChannelsTx`, then delete the account's `server_members` row, then `FenceKnownLossTx(ctx, tx, server, userID, userID, channels)`.

    Collect `(server, channels, rotations, denied)`.
  - Post-commit, per server: `CompleteChannelAuthorityMutationWithRotations(ctx, server, channels, nil, rotations, denied)`. Skip it on an unresolved commit, as Task 10 does.
  - `privacy_wiring.go`: `account.SetChannelKeyFencer(authority)` with the same `rbac.Handler` that `members` gets. `router.go:476-488`: add `c.erasure.HasChannelKeyFencer()` to the boot guard.
- [ ] **Step 5: Run** Step 3, then `go test -race -p 1 ./internal/users/ ./internal/privacy/ ./internal/api/`. Expected: PASS.
- [ ] **Step 6: Commit.** `feat: advance server channel key epochs when an account is erased`

### Task 12: Server docs

- [ ] Update `docs/api/openapi.yaml`:
  - `/dm/conversations/{id}/rotate-key` (`:6564`): shared budget, fenced successors exempt, 503;
  - the unified `/e2ee/keys/{context_id}` POST: 403/429/503 for an unfenced DM claim;
  - `/e2ee/validate-epochs` (`:7867`): `dm_epochs`, `dm_revocations`, at least one map required.
- [ ] Update `docs/api/README.md:134` only if a count or summary changes.
  - the account erasure route: 500 when the channel fencer is unavailable.
- [ ] Add a `docs/threat-model.md` row or paragraph: group DM departure (leave, removal, block) and account erasure advance the key epoch server-side; the departed account keeps history only; re-entry after a block starts from the server's current epoch.
- [ ] Add a `CHANGELOG.md` "Unreleased" entry.
- [ ] Run the repo's OpenAPI lint/drift check if one exists (`ls .github/scripts | grep -i openapi`), and expect clean output.
- [ ] Commit: `docs: describe group DM departure epoch fence and rotation budget`

### Task 13: Server verification

- [ ] `cd services/control-plane && go build ./... && go vet ./...`. Expected: no output.
- [ ] `golangci-lint run ./...` (config `services/control-plane/.golangci.yml`). Expected: `0 issues.`
- [ ] `go test -race -p 1 ./internal/keyrotation/ ./internal/dm/ ./internal/dmblock/ ./internal/channels/ ./internal/websocket/ ./internal/users/ ./internal/privacy/ ./internal/api/`. Expected: `ok` for each package.
- [ ] `go test -p 1 ./...`. Expected: all `ok`.

### Task 19: Erasure fence worst-case measurement (spec OQ-8)

**Files:** `internal/users/delete_account_fence_scale_integration_test.go` (new).

- [ ] **Step 1: Write the measuring test**, skipped under `-short`. Two fixtures: realistic (N=20 servers, M=50 channels each) and stress (N=100, M=500, the per-server maximum, `channels/handlers.go:207`). The account is a non-owner member of every server, each channel at epoch 1. The first version, `TestEraseFenceWorstCase`, timed the single-transaction fence step and sampled `pg_locks` from a second connection; it was deleted when the job landed. `TestEraseJobScale` replaces it: it runs the whole job and reports the request transaction, each enumeration chunk and fence batch, and the total job time.
- [ ] **Step 2: Assert** the spec OQ-8 limits on the job path: the request transaction under 500 ms realistic and 2 s stress, and every enumeration chunk and fence batch under 2 s. Log the measured figures in the PR body.
- [ ] **Step 3: Decide.** If both pass, no code change and the single transaction stays. If either fails, implement the spec OQ-8 batching for the server-channel fence (`fenceErasedServerChannelsTx`): batches of 10 servers, each its own committed transaction, then a final transaction that re-fences leftovers and deletes the account. Add `TestEraseBatchFailureKeepsAccount` (a fault injected in batch 2 leaves the account row present, batch 1 committed, a retry completes) and `TestEraseBatchEveryFenceCommitsBeforeAccountDelete`.
- [ ] **Step 4: Run** `go test -race -p 1 ./internal/users/ -run 'TestEraseJobScale|TestErasureJob|TestErasureWorker' -v`. Expected: PASS.
- [ ] **Step 5: Commit.** `test: measure erasure fence cost and batch past the threshold`
- **Status 2026-12-11.** Step 1 measured both cases over the threshold (spec OQ-8, Measured). The lead chose 50-channel batches run by a background job with the request returning 202; that replaces Step 3's 10-server batches. It waits on the set-based fence in the RBAC authority coordinator and on the open design points listed in spec OQ-8.
- **Status 2026-12-11, decided and built.** The set-based fence landed (`fenceDepartedNonMemberTx`, `RecordKeyRevocationsAndPurgeUsersBatchTx`). The erasure job landed as spec OQ-8 "Decided" records: migration 000235, `internal/users/delete_account_job.go`, the worker started in `router.go`, and the 202 `erasure_in_progress` response. Tests: `TestErasureJobFencesInBatchesAndDeletesAccountLast`, `TestErasureJobResumesAfterMidJobFailure`, `TestErasureJobAudienceCoversServersLeftInEarlierBatches`, `TestErasureWorkerResumesALapsedJob`, `TestErasureJobDisabledAccountCannotLogInOrRefresh`; `TestEraseJobScale` reports per-batch lock hold and total job time.

### Task 14: Desktop successor wraps skip keyless participants (D10)

**Files:** `desktop/src/renderer/hooks/messaging/useWebSocket.ts` (`:222-286`), `desktop/tests/unit/hooks/useWebSocket.extended.test.ts`.

- [ ] **Step 1: Write failing tests.**
  - `DM rotation proceeds when a participant has no public key`: the POST omits that participant and still fires.
  - `DM rotation proceeds when a listed participant was erased`: the local list still names a user whose key fetch returns nothing (spec §4.8 step 3). The POST wraps for the others.
  - `DM rotation still skips when no participant key was fetched`.
- [ ] **Step 2: Run** `npx vitest run tests/unit/hooks/useWebSocket.extended.test.ts -t 'DM rotation'`. Expected: the first two FAIL.
- [ ] **Step 3: Implement.** Proceed when `keys.size > 0`. Treat `missing` as keyless rather than as an abort. Keep the version-completeness guard (`versions.size === keys.size`) for the recipients that have keys. The server refuses a batch that omits a keyed participant (400), so a transient fetch miss fails closed.
- [ ] **Step 4: Run.** Expect PASS.
- [ ] **Step 5: Commit.** `fix: rotate group DM keys when a participant has no encryption key`

### Task 15: Desktop, rotate action for admins

**Files:** `desktop/src/renderer/components/DirectMessages/DMConversationContextMenu.tsx` (`:47`), `desktop/tests/unit/components/DirectMessages/DMConversationContextMenu.test.tsx`.

- [ ] **Step 1: Write failing tests** next to the existing cases (`:84-103`):
  - `shows Rotate Encryption Key for group DM when user is an admin but not the creator`;
  - `hides Rotate Encryption Key for group DM when user is a member`.

  The existing "hides ... when user is not creator" case must give the user role `member` so that its intent is unchanged.
- [ ] **Step 2: Run** `cd desktop && npx vitest run tests/unit/components/DirectMessages/DMConversationContextMenu.test.tsx`. Expected: the admin test FAILS.
- [ ] **Step 3: Implement.** `const isGroupAdmin = conversation.participants.find((p) => p.userId === currentUserId)?.role === 'admin';` and `const canRotateKey = !conversation.isGroup || conversation.createdBy === currentUserId || isGroupAdmin;`
- [ ] **Step 4: Run.** Expect PASS.
- [ ] **Step 5: Commit.** `feat: offer group DM key rotation to group admins`

### Task 16: Desktop, DM epochs on reconnect

**Files:** `desktop/src/renderer/hooks/messaging/useWebSocket.ts` (`:75-156`), `desktop/tests/unit/hooks/useWebSocket.extended.test.ts`.

- [ ] **Step 1: Write failing tests.**
  - `posts DM epochs in a separate validate-epochs request`: with one channel and one DM conversation cached, expect two POSTs; the second body is `{ dm_epochs: { [convId]: 1 } }`.
  - `dispatches e2ee-key-rotation for each dm_revocations entry`: the event detail is `{ channelId: convId, newEpoch: 2, reason: 'member_removed' }`, and `invalidateChannelKey(convId)` is called.
  - `a rejected DM batch does not affect channel handling`: the channel POST returns 200 with a revocation and the DM POST returns 400. The channel rotation is still dispatched, with no throw.
  - `validates DM epochs when no channel key is cached`: DM keys only. Expect exactly one POST, the DM-only body, and a rotation dispatched for its `dm_revocations` entry.
  - `a failed channel batch does not stop DM validation`: the channel POST returns 429 (then a separate case with 500). The DM POST is still sent and its revocation dispatched.
  - `sends no DM request when no DM key is cached`.
  - `a stale generation stops both parts`: bump the generation mid-run; neither part dispatches.
- [ ] **Step 2: Run** `npx vitest run tests/unit/hooks/useWebSocket.extended.test.ts`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Do **not** append DM work after the channel loop: the early returns at `:87` (no channel epochs) and `:108-111` (non-OK channel batch) would skip it.
  - Capture the generation, auth generation and server selection once in `validateEpochsOnReconnect` and build `validationIsCurrent`.
  - Move the existing channel body into `validateChannelEpochs(validationIsCurrent)`. Its early returns now end only that function.
  - Add `validateDMEpochs(validationIsCurrent)`: build `dmEpochs` from `useDMStore.getState().conversations`, keeping `e2eeService.getCurrentKeyVersion(c.id) > 0`; return if empty; batch with `maxEpochsPerValidationRequest` and post `{ dm_epochs }`; on non-OK, log at debug level and return; read `dm_revocations` and, for each entry, invalidate the key and dispatch the rotation as at `:127-147`. Do not touch `access_lost` for DMs.
  - Run both with `await Promise.allSettled([validateChannelEpochs(...), validateDMEpochs(...)])`.
- [ ] **Step 4: Run.** Expect PASS.
- [ ] **Step 5: Commit.** `feat: check cached DM key epochs on reconnect`

### Task 17: Desktop removal purge regression and verification

- [ ] Add a regression test next to the existing `dm_participant_removed` cases: `self-removal revokes the cached conversation key`. Emit `dm_participant_removed` for the current user and expect `e2eeService.revokeChannelAccess(convId)` (`dmStore.ts:47-52`). This pins the "no stale side" premise of spec §4.7. It should pass on first run. If it fails, stop and report: §4.7 step 5 then needs a production fix.
- [ ] `cd desktop && npm run typecheck && npm run lint && npx vitest run tests/unit/components/DirectMessages tests/unit/hooks`. Expected: no type or lint errors, and all tests pass.
- [ ] Visual check (org rule): run the app, open a group DM context menu as an admin non-creator and as a member, in every shipped theme, and attach the captures to the Desktop PR.
- [ ] Add a Desktop `CHANGELOG.md` entry, then commit `docs: note group DM rotation and reconnect epoch changes`.

### Task 18: Desktop, block dialog copy matches what exists (spec OQ-7)

**Files:** `desktop/src/renderer/components/DirectMessages/ConversationList.tsx` (`:1371`), `desktop/tests/unit/components/DirectMessages/ConversationList.test.tsx` (Block flow, `:2769-2808`).

- [ ] **Step 1: Verify.** `grep -rni unblock desktop/src` shows only this string, and the friends routes have no unblock route. Report and stop if an unblock path exists.
- [ ] **Step 2: Edit** the `message` prop. From: `They will no longer be able to send you friend requests, DM you, or see your profile. You can unblock them later from Settings.` To: `They will no longer be able to send you friend requests, DM you, or see your profile.`
- [ ] **Step 3: Tests.** No test or snapshot asserts the string (the Block flow matches the title and the `Block` button only). Add `Block confirmation does not promise an unblock`: open the modal and expect `queryByText(/unblock/i)` to be null.
- [ ] **Step 4: Run** `cd desktop && npx vitest run tests/unit/components/DirectMessages/ConversationList.test.tsx`. Expected: PASS.
- [ ] **Step 5: Commit.** `fix: block dialog no longer promises an unblock option`

## Ship order

1. The control-plane PR merges first. Desktop's DM-only `dm_epochs` request against an older server gets a 400 (the older server requires `epochs`). The 400 is scoped to the DM batches, and channel validation runs independently.
2. The Desktop PR follows.

## Review focus

1. **Lock order.**
   - The fence insert runs after the conversation `NO KEY UPDATE` lock in the removal and reconcile transactions. Its trigger's `FOR SHARE` on the same row must not create a new wait edge against `distributeDMKeysTx`'s `FOR UPDATE`.
   - Erasure: no new lock precedes the users lock. Participated conversations are locked `FOR UPDATE` in ID order after it, like the created ones today. Each non-owned server's channels are locked in the D16 order before `deleteIncompleteChannelsTx`. No server visibility lock is taken.
   - The explicit `server_members` delete runs after the presence capture (`delete_account.go:854`), never before it.
2. **Classification soundness.** `fenced` must match `(revoked_epoch=prev, successor_epoch=claimed)` exactly. An unrelated old row must never authorize a member's discretionary rotation.
3. **Budget.**
   - No Redis call inside a transaction.
   - Reservation is atomic; every path that does not commit an unfenced rotation releases its slot.
   - The zero-value reservation fails closed.
   - Refusals never spend.
   - Fenced claims are never blocked by an exhausted or unavailable budget.
4. **Departed exclusion.** No code path stores a wrap at an epoch above the fence for a non-participant (AC4).
5. **Liveness.**
   - After a departure, a group with at least one Desktop holder always reaches a usable successor (Tasks 9, 14).
   - A re-entering user always reaches the server's current epoch through a current-epoch rewrap, with no admin or budget (Task 8).
6. **Erasure fence order.** Every fence commits before the users delete or with it: the job's channel batches commit first, and the final transaction's DM fences and fallback channel fences (`fenceErasedServerChannelsTx`) roll back with the delete. A failed batch leaves the account disabled and the job queued for the worker, which logs `Account erasure job keeps failing` at Error from the 12th attempt. A nil fencer refuses an erasure that has a non-owned server membership. Post-commit cues are best effort; the ledger is authoritative.
