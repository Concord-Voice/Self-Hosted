# Channel-key VIEW enforcement: invite-join key requests — Implementation Plan (Concord-Voice/Security#67)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Invite join and auto-enroll create pending key requests only for channels the user can view, under the server visibility lock. `key_needed` reaches only channel viewers. Every one of the nine channel-key paths has a deny-case regression test.

**Architecture:** Add a transaction form of the resolver's batch visibility read. Invite join and auto-enroll take `rbac.LockServerVisibilityCapture` first, re-read visibility inside the transaction, and insert only visible rows. Invite join then sends one view-authorized `key_needed` per inserted channel. Everything else is tests and docs.

**Tech Stack:** Go 1.27 (`services/control-plane`), `database/sql` on PostgreSQL, Redis, gin, the in-repo websocket hub. No new third-party API is used, so Context7 has nothing to fetch (`context.WithoutCancel` is stdlib).

**Spec:** `docs/superpowers/specs/2026-11-28-security-67-invite-key-requests-design.md` (approved at `b2f8dd47`).

## Global Constraints

- Paths under `internal/` are relative to `services/control-plane/`. Run Go commands from `services/control-plane`.
- Tests use real Postgres and Redis with `-race` (`.claude/rules/domains/tests.md`): `DATABASE_URL=… REDIS_URL=… go test -race ./internal/<pkg>/ -run '<Name>' -count=1`.
- Do not edit `internal/rbac/authority_tx.go`, `override_*`, `role_gates.go`, `types.go`, the override handlers in `internal/rbac/handlers.go`, or `internal/voice`. SH#452 and Security#71 own those files. Calling `rbac.LockServerVisibilityCapture` and `FilterVisibleUserIDsForChannelTx` is fine.
- `LockServerVisibilityCapture` must be the transaction's first statement.
- Post-commit invite work uses `context.WithoutCancel(parent)` plus `context.WithTimeout(…, 5*time.Second)`.
- `key_needed` payload: `{"server_id", "user_id", "channel_ids": [<one id>]}`. The shape is unchanged.
- No migration.
- Commits: bare `type:` prefix (no scope). End with the `Co-Authored-By` trailer. Self-Hosted is public: no private-repo issue numbers, links or competitor names in code, comments, commits or docs. `Concord-Voice/Security#67` is fine.
- A test that fails against unchanged `main` behaviour on paths 1, 2, 4-7 or 9 is a NEW FINDING. Stop and report it; do not fix it in this branch.

## Review Focus

1. **Joiner can view no channel at all** (every channel denied). Expect join 200, zero pending rows and zero frames. → Task 2, `TestJoinKeyRequests_NoVisibleChannels`.
2. **The everyone role carries Administrator.** The joiner sees every channel, including one with a channel deny. → Task 1 differential cases.
3. **Many channels.** No per-channel database statement. Joining a 30-channel server runs a constant number of statements. → Task 2, `TestJoinKeyRequests_ConstantStatementCount`.
4. **Rejoin after leave.** Rows and frames are created again, because removal purged the old rows. → Task 2, `TestJoinKeyRequests_RejoinAfterLeave`.
5. **A channel that is not in the joined server but is in the resolver result** (defence in depth). The `server_id` predicate keeps it out. → Task 2, `TestCreatePendingKeyRequests_ForeignChannelIgnored`, which calls the insert helper directly with a foreign ID.

---

### Task 1: Transaction form of the batch visibility read, plus differential test

**Files:**
- Modify: `internal/rbac/resolver.go` (`rowQuerier` near `:73`, `visibleChannelIDs` `:808`, `queryChannelIDs` `:1048`, and their callers `GetVisibleChannelIDs`, `GetReadableChannelIDs`, `allVisibleChannelIDs`)
- Test: `internal/rbac/visible_channels_tx_integration_test.go` (new)

**Interfaces:**
- Produces: `func (r *Resolver) GetVisibleChannelIDsTx(ctx context.Context, tx *sql.Tx, serverID, userID string) ([]string, error)`. It returns exactly what `GetVisibleChannelIDs` returns, read on `tx`.
- Internal: `type channelIDQuerier interface { QueryRowContext(...) *sql.Row; QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) }`. `visibleChannelIDs(ctx, q channelIDQuerier, serverID, userID, alsoRequired)` and `queryChannelIDs(ctx, q channelIDQuerier, wrapMsg, query, args...)` take it. Existing callers pass `r.db`. No exported signature changes.

- [ ] **Step 1: Write the failing tests**

`TestGetVisibleChannelIDsTx_MatchesPoolRead`: on a server with one visible and one denied text channel, `GetVisibleChannelIDsTx` inside a `BeginTx` equals `GetVisibleChannelIDs` (same sorted IDs).

`TestVisibleChannelIDs_AgreesWithViewerFilter`: a table of actor setups, each run on a text channel, a voice channel and the voice channel's linked text channel:
- owner;
- member whose role holds `PermAdministrator`, with a channel deny of the view bit on all three channels;
- role allow;
- role deny;
- user allow;
- user deny;
- role deny plus user allow.

For each case, assert that `contains(GetVisibleChannelIDs(server, user), ch)` equals `contains(FilterVisibleUserIDsForChannelFresh(server, ch, []string{user}), user)`. Invalidate the permission cache after direct-DB override writes, as `internal/channels/handlers_test.go:735-741` does.

- [ ] **Step 2: Run them to verify they fail**

Run: `go test -race ./internal/rbac/ -run 'TestGetVisibleChannelIDsTx_MatchesPoolRead|TestVisibleChannelIDs_AgreesWithViewerFilter' -count=1`
Expected: build failure, `GetVisibleChannelIDsTx` undefined. (The differential test may pass on its own once the build succeeds. That is expected: it pins the agreement.)

- [ ] **Step 3: Thread `channelIDQuerier` through `visibleChannelIDs` and `queryChannelIDs`, and add `GetVisibleChannelIDsTx`**

Replace every `r.db.` call inside those two functions with `q.`. Keep `rowQuerier` unchanged for its other users.

- [ ] **Step 4: Run the rbac package**

Run: `go test -race ./internal/rbac/ -count=1`
Expected: PASS, with no change in other tests.

- [ ] **Step 5: Commit**

```bash
git add internal/rbac/resolver.go internal/rbac/visible_channels_tx_integration_test.go
git commit -m "feat: read visible channel IDs inside a transaction"
```

### Task 2: Invite join creates key requests only for visible channels

**Files:**
- Modify: `internal/invites/handlers.go` (`createPendingKeyRequests` `:266-309`, call site `:499`, comment `:476`)
- Create: `internal/invites/join_key_requests_test.go`, holding the integration tests below and a test-local `frameTap` observer copied from the pattern in `internal/channels/expiration_pinned_frames_test.go:55-175`

**Interfaces:**
- Consumes: `(*rbac.Resolver).GetVisibleChannelIDsTx` (Task 1); `rbac.LockServerVisibilityCapture(ctx, tx, serverID) error`; `(*websocket.Hub).BroadcastToServerChannelViewAuthorizedContext(ctx, serverID, channelID uuid.UUID, msg OutgoingMessage) bool`.
- Produces:
  - `const pendingKeyRequestTimeout = 5 * time.Second`;
  - `func (h *Handler) createPendingKeyRequests(parent context.Context, serverID, userID string)`;
  - `func insertVisiblePendingKeyRequests(ctx context.Context, tx *sql.Tx, serverID, userID string, channelIDs []string) ([]string, error)`, which runs the one `INSERT … SELECT … WHERE c.server_id = $2 AND c.id = ANY($3) … RETURNING channel_id`.

- [ ] **Step 1: Write the failing tests**

- `TestJoinKeyRequests_OnlyVisibleChannels`: a server with text channels A and B, where B has an everyone-role deny of `PermViewTextChannels`. Join via invite → pending rows for A only.
- `TestJoinKeyRequests_VoiceDenyKeepsLinkedText`: deny `PermViewVoiceChannels` on voice channel V. After the join, the pending rows hold V's linked text channel and not V.
- `TestJoinKeyRequests_FramesReachViewersOnly`: tap the joiner (connected before the join), a viewer of A (who is denied B) and a non-viewer of A and B. After the join, the viewer receives exactly one `key_needed` and its `channel_ids` equals `[A]`. The non-viewer receives none. No captured frame anywhere contains B's ID. Settle the taps for 500 ms before asserting absence.
- `TestJoinKeyRequests_NoVisibleChannels`: every channel denied → 200, zero rows, zero frames.
- `TestJoinKeyRequests_ConstantStatementCount`: use the `internal/testhelpers/stmthook` seam. Joining a 30-channel server and a 3-channel server runs the same number of statements inside `createPendingKeyRequests`.
- `TestJoinKeyRequests_RejoinAfterLeave`: join, leave, rejoin → rows exist again, and a viewer frame arrives on the rejoin.
- `TestCreatePendingKeyRequests_CancelledParentStillInserts`: call `h.createPendingKeyRequests` directly with an already-cancelled parent context → rows created.
- `TestCreatePendingKeyRequests_VisibilityFailureCreatesNothing`: rename `channel_permission_overrides` for the duration of the call (pattern at `internal/channels/handlers_test.go:2345`, restored in `t.Cleanup`) → zero rows, zero frames.
- `TestCreatePendingKeyRequests_WaitsForConcurrentViewRemoval`: a second transaction takes `LockServerVisibilityCapture` and inserts a deny override for channel A. Start `createPendingKeyRequests` in a goroutine, confirm it is blocked, then commit the second transaction → no row for A.
- `TestCreatePendingKeyRequests_ForeignChannelIgnored`: `insertVisiblePendingKeyRequests` with another server's channel ID in `channelIDs` returns nothing and inserts nothing.
- The existing `TestJoinServerE2EEKeyRequestsCreated` must stay green.

- [ ] **Step 2: Run them to verify they fail**

Run: `go test -race ./internal/invites/ -run 'TestJoinKeyRequests|TestCreatePendingKeyRequests' -count=1`
Expected: build failure (the new signature). After the signature compiles but before the logic is in, `OnlyVisibleChannels`, `FramesReachViewersOnly` and `NoVisibleChannels` FAIL.

- [ ] **Step 3: Implement `createPendingKeyRequests` and `insertVisiblePendingKeyRequests`**

Order:
1. Detach and bound the context.
2. Return if the resolver is nil (fail closed).
3. `BeginTx`, `LockServerVisibilityCapture`, `GetVisibleChannelIDsTx`, insert, then scan with errors checked plus `rows.Err()`, then commit.
4. On any error: roll back, log one line with no channel IDs, and return.
5. After commit, call the per-channel view-authorized broadcast with the bounded context.

Update the call at `:499` to pass `c.Request.Context()`. Rewrite the comment at `:476` so it states the joiner's key fetch auto-enrolls as the recovery path.

- [ ] **Step 4: Run the invites package**

Run: `go test -race ./internal/invites/ -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/invites/handlers.go internal/invites/join_key_requests_test.go
git commit -m "fix: create join key requests only for channels the joiner can view"
```

### Task 3: Auto-enroll inserts under the visibility lock

**Files:**
- Modify: `internal/channels/handlers.go` (`enrollPending` `:3700-3720` and its channel caller in `getChannelKeyResponse` `:3949`)
- Test: `internal/channels/enroll_pending_lock_test.go` (new)

**Interfaces:**
- Consumes: `rbac.LockServerVisibilityCapture`; `(*rbac.Resolver).FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, channelID string, candidates []string) ([]string, error)`.
- Produces: `func (h *Handler) enrollPendingChannel(ctx context.Context, channelID, userID string) (inserted bool, err error)`. It reads `server_id` on the pool, then `BeginTx`, the lock, the one-user viewer filter, and `ExecContext` insert only when the user is still a viewer, then commit. A nil resolver fails closed (no insert). `enrollPending` keeps the DM branch, and both branches now return the `RowsAffected` error instead of discarding it.
- `RequestRewrap`'s channel enroll (`enrollChannelRewrap`) moves under the lock too: its channel insert runs through `enrollPendingChannel` on the request context, the response is unchanged and the DM branch is not changed. Test: `TestRequestRewrap_WaitsForConcurrentViewRemoval`.

- [ ] **Step 1: Write the failing tests**

- `TestAutoEnroll_DeniedMemberGetsNoPendingRow`: a member with a channel view deny GETs unified keys for the channel → no `pending_key_requests` row. Control: an allowed member without a wrap gets one.
- `TestAutoEnroll_WaitsForConcurrentViewRemoval`: a second transaction holds `LockServerVisibilityCapture` and inserts a deny for the member. Call `enrollPendingChannel` in a goroutine, confirm it is blocked, commit → `inserted == false` and no row.

- [ ] **Step 2: Run them to verify they fail**

Run: `go test -race ./internal/channels/ -run 'TestAutoEnroll_' -count=1`
Expected: build failure on `enrollPendingChannel`. With a stub, `WaitsForConcurrentViewRemoval` FAILS (a row is inserted).

- [ ] **Step 3: Implement `enrollPendingChannel` and route the channel branch of `getChannelKeyResponse` through it with `c.Request.Context()`**

- [ ] **Step 4: Run the channels package**

Run: `go test -race ./internal/channels/ -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/channels/handlers.go internal/channels/enroll_pending_lock_test.go
git commit -m "fix: auto-enroll key requests under the visibility lock"
```

### Task 4: Deny-case tests for unified fetch and epoch validation (paths 2 and 5)

**Files:**
- Test: `internal/channels/hidden_key_paths_test.go` (new; reuse `setupEncryptedChannel` from `internal/channels/handlers_test.go`)

- [ ] **Step 1: Write the tests**

- `TestGetUnifiedKeys_HiddenChannelMatchesUnknownContext`: a denied member's GET for the hidden channel and a GET for a random UUID return identical status, body bytes and response headers (ignore `Date`). No pending row for the denied member.
- `TestValidateEpochs_HiddenChannelOnlyAccessLost`: insert a `key_revocations` row on the hidden channel. A denied member POSTs `{"epochs": {hidden: 1, random: 1}}` → both IDs in `access_lost`, and the response contains no `revoked_epoch`, `successor_epoch` or `reason` for either. The control member with VIEW gets the revocation entry.

- [ ] **Step 2: Run them**

Run: `go test -race ./internal/channels/ -run 'TestGetUnifiedKeys_HiddenChannelMatchesUnknownContext|TestValidateEpochs_HiddenChannelOnlyAccessLost' -count=1`
Expected: PASS against unchanged code. A failure is a NEW FINDING: stop and report it.

- [ ] **Step 3: Commit**

```bash
git add internal/channels/hidden_key_paths_test.go
git commit -m "test: pin hidden-channel parity on unified key fetch and epoch validation"
```

### Task 5: Verify paths 1, 4, 6, 7 and 9, and add the planted-row and missing deny cases

**Files:**
- Test: `internal/channels/hidden_key_paths_test.go` (from Task 4), plus `internal/rbac/handlers_integration_test.go` only if path 9 lacks a deny case

- [ ] **Step 1: Verify the existing tests and record them**

Run: `go test -race ./internal/channels/ -run 'TestGetChannelKeys_HiddenChannelDeniedToMember|TestRequestRewrap_HiddenChannelDeniedMemberNoOracle|TestDistributeChannelKeys_SkipsNoViewTarget|TestDistributeUnifiedKeys_HiddenChannelNoViewNoOracle|TestDistributeChannelKeys_ExplicitVersionDoesNotRevealHiddenChannel|TestPendingKeys_' -count=1`
Expected: PASS. Read each test and note in the PR body whether it plays a channel-level deny or only a non-member.

- [ ] **Step 2: Add the planted-row tests**

- `TestPendingKeys_PlantedDeniedRequesterHidden`: insert a pending row directly for a member who has a channel deny. An allowed caller's `GET` of pending key requests does not list it.
- `TestDistributeChannelKeys_PlantedDeniedRequesterSkipped`: same planted row. An owner's distribution that names the denied member writes no `channel_keys` row for them.

- [ ] **Step 3: Path 9**

Search `internal/rbac/handlers_integration_test.go` and `authority_tx_test.go` for a test that writes a channel view deny through the override route and asserts both `channel_keys` and `pending_key_requests` are purged and a `key_revocations` row is recorded. If none exists, add `TestUpsertChannelOverride_ViewDenyPurgesKeysAndPending` there. Edit only the test file.

- [ ] **Step 4: Wiring**

Confirm `internal/testhelpers/testserver.go:157` builds the router with `api.NewRouter`, and that `internal/api/router.go:1131,1163` pass the shared `rbacResolver`. If both hold, the path 6 and 7 deny tests already run through production wiring. Record that in the PR body; no new test. If either does not hold, stop and report it.

- [ ] **Step 5: Run and commit**

Run: `go test -race ./internal/channels/ ./internal/rbac/ -count=1`
Expected: PASS.

```bash
git add internal/channels/hidden_key_paths_test.go internal/rbac/handlers_integration_test.go
git commit -m "test: pin key-path denials for planted requests and VIEW loss"
```

### Task 6: Docs and changelog

**Files:**
- Modify: `docs/api/openapi.yaml` (`key_needed` row near `:20428`), `docs/architecture.md` (join sequence near `:1631-1633` and `:2082-2084`), `CHANGELOG.md` (prerelease section)

- [ ] **Step 1: Edit the docs**

- openapi: `key_needed` is delivered only to members who can view the named channel, and carries one channel per event.
- architecture: "Create pending_key_requests rows" becomes "Create pending_key_requests rows for channels the joiner can view".
- changelog: one line on the fix.

- [ ] **Step 2: Commit**

```bash
git add docs/api/openapi.yaml docs/architecture.md CHANGELOG.md
git commit -m "docs: describe view-scoped key requests on invite join"
```

### Task 7: Branch verification

- [ ] **Step 1: Run the full affected suites**

Run: `go test -race ./internal/rbac/ ./internal/invites/ ./internal/channels/ ./internal/websocket/ -count=1`
Expected: PASS.

- [ ] **Step 2: Run lint and vet**

Run: `go vet ./... && golangci-lint run ./internal/rbac/... ./internal/invites/... ./internal/channels/...`
Expected: no new findings.

- [ ] **Step 3: Check coverage on new code**

Run: `go test -race -coverprofile=/tmp/c67.out ./internal/invites/ ./internal/channels/ ./internal/rbac/ -count=1`, then check the changed functions with `go tool cover -func=/tmp/c67.out`.
Expected: at least 80% on `createPendingKeyRequests`, `insertVisiblePendingKeyRequests`, `enrollPendingChannel` and `GetVisibleChannelIDsTx`.

- [ ] **Step 4: Check the diff stays in scope**

Run: `git diff --stat origin/main...HEAD`
Expected: only the files named in Tasks 1-6 plus the spec and plan. Nothing under the files listed in Global Constraints.
