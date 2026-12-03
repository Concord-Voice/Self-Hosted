# Channel-key VIEW enforcement: invite-join key requests — Design

- **Status:** short design (a small change). Approach A was chosen on 2026-11-28. This revision folds in the architect review of 2026-11-28 (verdict REVISE, no blockers).
- **Base:** `origin/main` @ `65799616`.
- **Stacking:** this work does not overlap SH#452 or the follow-on SBAC delegation work (both confirmed on 2026-11-28). It merges after their PRs and rebases as each one lands. It calls `rbac.LockServerVisibilityCapture` and does not edit it. If it ever needs a migration, it takes the next free number after the delegation work's.
- **Paths:** paths under `internal/` are relative to `services/control-plane/`.

## Intent

Channel-key access must match effective channel VIEW. A member who cannot view a channel must not fetch, request, receive or validate its keys, and must not learn the channel exists from key traffic. The issue lists nine key paths. Eight are already gated by the CV-CAN-005 and VULN-079 work on `main`. This change closes the ninth, invite join, and the stale-row race it shares with auto-enroll. It then gives every one of the nine paths a regression test written as the attack it blocks, so later refactors cannot reopen any of them silently.

## Current state, path by path (origin/main)

| # | Path | Gate today | State |
|---|---|---|---|
| 1 | `GetChannelKeys` (`internal/channels/handlers.go:2319`) | `channelKeyAccess`, 403 without VIEW | closed; tested (`TestGetChannelKeys_HiddenChannelDeniedToMember`) |
| 2 | `GetUnifiedKeys` (`:3648`) | `channelKeyAccess`; no VIEW falls through to the DM branch, which returns 404 | closed; **no test** |
| 3 | auto-enroll (`getChannelKeyResponse` `:3949`, insert `:3714`) | reached only past path 2's gate, but the insert runs later on the pool with no lock | gated; **race** (below); **no test** |
| 4 | `RequestRewrap` (`:3785`) | `channelKeyAccess`, 404 like an unknown context; the enroll insert (`enrollChannelRewrap`) then runs on the pool with no lock | gated; tested (`TestRequestRewrap_HiddenChannelDeniedMemberNoOracle`); **race**, the same as path 3 (below) |
| 5 | `ValidateEpochs` (`:5184`) | `channelKeyAccess`; a hidden channel lands only in `access_lost`, and no revocation metadata is read | closed; **no test** |
| 6 | `GetPendingKeyRequests` → `pendingKeyRequestsPage` (`internal/channels/pending_keys_page.go:245`) | caller VIEW and requester VIEW, live, fails closed (`:335-358`, `:389-392`, `:414-416`) | closed when the resolver is wired (`:403-407` treat every channel as visible on a nil resolver) |
| 7 | key distribution (`admitChannelKeyTargetsTx` `:2716`, unified POST `:4362`) | recipients filtered by `FilterVisibleUserIDsForChannelTx` before the insert (`:2723`) | closed when the resolver is wired (`:2720-2721` admit every member on a nil resolver) |
| 8 | invite join `createPendingKeyRequests` (`internal/invites/handlers.go:266`) | **none:** a pending row for every channel, and `key_needed` with every channel ID broadcast to every member | **open** |
| 9 | VIEW-loss convergence (`withAuthorityCapture` → `RevokeDeniedChannelKeyCandidatesTx`, `internal/rbac/authority_tx.go`) | every VIEW-removing writer takes `LockServerVisibilityCapture`, captures the pre-write audience and purges its `channel_keys` and `pending_key_requests` | closed for rows that exist before the write; a row inserted after the capture is not purged (`:716-720`) |

## Goals

1. Invite join creates pending key requests only for channels the joiner can view.
2. `key_needed` reaches only members who can view the channel it names, and names only that channel.
3. When the visibility read fails, join creates no pending rows and sends no event.
4. Neither invite join nor auto-enroll can leave a pending row that a concurrent VIEW removal misses. Both insert under the server visibility lock.
5. Each of the nine paths has a regression test that plays a member with a channel-level VIEW deny. The test asserts the refusal and the absence of side effects: no row, no metadata and no event.

## Non-goals

- Changing the gates of paths 1, 2 and 4-7, or path 9's capture. They are closed. A test that fails against `main` is a new finding: stop and report it. Do not fix it silently in this PR.
- Client changes. Desktop treats `key_needed` only as a trigger to run its pending queue, and coalesces bursts into at most one rerun (`e2eeService.processPendingKeyRequests`). Its schema already accepts one-channel events.

## Anti-goals

- A new copy of the permission bit math. Visibility comes from the resolver.
- A per-channel database statement in the handler (N+1), or a create-then-delete cleanup.
- Any edit to code that SH#452 or the follow-on SBAC delegation work changes: `internal/rbac/authority_tx.go`, `override_*`, `role_gates.go`, `types.go`, the override handlers, or `internal/voice`.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Resolve the joiner's visible channels with the resolver's batch visibility read, insert only those, then send one view-authorized `key_needed` per inserted channel. | No new bit math and one batch read. The visibility verdicts match the distribution-admission filter for owner, Administrator and SBAC allow and deny. They come from a different code path, though: owner and Administrator are decided in Go (`internal/rbac/resolver.go:835,856`), while the filter decides them in SQL (`internal/rbac/channel_viewers.go:114-115`). So a differential test pins the two together (see Tests). |
| B | Inline the VIEW predicate into the insert. | Atomic, but it adds another copy of the resolver's SQL bit math that can drift. |
| C | Drop the join-time insert and rely on the joiner's own fetch to auto-enroll (path 3). | Smallest diff, but key holders lose the live prompt, so new members wait longer for keys. |

## Design

### Path 8: invite join

1. **Context.** `createPendingKeyRequests` runs at `internal/invites/handlers.go:499`, after the membership commit and before the response is written. A client disconnect cancels the request context, and that would drop the key requests of a join that has already committed. So it uses `context.WithoutCancel(c.Request.Context())` with a 5-second timeout for the transaction and for every enqueue. This is the same bounded, detached shape as the other post-commit work in `backend.md`.
2. **Transaction.** `BeginTx`, then `rbac.LockServerVisibilityCapture(ctx, tx, serverID)` as the first statement. Every VIEW-removing writer takes the same lock first (path 9), so a concurrent removal either commits before the read, and the read sees it, or waits until this commit, and its capture then sees and purges the new rows.
3. **Visibility read inside the transaction.** Add `(*Resolver).GetVisibleChannelIDsTx(ctx, tx, serverID, userID)` by passing a query interface (`*sql.DB` and `*sql.Tx` both satisfy it) into the existing unexported `visibleChannelIDs`. `GetVisibleChannelIDs` keeps its signature and behaviour. On error: roll back, log, and send nothing. Return early on an empty result too, and on a nil resolver (fail closed).
4. **Insert.** `INSERT INTO pending_key_requests (channel_id, user_id) SELECT c.id, $1 FROM channels c WHERE c.server_id = $2 AND c.id = ANY($3) ON CONFLICT (channel_id, user_id) DO NOTHING RETURNING channel_id`, run with `QueryContext` on the transaction. The `server_id` predicate stays, so a resolver result can never reach another server's channel. Scan errors and `rows.Err()` fail the transaction, which is rolled back with nothing sent.
5. **Events after commit.** Call `h.hub.BroadcastToServerChannelViewAuthorizedContext` once for each inserted channel ID. The payload shape is unchanged (`server_id`, `user_id`, `channel_ids`), and `channel_ids` holds exactly that one channel. The delivery worker checks each recipient's VIEW, so a hidden channel is never queued.
   - Cost: one queue entry and one uncached recipient check per visible channel (`internal/websocket/hub.go:5108-5135`). This is accepted. A viewer's Desktop coalesces the burst into at most one rerun of its pending queue.
   - Ordering: the event no longer shares a queue with `member_joined`. Desktop does not depend on their order, because `key_needed` only triggers a pending-queue fetch.
6. **Retry after a failure:** the joiner's own key fetch auto-enrolls under path 2's gate (path 3). Correct the comment at `internal/invites/handlers.go:476` where it says no recovery path exists.

### Path 3: auto-enroll

Move the auto-enroll insert (`internal/channels/handlers.go:3714`) into the same shape: a bounded transaction that takes `LockServerVisibilityCapture` first and re-checks the caller with `FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, channelID, []string{userID})`. It inserts only if the caller is still a viewer, uses `ExecContext`, and checks the `RowsAffected` error it discards today (`:3718`). The response is unchanged: still the 404-plus-pending shape. Only the insert moves under the lock.

`RequestRewrap`'s channel enroll (`enrollChannelRewrap`, path 4) has the same race, so its insert moves under the lock too: it uses the same locked insert on the request context. Its response is unchanged (202). The DM branch is not changed.

### Decisions recorded

| # | Decision | Evidence |
|---|---|---|
| R1 | Work and timing still differ between a hidden channel and an unknown ID on the `channelKeyAccess` paths (1, 2, 4, 5). An unknown ID costs one lookup; a hidden channel adds one resolver call. This is the same residual that the hidden-channel oracle design recorded as R1 for the same shape (`docs/superpowers/specs/2026-11-27-hidden-channel-oracles-design.md:128`), and it is not changed here. | `channelKeyAccess` (`internal/channels/handlers.go`); backend.md, the equal-work refusal rule |
| R2 | A viewer of channel C who sees no `key_needed` for C at a join can infer that the joiner cannot view C. This is not new information: channel presence already filters to C's viewers (`internal/presence/policy.go:414`). | presence visibility filter |

## Tests

Real Postgres and Redis, `-race`, per `.claude/rules/domains/tests.md`. Each attack test uses a server member who has a channel override denying that channel type's View bit. Each has a control: an allowed member succeeds.

| # | Attack test (new unless noted) | Asserts |
|---|---|---|
| 1 | existing `TestGetChannelKeys_HiddenChannelDeniedToMember` | verify only |
| 2 | denied member GETs unified keys for the hidden channel | status, body and headers byte-identical to a random UUID's; no pending row |
| 3 | denied member's fetch does not auto-enroll; a VIEW removal that races an allowed member's enroll leaves no row | no `pending_key_requests` row for the denied member; the allowed control gets one |
| 4 | existing `TestRequestRewrap_HiddenChannelDeniedMemberNoOracle` | verify only |
| 5 | denied member validates an epoch on a hidden channel that has a revocation, and on a random UUID | both appear in `access_lost`, with no `revoked_epoch`, `successor_epoch` or `reason`; byte-identical entries |
| 6 | planted pending row for a denied requester; existing hidden-row tests | an allowed caller does not see the planted row; a denied caller lists no rows for the hidden channel |
| 7 | planted pending row for a denied requester; existing distribution tests | distribution skips it and writes no `channel_keys` row |
| 8 | joiner with a deny on one text channel; a voice-only deny | pending rows only for visible channels. A voice-only deny hides the voice channel and, since #467, its linked chat too (`TestJoinKeyRequests_VoiceDenyHidesLinkedChat`). WebSocket frames are captured on the joiner's, a viewer's and a non-viewer's sockets: each viewer frame names exactly one channel, and the hidden channel appears in no frame. A cancelled request context still creates the rows. A resolver failure, injected with the rename-table pattern on `channel_permission_overrides` (`internal/channels/handlers_test.go:2345`), yields no rows and no frames. A VIEW removal racing the join leaves no row. |
| 9 | channel deny written through the override route; add a test only if none pins it | `channel_keys` and `pending_key_requests` purged for the denied member, and a `key_revocations` row recorded |
| D | differential: `GetVisibleChannelIDs` against `FilterVisibleUserIDsForChannelFresh` | same verdict for owner, a role holding Administrator, role allow and deny, user allow and deny, and role deny plus user allow, each on a text channel, a voice channel and a voice channel's linked text channel |
| W | wiring: the production router builds the channels and invites handlers with a non-nil resolver | guards the nil-resolver fallbacks in paths 6 and 7; if a nil path is reachable in production, stop and report it as a new finding |

"Verify only" means: run it, confirm it plays a channel-level deny (not only a non-member), and list it in the PR body. Where it plays only a non-member, add the deny case.

## Docs (ship with this PR)

- `docs/api/openapi.yaml`, the `key_needed` event row: delivered to channel viewers only, one channel per event.
- `docs/architecture.md`, the join sequence ("Create pending_key_requests rows" becomes "for channels the joiner can view") at both places it appears.
- `CHANGELOG.md`, the prerelease section.

## Left to the builder

- Test file placement within the existing files named in the plan.
- Whether path 6 or 9 already has a deny-case test under another name. Search before adding one.
- How the race tests make two transactions overlap: hold the advisory lock from a second connection, or use the existing statement-hook seam.
