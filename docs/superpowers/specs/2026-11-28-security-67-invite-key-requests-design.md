# Channel-key VIEW enforcement: invite-join key requests — Design (Concord-Voice/Security#67)

- **Status:** short design (a small change). Approach A was chosen on 2026-11-28.
- **Base:** `origin/main` @ `65799616`, branch `feature/security-67-invite-key-requests`.
- **Stacking:** this work does not overlap SH#452 or Security#71 (both sibling sessions confirmed on 2026-11-28). It merges after their PRs and rebases as each one lands. If it ever needs a migration, it takes the next free number after Security#71's.
- **Paths:** paths under `internal/` are relative to `services/control-plane/`.

## Intent

Channel-key access must match effective channel VIEW. A member who cannot view a channel must not fetch, request, receive or validate its keys, and must not learn the channel exists from key traffic. The issue lists nine key paths. Eight are already gated by the CV-CAN-005 and VULN-079 work on `main`. This change closes the ninth, invite join. It then gives every one of the nine paths a regression test written as the attack it blocks, so later refactors cannot reopen any of them silently.

## Current state, path by path (origin/main)

| # | Path | Gate today | State |
|---|---|---|---|
| 1 | `GetChannelKeys` (`internal/channels/handlers.go:2319`) | `channelKeyAccess`, 403 without VIEW | closed; tested (`TestGetChannelKeys_HiddenChannelDeniedToMember`) |
| 2 | `GetUnifiedKeys` (`:3648`) | `channelKeyAccess`; no VIEW falls through to the DM branch, which returns 404 | closed; **no test** |
| 3 | auto-enroll (`getChannelKeyResponse` `:3949`) | reached only past path 2's gate | closed; **no test** |
| 4 | `RequestRewrap` (`:3785`) | `channelKeyAccess`, 404 like an unknown context | closed; tested (`TestRequestRewrap_HiddenChannelDeniedMemberNoOracle`) |
| 5 | `ValidateEpochs` (`:5184`) | `channelKeyAccess`; a hidden channel lands only in `access_lost`, and no revocation metadata is read | closed; **no test** |
| 6 | `GetPendingKeyRequests` → `pendingKeyRequestsPage` (`internal/channels/pending_keys_page.go:245`) | caller VIEW and requester VIEW, fails closed | closed; hidden-row tests exist; check that one covers a caller with a channel deny |
| 7 | key distribution (`admitChannelKeyTargetsTx` `:2716`, unified POST `:4362`) | recipients filtered by `FilterVisibleUserIDsForChannelTx` before the insert | closed; tested (`TestDistributeChannelKeys_SkipsNoViewTarget`, `TestDistributeUnifiedKeys_HiddenChannelNoViewNoOracle`) |
| 8 | invite join `createPendingKeyRequests` (`internal/invites/handlers.go:266`) | **none:** a pending row for every channel, and `key_needed` with every channel ID broadcast to every member | **open** |
| 9 | VIEW-loss convergence (`withAuthorityCapture` → `RevokeDeniedChannelKeyCandidatesTx`, `internal/rbac/authority_tx.go`) | every VIEW-removing writer captures and purges `channel_keys` and `pending_key_requests` and records a revocation | closed; check that a test pins the purge of both tables on a channel deny |

## Goals

1. Invite join creates pending key requests only for channels the joiner can view.
2. `key_needed` reaches only members who can view the channel it names, and names only that channel.
3. When the visibility query fails, join creates no pending rows and sends no event.
4. Each of the nine paths has a regression test that plays a member with a channel-level VIEW deny. The test asserts the refusal and the absence of side effects: no row, no metadata and no event.

## Non-goals

- Changing any of paths 1-7 or 9. They are closed. A test that fails against `main` is a new finding: stop and report it. Do not fix it silently in this PR.
- Taking the join-time insert under the server visibility lock (see "Accepted race").
- Client changes. Desktop already handles one-channel `key_needed` messages (the channel-create path sends them).

## Anti-goals

- A new copy of the permission bit math. Visibility comes from the resolver.
- A per-channel query loop (N+1), or a create-then-delete cleanup.
- Any edit to code that SH#452 or Security#71 changes: `internal/rbac/authority_tx.go`, `override_*`, `role_gates.go`, `types.go`, the override handlers, or `internal/voice`.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | `h.resolver.GetVisibleChannelIDs(ctx, serverID, userID)`, then one `INSERT … SELECT` limited to those IDs, then one view-authorized `key_needed` per inserted channel. | Two statements, and the visibility rule comes from the same SQL engine that admits distribution recipients (path 7), so pending and admission cannot disagree. This includes the bit-62 engine split that SH#452 I8 names. It leaves a small race (below). |
| B | Inline the VIEW predicate into the insert. | Atomic, but it adds a third copy of the resolver's SQL bit math that can drift. |
| C | Drop the join-time insert and rely on the joiner's own fetch to auto-enroll (path 3). | Smallest diff, but key holders lose the live prompt, so new members wait longer for keys. |

## Design (path 8)

1. `createPendingKeyRequests(ctx, serverID, userID)` calls `h.resolver.GetVisibleChannelIDs`. On error it logs and returns: no insert and no event. An empty result also returns.
2. One statement: `INSERT INTO pending_key_requests (channel_id, user_id) SELECT c.id, $1 FROM channels c WHERE c.server_id = $2 AND c.id = ANY($3) ON CONFLICT DO NOTHING RETURNING channel_id`. The `server_id` predicate stays, so a resolver result can never reach another server's channel.
3. For each returned channel ID, call `h.hub.BroadcastToServerChannelViewAuthorizedContext(ctx, serverUUID, channelUUID, msg)`. The payload shape is unchanged (`server_id`, `user_id`, `channel_ids`), with `channel_ids` holding exactly that one channel. The delivery worker resolves each recipient's VIEW.
4. Retry after a visibility failure: the joiner's own key fetch auto-enrolls under path 2's gate (path 3). Fix the comment at `internal/invites/handlers.go:476` if it still says no recovery path exists.
5. The broadcast uses the request's context or a detached context, matching the call site: `createPendingKeyRequests` runs after the response path, so it must not use a context that is already cancelled. Builder's call, recorded in the plan.

### Accepted race

A permission change between the visibility read and the insert can leave one stale pending row. Paths 6 and 7 still refuse it, because they check the requester's VIEW again at read and at distribution. The VIEW-loss purge (path 9) removes such rows on the next authority write. This is recorded as a decision, not fixed.

## Tests

Real Postgres and Redis, `-race`, per `.claude/rules/domains/tests.md`. Each attack test uses a server member who has a channel override denying that channel type's View bit. Each has a control: an allowed member succeeds.

| # | Attack test (new unless noted) | Asserts |
|---|---|---|
| 1 | existing `TestGetChannelKeys_HiddenChannelDeniedToMember` | verify only |
| 2 | denied member GETs unified keys for the hidden channel | 404 with a body identical to an unknown context's; no pending row |
| 3 | denied member's fetch does not auto-enroll | no `pending_key_requests` row; an allowed member does get one |
| 4 | existing `TestRequestRewrap_HiddenChannelDeniedMemberNoOracle` | verify only |
| 5 | denied member validates an epoch on a hidden channel that has a revocation | channel appears in `access_lost`, and no `revoked_epoch`, `successor_epoch` or `reason` for it |
| 6 | existing hidden-row tests; add a channel-deny caller case if none covers it | denied caller lists no rows for the hidden channel |
| 7 | existing distribution tests | verify only |
| 8 | joiner with a deny on one channel | pending rows only for visible channels; `key_needed` reaches viewers only and never names the hidden channel; a resolver failure yields no rows and no event |
| 9 | channel deny written through the override route; add a test only if none pins it | `channel_keys` and `pending_key_requests` purged for the denied member, and a `key_revocations` row recorded |

"Verify only" means: run it, confirm it plays a channel-level deny (not only a non-member), and list it in the PR body. Where it plays only a non-member, add the deny case.

## Docs (ship with this PR)

- `docs/api/openapi.yaml`, the `key_needed` event row: delivered to channel viewers only, one channel per event.
- `docs/architecture.md`, the join sequence ("Create pending_key_requests rows" becomes "for channels the joiner can view") at both places it appears.
- `CHANGELOG.md`, the prerelease section.

## Left to the builder

- Which context the post-commit broadcast uses (design step 5).
- Test file placement within the existing files named in the plan.
- Whether path 6 or 9 already has a deny-case test under another name. Search before adding one.
