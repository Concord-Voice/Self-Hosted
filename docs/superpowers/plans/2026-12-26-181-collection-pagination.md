# Implementation plan for collection limits and cursor pagination

Revision 4 · implementation · 26 December 2026 · [Design and policy table](../specs/2026-12-26-181-collection-pagination-design.md)

## Server implementation checkpoint

The shared server has opt-in reads on eight routes, including both override lists. Its capability flag describes the HTTP contract. Legacy clients keep complete reads and existing WebSocket summaries. The separate `COLLECTION_LIMITS_ENABLED` switch defaults to false. Keep it disabled until the rollout checks below pass.

The [operator guide](../../runbooks/selfhost-quickstart.md#collection-pagination-and-write-limits) links to the count-only preflight. Migrations 000271 and 000272 cover clean storage shapes and preserve incompatible historical rows. Recheck numbering in every distribution. Repeat the [500 × 100 workload](../../../services/control-plane/internal/rbac/category_sync_replacement_workload_test.go) with `CONCORD_RUN_COLLECTION_WORKLOAD=1` only on isolated test services. This measures the copy and rollback within a transaction. It does not measure total request time, contention or the release build’s client behavior.

Checked items have local implementation evidence. An open item may have partial coverage. Client delivery, measured rollout budgets and compatibility retirement remain separate decisions.

## Delivery sequence

Complete the shared contract first. Work on independent server packages in small batches. Keep one owner for each shared file, a single migration sequence and a single integration branch. Run focused checks after each batch. Bring the client changes through their own release process before requiring pagination.

| Order | Owner | Dependency | Result |
| --- | --- | --- | --- |
| 1 | API and test owners | Approved design | Request parsing, cursor contract, existing-client fixtures |
| 2 | Moderation and channel owners | 1 | Reason validation, paged moderation, group limits and atomic moves |
| 3 | Permissions and voice owners | 2 for shared membership and group paths | Consistent targets, synchronized copies, departure cleanup |
| 4 | Messaging owner | 1 | Bounded emoji summaries and lookup |
| 5 | DM owner | 1 and 4 for shared history integration | Visible conversation pages and deferred previews |
| 6 | Database owner | Query and writer contracts from 2–5 | Reversible checks and evidence for any new index |
| 7 | API, documentation and client owners | 2–6 | Discovery, consumer compatibility and documentation |
| 8 | Release and review owners | 7 and release evidence | Independent distribution checks and retirement of legacy reads |

Paths under `internal/` are relative to `services/control-plane/`. Do not change user data during design or test against a shared development database.

The owner approved exceptions for active bans and per-person group DM memberships. Preserve both operations across page boundaries. Enforce 100 overrides, 500 channel groups and 20 distinct symbols per message only after the workload and client gates pass. Ship count-only reaction summaries and a scoped people lookup for negotiated clients. Before enabling new limits, agree on acceptable refusal rates, transaction and lock latency, rollback time, client decode time and peak memory. Record baseline and candidate measurements on the same fixtures in both distributions. Missing evidence holds the affected rollout.

## Implementation tasks

### 1. Establish request and cursor behavior

- [x] Add package-level fixtures for the legacy shapes and the negotiated cases in the design table. Start with two tied rows, one later row and a page size of two. Test correct continuation and no cursor on the last page.
- [x] Add a shared internal collection-page parser and scoped cursor codec. Follow `internal/channels/pending_keys_page.go` without changing pending-key behavior or reusing its cursor purpose. Keep sort keys typed in each owning query. Use bound query arguments and request cancellation.
- [x] Define the common validation and conflict response, including a stable collection identifier. Preserve ordinary handler error formats. Make failure to initialize the codec visible before advertising support.
- [ ] Encode golden vectors for all key types. Check the maximum 258-byte key, 354-byte sealed input and 472-character cursor. Reject 473 characters before decoding. Include the historical 64-character four-byte emoji case and the shorter keys. Bind the people view and exact emoji filters. Derive the constants from the layout.
- [ ] Exercise the 50 default and 100 maximum, and 1–20 for emoji identities. Check 262,143, 262,144 and 262,145 serialized bytes with actual metadata and continuations. Bound buffers while building the response. Test an item that fits only on a fresh page, a deferred oversized first item, two independent embedded streams and an invariant failure. Verify complete static traversal after each split.
- [ ] Cover malformed, duplicate, oversized, wrong-scope and invalidated cursors. Include user, parent, filter and route changes, nullable sort keys and a changed page size. Test a restart across serving instances. Keep discovery off until task 7.

### 2. Integrate moderation and channel groups

- [ ] Retain `internal/members/moderation_input.go`, `moderation_input_test.go` and both existing request validators. Add routed success and rejection cases for ASCII and multibyte input at 512 and 513 code points, allowed whitespace and disallowed controls. Verify both stored ban data and audit metadata.
- [ ] In `internal/members/handlers.go`, verify the shared server serialization in `execBanFenceTx`. Under the approved exception, preserve new bans, replacement, unban, timeout and moderation receipts even beyond many pages. Test incremental browsing and retry after throttling.
- [ ] Page `ListBans` and the negotiated audit-log path in `internal/rbac/handlers.go` and `audit.go`. Preserve legacy shapes and audit offset semantics. Test nullable/tied creation times, re-bans, prior oversized reasons and no mutation of immutable audit entries.
- [ ] In `internal/channels/groups.go`, serialize create, move and delete. Check concurrent creates at 499 of 500 groups and refuse growth at 500. Validate smaller lists against their actual length. Cover negative, tied, sparse and extreme positions, name-only changes, valid create after a refused edit, and grandfathered reduction.
- [ ] Implement a negotiated destination rank and expected order revision on the existing PATCH. Return a consistent revision on both group readers, reject stale moves and publish every changed rank after commit. Verify that a subscriber receives updated neighbors on sparse creation with enforcement off and on moves in both directions. Assert no events on rollback. Test head-to-tail, tail-to-head, no-op, deletion during traversal and rollback. Verify a move of a group in a 500-group fixture takes one mutation request. Keep supported legacy position edits working during transition.
- [ ] Share the group reader between `ListChannelGroups` and `ListChannels` in `internal/channels/handlers.go`. Page visible channels without first materializing the entire visible ID set. Apply the canonical visibility predicate before the page limit and visible look-ahead. Compare the visible rows and cursor presence with and without hidden prefixes, gaps and tails at the supported 500-channel ceiling. Check the all-hidden case, tied sort keys and byte splits. Measure the selection query separately from bounded hydration. Follow the separate group continuation using the group route. Test that channels on later pages resolve groups loaded earlier and vice versa.

### 3. Coordinate override, synchronization and membership writes

- [ ] Map the parent, existing lock order and membership predicate for direct writes, category propagation, explicit sync, group moves, reorder, temporary voice grants and permanent replacements. In `internal/rbac/handlers.go`, use the server from the locked parent. Preserve authorization, role checks, any-rank metadata, linked voice channels and type-specific permissions.
- [x] Check the 100-target limit for categories and channels in the same transaction that will upsert the target. Revalidate membership before copying user targets. For sync, compare the full replacement set with each destination before mutating child flags. Keep the exact child-set retry and protected temporary-row conflicts intact.
- [ ] Compare single-target propagation with a full replacement on representative roles, user targets, linked channels and filters. Count actual inserts, updates and deletes once per destination. Use the full path where equivalence is unproven.
- [ ] Exercise 0, 1, 50 and 500 eligible children with 0, 1 and 100 targets. Include replacement of 50,000 old rows by 50,000 new rows, a rejected child, stale child-set retry and rollback under concurrent edits. Measure p50/p95/p99 transaction time, lock wait and hold, rows changed and rollback time against the approved budgets. Hold enforcement if the full scenario fails. Do not treat a smaller successful fixture as proof.
- [ ] Coordinate capacity with `internal/voice/temp_grants.go`. Race a temporary grant with an ordinary write at 99 rows. Test replacement and revoke at 100, including the effect on voice admission. Require a policy decision before rollout if shared capacity interferes with necessary voice moves. In `execRemovalTx` and the ban transaction, remove user overrides only for the departing member and server. Include the dedicated temporary-grant cleanup path and verify authority fences, key cleanup and post-commit notifications. Leave role lifecycle cleanup separate.
- [ ] Page `ListChannelOverrides` and `ListCategoryOverrides`. Keep the existing ascending creation order within target type. Preserve capability fields, including the category permission matrix. Fail the page on scan error. Test both a successful full sync and one refused child with no partial writes.

### 4. Bound message reaction results

- [ ] In `internal/messages/reactions.go`, keep channel message authorization and the DM transaction in `pinning.go`. Lock the eligible DM message in the established order. Place distinct admission in the common remove-first operation after add authorization. Test additional users on an existing emoji, toggling off at capacity, removal of the last user, and Unicode and custom identities.
- [ ] Return at most 20 distinct identities in negotiated history. Compute exact counts and viewer state over all eligible rows. Fetch no inline names. Verify custom metadata and different recipients. Compare the 50-message × 20-symbol example with and without names.
- [x] Wire `internal/models/reactions.go`, `internal/messages/handlers.go`, DM history, pins, reaction lookup and toggle responses. Retain existing post-commit behavior on summary failure. Include a history fixture with more than 20 old emoji and follow the message's continuation to the end.
- [ ] Implement the scoped `view=users` lookup for one emoji on the same route. Test 50/100 paging, revoked access, hidden ranges, equal timestamps, other emoji, missing filters and cancellation. Do not make a separate automatic request per emoji.
- [ ] Keep shared events on the compatible form until task 8. Verify sender-specific state never becomes the source of truth for another viewer.

### 5. Implement conversation traversal

- [x] Verify a person with 50 groups can still create or join another under the usual group-size and access rules. Preserve personal conversations, direct messages and existing hidden-range checks. Keep the group participant change in [#118](https://github.com/Concord-Voice/Self-Hosted/issues/118).
- [ ] Verify hidden groups stay out of the visible list and that a change of session or access during traversal cannot expose another person’s previews.
- [ ] Move page selection ahead of enrichment in `queryConversations`. Reuse the latest visible message for both the sort key and preview. Retain hidden-range, expiry, unread, call and attachment behavior. Thread `c.Request.Context()` through selection and hydration. Replace string-built arrays in `attachParticipants` with `pq.Array` on returned IDs. Verify empty, single and multi-ID binding against PostgreSQL 16.
- [ ] Test latest-message ties, conversations without messages, cancellation, partial hydration failure and activity changing between requests. Compare the joined static traversal to the authorized legacy order plus the documented tie-breaker.
- [ ] Use synthetic 25-person fixtures with 256-byte and 64 KiB previews plus optional metadata. Check byte splits, a single over-budget conversation, intact deferred content through authorized history and loss of visibility between calls. Measure selection, hydration and serialization separately.

### 6. Stage schema changes safely

- [ ] Recheck the highest migration in each target immediately before allocating IDs. Follow `.claude/rules/migrations.md` and `.claude/rules/domains/migrations.md`. Use separate numbered up/down pairs per rollout step.
- [ ] Use isolated data to rehearse preflight counts, updates to grandfathered rows, nullable reasons, 0–499 storage range and stricter move checks, rollback and a second upgrade. Include a ban whose moderator reference is cleared. Hold incompatible constraint additions until the historical-data decision is settled. Do not place data cleanup in startup migrations.
- [x] Add named reason and position checks with `NOT VALID` after the preflight gate. Validate separately. A down migration for validation restores the prior unvalidated definition. Reversing the add step drops only its named check.
- [ ] Compare query plans for first and subsequent pages at representative sizes. Check the existing message/emoji indexes before adding any. Document candidate scans, lookup counts, rows returned, memory and latency against baseline. If a new index is justified, isolate concurrent creation and removal in their own migrations.

### 7. Document and verify consumers

- [ ] Update `docs/api/openapi.yaml` with the two response forms, query parameters, nullable cursors, separate embedded group continuation, the 256 KiB envelope and deferred fields, order revisions and atomic PATCH, the per-emoji people view, summaries without names, reason length, quota errors and examples. Update `.claude/rules/domains/backend.md` and `docs/threat-model.md` with the enduring invariants. Check actual route registration in `internal/api/router.go`.
- [ ] Wire discovery in `internal/servercapabilities/handlers.go` only after the complete route suite passes. Verify missing and false capability fallback, mixed serving instances, session changes, lost continuations and stale-response rejection.
- [ ] Coordinate client releases. Keep the last good view, merge live events by identity, discard results from a superseded session, and retry a failed continuation without treating partial data as empty. Keep permission editing and category reorder disabled until authoritative lists are complete. Preserve focus and provide a keyboard-accessible retry. Use one conditional move per drag, refresh after a stale revision and retain focus. Provide deferred preview recovery.
- [ ] In companion clients, verify visible **View reactions** and the Desktop context action, anchored popover, Mobile sheet, accessible selector, focus return, historical overflow, per-emoji retry and cancellation. Prove opening and hovering request no people. A selection fetches only that emoji. Switching, access loss or dismissal must not display stale people. Preserve chip toggles at the 20-symbol limit.
- [ ] Verify the full list in each supported client and inspect changed states in every shipped theme. Capture proof in the client workstream. A server change alone cannot establish compatibility.
- [ ] For each route, record uncompressed bytes, request count, throttles, client decode time and peak memory for first and full traversal. Include small, near-capacity and historical overflow cases on Desktop and Mobile. Check cancellation and retry with the existing route limits. Collect aggregates only.

## Verification and release

Run the following in each applicable server distribution. Attach results to the exact revision under review.

| Evidence | Pass condition |
| --- | --- |
| Write limits | For each approved count cap, an isolated fixture with one free slot and two valid independent additions commits exactly one. The other gets the documented conflict. No partial children, success event, audit receipt or membership change escapes a rollback. |
| Existing data | An over-limit collection remains readable. A neutral edit or removal succeeds. A growth attempt is refused. Migrations preserve original rows across up, down and up. |
| Pages | Empty, singleton, exact-size, last, tied, nullable and filtered pages match a deterministic fixture. Hidden groups stay out of conversation pages. Every page stays within both row and byte limits. On static data the union is complete and duplicate-free. Invalidated cursors restart safely. |
| Reactions | Exact counts and viewer state are accurate without inline names across history, individual reads, toggle and compatible event paths. Test both message types, including prior overflow and paged people lookup. |
| Workload | Preflight counts at and above each cap, sync timings and rollback, one-request group moves and client measurements are recorded. Each approved budget passes on the target builds. |
| Clients | Old clients with transition servers, new clients with old servers, and negotiated clients with new servers all show complete data. Check Stable, previous minor and active Pilot separately. |
| Quality | Focused and full tests, race checks, migration and API checks, documentation review, independent security review and the repository's configured quality gate all have recorded results. |

Use fresh PostgreSQL and Redis instances for the worktree. Supply the test harness's isolated runtime and owner settings. Confirm the target databases before any integration run. Use shared Go caches. Run from `services/control-plane/` only after isolation is verified.

```sh
go test -p 1 ./internal/members ./internal/channels ./internal/rbac ./internal/voice
go test -p 1 ./internal/messages ./internal/dm ./internal/servercapabilities ./internal/api
go test -race -p 1 ./internal/members ./internal/channels ./internal/rbac ./internal/voice ./internal/messages ./internal/dm
go test -p 1 ./...
```

### 8. Retire the compatibility path

- [ ] Confirm the independently built server variants, migration mapping and client releases. Obtain the release owner's compatibility decision. Require paged reads and switch compatible WebSocket summaries. Repeat the route, consumer and recovery checks on the final configuration.
- [ ] Keep the issue open while legacy reads remain, any required consumer lacks support, or another owning workstream lacks acceptance evidence. Record source review, CI, merge, distribution and live acceptance separately.
