# Implementation plan for collection limits and cursor pagination

Proposed on 26 December 2026 · [Design and policy table](../specs/2026-12-26-181-collection-pagination-design.md) · No implementation has started.

## Delivery sequence

Complete the shared contract first. Work on independent server packages in small batches. Keep one owner for each shared file, a single migration sequence and a single integration branch. Run focused checks after each batch. Bring the client changes through their own release process before requiring pagination.

| Order | Owner | Dependency | Result |
| --- | --- | --- | --- |
| 1 | API and test owners | Approved design | Request parsing, cursor contract, existing-client fixtures |
| 2 | Moderation and channel owners | 1, ban policy decision for the ban count | Moderation and group write limits, paged lists |
| 3 | Permissions and voice owners | 2 for shared membership and group paths | Consistent targets, synchronized copies, departure cleanup |
| 4 | Messaging owner | 1 | Bounded emoji summaries and lookup |
| 5 | DM owner | 1 and 4 for shared history integration | Group membership caps and conversation pages |
| 6 | Database owner | Query and writer contracts from 2–5 | Reversible checks and evidence for any new index |
| 7 | API, documentation and client owners | 2–6 | Discovery, consumer compatibility and documentation |
| 8 | Release and review owners | 7 and release evidence | Independent distribution checks and retirement of legacy reads |

Paths under `internal/` are relative to `services/control-plane/`. Do not change user data during design or test against a shared development database.

## Implementation tasks

### 1. Establish request and cursor behavior

- [ ] Add package-level fixtures for the legacy shapes and the negotiated cases in the design table. Start with two tied rows, one later row and a page size of two. Test correct continuation and no cursor on the last page.
- [ ] Add a shared internal collection-page parser and scoped cursor codec. Follow `internal/channels/pending_keys_page.go` without changing pending-key behavior or reusing its cursor purpose. Keep sort keys typed in each owning query. Use bound query arguments and request cancellation.
- [ ] Define the common validation and conflict response, including a stable collection identifier. Preserve ordinary handler error formats and avoid participant-specific quota disclosures. Make failure to initialize the codec visible before advertising support.
- [ ] Cover malformed, duplicate, oversized, wrong-scope and invalidated cursors. Include user, parent, filter and route changes, nullable sort keys and a changed page size. Test a restart across serving instances. Keep discovery off until task 7.

### 2. Integrate moderation and channel groups

- [ ] Retain `internal/members/moderation_input.go`, `moderation_input_test.go` and both existing request validators. Add routed success and rejection cases for ASCII and multibyte input at 512 and 513 code points, allowed whitespace and disallowed controls. Verify both stored ban data and audit metadata.
- [ ] In `internal/members/handlers.go`, verify the shared server serialization in `execBanFenceTx`. Admit net-new bans under that lock before membership changes. Preserve replacement, unban, timeout and moderation receipt behavior. If the proposed ceiling is declined, settle its replacement before claiming the count requirement.
- [ ] Page `ListBans` and the negotiated audit-log path in `internal/rbac/handlers.go` and `audit.go`. Preserve legacy shapes and audit offset semantics. Test nullable/tied creation times, re-bans, prior oversized reasons and no mutation of immutable audit entries.
- [ ] In `internal/channels/groups.go`, use the authorization transaction for the group count, safe append and validated updates. Allow name-only changes to grandfathered rows. Test dense positions, gaps, ties, a prior extreme position, a valid create after a rejected edit and atomic rollback of any compaction.
- [ ] Share the group reader between `ListChannelGroups` and `ListChannels` in `internal/channels/handlers.go`. Page visible channels without first materializing the entire visible ID set. Reuse the canonical visibility predicate. Follow the separate group continuation using the group route. Test that channels on later pages resolve groups loaded earlier and vice versa.

### 3. Coordinate override, synchronization and membership writes

- [ ] Map the parent, existing lock order and membership predicate for direct writes, category propagation, explicit sync, group moves, reorder, temporary voice grants and permanent replacements. In `internal/rbac/handlers.go`, use the server from the locked parent. Preserve authorization, role checks, any-rank metadata, linked voice channels and type-specific permissions.
- [ ] Check category and channel usage in the same transaction that will upsert the target. Revalidate membership before copying user targets. For sync, compare the full replacement set with each destination before mutating child flags. Keep the exact child-set retry and protected temporary-row conflicts intact.
- [ ] Coordinate capacity with `internal/voice/temp_grants.go`. In `execRemovalTx` and the ban transaction, remove user overrides only for the departing member and server. Include the dedicated temporary-grant cleanup path and verify authority fences, key cleanup and post-commit notifications. Leave role lifecycle cleanup separate.
- [ ] Page `ListChannelOverrides` and `ListCategoryOverrides`. Keep the existing ascending creation order within target type. Preserve capability fields, including the category permission matrix. Fail the page on scan error. Test both a successful full sync and one refused child with no partial writes.

### 4. Bound message reaction results

- [ ] In `internal/messages/reactions.go`, keep channel message authorization and the DM transaction in `pinning.go`. Lock the eligible DM message in the established order. Place distinct admission in the common remove-first operation after add authorization. Test additional users on an existing emoji, toggling off at capacity, removal of the last user, and Unicode and custom identities.
- [ ] Use a common result model for single, batch and event queries. Filter eligibility before grouping. Bound returned emoji and names per message in SQL. Aggregate exact count and viewer state independently. Hydrate metadata only for emitted identities. Test a viewer outside the first five users and recipients with different visibility.
- [ ] Wire `internal/models/reactions.go`, `internal/messages/handlers.go`, DM history, pins, reaction lookup and toggle responses. Retain existing post-commit behavior on summary failure. Include a history fixture with more than 20 old emoji and follow the message's continuation to the end.
- [ ] Keep shared events on the compatible form until task 8. Verify neither sender-specific state nor a sampled user list becomes the source of truth for another viewer.

### 5. Implement group DM admission and conversation traversal

- [ ] In `internal/dm/handlers.go`, reuse `LockPrivateVoiceScopesTx` from `group_handlers.go` for both group creation and member addition. Check all newly charged users after the existing membership and credential checks. Preserve the ten-person limit, personal conversations and one-to-one paths. Test invitation and creation competing for one remaining slot, hidden memberships, a subsequent leave and a failure with no partial group.
- [ ] Move page selection ahead of enrichment in `queryConversations`. Reuse the latest visible message for both the sort key and preview. Retain hidden-range, expiry, unread, call and attachment behavior. Thread `c.Request.Context()` through selection and hydration. Replace string-built arrays in `attachParticipants` with `pq.Array` on returned IDs. Verify empty, single and multi-ID binding against PostgreSQL 16.
- [ ] Test latest-message ties, conversations without messages, cancellation, partial hydration failure and activity changing between requests. Compare the joined static traversal to the authorized legacy order plus the documented tie-breaker.

### 6. Stage schema changes safely

- [ ] Recheck the highest migration in each target immediately before allocating IDs. Follow `.claude/rules/migrations.md` and `.claude/rules/domains/migrations.md`. Use separate numbered up/down pairs per rollout step.
- [ ] Use isolated data to rehearse preflight counts, updates to grandfathered rows, nullable reasons, range checks, rollback and a second upgrade. Include a ban whose moderator reference is cleared. Hold incompatible constraint additions until the historical-data decision is settled. Do not place data cleanup in startup migrations.
- [ ] Add named reason and position checks with `NOT VALID` after the preflight gate. Validate separately. A down migration for validation restores the prior unvalidated definition. Reversing the add step drops only its named check.
- [ ] Compare query plans for first and subsequent pages at representative sizes. Check the existing message/emoji indexes before adding any. Document candidate scans, lookup counts, rows returned, memory and latency against baseline. If a new index is justified, isolate concurrent creation and removal in their own migrations.

### 7. Document and verify consumers

- [ ] Update `docs/api/openapi.yaml` with the two response forms, query parameters, nullable cursors, separate embedded group continuation, reaction samples, reason length, quota errors and examples. Update `.claude/rules/domains/backend.md` and `docs/threat-model.md` with the enduring invariants. Check actual route registration in `internal/api/router.go`.
- [ ] Wire discovery in `internal/servercapabilities/handlers.go` only after the complete route suite passes. Verify missing and false capability fallback, mixed serving instances, session changes, lost continuations and stale-response rejection.
- [ ] Coordinate client releases. Keep the last good view, merge live events by identity, discard results from a superseded session, and retry a failed continuation without treating partial data as empty. Keep permission editing and category reorder disabled until authoritative lists are complete. Preserve focus and provide a keyboard-accessible retry. Display exact reaction counts and indicate omitted names.
- [ ] Verify the full list in each supported client and inspect changed states in every shipped theme. Capture proof in the client workstream. A server change alone cannot establish compatibility.

## Verification and release

Run the following in each applicable server distribution. Attach results to the exact revision under review.

| Evidence | Pass condition |
| --- | --- |
| Write limits | An isolated fixture with one free slot and two valid independent additions commits exactly one. The other gets the documented conflict. No partial children, success event, audit receipt or membership change escapes a rollback. |
| Existing data | An over-limit collection remains readable. A neutral edit or removal succeeds. A growth attempt is refused. Migrations preserve original rows across up, down and up. |
| Pages | Empty, singleton, exact-size, last, tied, nullable and filtered pages match a deterministic fixture. No hidden entries appear. On static data the union is complete and duplicate-free. Invalidated cursors restart safely. |
| Reactions | Exact counts and viewer state survive sampling across history, individual reads, toggle and compatible event paths. Test both message types, including prior overflow. |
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
