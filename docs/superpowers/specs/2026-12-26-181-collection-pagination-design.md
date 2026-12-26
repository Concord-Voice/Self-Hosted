# Collection limits and cursor pagination

Proposed for design review on 26 December 2026 · Server baseline `f6f160277` · [Implementation plan](../plans/2026-12-26-181-collection-pagination.md)

## Decision

Enforce **growth limits in the transaction that authorizes each write**. Add cursor pagination to the existing HTTP routes. Introduce it as an explicit client capability, then retire complete-list responses once all supported clients can traverse pages. Limit reaction names separately from the exact count and the viewer's own reaction state.

This keeps authorization, membership, audit receipts and synchronization in one place. A read limit alone leaves storage growth unchecked. Database checks work well for individual values. Cross-row quotas still need a common lock, and triggers alone cannot implement viewer-specific pages.

## Proposed policy

These are resource limits shared by all plans. Keep any stricter entitlement or authorization rule. Evaluate the final state of each affected parent independently. At or above a cap, permit an otherwise valid update that leaves usage unchanged or reduces it. Preserve all existing records. Never evict another record to make room.

| Collection | Proposed limit | What counts |
| --- | ---: | --- |
| Bans | 10,000 per server | Distinct active banned users. Replacing a ban uses the same slot. This limit needs explicit approval because it can prevent a new moderation action. |
| Ban and timeout reasons | 512 Unicode code points | Reuse both request bindings and `validateModerationReason`, including its whitespace exceptions. Check the stored ban reason too. |
| Permission overrides | 250 per category and 250 per channel | All user and role rows, including temporary grants. Updating the same target consumes no extra slot. |
| Reactions | 20 distinct emoji per message | One identity per exact accepted emoji string, including canonical custom tokens. Additional people may use an existing emoji. |
| Reaction names | 5 per emoji | A deterministic sample, ordered by creation time then reaction ID. Preserve exact count, viewer state and custom metadata. |
| Group DM memberships | 100 per person | Include hidden memberships. Exclude one-to-one and personal conversations. Keep the separate ten-participant group limit. |
| Channel groups | 500 per server | Stored groups only. Positions are integers from 0 through 499. Equal positions retain a deterministic order. |
| General list pages | 50 by default, 100 maximum | Count only eligible results. Reaction emoji pages default to 20 and allow 1–20. |

The ban ceiling is a proposed product decision. Before enabling it, compare aggregate usage with the proposed limit and confirm how moderators will handle a full list. Do not silently substitute a smaller value. This proposal leaves individual DM creation policy, mute preferences, role ordering, permission-bit definitions and audit retention with their respective owners.

## Write contract

1. Keep the existing authentication, authority, MFA, visibility, credential and lifecycle checks in their established order. Resolve the real parent and revalidate targets in the transaction. Preserve existing refusal semantics. Reject absent and out-of-scope override targets with the same target error after actor authorization.
2. Serialize every writer that can grow the same collection. Acquire the common lock **before** reading usage. With PostgreSQL 16 [Read Committed](https://www.postgresql.org/docs/16/transaction-iso.html), use a separate statement after obtaining the lock so the query sees the preceding commit. [Locking clauses](https://www.postgresql.org/docs/16/sql-select.html#SQL-FOR-UPDATE-SHARE) cannot lock aggregate results. Use the same `*sql.Tx` and request context throughout.
3. Check for a new identity first. A capped existence query or a count over at most the limit plus one is enough for simple inserts. For a replacement set, compare its projected keys with the locked set. Reject the entire operation if any affected parent would grow beyond its limit. Never copy a partial set.
4. Return `400` for invalid inputs, including invalid override targets, and `409` with `code=collection_limit`, a human-readable `error`, `collection` and `limit` for authorized capacity refusals. A group invitation failure must not identify the full participant or their usage. Keep existing authorization and transient conflict errors distinct. Roll back on failure. Emit no successful audit receipt, event or cache change for a refused mutation.

| Area | Serialization and side effects |
| --- | --- |
| Moderation | Use the server visibility and ban authority transaction in `members/handlers.go`. Verify the common server lock covers all ban upserts. Check capacity before `writeBanTx` changes membership. Keep the audit write in that transaction and preserve confirm, refund, purge and ambiguous-commit handling. Unban stays available. |
| Overrides | Reuse `LockServerVisibilityCapture` and existing authority locks. Resolve user targets against the parent's server membership and role targets against that server's roles. Re-read the exact synchronized child IDs under lock, retain the existing retry once on mismatch, then return the existing retryable conflict. Check every destination before changing flags or rows, including both copy paths, group moves and bulk reorder. Reject new copies from an over-limit source until reduced. |
| Voice and departure | Include `voice/temp_grants.go` in channel capacity admission, retaining visibility → lifecycle → override order. Preserve the temporary user `move_granted` conflict on generic sync and deletion. Only the dedicated revoke or permanent replacement path may consume that row. In kick, leave and ban transactions, revoke temporary grants through their lifecycle logic and remove the departing user's ordinary category and channel targets in this server. Preserve key revocation, cache invalidation, presence and voice rechecks. |
| Reactions | Retain `lockChannelMessageMutationTx`. Inside `withDMMessageMutation`, lock the eligible DM message row before toggling, keeping participant, block and hidden-range rules. In `toggleReactionRemoveFirstTx`, removal always remains possible. For adds, authorize custom emoji before checking distinct usage. Count physical emoji identities under the message lock, independent of the read sample. |
| Group DMs | Both `insertGroupConversation` and `addMemberTx` take `LockPrivateVoiceScopesTx` in sorted UUID order. Verify the locked set includes each newly charged person. Recheck topology and membership, then check every new member's group count before the first insert. A single refusal rolls back the group or invitation, keys and notifications together. Leaving releases capacity. |
| Channel groups | Use the creation and update authority helpers, which take visibility and server locks. Check count on create and validate every position writer. When the next position would exceed 499 and fewer than 500 groups exist, assign dense ranks in existing display order under the same lock, then append. Compute ranks with wide integers. Publish the full ordering change through the existing refresh flow after commit. |

## Read contract

Advertise `features.collectionPagesV1` in `GET /api/v1/server/capabilities` only when the full HTTP contract is available. A supporting client requests `?page=v1` on the collection routes and may add `limit` and `cursor`. During rollout, callers without the opt-in retain the complete legacy contract. Reject an unknown page version, a misplaced cursor, duplicate parameters, invalid sizes or invalid cursors with `400`. Reject `offset` in the negotiated form. Preserve existing audit-log offset behavior for legacy callers only.

Return the existing object and its metadata plus `next_cursor`. The final page has a null cursor. An empty result uses a real array. Bans use a `bans` envelope only in the negotiated form, preserving the legacy bare array. For example, the last page of an empty negotiated conversation list is `{"conversations":[],"next_cursor":null}`.

| GET path below `/api/v1` | List field | Ordered key, with the final ID as a unique tie-breaker |
| --- | --- | --- |
| `/servers/{id}/bans` | `bans` | Creation time descending, ban ID descending |
| `/servers/{id}/audit-log` | `entries` | Creation time descending, entry ID descending. Preserve the existing maximum of 100. |
| `/channels/{id}/overrides`, `/categories/{id}/overrides` | `overrides` | Target type, creation time, override ID, all ascending. Return all capability and permission metadata on each page. |
| `/servers/{id}/channel-groups` | `channel_groups` | Position, creation time, group ID, all ascending |
| `/servers/{id}/channels` | `channels`, `channel_groups` | Page visible channels by position, creation time and channel ID ascending. Include the first bounded group page on the first request and a separate `channel_groups_next_cursor` for the group route. Later channel pages omit group fields. |
| `/dm/conversations` | `conversations` | Latest visible message time or conversation creation time, then conversation ID, both descending. Resolve equal message times by descending message ID. |
| `/messages/{id}/reactions` | `reactions` | Stored emoji ascending in the same database order used by the history summary. Page distinct identities, including historical overflow. |

Apply scope and visibility before selecting a page. Use the same comparison, collation, precision and direction in the query and cursor. Preserve PostgreSQL's existing null order explicitly, descending nulls first and ascending nulls last. Encode a null bucket and compare within it without comparing a nullable tuple directly. See [row comparisons](https://www.postgresql.org/docs/16/functions-comparisons.html#ROW-WISE-COMPARISON).

Read one look-ahead row and encode the last returned key. When filtering requires a bounded candidate scan, advance over the last examined candidate without skipping any unreturned visible row. In that case an empty page may carry a continuation. Follow it. Never use a whole-list total to decide completion.

Use the established opaque cursor approach in `channels/pending_keys_page.go` with a distinct purpose. Bind version, collection, principal, parent, filters and ordered key. Cap encoded input at 512 bytes before decoding. Reject mismatches and restart invalidated traversals from the first page. Reauthorize every request. A cursor grants no access. Preserve token validity across the supported serving topology or require a tested restart on instance change. Do not log cursors or private values.

### Bounded enrichment

For message responses that embed summaries, use `reaction_summary=v1` independently of the message history cursor. Reuse the same capability. Apply it to channel and DM history, pins and toggle responses wherever a summary is present. Keep complete legacy summaries until the compatibility transition, including events sent to mixed recipients.

- In `dm/handlers.go`, select eligible conversation IDs and resolved sort keys first. Fetch preview bodies, unread counts, attachment metadata and participants only for returned IDs. Pass the request context through every query and bind UUIDs with [lib/pq v1.12.3 Array](https://pkg.go.dev/github.com/lib/pq@v1.12.3#Array) and `ANY($1::uuid[])`. Propagate failed hydration instead of presenting a partial success. Measure the latest-visible-message query separately. A page limit alone gives no bound on database work to sort candidates.
- Aggregate reactions in SQL before returning names. Calculate `count` and viewer-specific `me` over the full eligible group, then join at most five sampled users. Apply the contract to single and batched channel and DM history, reaction lookup, toggle responses and compatible events. Preserve DM hidden ranges and per-recipient visibility. A shared event cannot assert the sender's `me` for another person. Retain action and actor semantics for client reconciliation.
- For messages with more than 20 historical identities, negotiated history includes the first 20 and a per-message `reactions_next_cursor` for the reaction route. Keep name samples distinct from emoji pagination. A tooltip may show the sampled names and “and N more” using the exact count. No new list of all reactors is required.

## Stored data and rollout

Preserve records above a new limit. Do not delete, truncate or silently reorder history during migration. Keep grandfathered rows reachable through pages and support authorized reduction. For existing oversized text, return a marked, bounded preview on negotiated list reads, preserving the original in storage. Keep audit evidence intact. Require an authorized inspection path for the original before retiring its legacy representation.

Add reversible checks for nullable `server_bans.reason` using `char_length(reason) <= 512` and `channel_groups.position` in 0–499. Stage application validation first. Preflight both tables and report counts only. If historical rows conflict, keep the affected constraint out of automatic startup migrations until an approved repair preserves the original data and makes ordinary updates safe. Preserve valid updates to old rows in the interim. Enforce the text check on the stored reason and the position check on the stored integer. Use separate add and validation migrations. [PostgreSQL's NOT VALID](https://www.postgresql.org/docs/16/sql-altertable.html) still checks later updates, including unrelated edits. Validate only after compatibility and data checks. Use separate concurrent index migrations only where representative query plans justify them.

1. Ship write enforcement and opt-in reads with capability discovery. Keep compatibility behavior while older clients remain supported. Never serve only the first page as a complete legacy response.
2. Deliver companion clients. Keep the last good snapshot while loading, reconcile incoming events by identity, cancel superseded requests and retry failed pages. Resolve every continuation before treating an override list as editable or replacing authoritative channel groups. A moving list is a live view. On order changes, reconcile by ID and refresh from the beginning. A static traversal must return each eligible identity exactly once.
3. Verify Stable, previous minor and active Pilot independently against old and new servers. Switch shared WebSocket summaries only after all recipients can consume samples, unless delivery is negotiated per recipient. Require release approval and evidence that all supported consumers page correctly before retiring legacy behavior. After cutover, require the paged contract on covered routes and return `400` with `code=page_version_required` for missing negotiation. Retain the existing version gate for unsupported client versions. Hold acceptance while any complete-list path remains.
4. Roll back by withdrawing advertisement and reverting compatible clients to the prior complete contract while available. Preserve write limits. After legacy retirement, roll back only to a version with the paged contract. Reverse schema changes in dependency order without touching stored data.

## Mandatory acceptance criteria

- Every growing writer has a common serialization test. A refusal leaves parent, child, audit and outbound effects consistent. Over-limit fixtures remain readable and reducible.
- All eight reads above have bounded results, scoped continuations and deterministic traversal tests. Enrichment and event samples meet their own bounds.
- Existing rows, mixed clients, reversible migrations and the independent server distributions pass the [verification matrix](../plans/2026-12-26-181-collection-pagination.md#verification-and-release). No new blocker or critical issues, no new high-confidence security hotspots and at least 80% new-code coverage where the configured gate requires it.
- Publish the API contract, backend conventions and threat-model changes with the corresponding code. Keep the release decision separate from passing local tests.
