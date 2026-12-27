# Collection limits and cursor pagination

Revision 4 · approved policy and companion design · 26 December 2026 · Server baseline `f6f160277` · [Implementation plan](../plans/2026-12-26-181-collection-pagination.md)

## Decision

Enforce each approved **growth limit inside the transaction that authorizes the write**. Add negotiated cursor pagination on the existing routes. Preserve complete legacy responses until all supported clients can traverse pages. Bound the size of each negotiated page and keep reaction counts and viewer state independent of displayed names.

This keeps authorization, membership, audit receipts and synchronization in one place. A read limit alone leaves storage growth unchecked. Database checks work well for individual values. Cross-row quotas still need a common lock, and triggers alone cannot implement viewer-specific pages.

## Approved policy

These are defaults across plans. Keep stricter entitlements and authorization checks. Preserve existing records and allow authorized neutral edits and reductions. Evaluate each parent separately. Never evict a record to make room. The capacity tests in the plan determine whether they can ship.

| Collection | Limit | Basis and counting rule |
| --- | ---: | --- |
| Active bans | No hard ceiling | Approved exception. Keep moderation available and page the list. Preserve replacements and unbans. |
| Ban and timeout reasons | 512 Unicode code points | Reuse both request bindings and `validateModerationReason`, including its whitespace exceptions. Check the stored ban reason too. |
| Permission overrides | 100 per category and 100 per channel | One maximum page of targets by count for each editor. Count role, user and temporary rows together. A replacement of the same target uses the same slot. Validate voice admission and synchronization separately. |
| Reactions | 20 distinct emoji per message across all people | Count exact stored identities including canonical custom tokens. At 20, people can still add or remove reactions on existing symbols. A new symbol needs a free slot. |
| Reaction names | Zero inline | Return emoji metadata, exact count and viewer state. Page people on explicit selection of one emoji, ordered by creation time and reaction ID. |
| Group DM memberships | No per-person ceiling | Approved exception. Page the visible list. Preserve hiding, leaving and invitations. The planned increase to 25 participants in one group is a separate change tracked in [#118](https://github.com/Concord-Voice/Self-Hosted/issues/118). |
| Channel groups | 500 per server | Separate from the existing channel quota. Validate moves against the actual ordered list, with a storage range of 0–499. Require a single atomic move before rollout. |
| General pages | 50 default, 100 maximum | Follow the audit convention. Return only eligible results. Emoji identity pages default to 20 and allow 1–20. The on-demand people list uses general pages. |
| Negotiated response | 256 KiB of serialized JSON per collection response | A proposed byte budget including metadata, cursors and embedded lists, before compression. Apply it alongside row bounds. Verify with real handlers and supported clients. |

### Why these defaults

One maximum page can hold an editor’s 100 targets by row count. The independent channel group ceiling follows the channel policy. A reorder must use one request regardless of group count. The 20-symbol rule bounds distinct reaction buttons and limits growth of stored identities per message. A popular symbol has one button at any count. One person joining many groups is a different operation from a single large group distributing keys. Preserve access to conversations and limit the work done for each list response.

Use 256 KiB (262,144 bytes) as a starting budget. In synthetic JSON with 25 participants and 256-byte previews, 50 conversations used 197,038 bytes and 100 used 394,038. With 64 KiB previews, 50 used 3,461,038 bytes. Optional fields and escaping change results. At 50 messages × 20 symbols, reaction-bearing objects with empty user arrays took 50,801 bytes, versus 160,801 with one person per symbol. Message bodies and history pagination have a separate contract.

Keep individual DM creation, mute preferences, role ordering, permission-bit definitions and audit retention with their respective owners.

## Write contract

1. Keep the existing authentication, authority, MFA, visibility, credential and lifecycle checks in their established order. Resolve the real parent and revalidate targets in the transaction. Preserve existing refusal semantics. Reject absent and out-of-scope override targets with the same target error after actor authorization.
2. Serialize every writer that can grow the same collection. Acquire the common lock **before** reading usage. With PostgreSQL 16 [Read Committed](https://www.postgresql.org/docs/16/transaction-iso.html), use a separate statement after obtaining the lock so the query sees the preceding commit. [Locking clauses](https://www.postgresql.org/docs/16/sql-select.html#SQL-FOR-UPDATE-SHARE) cannot lock aggregate results. Use the same `*sql.Tx` and request context throughout.
3. Check for a new identity first. A capped existence query or a count over at most the limit plus one is enough for simple inserts. For a replacement set, compare its projected keys with the locked set. Reject the entire operation if any affected parent would grow beyond its limit. Never copy a partial set.
4. Return `400` for invalid inputs, including invalid override targets, and `409` with `code=collection_limit`, a human-readable `error`, `collection` and `limit` for authorized capacity refusals. Keep existing authorization and transient conflict errors distinct. Roll back on failure. Emit no successful audit receipt, event or cache change for a refused mutation.

| Area | Serialization and side effects |
| --- | --- |
| Moderation | Use the server visibility and ban authority transaction in `members/handlers.go`. Keep `writeBanTx`, membership changes and the audit receipt atomic. Preserve confirm, refund, purge and ambiguous-commit handling. Do not introduce a count-based refusal without a separate policy decision. |
| Overrides | Reuse `LockServerVisibilityCapture` and existing authority locks. Resolve user targets against the parent's server membership and role targets against that server's roles. Re-read the exact synchronized child IDs under lock, retain the existing retry once on mismatch, then return the existing retryable conflict. Check every destination before changing flags or rows, including both copy paths, group moves and bulk reorder. Reject new copies from an over-limit source until reduced. Preserve authorized removals. |
| Voice and departure | Include `voice/temp_grants.go` in channel capacity admission, retaining visibility → lifecycle → override order. Preserve the temporary user `move_granted` conflict on generic sync and deletion. Only the dedicated revoke or permanent replacement path may consume that row. In kick, leave and ban transactions, revoke temporary grants through their lifecycle logic and remove the departing user's ordinary category and channel targets in this server. Preserve key revocation, cache invalidation, presence and voice rechecks. |
| Reactions | Retain `lockChannelMessageMutationTx`. Inside `withDMMessageMutation`, lock the eligible DM message row before toggling, keeping participant, block and hidden-range rules. In `toggleReactionRemoveFirstTx`, removal always remains possible. For adds, authorize custom emoji before checking distinct usage. Count physical emoji identities under the message lock, independent of the viewer. |
| Group DMs | Keep existing group-size, credential and participant checks. Do not count a person’s other group memberships during creation or invitation. |
| Channel groups | Hold the existing visibility and server locks. Count before create. Derive dense ranks from position, creation time and ID using wide arithmetic. Append at the old count. Validate a requested destination against 0 through min(count − 1, 499) before applying it. Reject invalid positions without writes. Preserve name-only edits and removals on grandfathered groups. |

### Bound synchronization and reorder work

Use a single target change per synchronized child for ordinary override edits where it gives the same result as a full sync. Prove equivalence for filtering, protected grants and stale copies. Otherwise use full replacement. Preflight distinct eligible children, rows removed and rows inserted under lock, across the entire operation. For in-policy data, at most 500 distinct channel destinations × 100 targets yields 50,000 copied rows and up to 50,000 old rows removed. Do not process a destination twice. This arithmetic bounds the fixture size. It cannot establish acceptable transaction time. Require the full scenario to pass the agreed lock and latency budgets before enabling it. If it fails, lower the tested ceiling or change the algorithm and repeat review. Never split an authorized change into partially committed copies. Keep departure, revocation and reduction available on older, larger sets.

Negotiate a single move through the existing group PATCH with a destination rank and an expected order revision. Compare the revision to the locked order, reject a stale move with a retryable conflict, shift the affected ranks and return the new revision. After a successful commit, publish the target event and a compatible group update for every other group whose rank changed. Apply the same rule when creating a group normalizes existing ranks, even with enforcement off. Publish nothing on rollback. Normalize sparse or tied ranks in stable display order on a structural write within the cap. Do not renumber oversized collections until reduced. During transition, accept legacy absolute positions from 0 through 499. With enforcement enabled, also check the current list length. A negotiated move always checks the current list length. When the flag is off and at least 500 groups exist, append at position 499 and use creation time and ID to break ties. Never derive a new position by incrementing the largest stored integer.

## Read contract

Advertise `features.collectionPagesV1` in `GET /api/v1/server/capabilities` only when the full HTTP contract is available. A supporting client requests `?page=v1` on the collection routes and may add `limit` and `cursor`. During rollout, callers without the opt-in retain the complete legacy contract. Reject an unknown page version, a misplaced cursor, duplicate parameters, invalid sizes or invalid cursors with `400`. Reject `offset` in the negotiated form. Preserve existing audit-log offset behavior for legacy callers only.

Return the existing object and its metadata plus `next_cursor`. The final page has a null cursor. An empty result uses a real array. Bans use a `bans` envelope only in the negotiated form, preserving the legacy bare array. For example, the last page of an empty negotiated conversation list is `{"conversations":[],"next_cursor":null}`.

| GET path below `/api/v1` | List field | Ordered key, with the final ID as a unique tie-breaker |
| --- | --- | --- |
| `/servers/{id}/bans` | `bans` | Creation time descending, ban ID descending |
| `/servers/{id}/audit-log` | `entries` | Creation time descending, entry ID descending. Preserve the existing maximum of 100. |
| `/channels/{id}/overrides`, `/categories/{id}/overrides` | `overrides` | Target type, creation time, override ID, all ascending. Return all capability and permission metadata on each page. |
| `/servers/{id}/channel-groups` | `channel_groups` | Position, creation time, group ID, all ascending. Include the order revision for moves |
| `/servers/{id}/channels` | `channels`, `channel_groups` | Page visible channels by position, creation time and channel ID ascending. Include the first bounded group page and its order revision on the first request and a separate `channel_groups_next_cursor` for the group route. Later channel pages omit group fields. |
| `/dm/conversations` | `conversations` | Latest visible message time or conversation creation time, then conversation ID, both descending. Resolve equal message times by descending message ID. |
| `/messages/{id}/reactions` | `reactions` or `users` | Page stored emoji ascending in history order, including older overflow. With `view=users` and one exact `emoji`, page eligible people by creation time then reaction ID ascending. Bind the view and emoji to the cursor. |

Apply scope and visibility before selecting a page. Use the same comparison, collation, precision and direction in the query and cursor. Preserve PostgreSQL's existing null order explicitly, descending nulls first and ascending nulls last. Encode a null bucket and compare within it without comparing a nullable tuple directly. See [row comparisons](https://www.postgresql.org/docs/16/functions-comparisons.html#ROW-WISE-COMPARISON).

Use one look-ahead row and resume after the last emitted key when the row or byte budget cuts a page short. Never use a whole-list total to decide completion.

For channels, apply the canonical visibility rules before limiting the ordered result. Select at most the requested number of visible channels plus one visible look-ahead in a consistent snapshot. Hydrate only that bounded set. Hidden channels must have no effect on page boundaries or whether a cursor exists. A viewer with no remaining visible channels receives an empty array and a null channel cursor. Keep the independent group continuation on the first request. Other collections that lose eligibility between selection and hydration may advance past examined candidates only if no unreturned eligible row is skipped.

Use the established opaque cursor approach in `channels/pending_keys_page.go` with a distinct purpose. Bind version, collection, principal, parent, filters and ordered key. Exclude page size from filter binding. Reauthorize every request. Reject mismatches and restart invalidated traversals from the first page. Derive a purpose-specific key from the existing shared server configuration once per router. Instances sharing that configuration can resume a page after a restart. Key rotation invalidates outstanding cursors. Restart from the first page on that response. Keep discovery off if initialization fails. Do not log cursors or private values.

For the binary v1 format, allocate 4 bytes for version, route, flags and key kind, 32 for principal and parent UUIDs and 32 for the canonical filter digest. Use a tagged key of at most 258 bytes. The largest case is a two-byte length and 64 stored emoji characters at up to four UTF-8 bytes each, per migration `000262`. Other keys use fixed-width rank, discriminator, timestamp and UUID fields. With the existing codec's 28 bytes of sealing overhead, the maximum is 354 bytes or **472 unpadded Base64url characters**. Enforce it before decoding. Recompute and test the bound if the format changes.

### Page size and progress

Measure the final JSON including the envelope and continuations. Build it incrementally with bounded buffers and bounded hydration batches. Reserve space for required metadata and continuations. Stop before a row would exceed either budget and resume at that row next time. Never advance over a deferred result. On the combined channel response reserve independent progress for both streams. If the first group cannot fit beside channels, return an empty group array with a continuation for the start of the dedicated group route.

For an item too large even on an empty page, use a documented, bounded representation with stable identity, ordering and an explicit deferred-field marker. For a DM, defer the whole preview and retrieve it through authorized message history. Never slice ciphertext. For historical text use the inspection rule below. Prove that required metadata and a minimal item fit on each route before advertising support. A size invariant failure must fail the request visibly, never loop on the same cursor or silently drop a row.

### Bounded enrichment

For message responses that embed summaries, use `reaction_summary=v1` independently of the message history cursor. Reuse the same capability. Apply it to channel and DM history, pins and toggle responses wherever a summary is present. Keep complete legacy summaries until the compatibility transition, including events sent to mixed recipients.

- In `dm/handlers.go`, select eligible conversation IDs and resolved sort keys first. Fetch preview bodies, unread counts, attachment metadata and participants only for returned IDs. Pass the request context through every query and bind UUIDs with [lib/pq v1.12.3 Array](https://pkg.go.dev/github.com/lib/pq@v1.12.3#Array) and `ANY($1::uuid[])`. Propagate failed hydration instead of presenting a partial success. Measure the latest-visible-message query separately. A page limit alone gives no bound on database work to sort candidates.
- Aggregate eligible reactions in SQL, including `count` and viewer-specific `me`. Negotiated history, pins, lookup and toggle summaries contain no reactor names or identities. Keep custom metadata and hidden-range checks. Do not infer viewer state from another person’s event. Preserve action and actor semantics during the legacy event transition.
- For more than 20 historical identities, negotiated history includes the first 20 and a per-message `reactions_next_cursor`. Provide all remaining emoji and authorized names through their separate continuations.

### Companion design · View reactions

Keep each message chip as a quick toggle. Expose a separate visible **View reactions** button beside the chip row. Announce the emoji label, count and pressed state. At capacity disable only new symbols. Tell people they can still use an existing emoji. Never imply that removing one person’s reaction necessarily frees a symbol.

| Decision | Rationale and alternatives |
| --- | --- |
| Desktop uses an anchored popover | A visible button works with mouse and keyboard and keeps the message in view. Right-click → **View reactions** opens the same popover. A shortcut alone is hard to discover. A second target on every chip crowds the row. A full modal obscures the message. |
| Mobile uses a sheet | Include chips and a visible tap target on the message. Long press can be a shortcut. A hover tooltip would exclude touch. Keep focus inside the active sheet. |
| Open on emoji and counts | Show **Select an emoji to see who reacted**. No preselected emoji or fan-out of name requests. Selecting an emoji inside the viewer only changes the list. It never toggles a reaction. A single expanded list would multiply requests and repeat people who used several emoji. |
| Page each selected list | Show **Load more** for the active emoji while its cursor exists. Expose historical overflow with **More emoji**. Cache pages only while the viewer is open to avoid repeating requests against the shared 30-per-minute viewer budget. |
| Preserve context during updates | Cancel superseded work. Match replies to session, message, emoji and request generation. A live update marks affected pages stale. Refresh the selected list on demand. Clear names on access loss or close. |

Use native focusable controls with visible focus and non-color selection cues. Support Enter and Space. Announce the selected emoji, count, loading, empty and error states. A fetch failure keeps prior authorized rows and offers **Retry** on that continuation. Respect throttling. If a reaction disappears, clear that list and invite another selection. If the message becomes inaccessible, close the viewer. Escape or Back dismisses it and restores focus to the trigger or a surviving message control. Verify keyboard, touch, assistive technology, reduced motion and shipped themes before rollout.

## Stored data and rollout

Preserve records above a new limit. Do not delete, truncate or silently reorder history during migration. Keep grandfathered rows reachable through pages and support authorized reduction. For existing oversized text, return a marked, bounded preview on negotiated list reads, preserving the original in storage. Keep audit evidence intact. Require an authorized inspection path for the original before retiring its legacy representation.

Add reversible checks for nullable `server_bans.reason` using `char_length(reason) <= 512` and `channel_groups.position` in 0–499. Stage application validation first. Preflight both tables and report counts only. If historical rows conflict, keep the affected constraint out of automatic startup migrations until an approved repair preserves the original data and makes ordinary updates safe. Preserve valid updates to old rows in the interim. Enforce the text check on the stored reason and the position check on the stored integer. Use separate add and validation migrations. Serialize the two cleanliness checks against writes, mark newly created constraints with their owning migration, and roll back only those owned constraints. Reject conflicting names before installing either check. [PostgreSQL's NOT VALID](https://www.postgresql.org/docs/16/sql-altertable.html) still checks later updates, including unrelated edits. Validate only after compatibility and data checks. Use separate concurrent index migrations only where representative query plans justify them.

1. Ship opt-in reads with capability discovery. Keep complete legacy responses during transition. Enable each approved write limit only after preflight, workload checks and its client prerequisites pass. Require atomic moves for groups. Enable new count checks with `COLLECTION_LIMITS_ENABLED=true` only after all applicable gates pass. Never present a partial list as complete.
2. Deliver companion clients. Keep the last good snapshot while loading, reconcile incoming events by identity, cancel superseded requests and retry failed pages. Resolve every continuation before treating an override list as editable or replacing authoritative channel groups. A moving list is a live view. On order changes, reconcile by ID and refresh from the beginning. A static traversal must return each eligible identity exactly once.
3. Verify Stable, previous minor and active Pilot independently against old and new servers. Switch shared WebSocket summaries only after all recipients can use count-only summaries and on-demand inspection, unless delivery is negotiated per recipient. Require release approval and evidence that all supported consumers page correctly before retiring legacy behavior. After cutover, require the paged contract on covered routes and return `400` with `code=page_version_required` for missing negotiation. Retain the existing version gate for unsupported client versions. Hold acceptance while any complete-list path remains.
4. Roll back by withdrawing advertisement and reverting compatible clients to the prior complete contract while available. Keep enforcement only where its recovery controls remain available. Preserve access to leave, revoke and reduce throughout rollback. After legacy retirement, roll back only to a version with the paged contract. Reverse schema changes in dependency order without touching stored data.

## Mandatory acceptance criteria

- Every capped writer has a common serialization test. A refusal leaves parent, child, audit and outbound effects consistent. Over-limit fixtures remain readable and reducible. Verify bans and group memberships remain independent of list size.
- All eight reads above have bounded results, scoped continuations and deterministic traversal tests. Verify the per-emoji people view, byte-boundary progress, synchronization cost, atomic moves and zero inline identities.
- Existing rows, mixed clients, reversible migrations and the independent server distributions pass the [verification matrix](../plans/2026-12-26-181-collection-pagination.md#verification-and-release). No new blocker or critical issues, no new high-confidence security hotspots and at least 80% new-code coverage where the configured gate requires it.
- Publish the API contract, backend conventions and threat-model changes with the corresponding code. Keep the release decision separate from passing local tests.
