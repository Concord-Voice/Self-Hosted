# Server member management and inactivity pruning

**Design for approval · Self-Hosted control plane · 26 December 2026**

## Existing behavior

At `f6f160277`, member reads expose the join time. Account creation exists on the user row. Other members' saved disconnect timestamps are intentionally withheld even from the server owner. The hub records invisible disconnects for account inactivity, so using that value would disclose hidden sessions through results or ordering. Optional personal Activity History also has a different audience.

The role handler already removes the assignment transactionally. Isolated tests against the current control plane verified a committed row count of one after assign and zero after DELETE, the same result in a fresh roster, restoration of base permissions, voice permission re-evaluation and linked-chat access revocation. The existing permission rules remain authoritative.

## Shared contract

The base roster stays at `GET /api/v1/servers/:id/members`. Keep its audience and response intact. The existing capability response advertises `features.memberManagement` as version `1` when the additional routes are usable. Treat omission, an unsupported version or a missing grant as unavailable. Existing roles, live presence, name search and join dates work on older servers.

All routes below are relative to `/api/v1/servers/:id`. Require current authenticated membership, check effective permissions on the server, bind results to this account and server, and return private, non-cacheable responses.

| Route | Purpose |
| --- | --- |
| `GET /member-management` | One bulk supplement for the loaded roster. Return server time, allowed fields and prune bases, coverage by basis and rows keyed by `user_id` and `joined_at`. Include `account_created_at` and, when authorized, `last_visible_online_at` and `last_server_activity_at`. |
| `POST /member-prune/preview` | Accept only `basis` and `period`. Return the actor-bound preview ID, expiry, frozen cutoff, eligible total, exclusion counts and up to 25 candidates with their ID, membership join date, display identity and qualifying date. No memberships change. |
| `POST /member-prune/confirm` | Accept the preview ID and an explicit nonempty subset of distinct candidate IDs. Return results per selected member and summary counts. A repeated confirmation with the same selection returns the recorded outcome. |
| `GET /member-prune/:preview_id` | Recover the authorized execution status after an interruption without initiating work. An expired or unavailable result requires a roster refresh and a fresh preview before any further removal. |

Use **User ID** for the existing account UUID in `user_id`. The roster hides this value until an explicit reveal and offers copying while hidden. Label `last_server_activity_at` and the `server_activity` criterion **Last Server Activity**. These presentation choices require no change to the wire fields or identifier format.

Use `visible_online` or `server_activity` with exactly `7d`, `15d`, `30d`, `60d`, `90d`, `6mo` or `1y`. Server UTC is authoritative. Days are elapsed 24-hour periods. Subtract six calendar months or one calendar year, clamping to the last valid day. A date exactly on the cutoff stays. Dates travel as RFC 3339 instants, preserving subsecond precision for membership comparison. Use local display dates and show the full cutoff with time zone before confirmation.

| Authority | Available actions |
| --- | --- |
| Assign Roles, Kick Members or View Member Activity | Enter Members and use the base roster, join and account dates. Keep the usual owner and Administrator semantics. |
| Assign Roles | Edit server-permitted assignments through the existing POST and DELETE operations. A separate Manage Roles grant still governs editing role definitions. |
| View Member Activity | Read and filter visible-online and all-channel aggregate dates. The proposed new server-only grant is available to the owner and Administrator, and otherwise requires explicit delegation. |
| View Member Activity **and** Kick Members | Preview and confirm pruning for supported bases, subject to current target hierarchy and normal moderation restrictions. |

Never expose a peer's private `last_seen`, private Activity History, hidden status, channel names, event type or message content in the supplement, sorting, counts or outcomes. Online and DND count as visible online. Invisible and Offline look identical to other members. A member using Invisible can still send a message or join voice. That counts only as server activity. No observed event means **Unknown**. Exclude unknown dates, insufficient coverage, self, owner, administrators, equal or higher ranks and currently visibly online members from pruning for either basis. Exclude members currently in server voice without revealing the channel. Treat missing evidence as a reason to keep a member.

Pruning removes server membership only. It retains messages, does not ban or delete accounts and never runs automatically. List filters never define removal scope.

## Collection and privacy

**Permission.** Propose `PermViewMemberActivity` at the next free server bit (38 at design time, verify before implementation). The role editor explains that this includes activity dates from restricted channels without any channel or content details. Include it in the server permission catalogue, tier and grant checks, Administrator and owner paths, effective MFA handling and cross-client wire tests. Exclude it from channel and category overrides, defaults and automatic moderator grants. Keep the account creation timestamp restricted to management reads. Only the caller's effective rights determine fields and usable bases. Test unknown-bit preservation on older role editors before enabling delegation.

**Scope.** Store one monotonic aggregate per current membership, keyed by server and user, linked to the composite membership key with delete cascade. Capture and compare the exact `joined_at` inside the write. Discard stale events from an earlier membership. Keep only the last server activity and last visibly online instants plus the minimum evidence for freshness. Use nullable `TIMESTAMPTZ`. Carry no message, channel, call, device or content identifiers in the aggregate. Discard the aggregate on leave or account deletion. No retained event timeline or reconstruction of prior history. Document collection and retention separately from personal Activity History before enabling writers.

**Last Server Activity.** Update the maximum inside the committed message insert or accepted server voice participant transaction, serialized with membership removal. Use server time and the existing admission and replay checks. Count a newly accepted join once. Exercise reconnect and the heartbeat path that shares the participant writer. Do not count voice heartbeats, duplicate admissions, private calls, DMs, typing, reads, reactions, message edits, rejected sends or rolled-back events. Message expiry or deletion must not move a date backwards.

**Visible online.** Observe the public Online and DND transitions and confirmed visible heartbeats after audience and suppression decisions. Commit a final visible observation when a visible interval ends. Going invisible and going offline close the same interval. Hidden connects, heartbeats and disconnects never update it. Use a coalescing writer off the hub loop, tagged with the membership and event time. Reject stale generations and events before a rejoin. A currently visible interval overrides stale historical values for display and blocks pruning. A writer failure must block eligibility until coverage can be trusted. Exclude always-hidden members from the visible-online basis when they have no observation.

**Continuity.** Track independent observation start, freshness and generation per basis. Start after all serving writers can record the basis. A mixed fleet, stale lease, missed event, crash with undrained observations, rollback or unverified rollout invalidates affected coverage. Begin a new interval after recovery. Require the membership and verified interval to span the entire selected window, and a known qualifying date strictly before the cutoff. Never convert a null, rollout date or join date into an activity event. Short windows can qualify while longer ones are still gathering evidence. Keep a basis disabled unless continuous tracking and the final check can both be proven.

## Preview and execution

1. Validate bounded request bodies and allowlisted values. Use a single server-side UTC cutoff, independent of client filtering. Require both permissions on preview, execution and result lookup. Separate unsupported, insufficient coverage, no matches and read failure.
2. Evaluate every eligible membership for the chosen basis. Show the oldest first with user ID as tie-breaker. Save an opaque five-minute preview in PostgreSQL with actor, server, actor session binding, cutoff, coverage generation, target IDs, original join instants and observed values. The preview performs no kick, purge, reservation of membership or notification. Reject unexpected fields, duplicates, cross-preview IDs and oversize selections.
3. Bind the first confirmed selection to the preview exactly once. Use one transaction per selected member, in consistent ID order. Reuse the ordinary non-purging kick handler's authorization, eligibility checks, audit and authority transition. The existing purge-only step-up does not apply to a plain kick. Preserve any server MFA restrictions on effective permissions, rate limits, credential checks and normal admission behavior. Never invoke purge to obtain verification.
4. Preserve visibility capture, login-family barrier, ordered user locks, credential guard, server lock, effective permission and hierarchy checks and channel authority lock order. Lock the current membership and re-read its aggregate after waiting. Compare the original membership and coverage generation. Serialize qualifying activity writers with the same membership check. Before delete, check fresh visible presence and current voice protection without exposing hidden state. Fence pending visible observations so no published transition can race a stale removal. A lost freshness check skips the target. New qualifying activity, rejoin, owner change, promotion or permission loss must prevent removal.
5. Record the durable outcome in the same transaction as membership removal and the ordinary kick audit. Preserve cache invalidation, socket eviction, voice enforcement, channel revocation, key rotation and notifications. Never bulk-delete memberships. Reuse existing post-commit handling for delivery failure. Preserve the distinction between a confirmed commit with delivery trouble and an ambiguous commit. Reconcile unknowns from the durable result before reporting success.
6. A repeated request cannot apply a second removal. Status lookup is read-only. Reject changed selections and expired unconfirmed previews. An interrupted batch reports completed outcomes and any unprocessed members. A fresh preview is required for further attempts. Expire unused previews after five minutes and remove execution receipts after 24 hours. Omit private dates from ordinary audit messages, analytics, errors and logs. Rate-limit preview and confirmation separately and charge target work to the existing moderation budget.

Return stable per-target outcomes for removed, removed with delivery pending, skipped, failed or unconfirmed. Use 400 for invalid input, 401/403 for missing identity or authority, 404 for unavailable resources, 409 for stale or changed previews, 429 for throttling and 5xx for unavailable reads or uncertain execution. Do not expose partial or unauthorized candidate lists. A successful preview alone never authorizes execution.

## Acceptance and rollout

Require isolated end-to-end proof for both bases, the seven boundaries, equal-to-cutoff exclusion, invisible equivalence, limited history, inactive writers, absence of content in the projection, member and role races, duplicate submissions, partial commits, post-commit effects and old clients. Load-test the bulk query and bound the additional cost of visible heartbeats. Apply additive schema first, then writers, then authorized read availability, then preview and execution as evidence matures. Suspend the affected basis before writer rollback. Keep the ordinary roster and roles working during partial deployment. No client version floor change or live removal is part of this design.
