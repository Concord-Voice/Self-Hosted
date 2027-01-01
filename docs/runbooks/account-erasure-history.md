# Account erasure and conversation history

**Staged in Self-Hosted. Admission is disabled.** Discovery returns
`features.accountErasureHistory = {"version":2,"enabled":false}`. The router
registers the six version-2 routes, but they are unavailable unless a decision
service is injected. There is no activation setting, scheduler, storage
provider, or independent journal witness. The tracking table starts empty. Do
not insert a tracking row to enable this feature.

The legacy flow retains its existing behavior and cannot express a history
choice. A client that understands this contract must never retry an unavailable
or uncertain request against the legacy endpoint. If discovery is absent,
incomplete, unknown or disabled, direct the account holder to verified
assistance from the instance operator. Do the same if they cannot sign in,
lose their receipt or need a later request. The operator owns the disclosure,
retention rules, hold decisions, recovery procedures and support channel.
[Retention policy](../policies/data-retention.md#account-deletion) work under
#72 remains separate.

## Staging limits for #861 and #862

The internal workers run only in isolated tests. The account holder must
choose Keep or Purge explicitly. Neither is preselected. Never infer a
choice from a legacy request or a missing decision.

- Keep detaches eligible legacy attribution while preserving ciphertext,
  key version and existing expiry fields. Purge removes the reviewed author's
  posts and links. A channel reply loses its target but keeps its own text.
  A private conversation requires its own reviewed retirement decision.
- The content worker processes one item per transaction. An unresolved hold
  excludes that item from normal reads. Other eligible items continue. A
  restricted job resumes when an item is free of every hold, including the holds
  of other operations. Finalization requires all content receipts, the original
  generation and no outstanding account blockers. An attachment that was deleted
  earlier blocks it until the storage sweep confirms the deletion. The receipt
  distinguishes active completion from delivery and physical disposal.
- The journal records an explicit action and prior operation position. A
  reservation alone authorizes no work. The journal persists an outcome
  only after the witness confirms the same event. An explicit writer fence
  is required to resolve an abort. A worker requests that fence whenever it
  stops before it sends the commit. After a sent commit, only the witness can
  settle the position. Neither a rollback notification nor a
  local outcome file proves the result. A missing outcome, stream gap or
  conflicting identity blocks replay. The file checkpoint adapter assumes
  one fenced writer with a private directory outside the restore set.
- The media worker needs the independently verified staging event before
  calling a provider. A lease alone cannot start disposal. The worker
  journals the attempt, rechecks the exact generation, and records either
  a retry or verified absence against the same obligation and lease token.
  A new attempt needs a higher token. The backlog reports counts, the oldest
  outstanding time and failure classes. No production upload path provisions
  that inventory. Deleting a server, channel, conversation or account still
  removes the file row. The registered generation and its obligation stay. If
  the row goes first, the content worker still stages the registered object.
  Before any upload path registers generations, define when a registry row for
  an absent object is removed. Nothing removes one today.
- A hold must name a target that still exists. Placement waits for work already
  running on that target. It fails if the target is gone, or if the file or
  derivative is already staged for reclaim. A release always works.

Keep the feature disabled until cross-version readers, provider receipts,
complete writer coverage and an independently witnessed restore are proved.
An interrupted restore can leave a persistent quarantine. See the
[recovery procedure](selfhost-backup-restore.md#staged-862-recovery-boundary).

## Decision and email flow

Use the [OpenAPI contract](../api/openapi.yaml) under
`/api/v1/privacy/erase-account/v2`. All replies use `no-store`. Keep passwords,
one-time codes, email tokens and status receipts out of URLs, logs and support
tickets. The only post-sign-out route is the rate-limited `POST /status`.

```text
GET /preview (read-only, ten minutes)
  blocked or unproved ──> resolve transfer or seek verified help
  eligible ──> select one action and separately approve each private loss
            ──> POST /prepare ──> ready, receipt issued once
                               ├─ GET /review ──> check choice and losses
                               ├─ POST /cancel or timeout ──> no admission
                               └─ POST /confirm with fresh proof
                                   ├─ email_confirmation_required (active)
                                   └─ erasure_in_progress (access revoked)
                                       └─ fenced contexts ──> #861 and #862
```

Start with neither action selected. Keep (`keep_eligible`) preserves only
previously eligible history. Purge (`purge_authored`) denies normal reads of
the account's authored items at admission. Both remove account access and
require the same independent account, profile and Activity History cleanup.
Neither action authorizes loss of an entire shared context. Show the operator,
account, selected action, fixed losses and exact authorized retirements again
before confirmation. Existing recipient copies remain outside this process.

Submit an explicit ordered `context_decisions` array, including `[]` for no
retirements. Each permitted loss needs its exact ID, revision and affirmative
approval. The nonce is a fresh UUIDv4. Missing, null, repeated, unknown or
conflicting fields fail validation. Acknowledgment of ownership, the selection
in another dialog and the email link carry no choice.

```text
ready + unverified recipient + proof
  └─ commit verifier ──> send email after commit ──> account still active
       ├─ opening a link alone ──> no state change
       ├─ changed binding, expired or invalid token ──> no admission
       └─ review + matching token + fresh proof ──> consume and admit together
```

Review and email authority expire within 15 minutes of preparation. Cancel
and prepare again after a changed choice or failed delivery. Pending
candidates are discarded on cancellation or expiry cleanup. Repeating the
same preparation does not return the secret again. Without that first response,
cancel while authenticated and prepare afresh before confirming. A timeout
or a server error after confirmation may follow a commit. Check the stored
operation ID and receipt using `/status`. Never guess from HTTP 202 or logout.
Status distinguishes active data, delivery and physical storage. Receipt access
ends 30 days after admission while work is stalled. On the first completed
resolution, the receipt window moves to 30 days after completion only when the
admission receipt remains unexpired and has not been shortened. A cancelled or
expired receipt is unauthorized and returns `401`. Retries cannot renew a
receipt. A mail-delivery failure after the confirmation transaction commits can
return `503`. Check `/status` before preparing or confirming again.

## Scope and access

| Context | Decision before admission | Transition |
| --- | --- | --- |
| Owned server | Complete a separate transfer and obtain a new preview. Even apparent solo ownership lacks proof of exclusive past use. | Never infer authority to delete a server. |
| Ordinary and voice-linked channels | Include the server, both sides of a link, membership and key epochs. Incomplete initial distribution blocks admission. | Remove server membership and fence sibling channels together. Record cache invalidation and replay work. |
| Direct and group conversations | Check creator, participants and current epoch. Hidden or cleared history still has participants. | Remove the departing participant's grants, pending requests and voice participation. Clear a departing creator without promoting anyone. One remaining peer has read-only history. |
| Personal DM | Require affirmative retirement approval for that specific proven personal context. | Record a separate retirement obligation for the content worker. |
| Open seat, server boost slot, enrolled account key or stored feedback screenshot | End or remove it, then obtain a new preview. Confirmation repeats the check. | None. The preview reports `account-obligation` and offers no action. |
| Empty, last-member shared or ambiguous former-creator context | Require verified help. | Never promote, delete or add members to make admission possible. |

Preparation stages a repeatable-read candidate outside the final user lock.
The current bounds are 128 contexts, 1,024 members per context, 4,096 items
and 32,768 grants per candidate. Exceeding a bound rejects the whole request.
These limits bound staged records. They do not certify query latency or
deployment capacity. Confirmation locks the account and family, verifies the
same tracking generation and sorted revision set, then rechecks proof and
readiness. Stale inputs require a new review. Only a committed operation
activates the historical restrictions.

Historical grants can only narrow ordinary access. Preserve live membership,
permissions, time limits, DM hidden ranges, pin exceptions and original key
eligibility. Membership or key removal discards applicable grants. Rejoining
cannot restore them. Check list and detail previews, unread counts, the latest
page and cursor pages, pins, replies, attachment summaries
and file downloads together. A surviving authorized reference is independent
of the uploader. A detached file cannot confer a new history right.

### Reader and storage inventory

| Existing dependency | Required treatment |
| --- | --- |
| `servers.owner_id` and `dm_conversations.created_by` cascade with the user | Retain the legacy foreign keys until cutover. Only a coordinated DM departure can clear the live creator and set `creator_departed`. |
| `messages.user_id`, `dm_messages.user_id` and `media_files.uploader_id` cascade | Block user deletion during outstanding scoped work. The staged #861 worker reconciles both attachment link tables and detaches or removes authored records before final account deletion. Proof against real upload inventory and storage providers remains open. |
| Membership, wrapped keys, DM read states, hides and reactions cascade. Pin actor and purge actor/target references can become null. | Capture eligibility before revocation. Preserve independent contributions, enforce pin and reply visibility, and remove residual attribution before delivery. |
| `account_erasure_jobs` cascades | Only legacy workers may lease it. Generation 2 uses independent operations, jobs, context progress and durable events. |
| Search, exports, notification events, cached pages and offline devices | Gate release on end-consumer evidence. Suppress inaccessible snippets, badges, mentions, profile actions and cached references. Server SQL alone cannot prove client behavior. |

For eligible legacy rows with absent format metadata, use `author_deleted`
or `uploader_deleted` and the neutral label **Deleted account**. Omit the
departed legacy identifier. Never navigate to a profile. Preserve the original
ciphertext and epoch. [ADR 0051](../adr/0051-nonmedia-e2ee-context-and-credential-domains.md#canonical-non-authority-context)
still governs authenticated context. No writer, verification rule or key
format changes here. Authored `message-v1`, uploaded `attachment-v4`, unknown
format metadata and live encrypted uploads without an epoch prevent admission
until reader proof and an approved identifier treatment exist. Never invent
an identity, rewrite ciphertext or issue old keys to compensate.

## Limits of the local verification

On 27 December 2026, an isolated PostgreSQL 16 rehearsal applied the five
erasure migrations (then 276–280, now 291–295),
reversed all five and applied them again. It retained 10,000 conversations
and 50,000 DM messages after each pass. The 15 successful invocations on
the reviewed schema took 26–47 ms each including client startup.
A competing writer forced the three-second timeout on the first migration. The failed
transaction left the schema unchanged. Each of the five down migrations
refused to roll back protected state in a separate transaction.

A second fixture concentrated 50,000 messages in one conversation. During
the upgrade, the attribution migration took `ACCESS EXCLUSIVE` locks on both message tables
and the media table. The media reclamation migration took `SHARE ROW EXCLUSIVE` locks on
both link tables and the media table when installing triggers. A concurrent
writer completed 180 of 180 updates, averaging 1.58 ms per transaction.
With 128 viewers for each of 1,000 items, `erasure_history_can_read`
allowed all 1,000 for a sampled viewer and zero for an excluded account.
PostgreSQL used the viewer index to look up that viewer’s 1,000 audience
entries. These tests used synthetic rows and a single local writer.
Measure lock waits on a representative copy before an operator rollout.

Migration 000299 replaces the nested form of `erasure_history_can_read` from
000293, which PostgreSQL planned again for every message. On an empty erasure
history, 20,000 checks took 11.0 s before it and 1.6 s after it. A test compares
the two forms over every combination of the access rules.

An earlier PostgreSQL 16 rehearsal rolled back from 275 to 272 and reapplied
273–275, one migration per step. Each step preserved 10,000 synthetic
conversations and 50,000 messages. The creator constraint was unvalidated
at 273 and validated at 274 in both directions. At 275 both collection
constraints remained validated and the tracking table was empty.

Before renumbering, a concurrent writer forced the three-second lock
timeout on downgrade without changing the schema. All three migrations
refused downgrade with protected state. Recheck lock waits and timings
under deployment load before qualification.

The group limit is 25 people, the creator included. The private-call subject
bound holds two full groups, and a test covers the role and epoch transition
of a full group. Recheck a full group call with real media connections before
qualification.
Database voice rows alone cannot prove that a media connection has closed.

## Drain, rollback and recovery

1. Apply migrations through 295 before starting a binary that queries the new
   columns and functions. Verify the capability stays disabled and the
   tracking table is empty. Rehearse the upgrade and downgrade with synthetic
   populated data and measure lock waits under anticipated load.
2. Before a future cutover, close legacy intake and confirmation on every
   serving node, including older binaries. Expire outstanding uncommitted
   intents and drain existing jobs under their original authorization. Never
   backfill a choice. Escalate ambiguous outcomes with access still disabled.
3. Verify the complete writer registry, actual supported readers, separate
   status route, expiry sweeper, proof and mail adapters, and generation 2
   worker participation. The scheduler and production service adapters remain
   disabled in this change. A 30-second lease uses an owner and increasing
   token. Each transition commits its effect, checkpoint and event together.
   Retry delivery by operation, event and event key. Handoff is not completion.
4. The staged #861 workers consume the operation, action, manifest, item cutoff,
   grants and private losses in isolated tests. Before activation, prove both
   link families, later removals, scoped holds, billing and provider retries,
   Activity History cleanup and object disposal on a real deployment. The staged
   #862 verifier needs independent ordered replay coverage. Quarantine restored
   data until restrictions, revocations, later removals and expiry have been
   reapplied before traffic or other effects. A missing segment blocks reopening.
5. Require operator approval of the disclosure, support and evidence lifetimes,
   then separate deployment and activation approval. No client, recovery or
   provider release is implied by this work.

Before any scoped state exists, quiesce new readers and writers and return
to compatible binaries before reversing 303 through 291 in descending order. The 300 down refuses while an account recovery window is active or a `secondary_mfa` phone operation exists. The 297 down refuses while an audit hold exists.
Migrations 276–288 belong to other work. Leave them in place when rolling back
this change. An older target also requires the rollback checks of each of
those migrations. See the [migrations README](../../services/control-plane/migrations/README.md).
Stop the control plane before reversing 291. That step reads all of `messages`,
`dm_messages` and `media_files` while it blocks every other read, so its
duration grows with those tables. The three-second limit covers only the wait
for the lock.

Each down migration refuses while its state exists: media generations, reclaim
states or obligations (295), mutation receipts (294), holds or progress (293),
item audience limits or viewers (292), and detached authors or uploaders (291).
A refusal changes nothing but leaves the previous version marked dirty. Confirm
that the objects of the refused migration still exist, then force the version
back to that migration's own number, for example 295 after a refused 295 down.
A failed upgrade leaves its own number dirty with nothing applied. Confirm that
its objects are absent, force the number before it, then migrate again.
These steps need `cmd/migrate` from a source tree. A self-host install has no
supported in-place downgrade. See [the 000211 steps](selfhost-backup-restore.md#migration-000211-voice-any-rank-permissions).

If any of that state, tracking, operations, departed creators or read-only
conversations exist, keep compatible readers, jobs, schema and replay protection. Close intake,
preserve obligations and repair forward. Never remove guards or evidence to
force a downgrade.

## Event delivery and retained history

The reader predicate must protect unread counts, detail and list responses,
pins, reactions, replies, attachment summaries, and downloads. Do not publish
an item to ordinary real-time fanout when recipient filtering cannot apply the
same historical grant. For persisted DM messages, the hub checks each recipient. Channel pin and
reaction updates for admitted items require the historical grant and a
fresh channel history permission check in the delivery worker. A denied
item leaves the reader's channel subscription intact.
