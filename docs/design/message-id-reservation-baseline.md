# Message-ID Reservation Baseline

Migration 000206 is a dormant prerequisite for a future `message-v1` writer. It
does not select an E2EE format, change a route, enable a writer, or change
client-visible responses.

## Reservation contract

`message_id_reservations` is one permanent global UUID namespace shared by
`messages` and `dm_messages`. It deliberately stores only `message_id`: no
sender, scope, content fingerprint, timestamp, or message metadata is retained.
Insert triggers reserve every new ID atomically, ID-update triggers reject an
identifier change, and truncate capture prevents an administrative truncation
from reopening an ID. The temporary delete-capture triggers preserve a legacy
ID if deletion races the online baseline scan.

The database rejection is one generic unique-violation shape. A future writer
must keep its externally visible conflict response uniform for a mismatched
retry, a deleted or retired ID, a cross-scope ID, and a legacy ID; it must not
turn reservation state into an oracle.

## Operator procedure

1. Apply migration 000206. It performs DDL only; it intentionally does not
   scan existing message tables under an exclusive migration lock. It has a
   five-second DDL lock timeout. If the timeout is reached, resolve the
   conflicting transaction and inspect the migration state. Migration 000206
   can be marked dirty even if PostgreSQL rolled back its DDL. Verify the
   actual schema and the last successfully applied migration. Follow the
   [dirty migration recovery procedure](../../services/control-plane/migrations/README.md#dirty-migration-state)
   to restore the verified clean version before retrying 000206. Confirm the
   migration completed cleanly before starting the backfill.
2. During a normal maintenance window, run `message-id-reservation-backfill`
   with the intended database URL and a bounded `--batch-size` (default 1,000).
   No total runtime deadline is imposed by default, so a large table can finish
   its keyset scan; `--timeout` supplies an explicit total deadline when an
   operator needs one. A timed-out or cancelled command leaves the gate closed
   if it stops before the gate commits. A rerun in that state begins the
   keyset scan again. The command takes a
   dedicated advisory lock, first rejects any pre-existing cross-table UUID
   collision, then keyset-scans each table in bounded batches.
3. The command rechecks the cross-table collision condition and both
   table-to-reservation anti-joins, then commits
   `message_id_reservation_rollout.backfill_complete = true`. It removes the
   temporary delete-capture triggers in a separate cleanup transaction. Trigger
   removal uses a transaction-local five-second lock timeout, so it fails rather
   than queueing an exclusive lock behind ordinary message traffic. A cleanup
   failure leaves the verified gate committed and the temporary triggers in
   place; rerunning the command revalidates the baseline and retries cleanup
   without rescanning either message table.

The operation never deletes rows to resolve a collision or make an anti-join
pass. Investigate and reconcile a failed database manually; do not set the gate
by hand.

## Future activation gate

A later message-v1 writer must fail closed unless the singleton rollout row
exists and `backfill_complete` is true. It must use the one global namespace for
both channel and DM writes and preserve the uniform conflict rule above. This
PR intentionally ships neither that writer nor a client capability gate.

The down migration is intentionally restrictive: it takes locks before its
checks and refuses once any message, reservation, or verified baseline exists.
It never drops retained reservation state just to make a downgrade succeed.

## Prospective issuance quota (migration 000208)

Migration 000208 bounds the growth identified after the baseline merged. It
does not remove or rewrite any reservation. It counts actual new channel and
DM message inserts after installation across 64 permanent budget rows totaling
5,000,000, plus an active-account lifetime ceiling of 250,000. Each new insert uses a
server-selected starting shard and probes remaining shards if that row is full.
Every inserted system message, including expiration-policy events and DM call
events, spends the attributed user's account budget. Deleting or expiring a
message never restores that budget. A long-lived active account can reach its
lifetime ceiling through ordinary use and then cannot send messages or create
new durable system events until an operator raises the account ceiling. Account
counters are removed on account deletion. Both ceilings can be raised
by an operator only after checking free space. The initial limits are
operational headroom, not a claim that every self-hosted disk can hold that
many rows.

Historical backfill and temporary delete/truncate capture do not spend this
prospective budget. Their possible new rows are bounded by the finite set of
pre-migration message IDs. The total reservation count can therefore exceed
the prospective ceiling; inspect the actual baseline before promotion.

An `AFTER INSERT` trigger charges only a message row that was really inserted.
A same-ID `ON CONFLICT` retry does not spend the budget. At either ceiling, a
new channel or DM send fails and its transaction rolls back the attempted
reservation. HTTP `POST /messages` returns 507 with
`code: message_storage_capacity`; WebSocket channel and DM sends emit an
`error` frame with the same code. No response distinguishes the account and
global ceilings. Deleting messages never returns quota.
Channel and DM expiration-policy changes that require a durable event row also
return 507 at the ceiling and roll back the policy change.
DM call-event history is best effort: at the ceiling the call lifecycle still
completes, but the event row and its same-transaction conversation respawn are
omitted. The server logs this as a capacity warning; a later call event is not
automatically retried against a permanently full budget.

Before deployment, record current size and disk headroom:

```sql
SELECT count(*) AS reserved_ids,
       pg_total_relation_size('message_id_reservations') AS reservation_bytes
FROM message_id_reservations;
```

The exact count scans the reservation table; run it during a quiet period on
large installations.

Monitor the prospective budget with this read-only query:

```sql
SELECT sum(issued) AS issued, sum(max_issued) AS maximum,
       sum(max_issued - issued) AS remaining
FROM message_id_reservation_quota;
```

For the active accounts nearest their individual ceiling:

```sql
SELECT usage.user_id, usage.issued,
       policy.max_per_account - usage.issued AS remaining
FROM message_id_reservation_account_usage AS usage
CROSS JOIN message_id_reservation_policy AS policy
WHERE policy.singleton = TRUE
ORDER BY usage.issued DESC
LIMIT 20;
```

If the host has capacity for more reservations, the operator may raise a
ceiling explicitly, for example:

```sql
UPDATE message_id_reservation_quota
SET max_issued = 93750
WHERE max_issued < 93750;
```

From the initial 78,125-per-shard default, this example raises all 64 shard
ceilings evenly, making the aggregate limit 6,000,000. Inspect the current
per-shard ceilings before applying it. Raising the account limit is a separate
explicit update to `message_id_reservation_policy.max_per_account`.

No automatic increase or counter reset occurs. The down migration refuses on
a populated installation; retain this migration and use a compatible binary
instead of dropping history or undoing a security bound.

## Isolated issuance pools (migration 000209)

Migration 000209 installs dormant pool accounting. Until activation, the
000208 limit and the monitoring query above remain authoritative. Installation
does **not** itself isolate users: an operator must fund separate pools and
admit their authors and servers. No account, server or membership endpoint can
grant capacity. An unadmitted user uses the finite public pool after
activation; users of that pool can still exhaust one another's capacity.

### Prepare an allocation

Before staging, record the old issued and ceiling totals, reservation size,
free disk and backup state. Decide how much of the unspent ceiling to assign
to the public pool, each protected pool and unallocated reserve. The public
pool must have a positive cap. Never use a self-created server or ordinary
account verification as proof of protected admission. Record which live
authors may debit each protected pool and which server uses it. A channel
write spends a server's protected pool only when its persisted author is bound
to that same pool; other channel writes spend the public pool. DMs spend the
author's protected pool, if bound, or the public pool. Recipients and
conversation creators cannot choose a pool.

Use operator-supplied budgets in an authorized PostgreSQL session. The pool
procedure generates an opaque UUID; never use an account or server ID as a
retained pool identifier. The following is a `psql` template; bind budget and
principal variables from the approved inventory before running it:

```sql
SELECT sum(issued) AS legacy_issued, sum(max_issued) AS installation_ceiling,
       sum(max_issued - issued) AS available
FROM message_id_reservation_quota;

SELECT message_id_quota_create_pool(TRUE, :public_cap::bigint) AS public_pool_id \gset
SELECT message_id_quota_create_pool(FALSE, :protected_cap::bigint) AS protected_pool_id \gset
SELECT message_id_quota_bind_author(:'author_id'::uuid, :'protected_pool_id'::uuid);
SELECT message_id_quota_bind_server(:'server_id'::uuid, :'protected_pool_id'::uuid);

SELECT sum(max_issued) AS staged_cap FROM message_id_quota_pool_shards;
```

Stage all intended bindings and check that `legacy_issued + staged_cap` does
not exceed `installation_ceiling`. Include all intended channel authors and
DM authors in the review; a missing or mismatched binding falls to public.
Staging changes no live write until activation. Do not activate with only a
public pool if the goal is cross-tenant isolation. Before the maintenance
cutover, use an isolated disposable installation with small pool caps to prove
that public-pool exhaustion rolls back the attempted reservation while a
separately funded protected author can still send. Do not exhaust a live pool
to run this check.
Legacy writes can continue consuming the old ceiling while pools are staged.
If the cutover rejects an overfunded plan, reduce an unspent staged pool with
`SELECT message_id_quota_resize_staged_pool(:'pool_id'::uuid, :new_cap::bigint);`
and verify the totals again. Staged configuration cannot be discarded by the
000209 down migration; activation commits the allocation and cannot be undone.

### Activate and verify

In a maintenance window, stop legacy 000208 ceiling adjustments, then run
`SELECT message_id_quota_activate();` as a standalone statement. Do not queue
an old ceiling update after the cutover; it would no longer fund active pools.
The
procedure takes a bounded writer fence on `messages` then `dm_messages`,
snapshots old usage, rejects an overfunded plan, seals the old shards and
switches both insert triggers to pool accounting in one transaction. A lock
timeout leaves the old accounting live; inspect transaction and migration
state before retrying. No control-plane restart is required for the database
trigger to select the new path. A binary rollback must use a release whose
bundled latest migration exactly matches the clean database version, including
000209 and any later migrations: both the normal migration runner and read-only
verify mode reject a version mismatch. That compatible binary
retains the same generic capacity responses. Do not run the 000209 down
migration after
activation; it refuses to discard funded accounting.

```sql
SELECT activated, legacy_issued, installation_ceiling, funded,
       installation_ceiling - legacy_issued - funded AS unallocated
FROM message_id_quota_capacity WHERE singleton;

SELECT p.pool_id, p.is_public, sum(s.issued) AS issued,
       sum(s.max_issued) AS maximum,
       sum(s.max_issued - s.issued) AS remaining
FROM message_id_quota_pools AS p
JOIN message_id_quota_pool_shards AS s USING (pool_id)
GROUP BY p.pool_id, p.is_public;
```

After activation, check the aggregate totals above and confirm normal
authorized public and protected sends debit their expected pools. Keep only
opaque pool IDs, budgets,
aggregate checks and monitoring thresholds in the durable deployment record.
Keep live author/server bindings in the database so erasure can remove them;
do not copy those UUID mappings into a permanent external log. The 000208
shard query above reports only legacy spend after activation; use the pool
query for current capacity.
Deleting or expiring a message never refunds a pool. Erasure removes live
author/server bindings, but anonymous pool usage and funded caps remain, so
account churn cannot replenish capacity. If legitimate usage approaches a
pool's bound, first verify disk and backup headroom, then grant from
unallocated capacity:

```sql
SELECT message_id_quota_grant(:'pool_id'::uuid, :additional_cap::bigint);
```

If the installation ceiling itself must rise, verify backing storage first
and explicitly raise it before granting or creating another funded pool:

```sql
SELECT message_id_quota_raise_ceiling(:new_total_ceiling::bigint);
```

Creating a new protected pool after activation also consumes unallocated
capacity atomically; bindings can then be added with the same procedures.
No operation automatically borrows capacity from another pool. These
procedures are for trusted database operators; the server exposes no route
that calls them. The current installation may use the same PostgreSQL owner
for migration and runtime, so this is an operational boundary rather than a
separate database-role permission guarantee.
