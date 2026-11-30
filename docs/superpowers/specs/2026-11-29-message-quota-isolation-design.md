# Isolate permanent message-ID capacity by admitted principal

## Problem

Migration 000208 limits prospective permanent message IDs to 5,000,000 across
one installation and 250,000 per active account. Twenty verified accounts can
spend the shared ceiling and prevent unrelated users from sending. Account
deletion removes the account counter but never removes the permanent ID or
restores the global ceiling. The bound protects storage but does not isolate
availability.

## Scope and invariant

Add a successor migration that can fund separate, nonborrowable message-ID
capacity pools. The sum of legacy issuance and funded pool ceilings must never
exceed the operator-approved installation ceiling. A write charges exactly one
pool in the same transaction as its permanent ID reservation and existing
account-lifetime counter. Exhaustion of that pool never falls through to another
pool or to unallocated capacity. The response remains the existing generic
`message_storage_capacity` error.

The migration installs dormant structures first. Existing writers continue to
use 000208 until an operator stages pools and bindings, validates available
capacity, and activates the new accounting under a short write fence. The
permanent ID table remains ID-only. No client field or self-service account,
server, membership, or conversation operation grants protected capacity.

## Allocation and routing

- An operator provisions one finite public pool and optional protected pools.
  The procedure generates opaque pool UUIDs; pool rows and counters contain no
  user or server identifiers. The initial
  implementation never returns a funded cap to the allocator, even if the
  binding or account is deleted.
- An operator can bind a live author to one protected pool and a live server to
  one protected pool. A channel message uses the server's pool only when the
  persisted author binding names that same pool. Other channel writes use the
  public pool. A DM or attributed DM system event uses the persisted author's
  pool, otherwise the public pool. The recipient and conversation creator
  cannot select the pool. Multiple pool admissions per author are deferred;
  a user in an unrelated protected server uses the public pool there.
- The existing 250,000 active-account lifetime limit remains global across
  channel, DM, and attributed system rows. It is enforced before pool debit.
  A separate fixed-window pacing policy needs a measured limit and is outside
  this migration. Protected admission itself requires an operator action, so
  self-created accounts and servers cannot mint protected capacity.
- Anonymous aggregate pool spend survives account and server erasure. Live
  bindings cascade on deletion. No erased identity or message metadata is
  retained in the allocation ledger.

## Cutover and compatibility

The activation operation takes bounded locks on `messages` then `dm_messages`
to stop inserts, snapshots 000208's issued and maximum totals, and refuses if
the staged pool caps exceed their difference. It seals each old shard by setting
`max_issued = issued`, then publishes the active capacity row in the same
transaction. An application release that bundles 000210 can roll back its
binary while keeping active database accounting and the same quota errors.
Releases without 000210 cannot start against the newer schema: both migration
apply and verify modes refuse a database version ahead of their source.
The successor down migration refuses after activation or
when staged configuration would be lost; 000208's guarded down remains intact.

Pool funding after cutover serializes on one capacity row and adds maxima to
pool shards without recycling any spent or retired grant. Normal writes update
only their account row and selected pool shard, preserving the 64-shard hot
path. Administrative operations are trusted database procedures; no public API
or environment variable is added. The current application and migrator may
share a PostgreSQL owner role, so this is not represented as an independent
database privilege boundary.

## Hosted adoption boundary

Installing this migration alone does not resolve Hosted's cross-tenant
availability finding. Before Hosted activates it, the operator must identify
the principals promised protected capacity, bind their authors and servers,
fund each pool from measured disk and remaining ID headroom, choose the finite
public budget, and verify a public-pool exhaustion fixture leaves protected
traffic writable. Unadmitted users still share the public pool and can exhaust
it. Guarantees for every open-signup account would require a funded admission
rule or a different ID-retention design.

## Acceptance

- Legacy writes, same-ID retries, and generic HTTP/WebSocket capacity errors
  retain their behavior before and after activation.
- Public exhaustion cannot debit or block an independently funded protected
  pool. A mismatched channel author cannot spend a server's protected pool; a
  DM cannot spend a recipient's pool.
- Concurrent grants cannot overfund the installation ceiling. A rejected
  message rolls back its ID reservation, account debit, and pool debit.
- Previous 000208 usage is counted at cutover. Erasure removes bindings without
  restoring capacity. Downgrade cannot discard active accounting.
- The operator guide covers staged inventory, bounded cutover, monitoring,
  capacity raises, and rollback of binaries without quota rollback.
