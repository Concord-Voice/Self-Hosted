# Member activity and pruning rollout

This runbook covers the member-management activity extension. It does not authorize a live member removal. Use synthetic accounts and a disposable database for validation.

## Before enabling availability

Apply migration `000267_server_member_management` with a compatible control-plane build. The migration adds membership-bound activity aggregates, coverage state, previews, and durable target receipts. Its down migration refuses when activity, preview, or receipt data exists. Disable writers and resolve outstanding confirmations before considering a rollback.

Start the compatible writers before recording an observation interval. A restart, writer failure, queue loss, rollback, or uncertain deployment resets the affected coverage interval. The service must withhold a prune basis until it can prove continuous observation across the requested period.

The management read may be available while pruning is unavailable. Read availability does not establish that historical coverage is complete.

## Single-writer pruning gate

Pruning remains disabled by default. Set `CONCORD_MEMBER_ACTIVITY_SINGLE_WRITER_PRUNING_ENABLED=true` only for a verified single compatible serving control-plane instance. The process acquires a PostgreSQL advisory lease before marking pruning ready. A deployment with more than one writer, a mixed version, or an unknown lease state must keep pruning unavailable.

The flag does not backfill history. Each basis begins gathering evidence only after its compatible writer is active. Shorter periods become available first. A missing, stale, or reset coverage interval keeps every affected period unavailable.

## Operator checks

1. Verify the applied migration and matching control-plane build on the serving instance.
2. Confirm the deployment has one compatible writer before setting the pruning flag.
3. Confirm `GET /api/v1/server/capabilities` advertises `features.memberManagement: 1` only after management routes are ready.
4. Sign in as a synthetic owner or explicitly delegated moderator. Confirm `GET /api/v1/servers/:id/member-management` returns only the fields allowed by that account.
5. Check each advertised coverage basis and period. Treat a missing basis or period as unavailable.
6. Request a preview with synthetic accounts. Confirm it changes no membership.
7. Confirm a single selected synthetic account. Check the durable receipt, current membership, permission revocation, channel authority, voice enforcement, audit trail, and client refresh separately.

## Pause and rollback

To pause pruning, remove the single-writer flag or stop the compatible serving writer. Do not use a table filter as a removal list. Let pending confirmations finish or recover their receipt before changing server state.

To roll back code, first suspend affected bases. Keep migration `000267` while it contains activity, preview, or receipt data. The guarded down migration refuses data loss. A later compatible deployment can begin a fresh observation interval. It must not reuse pre-gap coverage for pruning.

## Privacy and retention

The aggregates contain only current membership IDs, membership join time, the last public visible-online instant, and the last server-activity instant. They retain no channel, message, call, device, event type, or content data. The activity row leaves with the membership. Preview receipts retain the minimum target evidence required to report an in-flight or recent confirmation. Unconfirmed previews expire after five minutes. Confirmed receipts are retained for 24 hours.

Visible-online evidence is public-presence evidence. Invisible and Offline remain equivalent to peers. Aggregate server activity can advance while a member is Invisible, yet it reveals neither where nor how the activity occurred.
