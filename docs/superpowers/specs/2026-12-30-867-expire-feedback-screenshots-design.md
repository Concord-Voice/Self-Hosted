# Expire submitted feedback screenshots

[Self-Hosted #867](https://github.com/Concord-Voice/Self-Hosted/issues/867) · Child 03 of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72)

## Problem

A self-hosted instance kept every submitted screenshot, readable by link, until its owner erased the account. There was no way to withdraw one.

## Design

- **Clock.** The deadline is 45 days after submission. The ledger already holds it: pinning sets `retained_at` to 72 hours after the first unresolved submission, and later reports, retries and restarts leave it alone. No migration is needed.
- **Older rows.** Rows that migration 000177 backfilled have no submission time. They count from the upload, so access can only end earlier. The report counts them.
- **Read cutoff.** The public route checks the deadline itself, so access ends even if the worker is stopped. An image without a ledger row is refused.
- **Withdrawal.** `DELETE /api/v1/feedback/screenshots/:id` lets the owner end access at once. It clears the owner and any retry lease, which makes the row due in the next pass. A user can withdraw 128 images an hour, as many as the upload quota lets them keep. Web client origins cannot call the route until a client has the control.
- **Final removal.** The existing sweep deletes the object first, then the media record, and leaves an ownerless `deleted` ledger row, which it purges 45 days later. If the object deletion fails, the ledger row stays, unreadable, and is retried after an hour. A pass spends at most 10 seconds on objects; those it did not try go first in the next pass and do not count as failed. An image past the limit is no longer copied to the object store. The daily orphan sweep remains the backstop.
- **Report.** Before and after the first pass at startup, then each hour, one log line gives the overdue count, failed removals, the oldest overdue age, legacy dates and the last pass without a new failure. It also counts withdrawn and expired uploads that are not removed yet. It is a warning when a removal failed or when the oldest one is over two hours late. It holds no identifier.

The hosted service keeps its own rule, from [#836](https://github.com/Concord-Voice/Self-Hosted/pull/836), and does not register the withdrawal route: its public repository copy would survive a withdrawal.

## Limits

- If the issue provider definitively rejects a report, nothing was submitted. A later report within the 72-hour upload window then starts the clock.
- Account erasure keeps its own deletion queue. An object that it fails to delete is found by the daily orphan sweep and is not in this report.
- Object versions, backups, caches and issue attachments are separate copies. Later children of #72 cover them.
- A store can finish an upload after the server gave up on it. If the image was removed in between, its bytes land without a record. Nobody can read them, and the daily orphan sweep deletes them once they are over 24 hours old.
- An object store accepts the deletion of an object that it does not hold. After a move to another store without the objects, the record closes and the old copy stays in the old store.
- No client has a withdrawal control yet.
- After an update, cleanup deletes every image that is already past the limit, up to 100 in each one-minute pass, starting with the first. This cannot be undone.

## Acceptance criteria

| Evidence | Passing result |
| --- | --- |
| Read a minute before and at day 45, with no worker | Served, then 404. A second report does not extend it. |
| Submission just before hour 72 | The clock starts at the submission |
| Failed deletion, then a restart | Unreadable throughout, counted as failed, removed on the retry, no identifier in the log |
| Withdrawal, also during an upload to the object store | 404 at once and the object is removed |
| Hosted service | Its behavior is unchanged and an old image is still served. The shared router fixture gains a lifecycle row, as the migration gave every such image. |
