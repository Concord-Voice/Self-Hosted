# Expire submitted feedback screenshots

[Self-Hosted #867](https://github.com/Concord-Voice/Self-Hosted/issues/867) · Child 03 of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72)

## Problem

A self-hosted instance kept every submitted screenshot, readable by link, until its owner erased the account. There was no way to withdraw one.

## Design

- **Clock.** The deadline is 45 days after submission. The ledger already holds it: pinning sets `retained_at` to 72 hours after the first unresolved submission, and later reports, retries and restarts leave it alone. No migration is needed.
- **Older rows.** Rows that migration 000177 backfilled have no submission time. They count from the upload, so access can only end earlier. The report counts them.
- **Read cutoff.** The public route checks the deadline itself, so access ends even if the worker is stopped. An image without a ledger row is refused.
- **Withdrawal.** `DELETE /api/v1/feedback/screenshots/:id` lets the owner end access at once. It clears the owner and any retry lease, which makes the row due in the next pass.
- **Final removal.** The existing sweep deletes the object first and the record second. If the deletion fails, the record stays, unreadable, and the hourly retry continues. The daily orphan sweep remains the backstop.
- **Report.** At startup and each hour, one log line gives the overdue count, failed removals, the oldest overdue age, legacy dates and the last successful pass. It holds no identifier.

The hosted service keeps its own rule, from [#836](https://github.com/Concord-Voice/Self-Hosted/pull/836), and does not register the withdrawal route: its public repository copy would survive a withdrawal.

## Limits

- If the issue provider definitively rejects a report, nothing was submitted. A later report within the 72-hour upload window then starts the clock.
- Account erasure keeps its own deletion queue. An object that it fails to delete is found by the daily orphan sweep and is not in this report.
- Object versions, backups, caches and issue attachments are separate copies. Later children of #72 cover them.
- No client has a withdrawal control yet.
- The first pass after an update deletes every image that is already past the limit. This cannot be undone.

## Acceptance criteria

| Evidence | Passing result |
| --- | --- |
| Read a minute before and at day 45, with no worker | Served, then 404. A second report does not extend it. |
| Submission just before hour 72 | The clock starts at the submission |
| Failed deletion, then a restart | Unreadable throughout, counted as failed, removed on the retry, no identifier in the log |
| Withdrawal, also during an upload to the object store | 404 at once and the object is removed |
| Hosted service | Existing tests pass unchanged and an old image is still served |
