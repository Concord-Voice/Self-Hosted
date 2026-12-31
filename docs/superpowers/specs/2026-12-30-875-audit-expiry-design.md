# End audit records at 45 days

[Self-Hosted #875](https://github.com/Concord-Voice/Self-Hosted/issues/875) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

Administrator and moderation audit records had no end. The application role could also change and delete moderation records.

## Findings

- `admin_audit_log` was already append-only for the application. `audit_log` was not, although no production code changes or deletes a row.
- The console's sign-in notice counts administrators from audit records alone. Plain expiry would hide an addition from an administrator who was away for longer than 45 days.
- The ban record repeated the free-text reason that the ban itself holds. A timeout reason is stored nowhere else.
- The server creation quota reads only the last 24 hours of `audit_log`.
- Desktop and Mobile do not read the audit log.

## Decision

1. One `SECURITY DEFINER` function removes records from both stores. It fixes the 45 days itself and takes only a batch size. The application role can execute it. The audit writer role cannot.
2. The application role loses `UPDATE` and `DELETE` on `audit_log`.
3. The hourly pass calls the function. Both audit readers also stop at 45 days.
4. A hold is an owner-only copy in `audit_holds`, with a basis, a custodian and a review date. Deleting the row releases it.
5. `admin_users.signin_notice_at` keeps when an administrator last saw the notice. The notice adds the accounts created since then whose records have expired. An unknown time can only over-count.
6. A ban record no longer holds the reason. Routine log lines of the audit writer no longer hold the server and actor IDs.

## Left alone

- Active bans, timeouts and mutes.
- Audit lines in host logs, which [#869](https://github.com/Concord-Voice/Self-Hosted/issues/869) covers.
- A console page for holds. The operator uses the database prompt. Add a page if holds become routine.

## Alternative

Give the application role `DELETE` limited by a row policy. The role could then still choose which old records go, and a policy mistake would open the whole table.

## Rollback

The down migration refuses while a hold exists. Records that expired do not come back.

## Tests

`internal/admin/audit_expiry_test.go`, `internal/rbac/audit_pagination_integration_test.go` and `internal/database/migration_000296_test.go`.
