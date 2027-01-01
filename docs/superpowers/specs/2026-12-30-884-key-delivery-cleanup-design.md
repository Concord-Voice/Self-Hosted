# End finished key delivery and authority requests

[Self-Hosted #884](https://github.com/Concord-Voice/Self-Hosted/issues/884) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

Finished requests stay linkable to an account. Keys that a member still needs must not go with them.

## Findings

- A delivery deletes its key request in the same transaction. Leaving, a removal and an account reset delete the wrapped keys and requests.
- Releases before 0.7 could leave a key request behind in a group. The reader hides it, but nothing deleted it.
- `authority_outbox` had no end. Each row holds an account id and up to 32 KiB of signed request, also after the account is gone.
- An enrollment reads its answer again while its binding is pending, and a database trigger needs the row to undo a refused one. Nothing else reads an answered row, except a client that repeats the same request.
- The authority prunes its refused requests after 30 days and an erased account's history 30 days after erasure.

## Decision

1. Migration 000303 adds `expire_authority_requests()`. It has no input. It deletes answered rows after 30 days unless their binding is pending.
2. The age is the later of `created_at` and `resolved_at`. The runtime can write only the second one.
3. The hourly pass runs it and deletes key requests of accounts that are not members, one hour after they were made.
4. A request without an answer stays and is reported.

## Alternative

One age limit for keys and requests. A member who returns after months would lose their history.

## Changed from an earlier decision

The enrollment design (2026-12-22, decision 8) kept the answered row of an erased account as evidence. The authority holds the same evidence for 30 days after an erasure.

## Tests

`internal/authorityclient/startup/retention_integration_test.go`, `internal/channels/pending_keys_retention_test.go` and `internal/database/migration_000303_test.go`.
