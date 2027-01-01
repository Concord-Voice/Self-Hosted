# Delete spent recovery proofs

[Self-Hosted #882](https://github.com/Concord-Voice/Self-Hosted/issues/882) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

A proof that no longer works can stay in storage.

## Findings

- Every proof is refused at its deadline when it is read. Existing tests cover this.
- Registrations, step-up tokens and phone recovery proofs already have a cleanup. Redis proofs carry their own expiry.
- `recovery_requests`, `recovery_circle_requests` with its responses, and `local_recovery_tokens` had none. They kept an encrypted private key payload, encrypted shares and token hashes for good.
- The guard's 72-hour, 30-day and 24-hour limits are constants without a worker or tables. #107 builds both.

## Decision

1. The shared hourly pass deletes the three stores one hour after the deadline. The hour lets a polling client read the final state.
2. The runtime has no `DELETE` on `local_recovery_tokens` (000285), on purpose. Migration 000307 adds a function without input that decides the age itself.
3. The pass counts expired rows in all five PostgreSQL proof stores, without ids.

## Left alone

- The guard worker (#107).
- Upgrade tickets of the split sign-in. Their own worker deletes them.

## Alternative

Give the runtime `DELETE` on the token table. It needs less code, but whoever controls the server process could then hide that a token was issued and used.

## Tests

`internal/auth/retention_integration_test.go` and `internal/database/migration_000307_test.go`.
