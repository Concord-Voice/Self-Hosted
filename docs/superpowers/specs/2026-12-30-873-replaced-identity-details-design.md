# Remove replaced names, addresses and age declarations

[Self-Hosted #873](https://github.com/Concord-Voice/Self-Hosted/issues/873) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

Every rename stored the old and the new name for the life of the account. Ended address reservations, backup addresses that nobody confirmed and replaced age declarations had no end.

## Findings

- No code reads `username_history`. The cooldown and its second check in SQL read `users.username_changed_at`.
- A reservation blocks an address only while `reserved_until` is in the future, so an ended row has no effect.
- Only the code in Redis can confirm a backup address, and it lives for 10 minutes.
- Once a provider has confirmed an age, a self-declaration can never change the record. Its date and signature were kept only as history, and no code read them.
- Age decisions are one row per account. A new decision overwrites the old one.

## Decision

1. Stop writing name pairs. Empty the table in the hourly pass.
2. In the same pass, delete ended reservations, delete backup addresses that are unconfirmed after one hour, and clear replaced declarations. The new code also drops a declaration at the moment a provider's confirmation replaces it.
3. Count what is past its limit and log the count and the oldest age, with no identifiers. The shared pass now ignores data that is less than a minute late, because a row can reach its limit between the removal and the count.
4. No schema change. An older server still writes to `username_history`, so the table goes in a later release, when no supported rollback needs it.

## Left alone

- `users.backup_email`, the older single backup address. The account holder set it and can still see and clear it.
- A dispute that suspends an address. [#107](https://github.com/Concord-Voice/Self-Hosted/issues/107) owns it.
- The 72-hour reservation itself. It protects the owner after a hostile address change.

## Alternative

One age limit for all four. It would keep dead rows longer than needed and could delete a live reservation.

## Tests

`internal/users/retention_test.go` and `internal/age/precedence_test.go`: the cooldown without the names, live and ended reservations, a confirmation that races the pass, both age outcomes, a backlog in batches and a failure.
