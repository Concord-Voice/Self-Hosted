# End community records at their own event

[Self-Hosted #885](https://github.com/Concord-Voice/Self-Hosted/issues/885) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Findings

- Revoked, expired and used-up invites and friend codes, finished ownership transfers and ended vanity reservations stayed for good.
- A passed timeout of a current member stayed in the row. Kept timeouts of departed members already ended by themselves (migration 000213).
- Unlisting and delisting already end the public listing and its invite in one transaction.
- Rollback records of migration 000210 already go with their chat or account. Those of 000209 hold no account id, and the runtime may not write them.
- A pending transfer whose recipient left cannot complete. It stayed without any sign.

## Decision

1. The hourly pass deletes each ended record. There is no extra waiting time. The code of a deleted server invite stays reserved for 45 days, without its server, so that nobody else can take the old link as a vanity name.
2. A transfer stays for the 24 hours in which it can be reversed.
3. The pass clears passed timeouts of current members and leaves the other restrictions.
4. A pending transfer past its time is reported. Only the owner may cancel it.
5. The text of an unlisted server stays. It is a setting that only its managers can read, and the age flag in the same row also protects previews.

## Alternative

One inactivity sweep. It cannot tell an active ban from a stale listing.

## Tests

`internal/invites/retention_test.go` and `internal/members/kept_timeout_sweep_integration_test.go`.
