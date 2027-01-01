# End phone records on their own clocks

[Self-Hosted #883](https://github.com/Concord-Voice/Self-Hosted/issues/883) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

A number, the proof of consent and the safety fence end at different times. One must not extend another.

## Findings

- Removal, replacement and account deletion already delete the number and end the consent in one transaction. Existing tests cover this, also with the provider turned off.
- The fence already lasts 24 hours and five minutes from the last send, without an account id.
- The cleanup took one batch of 100 setups, proofs and fences an hour. An unfinished setup holds an encrypted number, so a surge could keep numbers past their deadline.
- Nothing reported a record past its deadline.
- The policy said that a consent record holds only a digest. Since migration 000287 it holds the encrypted number.

## Decision

1. Every stage repeats full batches until none is due or the budget of five seconds ends.
2. The shared hourly pass counts records past their deadline with the same conditions as the cleanup. It never logs an id.
3. The policy states what the consent record holds and which clock each record has.

## Left alone

- The setting still accepts up to 3650 days. A lower limit would stop a server that starts with a higher value today. The runbook asks for a recorded reason instead.

## Tests

`internal/mfa/phone_overdue_test.go` and `internal/mfa/phone_maintenance_contract_test.go`.
