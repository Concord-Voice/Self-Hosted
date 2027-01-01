# End presence records and prove history withdrawal

[Self-Hosted #881](https://github.com/Concord-Voice/Self-Hosted/issues/881) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

Opt-in activity history can hold readable text. Some presence records can also outlive the live status.

## Findings

- History already meets the issue. It is off by default, reads and settings changes delete expired entries first, and withdrawal deletes history and consent in one transaction. The existing tests cover the four periods, a longer setting, a late write and a failed cleanup.
- The offline marker stayed until the next sign-in, so it told when an account last connected. It protects against one case: Redis still holds a visible status because the disconnect write failed. That value expires after two minutes.
- A pending clear stays until it succeeds, by design. Nothing said how old the oldest one was.

## Decision

1. The shared hourly pass deletes an offline marker one hour after the disconnect it records. The hub itself hides a user who is connected but held offline, with or without the marker.
2. The same pass reports expired history and pending clears that are late. It deletes neither.

No migration.

## Left alone

- The paused state for widening a period (#67).
- The last-seen time in Redis, which sign-in uses for its inactivity limit. It belongs to #886.

## Alternative

Shorten the marker to a few minutes. It gains nothing for privacy with an hourly cleanup and leaves less room for clock differences.

## Tests

`internal/presence/retention_integration_test.go`. History is covered by `internal/presencehistory/integration_test.go` and `worker_test.go`.
