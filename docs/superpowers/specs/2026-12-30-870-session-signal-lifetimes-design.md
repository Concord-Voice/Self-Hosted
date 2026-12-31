# End each stored session signal with its last reader

[Self-Hosted #870](https://github.com/Concord-Voice/Self-Hosted/issues/870) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

A revoked session kept its full address, user agent, machine ID and device name for 90 days. The view showed a masked address for 30 days, and no check needed the rest for that long.

## Who reads a revoked session

| Reader | Fields | Until |
| --- | --- | --- |
| Recovery of a lost refresh response (`internal/auth`) | Address, agent, machine ID | 30 seconds after revocation. Later reuse is refused whatever the fields say. |
| Recovery responder check (`internal/devicerecovery`) | Machine ID | The access token that names the session expires, 15 minutes |
| Past-session view (`internal/sessions`) | Device name, agent, masked address, dates | 30 days |
| Reuse detection and family retirement (`internal/auth`, `internal/loginfamily`) | Token hash, predecessor, expiry, revocation time | 90 days |

The machine-change and displacement checks read only sessions that are still active.

## Decision

1. One hour after revocation, clear the machine ID and reduce the address to its /24 or /48 network. The hour is the longest need, 15 minutes, with a margin.
2. 30 days after revocation, clear every display field.
3. The existing 90-day deletion of the row does not change.
4. No schema change. The columns already accept null, and a reduced address is still a valid address. An older server can read the rows after a rollback. Removed values cannot come back.
5. The pass works in batches of 1,000 rows, skips rows that a request holds, and has five seconds of the cleanup's time. The rest waits for the next hour.
6. A separate query then counts what is still overdue. Skipped rows make a finished pass look complete, so the count, not the pass, decides success.

The masked form of an address is now computed from its network. An IPv6 address with a short prefix was shown with extra colons before.

## Alternatives

- **One 30-day limit for all fields.** It keeps exact values for a month with no reader.
- **Clear the exact values at revocation.** It breaks recovery of a lost refresh response and an open recovery approval.
- **A separate table for comparison inputs.** Two updates on one row give the same lifetimes.

## Tests

`internal/sessions/retention_test.go` and `cmd/server/retention_pass_test.go`: sessions issued 100 days before revocation, just before and after one hour and 30 days, days 31, 46 and 91, IPv4 and IPv6, the same view before and after, a held row, a retry, a failure, a refused replay after the removal, and logs without identifiers. The existing refresh, recovery and login-family suites cover the rest.

Not measured here: a large backlog on a real server, and copies in older backups.
