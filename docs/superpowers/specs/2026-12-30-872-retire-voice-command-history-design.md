# Retire finished voice commands from PostgreSQL

[Self-Hosted #872](https://github.com/Concord-Voice/Self-Hosted/issues/872) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Problem

The broker already drops a command after a recorded proof. The matching row in `voice_command_outbox` stayed forever, with the account, channel, socket and session. It also held its sign-in family back from retirement.

## Who reads a command row

| Reader | Rows |
| --- | --- |
| Publisher claim, receipt and retry (`internal/voicecommand/repository.go`) | Not yet published |
| Append check and retirement check | The last published command |
| Sign-in family and boot cleanup (`internal/loginfamily/retention_query.go`) | Any row. It only asks whether one exists, so that it does not retire a family with work outstanding. |

No reader needs a row at or below `retired_through_sequence`. That number moves only when the media plane has applied and acknowledged an unbroken range, and the range is verified gone from the broker.

## Decision

1. Delete the rows up to that number, every hour, in batches of 1,000. This covers the existing history too.
2. Keep the retirement proof. It has the range, the stream generation, the consumer and the acknowledgement position, and names nobody.
3. Keep the last published command. The next append must match it, and changing that means a new broker protocol.
4. Never delete by age. A count of commands stored for more than an hour, except the last published one, and how far the oldest is past that hour, goes to the log instead.
5. No schema change. An older server never reads the deleted rows, so a rollback works. The comments in migrations 000169 and 000170 still call the rows permanent. Applied migrations are not edited.

The pass runs before the sign-in family cleanup, so a family can go in the same hour.

## Alternatives

- **Clear only the personal columns.** The table checks require them, and the empty rows would have no reader.
- **Delete at the acknowledgement.** A crash before the broker removal could leave a command that can be delivered again and that SQL no longer knows.
- **Delete in the transaction that records the removal.** The first run would delete the whole history while it holds the publisher's lock.

## Tests

`internal/voicecommand/retention_test.go`: an acknowledgement alone, a prepared proof, a recorded removal, a large backlog, 46-day-old pending work, a late acknowledgement and a failure. `cmd/server/voice_command_retention_test.go`: real PostgreSQL and JetStream with a new worker between every step. The existing broker suites cover a skipped sequence, a changed consumer, stale ownership and lost receipts.

Not measured here: a real media plane under lag, and copies in older backups.
