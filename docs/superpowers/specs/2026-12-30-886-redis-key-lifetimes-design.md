# Give each Redis key and broker message an end

[Self-Hosted #886](https://github.com/Concord-Voice/Self-Hosted/issues/886) · Part of [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) · Status: implemented

## Findings

- The time an account was last connected had no end, and stayed after the account was erased. A connection that closes during an erasure writes it again.
- The marks for email and text message sign-in also stayed after an erasure.
- Some counters set their value and their end in two commands. A lost second command left them for good. The failed sign-in counter then banned an address sooner than its window allows.
- The list of files that an upload could not delete had no reader. The daily orphan scan, which came later, finds the same files.
- Broker messages other than voice commands are not stored, and the broker configuration has no debug or trace output.

## Decision

1. The last connection time ends after 45 days. It must outlive the 30 days after which a remembered session ends. After 45 days without a connection, only the limit of the session itself applies: at most 30 days after its last refresh.
2. An hourly check walks the keys once. It gives an end only to a fixed list of our own families, and only where none is set.
3. The same check deletes account keys whose account is gone. One place covers every way to erase an account, and a restored copy.
4. The upload session writes its record and its end in one transaction. The failed sign-in counter repairs a lost end on the next failure.
5. The file list and its writer are gone.

## Alternative

A default limit for every key. It would end disabled-account marks, sign-in methods and pending sign-out work, and it could touch the keys of another program.

## Tests

`cmd/server/redis_lifetimes_test.go`, `internal/middleware/authban_test.go` and `internal/websocket/hub_test.go`.
