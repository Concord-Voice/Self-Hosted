# Account-Authority Client: Cancel Relay — Design

**Date:** 2026-12-24
**Status:** Accepted. Both pull requests of § 14 are built.
**Builds on:** [Head Monitor](2026-12-24-authority-monitor-design.md) (part B ships here), [Client Outbox](2026-12-18-authority-client-outbox-design.md), [Signer Poll and CAK Fence](2026-12-21-authority-signer-poll-design.md)

---

## 1. Problem and goal

A pending change of an account's root key can be a theft. The owner can stop it with a `cancel_pending` signed by the current root. The owner may be signed out at that moment, because a thief who holds a session can end the others. So the control plane (CP) must accept that cancel without a session, add its own authorization, and forward it to the authority.

The route is open to strangers. So it must cost the authority nothing when a stranger names random accounts, and tell a stranger nothing about any account. It must also work when the CP database is down, or when someone who can write to it wants to block the cancel.

The client stays dormant unless `ACCOUNT_AUTHORITY_URLS` is set. `enroll_new` is the only enabled operation and its result is `active` at once. Thus no head can be pending today, and the relay forwards nothing until a later operation can leave one pending.

## 2. Scope

| Lands here | Deferred | To | Why the deferral fails closed |
|---|---|---|---|
| Monitor part B, as designed, with the changes of § 5 | The recovery relay, and any cancel of a pending `recover` | Recovery key | No `recover` can be signed. The relay drops a cancel of such a head |
| Package `internal/authorityrelay` and `POST /api/v1/authority/relay` | The status query route | Its own slice. **It must land before any client uses the relay**, see below | No client calls the relay yet |
| Two one-connection lanes in `send` | The proof-of-possession cancel, for an account with no root | Existing-account enrollment | No such account can have a pending head. The relay drops that form |
| `Monitor.Read`, the bounded live read | `Observe`, and chains of more than 100 entries (§ 12) | The first operation that can leave a head pending. Both must land in that same PR | No such operation is enabled |
| Wiring in `startup` and `cmd/server` | The web client's use of the route | The slice that gives a web page a root key | A web origin gets the existing `web_route_not_allowed` |

The relay is correct without the recovery relay and without the query route. A client is not: it repeats a cancel until it reads a definitive status, and a signed-out client can read one only through the query route.

No migration, environment variable or dependency.

## 3. Decisions

1. **One answer.** Every body that passes the IP limit gets the same 202, malformed and oversize ones included. A 400 would be a second answer to keep free of account state, and the client does nothing with it.
2. **The reply comes first.** The handler reads the body, queues it and answers. Decoding, lookup, checks, signing and sending run after it. The authority design lists the 202 after the checks, but no check changes it, and a reply that waited for a live read would tell a stranger that the account has a pending change.
3. **The signature is checked before the mark.** The relay verifies `sig_current_root` under the root of the verified head, as the authority does. Without this, anyone who knows the head's digest could hold the account's in-flight mark and use up its bucket, and so block the owner.
4. **A cancel that is expired, or expires more than 660 s after its receipt, is dropped.** The authority judges a cancel's expiry against the CP's assertion time, so it would record `expired` or `expiry_out_of_range`. That record would also be the final answer for the stored copy of the same request, whose earlier assertion could still commit (decision 9), and for a repeat that a fast device clock put out of range by seconds. It also stops the replay of an old captured cancel.
5. **One check, one atomic mark.** The checks read one immutable head and do no I/O. The mark is one `LoadOrStore`. Nothing another request does can change a check's result, so this equals one critical section. No live read happens after the checks.
6. **`Unknown` and `Unverified` take a live read; `Outside` takes none.** `Member` takes one only when the digest differs, because the head may have moved. A bad signature under a matching digest is final: the digest fixes the root, so a new read cannot help.
7. **The live read belongs to the monitor.** It has the chain head to extend and the verification code. The query slice will use the same function and thus the same budget. It never writes to the set: `Pass` stays the only writer.
8. **The relay has no database.** It gets the outbox write as a function from `startup`, which already imports `outbox`.
9. **The outbox row is written after the send, as a normal pending row.** The worker sends it once more, the authority returns the stored outcome, and the row resolves with the existing events. This needs no new code in `outbox`, and it is also the durable retry when all three attempts failed. The cost is one extra request per cancel.
10. **The mark ends with the send, before the outbox write.** A database that hangs must not hold up the next cancel. The driver can outlast the write's time limit, so at most 16 workers may wait for the database.
11. **Refusals leave no trace.** No log line, event or metric says that a relayed body was dropped, or why. Only failures after the signature check, a live read that fails or does not verify, and a worker's panic are logged (§ 9).
12. **A cancel that the authority must refuse is not counted.** The relay drops one that the head rules out before the mark and the bucket. A 409, for a request id that was used before, is taken off the bucket again and is not stored. Only a holder of the root can sign either, and a thief could otherwise use up the account's minute without cancelling, and so keep the owner out.
13. **Every well-formed body costs one signature check.** Without a matching head the relay checks the signature against a decoy root and drops the body. Otherwise the work after the reply, seen in the latency of the next request, would show a pending change.

## 4. Packages and signatures

```go
package authorityrelay // internal/authorityrelay; no database/sql

// HeadSource is the monitor as the relay sees it. A nil head means that no
// verified pending or disputed head is known. Heads are shared: read only.
type HeadSource interface {
    Cached(accountID string) (head *ac.Result, ask bool)       // memory only; ask: memory cannot answer
    Read(ctx context.Context, accountID string) *ac.Result     // one bounded live read
}

type Config struct {
    Live   *authorityclient.Live
    Heads  HeadSource
    Post   func(ctx context.Context, body []byte) (status int, err error) // the reserved connection
    Record func(ctx context.Context, body []byte) error                   // the outbox row
    Redis  redis.Cmdable
    Failed func(class string, err error)                                  // startup's windowed log
}

func New(Config) (*Relay, error)                             // refuses a missing field
func (r *Relay) ServeHTTP(http.ResponseWriter, *http.Request)
func (r *Relay) Run(ctx context.Context)                     // the workers; returns when all have stopped

package monitor

// Read reads accountID's head now and verifies it. The answer is Member,
// Outside (verified, neither pending nor disputed) or Unknown (no budget, a
// failed read, or a head that did not verify). It never changes the set.
func (m *Monitor) Read(ctx context.Context, accountID string) (Head, Answer)

package startup // Running gains what the relay needs; it satisfies HeadSource

func (r *Running) Cached(accountID string) (*ac.Result, bool)
func (r *Running) Read(ctx context.Context, accountID string) *ac.Result
func (r *Running) PostCancel(ctx context.Context, body []byte) (int, error) // LaneCancel; nudges the poll on ErrCertificate
func (r *Running) RecordCancel(ctx context.Context, body []byte) error      // InsertTx on LaneMain; ErrExists is nil
func (r *Running) Failed(class string, err error)
func (r *Running) Go(f func(context.Context)) // only inside Start's factory; Start runs f and its wait joins it
```

- `startup` still imports nothing under `authorityclient/sign`, so the `HeadSource` methods use contract types only. The relay computes the head's digest as `ac.EntryDigest(head.Encode())`; the encoding is canonical.
- `cmd/server`'s factory builds the relay next to the enroller, calls `Go(relay.Run)` and binds it to a deferred handler. While it is unbound the route answers 404 `authority_not_configured`, as the enrollment routes do.
- `RouterDependencies` gains `AuthorityRelay http.Handler`. `internal/api` still reaches no client package.

## 5. What changes in monitor part B

Everything not listed here stands as designed.

| Change | Reason |
|---|---|
| `send.Client.Head` takes a `Lane` after the context, as `Post` and `History` do. `PendingHeads` stays on the main lane | The live read has its own connection |
| None to the snapshot: it already keeps each member's `ac.ChainHead`, unexported | The live read extends it |
| The new `Read` calls the existing unexported `read`, which `Pass` uses | One verification path, with the same freshness rule |
| The guard "only `startup` imports `monitor`" stays as it is | `startup` adapts, so the widening that the monitor spec expected is not needed |

`Read` runs one read per account at a time, and later callers wait for its result. The result is reused for 1 s, so a flood of bad cancels for one account causes one read a second, and the owner's cancel uses the same result. The relay limits how many workers wait (§ 7). Each new read takes one token from the budget of 5 a second with a burst of 5, or answers `Unknown` at once. The token bucket is about 12 lines here, because `golang.org/x/time` is not a dependency. A read lasts at most 10 s, takes at most one history page like the pass, and raises the pass's signals.

## 6. The pipeline

**Handler.** The body is the contract's `relay` message.

1. `middleware.RateLimitByIP`: 60 requests a minute per source. An IPv6 source is its /64. A Redis error admits the request. The limit runs before any body byte is read.
2. Read at most 8 KiB + 1 byte. Note the time of receipt.
3. Queue the body and the time without waiting. Drop it when the queue is full. An oversize or unreadable body is not queued.
4. Answer 202 `{"status":"accepted"}`.

**Worker.** Every "drop" ends the job in silence.

5. `ac.CheckRelay`. Drop a malformed body, another operation, the form without `sig_current_root`, and an intent whose `expires_at_ms` is not later than the time of receipt, or is more than 660 s after it.
6. `Heads.Cached`. No head and no `ask`: check the signature against the decoy root and drop, with no I/O.
7. Check the cached head, if there is one, in the order below. When there is none, or its digest differs, call `Heads.Read` once and check that head instead, or drop when 32 workers already wait for a live read. Drop on any other failure, after the signature check of the decoy root:

   | Check | Condition |
   |---|---|
   | State | The head is pending before its activation time, held, or disputed. `HeadSource` returns no other head |
   | Digest | `expected_head_digest` equals the head's entry digest |
   | Operation | The head's last operation is not `recover`. The authority refuses a root cancel there |
   | Realm | The intent names the head's realm |
   | Positions | `expected_seq`, `expected_recovery_gen` and `predecessor_root_digest` are the head's, no position of another operation is filled, and the root is not revoked |
   | Signature | `sig_current_root` verifies under the head's `active_root` over the intent digest, role `current-root` |

8. Set the account's in-flight mark. Drop if it is already set.
9. Redis bucket for the account: 30 a minute, `INCR` and `EXPIRE NX` in one `MULTI`, 2 s limit. Past the limit: clear the mark and drop. A Redis error admits the cancel.
10. `relaysign.RelayCancelSign` with the time of receipt. On an error, such as a closed signing fence: clear the mark, log, end.
11. Send on the cancel connection: at most 3 attempts in 30 s, with the same bytes, 1 s and 3 s apart. A 200, 400 or 409 ends it. Any other status or an error is tried again. After a 409, take the cancel off the bucket. Then clear the mark. A 409 ends the job here.
12. `Record` the signed bytes, 5 s limit. A failure is logged and changes nothing.

The client is expected to repeat identical bytes after 1, 3, 10 and 30 s and then every minute. So every drop above, a restart included, is repaired by the next attempt.

## 7. State and bounds

All bounds are constants. Nothing is persisted but the outbox row.

| State or bound | Value | At the bound |
|---|---|---|
| Request body | 8 KiB. The largest valid `relay` is about 4.4 KB | 202, dropped |
| Requests per source | 60 a minute, in Redis | 429 |
| Queue and workers | 64 queued, 64 running: about 1 MiB of bodies | 202, dropped |
| Workers that wait for a live read | 32, half of them | 202, dropped. A cancel of a head in memory needs no read and still has workers |
| Workers that wait for the database | 16, a quarter of them | The cancel was sent. Its row is lost, and logged |
| In-flight marks | One per account, at most one per worker | 202, dropped |
| Signed cancels per account | 30 a minute, in Redis | 202, dropped |
| Live reads | 5 a second, burst 5, for the whole process; 1 a second per account; 10 s each | No read, dropped |
| Remembered live reads | Removed after 1 s, at the next read. At most about 60, by the budget | Not reachable |
| Connections per node | main 8, registration 2, **cancel 1, live read 1**: 12, within the authority design's 16 | A call waits for its lane's slot within its own time limit |

The two new lanes have their own slots and pools, as the existing ones do. `outbox` refuses to store a row on either.

## 8. Failure behavior

| Input | Result |
|---|---|
| Client not configured | 404 `authority_not_configured` |
| Redis down | Both limits admit. The signature and the mark still gate. The IP limiter's own timeouts can delay every reply by up to 4 s |
| Database down | The cancel is sent. Only the outbox row is lost, and logged |
| No complete list in the last 2 minutes, for example after a start | Each account takes a live read within the budget |
| Authority unreachable | Live reads fail, so an account that is not a `Member` is dropped. A `Member`'s cancel is tried 3 times, then stored, and the worker keeps trying |
| Signing fence closed, trust halted or unreadable | Nothing is signed or stored. The client's next attempt after the fence opens goes through |
| The answer is lost after the commit | The next attempt or the worker gets the stored outcome |
| Held head | Forwarded. The authority refuses it as `held`, which is final for its request id. After the hold ends the client needs a new cancel |
| 400 from the authority | The send ends. The worker's copy gets the same answer and raises the existing event |
| 409 from the authority | The send ends. Nothing is counted or stored |
| Two CP processes during a cutover | Each has its own marks. The authority deduplicates by request id |
| A worker panics | The job ends, the account's mark is cleared and `authority_relay_panic` is logged. The server and the other jobs go on |
| Shutdown | Queued and running jobs end, and their cancels are not stored. The client's next attempt repairs it |

## 9. What can be learned

- **A caller.** Status, body and headers do not depend on the account. The only other answers are 404 (configuration), 429 (the source) and 403 (a web origin). Whether the account exists, has a pending change, or accepted the cancel is not visible, and neither is a full queue.
- **A timing measurement.** Before the reply the handler does the same work for every body of one size: a read, a queue attempt and a write. It reads no account state. After it, every well-formed body costs one signature check (decision 13).
- **A log.** The access log and the request metrics show the same line for every 202, and a 429 raises only the limiter's existing event. Refusals add nothing. Five classes, each windowed to one line a minute with no request id, report faults. Four say only that some authentic cancel met one: `authority_relay_limit`, `authority_relay_sign`, `authority_relay_send` and `authority_relay_record`. The fifth, `authority_relay_panic`, says that a worker panicked, which any body may have caused. A live read raises the monitor's signals, which the pass also raises: `authority_monitor_read`, `authority_monitor_retry`, `authority_monitor_refused` with the event `authority_head_refused`, and `authority_head_rollback`. The rollback line carries the request id of the retained head. No other line carries a request id, and no line carries an account id, a digest, or any byte of the intent.
- **The operator.** The outbox row names the account and the request, as for every operation. The Redis bucket key names the account for one minute.
- **The network between the CP and the authority.** A request on the cancel connection means that an authentic cancel exists.

## 10. Guards

- `go list -deps` pins that `internal/authorityrelay` reaches neither `database/sql` nor `github.com/lib/pq`. Positive controls: it reaches `relaysign` and go-redis.
- `relaysign`'s importer allowlist already names `internal/authorityrelay` alone, and stays.
- `TestOnlyTheServerDependsOnTheClient` changes on purpose. `cmd/server` may now reach `relaysign`, and must. `internal/api` still may not reach the client.
- `TestOnlyTheSignerImportsTheOutbox` stays unchanged. The test that pins `main.go`'s `startup.Start` line follows the factory's new arguments.
- A row for `/api/v1/authority` in `webScopeRows`, `false`: no web page calls it.

## 11. Testing

Fixtures come from `authoritytest` with real P-384 points. Each guard and each check is proven by a mutation. **The control for every row below is one authentic cancel of a pending head, on the same fixture, that reaches the fake authority.**

| Refusal | Test |
|---|---|
| Body | 8 KiB + 1 byte; bad JSON; another operation; the proof-of-possession form. Same status, headers and body as the control, except for the date, the request id and the rate counters |
| Outside | 1 000 random account ids with a complete list: zero authority requests |
| State | An active head, and one past its activation time. Controls: pending, disputed and pending erase |
| Digest | An older digest: exactly one live read, no send. Control: a head that moved since the pass is found by the live read and forwarded |
| Operation | A pending `recover`: zero requests |
| Realm, positions, expiry | Another realm. Another sequence, generation or predecessor; a revoked root. Expired at the time of receipt; control 1 ms later. More than 660 s ahead; control 1 ms less. An expired copy never reaches the authority while its stored row is pending |
| Signature | Another root, the candidate root, another role: no mark, no bucket use, no live read when the digest matches |
| In flight | Two at once: one send. The mark clears after a 200, after three failures, after a sign error and after a bucket refusal. It is clear while `Record` hangs |
| Bucket | The 31st in a minute; control the 30th. A dead Redis admits |
| Budget | The 6th account in one instant gets no read; control the 5th. 100 bad cancels of one account in 1 s: one read, and the owner's cancel in the same second is sent |
| Hanging database | 16 hanging records: the next cancel is still sent, and its worker returns |
| Conflict | A 409 leaves the bucket as it was and stores nothing; control: a 200 counts and is stored |
| Reading workers | 32 hanging live reads: the owner's cancel of a head in memory is still sent |

- **Uniform reply.** With the authority, the monitor and the workers all blocked, the handler still answers. A full queue answers the same bytes.
- **Send.** The bytes of all attempts are identical. A 503 and then a 200: two attempts. A 400 ends at one. The 30 s limit holds against a node that never answers. The relay sends with `Record` failing. The row that `RecordCancel` stores is resolved by the worker, and a second record of the same key changes nothing.
- **Lanes.** With all main and registration slots held, and a live read hanging, a cancel still leaves. A live read never uses the cancel lane. A repin covers the new pools.
- **`Monitor.Read`.** Extends a member's chain; starts from genesis for an unknown account; never changes `Lookup`; `Pass`, `Lookup` and `Read` run together under the race detector.
- **Logs.** A full run, refusals included, contains no account id, request id, digest or intent byte.
- **Wiring.** Unbound and nil handlers answer 404; a bound one answers 202; `Start`'s wait joins `Run`.

## 12. Residuals

1. **A new pending head can read `Outside` for up to one pass**, usually 35 s. The client's repeats cover it. `Observe` closes it.
2. **A head more than 100 entries ahead of what the process holds cannot be verified**, so its cancel is not forwarded: after a restart, or when a thief adds that many entries between two reads. Enrolled accounts have one entry today. The first operation that adds entries must read more pages and limit the entries of one account.
3. **A list that leaves a pending account out drops its cancel in silence** (monitor spec, residual 5). The signed list closes it, and must land with the first operation that can leave a head pending.
4. **A flood can use up the live reads** and delay an owner whose cancel needs one: for a head that moved since the last pass, for one pass, or longer when more than 64 accounts are pending. While the list is `Unknown` it can spend the budget. While a read is slow it can also hold the 32 workers that may wait for one, even with a complete list, by naming a listed account with a wrong digest. A cancel that matches a head in memory needs no read, and a flood cannot use the cancel connection. The budget also shows who is pending: a body that names a listed account takes a token, and one that names another account takes none. A stranger who empties the budget and then sees whether a cancel of its own needs and gets a read learns that. No route shows a cancel's result today. The query slice, which does, must close this, and its reply must not show that the budget is empty.
5. **People behind one source address share its 60 requests a minute.** The bundled proxy adds only its own per-source limit. An operator who puts a challenge page in front of the server must exempt this route.
6. **A thief who holds the current root can cancel too.** The authority design accepts this: a cancel restores the earlier state and moves no authority. The thief can also send request ids that were used before, which are not counted, and so sometimes hold the account's mark when the owner's cancel arrives. The owner's repeats get through.

## 13. Where the authority design and the code differ

| Subject | Authority design | Code or accepted spec | Wins |
|---|---|---|---|
| Position of the 202 | After the checks | Decision 2: before them | This spec. The answer and the order of the checks are unchanged |
| Checks before the mark | Digest, state, last operation | Also realm, expiry, signature | This spec. It drops only what the authority must refuse |
| Body cap, then IP limit | Cap first | The limiter is middleware and runs before the body is read | Code. No body byte is read before either |
| IPv6 /64 in the IP limit | To be added | `RateLimitByIP` already groups by /64 | Code. Nothing to build |
| Connections | Main 8 with 1 for registration, relay 2 | Main 8 plus registration 2 | Code. 12 is still within 16 |
| The relay's allowed imports | `sign`, `send`, the contract, go-redis | `RelayCancelSign` takes `*authorityclient.Live` | Code. The closure still has no database, which is the rule's purpose |
| Lookup | In the set or not | The monitor also answers `Unknown` | Monitor spec. "No I/O" applies to `Outside` |
| Freshness of the set | Updated from every result | A pass every 25-35 s, no `Observe` | Monitor spec, until an operation can leave a head pending |
| Outbox row | "Best effort", state not given | Only a pending row can be inserted | Code (decision 9) |
| Cancel forms | Root, or proof of possession | `relaysign` accepts both | This spec: root only |
| Route path, limits, budget | Not given | — | This spec, §§ 6 and 7 |

## 14. Pull requests, docs and acceptance

| PR | Content | Non-test lines |
|---|---|---|
| 1 | Monitor part B as designed: `History`, `PendingHeads`, `VerifyHead`, package `monitor`, its pass in `startup`, `authority_head_refused` | about 370 |
| 2 | § 5, the lanes, `authorityrelay`, the route and the wiring | about 420 (`send` 45, `monitor` 65, `startup` 80, `authorityrelay` 185, `cmd/server` 35, `internal/api` 10) |

PR 2 is stacked on PR 1, and both go into the same release. PR 1 changes no route, so it can be reverted alone until PR 2 lands. A single PR would mix chain verification with an open route, and each needs its own security review.

**Docs, in the PR that changes the behavior:**

- PR 1: `CHANGELOG.md` (`authority_head_refused`), `services/control-plane/README.md` (`monitor`), and the status line of the monitor spec with a link to § 5.
- PR 2: `CHANGELOG.md`; `docs/api/openapi.yaml` (the route: 202, 404, 429, and that a 202 promises nothing); `docs/threat-model.md` (a new unauthenticated route); `docs/architecture.md`; `services/control-plane/README.md`; `.claude/rules/domains/backend.md` (one answer, no database, no trace of refusals); the package comments of `startup`, `send` and `outbox` (which says that only `txsign` writes rows). A line that holds an `[internal]` placeholder is never edited.

**Required for each PR:** 0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage of new code, its rows of §§ 10 and 11 proven by mutation, and its docs.

**Protected paths:** `internal/authorityclient/`, `internal/authorityrelay/` (new) and `internal/securityevent/`. Reviewers: `@red-team` and `@security-reviewer` (an open route that leads to a signature), `@pr-review-toolkit:silent-failure-hunter` (the silent drops are deliberate), `@test-reviewer`, `@docs-reviewer`, `@code-reviewer` and `@scope-reviewer`.
