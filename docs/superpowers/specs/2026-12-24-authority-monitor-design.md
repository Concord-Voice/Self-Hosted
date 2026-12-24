# Account-Authority Client: Head Monitor — Design

**Date:** 2026-12-24
**Status:** Accepted. Parts A and B are built. Of the changes in § 5 of [Cancel Relay](2026-12-24-authority-cancel-relay-design.md), part B already has the `Lane` of `History`; the others land with the relay.
**Builds on:** [Enroll New Accounts](2026-12-22-authority-enroll-new-design.md), [Signer Poll and CAK Fence](2026-12-21-authority-signer-poll-design.md), [Client Wiring](2026-12-20-authority-client-wiring-design.md)

---

## 1. Problem and goal

The control plane (CP) can send a request to the authority and verify its answer. It cannot read an account's current head. Two things need that:

- **A receipt that a renewal overtook.** The authority signs an `enroll_new` result under delegation N, and the CP reads N+1 before it verifies. The binding stays `pending` with receipt `superseded` (enroll-new decision 20). Rule T7 accepts such a result only with a covering status, which only a head read gives.
- **The cancel relay, a later slice.** It must know, without a request to the authority, which accounts have a pending or disputed head, and it must check a cancel against that head.

The client stays dormant unless `ACCOUNT_AUTHORITY_URLS` is set. The slice has two independent parts:

| Part | Content | Useful today |
|---|---|---|
| **A** | The head read and the clearing of superseded receipts | Yes |
| **B** | The pending and disputed set | Not until the relay reads it. `enroll_new` is the only enabled operation and its result is `active` at once, so the set is empty today |

Part A ships on its own. Part B ships in the same release as the relay, which is the first code that reads it (decision 1).

## 2. Scope

| Lands here | Deferred | To | Why the deferral fails closed |
|---|---|---|---|
| `send.Client.Head`, `History`, `PendingHeads` | `POST /v1/status` and its fixed-phase schedule | The slice that first serves a status to a client | No status is served, so no client can act on one |
| `Live.VerifyHead`, `Live.VerifyCovered` | Device ledger, device-status, session revocation | Devices | No device key is served. The device part of `head` is dropped unread |
| Clearing `superseded` receipts | Recovery state and recover proofs | Recovery key | No `recover` can be signed |
| Package `monitor`: the verified set and its `Lookup` | Restore handling: a CP bundle store, `reconcile/required`, `hold` | Restore | The monitor reports a rollback and keeps its head. The authority's own reconcile gate stands |
| One rollback event and one refusal event | The legacy population copy | Existing-account enrollment | An absent status activates nothing here and never gives a `Member` |
| | Publishing bundles, policy replay, and the equality check of `n_cancel_ms`, `extension_cap_ms` and `v_ms` | The slice that first publishes a bundle | Nothing is published |
| | Adding an account from a committed answer (`Observe`) | The first operation whose result can be pending. It must land in that same PR | No such operation is enabled |
| | The relay: its routes, live read, rate limits and connection pool | Relay | `Lookup` has no caller |

No migration, route, environment variable or dependency.

## 3. Decisions

1. **Two parts, one spec.** A fixes a state that exists today. B is designed now so that the relay slice has a fixed interface. They share only `send.Client.Head`. A goes first and brings no part of B: until an operation can leave a head pending and the relay reads the set, B would be code that nothing uses. B then lands as its own PR just before the relay's, so that each stays small enough to review, and both go out in one release.
2. **No status schedule.** The fixed-phase batches exist to fill a cache that co-members read. Nothing reads such a cache yet, and the relay does not need one. A schedule now would cost one status per account every few minutes for no reader. One rule is fixed now for the slice that adds it: a status the monitor read through `head` never enters a cache that serves another account. Otherwise the time of a private read would show in what a co-member is served.
3. **Naming an account only adds work.** `GET /v1/pending-heads` is unsigned. A listed account enters the set as unverified. It becomes a member only when its head verifies. It leaves only when a verified status shows a state that is neither pending nor disputed, never because the list stopped naming it. The reverse is not proven: a complete list that leaves an account out makes it `Outside` (residual 5).
4. **The list is read in full on every pass.** One pass runs after each poll tick (25-35 s). This needs no new timer, covers a restart, and finds a change whose answer this CP lost. When no head is pending it costs one small read a pass.
5. **Verification starts at genesis.** `ac.VerifyChain` accepts only a genesis head or a head it verified before. After a restart the monitor reads the account's whole history once. The segment's opener is therefore always verified, and no "unverified segment" case exists. Later reads extend the retained head.
6. **At most one history page and 100 new entries per read.** A chain that needs more new entries stays unverified. That bounds one answer, and the time `verifyMu` is held. The limit for holding the mutex is 500 ms. Measured on 4 CPUs: 200 entries take 0.5 to 0.8 s and 100 entries 0.3 to 0.4 s, so the cap is 100 entries.
7. **`UseHistory`, no wrap.** The CP never wraps a key, so τ and `required_caps` do not apply. The monitor has its own freshness rule instead. The authority signs a status for each read, so a verified or forked status older than ε (2 minutes) is a replay. It gives neither a head nor a rollback, only a retry (`status_stale_tau`). `VerifyHead` passes an empty `AccountMemory`: past genesis the pin is a chain field, and the retained head fixes it.
8. **The retained head is the high-water mark.** `VerifyChain` answers `fork` when an authentic status names a lower sequence, or another entry at the same sequence, the entries just read included. The monitor then keeps its head and raises `authority_head_rollback`. It never follows the authority down. Heads of accounts that left the set are dropped: a permanent mark per account belongs to the restore slice, which can store it.
9. **The published trust governs, not the signing fence.** The monitor and the covered receipt verify with the `Trust` of the newest good read, as `VerifyPublished` does. A signing refusal is about this server's key, so reads go on. With no published trust (before the first read, after a halt, in an outage) the pass does nothing and the set stays as it is.
10. **No network inside a transaction.** The covering status is read first. The transaction then locks and verifies. A cover that went stale in between only makes the verdict inconclusive.
11. **A cover can only open, never block.** The stored result already passed every check but T7. So a covered verification has three results: verified, forked, or inconclusive. Only verified goes on. The other two leave the binding `pending` with receipt `superseded`. After a verified verdict, the checks of enroll-new decision 15 run unchanged, and they may still block.
12. **The cover must name the enrollment itself.** The chain is the stored bundle alone, so the status must name sequence 1 and that exact entry, with the reason `ok`. A held, moved or lost head does not activate the binding.
13. **The superseded sweep runs at most every 5 minutes.** It runs on the first tick after start, then on the first tick at least 5 minutes after the last run, 16 bindings a run. The partial index of migration 000260 covers only `unverified`, so this query scans the table. One scan of a narrow table every 5 minutes does not justify a migration. The next migration that touches the table should add the index.
14. **`Lookup` has four answers, and the zero value is the careful one.** `Unknown` tells the relay to take one live read. Only a complete and recent list may say `Outside`.
15. **The monitor returns its own types.** The relay will define its own `HeadSource` interface, because it may import few packages. `startup` adapts one to the other in the relay slice.

## 4. Packages and signatures

```go
package send // GETs on LaneMain, History on ln; leader only: the walk moves on after not_leader

// Each refuses an id that is not a canonical lowercase UUID before any I/O.
func (c *Client) Head(ctx context.Context, accountID string) (ac.Head, error)
func (c *Client) History(ctx context.Context, ln Lane, accountID string, afterSeq uint64) (ac.History, error) // part B
func (c *Client) PendingHeads(ctx context.Context, after string) (ac.PendingHeads, error) // part B; after "" starts
type StatusError struct { Status int; Code string } // not 200; Code is an enum value or "unreadable"

package authorityclient

// VerifyHead runs ac.VerifyChain under verifyMu with the published Trust. A nil
// from is the account's genesis head in the configured realm. With no published
// Trust the reason is trust_halt. On a refusal it returns from. Part B.
func (l *Live) VerifyHead(account string, from *ac.ChainHead, in ac.ChainInput) (ac.ChainHead, ac.VerifiedStatus, ac.Reason)

// VerifyCovered is VerifyPublished with a covering status. It returns the reason, and
// VerdictVerified for the reason ok, VerdictForked for fork, and
// VerdictInconclusive for every other reason.
func (l *Live) VerifyCovered(b ac.Bundle, realm, account string, status []byte) (Verdict, ac.Reason)

const VerdictForked Verdict = 4 // appended; VerdictRefused stays the zero value
const SignalHeadRollback = "head_rollback"

package enroll // read and onSignal are Sweep's
func (e *Enroller) SweepSuperseded(ctx context.Context,
    cover func(ctx context.Context, accountID string) (status []byte, err error),
    read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error),
    onSignal func(requestID, signal string)) error
```

- **Response caps.** Each read has its own, computed from the contract's caps, because `ResponseCap` holds one bundle only: about 70 KB for `head`, 11 MB for `history` and 21 KB for `pending-heads`. `History` refuses an answer that names another account. `Signer`'s handling of a non-200 answer moves into the shared helper.
- **Transport.** `startup.Enrollment` gains `SweepSuperseded`. `startup` passes a `cover` that calls `send.Client.Head` and returns its `Status`, so `enroll` sends nothing itself. Its sweep uses `send` only for `send.Down`, which recognizes `ErrNoAuthority` and a 503 `StatusError`. The monitor uses the same function.

```go
package monitor // internal/authorityclient/monitor; no database/sql

type Answer uint8
const (
    Unknown    Answer = iota // no complete, recent list: take one live read
    Outside                  // not pending or disputed: do no I/O
    Unverified               // listed, or past its activation time: take one live read
    Member                   // Head is verified
)

// Head is one verified head. Its slices are shared: read only.
type Head struct {
    Result ac.Result // op, sequence, active root, pin
    Status ac.Status // effective state, activation time, held, as_of; its HeadEntryDigest is what a cancel's expected_head_digest must equal
}

type Signals struct {
    Rollback func(requestID string) // the retained result's request id
    Refused  func(reason ac.Reason)
    Failure  func(class string, err error)
}
func New(live *authorityclient.Live, c *send.Client, s Signals) *Monitor
func (m *Monitor) Pass(ctx context.Context)                // one caller at a time
func (m *Monitor) Lookup(accountID string) (Head, Answer)  // any number of callers
```

The relay's live read will need the function that reads and verifies one head. It stays unexported here, and the relay slice exports it.

## 5. Flows

### 5.1 Clearing a superseded receipt (part A)

`startup`'s sweep loop calls `Sweep` on each tick as today, then `SweepSuperseded` when it is due. It takes up to 16 bindings with `status = 'pending' AND receipt = 'superseded'`, oldest `updated_at` first. For each binding:

1. Read the cover: one `GET /v1/accounts/{id}/head`, with no transaction open. Any error moves this binding to the back, so one account that always fails cannot hold back the others. A transport error or a 503 also ends the run.
2. Open the transaction and take the locks in the sweep's order: `users` `FOR SHARE`, the stored row (no lock), the binding `FOR UPDATE`. Do nothing unless the binding is still `pending` and `superseded` under this request id.
3. Call `VerifyCovered` with the stored bundle and the cover. Only a verified verdict goes on to lock `public_keys` `FOR SHARE` and run the checks of enroll-new decision 15.

| Verdict | Binding | Signal |
|---|---|---|
| Verified, every check of enroll-new decision 15 holds | `active`, receipt `verified` | info log |
| Verified, a check fails | `blocked`, as in enroll-new § 5.3 | the existing signals |
| Forked | unchanged, `updated_at` moved | `authority_head_rollback` |
| Inconclusive | unchanged, `updated_at` moved | warn log |

A failed transaction, such as a stored row that does not read as a committed `enroll_new`, changes no status. It logs `enroll_sweep` with the request id and moves the binding to the back. A commit whose result is unknown still raises its signal.

Migration 000260's transition trigger already admits `pending` with receipt `superseded` to `active` with `verified`. The queries for this sweep are their own literals. A receipt parameter in the existing sweep's query could stop its partial index from being used.

### 5.2 One monitor pass (part B)

A pass runs on its own goroutine behind its own buffer-of-one signal, so it delays neither the poll nor the sweep. It ends after 60 s.

1. **Trust.** With no published trust, return.
2. **List.** Read `GET /v1/pending-heads` from the first page to the last. Add each new id as unverified. If the list ends early, on an error or at a bound, keep what was added and mark this list incomplete. Publish.
3. **Choose.** A head is due when it is unverified, when the complete list no longer names it, when its activation time passed, or when its `as_of` is older than 30 minutes. Take the 64 least recently tried.
4. **Read and verify.** For each, `GET head`. Decode the status to learn its sequence. This is only a hint, because `VerifyChain` judges the status itself. If it is not above the retained head, verify with no bundle. If it is one above, verify with `latest_bundle`. If it is 2 to 100 above, read one history page and verify the entries up to that sequence. If it is further, read no history; the head does not verify (`chain_behind`).
5. **Apply.** Keep the new `ChainHead`, drop an account that left the set, and publish once at the end.

### 5.3 `Lookup`

| Condition, checked in this order | Answer |
|---|---|
| Verified, and held, disputed, or before its activation time | `Member` |
| In the set otherwise | `Unverified` |
| Not in the set, last complete list at most 2 minutes old by the monotonic clock and by the wall clock | `Outside` |
| Anything else, a malformed id included | `Unknown` |

Past the cached activation time the answer is `Unverified` and not `Outside`, because the authority may have extended it. The relay must still compare a cancel's `expected_head_digest` with `Head.Status.HeadEntryDigest` and take a live read when they differ.

## 6. State, concurrency and bounds

- `Pass` is the only writer. It holds the working set (id, `ChainHead`, last try) in its own memory and publishes an immutable snapshot (a copy of the working set, and the time of the last complete list) through one atomic pointer. `Lookup` loads the snapshot once and takes no lock.
- Network reads run outside every lock. Verification holds `verifyMu` only, since `ac.Trust` is not safe for concurrent mutation. `Pass` holds no other lock while it waits for it.
- Nothing is persisted. A `ChainHead` is taken only from `VerifyHead`, so its retained fixes (rule R4) survive for as long as the account stays in the set.

| Bound | Value | At the bound |
|---|---|---|
| Accounts in the set | 4 096 | The list is incomplete: accounts outside the set read `Unknown` |
| Encoded chain heads held | 64 MiB in total | The new head is not kept: the account reads `Unverified`, and its earlier chain head stays as the high-water mark |
| List pages a pass | 32, of at most `ac.StatusBatch` (500) heads each | The list is incomplete |
| Head reads a pass | 64, one at a time, plus at most one history page each | The rest wait for the next pass |
| New entries a read verifies | 100 | The head is not taken: `chain_behind` on every pass |
| Main-lane slots used | 1 for the pass, 1 for the sweep, of 8 | The outbox worker keeps the others |

A full set is refreshed in 64 passes, about 32 minutes. A head is typically a few KB, so a full set takes tens of MB. All bounds are constants.

## 7. Failure behavior

| Input | Monitor | Superseded sweep |
|---|---|---|
| Authority unreachable, `not_leader` on every node, or any 503 (such as `not_ready`, `busy` or `store`) | The pass ends. Verified heads stay `Member`; 2 minutes after the last complete list, every account outside the set reads `Unknown` | The binding moves to the back, then the run ends |
| Any other error for one account | That account is tried last next time; the pass goes on | The binding moves to the back; the run goes on |
| Malformed answer, bad signature, wrong realm or account, or a field that does not match the chain | The head is not taken, the old one stays, `authority_head_refused` | Inconclusive. An answer that is not a readable `head`, or is over its cap, is handled as "any other error" above |
| Malformed or oversize `pending-heads` | The list is incomplete, `authority_monitor_read`, no event; the pass goes on with the heads that are due | Not applicable |
| `delegation_unknown`, `status_superseded` (a renewal in progress), `status_future`, `status_expired`, `status_stale_tau` (monitor only), `chain_behind` (the head moved between two reads, or is more than 100 entries ahead, which does not clear by itself) | Retried on a later pass, no event | Inconclusive |
| `fork` against a retained head or the stored result | The head stays, `authority_head_rollback` | Forked |
| `fork` with no retained head | As a bad signature | Not applicable |
| An authority that was restored and then moved past the retained head on another branch | `head_mismatch`, so `authority_head_refused`. The history is unsigned, so an altered answer gives the same reason, and the rollback event would claim too much. More than 100 entries ahead it is only `chain_behind` | Forked or inconclusive |
| CP restart | The set is empty and every account reads `Unknown` until the first complete list | Runs on the first tick |
| Signing fence closed, trust published | No effect | No effect |
| Trust halted or unreadable | No read, no change. The relay's signer is fenced by `Live.Signing` in both cases | Inconclusive |

## 8. Signals

| Reason code | Event | Evidence |
|---|---|---|
| `authority_head_rollback` | `security_control` / `denied` / `critical` | The request id of the retained or stored result |
| `authority_head_refused` (part B) | `security_control` / `denied` / `high` | None |

The rollback event is raised once an hour per request id, because the event writer may drop one in a busy second, within the existing limit of 8 request ids a second. An event past that limit carries no request id and does not count, so a later sweep or pass raises it again. `startup`'s hooks keep at most 1 024 such ids for both callers, and clear them when full. The refusal event shares its log line's window of one a minute.

Log classes, each windowed to one line a minute unless it carries a request id:

- `enroll_cover`, and in part B `authority_monitor_read` (error): a failed read, by kind, or by status and code.
- `authority_monitor_refused` (error), `authority_monitor_retry` (warn), part B: the contract's reason.
- `authority_monitor_incomplete` (warn), part B: which bound was reached.
- `enroll_sweep`, `enroll_sweep_touch` (error), both existing: a failed transaction or batch read, and a binding that could not be moved back.
- `enroll_cover_inconclusive` (warn): the request id and the verification reason. `authority_head_rollback` (error): the request id.

No line or event that this code writes carries an account id, a key, a digest or a number of accounts. Residual 7 names the one exception, a line that `net/http` writes.

## 9. Guards

- `go list` pins that `monitor` reaches no `database/sql`, no `authorityclient/sign` package and no `authorityclient/outbox`, and that only `startup` imports it. The relay slice keeps both: `startup` adapts the monitor to the relay's interface.
- The existing tests on the server's dependencies, the outbox's importers and the authority-only exports stay unchanged and must pass.

## 10. Testing

Fixtures come from `authoritytest` (`NewRealm`, `NewSignerServer`, the `Account` builders) with real P-384 points. Database tests run with `-p 1`. Each refusal has a control that passes, and each guard is proven by a mutation.

- **Reads.** The leader walk; each response cap; a wrong account in `history`; a non-canonical id sends no request; a 503 becomes a `StatusError`.
- **`VerifyCovered`.** A result under N with a status under N+1 is verified, and `VerifyPublished` on the same bundle is superseded. Forked: a status at sequence 0, and one with another entry at sequence 1. Inconclusive: sequence 2, held, expired, from the future, under a superseded or unread delegation, a bad signature, a tampered result, another account or realm, no status, no trust.
- **Superseded sweep.** One test per row of § 5.1. An expired or forged cover never writes `blocked`. A moved key version and a moved credential epoch still block. A concurrent account reset wins. A `cover` that queries through a pool of one connection does not hang, which proves that no transaction is open during the read. The 5-minute gate, with a set clock. Sixteen covers that always fail do not hold back the 17th binding, and an outage ends the run and moves its binding back.
- **End to end.** Enroll, renew before the receipt verifies, then tick: the binding ends `active`.
- **Set.** A listed account is `Unverified`, then `Member`. An unlisted account stays until a verified status shows that it left. Activation, cancellation and a dispute. A list that failed half way never gives `Outside`. A renewal between two passes extends the retained head. A halt keeps the set and sends no read.
- **`Lookup`.** One test per row of § 5.3, each side of the 2-minute and activation limits, `Unknown` before the first pass, and `Lookup` during `Pass` under the race detector.
- **Freshness.** A status older than ε gives no `Outside`, no `Member` and no rollback. Control: at ε.
- **Rollback.** A lower sequence and another entry at the same sequence keep the old head and raise one event over many passes.
- **Bounds and logs.** Set, pages, bytes and reads, each at the limit and one past it. One account that always fails does not stop the others. A slow pass delays neither the poll nor the sweep. No line or event of a full run contains the account id, the root or a digest.

## 11. Residuals

1. **A new pending head can read `Outside` until the next pass**, usually within 35 s. No enabled operation creates one. `Observe` closes this and must land with the first operation that does (§ 2).
2. **A rollback is seen only for heads the process holds**, and for stored enrollments the sweep checks. The authority's reconcile gate stays the main control.
3. **An account more than 100 entries ahead of its retained head stays `chain_behind` on every pass.** That is every longer chain after a restart or after the account left the set and came back. It is also a member that gains more than 100 entries between two reads, because the authority limits commits only for all accounts together. A live read through the same function has the same limit. Reads of more pages, and a limit on the entries of one account, must land with the first operation that adds entries.
4. **An enrollment whose head already moved past sequence 1 stays `pending`.** No CP path moves a head while its binding is `pending`, and an account reset still works.
5. **An old list, or a page given for another request, can make a pending account `Outside`.** The list has no signature, no time and no echo of its `after`. Only something that answers in the authority's place, behind its pinned TLS key, can do that, or an old primary that still runs. The authority must sign the list with an `as_of` and the `after` it answers before the first operation that can leave a head pending.
6. **A status can be replayed for 2 minutes** (decision 7). A CP clock more than 2 minutes ahead of the authority's makes every head a retry.
7. **`net/http` logs bytes that a peer sends after an answer**, on its own line through the standard logger. An authority that does that can put an account id in the process log.
8. **A forged list can fill the set until a restart**, with accounts for which the authority then answers 404. The other accounts read `Unknown`, never `Outside`.

## 12. Docs to update

- `CHANGELOG.md`, `[Prerelease]`: a key enrollment that a delegation renewal overtook now completes on its own.
- `docs/self-hosting/authority-key-succession.md`, "What a renewal does to a pending key enrollment": replace the statement that nothing clears it. The control plane now clears it, usually within 5 minutes once it can read the authority. State what `authority_head_rollback` means and that the operator should check for a restored authority database.
- `services/control-plane/README.md`: the `authorityclient` entry names the head read and the superseded sweep, and `monitor` with part B.
- `.claude/rules/domains/backend.md`: the sweep reads the authority before it opens its transaction (decision 10), and the lock order is unchanged.
- `2026-12-22-authority-enroll-new-design.md`: a pointer to this spec from residual 1 and decision 20.

**Protected paths:** `internal/authorityclient/` (with the new `monitor`) and `internal/securityevent/`.

## 13. Acceptance and review

Required: 0 new blocker or critical issues, 0 new high-confidence security hotspots, at least 80 % coverage of new code, and the docs of § 12 in the same PR.

Phase-8 reviewers: `@red-team` and `@security-reviewer` (receipt activation, trust seam), `@pr-review-toolkit:silent-failure-hunter`, `@test-reviewer`, `@docs-reviewer`, `@code-reviewer` and `@scope-reviewer`.

**Cost, non-test lines:** part A about 260 (`send` 60, `Live` 35, `enroll` 95, `startup` 65, `securityevent` 5), part B about 370 (`send` 45, `Live` 25, `monitor` 260, `startup` 35, `securityevent` 5).
