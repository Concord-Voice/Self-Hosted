# Account-Authority Client Wiring (Off by Default) — Design

**Date:** 2026-12-20
**Status:** Approved (Phase 2)
**Builds on:** [Account-Authority Client, Config and Outbox (Dormant)](2026-12-18-authority-client-outbox-design.md)

---

## 1. Problem and goal

The control plane (CP) now has an account-authority client, its configuration and a stored outbox, but nothing runs them. This slice starts them in `cmd/server` when an operator sets `ACCOUNT_AUTHORITY_URLS`, and does nothing otherwise.

It sends nothing new. No `TxSign` operation is enabled, so the outbox stays empty and the worker idles. The point is to make the start-up, shutdown and failure behaviour real and tested before the first operation depends on them.

## 2. Scope

| Lands in this slice | Deferred |
|---|---|
| `cmd/server` loads the configuration before the database opens and refuses to start on an invalid one | The signer poll: a live change of delegation or TLS pins while the server runs, and the rotation fence on `public_keys`. It must ship before the first enabled `TxSign` operation, because the client fixes both at load. *The signer poll shipped in the [signer poll design](2026-12-21-authority-signer-poll-design.md); the `public_keys` rotation fence is still deferred.* |
| `internal/authorityclient/startup`: builds the client and one outbox worker, and connects its two hooks | The monitor and the relay pool |
| Two closed security-event reason codes for authority refusals | Every `TxSign` operation, and any route |
| Guard updates: `cmd/server` may depend on the client, but never on `sign/*` | Compose and installer variables: enabling means setting the four variables by hand |

## 3. Decisions

1. **The switch stays the presence of `ACCOUNT_AUTHORITY_URLS`.** A second enable flag would have to agree with it, like the server-name setting the earlier slice removed. Unset: no client, no goroutine, no database load. Set but empty counts as set and refuses to start, so a deploy template must leave the variable out rather than pass it through empty; none does today. Unset while any of the other three is set also refuses to start (Phase 8 review): a misspelt name, such as `ACCOUNT_AUTHORITY_URL`, would otherwise be a client that is silently off.
2. **An invalid configuration refuses to start the server.** The operator opted in, and `LoadConfig` already promises a refusal that names the variable and never its value. Nothing depends on the client yet, so failing loudly costs nothing today. The cost is that a delegation that expires while the server runs stops it at the next restart. Revisit this when the first operation makes the client matter for availability.
3. **One worker loop per process.** The worker is already safe with several writers (`SKIP LOCKED` claims, records guarded on `state = 'pending'`), and the control plane runs one replica. A per-lane worker would need a lane filter in `claimDue`, whose exact source a repository guard pins. The registration lane's reserved send slot therefore protects `Deliver` only, not a backlog in the worker.
4. **Shutdown cancels the worker with the other background workers.** It runs on the server's cleanup context and is joined in `waitBackgroundWorkers`, before the database closes. A send in flight at shutdown is aborted. Its 60 s lease lapses and the next start sends the same stored bytes, which the authority deduplicates.
5. **Refusals are security events with their own reason codes.** `authority_request_rejected` (400) and `authority_request_conflict` (409), each `security_control` / `denied` / `high`, with `EvidenceRef` set to the request id. The account id never appears in the event. The worker reports a row again when a commit's result was ambiguous, so the emitter's coalescing absorbs a duplicate; consumers must treat these events as at least once. A process that stops between the record's commit and the hook raises no event; the row keeps the refusal. Only the first 8 refusals in a second carry their request id (Phase 8 red team). The security-event writer keeps 100 distinct events a second for the whole control plane and keys an event on `EvidenceRef`, so a drained backlog of refusals, each with its own id, would fill that budget and drop every other event in the second. Past 8, a refusal goes out without an id and the writer coalesces the rest into one counted event per reason.
6. **Failures log a fixed class, rate limited.** `onError` logs `failure_class` (`authority_outbox_claim`, `authority_outbox_record`, `authority_outbox_send`, or `authority_outbox_unknown_op` with the op for an operation it does not know), never the error text, which can echo row values. A send carries its `retry_class`. A database error carries its SQLSTATE when it has one, and otherwise a `kind` from a fixed set (`timeout`, `network`, `connection`, `other`). The worker retries every second while the database is down, so each class logs at most once a minute. The next line reports how many it suppressed and, as `suppressed_since`, when that count began, so a count is never read as part of a later incident. A state that is not a refusal logs `authority_outbox_unexpected_state` and emits nothing.
7. **No route.** `internal/api` must still not depend on any client package.
8. **A delegation that still grants `enroll_existing` refuses to start the client** (Phase 8 review). The withhold design (2026-12-11, decision 3) committed the release that ships the client integration to this refusal, so that no release depends on an operator having run `authority renew`. `build` checks the current delegation's scope at load. The signer poll (deferred) must apply the same check to a delegation it adopts. *It does: the [signer poll design](2026-12-21-authority-signer-poll-design.md) refuses such a delegation and raises `authority_delegation_refused`.*
9. **The credentials keep the installer's names** (Phase 8 review). `concord-selfhost authority init` writes `cak` and `cp-tls-key` into the realm's `cp/` directory; its `tls-key` is the authority's own key. The client reads `cp-tls-key`, so `ACCOUNT_AUTHORITY_CREDENTIALS_DIR` can point at that directory.
10. **A send that leaves the row pending is reported** (Phase 8 review). The worker calls `onError(OpSend, *RetryError)` with the fixed class it stores in `last_error_class`, unless the context ended. Without it, a wrong URL or a pin that does not match retries forever with nothing logged. It shares the once-a-minute window, as class `authority_outbox_send`.
11. **The claim's attempt count saturates** (Phase 8 red team). The runtime role may write `attempts`, and `attempts + 1` at the column's maximum fails the claim with 22003 on the same row at every poll, which stops the worker for every row. Both claims use `LEAST(attempts, 2147483646) + 1`.

## 4. Start-up order

1. `config.Load`, then `authorityclient.LoadConfig(os.LookupEnv)`. An error stops start-up before any connection.
2. The database opens and migrations run.
3. On the cleanup context, `startup.Start` builds the client with `Config.NewClient`, builds the worker and starts `Run`. A client build error also stops start-up. *The [signer poll design](2026-12-21-authority-signer-poll-design.md) adds the poll to this step (its section 4).*
4. One INFO line names the realm id and the number of authority URLs, never a path or key.

## 5. Guards

- `TestNothingInTheServerDependsOnTheClient` becomes `TestOnlyTheServerDependsOnTheClient`: `internal/api` and `cmd/account-authority` still depend on no client package; `cmd/server` may, but its dependencies contain no `authorityclient/sign/...` package, and neither the authority's `signer` nor its `store`. The worker only sends stored bytes, so the server needs no signing code until an operation is enabled.
- `TestOnlyTheSignerImportsTheOutbox` adds `startup` to its allowlist.
- The table-name guard and the pinned `claimDue` source are unchanged.

## 6. Testing

- `startup`: a nil configuration starts nothing; each refusal maps to its reason code and request id; a state that is not a refusal emits nothing and logs one class; `onError` logs once per window per class and counts the rest, with no error text; `Start` returns a wait that ends once the context is cancelled.
- `cmd/server`: an invalid configuration returns an error before the database opens.
- `securityevent`: the two codes are accepted by the closed schema.
- An integration test on an isolated `DATABASE_URL`: a stored row the fake authority answers with 400 becomes `rejected` and emits exactly the expected event.

## 7. Cost

Unset (every deployment today): none.

Set: one goroutine, and one indexed claim query a second against an empty partial index, for as long as the server runs. This replaces "None" in the earlier slice's cost section once an operator enables the client. *The [signer poll design](2026-12-21-authority-signer-poll-design.md) adds one signer read and one trust-file read every 25-35 s (its cost section).*
