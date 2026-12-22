# Account-Authority Signer Poll and CAK Fence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The account-authority client follows an authority renewal while it runs, and signs only under a CAK the authority's installed delegation lists.

**Architecture:** `authorityclient.Live` publishes an immutable snapshot through one atomic pointer. A poll loop in `authorityclient` reads `GET /v1/signer` and then the trust file every 25-35 s. The authority TLS points follow the trust file, through `send.Client.Repin`. The signing CAK follows the (gen, serial) the authority reports. Both sign entry points call `Live.Signing` on every request.

**Tech Stack:** Go (stdlib `net/http`, `crypto/tls`, `sync/atomic`, `crypto/rand`), `stretchr/testify`, PostgreSQL integration tests on an isolated `DATABASE_URL`.

**Spec:** `docs/superpowers/specs/2026-12-21-authority-signer-poll-design.md`

## Global Constraints

- No migration, no environment variable, no route. The poll's constants are `const`: `pollMin = 25s`, `pollMax = 35s`, `nudgeGap = 5s`, `confirmDelay = 2s`, `signerTimeout = send.WalkTimeout + 2*time.Second`.
- `cmd/server` must not depend on any package under `authorityclient/sign`, nor on `authority/signer` or `authority/store`.
- The CAK is passed to `credfile.ReadKey` only from `internal/authorityclient/config.go` and `internal/authorityclient/sign/internal/cak/cak.go`.
- Logs carry fixed classes and closed fields, never error text, paths or key material. Events carry no account id and an empty `EvidenceRef`.
- New exported signatures name no `*ecdsa` type and no curve. Keys cross them as opaque `[]byte` encodings.
- Reason codes: `authority_delegation_refused` (`security_control`/`denied`/`high`) and `authority_trust_halted` (`security_control`/`denied`/`critical`).
- Refusal reasons: `enroll_existing`, `cak_unlisted`, `cp_tls_unpinned`, `window`. Fence reasons: `boot`, `refused`, `ahead`, `behind`, `expired`, `halted`, `mismatch`.
- Every Go change needs `go test -race` on its package. Integration tests need `-p 1` and their own `DATABASE_URL`.
- Edits under `infrastructure/` are protected. Put the exact text in the PR description for the maintainer to apply; do not stage it.

## Two stdlib behaviours to verify first

Context7 was unavailable when this was designed, and Task 2 depends on both of these. Check each against the Go version in `go.mod` (the `net/http` docs and source), and pin each with the tests named in Task 2:

1. `(*http.Transport).CloseIdleConnections` closes only idle connections. A request in flight on that transport completes normally.
2. A connection that finishes its request after `CloseIdleConnections` goes back to that transport's idle pool. It is then closed by `IdleConnTimeout` (30 s here) or by the next `CloseIdleConnections`, and a request on a *different* `*http.Transport` never uses it.

If (2) does not hold, `CloseRetired` still bounds the leak. Record what you found in the Task 2 commit message.

## Review Focus

1. **A renew lands between two polls.** The authority reports N while the file already holds N+1. Signing must keep using N's CAK, not N+1's (Task 4, `drain handover` row).
2. **A poll lands between renew's trust swap and its CAK swap.** No `authority_delegation_refused` may fire (Task 3, `TestReadTrustConfirmsCAKUnlisted`; Task 9, `TestMidSwapRaisesNoEvent`).
3. **`--rotate-tls`.** The authority presents a key the CP does not pin yet. The poll must re-pin from the file and reach the signer in the same tick (Task 5, `TestPollRepinsAndRetriesOnCertificateFailure`).
4. **Restart mid-renew.** A CP whose `LoadConfig` took N+1 while the authority still reports N must not sign (Task 4, `boot then behind` row).
5. **A caller that keeps a signing `Config`.** A `Config` issued before expiry must not sign after it (Task 6, `TestForConfigRefusesAnExpiredIssue`).

---

### Task 1: Two closed reason codes

**Files:**
- Modify: `services/control-plane/internal/securityevent/securityevent.go` (the `ReasonCode` constants beside `ReasonAuthorityRequestConflict`, and the `reasons` set)
- Test: `services/control-plane/internal/securityevent/securityevent_test.go`

**Interfaces:**
- Produces: `securityevent.ReasonAuthorityDelegationRefused = "authority_delegation_refused"` and `securityevent.ReasonAuthorityTrustHalted = "authority_trust_halted"`

- [ ] **Step 1: Write the failing test.** Add `TestWriterAcceptsAuthorityTrustReasons`, in the shape of `TestWriterAcceptsAuthorityRefusalReasons`: emit each code with `EvidenceRef: ""`, refused at `SeverityHigh` and halted at `SeverityCritical`. Assert `ValidationFailures == 0` and that `reason_code` equals the wire string. Keep the unknown-code control.
- [ ] **Step 2: Run it and see it fail.** `cd services/control-plane && go test ./internal/securityevent/ -run TestWriterAcceptsAuthorityTrustReasons -count=1` gives an undefined constant.
- [ ] **Step 3: Add the two constants and their entries in `reasons`.**
- [ ] **Step 4: Run it and see it pass.**
- [ ] **Step 5: Mutation.** Remove one code from `reasons`. The test must go red with `ValidationFailures == 1`. Revert.
- [ ] **Step 6: Commit.**

### Task 2: `send.Client.Repin` and transport generations

**Files:**
- Modify: `services/control-plane/internal/authorityclient/send/send.go`
- Test: `services/control-plane/internal/authorityclient/send/repin_test.go` (new)

**Interfaces:**
- Produces:
  - `func (c *Client) Repin(authorityPoints [][]byte) error`
  - `func (c *Client) CloseRetired()`
  - `New`, `Post` and `Signer` keep their signatures.
  - The slots and `leader` stay on `Client`. A generation holds `main` and `reg` `*http.Client` and its points. `walk` loads `c.gen` once, before its node loop.

- [ ] **Step 1: Write the failing tests.** Each uses two `httptest.NewUnstartedServer`s with `TLS = tlspin.ServerConfig(certA|certB)`, keys from `authoritytest`.
  - `TestRepinNewCallsUseNewPoints`: before `Repin([B])`, server B fails with `ErrCertificate`. After it, B answers 200 and A fails with `ErrCertificate`.
  - `TestRepinInFlightCallFinishes`: server A blocks its handler on a channel. Start `Post`, call `Repin([B])`, release the handler, and assert `Post` returns 200 from A.
  - `TestRepinKeepsRegistrationSlot`: fill both registration slots with blocked calls, `Repin`, and assert a third registration `Post` waits until its context ends (`context.DeadlineExceeded`).
  - `TestRepinUnchangedSetIsANoop`: `Repin` with the same points in another order leaves the generation pointer unchanged.
  - `TestRepinRefusesBadPoints`: `Repin(nil)` returns an error, and the old generation stays.
  - `TestCloseIdleLeavesInFlight` (stdlib check 1): use `ConnState` on server A to see that an active connection is not closed by `Repin`.
  - `TestRetiredConnNotReused` (stdlib check 2): count `StateNew` on server A across `Repin([A])` with a fresh slice, then a `Post`. A new connection must be opened.
- [ ] **Step 2: Run them and see them fail.** `go test -race ./internal/authorityclient/send/ -run 'TestRepin|TestCloseIdle|TestRetired' -count=1`
- [ ] **Step 3: Implement `Repin`, the generations and `CloseRetired`.** `Repin` builds its config with `tlspin.ClientConfig(c.cert, points)`, compares the point sets as sorted byte strings, swaps with `atomic.Pointer`, and calls `CloseIdleConnections` on both transports of the old generation. `CloseRetired` drops generations retired more than `WalkTimeout` ago, after closing their idle connections.
- [ ] **Step 4: Run them and see them pass, and run all of `send` with `-race`.**
- [ ] **Step 5: Mutations.**
  - Load `c.gen` inside `walk`'s node loop, not before it: `TestRepinInFlightCallFinishes` may still pass, so also assert the in-flight call's later nodes use A (use two URLs, the first unreachable).
  - Move the slots onto the generation: `TestRepinKeepsRegistrationSlot` goes red.
  - Drop the set compare: `TestRepinUnchangedSetIsANoop` goes red.

  Revert each.
- [ ] **Step 6: Commit,** with the stdlib findings in the message.

### Task 3: Shared acceptance checks and the trust re-read

**Files:**
- Modify: `services/control-plane/internal/authorityclient/config.go`. Keep every `credfile.ReadKey(…, credCAK)` call in this file.
- Test: `services/control-plane/internal/authorityclient/reload_test.go` (new) and `config_test.go`

**Interfaces:**
- Produces, exported: `type RefusalReason string`, with its four constants.
- Produces, unexported:
  - `func accept(d ac.Delegation, cakPoint, tlsPin []byte, now time.Time) RefusalReason`, returning `""` when it accepts
  - `type trustRead struct{ digest []byte; halted bool; current ac.Delegation; points [][]byte; candidate *Config; refusal RefusalReason }`
  - `func (c *Config) readTrust(prev *trustRead, now time.Time) (*trustRead, error)`
- `Config` gains the unexported `anchors ac.Anchors`, `trustPath string`, `tlsPin []byte` and `issued bool`, plus `notAfter`, all set by `loadConfig`.
- `build` calls `accept` for its scope, CAK, pin and window checks. It keeps its own refusal texts, so the existing `config_test.go` messages still hold.

- [ ] **Step 1: Write the failing tests.**
  - `TestAcceptRefusals`: a table with one row per reason, built from `authoritytest.NewRealm` plus `WithScope(…OpEnrollExisting)`, a CAK not listed, a pin not listed, and `WithWindow` in the future. It has an accepted control row.
  - `TestReadTrustHalted`: two different delegations at one (gen, serial) give `halted == true` and no candidate.
  - `TestReadTrustReadsCAKOnlyOnChange`: through a counting `readCAK` seam, two reads of unchanged bytes read the CAK once, and a changed file reads it again.
  - `TestReadTrustConfirmsCAKUnlisted`: the file holds N+1 and the disk CAK is N's. The test's seam swaps in N+1's CAK at the first read, and the result has a candidate with no refusal. A control row keeps N's CAK and gets `cak_unlisted`.
  - `TestBuildUsesAccept`: the existing `enroll_existing` load refusal still holds.
- [ ] **Step 2: Run them and see them fail.** `go test -race ./internal/authorityclient/ -run 'TestAccept|TestReadTrust|TestBuild' -count=1`
- [ ] **Step 3: Implement `accept`, the new `Config` fields and `readTrust`.** `readTrust` re-reads `cak_unlisted` once after `confirmDelay`, through an injected sleep. Every read builds a fresh `ac.NewTrust(c.anchors)`.
- [ ] **Step 4: Run them and see them pass.** Also run `TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK`, which must be green and unchanged.
- [ ] **Step 5: Mutations.**
  - Delete the `enroll_existing` line in `accept`: both `TestAcceptRefusals` and the load test go red.
  - Remove the confirm re-read: `TestReadTrustConfirmsCAKUnlisted` goes red.
  - Read the CAK on every poll: `TestReadTrustReadsCAKOnlyOnChange` goes red.

  Revert each.
- [ ] **Step 6: Commit.**

### Task 4: `Live`, the snapshot and the signing rule

**Files:**
- Create: `services/control-plane/internal/authorityclient/live.go`
- Test: `services/control-plane/internal/authorityclient/live_test.go`

**Interfaces:**
- Consumes: `trustRead` and `accept` (Task 3).
- Produces:
  - `type Observation struct{ RealmID string; Gen, Serial uint64; RSKDigest []byte }`
  - `type FenceReason string`, with the seven constants
  - `var ErrSigningFenced` and `type FencedError struct{ Reason FenceReason }`, which wraps it
  - `func NewLive(cfg *Config) (*Live, error)`, which refuses a `Config` that `LoadConfig` did not return
  - `func (l *Live) Signing(assertedAt time.Time) (*Config, error)`
  - `func (l *Live) AuthorityPoints() [][]byte` *(removed in review: tests read the snapshot)*
  - `func (l *Live) Nudge()`
  - `func (c *Config) SigningCAK() ([]byte, bool)`, true only for a `Config` with `issued` set whose `notAfter` is still ahead *(changed in review to `([]byte, error)`: a fence that closed or moved since the issue wraps `ErrSigningFenced`)*
  - unexported `func (l *Live) apply(r *trustRead, o *Observation) transition`, the only writer of the snapshot

- [ ] **Step 1: Write the failing test.** `TestSigningRule` is a table driven through `apply`, with a fake clock. Each row asserts `Signing`'s fence reason, or the CAK point it returns.

| Row | Accepted | Observation | Expected |
|---|---|---|---|
| boot | N | none | `boot` |
| open | N | N | N's CAK |
| drain handover | N, N+1 | N | N's CAK |
| switched | N, N+1 | N+1 | N+1's CAK |
| refused | N (N+1 refused) | N+1 | `refused` |
| ahead | N | N+1 (not held) | `ahead` |
| boot then behind | N+1 from load | N | `behind` |
| other generation | N in gen 0 | (1, 1) | `ahead` |
| expired now | N, clock past `not_after` | N | `expired` |
| asserted outside | N, `assertedAt` past `not_after` | N | `expired` |
| halted | — | — | `halted`, and it stays `halted` after an unhalted read |
| realm mismatch | — | — | `mismatch` |
| rsk mismatch | — | — | `mismatch` |
| outage | N, then N with the observation error | — | still N's CAK |

  Also `TestSigningIssuesOnlyFromLive`: `cfg.SigningCAK()` on a `LoadConfig` result is `false`, and on `Signing`'s result is `true`.
- [ ] **Step 2: Run it and see it fail.** `go test -race ./internal/authorityclient/ -run 'TestSigning' -count=1`
- [ ] **Step 3: Implement.** The snapshot is immutable, behind `atomic.Pointer[snapshot]`. The accepted set holds at most two: the one signed under and the newest candidate. The halt is sticky. The window is checked at now and at `assertedAt`.
- [ ] **Step 4: Run it and see it pass.**
- [ ] **Step 5: Mutations.**
  - Match the observation with `<=` in place of `==`: the `ahead` and `refused` rows go red.
  - Clear the halt on an unhalted read: the `halted` row goes red.
  - Drop the `assertedAt` check: the `asserted outside` row goes red.
  - Let an observation error clear the observation: the `outage` row goes red.

  Revert each.
- [ ] **Step 6: Commit.**

### Task 5: The poll loop

**Files:**
- Create: `services/control-plane/internal/authorityclient/poll.go`
- Test: `services/control-plane/internal/authorityclient/poll_test.go`

**Interfaces:**
- Consumes: `send.Client` (Task 2) and `Live`, `readTrust` (Tasks 3-4).
- Produces:
  - `type PollHooks struct{ Refused func(RefusalReason, uint64, uint64); Halted func(); Failure func(class string, err error); Adopted func(gen, serial uint64); Fenced func(FenceReason); Repinned func(points int); Expired func(gen, serial uint64) }`. Every field is required.
  - `func (l *Live) Poll(ctx context.Context, c *send.Client, h PollHooks)`
  - unexported `type signerSource interface{ Signer(context.Context) (ac.Signer, error); Repin([][]byte) error; CloseRetired() }`
  - the poll constants, in `const`
- The failure classes are passed to `Failure`: `authority_poll_signer`, `authority_poll_trust`, `authority_poll_cak`, `authority_signer_mismatch`.

- [ ] **Step 1: Write the failing tests.** They use a fake clock, a fake `signerSource` and a fake file.
  - `TestPollReadsSignerBeforeFile`: records the call order.
  - `TestPollRepinsAndRetriesOnCertificateFailure`: the first `Signer` returns an error wrapping `send.ErrCertificate`, the file holds new points, and the test asserts `Repin` with them, then a second `Signer`, in one tick.
  - `TestPollIntervalIsJittered`: 1000 draws, all in [25 s, 35 s].
  - `TestNudgeWaitsForTheGap`: a nudge 1 s after a tick runs at 5 s.
  - `TestRefusedReportedOncePerCause`: three ticks on the same refused N+1 call `Refused` once.
  - `TestPollSeesAnInstallWellInsideTheDrain`: `pollMax + signerTimeout <= 660s / 5`, and `store.DrainGraceMs == 660_000`. The import of `authority/store` is test-only, which keeps `TestOnlyTheServerDependsOnTheClient` green; run it.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement the tick as spec § 4 orders it.** Draw the jitter with `crypto/rand`. `Nudge` is a non-blocking send on a channel with a buffer of 1.
- [ ] **Step 4: Run them and see them pass.** Run the whole package with `-race`.
- [ ] **Step 5: Mutations.**
  - Read the file before the signer: the order test goes red.
  - Remove the retry after `Repin`: the certificate test goes red.
  - Report `Refused` on every tick: the once test goes red.

  Revert each.
- [ ] **Step 6: Commit.**

### Task 6: The CAK cache, keyed by point and issued only

**Files:**
- Modify: `services/control-plane/internal/authorityclient/sign/internal/cak/cak.go`
- Test: `services/control-plane/internal/authorityclient/sign/internal/cak/cak_test.go`

**Interfaces:**
- Consumes: `Config.SigningCAK` (Task 4).
- Produces: `ForConfig`, which keeps its name and exported set and adds `ErrNotIssued`. The cache is a mutex-guarded map from `string(point)` to `*Key`, holding two and dropping the oldest.

- [ ] **Step 1: Write the failing tests.**
  - `TestForConfigRefusesALoadedConfig`: `ErrNotIssued`.
  - `TestForConfigRefusesAnExpiredIssue`: issue a `Config`, advance the clock past `not_after`, and get `ErrNotIssued`. *(Removed in review: it waited on the real clock; `TestSigningIssuesOnlyFromLive` covers the expiry on a fake one.)*
  - `TestCacheHoldsTwoKeys`: three issued `Config`s with distinct CAKs leave the first evicted, so the disk read counter goes up when it is asked for again.
  - Keep the `ErrKeyChanged` test, moved to issued `Config`s.
- [ ] **Step 2: Run them and see them fail.** `go test -race ./internal/authorityclient/sign/... -count=1`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass,** together with `TestExportedFunctionsAreTheEntryPoints` and `TestOnlyTheTreeImportsTheCAK`.
- [ ] **Step 5: Mutations.**
  - Use `CAKPublicKey` in place of `SigningCAK`: `TestForConfigRefusesALoadedConfig` goes red. *(`CAKPublicKey` was removed in review.)*
  - Drop the eviction: `TestCacheHoldsTwoKeys` goes red.

  Revert each.
- [ ] **Step 6: Commit.**

### Task 7: Both sign entry points go through the fence

**Files:**
- Modify: `services/control-plane/internal/authorityclient/sign/txsign/txsign.go` (`Request.Config` becomes `Request.Live *authorityclient.Live`)
- Modify: `services/control-plane/internal/authorityclient/sign/relaysign/relaysign.go` (`RelayCancelSign(live *authorityclient.Live, relayed []byte, receivedAt time.Time)`)
- Test: `txsign_test.go`, `store_integration_test.go`, `relaysign_test.go`

**Interfaces:**
- Consumes: `Live.Signing`, `Live.Nudge`, and `ErrSigningFenced` (Task 4).
- `TxSign` calls `req.Live.Signing(req.AssertedAt)` first. It uses the returned `Config` for the realm check and for `keyFor`. On `cak.ErrKeyChanged` it calls `req.Live.Nudge()` and returns the error. `RelayCancelSign` calls `live.Signing(receivedAt)`.

- [ ] **Step 1: Write the failing tests.** Per `.claude/rules/domains/tests.md`, these drive the real `Live`, not a stub of `Signing`.
  - `TestTxSignRefusesWhileFenced`: a `Live` at `boot` gives `errors.Is(err, ErrSigningFenced)`, and in the integration variant no outbox row is written.
  - `TestTxSignSignsOnceOpen`: an observation applied opens the fence, and the signed body verifies under that delegation's CAK. Use a test-only enabled precondition, as the existing tests do.
  - `TestTxSignNudgesOnKeyChange`.
  - `TestRelayCancelSignRefusesWhileFenced`.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement.** Update the existing tests' fixtures from `Config` to `Live`.
- [ ] **Step 4: Run them and see them pass.** `go test -race ./internal/authorityclient/sign/... -count=1`, and the integration tests with `-p 1`.
- [ ] **Step 5: Mutation.** In `TxSign`, use a `Config` taken once from `Live` at construction in place of `Signing` per call: `TestTxSignRefusesWhileFenced` goes red after the test applies a `refused` observation. Revert.
- [ ] **Step 6: Commit.**

### Task 8: `startup` runs the poll and maps its signals

**Files:**
- Modify: `services/control-plane/internal/authorityclient/startup/startup.go`
- Test: `services/control-plane/internal/authorityclient/startup/startup_test.go`

**Interfaces:**
- Consumes: `NewLive`, `Live.Poll` and `PollHooks` (Task 5), and the reason codes (Task 1).
- `Start` keeps its signature. It builds `Live`, wraps the client in a poster that calls `live.Nudge()` when `errors.Is(err, send.ErrCertificate)`, starts the worker and `Poll`, and its `wait` joins both.
- `failureKind` gains `certificate`.
- The hooks log through the existing per-class window. `Refused` emits `ReasonAuthorityDelegationRefused` (high) and `Halted` emits `ReasonAuthorityTrustHalted` (critical), both with an empty `EvidenceRef`. The INFO lines are as spec § 5 gives them.

- [ ] **Step 1: Write the failing tests.**
  - `TestPollSignalsMapToClassesAndCodes`: one row per hook, asserting the class, its fields, and the event fields.
  - `TestNoPollLineCarriesErrorText`: an error with a sentinel text never appears in the log buffer.
  - `TestCertificateFailureNudges`.
  - `TestStartWaitJoinsThePoll`: after `cancel`, `wait` returns only after `Poll` has returned.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them and see them pass.** Then run `TestOnlyTheServerDependsOnTheClient` and `TestOnlyTheSignerImportsTheOutbox`, both unchanged.
- [ ] **Step 5: Mutations.**
  - Emit the halt at `SeverityHigh`: the mapping test goes red.
  - Log `err.Error()`: the no-text test goes red.

  Revert each.
- [ ] **Step 6: Commit.**

### Task 9: A renewal end to end

**Files:**
- Test: `services/control-plane/internal/authorityclient/startup/renewal_integration_test.go` (new)

**Interfaces:**
- The fake authority is an `httptest` server on `tlspin.ServerConfig`. Its `/v1/signer` answer is switchable (it encodes `ac.Signer` with a `realm_id`, a `product_root_gen`, a `delegation_serial` and an `rsk_digest` the test chooses), and so is its certificate. Its `/v1/transactions` records each `cp_authz` signer.
- The delegations come from `authoritytest.Realm.NextDelegation`. The realm directory is written as renew lays it out (`public/trust`, `cp/cak`, `cp/cp-tls-key`), and the test swaps files in renew's order.

- [ ] **Step 1: Write the failing tests.**
  - `TestRenewalSwitchesTheCAKWhenTheAuthorityReportsIt`:
    1. Report N, swap the files to N+1, and poll: `Signing` returns N's CAK.
    2. Report N+1 and nudge: within one poll, `Signing` returns N+1's CAK.
  - `TestRotateTLSRepins`: switch the authority's certificate to the successor key that N+1 lists, and the poll re-pins and reads the signer in the same tick.
  - `TestMidSwapRaisesNoEvent`: poll after the trust swap and before the CAK swap, then finish the swap. No `authority_delegation_refused` is emitted.
  - `TestRefusedDelegationStopsSigningWhenReported`: N+1 grants `enroll_existing`. The event is emitted once, signing stays open while the authority reports N, and it is `refused` once the authority reports N+1. The worker still sends a stored row (it stays `pending`, and is not stopped).
- [ ] **Step 2: Run them and see them fail.** `DATABASE_URL=… go test -race -p 1 ./internal/authorityclient/startup/ -run 'TestRenewal|TestRotateTLS|TestMidSwap|TestRefusedDelegation' -count=1`
- [ ] **Step 3: Fix what the tests expose.** No new production code is planned for this task.
- [ ] **Step 4: Run them and see them pass.**
- [ ] **Step 5: Mutation.** In `apply`, open the fence on the file's candidate without an observation: step 1 of the first test goes red. Revert.
- [ ] **Step 6: Commit.**

### Task 10: Docs

**Files:**
- Modify: `CHANGELOG.md` (`[Prerelease]` / `### Added`, one `**Account authority:**` line as spec § 10 gives it)
- Modify: `services/control-plane/README.md` (the `authorityclient` entry names the poll)
- Modify: `docs/self-hosting/authority-key-succession.md` (after step 6: the control plane switches by itself and logs `account authority delegation adopted`; run no `end-drain` before that line)
- Draft only, in the PR description, for the maintainer: the two `infrastructure/deploy/selfhost-authority.sh` edits and the `infrastructure/deploy/concord-selfhost` help line, exactly as spec § 10 gives them

- [ ] **Step 1: Write the three docs edits.**
- [ ] **Step 2: Run the `[internal]` placeholder check from `.claude/rules/internal-placeholders.md`.** It must print nothing.
- [ ] **Step 3: Check the text.** Run `grep -n "client integration" infrastructure/deploy/selfhost-authority.sh` to find the comment the maintainer replaces, and confirm the drafted text matches spec § 10.
- [ ] **Step 4: Commit.**

## Acceptance criteria

| Criterion | Target |
|---|---|
| New blocker or critical issues | 0 |
| New high-confidence security hotspots | 0 |
| New-code coverage | at least 80% |
| Docs to update | Task 10 merged with the code; the protected-path text handed to the maintainer |
