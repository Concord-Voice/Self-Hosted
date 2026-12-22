# Account-Authority Client: Signer Poll and CAK Fence — Design

**Date:** 2026-12-21
**Status:** Approved (Phase 2)
**Builds on:** [Account-Authority Client Wiring](2026-12-20-authority-client-wiring-design.md), [Account-Authority Client, Config and Outbox](2026-12-18-authority-client-outbox-design.md)

---

## 1. Problem and goal

The control plane (CP) fixes three things when it loads the client: the delegation, the CAK it signs with, and the authority TLS points it pins. An authority renewal changes all of them while the CP runs:

- **Every renew rotates the CAK.** The next delegation lists only the new CAK and sets `min_valid_serial` to its own serial. Renew swaps `public/trust`, `secrets/rsk`, `cp/cak` and `secrets/tls-key` one file at a time, deletes the old CAK, then recreates the authority (`infrastructure/deploy/selfhost-authority.sh`, `_authority_renew_keys`).
- **The authority accepts a CAK only from a delegation at or below the serial it has installed** (`authoritycontract` `matchCAK`). It accepts a superseded CAK for 660 s after the superseding delegation is installed (`store.DrainGraceMs`, the drain clause in `store/txsteps.go`), and `end-drain` can cut that to 0.
- **Every CAK failure is final.** It answers 400 `bad_authz` (`store/prebegin.go`), which the worker records as `rejected` and reports as `authority_request_rejected`.
- **`renew --rotate-tls` switches the authority to its new TLS key at once.** A CP that pins only the old key cannot reach the authority again until it restarts.

So a CP that switches CAK before the authority installs the new delegation, or after the drain ends, has its users' requests rejected for good. A CP restarted between renew's file swap and the authority's restart signs under a CAK the authority does not list yet.

This slice makes the client follow a renewal while it runs, and refuse to sign anything the authority would reject for its CAK or its window. It still enables no `TxSign` operation, so it signs nothing yet. It must merge before the first operation is enabled.

## 2. Scope

| Lands in this slice | Deferred |
|---|---|
| `authorityclient.Live`: the snapshot the poll publishes, and the signing fence both sign entry points go through | The rotation fence on `public_keys` (a local E2EE key replacement for an account the authority holds). It ships with the first slice that enables an operation that binds an account |
| The poll loop: the trust file and the CAK's public point, re-read; `GET /v1/signer` for the installed serial | Rotation of the CP's own TLS key. This slice only refuses a delegation that does not pin it |
| `send.Client.Repin`: a live change of the authority TLS points | Loading the CAK before a renew deletes it (see § 9, residual 1). The first operation's slice decides |
| Two closed security-event reason codes, `authority_delegation_refused` and `authority_trust_halted` | Every `TxSign` operation, any route, and handing `Live` to a handler |
| The renew comment, the renew help text and a runbook note | Reading the trust envelope that `/v1/signer` returns |

## 3. Decisions

Decisions of 2026-12-21.

1. **Two fences, two sources.** The authority TLS points follow the trust file. The CAK follows the delegation the authority reports as installed. A dual-signed delegation is authentic however it arrives, so pinning its TLS points before the authority installs it is safe, and it is the only way back after `--rotate-tls`. The CAK is different: the CAK is valid only once the authority runs the delegation that lists it, and only the authority can say when that is.
2. **The signing rule.** Signing is open only when all of these hold:
   - The CP holds an observation `O = (product_root_gen, delegation_serial)` read from `/v1/signer` since this process started, with `realm_id` equal to the CP's realm.
   - One of the CP's accepted delegations (at most two: the one it signs under now, and the newest one it read and accepted) has exactly that (gen, serial).
   - The trust the CP last read is not halted.
   - The observation's `rsk_digest` equals `ac.KeyDigest` of an RSK that delegation lists. The authority computes it as `ac.KeyDigest(s.sig.PublicKey())` in `store/signerstate.go`. The implementer confirms that `PublicKey()` returns the same encoding the delegation lists, because a mismatch there would close the fence for good.
   - The delegation's window holds both now and the request's asserted time (`not_before_ms <= t < not_after_ms`).

   The CAK signed with is the one that delegation lists and the CP holds. Signing is checked per call: each entry point asks `Live.Signing` for each request and never keeps the answer.
3. **The boot gate.** After start, nothing signs until the first observation. `LoadConfig` still refuses to start on an invalid configuration (wiring decision 2 unchanged). Its delegation becomes the first accepted delegation, but the fence opens only when the authority reports it. A CP restarted between renew's file swap and the authority's restart therefore stays closed, and does not sign under a CAK the authority does not list yet.
4. **Signing stops at three points.** Each follows from rule 2:
   - **Refused or unknown serial.** The authority reports a delegation the CP refused, or one it does not hold (its trust file lags behind).
   - **Behind.** The authority reports a lower serial or another generation than the CP's accepted delegations (a restore or rollback).
   - **Expiry.** The `not_after_ms` of the delegation the CP signs under passes, or a request's asserted time is outside the window.

   The same rule also closes on a halted trust (decision 6) and on a signer answer whose realm or RSK does not match.
5. **A refused delegation.** The newest delegation in the trust file is refused when it:
   - grants `enroll_existing` (the rule `build` applies at load),
   - lists no CAK the CP holds on disk,
   - does not pin the CP's TLS key, or
   - is not valid now.

   A refusal is logged and reported as `authority_delegation_refused` (high) once per (gen, serial, reason) in the process. Signing stops once the authority reports the refused delegation. Until then the CP keeps signing under the delegation the authority still runs, which the authority still accepts. The worker keeps sending stored rows, and the process never exits.
6. **A halted trust.** If the trust file halts (T4: a fork, or no delegation for the current generation), the CP reports `authority_trust_halted` (critical) once, closes the fence at once and keeps its last TLS points. The halt is sticky for the life of the process: only a restart, through `LoadConfig`, can clear it, and `LoadConfig` refuses a halted trust. The worker keeps sending stored rows.
7. **The TLS points the CP pins.** They are the `authority_tls_keys` of the current (high-water) delegation of the last unhalted trust read, whether or not that delegation is refused for signing. Renew's overlap (the live key plus its successor) makes immediate adoption safe. A CP TLS key that the delegation does not pin is a refusal (decision 5); the authority's listener refuses that handshake anyway.
8. **Publication is one atomic pointer.** `Live` holds an `atomic.Pointer` to an immutable snapshot: the TLS points, the accepted delegations, the last observation, the halt flag, the signing view and the reason the fence is closed. Every read of the trust builds a fresh `ac.Trust` from the anchors loaded at start, because `ac.Trust` is not safe for concurrent mutation. Each reader loads the snapshot once per call. A row signed just before a switch is sent within the drain.
9. **The `Repin` seam.** `send.Client.Repin(points [][]byte) error` builds a new transport generation for both lanes from the client certificate minted at `New`, swaps it in atomically, and closes the old generation's idle connections. A walk loads one generation at its start and keeps it, so a call in flight finishes on the points it started with, and a call that starts after the swap never uses the old points. The lane slots and the leader cache live on `Client`, not on a generation, so the registration lane keeps its reservation across a repin. `CloseRetired` closes retired generations' idle connections again and drops them once `WalkTimeout` has passed. The worker and `Deliver` share the one `Client`. `Repin` with an unchanged point set does nothing.
10. **Cadence.** One poll at start, then every 25-35 s (uniform, from `crypto/rand`). A send that fails its certificate check, and a signing call that finds the CAK on disk changed, ask for a poll at once (`Live.Nudge`). A nudged poll starts no sooner than 5 s after the previous one. One signer read takes at most `send.WalkTimeout` + 2 s. A tick can hold two signer reads (one before and one after a repin) and the 2 s CAK confirm wait, so a renew's install is seen within `pollMax + 2*signerTimeout + confirmDelay`, about 101 s, under a sixth of the 660 s drain; a test pins it at no more than a fifth. (Phase 8 review: the first draft counted one signer read and said about 67 s.)
11. **An observation outlives an authority outage.** While `/v1/signer` cannot be read, the last observation stands, because the outbox exists to queue requests while the authority is down. Residual: a renew completed during a long outage leaves rows signed under the old CAK, which must reach the authority within 660 s of its restart.
12. **Credentials.** The anchors are read once, at load. The trust file is read every poll, under `credfile`'s trust-file rule. The CAK's public point is read through `credfile.ReadKey` in `config.go` alone, the file `TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK` already allows. It is read only when the trust's current delegation changed or the last read refused it, and its scalar is dropped as at load. A `cak_unlisted` refusal is read again 2 s later before it is reported: renew swaps the trust before the CAK, so a poll can land between the two moves. The CP's TLS key is not read again.
13. **The CAK cache is keyed by its public point.** `cak.ForConfig` accepts only a `Config` that `Live.Signing` issued, refuses one whose window has passed (`ErrNotIssued`), and keys its cache by the public point. It holds at most two keys and drops the oldest. A `LoadConfig` result no longer signs.
14. **No migration, no environment variable, no route.** The poll's constants are `const`.
15. **An unreadable trust file fences signing** (Phase 8 review, maintainer decision). A trust read that fails (missing, wrong mode, does not decode) counts as a failed read. After 3 failed reads in a row, signing stops with fence `trust_unreadable`, and one `authority_trust_unreadable` event (`security_control`/`denied`/`high`) is raised per outage. The first good read ends the outage. Three reads absorb a renew that is still writing the file. Startup refuses the same file, so the running server now fails closed the same way.
16. **A fork across reads halts the trust** (Phase 8 red team, maintainer decision). Each poll builds a fresh `ac.Trust`, so T4 alone sees a fork only inside one read. The poll keeps, for the life of the process, the digest of each (gen, serial) it has seen, starting with the loaded delegation. A read whose current delegation has a known (gen, serial) and another digest is a halt (decision 6).
17. **A rolled-back trust file is not followed** (Phase 8 red team, maintainer decision). The poll keeps the highest (gen, serial) it has seen, starting with the loaded delegation. A read whose current delegation is lower is a failed read (decision 15): its TLS points are not pinned and nothing in it is adopted. A restored backup takes effect only at a restart, which reloads the file under the startup checks.
18. **An issued `Config` is checked again at key time** (Phase 8 review). `SigningCAK` reloads the snapshot and requires the fence open under the same (gen, serial), so a fence that closes while `TxSign` runs its database steps stops the signature. An issued `Config` carries no `Trust`, and `NewLive` refuses one.

## 4. Start-up and poll order

Start-up keeps the wiring design's steps 1 and 2. Step 3 becomes:

1. On the cleanup context, `startup.Start` builds `Live` from the loaded `Config` (fence `boot`), the client with `Config.NewClient`, and a poster that calls `Live.Nudge` on `send.ErrCertificate`.
2. It starts the worker with that poster, and `Live.Poll` with the client and the hooks. `wait` joins both.
3. The INFO line is unchanged.

One poll:

1. `GET /v1/signer` with the current points.
2. Read the trust file, and, per decision 12, the CAK's point. Then evaluate refusals and the halt.
3. If step 1 failed its certificate check and step 2 changed the points: `Repin`, and run step 1 once more.
4. Apply rule 2. Publish a new snapshot only if something changed. Report each transition through the hooks.
5. Call `CloseRetired`.

The signer is read before the file. Renew swaps the files before it restarts the authority, so a newer observation implies the file is already new, and a poll cannot close the fence spuriously in between.

## 5. Signals

Each failure class is logged once a minute at most, with the count it suppressed, as in the wiring design. A refusal, a halt and an unreadable trust are logged every time instead: the poll already reports each of them once per cause, so they cannot flood, and a windowed line could hide the only record of a second refusal (Phase 8 review). No line carries error text, a path or key material.

| Class (log) | Fields | When |
|---|---|---|
| `authority_poll_signer` | `kind` (`timeout`, `network`, `connection`, `certificate`, `other`) | the signer read failed |
| `authority_poll_trust` | `kind` (`read`, `decode`, `rollback`) | the trust file could not be read or decoded, or its newest delegation is below the highest seen (decision 17) |
| `authority_poll_cak` | `kind` | the CAK could not be read for its point |
| `authority_poll_repin` | `kind` | the transport refused the trust's TLS points; the read is kept with the points the client still pins |
| `authority_poll_panic` | `kind` (`other`) | a poll tick panicked; it counts as a failed read (decision 15) and never stores an older snapshot |
| `authority_signer_mismatch` | `field` (`realm`, `rsk`) | an answer named another realm, or an RSK its delegation does not list |
| `authority_delegation_expired` | `gen`, `serial` | the delegation signed under is outside its window |
| `authority_delegation_refused` | `reason` (`enroll_existing`, `cak_unlisted`, `cp_tls_unpinned`, `window`), `gen`, `serial` | decision 5, with the event, not windowed |
| `authority_trust_halted` | none | decisions 6 and 16, with the event, not windowed |
| `authority_trust_unreadable` | none | decision 15, with the event, not windowed |

INFO lines, once per transition: `account authority delegation adopted` (`gen`, `serial`), `account authority signing fenced` (`fence`: `boot`, `refused`, `ahead`, `behind`, `expired`, `halted`, `mismatch`, `trust_unreadable`), and `account authority TLS points changed` (`points`, a count).

| Reason code | Event | Evidence |
|---|---|---|
| `authority_delegation_refused` | `security_control` / `denied` / `high` | none (`EvidenceRef` takes only a UUID) |
| `authority_trust_halted` | `security_control` / `denied` / `critical` | none |
| `authority_trust_unreadable` | `security_control` / `denied` / `high` | none |

No event carries an account id.

## 6. The post-quantum seam

- The new interfaces take keys as opaque encodings (`[][]byte` points, `[]byte` digests and public keys) and contract types. No new signature names `*ecdsa` or a curve.
- Algorithm-specific code stays where it is: `authorityclient.point`, `credfile.ReadKey`, `tlspin`, `authority/signer` and the contract codec. The poll calls the same `point` that load calls.
- The fence compares encodings by bytes and does no curve arithmetic.
- `Repin` reuses the certificate minted at `New` and takes no key.
- The CAK cache is keyed by the encoding, whatever algorithm made it.

A later change of algorithm therefore replaces `point`, `credfile`'s parse and `tlspin`, not the poll.

## 7. Guards

- `TestOnlyTheServerDependsOnTheClient` is unchanged. `Live` and the poll live in `authorityclient`, and the server still reaches nothing under `sign/`.
- `TestOnlyTheStartupCheckAndTheSigningTreeReadTheCAK` is unchanged: the reload's CAK read stays in `config.go`.
- `TestSendCannotSign` and `TestOnlyTheSignerImportsTheOutbox` are unchanged.
- `TestExportedFunctionsAreTheEntryPoints` is unchanged in what it pins. The entry points take `*authorityclient.Live` in place of `*authorityclient.Config`.
- New: `TestPollSeesAnInstallWellInsideTheDrain` pins `pollMax + signerTimeout <= DrainGraceMs / 5`, and pins `store.DrainGraceMs` at 660 000.

## 8. Testing

- **`authorityclient`.** A table over rule 2 covers each stop point, the boot gate, `ahead`, `behind`, `mismatch`, `halted`, and the drain handover. Every row also has an open control. Further tests cover:
  - the refusal reasons, the `cak_unlisted` re-read, and the halt;
  - the window at now and at the asserted time;
  - only `Live.Signing` issuing a signing `Config`;
  - the cadence, the nudge gap, and the ratio guard.
- **`send`.** Two `httptest` servers on `tlspin.ServerConfig` with different keys:
  - a call that starts after `Repin` reaches the new key and is refused by the old one;
  - a call in flight across `Repin` finishes;
  - the registration slot is held across a repin;
  - an unchanged set builds no new generation.
- **`cak`.** It refuses a `LoadConfig` result and an expired issued `Config`, caches two keys and drops the oldest.
- **`startup`.** Each signal maps to its class or code once per distinct cause, halted is `critical`, and no line carries an error's text.
- **Integration (`startup`, isolated `DATABASE_URL`).** A renewal end to end, with `authoritytest.Realm.NextDelegation`:
  - the CP keeps signing under N while the fake authority reports N, and switches when it reports N+1;
  - a `--rotate-tls` renewal re-pins and reaches the signer;
  - a poll between the trust and CAK swaps raises no event.
- **`securityevent`.** The closed schema accepts both codes.

## 9. Residuals

1. **A CP that never loaded the old CAK cannot sign after renew deletes it.** It stays closed until the authority reports the new delegation: seconds, plus one poll. It fails closed.
2. **`end-drain` run before the CP reports the new delegation** rejects requests already signed under the old CAK. The runbook note covers this.
3. **A lagging authority replica can report an older serial.** That only delays the switch, inside the drain.
4. **Decision 11:** a renew completed during a long outage (see there).

## 10. Docs to update

These ship with the code:

- `CHANGELOG.md`, `[Prerelease]` / `### Added`: one `**Account authority:**` line. The client follows an authority renewal while it runs, switches to the new CAK once the authority runs the new delegation, re-pins its TLS points, and reports a refused delegation (`authority_delegation_refused`) or a halted trust (`authority_trust_halted`).
- `services/control-plane/README.md`: the `authorityclient` entry names the poll.
- `docs/self-hosting/authority-key-succession.md`, after step 6: a control plane that runs the authority client switches by itself and logs `account authority delegation adopted`. Do not run `end-drain` before that line appears.

**Protected paths, applied in this PR under the maintainer's marker.**

- `infrastructure/deploy/selfhost-authority.sh`, the comment above `_authority_renew`: a control plane that runs the authority client on this directory's `public/trust` and `cp/` switches to the new CAK once the authority reports the new delegation, within about two minutes, and after `--rotate-tls` pins the new TLS key from the trust file. The comment on the CP TLS pins now says the client does not rotate that key yet.
- The same file, the `--rotate-tls` success line: a control plane that runs the authority client pins the new key by itself.
- `infrastructure/deploy/concord-selfhost`: the `authority renew` help says the client follows the new delegation, and to run no `end-drain` until it logs the adoption with the new serial. The `authority init` help no longer says "dormant until the client integration ships": no deployment template turns the client on.
- Both files: sealing existing accounts "ships with a later release of the client" rather than "with the client integration", which has now shipped without it.

## 11. Cost

Unset: none.

Set: one goroutine more, one trust-file read and one `GET /v1/signer` (on a main-lane slot) every 25-35 s, and a CAK read only when the delegation changes.
