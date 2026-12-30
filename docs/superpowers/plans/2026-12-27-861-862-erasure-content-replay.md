# Implementation plan for account erasure, content and recovery

**Phase 4 · 27 December 2026 · Local validation complete, in review**
[Joint design](../specs/2026-12-27-861-862-erasure-content-replay-design.md) · [#861](https://github.com/Concord-Voice/Self-Hosted/issues/861) · [#862](https://github.com/Concord-Voice/Self-Hosted/issues/862) · [Parent #858](https://github.com/Concord-Voice/Self-Hosted/issues/858)

This plan authorizes staged implementation only. It does not authorize a service,
worker, operator witness, live-store proof, client proof, deployment or production
activation. The public capability stays disabled. Keep [#72](https://github.com/Concord-Voice/Self-Hosted/issues/72) separate.

## Acceptance review of the prerequisites

Reviewed the seven acceptance rows of each issue in GitHub order against [#900](https://github.com/Concord-Voice/Self-Hosted/pull/900) on [main at 47d926ab](https://github.com/Concord-Voice/Self-Hosted/commit/47d926abea7afe051cf2edfd50bddaefad261119). Its tree matches reviewed head `c7b0c54a`. The [PR CI run](https://github.com/Concord-Voice/Self-Hosted/actions/runs/52055422584), [required build](https://github.com/Concord-Voice/Self-Hosted/actions/runs/52055423004) and [review record](https://github.com/Concord-Voice/Self-Hosted/pull/900#issuecomment-8112109100) cover the staged code. The [large-history rehearsal](../../runbooks/account-erasure-history.md#limits-of-the-local-verification) preserved 10,000 conversations and 50,000 messages through 275 → 272 → 275. The earlier writer contention result predates renumbering. On 27 December a focused, database-free rerun on the merged tree passed 12 race-enabled tests and 37 subtests with no skips across `internal/privacy`, `internal/servercapabilities` and `internal/erasurehistory`. It checked parsing, disabled discovery and routes, receipt and reply handling, frozen scope and unavailable workers. Integration and full-suite evidence comes from the prior runs. No new live erasure or restore was performed.

**Both issues remain open.** Disabled discovery is intentional. Outstanding consumer and recovery behavior prevents closure even if discovery stays off. The rows marked covered describe the server boundary actually tested. Recheck them when the final adapters land. See the [original plan and qualification matrix](2026-12-26-860-859-erasure-history.md) for the retained work.

### [#860 — Surviving conversations](https://github.com/Concord-Voice/Self-Hosted/issues/860)

| Criterion | Verified in the merged tree | Disposition and remaining proof |
|---|---|---|
| 1 · Sole peer and fences | [DM transition](../../../services/control-plane/internal/users/erasure_history_dm.go) and [tests](../../../services/control-plane/internal/users/erasure_history_dm_test.go) handle creator departure and read-only survival. Hidden membership still counts. | Partial. Run both choices through final account removal, then prove peer reads, role continuity and refusal of stale sends and calls in creator and noncreator cases. |
| 2 · Ownership and private loss | [Resolver](../../../services/control-plane/internal/erasurehistory/contexts.go) requires transfer even for apparently solo servers. Only a proven personal DM can retire with exact affirmative approval. [Binding tests](../../../services/control-plane/internal/erasurehistory/confirm_races_test.go) cover changed consent. | Decision recorded. Verify the actual preview and final review show the affected scope and refuse stale approval. No implied successor or shared deletion. |
| 3 · Prior audience | [Reader predicates](../../../services/control-plane/migrations/000275_erasure_history_readers.up.sql) and [audience tests](../../../services/control-plane/internal/erasurehistory/audience_test.go) restrict historical grants and remove them on departure. | Partial. Compare viewer × message × file access after final cleanup, ban, role change, rejoin, device sync and restored snapshots, including non-own hidden ranges. |
| 4 · Neutral attribution | [Server read contract](../../runbooks/account-erasure-history.md#reader-and-storage-inventory) and [reader schemas](../../api/openapi.yaml) define departed attribution. | Partial. Prove Deleted account rendering and no profile, avatar or identity lookup at the actual clients, including cached previews, notifications, pins and downloads. |
| 5 · Authentication and epochs | [Format check](../../../services/control-plane/internal/erasurehistory/audience.go) refuses identity-bound or unsupported inventory. [Lease tests](../../../services/control-plane/internal/erasurehistory/worker_lifecycle_integration_test.go) exercise recovery. | Partial. Demonstrate supported legacy decryption and file authentication across epochs and one committed transition through restart. Continue refusing unsupported outcomes. |
| 6 · Documentation | [Runbook](../../runbooks/account-erasure-history.md#scope-and-access), [OpenAPI](../../api/openapi.yaml) and [ADR 0051 applicability](../../adr/0051-nonmedia-e2ee-context-and-credential-domains.md) cover the staged rules. | Covered for the staged surface. Publish the proven reader matrix before qualification. |
| 7 · Quality and rollback | CI and the populated up/down rehearsal above passed for the staged code. | Partial. Current lock measurements, compatible final readers, actual clients and recovery evidence remain outstanding. |

### [#859 — Admission and worker continuity](https://github.com/Concord-Voice/Self-Hosted/issues/859)

| Criterion | Verified in the merged tree | Disposition and remaining proof |
|---|---|---|
| 1 · Explicit choice | [Exact JSON tests](../../../services/control-plane/internal/privacy/erasure_history_json_test.go), [handler tests](../../../services/control-plane/internal/privacy/erasure_history_handler_test.go) and [decision tests](../../../services/control-plane/internal/erasurehistory/decision_cases_test.go) reject ambiguous input before service work. | Covered at the staged boundary. Repeat negative cases with production adapters under isolation, counting writes, proofs consumed and provider calls. |
| 2 · Fresh proof and review | [Confirm](../../../services/control-plane/internal/erasurehistory/confirm.go), [authority](../../../services/control-plane/internal/users/erasure_history.go) and [email race tests](../../../services/control-plane/internal/erasurehistory/confirm_races_test.go) bind the operation, review, recipient and proof. | Partial. Exercise the actual mail return with changed account, family, recipient, ownership, capability, disclosure, credentials and supported second factors. Link opening alone must do nothing. |
| 3 · Pending versus admitted | The authority disables the account and revokes families in the admission transaction. The [worker](../../../services/control-plane/internal/erasurehistory/worker.go) emits `content_handoff`. | Partial. Production wiring and scheduling are absent. Show immediate socket, refresh and future-key denial and independent active, provider, delivery and physical outcomes. |
| 4 · Conflicts and recovery | [Opposite preparations](../../../services/control-plane/internal/erasurehistory/confirm_races_test.go) have one winner. [Status](../../../services/control-plane/internal/erasurehistory/operation.go) uses a separate receipt after sign-out. | Partial. Repeat the [reported 503 and 500 cases](https://github.com/Concord-Voice/Self-Hosted/issues/859#issuecomment-8105631641) and loss of the confirmation response. The client must use authorized status after restart to distinguish no admission, admission with delayed effects and completion without a destructive retry. |
| 5 · Mixed fleet | [Discovery](../../../services/control-plane/internal/servercapabilities/handlers.go) is off. [Queue exclusion](../../../services/control-plane/migrations/000274_erasure_history_fences.up.sql) separates scoped and legacy work. | Partial. Rehearse legacy intake closure, outstanding links, mixed workers, incompatible binaries, rollback, upgrade guidance and verified assistance. |
| 6 · Documentation | [Decision and email diagrams](../../runbooks/account-erasure-history.md#decision-and-email-flow), [drain procedure](../../runbooks/account-erasure-history.md#drain-rollback-and-recovery) and [API](../../api/openapi.yaml) describe disabled operation and no downgrade. | Covered for the staged surface. Revise with observed failure handling. |
| 7 · Quality and rollback | Same source CI and migration evidence as #860. The [handler](../../../services/control-plane/internal/privacy/erasure_history.go) has a service setter but no production caller at this revision. | Partial. Demonstrate actual adapters, worker consumption and compatibility on the combined build before closure. |

Keep the prior issues as owners of their missing proofs. Work here can proceed with isolated fixtures at the existing handoff. Do not require public activation to perform that qualification.

## Implementation sequence

**Recommended order** — define the shared contract, prove recovery coverage, then build the content and restore consumers in parallel. Integrate only in a closed rehearsal. Keep reviewed migrations 273–275 intact. The unchecked steps remain required evidence, not completed work.

### 1. Freeze invariants and build a comparison fixture · #861 + #862

**Owners** — admission, history readers, storage and recovery maintainers. **Depends on** the merged 273–275 contract. Start here.

- [ ] Trace [confirmation](../../../services/control-plane/internal/erasurehistory/confirm.go), [worker handoff](../../../services/control-plane/internal/erasurehistory/worker.go), the 274 writer triggers and [legacy account finalization](../../../services/control-plane/internal/users/delete_account.go). Produce an ownership table for every cascade, trigger, detached identifier, upload type, writer, read model and external effect. Include former contexts and newly linked peer posts. Map each writer to a recovery event or an explicit reason why it cannot affect replay.
- [ ] Agree on the versioned handoff, resource identity, coverage and terminal conditions in the [design](../specs/2026-12-27-861-862-erasure-content-replay-design.md). Define a fixture with separate author, peer, revoked reader, new joiner, second uploader and operator roles. Capture the expected viewer × item × file set, actual decrypt results, timers, role and epoch state, accounts, object versions, provider calls and pending work. Use no real content.
- [ ] Keep characterization tests proving that handoff alone leaves the account present. Add failing tests requiring recovery of later committed choices and proof of generation-specific disposal. Keep legacy behavior tests separate. Confirm both negative and successful expected outcomes with #859 and #860 owners.

**Exit evidence** — an enumerated writer and reader inventory, baseline snapshots before request, after admission, mid-job and after cleanup, and a per-resource comparison report. Missing owners block that surface.

### 2. Prove the independent commit and recovery boundary · #862 first

**Owners** — recovery, database and control-plane maintainers. **Depends on** step 1. This is a feasibility checkpoint before destructive consumers.

- [ ] Prototype the journal contract behind an internal injected interface in `internal/erasurehistory` using an independent disposable store. Record durable reservations, local transaction markers, version ordering, final outcomes, authoritative stream tip and recovery-set positions. Bind writer leases to a deployment generation. Reuse the existing outbox for committed delivery.
- [ ] Show that an uncommitted request cannot execute and that a committed decision cannot disappear with the primary. Inject failure immediately before commit, after commit but before receipt, after resolution and during capture. Fence a delayed writer before resolving an abort. Unknown outcome blocks reopening, even after restart. Compare with a synchronous external commit witness under complete primary loss.
- [ ] Specify the actual deployment adapter, access controls, isolation and disposal evidence before qualifying it. Stop for operator review if the only available copy shares the restore boundary, cannot witness commits or cannot prove generation identity. Keep the rest of the work on fixtures.
- [ ] Bind capture and a persistent quarantine check to [the backup wrapper](../../../infrastructure/deploy/selfhost-backup.sh), [the entry point](../../../infrastructure/deploy/concord-selfhost) and service startup. Test the closed path before any supported scoped state is written. Include alternate startup, interrupted restore and stale binaries.

**Exit evidence** — crash matrix with independent intent and result observations, no uncommitted effects, proof of gap detection including the final segment, and a recovery attempt that remains closed when evidence is missing.

### 3. Expand storage and deploy compatible readers · #861 + #862

**Owners** — database and reader maintainers. **Depends on** steps 1–2. Serialize migration allocation across both issues.

- [ ] Allocate the next unused six-digit migration numbers at implementation time. Use paired PostgreSQL 16 up/down files under `services/control-plane/migrations`. Group the additions by dependency. Add durable batch leases, generation-specific obligations, holds, independent replay references and recovery checkpoints. Add constrained detached attribution and item-scoped access state separately. No seed or activation write.
- [ ] Use short lock timeouts and split DDL, bounded backfill and validation. Isolate any large-table concurrent index operation per the [migration rules](../../../.claude/rules/domains/migrations.md). Check fresh and upgraded schemas, query plans and lock waits with concurrent writers. Keep established credential, subject, parent, settings, pending, exception and history lock order. Document conflict order for all message, file, grant and hold writers.
- [ ] Update nullable scans, models, role and membership checks, DM non-own predicates, [message readers](../../../services/control-plane/internal/messages/handlers.go), [file downloads](../../../services/control-plane/internal/media/handlers.go), summaries and WebSocket consumers. Enforce the old and new restrictions together during migration. Include the empty-audience case. Qualify grant loss during concurrent conversion before dropping any old restriction.
- [ ] Test the old binary against additive state before detached writes. Deny incompatible starts and worker claims once scoped data exists. Reverse migrations only while no protected state exists. Check that refused rollback leaves the schema and active restrictions unchanged.

**Exit evidence** — before/after viewer comparison, large-history migration report and a compatibility grid for old and new readers, writers, workers, restore tools and captured formats.

### 4. Apply Keep and Purge in bounded transactions · #861

**Owners** — history worker, messaging and authorization maintainers. **Depends on** step 3. Can run alongside steps 5 and 6 using the agreed interfaces.

- [ ] Consume committed `content_handoff` once. Preserve [context worker checkpoints](../../../services/control-plane/internal/users/erasure_history_worker.go), lease expiry and generation checks. Reject action drift and missing or changed manifests. Handle separately authorized `private_retirement` exactly once. Reconcile actual authored rows with staged items, including exited contexts.
- [ ] Implement distinct Keep and Purge selectors and common metadata cleanup. Cover channel and linked voice text, 1:1 and group DMs, pins and parked deadlines, reply detachment, peer reactions, calls, independent quotes, bans and clear ranges. Use [the existing expiry expressions](../../../services/control-plane/internal/expiration/pinned.go). Do not call an administrative purge.
- [ ] Persist restricted holds and resume unaffected batches. Invalidate all derived state in the same commit as mutation. Test event recipients in `internal/websocket`, list and detail pages, search, exports, previews, reconnect and stale delivery. Record actual consumer evidence or mark the associated client prerequisite open.

**Exit evidence** — cases C1–C4 and C6 below with repeat delivery and interruption after every committed batch. No final user deletion until step 7.

### 5. Prove generation-specific media disposal · #861

**Owners** — media, purge and storage maintainers. **Depends on** step 3 and the step 2 witness contract.

- [ ] Extend [the two-family reference check](../../../services/control-plane/internal/purge/engine.go) under the common object fence. Inventory all paths through `internal/media`, `internal/storage`, `internal/expiration` and `internal/purge`, including session completion, orphan reaping, manual deletion and cleanup sweeps. Prevent any bypass of protected generations.
- [ ] Persist last-link denial, part cancellation and original/derivative obligations atomically. Reconcile independently authorized links, missing backends, immutable generations, direct-access lifetime, concurrent holds and late upload completion. Prove no fall-through to a default store.
- [ ] Add lease-fenced retries and an operator view of pending counts, oldest age and failure classes without keys or account identifiers. Check actual generation absence with independent storage reads. Reboot with the wakeup queue full and verify every durable obligation is rediscovered.

**Exit evidence** — C5 and C6 plus a manifest of synthetic generations, authoritative references and independent absence checks. An unresolved backend leaves work pending.

### 6. Replay, verify and retire evidence · #862

**Owners** — backup, operations and privacy maintainers. **Depends on** steps 2–3. Use committed event fixtures from steps 4–5, then repeat with real consumers in step 7.

- [ ] Extend [backup tests](../../../infrastructure/deploy/tests/test-selfhost-backup.sh) and isolated restore scenarios for bundled and externally managed storage. Keep the existing signing-secret, refresh, Redis, media and voice safeguards. Enforce the pre-start gate across process death and alternate startup. Reconcile newly committed restrictions through a sealed cutoff before admitting traffic or effects.
- [ ] Track component positions and lineage for local, off-site, repacked and provider copies. Verify inherited deadlines, actual disposal, retained provider versions, missing receipts, scoped exceptions, holds and disposal on release. Exercise evidence retirement with one dependent copy still restorable, then again after its verified retirement.
- [ ] Compare the service's actual reads, key eligibility, storage and pending effects with the expected result. Reject old or incompatible restore points. Rehearse rollback to the prior installation under the same gate. Test later independently verified requests after account removal and receipt expiry.

**Exit evidence** — R1–R6. A second operator can repeat the closed rehearsal from the runbook, including failure recovery, without private fixture knowledge.

### 7. Finalize and qualify under isolation · #861 + #862

**Owners** — users, privacy, client integration and release maintainers. **Depends on** steps 4–6. Recheck #859 and #860 independently.

- [ ] Join the staged service and worker to the new components through isolated dependency injection. Complete common account, profile, Activity History and provider work. Test transactional user removal and scrub under the existing 274 guard. Confirm rollback on any unexpected dependent row. Verify status after sign-out with pending provider and physical obligations and an expired receipt.
- [ ] Run the matrix with real service readers and test clients. Coordinate [Desktop #567](https://github.com/Concord-Voice/Desktop/issues/567), [browser #568](https://github.com/Concord-Voice/Desktop/issues/568) and [Mobile #211](https://github.com/Concord-Voice/Mobile/issues/211). Keep unproved formats and clients unavailable. No cross-repository changes in this plan.
- [ ] Update [erasure operations](../../runbooks/account-erasure-history.md), [API and event contracts](../../api/openapi.yaml), [retention and operator guidance](../../policies/data-retention.md), [backup and restore](../../runbooks/selfhost-backup-restore.md) and [release checklist](../../runbooks/selfhost-release.md). Include pinned expiry, file lifecycle, stale events, operational retries, operator contact, lost receipts, later requests, recovery coverage limits, evidence disposal and escalation. Record unresolved policy and deployment decisions.
- [ ] Obtain migration, code, authorization, privacy, E2EE compatibility and operations review. Re-audit all four issues against evidence. Keep discovery false, no tracking row, no real scheduler, no deployment and no activation. Seek a separate decision for any rollout.

## Qualification matrix

Use isolated synthetic fixtures only. Run each applicable row for both actions. Preserve redacted results, versions, fixture size, timing, expected versus observed state, skipped checks and unresolved differences. Each scope and documentation row maps to the corresponding work above.

| Case and issue criterion | Setup or failure | Required observation |
|---|---|---|
| C1 · #861.1 | Ordinary, voice-linked, 1:1, group and exited contexts. Before, at and after expiry. Pin, parked timer, unpin, prior deletion and clear. | Keep leaves the same eligible ciphertext, authenticates at the consumer and grants no new visibility. Timers do not restart. Expired items never reappear. |
| C2 · #861.2 | Mixed authors, creator and noncreator, exempt pins, independent file use, separate personal retirement and unauthorized shared loss | Purge removes only authored posts and their links, including pins. Peer text and independently authorized links survive. No community operation runs. |
| C3 · #861.3 | Reply chain, encrypted quotation, reactions, surviving peer pin, system call metadata, cached previews, older events | Detach missing targets and scrub actors. Peer pins, reactions and independent content survive. Check reconnect, search, export, badge and notification consumers. |
| C4 · #861.4 | Account owns profile data and Activity History. Hold one item, overlap a second hold, release separately. | No active profile, account access or activity remains after completion. Only authorized material is isolated. Other work continues. Last release resumes disposal once. |
| C5 · #861.5 | Shared links across both families, same key on distinct stores, replacement generation, duplicate event, orphan, pending multipart, late completion and derivative | A winning reference protects the correct generation. No new link after retire claim. Every remaining part and derivative is either justified or verified absent. |
| C6 · #861.5 | Enqueue rollback, queue saturation, outage, acknowledgment loss, lease expiry and restart, concurrent hold or relink | No orphaned work or live-object loss. Probe actual generations. Status remains incomplete during uncertainty and retries finish only once. |
| R1 · #862.1 | Restore before the request, during fencing, after a batch and after completion. Include a later deletion, loss of a key or role, rejoin and a newer surviving file reference. | No revived login, profile, post, old reader or historical key. Surviving peer history matches the expected view. A repeated replay has no extra effects. |
| R2 · #862.1 and .5 | Missing interior segment or final tail, unresolved reservation, stale generation, conflicting duplicate, unsupported archive, restored old queue, restart mid-verification | Startup and all external effects remain closed. Verify at listeners, delivery sinks, object store and workers. Correct evidence permits one controlled opening. |
| R3 · #862.2 | Copy, move and repack an archive near day 30. Include an earlier deadline and a retained provider version. | Where adopted, verify disposal by the earliest original deadline at every location. Neither relocation nor restoration renews the deadline. Record any actual breach as a failed case. |
| R4 · #862.3 | Lose a receipt, expire status, retain one dependent copy or a scoped hold, then retire it | Verified assistance still works. Remove replay data only after the last dependency ends. Prove active restrictions remain intact without a former-author index. |
| R5 · #862.4 | Compare reservation shape and behavior after replay and evidence retirement. Include profile tombstones, voice, authority and provider records. | Only IDs persist in the reservation namespace. No identifier reuse. Record separate owner decisions without changing protocols or retention. |
| R6 · #862.5 | Repeat the entire rehearsal and fail at each import, verification and release boundary, then attempt rollback | The previous or restored environment opens only with reconciled evidence and a single writer. No recovery path skips quarantine. |
| Q1 · #861.6–7 and #862.6–7 | Documented walkthrough, full tests and static checks, realistic migration and mixed versions | Operators can reproduce limits and remediation. Preserve actual consumer reports, upgrade/downgrade timings, refusal cases, quality results and remaining gates. |

### Verification commands and rollout constraints

Start disposable PostgreSQL 16, Redis, broker and storage fixtures with generated accounts and isolated test mail, authority and billing adapters. Confirm all test endpoints, including `DATABASE_URL` and `REDIS_URL`, point to the disposable environment **before** running any tests. Use the shared Go caches. In `services/control-plane` run the focused suites first, then the full control-plane and repository checks.

```sh
go test -race -count=1 -p 1 ./internal/erasurehistory ./internal/privacy ./internal/users ./internal/dm ./internal/messages
go test -race -count=1 -p 1 ./internal/media ./internal/storage ./internal/purge ./internal/expiration ./internal/websocket
go test -race -count=1 -p 1 ./...
go vet ./...
```

Run the repository's static analysis, migration checks, API contract checks and the backup wrapper suite in their supported environments. Run integration-tagged suites separately where required by their build constraints. Pair every event or parameter assertion with downstream behavior. Document any missing platform evidence and hold qualification for it.

Exercise fresh installation and upgrade from 275 on at least the previous 10,000-conversation and 50,000-message baseline, plus skewed high-fanout fixtures, large files and over-limit subjects. Record per-step row counts, lock type, wait and hold duration, writer latency, query plans and retry behavior. Force lock timeout and verify no partial mutation. Test up → down → up before scoped writes, then require guarded downgrade refusal with protected state. Drain legacy work only under original authority. After detached state or replay obligations exist, stop intake, retain compatible consumers and repair forward.

**Phase 2 approved.** The implementation checkpoint below covers isolated work. Selection of a production witness and provider proof remains open.

## Phase 3 review record · 27 December 2026

The checkboxes above include deployment and client evidence. Leave them open until the entire row is proved. This review covers the isolated Self-Hosted worktree only. There is no production intake, scheduled worker, activation, policy change or cross-repository release.

| Area | Evidence from this worktree | Still required before qualification |
| --- | --- | --- |
| C1–C4 | The [account journey](../../../services/control-plane/internal/users/erasure_history_content_test.go) consumes both explicit actions through real context transitions, two holds, a channel post, an independent reply, pinned DM content, account deletion and historical access loss. [Finalization tests](../../../services/control-plane/internal/users/erasure_history_finalize_test.go) check handoff refusal, account holds, Activity History and receipt state. | Complete voice and group coverage, private retirement with file records, unsupported formats and zero-viewer disposition. Exercise all client invalidations, profile and provider paths, and authorized hold changes under concurrent writes. |
| C5–C6 | The [media fixtures](../../../services/control-plane/internal/erasuremedia/stage_integration_test.go) exercise both link tables, registration refusal, stale leases, missing witness, changed generation, late links, uncertain absence, restart and retry. An authorized DM download omits departed identity. | Integrate inventory from every upload and cleanup writer. Confirm actual provider generations, multipart cancellation, derivative disposal and direct access expiry. Unknown inventory stops progress. A personal DM with residual media cannot retire by cascade. |
| R1–R2, R6 | The [journal](../../../services/control-plane/internal/erasurejournal/journal_test.go) and [verifier](../../../services/control-plane/internal/erasurerecovery/recovery_test.go) exercise missing records, ambiguous commit, generation mismatch, changed choice, conflicting checkpoints, retry and no-op abort. [Standalone startup](../../../services/control-plane/cmd/server/erasure_recovery_test.go) and [wrapper tests](../../../infrastructure/deploy/tests/test-selfhost-backup.sh) cover refusal. | Recovery consumers use fixture state. The positive SQL witness queries the disposable primary. It cannot establish outcomes after losing that primary. Require independent durable commit outcomes, resource-specific replay material, later writer coverage and a sealed full restore before opening a scoped deployment. |
| R3–R5 | [Copy lifecycle tests](../../../services/control-plane/internal/erasurerecovery/evidence_test.go) exercise inherited deadlines, dependencies, holds, exceptions and disposal witnesses. Item limits operate alongside source grants and narrow on viewer loss. | Prove every stored copy, expiry and provider version. Do not retire the original evidence yet. Rehearse assisted later requests, reservation continuity and actual evidence retirement after the last dependency ends. |
| Q1 | [Migration rehearsal](../../runbooks/account-erasure-history.md#limits-of-the-local-verification), focused race tests, OpenAPI coverage and Linux wrapper tests. | Run the full control-plane regression and remaining quality checks at validation. Test real clients and a complete isolated recovery deployment before release. |

### Local verification scope

- Ran race-enabled suites for the erasure packages, privacy and capability discovery. Reran focused cases after integration, including storage retries, both choices, account finalization, grants, downloads and startup. The DM and message handler suites also ran with history filters. A server test required the disposable database name to end in `_test`. Its rerun passed with a new database that met that rule.
- Linux backup and restore stubs passed 68 checks. That offline runner skipped its optional isolated Redis Lua check and root ownership proof. No real stack was started by the wrapper tests.
- The OpenAPI check matched all 376 covered operations. ShellCheck at warning level passed for the wrapper, CLI and test script with sourced files resolved. Formatting and whitespace checks include untracked additions.
- PostgreSQL 16 retained the original fixture counts through both upgrades and the reversal. Each down migration then refused protected state. The timeout test failed at the intended lock and left the original schema intact.

Review the staged work before publication. No approval for a push, PR, merge or activation follows from this checkpoint.

## Phase 4 review record · 27 December 2026

The review covers the disabled Self-Hosted implementation of [#861](https://github.com/Concord-Voice/Self-Hosted/issues/861) and [#862](https://github.com/Concord-Voice/Self-Hosted/issues/862). Discovery still returns version 2 with `enabled: false`. Neither Keep nor Purge is selected by default. No production witness, storage provider or worker is wired in. Policy work under #72 remains separate.

### Corrections and regression evidence

| Review area | Change | Evidence |
| --- | --- | --- |
| Admission | Refuse new work without a journal before consuming proof. Preserve status and idempotent responses. Require the recorded admission for later mutations. | [Confirmation tests](../../../services/control-plane/internal/erasurehistory/operations_integration_test.go) and [mutation tests](../../../services/control-plane/internal/erasurehistory/mutation_test.go) |
| Outcomes and replay | Persist witnessed outcomes atomically. Require matching evidence after restart and an explicit fence to resolve an abort. Reject invalid event order, stale checkpoints, mismatched copy ownership and a changed stream before writer transfer. | [Journal](../../../services/control-plane/internal/erasurejournal/journal_test.go), [replay](../../../services/control-plane/internal/erasurerecovery/recovery_test.go) and [copy lifecycle](../../../services/control-plane/internal/erasurerecovery/evidence_test.go) tests |
| Media disposal | Separate lease acquisition from a witnessed attempt. Record retries and verified absence against the same generation and token. Index expired leases separately from pending work. Check attachment links at statement end so a file inserted by the same statement is visible. | [Media tests](../../../services/control-plane/internal/erasuremedia/stage_integration_test.go) passed three times under the race detector. A committed link preserved the file. A competing link rolled back when staging committed first. The cleanup measurement with 10,000 messages and 2,000 attachments also passed. |
| DM deletion | Preserve the existing 404 when the locked query finds a missing or cleared message. Retain the live-author and ownership checks. | Both the [grace](../../../services/control-plane/internal/dm/message_delete_softlock_grace_test.go) and [concurrent clear](../../../services/control-plane/internal/dm/visibility_concurrency_test.go) regressions passed in the full DM rerun. |
| Startup and restore | Check scoped database state before serving and in the locked wrapper path. Include disposal state. Let only a fully verified archive retry or replace an interrupted legacy restore. Preserve hard quarantine. | [Server](../../../services/control-plane/cmd/server/erasure_recovery_test.go) and [wrapper](../../../infrastructure/deploy/tests/test-selfhost-backup.sh) tests. See the [restore conditions](../../runbooks/selfhost-backup-restore.md#staged-862-recovery-boundary). |
| Review follow-up | Fence every position whose commit was never sent. Refuse open seats, boost slots, account keys and stored screenshots before admission. Honor late file holds when a link survives. Stage registered objects after their file row is gone. Let the storage sweep record a deletion after access is revoked. Resume a restricted job only for an item free of every hold. Withhold unused rights on evidence tables from the runtime role. | [Content](../../../services/control-plane/internal/erasurehistory/content_lifecycle_test.go), [journal](../../../services/control-plane/internal/erasurejournal/journal_test.go), [media](../../../services/control-plane/internal/erasuremedia/stage_integration_test.go) and [account removal](../../../services/control-plane/internal/users/erasure_history_content_test.go) tests |
| Schema compatibility | Reverse the dependent media trigger (now 294) before the [114 rollback test](../../../services/control-plane/internal/database/migration_000114_test.go) drops the storage column. Reapply both migrations inside the test transaction. | Full database package rerun and [populated PostgreSQL 16 rehearsals](../../runbooks/account-erasure-history.md#limits-of-the-local-verification). The lease selection plan used both partial indexes. |

### Local validation

- The control-plane run covered all 148 packages listed by `go list ./...` on macOS. Four isolated groups used `go test -race -count=1 -p 1 -timeout 45m`, each with its own PostgreSQL 16 database in UTC, Redis and NATS. Across the run and package reruns, 142 passed and six had no test files. This was not a single clean first pass.
- The DM and database packages passed after the changes above. The host-agent and managed Redis packages passed after correcting the test harness. Both needed the standard `022` mask. The host-agent tests also expect a temporary directory under a writable ancestor, reproduced inside the private fixture using `GOTMPDIR`. Neither package required source changes.
- All 112 tests selected from integration-tagged files passed, including the opt-in cleanup measurement. A separate final-schema run passed 39 focused checks for account, reader, admission, capability and startup behavior. Counts overlap across runs.
- The prior Go source at `863e928e0` passed 12 compatibility checks with only the five erasure migrations (then 276–280, now 290–294) added to its test schema. These exercised legacy messages, attachments, downloads and disabled discovery before any detached writes. They do not qualify a deployed older binary to read scoped state.
- The Linux backup and restore suite passed 79 checks. Its optional 9,000-key Redis Lua and root-ownership probes passed separately. The database role rebuild suite passed 16 checks. No production stack or external provider was contacted.
- OpenAPI coverage matched all 376 covered operations. `go vet ./...` passed. The pinned golangci-lint run reported zero issues with `gosec` excluded. ShellCheck at warning level returned the same 13 warnings in `concord-ctl.sh` as the branch baseline. Formatting and whitespace checks cover tracked changes and new files.

### Remaining qualification

Keep the Phase 3 matrix open. An independent commit witness must survive loss of the primary. A sealed restore still needs complete writer coverage and real recovery consumers. Provider generation, multipart, derivative and residual private-media disposal need independent evidence. Client compatibility, unsupported formats, large-file workloads, hold operations and retention decisions remain open. The local fixtures do not establish production recovery or authorize erasure intake.

Phase 4 was approved for a joint draft PR. Integration with #889 reserves 276–277 for voice and moved the five erasure migrations to 278–282. A later integration with main at `0c59af186` moved them to 290–294. They moved to 289–293 once main ended at 288, and back to 290–294 once main ended at 289. The local timings above were recorded before renumbering. Keep admission disabled.
