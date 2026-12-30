# Data retention and minimal logging · Implementation plan for #72

**Policy-only scope · 26 December 2026** · [Design and decisions](../specs/2026-12-26-72-data-retention-policy-design.md) · [Epic](https://github.com/Concord-Voice/Self-Hosted/issues/72)

The output of implementation is an operator-facing policy and inventory. No timers, application logic, schemas, consent screens or deployment settings change. Keep the epic open for enforcement and its two child issues. Use `Refs #72` for the documentation slice.

## 1. Reconcile the evidence

**Owner** — documentation author with the service owners. **Input** — the design and the public source revision. **Output** — a checked list of records and copies for the matrix.

- [ ] Record the source revision and inspect changes since `f6f160277` in the areas below. Use the effective Self-Hosted wiring and overlays. Mark optional, inactive and proposed features explicitly.
- [ ] For each record, trace collection, normal readers, copies, authority for deletion, availability cutoff, cleanup, retry and restore. Separate what source proves from what the operator needs to verify. Use the [threat model](../../threat-model.md) to identify readable metadata.
- [ ] Cross-check the following groups against current migrations, writers, workers, contracts and tests. Record absent evidence as unknown with the next check and an owner. Add rows for material stores discovered outside the issue list.

| Group | Starting points | Checks that distinguish lifetimes |
| --- | --- | --- |
| Conversations and media | [Expiration](../../../services/control-plane/internal/expiration), [purge](../../../services/control-plane/internal/purge), [DM clearing](../../../services/control-plane/internal/dm/clear_reap_sweeper.go), [media](../../../services/control-plane/internal/media), [erasure](../../../services/control-plane/internal/users/delete_account.go) | Channel and DM authors, pins and expiration stamps, visibility ranges, attachments, orphaned uploads, previews, profile assets, UUID reservations and retained purge evidence. |
| Identity and safety | [Privacy request](../../../services/control-plane/internal/privacy/handler.go), [sessions](../../../services/control-plane/internal/sessions/handlers.go), [login families](../../../services/control-plane/internal/loginfamily/retention_query.go), [admin audit](../../../services/control-plane/internal/admin/audit.go), [migrations](../../../services/control-plane/migrations) | Account identity, proofs, contact routes, device and network signals, consent, age outcomes, notices, sanctions, moderation, audit events, safety fences, pending and completed jobs. Check optional billing separately. |
| Operations and communication | [Compose](../../../docker-compose.production.yml), [Self-Hosted overlay](../../../docker-compose.selfhost.yml), [edge](../../../infrastructure/deploy/nginx), [media plane](../../../services/media-plane), [control plane](../../../services/control-plane/cmd/server), [NATS](../../../services/control-plane/pkg/nats) | Application and host logs, agent and admin output, security files, access and error logs, relay metadata, Redis families and persistence, NATS transient messages and durable streams, metrics, traces and collectors. |
| Optional and copied data | [Activity History](../../../services/control-plane/internal/presencehistory), [phone MFA](../../runbooks/phone-mfa.md), [feedback](../../../services/control-plane/internal/feedbackscreenshots), [backup and restore](../../runbooks/selfhost-backup-restore.md) | Consent versions, withdrawal, provider traces, diagnostics, crash reports, submitted and pending screenshots, support exports, storage versions, replicas, snapshots and restored copies. |

## 2. Write the operator policy

**Owner** — documentation author. **Depends on** — task 1. **Output** — `docs/policies/data-retention.md`.

- [ ] Lead with what users keep, what an operator can read, the 45-day operational ceiling, earlier cutoffs and the difference between targets and shipped behavior. Link to the applicable runbooks. Include a compact contents list for the matrix.
- [ ] Build one matrix grouped by purpose. Give each row a stable name. Record owner, minimum fields and precision, protection and access, target clock, observed control, physical removal, copies, source and status. Use shared rules where rows have identical controls.
- [ ] Put a visible warning beside the account-erasure choice. Document the actual cascading references, the two explicit outcomes with neither preselected, and the separate transfer or authorization needed for an owned context. Do not present either outcome as available.
- [ ] Document the field review for IPs, precise and inferred locations, names, addresses, phone and email, payment details, identifiers and combinations. Use synthetic examples. Never include real log lines, identifiers, credentials or operator inventories.
- [ ] Apply all five exception tests in the design. Include a reusable blank decision record and a worked example distinguishing the 30-day past-session view, signal use and 90-day revoked-row cleanup. Show why an unresolved evidence gap cannot authorize broader retention.
- [ ] Spell out disposal and restoration responsibilities. Include a timeline from original event through the last eligible recovery copy. Separate blocked access, database removal, blob removal, downstream erasure and the last backup deadline.
- [ ] Add a short discovery link in [the architecture guide](../../architecture.md) near the existing host logging description. Keep deadlines in the policy. Check existing public runbooks for direct contradictions before proposing any additional documentation edits.

## 3. Verify the policy against concrete cases

**Owner** — documentation author, with correctness, documentation, scope and security review. **Depends on** — task 2. **Output** — a review record with a source or explicit gap for each scenario.

### Verification scenarios

Walk through these examples against the written policy and source. These are document checks. Run no erasure, backup, restore or retention job against an installation.

| Case | Passing interpretation |
| --- | --- |
| A year-old channel post and an attached file have no expiration | Both can remain. An unrelated year-old access log needs its own exception. |
| A DM timer is enabled, then disabled without removing prior stamps | Evaluate the stored expiry and pin rules. Distinguish a single user's hide action from the shared cleanup conditions. |
| A user deletes a message with an attachment | Identify the access cutoff, active row, blob and derivative work, remaining references, UUID reservation and independent recipient copies. No instant physical-deletion claim. |
| No selection, explicit Keep, then explicit Purge in three independent scenarios | The proposed flow blocks continuing without a choice. Repeat the selection at final confirmation. Compare eligible retained history with purged authored posts including pins. Both remove Activity History. Neither authorizes whole-context deletion. Disclose today’s cascade and absent API choice. Distinguish queued acceptance from completion. |
| A revoked session is 31, 46 or 91 days old | At 31 days it falls outside the past-session view. At 46 days a retained field needs justification. At 91 days a revoked row qualifies for cleanup. Independent live authority still needs its own release test. |
| A 365-day Activity History choice is shortened or withdrawn | Shortening cannot revive expired data. Withdrawal ends recording and triggers removal. Never widen the default or describe status history as E2EE. |
| An operator proposes keeping full phone records, card data or IP logs for years | Identify the actual obligation and permitted minimum. Reject inheritance from a receipt duration, an invoice rule, a provider maximum or an unsupported label such as “best practice”. |
| A low-volume audit file stays below its rotation size for 60 days | Identify the missing age bound and responsible operator. Preserve the audit writer's restrictions. Do not label a successful rotation check as proof of expiry. |
| A case hold expires after its normal cutoff | Isolate only the justified records during the hold. Release to the original deadline, check replicas and verify disposal. No new 45-day period starts. |
| A snapshot taken just before day 45 is restored after a manual purge | Explain possible exposure to roughly day 75 with a 30-day recovery copy, plus observed lag. Distinguish expiry preflight from replay of later erasures. Flag missing replay evidence before opening access. |

### Completion checks

- [ ] Reconcile every issue item and material copy with the matrix. Verify each number against its clock and cited source. Check every longer or uncertain duration for a decision owner and review trigger.
- [ ] Resolve relative links, source paths and anchors. Inspect Markdown tables and headings, run `git diff --check`, and run the configured repository hooks for changed files and commit message.
- [ ] Review the exact changed paths and diff for private infrastructure details, operational evidence, unsupported compliance claims and unintended runtime changes. No code coverage claim applies to prose.
- [ ] Report the current behavior gaps separately from the completed documentation. Keep enforcement, changes to user-facing disclosures and [Desktop #20](https://github.com/Concord-Voice/Desktop/issues/20) and [Self-Hosted #55](https://github.com/Concord-Voice/Self-Hosted/issues/55) outside this change.
