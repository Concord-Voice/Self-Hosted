# Grace-period Invoices Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Void post-grace invoices after a payment-failed cancel, grant the 7-day exit, and make Checkout refuse while an invoice is open.

**Architecture:** `Reconcile` enqueues one `billing_grace_settlements` row per cancelled (or cancel-requested, `past_due`) subscription inside its existing transaction. A leased outbox worker, built like the erasure outbox, reads the subscription and its invoices from Stripe, records a decision with a pure function, then cancels and voids idempotently. The in-app cancel route and Checkout run the same row inline when a user is waiting.

**Tech Stack:** Go, Gin, `stripe-go` v87, PostgreSQL 16 (golang-migrate), testify, the in-package `fakeStripe` HTTP fake.

**Spec:** `docs/superpowers/specs/2026-12-04-grace-invoices-design.md` (section numbers below refer to it).

## Global Constraints

- No Stripe call inside a DB transaction; Stripe side effects only from the settlement worker or `settleSubscriptionNow` (spec §3).
- `const graceExitWindow = 7 * 24 * time.Hour`, inclusive (`Tr - F <= graceExitWindow`); a constant, never configuration.
- Service period comes from subscription-item **line** periods, never invoice-level `period_start`/`period_end` (§5.2).
- Errors are stored and logged as a class (`errorClass`, `boundedClass`), never a message; `last_error_class` is at most 32 characters.
- Never log or store `hosted_invoice_url`; return it only when it parses as `https` with host `invoice.stripe.com`.
- Stripe ids are logged only under the constant keys `logKeySubID`, `logKeyCustomerID`, plus a new `logKeyInvoiceID = "stripe_invoice_id"`.
- Idempotency-Key `grace-void:<invoice id>` on each void; `grace-exit-cancel:<subscription id>` on the exit cancel.
- Migration `000213_billing_grace_settlements` (renumber on collision); guarded down in the 000182 shape; recovery `force 213`.
- Public repository: no private repository names, private issue numbers or private product names in code, comments, tests, commits or PR text.
- Commits: Conventional Commits with a bare `type:` (no scope).
- Field and method names follow spec §10 (R1-R7, checked 2026-12-04). On any void error, re-fetch the invoice and classify by its `status` (spec §10 R3); never match on an error code.

## Review Focus

1. A post-grace invoice whose period starts **before** the cancel time (the evidence: March 00:00, cancel 01:43) must still be voided. Test in Task 3.
2. A customer who pays the grace invoice between the cancel and the worker run: the anchor stays the grace invoice and the post-grace invoice is still voided. Test in Task 3.
3. A crash after the exit cancel and before the voids: the next pass follows the recorded `exit` although Stripe's `canceled_at` now holds Concord's cancel time. Test in Task 5.
4. An inline run and the worker reaching the same row: exactly one claims it; the other reports `pending` and makes no Stripe write. Test in Task 5.
5. Checkout while a settlement is stuck failing: answers 503, never a pay link to an invoice the settlement would void. Test in Task 7.

---

### Task 1: Migration 000213 and test-database wiring

**Files:**
- Create: `services/control-plane/migrations/000213_billing_grace_settlements.up.sql`
- Create: `services/control-plane/migrations/000213_billing_grace_settlements.down.sql`
- Create: `services/control-plane/internal/database/migration_000213_test.go`
- Modify: `services/control-plane/internal/testhelpers/testdb/testdb.go` (no-FK truncate list, beside `billing_erasure_outbox`)
- Modify: `services/control-plane/internal/testhelpers/testdb_test.go` if it pins that list
- Modify: `.claude/rules/domains/migrations.md` ("Stripe billing" table and recovery table, "Shape rules writers keep", "Key Tables Reference")
- Modify: `CLAUDE.md` Key Counts via the counts script

**Interfaces:**
- Produces: table `billing_grace_settlements` exactly as spec §5.6 (columns, three named CHECKs, `idx_billing_grace_settlements_due`, `idx_billing_grace_settlements_customer`, backfill insert).

- [ ] **Step 1: Write the failing migration tests** in `migration_000213_test.go`, following `migration_000182_test.go`:
  - `TestMigration000213_BackfillsOnlyCanceledStripeRows`: before up (run the down first), seed a `stripe` row `canceled`, a `stripe` row `active`, a `code` row; after up, exactly one row, `origin = 'backfill'`, `decision IS NULL`.
  - `TestMigration000213_ExitEvidenceCheck`: an `exit` row with `cancel_requested_at - first_failed_at = 7 days` inserts; `7 days 1 second` fails with SQLSTATE `23514`; an `exit` row with `origin = 'backfill'` fails `23514`. Each refusal paired with its passing control.
  - `TestMigration000213_DecidedAndCompletedChecks`: `decision` without `decided_at` fails; `completed_at` with NULL `decision` fails.
  - `TestMigration000213_DownRefusesDecidedRows`: with a `void_post_grace` row the down raises `restrict_violation`; with a decided-but-uncompleted `none` row it raises; with only undecided rows it drops. Use `migrationRequireGuardRunsUnderLock` for the lock-before-test proof.
- [ ] **Step 2: Run them to see them fail.** `cd services/control-plane && go test -race -p 1 ./internal/database/ -run TestMigration000213 -v`. Expected: FAIL (no such migration file).
- [ ] **Step 3: Write the up file** from spec §5.6, with a header comment naming the table's purpose, the no-FK choice, the backfill and the down guard.
- [ ] **Step 4: Write the down file**: `to_regclass(format('%I.billing_grace_settlements', current_schema()))` guard, `LOCK TABLE … IN ACCESS EXCLUSIVE MODE`, the two refusal predicates of spec §5.6 with `ERRCODE = 'restrict_violation'`, then `DROP TABLE`. Every statement schema-qualified with `format('%I.…', current_schema())`; never `public.`.
- [ ] **Step 5: Add `billing_grace_settlements` to the no-FK truncate list** in `testdb.go`.
- [ ] **Step 6: Run the tests.** Same command; expected PASS. Then run `squawk` through pre-commit on the up file; expected no findings.
- [ ] **Step 7: Update `migrations.md`** (000213 row; refused down leaves the version dirty, confirm the table exists, force 213, never the previous version; key-table entry; no-FK note) and run `./scripts/update-claude-md-counts.sh`.
- [ ] **Step 8: Commit.** `git commit -m "feat: add billing_grace_settlements outbox with backfill"`

### Task 2: Fake Stripe invoices, void and subscription cancel (test-only)

**Files:**
- Modify: `services/control-plane/internal/billing/fakestripe_test.go`
- Create: `services/control-plane/internal/billing/fakestripe_invoices_test.go`

**Interfaces:**
- Produces (test helpers used by Tasks 4-7):
  - `type fakeInvoice struct` rendering `id, object:"invoice", status, customer, parent.subscription_details.subscription, attempt_count, status_transitions{finalized_at, paid_at}, lines{data:[{period{start,end}, parent{type:"subscription_item_details"}}], has_more:false}, period_start, period_end, hosted_invoice_url, amount_due, amount_paid, currency` (field shapes per R1).
  - `func (f *fakeStripe) seedInvoice(inv *fakeInvoice) *fakeInvoice`
  - `func (f *fakeStripe) invoiceStatus(id string) string`
  - `func (f *fakeStripe) cancelSubscriptionAt(subID string, canceledAt, endedAt int64, reason string)` (sets `status:"canceled"`, `canceled_at`, `ended_at`, `cancellation_details.reason`)
  - `func (f *fakeStripe) requestCancelAt(subID string, canceledAt int64)` (sets `cancel_at_period_end:true`, `canceled_at`, reason `cancellation_requested`)
  - Routes: `GET /v1/invoices` (filters `customer`, `subscription`, `status`; one page), `POST /v1/invoices/{id}/void` (open or uncollectible → `void`; `amount_paid > 0` → 400 `invalid_request_error`; any other status → 400), `DELETE /v1/subscriptions/{id}` (status `canceled`, `canceled_at` = fake now, reason `cancellation_requested`).
  - `fakeSubscription` gains `CanceledAt`, `EndedAt`, `CancellationDetails` JSON fields.
  - `func (f *fakeStripe) setNow(unix int64)`: the fake's clock. `DELETE /v1/subscriptions/{id}` and an update that sets `cancel_at_period_end=true` stamp `canceled_at` with it and set reason `cancellation_requested` (the existing `updateSubscription` gains this).
  - The existing `retrieveInvoice` first serves seeded invoices, then its pending-update path.

- [ ] **Step 1: Write the failing self-test** `TestFakeStripe_InvoiceListVoidAndCancel`: seed two invoices on one subscription and one on another; `V1Invoices.List(Subscription)` returns two; void moves `open` to `void`; void on a partially paid invoice returns a `*stripe.Error` with HTTP 400; `V1Subscriptions.Cancel` returns `status == canceled`.
- [ ] **Step 2: Run it to see it fail.** `go test -race ./internal/billing/ -run TestFakeStripe_InvoiceListVoidAndCancel -v`. Expected: FAIL (404 from the fake mux).
- [ ] **Step 3: Implement the fake routes and helpers** listed under Interfaces.
- [ ] **Step 4: Run it.** Expected: PASS; run the whole `./internal/billing/` unit set to confirm no existing fake test regressed.
- [ ] **Step 5: Commit.** `git commit -m "test: extend fake Stripe with invoices, void and cancel"`

### Task 3: Pure decision core

**Files:**
- Create: `services/control-plane/internal/billing/grace.go`
- Create: `services/control-plane/internal/billing/grace_test.go`

**Interfaces:**
- Produces:
  - `const graceExitWindow = 7 * 24 * time.Hour`
  - `type settlementDecision string` with `decisionExit = "exit"`, `decisionVoidPostGrace = "void_post_grace"`, `decisionNone = "none"`
  - `const graceOriginEvent = "event"`, `graceOriginBackfill = "backfill"`
  - `func settlementDue(sub *stripe.Subscription) bool` (spec §5.1)
  - `type servicePeriod struct{ start, end int64 }`; `func invoiceServicePeriod(inv *stripe.Invoice) (servicePeriod, bool)`
  - `func openAt(inv *stripe.Invoice, at int64) bool`
  - `func anchorAt(invoices []*stripe.Invoice, at int64) *stripe.Invoice`
  - `type settlementPlan struct { decision settlementDecision; undecided bool; graceInvoiceID string; firstFailedAt, cancelRequestedAt time.Time }` (`undecided` = spec §5.3 case 4: delete the row)
  - `func decideSettlement(sub *stripe.Subscription, invoices []*stripe.Invoice, origin string) settlementPlan`
  - `type voidWork struct { targets []string; drafts []string; paid []string }`
  - `func voidWorkFor(decision settlementDecision, invoices []*stripe.Invoice, graceInvoiceID string) voidWork` (exit: every `open`/`uncollectible`; void_post_grace: §5.3 rule 2 against the recorded anchor; `draft` targets listed to finalize with `auto_advance=false`, then void; `paid` targets listed for the operator class)

- [ ] **Step 1: Write the failing table tests** in `grace_test.go`. Fixture times are the evidence: `feb = 2027-02-01T00:00Z`, `failAt = 2027-02-01T01:00Z`, `mar = 2027-03-01T00:00Z`, `marFinal = 2027-03-01T01:00Z`, `cancelAt = 2027-03-01T01:43Z`. Cases and assertions:
  - `TestDecideSettlement_EvidenceVoidsMarchKeepsFebruary`: Feb invoice (open, attempts 5, line Feb-Mar), March invoice (open, attempts 2, line Mar-Apr, finalized before the cancel), sub canceled at `cancelAt`, reason `payment_failed`. `decision == decisionVoidPostGrace`, `graceInvoiceID == "in_feb"`, and `voidWorkFor(...).targets == []string{"in_mar"}`. (Review Focus 1)
  - `TestDecideSettlement_GracePaidAfterCancelStillAnchors`: as above with Feb `paid`, `paid_at = cancelAt + 10m`: anchor `in_feb`, targets `["in_mar"]`. (Review Focus 2)
  - `TestDecideSettlement_ExitBoundary`: reason `cancellation_requested`, `status past_due`, `cancel_at_period_end`; `canceled_at = failAt + 7d` gives `decisionExit` with `firstFailedAt == failAt`; `failAt + 7d + 1s` gives `undecided == true`.
  - `TestDecideSettlement_ExitRefusedWhenGraceAlreadyPaid`: Feb `paid` after the request: `undecided == true`.
  - `TestDecideSettlement_BackfillNeverExits`: the exit fixture with `origin = backfill` and status `canceled`: `decisionNone`.
  - `TestDecideSettlement_NormalCancelIsNone`: status `canceled`, reason `cancellation_requested`, no open invoices: `decisionNone`.
  - `TestVoidWorkFor_DraftAndPaidTargets`: a March `draft` gives `drafts == ["in_mar"]`, no target; a March `paid` gives `paid == ["in_mar"]`.
  - `TestInvoiceServicePeriod_IgnoresInvoiceLevelPeriod`: invoice `period_start/end` = Jan-Feb, line = Feb-Mar: returns Feb-Mar; an invoice with no subscription-item line returns `false`.
  - `TestSettlementDue`: canceled → true; past_due + `cancel_at_period_end` → true; past_due alone → false; active + `cancel_at_period_end` → false; unpaid + `cancel_at` → true.
- [ ] **Step 2: Run them to see them fail.** `go test -race ./internal/billing/ -run 'TestDecideSettlement|TestVoidWorkFor|TestInvoiceServicePeriod|TestSettlementDue' -v`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement `grace.go`** with the signatures above and the rules of spec §5.2-§5.3. Stripe timestamps are Unix seconds; convert with `time.Unix(x, 0).UTC()`.
- [ ] **Step 4: Run them.** Expected: PASS. Mutation check: change the post-grace comparison to "line start >= cancel time" and confirm `TestDecideSettlement_EvidenceVoidsMarchKeepsFebruary` goes red; revert.
- [ ] **Step 5: Commit.** `git commit -m "feat: add grace settlement decision core"`

### Task 4: Reconcile enqueues the settlement

**Files:**
- Modify: `services/control-plane/internal/billing/classify.go` (`rowFields.SettlementDue`, set from `settlementDue(sub)`)
- Modify: `services/control-plane/internal/billing/reconcile.go` (`sameAs` ignores `SettlementDue`; `writeSubscription` enqueues after the upsert)
- Create: `services/control-plane/internal/billing/grace_enqueue_integration_test.go`

**Interfaces:**
- Consumes: `settlementDue` (Task 3); the fake helpers (Task 2); the table (Task 1).
- Produces: `const enqueueSettlementSQL` (spec §5.1, the insert with `ON CONFLICT (stripe_subscription_id) DO UPDATE SET enqueues = enqueues + 1 WHERE completed_at IS NULL`); `func enqueueSettlement(ctx context.Context, tx *sql.Tx, subID, cusID string) error` tagged with a new stage `stageEnqueueSettlement = "enqueue_settlement"`.

- [ ] **Step 1: Write the failing integration tests** (real Postgres, `fakeStripe`, webhook through the Gin handler as `webhook_integration_test.go` does):
  - `TestWebhook_SubscriptionDeletedPaymentFailed_EnqueuesOneRow`: one `customer.subscription.deleted` for a sub the fake shows canceled with `payment_failed`: one row, `origin = 'event'`, `decision IS NULL`, `stripe_customer_id` set.
  - `TestWebhook_DuplicateAndOutOfOrderEvents_SingleRow`: the same `deleted` event twice, then an older `updated` event: still one row; no Stripe write (`f.writes()` holds no void or cancel).
  - `TestReconcile_ActiveSubscription_NoRow` (control): an active sub reconciles with no row.
  - `TestReconcile_EnqueueFailureRollsBackReconcile`: make the insert fail (drop the table in the test transaction or use a failing hook consistent with existing reconcile failure tests): the subscription row and dedupe row are not written and the webhook answers 500.
- [ ] **Step 2: Run them to see them fail.** `go test -race -p 1 ./internal/billing/ -run 'TestWebhook_SubscriptionDeleted|TestWebhook_Duplicate|TestReconcile_ActiveSubscription_NoRow|TestReconcile_EnqueueFailure' -v`. Expected: FAIL (no row).
- [ ] **Step 3: Implement** the field, the `sameAs` exclusion (comment why), and the enqueue call inside `writeSubscription` after `upsertRow` and before `finishWrite`, only when `in.fields.SettlementDue`.
- [ ] **Step 4: Run them, then the whole billing package.** `go test -race -p 1 ./internal/billing/`. Expected: PASS, including every existing reconcile test.
- [ ] **Step 5: Commit.** `git commit -m "feat: enqueue grace settlement from Reconcile"`

### Task 5: Settlement worker and inline run

**Files:**
- Create: `services/control-plane/internal/billing/grace_outbox.go`
- Modify: `services/control-plane/internal/billing/outbox.go` (`RunOutboxWorker` third pass; erasure deletes the Customer's settlement rows after `eraseCustomer` succeeds)
- Create: `services/control-plane/internal/billing/grace_outbox_integration_test.go`

**Interfaces:**
- Consumes: Task 3 functions; `outboxBackoff`, `outboxLease`, `outboxBatch`, `isResourceMissing`, `errorClass`, `withStage`.
- Produces:
  - `func (s *Service) ProcessGraceOutbox(ctx context.Context) (completed int, err error)`
  - `type graceOutcome struct { state string; anchor *stripe.Invoice }` with states `"waived"`, `"owed"`, `"pending"`, `"none"`
  - `func (s *Service) settleSubscriptionNow(ctx context.Context, subID, cusID string) graceOutcome` (inserts if missing, claims by subscription id, 10 s detached budget, `pending` on any failure or when not claimable)
  - `func (s *Service) listSubscriptionInvoices(ctx context.Context, subID string) ([]*stripe.Invoice, error)` (all statuses, all pages)
  - Stored classes: `classPostGracePaid = "post_grace_paid"`, `classVoidBlocked = "void_blocked"`, `classSubscriptionMissing = "subscription_missing"`
  - SQL consts: `claimGraceSQL`, `claimGraceBySubSQL`, `recordDecisionSQL` (spec §5.3), `completeGraceSQL`, `failGraceSQL`, `deleteUndecidedGraceSQL` (`WHERE id = $1 AND decision IS NULL AND enqueues = $2`); completion, failure and release updates all require `completed_at IS NULL`, `deleteCustomerGraceSQL`.
  - Outcome mapping for callers: recorded `exit` → `waived`; `undecided` with an anchor still `open`/`uncollectible` → `owed` (anchor set); `undecided` without one → `none`; anything not finished → `pending`.

- [ ] **Step 1: Write the failing integration tests:**
  - `TestGraceOutbox_EvidenceReplay`: seed the Task 3 evidence fixture in the fake plus an enqueued row; `ProcessGraceOutbox` → exactly one `POST /v1/invoices/in_mar/void` with Idempotency-Key `grace-void:in_mar`, none for `in_feb`; row `decision = void_post_grace`, `grace_invoice_id = in_feb`, `completed_at` set. A second pass makes no Stripe write.
  - `TestGraceOutbox_StripeErrorRetries`: `failOn("POST", "/v1/invoices/in_mar/void", 500, …)`: row kept, `attempts = 1`, `last_error_class` set, `decision` recorded; clear the failure, move `next_attempt_at` to now, second pass completes.
  - `TestGraceOutbox_CrashAfterExitCancelFollowsRecordedDecision`: row pre-recorded `exit` (evidence timestamps), fake sub already canceled with `canceled_at = failAt + 20d`: the pass voids Feb and makes no `DELETE /v1/subscriptions`. (Review Focus 3)
  - `TestGraceOutbox_ExitCancelsThenVoids`: past_due, `requestCancelAt(failAt + 3d)`: one `DELETE /v1/subscriptions/{id}` with key `grace-exit-cancel:<id>`, then a void of Feb; row `exit`.
  - `TestGraceOutbox_PaidTargetCompletesWithOperatorClass` and `TestGraceOutbox_PartialPaymentVoidBlocked`: row completed, `last_error_class` `post_grace_paid` / `void_blocked`, ERROR line logged (use the existing log-line helpers in `loglines_helpers_test.go`).
  - `TestGraceOutbox_DraftTargetFinalizedAndVoided`: March `draft`: finalized with `auto_advance=false`, then voided; the row completes.
  - `TestGraceOutbox_UnmappedCustomerCompletesNone` and `TestGraceOutbox_SubscriptionMissing`.
  - `TestGraceOutbox_UndecidedNonTerminalDeletesRow`: past_due with a request after day 7: the row is gone and nothing was written to Stripe.
  - `TestSettleNow_ConcurrentWithWorkerOneClaims`: lease the row as the worker would (claim SQL in the test), then `settleSubscriptionNow` returns `pending` and the fake records no write. (Review Focus 4)
  - `TestErasureOutbox_DeletesSettlementRows`: after a successful erasure pass the Customer's settlement rows are gone; a failed erasure keeps them.
- [ ] **Step 2: Run them to see them fail.** `go test -race -p 1 ./internal/billing/ -run 'TestGraceOutbox|TestSettleNow|TestErasureOutbox_DeletesSettlementRows' -v`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement `grace_outbox.go`**: claim (like `claimOutbox`, `WHERE completed_at IS NULL`), then per row: mapping check, retrieve the subscription, list invoices, decide only if `decision` is NULL and record it (`recordDecisionSQL`; zero rows affected means another run decided first, so re-read the row), execute per spec §5.4, complete, fail or defer. No transaction is open across any Stripe call.
- [ ] **Step 4: Wire `RunOutboxWorker`** (log `billing: grace settlement outbox pass failed` / `billing: settled grace invoices`, same shape as the two existing passes) and the erasure delete.
- [ ] **Step 5: Run the tests, then the whole package.** Expected: PASS. Mutation check: make the worker re-derive instead of reading the recorded decision; `TestGraceOutbox_CrashAfterExitCancelFollowsRecordedDecision` must go red; revert.
- [ ] **Step 6: Commit.** `git commit -m "feat: add grace settlement outbox worker"`

### Task 6: In-app cancel for `past_due`

**Files:**
- Modify: `services/control-plane/internal/billing/plan_change.go` (`CancelSubscription`)
- Modify: `services/control-plane/internal/billing/plan_change_integration_test.go`

**Interfaces:**
- Consumes: `settleSubscriptionNow`, `graceOutcome` (Task 5); `payableInvoiceURL` (Task 7; implement it here first if Task 6 runs before Task 7, in `grace.go`).
- Produces: response body of spec §6.1; `func graceResponse(o graceOutcome) (gin.H, bool)` (false means omit `grace`).

- [ ] **Step 1: Write the failing tests:**
  - `TestCancelSubscription_PastDueWithin7Days_Waives`: fake sub `past_due`, Feb open, the fake's clock at `failAt + 2d`: 200 with `canceling: true`, `grace.outcome == "waived"`; the fake shows the subscription update, then the cancel, then the Feb void.
  - `TestCancelSubscription_PastDueAfter7Days_Owed`: clock at `failAt + 9d`: `grace.outcome == "owed"`, `grace.invoice_url` equals the fake's hosted URL, `amount_due` and `currency` match; no void and no `DELETE`.
  - `TestCancelSubscription_PastDuePending`: void fails 500: `grace.outcome == "pending"`; the row stays for the worker.
  - `TestCancelSubscription_ActiveUnchanged` (control): `active` returns `{"canceling": true}` with no `grace` key.
  - `TestCancelSubscription_TrialingStillRefused` (control): 409 `plan_change_conflict`.
- [ ] **Step 2: Run them to see them fail.** `go test -race -p 1 ./internal/billing/ -run TestCancelSubscription_ -v`. Expected: the `past_due` cases FAIL with 409.
- [ ] **Step 3: Implement**: widen the status predicate to `active` or `past_due`; after `reconcilePlanChange`, only for `past_due`, call `settleSubscriptionNow(ctx, subID, customer)` and merge `graceResponse`.
- [ ] **Step 4: Run the tests and the package.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -m "feat: allow past-due cancel with the 7-day exit"`

### Task 7: Checkout refuses while an invoice is open

**Files:**
- Modify: `services/control-plane/internal/billing/checkout.go`
- Modify: `services/control-plane/internal/billing/grace.go` (`payableInvoiceURL` if not already added)
- Modify: `services/control-plane/internal/billing/checkout_integration_test.go`

**Interfaces:**
- Consumes: `settleSubscriptionNow` (Task 5); fake invoices (Task 2).
- Produces: `const checkoutErrInvoiceDue = "invoice_due"`; `const pendingGraceByCustomerSQL` (`SELECT stripe_subscription_id FROM billing_grace_settlements WHERE stripe_customer_id = $1 AND completed_at IS NULL`); `func (s *Service) oldestOpenInvoice(ctx context.Context, cus string) (*stripe.Invoice, error)`; `func payableInvoiceURL(raw string) (string, bool)`.

- [ ] **Step 1: Write the failing tests:**
  - `TestCheckout_OpenInvoice_Refuses409`: the Customer has no live subscription and two open invoices: 409, `error == "invoice_due"`, `invoice_url` is the **older** one's, `amount_due` and `currency` set; `requestsTo("POST", "/v1/checkout/sessions")` is empty and no session was expired.
  - `TestCheckout_NoOpenInvoice_Creates` (control): same fixture with both invoices `void`: 201.
  - `TestCheckout_InvoiceURLWrongHost_Omitted`: hosted URL `https://evil.example/i/x`: 409 with no `invoice_url` key.
  - `TestCheckout_UncollectibleDoesNotBlock`: only an `uncollectible` invoice: 201.
  - `TestCheckout_LiveSubscriptionStillManageExisting` (control): a live `past_due` subscription with an open invoice: 409 `manage_existing`, not `invoice_due`.
  - `TestCheckout_PendingSettlementRunsInline`: an undecided row for the evidence fixture: Checkout voids March inline, then answers 409 `invoice_due` naming Feb.
  - `TestCheckout_PendingSettlementStuck_503`: void fails 500: 503 `portal_unavailable`, no session created. (Review Focus 5)
  - `TestPayableInvoiceURL`: `https://invoice.stripe.com/i/x` ok; `http://invoice.stripe.com/...`, `https://invoice.stripe.com.evil/...`, `https://user@invoice.stripe.com/...`, empty, unparsable: refused.
- [ ] **Step 2: Run them to see them fail.** `go test -race -p 1 ./internal/billing/ -run 'TestCheckout_|TestPayableInvoiceURL' -v`. Expected: the new cases FAIL.
- [ ] **Step 3: Implement** in `CheckoutSession` after the `live` check: pending rows (pool read) → `settleSubscriptionNow` each → still pending → 503; then `oldestOpenInvoice` → 409 written with `c.AbortWithStatusJSON` carrying the four fields (URL only when `payableInvoiceURL` accepts it). Log the refusal with `logKeyCustomerID` and `logKeyInvoiceID` only.
- [ ] **Step 4: Run the tests and the package.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -m "feat: refuse checkout while an invoice is open"`

### Task 8: API docs and whole-branch verification

**Files:**
- Modify: `docs/api/openapi.yaml` (checkout-session 409 `invoice_due` with its body schema; the subscription-cancel route accepts `past_due` and returns the optional `grace` object)
- Modify: `services/control-plane/migrations/README.md` only if it lists billing tables

- [ ] **Step 1: Update `openapi.yaml`**, mirroring the existing `manage_existing` description style; describe `grace.outcome` values and when the URL is omitted.
- [ ] **Step 2: Verify the whole package and lint.** `cd services/control-plane && go test -race -p 1 ./internal/billing/ ./internal/database/ && golangci-lint run ./...`. Expected: PASS and no findings.
- [ ] **Step 3: Run the public-repo checks:** the `[internal]` placeholder check from `.claude/rules/internal-placeholders.md` prints nothing; `git diff origin/main...HEAD` contains no private repository or product name.
- [ ] **Step 4: Commit.** `git commit -m "docs: document invoice_due and past-due cancel"`

### Task 9: annual grace proration (spec D1)

Adds decision `prorate_annual` (migration CHECK widened in the same PR before merge, not a new migration), a credit-note call (Idempotency-Key `grace-prorate:<invoice id>`) that reduces the open annual invoice to the days from the service-period start to `ended_at`, and the operator step "Credit notes: Write". Tests: `TestDecideSettlement_AnnualProratesToDaysUsed` and an integration test against a fake `POST /v1/credit_notes`.

## Parallelism

Tasks 1, 2 and 3 are independent and can run in parallel. Task 4 needs 1 and 3. Task 5 needs 1, 2 and 3. Tasks 6 and 7 need 5 and can run in parallel with each other (both may add `payableInvoiceURL`; whoever lands second drops the duplicate). Task 8 is last.

## Self-review

- Spec coverage: §5.1 (Task 4), §5.2-§5.3 (Task 3), §5.4-§5.5 (Task 5), §5.6 and §9 (Task 1), §6 (Task 6; Portal and Dashboard covered by Tasks 4-5), §7 (Task 7), §8 (Tasks 5 and 7 tests), §11 copy (other repositories; listed in the spec), §12 docs (Tasks 1 and 8), D1 (Task 9).
- Names are consistent across tasks: `settlementDue`, `decideSettlement`, `voidWorkFor`, `settleSubscriptionNow`, `graceOutcome`, `payableInvoiceURL`, `checkoutErrInvoiceDue`.
