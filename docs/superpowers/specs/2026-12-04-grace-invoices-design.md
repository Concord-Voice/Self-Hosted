# Grace-period invoices: void after a payment-failed cancel, 7-day exit, pay before resubscribing

**Status:** Proposed (Phase 2 design)
**Date:** 2026-12-04
**Surface:** `services/control-plane/internal/billing/`, one migration, `docs/api/openapi.yaml`
**Plan:** `docs/superpowers/plans/2026-12-04-grace-invoices.md`

## 1. Problem

Stripe Smart Retries run for one month after a failed renewal and then cancel the
subscription. Two things go wrong at that point, and one is missing:

1. **Stripe would charge for a period the customer never gets.** In a test-clock
   run with live-matching settings, the first renewal charge failed at
   2027-02-01 01:00Z and Stripe cancelled the subscription at 2027-03-01 01:43Z
   (`cancellation_details.reason = payment_failed`). The March renewal invoice had
   been created at 00:00 and finalized at 01:00, 43 minutes before the cancel. After
   the cancel it was still `open`, `auto_advance = true`, with
   `next_payment_attempt = 2027-03-20`. Stripe's documentation says a cancel stops
   automatic collection of finalized invoices, but the clock shows a retry still
   scheduled, so the void has to be explicit.
2. **There is no way out for a customer who wants to stop early.** A `past_due`
   customer who cancels in-app today gets `409 plan_change_conflict`
   (`CancelSubscription` accepts only `active`). The Portal cancels at period end, so
   the failed renewal stays due however early they cancel.
3. **Nothing stops a customer with an unpaid invoice from subscribing again.**
   Checkout refuses only a live subscription (`manage_existing`). A cancelled
   subscription cannot be revived, so a returning customer gets a fresh
   subscription while the old invoice sits open.

## 2. Policy (decided by the project lead; designed here, not re-opened)

| # | Rule |
|---|---|
| P1 | When Stripe cancels a subscription with reason `payment_failed`, void its open invoices for periods after the grace period. The grace-period invoice (the failed renewal whose period the customer used) stays due. |
| P2 | A customer who cancels within 7 days of the first failed payment owes nothing: the grace-period invoice is voided. After 7 days it stays due. |
| P3 | Checkout refuses a new subscription while the customer has an `open` invoice and points them to its `hosted_invoice_url`. |
| P4 | The Terms and the in-app copy say the grace month is still owed and describe the 7-day exit (§11). |

### 2.1 Where the policy as written does not work, and the closest form

**P1's literal test misses the evidence case.** The brief says to void invoices
"whose billing period starts at or after the cancel time". The March invoice's
service period started at 00:00 and the cancel came at 01:43, so March starts
1 h 43 min *before* the cancel and the literal rule keeps it. This is structural, not
a quirk of one run: the retry window is measured from the first failed attempt, which
comes about an hour after the period starts (the finalization delay), so a one-month
window can end just after the next renewal has begun.

**Closest workable form (adopted):** void every open invoice of the subscription whose
service period starts at or after the **end of the grace invoice's service period**.
In the evidence, the grace invoice covers Feb 1 00:00 to Mar 1 00:00 and March starts at
Mar 1 00:00, so March is voided and February is kept.

The same test is safe whatever Stripe's "1 month" means. The evidence window was
28.03 days in February, which cannot tell a calendar month from four weeks. If it is
four weeks, a 31-day month's cancel lands before the next renewal and there is simply
nothing to void.

**P2 works, with one implied consequence.** "Owes nothing" only makes sense if access
ends when the debt is waived. Otherwise a customer could fail a renewal, cancel on day 1
and use the rest of the month free. The design therefore ends the subscription
**immediately** on a 7-day exit. The lead confirmed this on 2026-12-04 (D2).

**Annual plans are not covered by P1.** An annual renewal that fails has one invoice
for the whole year. Smart Retries cancel about a month into it, and no later invoice
exists. P1 alone would keep a full year due for one month of use. The lead decided on
2026-12-04 (D1): reduce the open annual invoice with a credit note to the prorated days
used.

## 3. Constraints

| Constraint | Source |
|---|---|
| No Stripe call inside a DB transaction; Stripe side effects go through a leased outbox, so a crash or a Stripe error retries idempotently | `outbox.go` header (R-b); backend rules "Database" |
| A verified webhook is only a trigger; the object is re-fetched from Stripe | `webhook.go` header |
| Webhooks arrive late, duplicated and out of order; dedupe by `evt_` id | `webhook.go`, `stripe_webhook_events` |
| `Reconcile` is the only writer of `source='stripe'` rows; its lock order is advisory key, users, stripe_customers, subscriptions | `reconcile.go` header |
| Every error checked and wrapped; rollback errors logged through `logRollback`; errors stored and logged as a class, never a message | backend rules "Error Handling"; `stripeerr.go` |
| Stripe ids logged only as values under constant keys; a `hosted_invoice_url` is never logged (it is a bearer link that shows the customer's name and address) | `reconcile.go` log keys; §8 |
| Migration: 6-digit number, up and down, `TIMESTAMPTZ`, guarded down in the 000182 shape (schema-aware, lock before test, `restrict_violation`), no `public.` | `.claude/rules/domains/migrations.md` "Stripe billing" |
| A table with no FK is listed in `truncateAllTablesOnce` | migrations rules "Shape rules writers keep" |
| Keep current client APIs: add fields, never rename or remove | backend rules "Client compatibility" |
| Constants, not configuration, for the 7-day window and the backoffs | repo pattern (`outboxBackoff`) |
| The runtime Stripe key is restricted; each new permission is an operator step | brief |

This is a public repository: no private repository, private issue number or private
product name appears in this design or in the code it produces.

## 4. Approaches considered

### A. Settlement outbox fed by Reconcile (chosen)

`Reconcile` already re-fetches the subscription for every `customer.subscription.*`
event and on drift. When the fetched subscription shows a cancellation, or a cancel
request while `past_due`, the same DB transaction inserts one `billing_grace_settlements`
row per subscription. A worker leases the row, reads the subscription and its invoices
from Stripe, records a decision, then cancels or voids.

- **For:** no new webhook event types; one decision point for in-app, Portal and
  Dashboard cancels; crash-safe through the recorded decision; reuses the erasure
  outbox pattern.
- **Against:** one more table; about 30 s of worker lag between the cancel and the void,
  removed where a user is waiting by running the row inline (§5.5, §7).

### B. Subscribe to `invoice.*` events and act per invoice

Handle `invoice.finalized`, `invoice.payment_failed` and `invoice.updated` and decide
each invoice's fate.

- **Against:** an invoice event does not say the subscription was cancelled, so every
  handler fetches the subscription anyway. Events for one subscription race each other
  (March's `invoice.finalized` arrives before the cancel). It also adds event types to
  the endpoint. Rejected: more triggers, no more information.

### C. Void synchronously inside the webhook request

Void in the webhook handler after `Reconcile`.

- **Against:** Stripe calls in the request path with no retry except Stripe's
  redelivery, which the dedupe row the reconcile just wrote has already consumed. A
  Stripe error after that commit would lose the void. Rejected by the outbox constraint.

### Why "first failed payment" is not taken from the `past_due` transition

Stripe has no timestamp for "became `past_due`". Concord would have to store the
webhook's arrival time, which is late or out of order by design. Rejected in favour of a
Stripe-side timestamp read at decision time (§5.2).

## 5. Design

### 5.1 Trigger: which event starts the void

`customer.subscription.deleted` is enough. It already routes to `Reconcile`
(`webhookTarget` matches the `customer.subscription.` prefix), which re-fetches the
subscription. No `invoice.*` event is needed: invoice state is listed fresh from Stripe
when the row is processed, so an invoice event would carry nothing the worker does not
read anyway. `customer.subscription.updated` covers a cancel *request* (Portal or in-app
`cancel_at_period_end`) for the 7-day exit. If a `deleted` event is lost, Stripe
redelivers for up to three days and the drift worker reconciles rows near their period
end; both reach the same enqueue.

**Enqueue condition** (pure, on the fetched `*stripe.Subscription`; new
`settlementDue(sub) bool`):

```
status == canceled
OR (status in {past_due, unpaid} AND (cancel_at_period_end OR cancel_at != 0))
```

`classify` sets a new non-persisted `rowFields.SettlementDue` from it (excluded from
`sameAs`). When it is true, the existing `writeSubscription` transaction also runs:

```sql
INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id)
VALUES ($1, $2) ON CONFLICT (stripe_subscription_id) DO UPDATE
SET enqueues = billing_grace_settlements.enqueues + 1
WHERE billing_grace_settlements.completed_at IS NULL
```

This is a DB-only write in a transaction that already makes no Stripe call, placed after
the upsert and so after every lock the reconcile takes. Duplicate or replayed events only
raise `enqueues` on an uncompleted row, so a worker that read the row before the event
cannot drop it as undecided (it deletes only while `enqueues` is unchanged). A completed row is never reopened: one settlement per
subscription, and a cancelled subscription cannot be revived. A late event reads current
Stripe state, so it cannot enqueue anything the current state does not justify.

### 5.2 Invoice vocabulary (used by every rule)

For a subscription `S` the worker lists **all** invoices of `S` (every status, every page;
`InvoiceListParams{Subscription: S}`).

- **Service period of an invoice:** the minimum `period.start` and the maximum
  `period.end` over its subscription-item lines. **Not** the invoice-level
  `period_start`/`period_end`, which Stripe documents as looking back one period on a
  subscription invoice. An invoice with no subscription-item line has no service period
  and is never a void target.
- **Open at time T:** status `open` or `uncollectible`, or status `paid` with
  `status_transitions.paid_at > T`. This keeps the anchor independent of when the worker
  runs: a customer who pays February between the cancel and the worker still has
  February as the anchor.
- **Anchor (the grace invoice) at T:** among invoices open at T with `attempt_count >= 1`
  and a service period, the one with the earliest service-period start (ties: earliest
  `status_transitions.finalized_at`, then id).
- **First failed payment F:** the anchor's `status_transitions.finalized_at`. Subscription
  invoices are attempted at finalization (evidence: finalized 01:00, first failure 01:00).
  If a first attempt were ever scheduled after finalization, F would be earlier than the
  real failure and the window would close earlier; the error favours Concord by at most
  that delay, and the spec accepts it. F is not stored ahead of time: it is read from
  Stripe when the decision is made, and recorded with the decision.

### 5.3 Decision (pure function, recorded once)

`decideSettlement(sub, invoices, origin) settlementPlan`, evaluated only while the row has
no recorded decision. It reads no clock: every time it compares is a Stripe timestamp.

1. **Exit (P2).** `origin = 'event'`; `cancellation_details.reason = cancellation_requested`;
   `canceled_at = Tr != 0`; an anchor A at Tr exists; A is **still** `open` or
   `uncollectible` (if the customer paid since, nothing is waived and they keep what they
   paid for); `F <= Tr`; `Tr - F <= 7 * 24 h` (inclusive). Decision `exit`. Stripe keeps
   `canceled_at` at the time of the cancel request even for an at-period-end cancel ("the
   time of the most recent update request"), so a late event or a late worker reads the
   same Tr.
2. **Void post-grace (P1).** `status = canceled` and `reason = payment_failed`. Anchor A at
   `ended_at`. Targets: every other invoice of `S` with status `open` or `uncollectible`
   whose service period starts at or after A's service-period end. Decision
   `void_post_grace` (A may be absent; then there are no targets).
3. **Nothing changes.** Any other `status = canceled`: decision `none`.
4. **Not yet terminal, no exit** (for example `past_due` with an at-period-end cancel
   requested after day 7): no decision. The row is deleted, and a later reconcile
   re-enqueues it if the subscription changes again (for instance when Smart Retries
   cancel it). A reconcile that enqueues while the worker holds the row adds one to
   `enqueues`; the delete matches the claimed `enqueues` only, so that row is kept and
   made due at once instead of being lost.

Before any Stripe side effect the worker records the decision in one autocommit statement:

```sql
UPDATE billing_grace_settlements
SET decision = $2, grace_invoice_id = $3, first_failed_at = $4,
    cancel_requested_at = $5, decided_at = NOW()
WHERE id = $1 AND decision IS NULL
```

Later passes follow the recorded decision and never re-derive it. This matters for the
exit: Concord's own immediate cancel rewrites `canceled_at`, so re-deriving after a crash
could turn a granted exit into a refusal.

### 5.4 Execution (idempotent, retried)

| Decision | Stripe calls, in order | Done when |
|---|---|---|
| `exit` | If `S` is not `canceled`: `V1Subscriptions.Cancel(S, invoice_now=false, prorate=false)`. Then void every invoice of `S` that is `open` or `uncollectible`, the anchor included. Then a best-effort `Reconcile(S)` so the row and tier move without waiting for the webhook. | no invoice of `S` is `open`, `uncollectible` or `draft` |
| `void_post_grace` | Void each target, recomputed against the recorded `grace_invoice_id`. | no target is `open`, `uncollectible` or `draft` |
| `prorate_annual` | As `void_post_grace`. Before the voids, a credit note (`V1CreditNotes.Create`, `reason=order_change`, Idempotency-Key `grace-prorate:<invoice id>`) lowers the open annual grace invoice to what the days used owe: owed = `total × used_days ÷ period_days` (a started day counts as used; rounded down), credit = `total − pre_payment_credit_notes_amount − owed`, so an applied customer balance counts toward what was owed and a re-run credits nothing twice. A credit above `amount_remaining` is capped there and the row completes with the operator class `prorate_overpaid` (refund the difference by hand). Decided when the subscription's price recurs yearly and the grace invoice is unpaid. | as `void_post_grace`, and the credit computed above is zero |
| `none` | none | immediately |

- Each void calls `V1Invoices.VoidInvoice` with Idempotency-Key `grace-void:<invoice id>`;
  the cancel uses `grace-exit-cancel:<subscription id>`.
- A target still in `draft` (renewal created, not yet finalized) is finalized with
  `V1Invoices.FinalizeInvoice(auto_advance=false)` and then voided as above: Stripe
  refuses to delete a subscription's draft, and sets `auto_advance=false` on a canceled
  subscription's drafts, so it never finalizes them by itself. A draft already gone,
  or paid at finalization because nothing was due, needs no void; one finalized
  meanwhile fails the finalize, and the retry voids it.
- An exit reconciles right after its cancel, before any void, so a failed void never
  delays the end of access. When Stripe refuses an exit's void (`void_blocked`), the
  cancel answer reports `owed` with that invoice, not `waived`.
- An exit is carried out only while it still holds. Before its cancel, the worker
  re-reads the subscription: if it is not canceled and either no cancel is still
  requested (`cancel_at_period_end` false and no `cancel_at`) or the grace invoice is
  paid, there is no cancel and no void: the row returns to undecided (`last_error_class`
  `exit_stale`) and is decided again in the same pass from current Stripe state. A kept
  plan is undecided and the row is dropped, so a later cancel or failed renewal enqueues
  a new settlement. The answer is what is owed now (`owed` with the oldest open invoice,
  else no `grace`), never `waived`. The return to undecided is fenced on the
  `decided_at` the run read, so a run whose lease ran out cannot clear an exit another
  run recorded since.
- The answer after any completed settlement reads Stripe again: `waived` only for an
  exit that completed with no class, otherwise `owed` while an open invoice remains.
- A completed row is never written again: completion, failure and lease-release updates
  all require `completed_at IS NULL`, so a run whose lease expired cannot overwrite the
  outcome of the run that finished. Failure and completion bookkeeping write on a context
  detached from the request (5 s budget), so a client that disconnects cannot leave a
  finished settlement unrecorded. A row failing for the 6th time logs an ERROR.
- Invoice lines are read in full: when a listed invoice's `lines.has_more` is set, the
  worker pages `V1Invoices.ListLines` before deriving the service period.
- **Not retried; operator alert** (ERROR log, row completed with the class):
  `post_grace_paid` (a target was already paid, or an exit's grace invoice, or any invoice
  paid at or after the exit was decided, was paid before a void retry: refund it by hand), `void_blocked` (Stripe
  refused the void because of a partial payment: issue a credit note by hand),
  `subscription_missing` (retrieve answered `resource_missing`, usually a key from another
  Stripe account). When a later step fails after such a class was found (for example a
  draft paid from credit, then a failed finalize), the ERROR is logged before the retry,
  because the retry may not see that outcome again.
- **Retried with `outboxBackoff`:** any other Stripe error, permission errors included,
  and any database error.
- A row whose Customer has no `stripe_customers` mapping (account erased or Customer
  deleted) completes as `none`: nothing remains to collect through Concord.
- Completion sets `completed_at = NOW()`. Completed rows are kept as the record of what
  was waived or voided.

### 5.5 Worker and inline runs

- `RunOutboxWorker` gains a third pass, `ProcessGraceOutbox`, after erasure and credit:
  the same 30 s tick, batch 10, 5 min lease, `FOR UPDATE SKIP LOCKED`, and 30 s to 1 h
  backoff.
- `settleSubscriptionNow(ctx, subID, cusID)` runs one subscription's row for a waiting
  user. It inserts the row if missing (the enqueue statement `Reconcile` uses), claims it by
  subscription id with the same lease (`… WHERE stripe_subscription_id = $1 AND
  completed_at IS NULL AND next_attempt_at <= NOW()`), and returns `pending` if the worker
  holds it. When the claim finds no row because it is already settled, it answers from
  that row: `waived` for a completed exit without `void_blocked`, else `owed` with the
  oldest invoice still open (or nothing). It runs on a context detached from the request
  and bounded to 10 s.
- The worker does **not** take the subscription advisory lock. The lease excludes other
  settlement runs, every Stripe action is checked against current state and idempotent,
  and the recorded decision removes the only time-dependent step. `Reconcile` is called
  with no settlement lock held, so no lock edge is added.
- Erasure: after `eraseCustomer` succeeds, the erasure worker deletes that Customer's
  settlement rows. They hold only Stripe ids, and nothing is collectable afterwards.

### 5.6 Data model: migration 000214

`000214_billing_grace_settlements.up.sql` is the next free number at origin/main
38e48c36; renumber if another PR takes it first.

```sql
CREATE TABLE billing_grace_settlements (
  id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  stripe_subscription_id TEXT NOT NULL UNIQUE,
  stripe_customer_id     TEXT NOT NULL,
  origin                 VARCHAR(16) NOT NULL DEFAULT 'event'
                           CHECK (origin IN ('event', 'backfill')),
  decision               VARCHAR(16) NULL
                           CHECK (decision IN ('exit', 'void_post_grace', 'prorate_annual', 'none')),
  grace_invoice_id       TEXT NULL,
  first_failed_at        TIMESTAMPTZ NULL,
  cancel_requested_at    TIMESTAMPTZ NULL,
  decided_at             TIMESTAMPTZ NULL,
  completed_at           TIMESTAMPTZ NULL,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  attempts               INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_error_class       VARCHAR(32) NULL,
  enqueues               INTEGER NOT NULL DEFAULT 1 CHECK (enqueues >= 1),
  CONSTRAINT billing_grace_settlements_decided_check
    CHECK ((decision IS NULL) = (decided_at IS NULL)),
  CONSTRAINT billing_grace_settlements_completed_check
    CHECK (completed_at IS NULL OR decision IS NOT NULL),
  CONSTRAINT billing_grace_settlements_exit_evidence_check
    CHECK (decision IS DISTINCT FROM 'exit' OR (
      origin = 'event' AND grace_invoice_id IS NOT NULL
      AND first_failed_at IS NOT NULL AND cancel_requested_at IS NOT NULL
      AND cancel_requested_at >= first_failed_at
      AND cancel_requested_at - first_failed_at <= INTERVAL '7 days'))
);
CREATE INDEX idx_billing_grace_settlements_due
  ON billing_grace_settlements (next_attempt_at) WHERE completed_at IS NULL;
CREATE INDEX idx_billing_grace_settlements_customer
  ON billing_grace_settlements (stripe_customer_id);

-- Backfill (§9): every Stripe subscription already cancelled before this deploy.
INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id, origin)
SELECT stripe_subscription_id, stripe_customer_id, 'backfill'
FROM subscriptions
WHERE source = 'stripe' AND status = 'canceled' AND stripe_subscription_id IS NOT NULL
ON CONFLICT (stripe_subscription_id) DO NOTHING;
```

- No `user_id` and no FK, like `billing_erasure_outbox`: Stripe ids only.
- The exit-evidence CHECK makes the database refuse an exit the rule would not grant (the
  falsifiability pattern of 000111's `_exact_evidence_check`), and it refuses an exit on a
  backfill row.
- Plain `CREATE INDEX` on a table created in the same file (migrations rules, 000181).
- **Down:** the 000182 shape, schema-aware. Lock the table `ACCESS EXCLUSIVE`, then refuse
  (`restrict_violation`) while any row has `decision IN ('exit', 'void_post_grace',
  'prorate_annual')`, or
  `decision IS NOT NULL AND completed_at IS NULL`; then drop. Undecided rows are dropped: a
  re-up re-runs the backfill and new events re-enqueue. After a refused down, confirm the
  table exists, then `force 214`, never the previous version.

## 6. The 7-day exit by channel

### 6.1 In-app cancel (`CancelSubscription`)

- Accept `past_due` as well as `active` (the predicate at `plan_change.go` ~line 873).
  `trialing` stays refused as today: no failed payment can exist yet (out of scope).
- `past_due` takes the same Stripe update as `active`: `cancel_at_period_end = true`,
  `proration_behavior = none`. Stripe stamps `canceled_at` (Tr) and reason
  `cancellation_requested`, and the existing `reconcilePlanChange` enqueues the row.
- The handler then calls `settleSubscriptionNow` and answers from its outcome:

```json
{ "canceling": true,
  "grace": { "outcome": "waived",
             "invoice_url": "https://invoice.stripe.com/...",
             "amount_remaining": 999, "currency": "usd" } }
```

  `outcome` is `waived`, `owed` or `pending`; `invoice_url`, `amount_remaining` and `currency`
  are present for `owed` only. `grace` is present only for a `past_due` cancel that leaves
  an invoice waived, owed or undecided (a `past_due` customer whose invoice was paid a moment
  before gets the plain `active` answer), and `canceling: true` stays, so current clients
  keep working. `waived`: the exit is recorded,
  the subscription ends now, and the open invoices are voided or about to be. `owed`: no
  exit; the plan runs to period end and the grace invoice is due. `pending`: no decision
  yet (a Stripe error, or the worker holds the row); the worker finishes it.

### 6.2 Customer Portal

The Portal's cancel is configured `at_period_end` (`bootstrap.go`). A `past_due` customer
who cancels there produces `customer.subscription.updated` with
`cancel_at_period_end = true`; `Reconcile` enqueues; the worker decides as in §5.3 and, on
an exit, cancels immediately and voids. The Portal's own confirmation says the plan ends at
period end, which is wrong for an exit, so the client sends the cancel button to the in-app
route whenever the subscription is `past_due` (§11.2). The Portal path stays correct for a
customer who reaches it directly.

### 6.3 Stripe Dashboard

An operator cancel carries the same fields and goes through the same rule: an immediate
cancel within 7 days grants the exit, a later one leaves the grace invoice due.

## 7. Checkout: pay before subscribing again (P3)

Under the per-Customer Checkout lock, after `customerHasLiveSubscription` (so
`manage_existing` keeps priority for a live `past_due` subscription):

1. If the Customer has a settlement row with `completed_at IS NULL`, run
   `settleSubscriptionNow` for it (bounded). If it is still unfinished, answer
   `503 billing_unavailable` (retryable, existing code). Otherwise a customer could be sent
   to pay a post-grace invoice that is about to be voided.
2. List the Customer's invoices with `status = open` (every page). If any exist, refuse
   with the **oldest** (earliest `status_transitions.finalized_at`):

```
409 {"error": "invoice_due",
     "invoice_url": "https://invoice.stripe.com/...",
     "amount_remaining": 999, "currency": "usd"}
```

- `invoice_url` is included only when it parses as `https` with host `invoice.stripe.com`;
  otherwise it is omitted and the client falls back to the Portal (invoice history is
  enabled there).
- Only `open` counts, as the policy says; `uncollectible` (an operator write-off) does not
  block.
- No session is created and no open session is expired on this path.

## 8. Security and privacy

- `hosted_invoice_url` is a bearer link. It goes only to the authenticated owner of the
  Customer (Checkout and the cancel route both resolve the caller's own mapping). It is
  never logged or stored, and its host is checked before it is returned. The client opens
  it in the system browser only when its host is `invoice.stripe.com`.
- The settlement table holds Stripe ids, timestamps and an error class: no user id, no
  amounts, no URLs. The erasure worker deletes an erased Customer's rows.
- The webhook route does not change, and no new event type is trusted. Decisions read only
  re-fetched Stripe objects.
- Settlement only ever voids or cancels; no path creates a charge.

## 9. Invoices that predate the deploy

Migration 000214 enqueues every locally stored Stripe subscription already `canceled`, with
`origin = 'backfill'`. The worker applies **P1 only** to those rows. A customer who
cancelled before this deploy kept access to the end of the period, so the exit's premise
(access ends now) never held, and the CHECK forbids `exit` on a backfill row. Rows that are
not `payment_failed` cancels complete as `none` after one Stripe read.

The backfill matters beyond P1: without it, P3 would block those customers on post-grace
invoices the policy says are not owed, and Stripe could still collect one on a scheduled
retry. Live subscriptions already `past_due` with a cancel request are picked up by their
next reconcile, not by the backfill; the backfill never cancels anything.

## 10. Stripe facts this design depends on (checked 2026-12-04)

Checked against the `stripe-go` v87.2.0 source (pins API version `2026-11-18.endive`) and
the Stripe docs.

| # | Question | Result | Source |
|---|---|---|---|
| R1 | `Invoice` and line fields | `StatusTransitions.{FinalizedAt,PaidAt,VoidedAt}`, `AttemptCount`, `HostedInvoiceURL`, `AmountDue`, `Currency`, `Parent.SubscriptionDetails`; a line is a subscription line when `Parent.Type == "subscription_item_details"`, and its service period is `Period` | `invoice.go`, `invoicelineitem.go` |
| R2 | `InvoiceListParams` filters | `Customer`, `Status`, `Subscription` all exist | `invoice.go` |
| R3 | Void method and errors | `V1Invoices.VoidInvoice(ctx, id, params)`. Void works only on `open`/`uncollectible` invoices. The docs name no error code for the other states, so on any void error the worker re-fetches the invoice and classifies by its `status`: `void` is done, `paid` is `post_grace_paid`, still `open` is `void_blocked` after the retry budget | `invoice_service.go`; docs invoices/void, invoicing/overview |
| R4 | Cancel params and fields | `SubscriptionCancelParams{CancellationDetails, InvoiceNow, Prorate}`. For an at-period-end cancel, `canceled_at` is "the time of the most recent update request", as §5.3 assumes. The docs do not say when `cancellation_details.reason` becomes `cancellation_requested` for an at-period-end request: the test-clock rehearsal (operator step 5) must confirm it before deploy | `subscription.go`; docs subscriptions/object |
| R5 | Invoice-level period | Confirmed unreliable: `period_start` is "the earliest timestamp at which invoice items can be associated"; use the line `period` | docs invoices/object |
| R6 | Voiding and balance credit | "Voiding an eligible open invoice restores its applied credit to the customer's balance." K5 needs no re-credit code | docs billing/customer/balance |
| R7 | Key permissions | `invoice_write` (void; implies read), `subscription_write` (cancel), `credit_note_write` (annual proration) | docs keys/permissions-reference |

## 11. Copy

### 11.1 Terms (other repositories; exact sentences to add)

1. "If a renewal payment fails, your subscription stays active for a grace period of up to
   one month while we retry the payment. The charge for that period is still owed, even if
   your subscription is later cancelled because the payment could not be collected."
2. "If you cancel within 7 days of the first failed payment, you owe nothing for that
   period: we void the unpaid invoice and your subscription ends immediately."
3. "If your subscription is cancelled because payment could not be collected, we void any
   invoice for a period after the grace period, so you are never charged for time you did
   not have."
4. "You cannot start a new subscription while an invoice is unpaid. Pay it first, from the
   link shown in the app or in the billing portal."

### 11.2 Client (Desktop repository; strings and behaviour)

| Where | Change |
|---|---|
| Past-due notice | Add: "If you cancel within 7 days of the failed payment, you won't owe anything for this period." |
| Cancel button while `past_due` | Call the in-app cancel route instead of the Portal cancel flow |
| Cancel confirm while `past_due` | "If it has been 7 days or less since your payment failed, cancelling ends your plan now and you owe nothing. After that, your plan runs to the end of the current period and the unpaid renewal is still due." |
| Cancel result `waived` | "Your plan has ended. You won't be charged for the unpaid renewal." |
| Cancel result `owed` | "Your plan ends on {period end}. The unpaid renewal of {amount} is still due." Button "Pay now" opens `invoice_url` |
| Cancel result `pending` | "We're finishing your cancellation. Check back in a minute." |
| Checkout `409 invoice_due` | "You have an unpaid invoice of {amount}. Pay it before starting a new subscription." Button "Pay invoice" opens `invoice_url`; without it, "Open billing" opens the Portal |
| URL handling | Open `invoice_url` only when its host is `invoice.stripe.com` |

## 12. Acceptance criteria

| Criterion | Target |
|---|---|
| New blocker/critical issues (SonarCloud) | 0 |
| New high-confidence security hotspots | 0 |
| New-code coverage | at least 80 % |
| Evidence replay (fake-Stripe fixture of the test-clock run) | March voided; February open and due |
| 7-day boundary | exactly 7 days exits; 7 days + 1 s does not |
| Duplicate and out-of-order events | one row; each invoice voided at most once |
| Crash after the decision | the recorded decision is followed |
| Checkout | `409 invoice_due` naming the oldest open invoice; no session created |
| Backfill | rows only for cancelled Stripe subscriptions; never an exit |
| Docs to update | shipped in the same PR (below) |

**Docs to update (same PR):**
- `docs/api/openapi.yaml`: checkout-session `409 invoice_due` and its body; the subscription
  cancel route accepts `past_due` and returns `grace`.
- `.claude/rules/domains/migrations.md` "Stripe billing": a 000214 row with its down guard and
  `force 214` recovery; `billing_grace_settlements` in "Key Tables Reference" and in the no-FK
  `truncateAllTablesOnce` note.
- `CLAUDE.md` Key Counts, through the counts script (migration count).
- `services/control-plane/migrations/README.md`, if it lists the billing tables.
- `.claude/rules/domains/backend.md`: no change (no invariant outside billing).

## 13. Risk register

| # | Risk | Likelihood | Mitigation |
|---|---|---|---|
| K1 | The invoice permission is not granted before deploy, so voids fail | Medium | Operator step 1 before deploy; failures retry hourly with an ERROR class; Checkout answers 503 for affected customers instead of sending them to pay a voidable invoice |
| K2 | Stripe collects a post-grace invoice before the void (worker down for days) | Low | Webhook redelivery plus drift; `post_grace_paid` ERROR for a manual refund |
| K3 | Field semantics differ in v87 (R1-R5) | Medium | Verify before Tasks 2-3; the pure decision function isolates every field read |
| K4 | A customer pays the grace invoice between the request and the decision and is then cut off | Low | The exit requires the anchor to be still unpaid at decision time |
| K5 | Voiding an invoice that consumed promo-code balance loses the credit | Low | Closed by R6: Stripe restores the credit on void |
| K6 | Smart Retries cancel before the worker converts a Portal at-period-end exit request; the reason becomes `payment_failed` and the exit evidence is lost | Very low | Accepted residual (needs the worker down for the rest of the month); P1 still applies |
| K7 | Smart Retries configured to mark invoices uncollectible | Low | Operator step 4; P3 keys on `open` |
| K8 | The migration number collides with a concurrent PR | Medium | Renumber at rebase; golang-migrate never applies a version below the recorded one |

## 14. Decisions by the lead (2026-12-04)

1. **D1, annual plans:** prorate. A credit note reduces the open annual grace invoice to the
   days from its service-period start to `ended_at`. Needs Credit notes: Write on the key.
2. **D2, the exit ends access at once:** confirmed. The subscription is cancelled immediately
   when the exit applies.
3. **D3, void rule:** the closest form in §2.1 is approved: void open invoices whose service
   period starts at or after the end of the grace invoice's period.
