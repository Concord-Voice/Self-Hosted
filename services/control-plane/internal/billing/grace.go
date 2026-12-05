package billing

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stripe/stripe-go/v87"
)

// Grace settlement decision core (spec docs/superpowers/specs/
// 2026-12-04-grace-invoices-design.md §5.1-§5.3). Pure: it reads no clock,
// every time it compares is a Stripe timestamp.

// graceExitWindow is the 7-day exit: a cancel requested within this long of
// the first failed payment waives what is still owed.
const graceExitWindow = 7 * 24 * time.Hour

type settlementDecision string

const (
	decisionExit          settlementDecision = "exit"
	decisionVoidPostGrace settlementDecision = "void_post_grace"
	// decisionProrateAnnual is void_post_grace plus a credit note that lowers
	// an annual grace invoice to the days used (spec §14 D1).
	decisionProrateAnnual settlementDecision = "prorate_annual"
	decisionNone          settlementDecision = "none"
)

// Row origins: billing_grace_settlements.origin.
const (
	graceOriginEvent    = "event"
	graceOriginBackfill = "backfill"
)

// settlementDue is the enqueue condition (spec §5.1).
func settlementDue(sub *stripe.Subscription) bool {
	switch sub.Status {
	case stripe.SubscriptionStatusCanceled:
		return true
	case stripe.SubscriptionStatusPastDue, stripe.SubscriptionStatusUnpaid:
		return sub.CancelAtPeriodEnd || sub.CancelAt != 0
	}
	return false
}

type servicePeriod struct{ start, end int64 }

// invoiceServicePeriod spans the invoice's subscription-item lines. The
// invoice-level period_start/period_end look back one period on subscription
// invoices, so they are never read.
func invoiceServicePeriod(inv *stripe.Invoice) (servicePeriod, bool) {
	var p servicePeriod
	found := false
	if inv.Lines == nil {
		return p, false
	}
	for _, line := range inv.Lines.Data {
		if line == nil || line.Period == nil || line.Parent == nil ||
			line.Parent.Type != stripe.InvoiceLineItemParentTypeSubscriptionItemDetails {
			continue
		}
		if !found || line.Period.Start < p.start {
			p.start = line.Period.Start
		}
		if !found || line.Period.End > p.end {
			p.end = line.Period.End
		}
		found = true
	}
	return p, found
}

func invoiceFinalizedAt(inv *stripe.Invoice) int64 {
	if inv.StatusTransitions == nil {
		return 0
	}
	return inv.StatusTransitions.FinalizedAt
}

func invoiceUnpaid(inv *stripe.Invoice) bool {
	return inv.Status == stripe.InvoiceStatusOpen || inv.Status == stripe.InvoiceStatusUncollectible
}

// openAt: unpaid now, or paid only after at. Keeps the anchor independent of
// when the worker runs.
func openAt(inv *stripe.Invoice, at int64) bool {
	if invoiceUnpaid(inv) {
		return true
	}
	return inv.Status == stripe.InvoiceStatusPaid && inv.StatusTransitions != nil &&
		inv.StatusTransitions.PaidAt > at
}

// anchorAt is the grace invoice at time at: the attempted, open-at-at invoice
// with the earliest service period (ties: finalized_at, then id).
func anchorAt(invoices []*stripe.Invoice, at int64) *stripe.Invoice {
	var best *stripe.Invoice
	var bestPeriod servicePeriod
	for _, inv := range invoices {
		if inv == nil || inv.AttemptCount < 1 || !openAt(inv, at) {
			continue
		}
		p, ok := invoiceServicePeriod(inv)
		if !ok {
			continue
		}
		if best == nil || p.start < bestPeriod.start ||
			(p.start == bestPeriod.start && invoiceFinalizedAt(inv) < invoiceFinalizedAt(best)) ||
			(p.start == bestPeriod.start && invoiceFinalizedAt(inv) == invoiceFinalizedAt(best) && inv.ID < best.ID) {
			best, bestPeriod = inv, p
		}
	}
	return best
}

type settlementPlan struct {
	decision       settlementDecision
	undecided      bool // spec §5.3 case 4: delete the row
	graceInvoiceID string
	firstFailedAt  time.Time
	// cancelRequestedAt is set for an exit only.
	cancelRequestedAt time.Time
}

// cancelStillRequested: the subscription ended, or is set to end. A customer
// who reversed the cancel in the Portal keeps it.
func cancelStillRequested(sub *stripe.Subscription) bool {
	return sub.Status == stripe.SubscriptionStatusCanceled || sub.CancelAtPeriodEnd || sub.CancelAt != 0
}

func cancellationReason(sub *stripe.Subscription) stripe.SubscriptionCancellationDetailsReason {
	if sub.CancellationDetails == nil {
		return ""
	}
	return sub.CancellationDetails.Reason
}

// decideSettlement applies spec §5.3, in order.
func decideSettlement(sub *stripe.Subscription, invoices []*stripe.Invoice, origin string) settlementPlan {
	reason := cancellationReason(sub)
	if origin == graceOriginEvent && reason == stripe.SubscriptionCancellationDetailsReasonCancellationRequested &&
		sub.CanceledAt != 0 && cancelStillRequested(sub) {
		tr := sub.CanceledAt
		if a := anchorAt(invoices, tr); a != nil && invoiceUnpaid(a) {
			f := invoiceFinalizedAt(a)
			if f != 0 && f <= tr && time.Duration(tr-f)*time.Second <= graceExitWindow {
				return settlementPlan{
					decision: decisionExit, graceInvoiceID: a.ID,
					firstFailedAt: time.Unix(f, 0).UTC(), cancelRequestedAt: time.Unix(tr, 0).UTC(),
				}
			}
		}
	}
	if sub.Status != stripe.SubscriptionStatusCanceled {
		return settlementPlan{undecided: true}
	}
	if reason != stripe.SubscriptionCancellationDetailsReasonPaymentFailed {
		return settlementPlan{decision: decisionNone}
	}
	plan := settlementPlan{decision: decisionVoidPostGrace}
	if a := anchorAt(invoices, sub.EndedAt); a != nil {
		plan.graceInvoiceID = a.ID
		plan.firstFailedAt = time.Unix(invoiceFinalizedAt(a), 0).UTC()
		if subscriptionInterval(sub) == stripe.PriceRecurringIntervalYear && invoiceUnpaid(a) &&
			proratedOwed(a, sub.EndedAt) < a.Total {
			plan.decision = decisionProrateAnnual
		}
	}
	return plan
}

func subscriptionInterval(sub *stripe.Subscription) stripe.PriceRecurringInterval {
	if sub.Items == nil || len(sub.Items.Data) == 0 || sub.Items.Data[0] == nil ||
		sub.Items.Data[0].Price == nil || sub.Items.Data[0].Price.Recurring == nil {
		return ""
	}
	return sub.Items.Data[0].Price.Recurring.Interval
}

// proratedOwed is what the grace invoice still owes for the days from its
// service-period start to endedAt. A started day counts as used; the amount
// rounds down. ponytail: whole days, not seconds, to match the D1 wording.
func proratedOwed(inv *stripe.Invoice, endedAt int64) int64 {
	p, ok := invoiceServicePeriod(inv)
	if !ok || p.end <= p.start {
		return inv.Total
	}
	const day = int64(24 * 60 * 60)
	total := (p.end - p.start + day - 1) / day
	used := (min(max(endedAt, p.start), p.end) - p.start + day - 1) / day
	return inv.Total * used / total
}

type voidWork struct {
	targets []string // invoices to void
	drafts  []string // draft targets to finalize, then void: Stripe never finalizes them after a cancel
	paid    []string // post-grace invoices already paid: operator class
}

// voidWorkFor lists what a recorded decision voids. An exit voids every
// unpaid invoice; one paid since the decision (decidedAt, Unix seconds; after
// the cancel, before a failed void's retry), or its own grace invoice once
// paid, goes to an operator for a refund. Invoices paid before the decision
// are history and are left alone. void_post_grace voids those whose service
// period starts at or after the end of the recorded grace invoice's period.
func voidWorkFor(decision settlementDecision, invoices []*stripe.Invoice, graceInvoiceID string, decidedAt int64) voidWork {
	switch decision {
	case decisionExit:
		var w voidWork
		for _, inv := range invoices {
			paidSince := decidedAt > 0 && inv.StatusTransitions != nil && inv.StatusTransitions.PaidAt >= decidedAt
			w.add(inv, inv.ID == graceInvoiceID || paidSince)
		}
		return w
	case decisionVoidPostGrace, decisionProrateAnnual:
		return postGraceVoidWork(invoices, graceInvoiceID)
	}
	return voidWork{}
}

func postGraceVoidWork(invoices []*stripe.Invoice, graceInvoiceID string) voidWork {
	var w voidWork
	graceEnd, found := graceInvoiceEnd(invoices, graceInvoiceID)
	if !found {
		return w
	}
	for _, inv := range invoices {
		if p, ok := invoiceServicePeriod(inv); ok && inv.ID != graceInvoiceID && p.start >= graceEnd {
			w.add(inv, true)
		}
	}
	return w
}

func graceInvoiceEnd(invoices []*stripe.Invoice, graceInvoiceID string) (int64, bool) {
	for _, inv := range invoices {
		if inv.ID == graceInvoiceID {
			p, ok := invoiceServicePeriod(inv)
			return p.end, ok
		}
	}
	return 0, false
}

// add files inv as a void target, a draft to finalize, or (when paidCounts)
// a paid post-grace invoice for an operator.
func (w *voidWork) add(inv *stripe.Invoice, paidCounts bool) {
	switch {
	case invoiceUnpaid(inv):
		w.targets = append(w.targets, inv.ID)
	case inv.Status == stripe.InvoiceStatusDraft:
		w.drafts = append(w.drafts, inv.ID)
	case paidCounts && inv.Status == stripe.InvoiceStatusPaid:
		w.paid = append(w.paid, inv.ID)
	}
}

// enqueueSettlementSQL queues one settlement per subscription (spec §5.1). A
// repeat on an undecided row counts one more enqueue, so a worker that read
// the subscription before this reconcile keeps the row (deleteUndecidedGraceSQL).
// A decided or completed row is never changed or reopened.
const enqueueSettlementSQL = `INSERT INTO billing_grace_settlements (stripe_subscription_id, stripe_customer_id)
VALUES ($1, $2) ON CONFLICT (stripe_subscription_id) DO UPDATE
SET enqueues = billing_grace_settlements.enqueues + 1
WHERE billing_grace_settlements.completed_at IS NULL`

// enqueueSettlement runs inside Reconcile's transaction, after the upsert, so
// a failure rolls the whole reconcile back and Stripe redelivers.
func enqueueSettlement(ctx context.Context, tx *sql.Tx, subID, cusID string) error {
	if _, err := tx.ExecContext(ctx, enqueueSettlementSQL, subID, cusID); err != nil {
		return withStage(stageEnqueueSettlement, fmt.Errorf("billing: reconcile: enqueue settlement: %w", err))
	}
	return nil
}

// graceResponse is the cancel answer's grace object; false omits it (nothing
// was owed by the time the settlement ran).
func graceResponse(o graceOutcome) (gin.H, bool) {
	switch o.state {
	case graceWaived, gracePending:
		return gin.H{"outcome": o.state}, true
	case graceOwed:
		h := gin.H{"outcome": graceOwed}
		if o.anchor != nil {
			if u, ok := payableInvoiceURL(o.anchor.HostedInvoiceURL); ok {
				h["invoice_url"] = u
			}
			h["amount_remaining"] = o.anchor.AmountRemaining
			h["currency"] = string(o.anchor.Currency)
		}
		return h, true
	}
	return nil, false
}

// payableInvoiceURL passes a hosted invoice URL to a client only when it is
// https on invoice.stripe.com with no userinfo: the client opens it.
func payableInvoiceURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "invoice.stripe.com" || u.User != nil {
		return "", false
	}
	return u.String(), true
}
