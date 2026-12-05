package billing

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stripe/stripe-go/v87"
)

// Fixture times are the evidence timeline (spec §2).
var (
	graceFeb      = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC).Unix()
	graceFailAt   = time.Date(2027, 2, 1, 1, 0, 0, 0, time.UTC).Unix()
	graceMar      = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC).Unix()
	graceMarFinal = time.Date(2027, 3, 1, 1, 0, 0, 0, time.UTC).Unix()
	graceCancelAt = time.Date(2027, 3, 1, 1, 43, 0, 0, time.UTC).Unix()
	graceApr      = time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC).Unix()
)

const graceDay = int64(24 * 60 * 60)

func graceInvoice(id string, status stripe.InvoiceStatus, attempts, finalizedAt, start, end int64) *stripe.Invoice {
	return &stripe.Invoice{
		ID: id, Status: status, AttemptCount: attempts,
		StatusTransitions: &stripe.InvoiceStatusTransitions{FinalizedAt: finalizedAt},
		Lines: &stripe.InvoiceLineItemList{Data: []*stripe.InvoiceLineItem{{
			Period: &stripe.Period{Start: start, End: end},
			Parent: &stripe.InvoiceLineItemParent{Type: stripe.InvoiceLineItemParentTypeSubscriptionItemDetails},
		}}},
	}
}

func graceSub(status stripe.SubscriptionStatus, reason stripe.SubscriptionCancellationDetailsReason, canceledAt int64) *stripe.Subscription {
	return &stripe.Subscription{
		ID: "sub_g", Status: status, CanceledAt: canceledAt, EndedAt: canceledAt,
		CancellationDetails: &stripe.SubscriptionCancellationDetails{Reason: reason},
	}
}

// evidenceInvoices: February failed five times; March was finalized before
// Smart Retries cancelled the subscription.
func evidenceInvoices() []*stripe.Invoice {
	return []*stripe.Invoice{
		graceInvoice("in_mar", stripe.InvoiceStatusOpen, 2, graceMarFinal, graceMar, graceApr),
		graceInvoice("in_feb", stripe.InvoiceStatusOpen, 5, graceFailAt, graceFeb, graceMar),
	}
}

func TestDecideSettlement_EvidenceVoidsMarchKeepsFebruary(t *testing.T) {
	invs := evidenceInvoices()
	sub := graceSub(stripe.SubscriptionStatusCanceled, stripe.SubscriptionCancellationDetailsReasonPaymentFailed, graceCancelAt)
	plan := decideSettlement(sub, invs, graceOriginEvent)
	require.False(t, plan.undecided)
	assert.Equal(t, decisionVoidPostGrace, plan.decision)
	assert.Equal(t, "in_feb", plan.graceInvoiceID)
	assert.Equal(t, []string{"in_mar"}, voidWorkFor(plan.decision, invs, plan.graceInvoiceID, 0).targets)
}

func TestDecideSettlement_GracePaidAfterCancelStillAnchors(t *testing.T) {
	invs := evidenceInvoices()
	invs[1].Status = stripe.InvoiceStatusPaid
	invs[1].StatusTransitions.PaidAt = graceCancelAt + 600
	sub := graceSub(stripe.SubscriptionStatusCanceled, stripe.SubscriptionCancellationDetailsReasonPaymentFailed, graceCancelAt)
	plan := decideSettlement(sub, invs, graceOriginEvent)
	assert.Equal(t, decisionVoidPostGrace, plan.decision)
	assert.Equal(t, "in_feb", plan.graceInvoiceID)
	assert.Equal(t, []string{"in_mar"}, voidWorkFor(plan.decision, invs, plan.graceInvoiceID, 0).targets)
}

func exitSub(canceledAt int64) *stripe.Subscription {
	sub := graceSub(stripe.SubscriptionStatusPastDue, stripe.SubscriptionCancellationDetailsReasonCancellationRequested, canceledAt)
	sub.EndedAt = 0
	sub.CancelAtPeriodEnd = true
	return sub
}

func exitInvoices() []*stripe.Invoice {
	return []*stripe.Invoice{graceInvoice("in_feb", stripe.InvoiceStatusOpen, 2, graceFailAt, graceFeb, graceMar)}
}

func TestDecideSettlement_ExitBoundary(t *testing.T) {
	plan := decideSettlement(exitSub(graceFailAt+7*graceDay), exitInvoices(), graceOriginEvent)
	require.False(t, plan.undecided)
	assert.Equal(t, decisionExit, plan.decision)
	assert.Equal(t, "in_feb", plan.graceInvoiceID)
	assert.Equal(t, time.Unix(graceFailAt, 0).UTC(), plan.firstFailedAt)
	assert.Equal(t, time.Unix(graceFailAt+7*graceDay, 0).UTC(), plan.cancelRequestedAt)

	late := decideSettlement(exitSub(graceFailAt+7*graceDay+1), exitInvoices(), graceOriginEvent)
	assert.True(t, late.undecided, "one second past the window is not an exit")

	early := decideSettlement(exitSub(graceFailAt-1), exitInvoices(), graceOriginEvent)
	assert.True(t, early.undecided, "a request before the first failure is not an exit")
}

func TestDecideSettlement_ExitRefusedWhenGraceAlreadyPaid(t *testing.T) {
	cancelAt := graceFailAt + graceDay
	invs := exitInvoices()
	invs[0].Status = stripe.InvoiceStatusPaid
	invs[0].StatusTransitions.PaidAt = cancelAt + 60
	plan := decideSettlement(exitSub(cancelAt), invs, graceOriginEvent)
	assert.True(t, plan.undecided)
}

func TestDecideSettlement_BackfillNeverExits(t *testing.T) {
	sub := exitSub(graceFailAt + graceDay)
	sub.Status = stripe.SubscriptionStatusCanceled
	plan := decideSettlement(sub, exitInvoices(), graceOriginBackfill)
	require.False(t, plan.undecided)
	assert.Equal(t, decisionNone, plan.decision)

	event := decideSettlement(sub, exitInvoices(), graceOriginEvent)
	assert.Equal(t, decisionExit, event.decision, "control: the same row from an event exits")
}

func TestDecideSettlement_NormalCancelIsNone(t *testing.T) {
	sub := graceSub(stripe.SubscriptionStatusCanceled, stripe.SubscriptionCancellationDetailsReasonCancellationRequested, graceCancelAt)
	plan := decideSettlement(sub, nil, graceOriginEvent)
	require.False(t, plan.undecided)
	assert.Equal(t, decisionNone, plan.decision)
}

func TestVoidWorkFor_DraftAndPaidTargets(t *testing.T) {
	invs := evidenceInvoices()
	invs[0].Status = stripe.InvoiceStatusDraft
	w := voidWorkFor(decisionVoidPostGrace, invs, "in_feb", 0)
	assert.Empty(t, w.targets)
	assert.Equal(t, []string{"in_mar"}, w.drafts)

	invs[0].Status = stripe.InvoiceStatusPaid
	w = voidWorkFor(decisionVoidPostGrace, invs, "in_feb", 0)
	assert.Empty(t, w.targets)
	assert.Equal(t, []string{"in_mar"}, w.paid)

	exit := voidWorkFor(decisionExit, evidenceInvoices(), "in_feb", 0)
	assert.ElementsMatch(t, []string{"in_mar", "in_feb"}, exit.targets, "an exit voids every open invoice")

	assert.Empty(t, voidWorkFor(decisionNone, evidenceInvoices(), "", 0).targets)
}

func TestInvoiceServicePeriod_IgnoresInvoiceLevelPeriod(t *testing.T) {
	inv := graceInvoice("in_feb", stripe.InvoiceStatusOpen, 1, graceFailAt, graceFeb, graceMar)
	inv.PeriodStart, inv.PeriodEnd = graceFeb-28*graceDay, graceFeb
	p, ok := invoiceServicePeriod(inv)
	require.True(t, ok)
	assert.Equal(t, servicePeriod{start: graceFeb, end: graceMar}, p)

	inv.Lines.Data[0].Parent.Type = stripe.InvoiceLineItemParentTypeInvoiceItemDetails
	_, ok = invoiceServicePeriod(inv)
	assert.False(t, ok, "no subscription-item line, no service period")
}

func TestSettlementDue(t *testing.T) {
	for _, tc := range []struct {
		name string
		sub  stripe.Subscription
		want bool
	}{
		{"canceled", stripe.Subscription{Status: stripe.SubscriptionStatusCanceled}, true},
		{"past_due with cancel at period end", stripe.Subscription{Status: stripe.SubscriptionStatusPastDue, CancelAtPeriodEnd: true}, true},
		{"past_due alone", stripe.Subscription{Status: stripe.SubscriptionStatusPastDue}, false},
		{"active with cancel at period end", stripe.Subscription{Status: stripe.SubscriptionStatusActive, CancelAtPeriodEnd: true}, false},
		{"unpaid with cancel_at", stripe.Subscription{Status: stripe.SubscriptionStatusUnpaid, CancelAt: graceApr}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, settlementDue(&tc.sub))
		})
	}
}

func withInterval(sub *stripe.Subscription, interval stripe.PriceRecurringInterval) *stripe.Subscription {
	sub.Items = &stripe.SubscriptionItemList{Data: []*stripe.SubscriptionItem{{
		Price: &stripe.Price{Recurring: &stripe.PriceRecurring{Interval: interval}},
	}}}
	return sub
}

// annualEnd is a year-long service period from graceFeb.
var annualEnd = graceFeb + 365*graceDay

func TestDecideSettlement_AnnualProratesToDaysUsed(t *testing.T) {
	endedAt := graceFeb + 30*graceDay
	invs := []*stripe.Invoice{graceInvoice("in_year", stripe.InvoiceStatusOpen, 4, graceFailAt, graceFeb, annualEnd)}
	invs[0].Total = 9999
	sub := withInterval(graceSub(stripe.SubscriptionStatusCanceled, stripe.SubscriptionCancellationDetailsReasonPaymentFailed, endedAt), stripe.PriceRecurringIntervalYear)

	plan := decideSettlement(sub, invs, graceOriginEvent)
	assert.Equal(t, decisionProrateAnnual, plan.decision)
	assert.Equal(t, "in_year", plan.graceInvoiceID)
	assert.Equal(t, int64(821), proratedOwed(invs[0], endedAt), "9999 x 30/365, rounded down")

	monthly := withInterval(graceSub(stripe.SubscriptionStatusCanceled, stripe.SubscriptionCancellationDetailsReasonPaymentFailed, endedAt), stripe.PriceRecurringIntervalMonth)
	assert.Equal(t, decisionVoidPostGrace, decideSettlement(monthly, invs, graceOriginEvent).decision, "control: monthly does not prorate")

	invs[0].Status = stripe.InvoiceStatusPaid
	invs[0].StatusTransitions.PaidAt = endedAt + 60
	assert.Equal(t, decisionVoidPostGrace, decideSettlement(sub, invs, graceOriginEvent).decision, "a paid year is not credited")
}

func TestProratedOwed_PartialDayCountsAsUsed(t *testing.T) {
	inv := graceInvoice("in_year", stripe.InvoiceStatusOpen, 1, graceFailAt, graceFeb, annualEnd)
	inv.Total = 36500
	assert.Equal(t, int64(100), proratedOwed(inv, graceFeb+1), "one second into the year is one day")
	assert.Equal(t, int64(36500), proratedOwed(inv, annualEnd+graceDay), "past the end owes the whole year")
	assert.Equal(t, int64(0), proratedOwed(inv, graceFeb), "ended at the start owes nothing")
}

func TestVoidWorkFor_ExitPaidSinceDecisionNeedsOperator(t *testing.T) {
	const decidedAt = int64(1_000_000)
	invs := evidenceInvoices()
	history := &stripe.Invoice{ID: "in_old", Status: stripe.InvoiceStatusPaid,
		StatusTransitions: &stripe.InvoiceStatusTransitions{PaidAt: decidedAt - 60}}
	since := &stripe.Invoice{ID: "in_new", Status: stripe.InvoiceStatusPaid,
		StatusTransitions: &stripe.InvoiceStatusTransitions{PaidAt: decidedAt + 60}}
	invs = append(invs, history, since)

	w := voidWorkFor(decisionExit, invs, "in_feb", decidedAt)
	assert.Equal(t, []string{"in_new"}, w.paid, "only a payment after the decision goes to an operator")
	assert.Empty(t, voidWorkFor(decisionExit, invs, "in_feb", 0).paid, "with no decision time, no other invoice counts")
}
