package billing

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stripe/stripe-go/v87"
)

// fakeInvoice is the wire shape of a Stripe Invoice as the grace settlement
// reads it. Lines carry the service period; the invoice-level period fields
// are rendered too, because Stripe sends them and they are not to be trusted.
type fakeInvoice struct {
	ID               string
	Status           string
	Customer         string
	Subscription     string
	AttemptCount     int64
	FinalizedAt      int64
	PaidAt           int64
	LineStart        int64
	LineEnd          int64
	PeriodStart      int64
	PeriodEnd        int64
	HostedInvoiceURL string
	AmountDue        int64
	AmountPaid       int64
	Total            int64 // defaults to AmountDue; a credit note lowers AmountDue only
	PrePaymentCredit int64 // sum of pre-payment credit notes
	CreditApplied    int64 // customer balance applied at finalization
	Currency         string
	PaymentIntentID  string
	LinesPaged       bool // the list embeds only a one-off item; the subscription line is on the lines endpoint
}

// lines is every line of inv: the subscription line, after a one-off item
// when LinesPaged.
func (inv *fakeInvoice) lines() []any {
	sub := map[string]any{
		"id": "il_" + inv.ID, "object": "line_item",
		"period": map[string]any{"start": inv.LineStart, "end": inv.LineEnd},
		"parent": map[string]any{"type": "subscription_item_details"},
	}
	if !inv.LinesPaged {
		return []any{sub}
	}
	item := map[string]any{
		"id": "il_item_" + inv.ID, "object": "line_item",
		"period": map[string]any{"start": inv.LineStart, "end": inv.LineStart},
		"parent": map[string]any{"type": "invoice_item_details"},
	}
	return []any{item, sub}
}

func (inv *fakeInvoice) render() map[string]any {
	out := map[string]any{
		"id": inv.ID, "object": "invoice", "status": inv.Status, "customer": inv.Customer,
		"parent": map[string]any{
			"type":                 "subscription_details",
			"subscription_details": map[string]any{"subscription": inv.Subscription},
		},
		"attempt_count":      inv.AttemptCount,
		"status_transitions": map[string]any{"finalized_at": inv.FinalizedAt, "paid_at": inv.PaidAt},
		"lines":              inv.embeddedLines(),
		"period_start":       inv.PeriodStart, "period_end": inv.PeriodEnd,
		"hosted_invoice_url": inv.HostedInvoiceURL,
		"amount_due":         inv.AmountDue, "amount_paid": inv.AmountPaid, "currency": inv.Currency,
		"total": inv.Total, "pre_payment_credit_notes_amount": inv.PrePaymentCredit,
		"starting_balance": -inv.CreditApplied, "ending_balance": 0,
		"amount_remaining": inv.AmountDue - inv.AmountPaid,
	}
	if inv.PaymentIntentID != "" {
		out["payments"] = map[string]any{
			"object": "list", "has_more": false,
			"data": []any{map[string]any{
				"id":     "inpay_" + inv.ID,
				"object": "invoice_payment",
				"status": "paid",
				"payment": map[string]any{
					"type":           "payment_intent",
					"payment_intent": map[string]any{"id": inv.PaymentIntentID, "object": "payment_intent"},
				},
			}},
		}
	}
	return out
}

func (inv *fakeInvoice) embeddedLines() map[string]any {
	all := inv.lines()
	return map[string]any{"object": "list", "has_more": len(all) > 1, "data": all[:1]}
}

// seedInvoice stores inv; zero fields get Stripe-like defaults.
func (f *fakeStripe) seedInvoice(inv fakeInvoice) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if inv.Currency == "" {
		inv.Currency = "usd"
	}
	if inv.Total == 0 {
		inv.Total = inv.AmountDue
	}
	if inv.HostedInvoiceURL == "" {
		inv.HostedInvoiceURL = "https://invoice.stripe.com/i/test_" + inv.ID
	}
	f.invoices = append(f.invoices, &inv)
}

func (f *fakeStripe) invoiceStatus(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invoices {
		if inv.ID == id {
			return inv.Status
		}
	}
	return ""
}

// setNow fixes the fake's clock, used for canceled_at stamps.
func (f *fakeStripe) setNow(unix int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = unix
}

// cancelSubscriptionAt marks subID ended, as Stripe does when retries run out
// or a requested cancel takes effect.
func (f *fakeStripe) cancelSubscriptionAt(subID string, canceledAt, endedAt int64, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sub := f.findSubscription(subID)
	sub.Status = "canceled"
	sub.CanceledAt = canceledAt
	sub.EndedAt = endedAt
	sub.CancellationDetails = &fakeCancellationDetails{Reason: reason}
}

// requestCancelAt records a cancel request at canceledAt without ending subID.
func (f *fakeStripe) requestCancelAt(subID string, canceledAt int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sub := f.findSubscription(subID)
	sub.CancelAtPeriodEnd = true
	sub.CanceledAt = canceledAt
	sub.CancellationDetails = &fakeCancellationDetails{Reason: "cancellation_requested"}
}

func (f *fakeStripe) findSubscription(id string) *fakeSubscription {
	for _, sub := range f.subscriptions {
		if sub.ID == id {
			return sub
		}
	}
	f.t.Fatalf("fake stripe: no subscription %s", id)
	return nil
}

// listInvoices filters by customer, subscription and status; one page.
func (f *fakeStripe) listInvoices(w http.ResponseWriter, r *http.Request) {
	data := []any{}
	for _, inv := range f.invoices {
		if c := r.Form.Get("customer"); c != "" && c != inv.Customer {
			continue
		}
		if s := r.Form.Get("subscription"); s != "" && s != inv.Subscription {
			continue
		}
		if st := r.Form.Get("status"); st != "" && st != inv.Status {
			continue
		}
		data = append(data, inv.render())
	}
	f.writeJSON(w, fakeList{Object: "list", URL: "/v1/invoices", Data: data})
}

// voidInvoice follows Stripe: only open or uncollectible invoices void, and a
// partly paid one refuses.
func (f *fakeStripe) voidInvoice(w http.ResponseWriter, r *http.Request) {
	for _, inv := range f.invoices {
		if inv.ID != r.PathValue("id") {
			continue
		}
		if (inv.Status != "open" && inv.Status != "uncollectible") || inv.AmountPaid > 0 {
			f.writeRaw(w, http.StatusBadRequest,
				fmt.Sprintf(`{"error":{"type":"invalid_request_error","message":"You can only void open invoices (%s)."}}`, inv.Status))
			return
		}
		inv.Status = "void"
		f.writeJSON(w, inv.render())
		return
	}
	f.writeRaw(w, http.StatusNotFound, resourceMissingBody)
}

// listInvoiceLines answers every line of one invoice on a single page.
func (f *fakeStripe) listInvoiceLines(w http.ResponseWriter, r *http.Request) {
	for _, inv := range f.invoices {
		if inv.ID == r.PathValue("id") {
			f.writeJSON(w, fakeList{Object: "list", URL: "/v1/invoices/" + inv.ID + "/lines", Data: inv.lines()})
			return
		}
	}
	f.writeRaw(w, http.StatusNotFound, resourceMissingBody)
}

// finalizeInvoice follows Stripe: only a draft finalizes; it opens, or is paid
// at once when nothing is due.
func (f *fakeStripe) finalizeInvoice(w http.ResponseWriter, r *http.Request) {
	for _, inv := range f.invoices {
		if inv.ID != r.PathValue("id") {
			continue
		}
		if inv.Status != "draft" {
			f.writeRaw(w, http.StatusBadRequest,
				`{"error":{"type":"invalid_request_error","message":"This invoice is already finalized."}}`)
			return
		}
		inv.Status = "open"
		if inv.AmountDue == 0 {
			inv.Status = "paid"
		}
		f.writeJSON(w, inv.render())
		return
	}
	f.writeRaw(w, http.StatusNotFound, resourceMissingBody)
}

// deleteInvoice follows Stripe: only a one-off draft can be deleted; a
// subscription's draft must be finalized and voided.
func (f *fakeStripe) deleteInvoice(w http.ResponseWriter, r *http.Request) {
	for i, inv := range f.invoices {
		if inv.ID != r.PathValue("id") {
			continue
		}
		if inv.Subscription != "" {
			f.writeRaw(w, http.StatusBadRequest,
				`{"error":{"type":"invalid_request_error","message":"You can't delete invoices created by subscriptions."}}`)
			return
		}
		if inv.Status != "draft" {
			f.writeRaw(w, http.StatusBadRequest,
				fmt.Sprintf(`{"error":{"type":"invalid_request_error","message":"You can only delete draft invoices (%s)."}}`, inv.Status))
			return
		}
		f.invoices = append(f.invoices[:i], f.invoices[i+1:]...)
		f.writeJSON(w, map[string]any{"id": inv.ID, "object": "invoice", "deleted": true})
		return
	}
	f.writeRaw(w, http.StatusNotFound, resourceMissingBody)
}

// cancelSubscription ends the subscription now, at the fake's clock.
func (f *fakeStripe) cancelSubscription(w http.ResponseWriter, r *http.Request) {
	for _, sub := range f.subscriptions {
		if sub.ID != r.PathValue("id") {
			continue
		}
		sub.Status = "canceled"
		sub.CanceledAt = f.now
		sub.EndedAt = f.now
		sub.CancellationDetails = &fakeCancellationDetails{Reason: "cancellation_requested"}
		f.writeJSON(w, f.renderSubscription(sub, false))
		return
	}
	f.writeRaw(w, http.StatusNotFound, resourceMissingBody)
}

func TestFakeStripe_InvoiceListVoidAndCancel(t *testing.T) {
	ctx := context.Background()
	f := newFakeStripe(t)
	f.seedSubscription("sub_g", "cus_g", "supersonic", "month", 1900000000)
	f.seedInvoice(fakeInvoice{ID: "in_open", Status: "open", Customer: "cus_g", Subscription: "sub_g", AttemptCount: 4, FinalizedAt: 100, LineStart: 10, LineEnd: 20})
	f.seedInvoice(fakeInvoice{ID: "in_paid", Status: "paid", Customer: "cus_g", Subscription: "sub_g", PaidAt: 50})
	f.seedInvoice(fakeInvoice{ID: "in_part", Status: "open", Customer: "cus_g", Subscription: "sub_g", AmountPaid: 100})
	f.seedInvoice(fakeInvoice{ID: "in_other", Status: "open", Customer: "cus_x", Subscription: "sub_x"})
	c := f.client()

	var got []*stripe.Invoice
	for inv, err := range c.V1Invoices.List(ctx, &stripe.InvoiceListParams{
		Customer: stripe.String("cus_g"), Subscription: stripe.String("sub_g"), Status: stripe.String("open"),
	}).All(ctx) {
		require.NoError(t, err)
		got = append(got, inv)
	}
	require.Len(t, got, 2)
	open := got[0]
	assert.Equal(t, "in_open", open.ID)
	assert.Equal(t, int64(4), open.AttemptCount)
	assert.Equal(t, int64(100), open.StatusTransitions.FinalizedAt)
	require.Len(t, open.Lines.Data, 1)
	assert.Equal(t, int64(10), open.Lines.Data[0].Period.Start)
	assert.Equal(t, "subscription_item_details", string(open.Lines.Data[0].Parent.Type))
	assert.Equal(t, "sub_g", open.Parent.SubscriptionDetails.Subscription.ID)

	voided, err := c.V1Invoices.VoidInvoice(ctx, "in_open", nil)
	require.NoError(t, err)
	assert.Equal(t, stripe.InvoiceStatusVoid, voided.Status)
	assert.Equal(t, "void", f.invoiceStatus("in_open"))

	_, err = c.V1Invoices.VoidInvoice(ctx, "in_paid", nil)
	require.Error(t, err, "a paid invoice cannot be voided")
	_, err = c.V1Invoices.VoidInvoice(ctx, "in_part", nil)
	require.Error(t, err, "a partly paid invoice cannot be voided")
	assert.Equal(t, "open", f.invoiceStatus("in_part"))

	got1, err := c.V1Invoices.Retrieve(ctx, "in_part", nil)
	require.NoError(t, err)
	assert.Equal(t, int64(100), got1.AmountPaid)

	f.setNow(1800000000)
	sub, err := c.V1Subscriptions.Cancel(ctx, "sub_g", nil)
	require.NoError(t, err)
	assert.Equal(t, stripe.SubscriptionStatusCanceled, sub.Status)
	assert.Equal(t, int64(1800000000), sub.CanceledAt)
	require.NotNil(t, sub.CancellationDetails)
	assert.Equal(t, stripe.SubscriptionCancellationDetailsReasonCancellationRequested, sub.CancellationDetails.Reason)

	f.seedSubscription("sub_h", "cus_h", "supersonic", "month", 1900000000)
	_, err = c.V1Subscriptions.Update(ctx, "sub_h", &stripe.SubscriptionUpdateParams{CancelAtPeriodEnd: stripe.Bool(true)})
	require.NoError(t, err)
	h, err := c.V1Subscriptions.Retrieve(ctx, "sub_h", nil)
	require.NoError(t, err)
	assert.True(t, h.CancelAtPeriodEnd)
	assert.Equal(t, int64(1800000000), h.CanceledAt, "a cancel request stamps canceled_at")
	assert.Equal(t, stripe.SubscriptionStatusActive, h.Status)
}

// createCreditNote follows Stripe for an open invoice: the amount lowers
// amount_due and may not exceed what remains.
func (f *fakeStripe) createCreditNote(w http.ResponseWriter, r *http.Request) {
	var amount int64
	_, _ = fmt.Sscan(r.Form.Get("amount"), &amount)
	for _, inv := range f.invoices {
		if inv.ID != r.Form.Get("invoice") {
			continue
		}
		if (inv.Status != "open" && inv.Status != "uncollectible") || amount <= 0 || amount > inv.AmountDue-inv.AmountPaid {
			f.writeRaw(w, http.StatusBadRequest,
				`{"error":{"type":"invalid_request_error","message":"The credit note amount is invalid."}}`)
			return
		}
		inv.AmountDue -= amount
		inv.PrePaymentCredit += amount
		f.writeJSON(w, map[string]any{"id": "cn_" + inv.ID, "object": "credit_note", "invoice": inv.ID, "amount": amount})
		return
	}
	f.writeRaw(w, http.StatusNotFound, resourceMissingBody)
}

func (f *fakeStripe) invoiceAmountDue(id string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invoices {
		if inv.ID == id {
			return inv.AmountDue
		}
	}
	return -1
}
