package billing

import (
	"net/http"
	"strconv"
	"time"
)

func (f *fakeStripe) failSubCreateFor(customer string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOnSubCreate[customer] = fakeFailure{status: status, body: body}
}

func (f *fakeStripe) createSubscription(w http.ResponseWriter, r *http.Request) {
	customer := r.PostForm.Get("customer")
	if fail, ok := f.failOnSubCreate[customer]; ok {
		f.writeRaw(w, fail.status, fail.body)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key != "" {
		if id, ok := f.subKeys[key]; ok {
			if existing := f.findSubscription(id); existing != nil {
				f.writeJSON(w, f.renderSubscription(existing, false))
				return
			}
		}
	}

	subID := f.nextID("sub")
	invID := f.nextID("in")
	piID := f.nextID("pi")
	now := time.Now().UTC()
	start := now.Unix()
	end := now.AddDate(0, 1, 0).Unix()
	if te := r.PostForm.Get("trial_end"); te != "" {
		if v, err := strconv.ParseInt(te, 10, 64); err == nil && v > 0 {
			end = v
		}
	}
	unitAmount, _ := strconv.ParseInt(r.PostForm.Get("items[0][price_data][unit_amount]"), 10, 64)
	prodID := r.PostForm.Get("items[0][price_data][product]")

	sub := &fakeSubscription{
		ID:       subID,
		Object:   "subscription",
		Customer: customer,
		Status:   "active",
		Metadata: formMetadata(r.PostForm),
		Items: fakeSubItems{Data: []fakeSubItem{{
			ID:               f.nextID("si"),
			Quantity:         1,
			CurrentPeriodEnd: end,
			Price: &fakePrice{
				ID:         f.nextID("price"),
				Object:     "price",
				Active:     true,
				Currency:   "usd",
				Product:    prodID,
				UnitAmount: unitAmount,
				Recurring:  fakeRecurring{Interval: "month", IntervalCount: 1, UsageType: "licensed"},
				Type:       "recurring",
			},
		}}},
		LatestInvoice: invID,
	}
	f.subscriptions = append(f.subscriptions, sub)
	if key != "" {
		f.subKeys[key] = subID
	}
	f.invoices = append(f.invoices, &fakeInvoice{
		ID:              invID,
		Status:          "paid",
		Customer:        customer,
		Subscription:    subID,
		Currency:        "usd",
		AmountDue:       unitAmount,
		AmountPaid:      unitAmount,
		Total:           unitAmount,
		PaymentIntentID: piID,
		LineStart:       start,
		LineEnd:         end,
		PeriodStart:     start,
		PeriodEnd:       end,
	})
	f.writeJSON(w, f.renderSubscription(sub, false))
}

func (f *fakeStripe) createRefund(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	if key != "" {
		if refID, ok := f.refundKeys[key]; ok {
			f.writeJSON(w, map[string]any{"id": refID, "object": "refund", "status": "succeeded"})
			return
		}
	}
	pi := r.PostForm.Get("payment_intent")
	if pi == "" {
		pi = r.PostForm.Get("charge")
	}
	if pi != "" && f.refundedPIs[pi] {
		f.writeRaw(w, http.StatusBadRequest, `{"error":{"type":"invalid_request_error","code":"charge_already_refunded","message":"Charge has already been refunded."}}`)
		return
	}
	refID := f.nextID("re")
	if key != "" {
		f.refundKeys[key] = refID
	}
	if pi != "" {
		f.refundedPIs[pi] = true
	}
	out := map[string]any{"id": refID, "object": "refund", "status": "succeeded", "payment_intent": pi}
	f.refunds = append(f.refunds, out)
	f.writeJSON(w, out)
}
