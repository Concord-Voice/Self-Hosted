package billing

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

// Checkout refuses while an invoice is open (spec §6.2): an ended
// subscription's unpaid invoice must be paid before a new one starts.

func invoiceDueEnv(t *testing.T, cus string) (*checkoutEnv, uuid.UUID) {
	t.Helper()
	env := newCheckoutEnv(t, foundersConfig(config.BillingPurchaseModeOn))
	env.Fake.seedCustomer(cus)
	return env, newPayer(t, env.testEnv, cus)
}

func seedOpenInvoice(env *checkoutEnv, id, cus, status string, finalizedAt int64, url string) {
	env.Fake.seedInvoice(fakeInvoice{ID: id, Status: status, Customer: cus, Subscription: "sub_gone",
		AttemptCount: 4, FinalizedAt: finalizedAt, LineStart: graceFeb, LineEnd: graceMar,
		AmountDue: 999, HostedInvoiceURL: url})
}

func decodeBody(t *testing.T, w interface{ Bytes() []byte }) map[string]any {
	t.Helper()
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Bytes(), &got))
	return got
}

func TestCheckout_PartlyPaidInvoice_ReportsRemaining(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_pp")
	env.Fake.seedInvoice(fakeInvoice{ID: "in_pp", Status: "open", Customer: "cus_pp", Subscription: "sub_gone",
		AttemptCount: 4, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar,
		AmountDue: 999, AmountPaid: 100})

	w := postCheckout(env.Svc, user, bodyWingYearly)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	assert.EqualValues(t, 899, decodeBody(t, w.Body)["amount_remaining"], "what is still owed, not the original amount")
}

func TestCheckout_OpenInvoice_Refuses409(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_due")
	seedOpenInvoice(env, "in_new", "cus_due", "open", graceMarFinal, "")
	seedOpenInvoice(env, "in_old", "cus_due", "open", graceFailAt, "")

	w := postCheckout(env.Svc, user, bodyWingYearly)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	got := decodeBody(t, w.Body)
	assert.Equal(t, "invoice_due", got["error"])
	assert.Equal(t, "https://invoice.stripe.com/i/test_in_old", got["invoice_url"], "the older invoice")
	assert.EqualValues(t, 999, got["amount_remaining"])
	assert.Equal(t, "usd", got["currency"])
	assert.Empty(t, env.Fake.requestsTo(http.MethodPost, sessionsListPath), "no session created")
	for _, w := range env.Fake.writes() {
		assert.NotContains(t, w.Path, "/expire", "no session expired")
	}
}

func TestCheckout_NoOpenInvoice_Creates(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_void")
	seedOpenInvoice(env, "in_new", "cus_void", "void", graceMarFinal, "")
	seedOpenInvoice(env, "in_old", "cus_void", "void", graceFailAt, "")
	assert.Equal(t, http.StatusCreated, postCheckout(env.Svc, user, bodyWingYearly).Code)
}

func TestCheckout_InvoiceURLWrongHost_Omitted(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_evil")
	seedOpenInvoice(env, "in_x", "cus_evil", "open", graceFailAt, "https://evil.example/i/x")
	w := postCheckout(env.Svc, user, bodyWingYearly)
	require.Equal(t, http.StatusConflict, w.Code)
	got := decodeBody(t, w.Body)
	assert.Equal(t, "invoice_due", got["error"])
	assert.NotContains(t, got, "invoice_url")
}

func TestCheckout_UncollectibleDoesNotBlock(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_unc")
	seedOpenInvoice(env, "in_u", "cus_unc", "uncollectible", graceFailAt, "")
	assert.Equal(t, http.StatusCreated, postCheckout(env.Svc, user, bodyWingYearly).Code)
}

func TestCheckout_LiveSubscriptionStillManageExisting(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_live")
	env.Fake.seedSubscription("sub_live", "cus_live", PlanWing, "year", testPeriodEnd)
	editFakeSub(t, env.Fake, "sub_live", func(s *fakeSubscription) { s.Status = "past_due" })
	seedOpenInvoice(env, "in_l", "cus_live", "open", graceFailAt, "")
	requireError(t, postCheckout(env.Svc, user, bodyWingYearly), http.StatusConflict, "manage_existing")
}

func TestCheckout_PendingSettlementRunsInline(t *testing.T) {
	env := newCheckoutEnv(t, foundersConfig(config.BillingPurchaseModeOn))
	env.Fake.seedCustomer("cus_ev")
	seedEvidence(t, env.testEnv, "sub_ev", "cus_ev")
	user := userForCustomer(t, env.testEnv, "cus_ev")

	w := postCheckout(env.Svc, user, bodyWingYearly)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	assert.Equal(t, "void", env.Fake.invoiceStatus("in_mar_sub_ev"), "March voided inline")
	assert.Equal(t, "https://invoice.stripe.com/i/test_in_feb_sub_ev", decodeBody(t, w.Body)["invoice_url"])
}

func TestCheckout_PendingSettlementStuck_503(t *testing.T) {
	env := newCheckoutEnv(t, foundersConfig(config.BillingPurchaseModeOn))
	env.Fake.seedCustomer("cus_ev")
	seedEvidence(t, env.testEnv, "sub_ev", "cus_ev")
	user := userForCustomer(t, env.testEnv, "cus_ev")
	env.Fake.failOn(http.MethodPost, "/v1/invoices/in_mar_sub_ev/void", http.StatusInternalServerError, serverErrorBody)
	env.Fake.failOn(http.MethodGet, "/v1/invoices/in_mar_sub_ev", http.StatusInternalServerError, serverErrorBody)

	requireError(t, postCheckout(env.Svc, user, bodyWingYearly), http.StatusServiceUnavailable, portalErrUnavailable)
	assert.Empty(t, env.Fake.requestsTo(http.MethodPost, sessionsListPath), "never a pay link while settlement is stuck")
}

func userForCustomer(t *testing.T, env *testEnv, cus string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	require.NoError(t, env.DB.QueryRow(`SELECT user_id FROM stripe_customers WHERE stripe_customer_id = $1`, cus).Scan(&id))
	return id
}

func TestPayableInvoiceURL(t *testing.T) {
	ok, good := payableInvoiceURL("https://invoice.stripe.com/i/x")
	assert.True(t, good)
	assert.Equal(t, "https://invoice.stripe.com/i/x", ok)
	for _, raw := range []string{
		"http://invoice.stripe.com/i/x",
		"https://invoice.stripe.com.evil/i/x",
		"https://user@invoice.stripe.com/i/x",
		"https://invoice.stripe.com:8443/i/x",
		"",
		"://bad",
	} {
		_, good := payableInvoiceURL(raw)
		assert.False(t, good, raw)
	}
}
