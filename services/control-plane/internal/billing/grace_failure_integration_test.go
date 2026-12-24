package billing

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Stripe failure at any step of a settlement leaves the row for a retry:
// not completed, one attempt counted, nothing recorded past the failure.

func requireRetried(t *testing.T, env *testEnv, subID string) graceState {
	t.Helper()
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	st := mustGraceState(t, env.DB, subID)
	assert.False(t, st.Completed, "a failed settlement is retried, not completed")
	assert.Equal(t, 1, st.Attempts)
	return st
}

func TestGraceOutbox_SubscriptionRetrieveFailureRetries(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_rf", "cus_rf")
	fake.failOn(http.MethodGet, subPath+"sub_rf", http.StatusInternalServerError, serverErrorBody)

	st := requireRetried(t, env, "sub_rf")
	assert.False(t, st.Decision.Valid, "nothing decided without the subscription")
	assert.Empty(t, voidRequests(fake, "in_mar_sub_rf"))
}

func TestGraceOutbox_InvoiceListFailureRetries(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_lf", "cus_lf")
	fake.failOn(http.MethodGet, "/v1/invoices", http.StatusInternalServerError, serverErrorBody)

	st := requireRetried(t, env, "sub_lf")
	assert.False(t, st.Decision.Valid)
}

func TestGraceOutbox_ExitCancelFailureRetries(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_cf", "cus_cf")
	fake.requestCancelAt("sub_cf", graceFailAt+3*graceDay)
	enqueueGrace(t, env.DB, "sub_cf", "cus_cf")
	fake.failOn(http.MethodDelete, subPath+"sub_cf", http.StatusInternalServerError, serverErrorBody)

	st := requireRetried(t, env, "sub_cf")
	assert.Equal(t, string(decisionExit), st.Decision.String, "the exit stays recorded for the retry")
	assert.Empty(t, voidRequests(fake, "in_feb_sub_cf"), "no void before the cancel succeeds")
}

func TestGraceOutbox_CreditNoteFailureRetries(t *testing.T) {
	fake, env := annualFixture(t, fakeInvoice{AmountDue: 9999})
	fake.failOn(http.MethodPost, "/v1/credit_notes", http.StatusInternalServerError, serverErrorBody)

	st := requireRetried(t, env, "sub_yr")
	assert.Equal(t, string(decisionProrateAnnual), st.Decision.String)
	assert.Equal(t, int64(9999), fake.invoiceAmountDue("in_yr"))
}

func TestCheckout_InvoiceListFailure_503(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_lf")
	env.Fake.failOn(http.MethodGet, "/v1/invoices", http.StatusInternalServerError, serverErrorBody)

	requireError(t, postCheckout(env.Svc, user, bodyWingYearly), http.StatusServiceUnavailable, portalErrUnavailable)
	assert.Empty(t, env.Fake.requestsTo(http.MethodPost, sessionsListPath))
}
