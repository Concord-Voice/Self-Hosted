package billing

import (
	"database/sql"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Grace settlement enqueue (spec §5.1): Reconcile inserts one
// billing_grace_settlements row per due subscription, inside its own
// transaction, and makes no Stripe write for it.

const eventSubscriptionDeleted = "customer.subscription.deleted"

type graceRow struct {
	Customer, Origin string
	Decided          bool
}

func loadGraceRows(t *testing.T, db *sql.DB, subID string) []graceRow {
	t.Helper()
	rows, err := db.Query(`SELECT stripe_customer_id, origin, decision IS NOT NULL
		FROM billing_grace_settlements WHERE stripe_subscription_id = $1`, subID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []graceRow
	for rows.Next() {
		var r graceRow
		require.NoError(t, rows.Scan(&r.Customer, &r.Origin, &r.Decided))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// requireNoSettlementWrites asserts the fake saw no void and no cancel.
func requireNoSettlementWrites(t *testing.T, fake *fakeStripe) {
	t.Helper()
	for _, w := range fake.writes() {
		assert.False(t, strings.HasSuffix(w.Path, "/void") || w.Method == http.MethodDelete,
			"unexpected settlement write %s %s", w.Method, w.Path)
	}
}

func seedCanceledFakeSub(t *testing.T, fake *fakeStripe, subID, customerID, reason string) {
	t.Helper()
	seedFakeSub(t, fake, subID, customerID, nil)
	fake.cancelSubscriptionAt(subID, graceCancelAt, graceCancelAt, reason)
}

func TestWebhook_SubscriptionDeletedPaymentFailed_EnqueuesOneRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_ge1")
	seedCanceledFakeSub(t, fake, "sub_ge1", "cus_ge1", "payment_failed")

	requireReceived(t, deliverSigned(env, subscriptionEvent(t, "evt_ge1", eventSubscriptionDeleted, "sub_ge1", "cus_ge1")))

	assert.Equal(t, []graceRow{{Customer: "cus_ge1", Origin: graceOriginEvent}}, loadGraceRows(t, env.DB, "sub_ge1"))
	requireNoSettlementWrites(t, fake)
}

func TestWebhook_DuplicateAndOutOfOrderEvents_SingleRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_ge2")
	seedCanceledFakeSub(t, fake, "sub_ge2", "cus_ge2", "payment_failed")
	deleted := subscriptionEvent(t, "evt_ge2_del", eventSubscriptionDeleted, "sub_ge2", "cus_ge2")

	requireReceived(t, deliverSigned(env, deleted))
	requireReceived(t, deliverSigned(env, deleted))
	requireReceived(t, deliverSigned(env, subscriptionEvent(t, "evt_ge2_upd", eventSubscriptionUpdated, "sub_ge2", "cus_ge2")))

	assert.Len(t, loadGraceRows(t, env.DB, "sub_ge2"), 1)
	requireNoSettlementWrites(t, fake)
}

func TestReconcile_ActiveSubscription_NoRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_ge3")
	seedFakeSub(t, fake, "sub_ge3", "cus_ge3", nil)

	requireReceived(t, deliverSigned(env, subscriptionEvent(t, "evt_ge3", eventSubscriptionUpdated, "sub_ge3", "cus_ge3")))

	require.Equal(t, 1, countTable(t, env.DB, "subscriptions"), "control: the reconcile ran")
	assert.Empty(t, loadGraceRows(t, env.DB, "sub_ge3"))
}

func TestReconcile_EnqueueFailureRollsBackReconcile(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_ge4")
	seedCanceledFakeSub(t, fake, "sub_ge4", "cus_ge4", "payment_failed")
	block := uniqueSQLName("test_block_grace_insert")
	_, err := ownerPool(t).Exec(`
		CREATE FUNCTION ` + block + `() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'insert blocked by test'; END $$;
		CREATE TRIGGER ` + block + ` BEFORE INSERT ON billing_grace_settlements
			FOR EACH ROW EXECUTE FUNCTION ` + block + `();`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, derr := ownerPool(t).Exec(`DROP TRIGGER ` + block + ` ON billing_grace_settlements; DROP FUNCTION ` + block + `()`)
		require.NoError(t, derr)
	})

	w := deliverSigned(env, subscriptionEvent(t, "evt_ge4", eventSubscriptionDeleted, "sub_ge4", "cus_ge4"))

	assert.Equal(t, http.StatusInternalServerError, w.Code, "Stripe retries a 5xx")
	assert.Equal(t, 0, countTable(t, env.DB, "subscriptions"), "the upsert rolls back with the enqueue")
	assert.Equal(t, 0, dedupeCount(t, env.DB, "evt_ge4"), "no dedupe row: the retry must reprocess the event")
	assert.Contains(t, env.Logs.String(), stageEnqueueSettlement)
}
