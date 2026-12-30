package users

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// #2033 spec section 10 step 1: deleteAccountTx records the erased user's
// Stripe Customer in billing_erasure_outbox before the users delete cascades
// the stripe_customers mapping away. These tests drive the real
// DeleteAccount path against PostgreSQL.

func mapStripeCustomer(t *testing.T, db *sql.DB, userID uuid.UUID) string {
	t.Helper()
	customerID := "cus_test_" + uuid.NewString()
	_, err := db.Exec(`INSERT INTO stripe_customers (user_id, stripe_customer_id) VALUES ($1, $2)`, userID, customerID)
	require.NoError(t, err)
	return customerID
}

func outboxRows(t *testing.T, db *sql.DB, customerID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM billing_erasure_outbox WHERE stripe_customer_id = $1`, customerID).Scan(&n))
	return n
}

func mappingRows(t *testing.T, db *sql.DB, customerID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM stripe_customers WHERE stripe_customer_id = $1`, customerID).Scan(&n))
	return n
}

func TestDeleteAccountBillingErasure_EnqueuesTheMappedCustomer(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	customerID := mapStripeCustomer(t, db, erased)

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	assert.Zero(t, countUsers(t, db, erased))
	assert.Equal(t, 1, outboxRows(t, db, customerID), "the erased user's Customer is queued for Stripe erasure")
	assert.Zero(t, mappingRows(t, db, customerID), "the users cascade removed the mapping")

	// The outbox keeps no user identifier: its columns are the contract.
	rows, err := db.Query(`SELECT column_name FROM information_schema.columns WHERE table_name = 'billing_erasure_outbox'`)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	for rows.Next() {
		var col string
		require.NoError(t, rows.Scan(&col))
		assert.NotContains(t, col, "user", "billing_erasure_outbox must carry no user id column")
	}
	require.NoError(t, rows.Err())

	var attempts int
	require.NoError(t, db.QueryRow(
		`SELECT attempts FROM billing_erasure_outbox WHERE stripe_customer_id = $1`, customerID).Scan(&attempts))
	assert.Zero(t, attempts)
}

func TestDeleteAccountBillingErasure_DoesNotTouchAnotherUsersMapping(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	bystander := testdb.CreateUser(t, db)
	erasedCustomer := mapStripeCustomer(t, db, erased)
	bystanderCustomer := mapStripeCustomer(t, db, bystander)

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	assert.Equal(t, 1, outboxRows(t, db, erasedCustomer))
	assert.Zero(t, outboxRows(t, db, bystanderCustomer), "another user's Customer must not be enqueued")
	assert.Equal(t, 1, mappingRows(t, db, bystanderCustomer), "another user's mapping must survive")
	assert.Equal(t, 1, countUsers(t, db, bystander))
}

func TestDeleteAccountBillingErasure_UnmappedUserEnqueuesNothing(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	bystander := testdb.CreateUser(t, db)
	bystanderCustomer := mapStripeCustomer(t, db, bystander)
	var before int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM billing_erasure_outbox`).Scan(&before))

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	var after int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM billing_erasure_outbox`).Scan(&after))
	assert.Equal(t, before, after, "a user with no mapping inserts nothing")
	assert.Equal(t, 1, mappingRows(t, db, bystanderCustomer))
}

func TestDeleteAccountBillingErasure_ExistingObligationIsKeptOnce(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	customerID := mapStripeCustomer(t, db, erased)
	// Checkout's 23503 path may already have queued this Customer.
	_, err := db.Exec(`INSERT INTO billing_erasure_outbox (stripe_customer_id, attempts) VALUES ($1, 3)`, customerID)
	require.NoError(t, err)

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()),
		"ON CONFLICT DO NOTHING keeps erasure from failing on an already-queued Customer")

	assert.Zero(t, countUsers(t, db, erased))
	assert.Equal(t, 1, outboxRows(t, db, customerID), "still exactly one obligation")
	var attempts int
	require.NoError(t, db.QueryRow(
		`SELECT attempts FROM billing_erasure_outbox WHERE stripe_customer_id = $1`, customerID).Scan(&attempts))
	assert.Equal(t, 3, attempts, "the existing row is left untouched")
}

func TestDeleteAccountBillingErasure_EnqueueFaultFailsErasureAndKeepsTheUser(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	customerID := mapStripeCustomer(t, db, erased)

	hook, wrapped := stmthook.Open(t)
	hook.Arm([]string{"INSERT INTO billing_erasure_outbox"}, nil, stmthook.ErrInjected)

	err := NewAccountService(wrapped, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String())

	require.Error(t, err)
	require.ErrorIs(t, err, stmthook.ErrInjected)
	assert.Contains(t, err.Error(), "enqueue billing erasure")
	seen, betweenErr := hook.Report()
	require.NoError(t, betweenErr)
	require.Equal(t, 1, seen, "the fault fired at the outbox INSERT, not at another statement")
	assert.Equal(t, 1, countUsers(t, db, erased), "a failed enqueue rolls the whole erasure back")
	assert.Equal(t, 1, mappingRows(t, db, customerID), "the mapping survives the rollback")
	assert.Zero(t, outboxRows(t, db, customerID))
}

// seedStripeSubscription inserts a source='stripe' row for userID on customerID
// and returns the customer id.
func seedStripeSubscription(t *testing.T, db *sql.DB, userID uuid.UUID, customerID string) string {
	t.Helper()
	_, err := db.Exec(`INSERT INTO subscriptions
		(user_id, tier, status, source, stripe_customer_id, stripe_subscription_id, current_period_end, plan, billing_interval)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, NOW() + INTERVAL '30 days', 'wing', 'month')`,
		userID, customerID, "sub_test_"+uuid.NewString())
	require.NoError(t, err)
	return customerID
}

// B3: Reconcile can write a user's Stripe row on a Customer the mapping does
// not name. Erasure queues every such Customer too, each exactly once, and
// never another user's.
func TestDeleteAccountBillingErasure_EnqueuesSubscriptionCustomers(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	bystander := testdb.CreateUser(t, db)
	mapped := mapStripeCustomer(t, db, erased)
	seedStripeSubscription(t, db, erased, mapped) // on the mapped Customer: queued once, not twice
	unmapped := seedStripeSubscription(t, db, erased, "cus_test_"+uuid.NewString())
	seedStripeSubscription(t, db, erased, unmapped) // two rows, one Customer
	bystanderCustomer := seedStripeSubscription(t, db, bystander, "cus_test_"+uuid.NewString())
	_, err := db.Exec(`INSERT INTO subscriptions (user_id, tier, status, source) VALUES ($1, 'premium', 'active', 'code')`, erased)
	require.NoError(t, err, "a code row carries no Customer and adds nothing")
	var before int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM billing_erasure_outbox`).Scan(&before))

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	assert.Equal(t, 1, outboxRows(t, db, mapped), "the mapped Customer is queued once")
	assert.Equal(t, 1, outboxRows(t, db, unmapped), "the unmapped Customer holding the user's Stripe rows is queued once")
	assert.Zero(t, outboxRows(t, db, bystanderCustomer), "another user's Customer is not queued")
	var after int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM billing_erasure_outbox`).Scan(&after))
	assert.Equal(t, before+2, after, "exactly the two Customers are queued")
}

func TestDeleteAccountBillingErasure_UnmappedUserWithStripeRowsIsQueued(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	customer := seedStripeSubscription(t, db, erased, "cus_test_"+uuid.NewString())

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	assert.Zero(t, countUsers(t, db, erased))
	assert.Equal(t, 1, outboxRows(t, db, customer), "a Customer known only from a subscription row is queued")
}

func TestDeleteAccountBillingErasure_SubscriptionEnqueueFaultFailsErasure(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	customer := seedStripeSubscription(t, db, erased, "cus_test_"+uuid.NewString())

	hook, wrapped := stmthook.Open(t)
	hook.Arm([]string{"SELECT stripe_customer_id FROM subscriptions"}, nil, stmthook.ErrInjected)

	err := NewAccountService(wrapped, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String())

	require.ErrorIs(t, err, stmthook.ErrInjected)
	assert.Contains(t, err.Error(), "enqueue billing erasure of subscription customers")
	assert.Equal(t, 1, countUsers(t, db, erased), "a failed enqueue rolls the whole erasure back")
	assert.Zero(t, outboxRows(t, db, customer))
}

func TestDeleteAccountBillingErasure_EnqueuesServerSubscriptionCustomers(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	customerID := "cus_test_" + uuid.NewString()
	_, err := db.Exec(`INSERT INTO server_subscriptions
		(server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'stripe', $3, $4, NOW() + INTERVAL '30 days')`,
		uuid.New(), erased, "sub_test_"+uuid.NewString(), customerID)
	require.NoError(t, err)

	require.NoError(t, NewAccountService(db, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	assert.Equal(t, 1, outboxRows(t, db, customerID), "the erased payer's server-subscription Customer is queued")
}

func TestDeleteAccountBillingErasure_ServerSubscriptionEnqueueFaultFailsErasure(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)

	hook, wrapped := stmthook.Open(t)
	hook.Arm([]string{"SELECT stripe_customer_id FROM server_subscriptions"}, nil, stmthook.ErrInjected)

	err := NewAccountService(wrapped, logger.New("test")).DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String())

	require.ErrorIs(t, err, stmthook.ErrInjected)
	assert.Contains(t, err.Error(), "enqueue billing erasure of server subscription customers")
	assert.Equal(t, 1, countUsers(t, db, erased), "a failed enqueue rolls the whole erasure back")
}

func TestDeleteAccountBillingErasure_DetachesBundleBoostSlotsAndNotifies(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	erased := testdb.CreateUser(t, db)
	otherOwner := testdb.CreateUser(t, db)

	// Pick deterministic UUIDs where boostedServerA < ownedServerB to exercise Bug 2 lock-ordering fix.
	id1 := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	id2 := uuid.MustParse("00000000-0000-4000-8000-000000000002")
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Boosted A', $2), ($3, 'Owned B', $4)`,
		id1, otherOwner, id2, erased)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member'), ($4, $3, 'owner')`,
		id1, otherOwner, erased, id2)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, 'erased-boost-a', $2)`, id1, otherOwner)
	require.NoError(t, err)

	var subID, slotID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, 'premium', 'hypersonic_mach2', 'active', 'stripe', NOW() + INTERVAL '30 days', 'cus_erase_slot', 'sub_erase_slot')
		RETURNING id
	`, erased).Scan(&subID))
	require.NoError(t, db.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach2', $3, NOW())
		RETURNING id
	`, subID, erased, id1).Scan(&slotID))
	_, err = db.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'bundle_slot', $3, NOW(), NOW() + INTERVAL '30 days')
	`, id1, erased, slotID)
	require.NoError(t, err)

	var notified []ErasedBoostSlot
	svc := newFencedAccountService(t, db)
	svc.SetErasedBoostSlotNotifier(func(_ context.Context, slots []ErasedBoostSlot) {
		notified = append(notified, slots...)
	})
	require.NoError(t, svc.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	require.Len(t, notified, 1)
	assert.Equal(t, id1, notified[0].ServerID)
	assert.Equal(t, "mach2", notified[0].OldTier)

	var srvSubCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM server_subscriptions WHERE bundle_slot_id = $1`, slotID).Scan(&srvSubCount))
	assert.Zero(t, srvSubCount)

	var graceExpires sql.NullTime
	require.NoError(t, db.QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, id1).Scan(&graceExpires))
	assert.True(t, graceExpires.Valid, "detaching mach2 slot on erasure must arm vanity invite grace")
}

func TestDeleteAccountBillingErasure_ReleasesOtherMembersBoostSlotsOnOwnedServers(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	erasedOwner := testdb.CreateUser(t, db)
	survivingMember := testdb.CreateUser(t, db)

	ownedSrv := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Erased Owner Server', $2)`, ownedSrv, erasedOwner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member')`,
		ownedSrv, erasedOwner, survivingMember)
	require.NoError(t, err)

	var memberSubID, memberSlotID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'stripe', NOW() + INTERVAL '30 days', 'cus_mem_slot', 'sub_mem_slot')
		RETURNING id
	`, survivingMember).Scan(&memberSubID))
	require.NoError(t, db.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach1', $3, NOW())
		RETURNING id
	`, memberSubID, survivingMember, ownedSrv).Scan(&memberSlotID))
	_, err = db.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW(), NOW() + INTERVAL '30 days')
	`, ownedSrv, survivingMember, memberSlotID)
	require.NoError(t, err)

	svc := newFencedAccountService(t, db)
	require.NoError(t, svc.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erasedOwner.String()), erasedOwner.String()))

	var assigned sql.NullString
	var cooldown sql.NullTime
	require.NoError(t, db.QueryRow(`SELECT assigned_server_id::text, cooldown_until FROM bundle_boost_slots WHERE id = $1`, memberSlotID).Scan(&assigned, &cooldown))
	assert.False(t, assigned.Valid)
	assert.False(t, cooldown.Valid, "owner erasure must not penalize surviving member's slot with cooldown")

	var srvSubStatus string
	var srvSubServer sql.NullString
	require.NoError(t, db.QueryRow(`SELECT status, server_id::text FROM server_subscriptions WHERE bundle_slot_id = $1`, memberSlotID).Scan(&srvSubStatus, &srvSubServer))
	assert.Equal(t, "canceled", srvSubStatus)
	assert.False(t, srvSubServer.Valid)
}

func TestDeleteAccountBillingErasure_ConcurrentMemberBoostSlot_NoDeadlock(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	svc := newFencedAccountService(t, db)

	for iter := 0; iter < 5; iter++ {
		erasedOwner := testdb.CreateUser(t, db)
		survivingMember := testdb.CreateUser(t, db)

		ownedSrv := uuid.New()
		_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Concurrent Owned Server', $2)`, ownedSrv, erasedOwner)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member')`,
			ownedSrv, erasedOwner, survivingMember)
		require.NoError(t, err)

		var memberSubID, memberSlotID uuid.UUID
		require.NoError(t, db.QueryRow(`
			INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
			VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'stripe', NOW() + INTERVAL '30 days', $2, $3)
			RETURNING id
		`, survivingMember, "cus_conc_"+uuid.NewString(), "sub_conc_"+uuid.NewString()).Scan(&memberSubID))
		require.NoError(t, db.QueryRow(`
			INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
			VALUES ($1, $2, 'mach1', $3, NOW())
			RETURNING id
		`, memberSubID, survivingMember, ownedSrv).Scan(&memberSlotID))
		_, err = db.Exec(`
			INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
			VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW(), NOW() + INTERVAL '30 days')
		`, ownedSrv, survivingMember, memberSlotID)
		require.NoError(t, err)

		actorCtx := testdb.ActorContext(context.Background(), t, db, erasedOwner.String())
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var erasureErr, billingErr error
		go func() {
			defer wg.Done()
			<-start
			erasureErr = svc.DeleteAccountForTest(actorCtx, erasedOwner.String())
		}()
		go func() {
			defer wg.Done()
			<-start
			tx, beginErr := db.BeginTx(context.Background(), nil)
			if beginErr != nil {
				billingErr = beginErr
				return
			}
			defer func() { _ = tx.Rollback() }()
			// Exact canonical billing lock order: users -> servers (FOR SHARE) -> bundle_boost_slots (FOR UPDATE).
			var uid uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM users WHERE id = $1 FOR UPDATE`, survivingMember).Scan(&uid); err != nil {
				billingErr = err
				return
			}
			var sid uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM servers WHERE id = $1 ORDER BY id FOR SHARE`, ownedSrv).Scan(&sid); err != nil && err != sql.ErrNoRows {
				billingErr = err
				return
			}
			var slotID uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM bundle_boost_slots WHERE id = $1 FOR UPDATE`, memberSlotID).Scan(&slotID); err != nil {
				billingErr = err
				return
			}
			billingErr = tx.Commit()
		}()

		close(start)
		wg.Wait()
		require.NoError(t, erasureErr, "iteration %d: DeleteAccountForTest failed", iter)
		require.NoError(t, billingErr, "iteration %d: concurrent billing lock order failed", iter)
	}
}

func TestDeleteAccountBillingErasure_CrossOwnedBoostSlots_NoDeadlock(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	svc := newFencedAccountService(t, db)

	for iter := 0; iter < 5; iter++ {
		userA := testdb.CreateUser(t, db)
		userB := testdb.CreateUser(t, db)

		srv1, srv2 := uuid.New(), uuid.New()
		if srv1.String() > srv2.String() {
			srv1, srv2 = srv2, srv1
		}
		// User A owns srv2 (higher UUID) and boosts srv1; User B owns srv1 (lower UUID) and boosts srv2.
		_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'srv-1', $2), ($3, 'srv-2', $4)`,
			srv1, userB, srv2, userA)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member'), ($4, $3, 'owner'), ($4, $2, 'member')`,
			srv1, userB, userA, srv2)
		require.NoError(t, err)

		for _, tc := range []struct {
			owner uuid.UUID
			srv   uuid.UUID
			tag   string
		}{
			{userA, srv1, "a"},
			{userB, srv2, "b"},
		} {
			var subID, slotID uuid.UUID
			require.NoError(t, db.QueryRow(`
				INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
				VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'stripe', NOW() + INTERVAL '30 days', $2, $3)
				RETURNING id
			`, tc.owner, "cus_cross_"+tc.tag+"_"+uuid.NewString(), "sub_cross_"+tc.tag+"_"+uuid.NewString()).Scan(&subID))
			require.NoError(t, db.QueryRow(`
				INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
				VALUES ($1, $2, 'mach1', $3, NOW())
				RETURNING id
			`, subID, tc.owner, tc.srv).Scan(&slotID))
			_, err = db.Exec(`
				INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
				VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW(), NOW() + INTERVAL '30 days')
			`, tc.srv, tc.owner, slotID)
			require.NoError(t, err)
		}

		ctxA := testdb.ActorContext(context.Background(), t, db, userA.String())
		ctxB := testdb.ActorContext(context.Background(), t, db, userB.String())
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		var errA, errB error
		go func() {
			defer wg.Done()
			<-start
			errA = svc.DeleteAccountForTest(ctxA, userA.String())
		}()
		go func() {
			defer wg.Done()
			<-start
			errB = svc.DeleteAccountForTest(ctxB, userB.String())
		}()
		close(start)
		wg.Wait()
		require.NoError(t, errA, "iteration %d: userA DeleteAccountForTest failed", iter)
		require.NoError(t, errB, "iteration %d: userB DeleteAccountForTest failed", iter)
	}
}

func TestDeleteAccountBillingErasure_ConcurrentServerDeleteLockOrder_NoDeadlock(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	svc := newFencedAccountService(t, db)

	for iter := 0; iter < 5; iter++ {
		owner := testdb.CreateUser(t, db)
		member := testdb.CreateUser(t, db)

		srvID := uuid.New()
		_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'srv-1', $2)`, srvID, owner)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member')`,
			srvID, owner, member)
		require.NoError(t, err)
		chanID := uuid.New()
		_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'general', 'text')`, chanID, srvID)
		require.NoError(t, err)

		var subID, slotID uuid.UUID
		require.NoError(t, db.QueryRow(`
			INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
			VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'stripe', NOW() + INTERVAL '30 days', $2, $3)
			RETURNING id
		`, member, "cus_srvdel_"+uuid.NewString(), "sub_srvdel_"+uuid.NewString()).Scan(&subID))
		require.NoError(t, db.QueryRow(`
			INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
			VALUES ($1, $2, 'mach1', $3, NOW())
			RETURNING id
		`, subID, member, srvID).Scan(&slotID))
		_, err = db.Exec(`
			INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
			VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW(), NOW() + INTERVAL '30 days')
		`, srvID, member, slotID)
		require.NoError(t, err)

		actorCtx := testdb.ActorContext(context.Background(), t, db, member.String())
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		var erasureErr, serverDelErr error
		go func() {
			defer wg.Done()
			<-start
			erasureErr = svc.DeleteAccountForTest(actorCtx, member.String())
		}()
		go func() {
			defer wg.Done()
			<-start
			tx, beginErr := db.BeginTx(context.Background(), nil)
			if beginErr != nil {
				serverDelErr = beginErr
				return
			}
			defer func() { _ = tx.Rollback() }()
			// DeleteServer lock order: users(owner) -> servers(srvID) FOR UPDATE -> channels(chanID) FOR UPDATE.
			var uid uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM users WHERE id = $1 FOR UPDATE`, owner).Scan(&uid); err != nil {
				serverDelErr = err
				return
			}
			var sid uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM servers WHERE id = $1 FOR UPDATE`, srvID).Scan(&sid); err != nil {
				serverDelErr = err
				return
			}
			var cid uuid.UUID
			if err := tx.QueryRow(`SELECT id FROM channels WHERE id = $1 FOR UPDATE`, chanID).Scan(&cid); err != nil {
				serverDelErr = err
				return
			}
			serverDelErr = tx.Commit()
		}()
		close(start)
		wg.Wait()
		require.NoError(t, erasureErr, "iteration %d: member DeleteAccountForTest failed", iter)
		require.NoError(t, serverDelErr, "iteration %d: DeleteServer lock order failed", iter)
	}
}

func TestDeleteAccountBillingErasure_AfterburnerContributorAndOwnerDissolution(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	owner := testdb.CreateUser(t, db)
	contrib := testdb.CreateUser(t, db)
	survivor := testdb.CreateUser(t, db)
	otherOwner := testdb.CreateUser(t, db)

	ownedSrv := uuid.New()
	otherSrv := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Owned AB', $2), ($3, 'Other AB', $4)`,
		ownedSrv, owner, otherSrv, otherOwner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member'), ($4, $5, 'owner'), ($4, $3, 'member')`,
		ownedSrv, owner, contrib, otherSrv, otherOwner)
	require.NoError(t, err)

	ownedPool := uuid.New()
	otherPool := uuid.New()
	_, err = db.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES
			($1, $2, 'mach2', 1499, 500, 'active'),
			($3, $4, 'mach2', 1499, 500, 'active')
	`, ownedPool, ownedSrv, otherPool, otherSrv)
	require.NoError(t, err)

	ownedContribPledge := uuid.New()
	contribOtherPledge := uuid.New()
	_, err = db.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_subscription_id)
		VALUES
			($1, $2, $3, 1500, 1575, 'active', 'cus_ab_surv', 'sub_ab_surv'),
			($4, $5, $6, 1500, 1575, 'active', 'cus_ab_erased_contrib', 'sub_ab_erased_contrib')
	`, ownedContribPledge, ownedPool, survivor, contribOtherPledge, otherPool, contrib)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, afterburner_pool_id, current_period_start, current_period_end)
		VALUES ($1, 'mach2', 'active', 'afterburner', $2, NOW(), NOW() + INTERVAL '30 days')
	`, ownedSrv, ownedPool)
	require.NoError(t, err)

	// 1. Erase contributor first -> billing_erasure_outbox queued for cus_ab_erased_contrib, pledge canceled.
	svc := newFencedAccountService(t, db)
	require.NoError(t, svc.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, contrib.String()), contrib.String()))
	assert.Equal(t, 1, outboxRows(t, db, "cus_ab_erased_contrib"))
	var otherPledgeState string
	require.NoError(t, db.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, contribOtherPledge).Scan(&otherPledgeState))
	assert.Equal(t, "canceled", otherPledgeState)

	// 2. Erase owner -> owned server's pool dissolved, survivor pledge canceled, cancel_sub_now queued, server_subscription canceled.
	require.NoError(t, svc.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, owner.String()), owner.String()))
	var ownedPoolState, ownedPoolReason, ownedSubStatus string
	var cancelOutboxCnt int
	require.NoError(t, db.QueryRow(`SELECT state, dissolve_reason FROM afterburner_pools WHERE id = $1`, ownedPool).Scan(&ownedPoolState, &ownedPoolReason))
	require.NoError(t, db.QueryRow(`SELECT status FROM server_subscriptions WHERE afterburner_pool_id = $1`, ownedPool).Scan(&ownedSubStatus))
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pledge_id = $1 AND action = 'cancel_sub_now'`, ownedContribPledge).Scan(&cancelOutboxCnt))
	assert.Equal(t, "dissolved", ownedPoolState)
	assert.Equal(t, "server_deleted", ownedPoolReason)
	assert.Equal(t, "canceled", ownedSubStatus)
	assert.Equal(t, 1, cancelOutboxCnt)
}
