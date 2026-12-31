package billing

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

const precedencePeriodEnd = int64(4102444800) // 2100-01-01, so liveness never depends on the clock

// boostedByMember returns an owner's server that a plain member has boosted
// with their bundle's Mach 2 slot.
func boostedByMember(t *testing.T, env *testEnv) (owner, member, server uuid.UUID) {
	t.Helper()
	owner = newPayer(t, env, "cus_prec_owner")
	server = createServerAndMember(t, env, owner, false)
	member = seedPrecedenceBooster(t, env, server)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, member, server).Code)
	return owner, member, server
}

// seedPrecedenceBooster adds a member holding an unassigned Mach 2 bundle slot.
func seedPrecedenceBooster(t *testing.T, env *testEnv, server uuid.UUID) uuid.UUID {
	t.Helper()
	env.Fake.seedCatalog()
	member, _ := seedBundleUser(t, env.Fake, env, "sub_prec_bundle", "cus_prec_member", PlanHypersonicMach2)
	_, err := env.DB.Exec(`UPDATE subscriptions SET current_period_end = $1 WHERE stripe_subscription_id = 'sub_prec_bundle'`,
		time.Unix(precedencePeriodEnd, 0).UTC())
	require.NoError(t, err)
	addMemberWithManageSub(t, env, server, member, false)
	return member
}

func seedPrecedenceServerSub(env *testEnv, server, payer uuid.UUID, subID, cusID, plan string) *fakeSubscription {
	sub := env.Fake.seedSubscription(subID, cusID, plan, "month", precedencePeriodEnd)
	sub.Metadata = map[string]string{
		metadataKeyServerID: server.String(), metadataKeyUserID: payer.String(),
		metadataKeyEnv: testEnvironment, PlanMetadataKey: plan,
	}
	return sub
}

func requireSubOnServer(t *testing.T, env *testEnv, subID string, server uuid.UUID) {
	t.Helper()
	var got uuid.NullUUID
	require.NoError(t, env.DB.QueryRow(`SELECT server_id FROM server_subscriptions WHERE stripe_subscription_id = $1`, subID).Scan(&got))
	assert.Equal(t, uuid.NullUUID{UUID: server, Valid: true}, got, "the paid subscription must keep its server")
	assert.Zero(t, countTable(t, env.DB, "server_billing_cancel_outbox"), "the paid subscription must not be queued for cancel")
}

func TestServerCheckout_MemberBoostDoesNotBlockOwner(t *testing.T) {
	env, tiers := newServerBillingEnv(t)
	notifier := &recordingBoostNotifier{}
	env.Svc.Seats = notifier
	owner, member, server := boostedByMember(t, env)
	base := "/api/v1/servers/" + server.String() + "/billing/"
	_, err := env.DB.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, 'precedence', $2)`, server, owner)
	require.NoError(t, err)

	w := env.call(t, http.MethodGet, base+"status", owner, server.String(), nil, env.Svc.ServerBillingStatus)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, true, decodeJSONMap(t, w)["can_setup_subscription"])

	w = env.call(t, http.MethodPost, base+"checkout-session", owner, server.String(),
		map[string]any{"plan": PlanMach3, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, entitlements.TierMach2, entitlements.ResolveServerTier(t.Context(), env.DB, server.String()),
		"opening checkout must not end the member's boost")

	seedPrecedenceServerSub(env, server, owner, "sub_prec_owner", "cus_prec_owner", PlanMach3)
	_, err = env.Svc.Reconcile(t.Context(), "sub_prec_owner", "evt_prec_owner", "customer.subscription.created")
	require.NoError(t, err)

	requireSubOnServer(t, env, "sub_prec_owner", server)
	assert.Equal(t, entitlements.TierMach3, entitlements.ResolveServerTier(t.Context(), env.DB, server.String()))
	calls := tiers.Calls()
	require.NotEmpty(t, calls)
	assert.Equal(t, entitlements.TierMach3, calls[len(calls)-1].New)

	var grace sql.NullTime
	require.NoError(t, env.DB.QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, server).Scan(&grace))
	assert.False(t, grace.Valid, "swapping one Mach source for another must not start the vanity downgrade grace")

	var assigned uuid.NullUUID
	var cooldown sql.NullTime
	require.NoError(t, env.DB.QueryRow(`SELECT assigned_server_id, cooldown_until FROM bundle_boost_slots WHERE owner_user_id = $1`, member).
		Scan(&assigned, &cooldown))
	assert.False(t, assigned.Valid, "the member's slot is free again")
	assert.False(t, cooldown.Valid, "being displaced must not start the member's cooldown")
	notifier.mu.Lock()
	assert.Len(t, notifier.events, 2, "the member hears about the assignment and the displacement")
	notifier.mu.Unlock()

	other := createServerAndMember(t, env, member, false)
	assert.Equal(t, http.StatusOK, putBoostSlot(env.Svc, member, other).Code, "the member can boost another server at once")
}

// The member's boost lands after the owner has paid but before Stripe's event is processed.
func TestServerReconcile_BoostDuringOwnerCheckoutLosesToPaidSub(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	owner := newPayer(t, env, "cus_prec_owner")
	server := createServerAndMember(t, env, owner, false)
	member := seedPrecedenceBooster(t, env, server)
	seedPrecedenceServerSub(env, server, owner, "sub_prec_owner", "cus_prec_owner", PlanMach3)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, member, server).Code)

	_, err := env.Svc.Reconcile(t.Context(), "sub_prec_owner", "", "")
	require.NoError(t, err)
	requireSubOnServer(t, env, "sub_prec_owner", server)
	assert.Equal(t, entitlements.TierMach3, entitlements.ResolveServerTier(t.Context(), env.DB, server.String()))
}

// The owner's subscription lapses, a member boosts, and then the owner pays the overdue invoice.
func TestServerReconcile_ReactivatedPaidSubDisplacesMemberBoost(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	owner := newPayer(t, env, "cus_prec_owner")
	server := createServerAndMember(t, env, owner, false)
	member := seedPrecedenceBooster(t, env, server)
	seedPrecedenceServerSub(env, server, owner, "sub_prec_owner", "cus_prec_owner", PlanMach3).Status = "unpaid"
	_, err := env.Svc.Reconcile(t.Context(), "sub_prec_owner", "", "")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, member, server).Code)

	editFakeSub(t, env.Fake, "sub_prec_owner", func(s *fakeSubscription) { s.Status = "active" })
	_, err = env.Svc.Reconcile(t.Context(), "sub_prec_owner", "", "")
	require.NoError(t, err)
	requireSubOnServer(t, env, "sub_prec_owner", server)
	assert.Equal(t, entitlements.TierMach3, entitlements.ResolveServerTier(t.Context(), env.DB, server.String()))
}

// The owner's own boost keeps the slot, so nobody pays twice for one server by accident.
func TestServerCheckout_OwnersOwnBoostStillBlocksCheckout(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	env.Fake.seedCatalog()
	owner, _ := seedBundleUser(t, env.Fake, env, "sub_prec_self", "cus_prec_self", PlanHypersonicMach1)
	server := createServerAndMember(t, env, owner, true)
	manager := newPayer(t, env, "cus_prec_mgr")
	addMemberWithManageSub(t, env, server, manager, true)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, owner, server).Code)

	for name, caller := range map[string]uuid.UUID{"owner": owner, "delegated manager": manager} {
		w := env.call(t, http.MethodPost, "/api/v1/servers/"+server.String()+"/billing/checkout-session", caller, server.String(),
			map[string]any{"plan": PlanMach3, "interval": "month"}, env.Svc.ServerCheckoutSession)
		require.Equal(t, http.StatusConflict, w.Code, name)
		assert.Equal(t, serverBillingErrActiveSub, decodeJSONMap(t, w)["code"], name)
	}
}

// A failure part-way through displacement rolls back whole, so a webhook retry finishes the job.
func TestServerReconcile_DisplacementFaultKeepsBoostAndRetries(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	owner, member, server := boostedByMember(t, env)
	seedPrecedenceServerSub(env, server, owner, "sub_prec_owner", "cus_prec_owner", PlanMach3)
	origDB := env.Svc.DB
	t.Cleanup(func() { env.Svc.DB = origDB })

	for _, match := range []string{"SELECT bundle_slot_id FROM", "UPDATE bundle_boost_slots", "UPDATE server_subscriptions"} {
		hook, wrapped := stmthook.Open(t)
		hook.Arm([]string{match}, nil, stmthook.ErrInjected)
		env.Svc.DB = wrapped
		_, err := env.Svc.Reconcile(t.Context(), "sub_prec_owner", "", "")
		require.ErrorIs(t, err, stmthook.ErrInjected, match)
		assert.Equal(t, 1, scalarInt(t, env.DB, `SELECT COUNT(*) FROM bundle_boost_slots b
			JOIN server_subscriptions ss ON ss.bundle_slot_id = b.id AND ss.server_id = b.assigned_server_id AND ss.status = 'active'
			WHERE b.owner_user_id = $1 AND b.assigned_server_id = $2`, member, server), match)
	}

	env.Svc.DB = origDB
	_, err := env.Svc.Reconcile(t.Context(), "sub_prec_owner", "", "")
	require.NoError(t, err)
	requireSubOnServer(t, env, "sub_prec_owner", server)
}

// The booster revokes while the owner's payment lands: neither deadlocks and the paid subscription still wins.
func TestServerReconcile_DisplacementRacingRevokeNoDeadlock(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	owner, member, server := boostedByMember(t, env)
	seedPrecedenceServerSub(env, server, owner, "sub_prec_owner", "cus_prec_owner", PlanMach3)

	for range 10 {
		var wg sync.WaitGroup
		var revokeCode int
		var reconcileErr error
		wg.Go(func() { revokeCode = deleteBoostSlot(env.Svc, member).Code })
		wg.Go(func() { _, reconcileErr = env.Svc.Reconcile(t.Context(), "sub_prec_owner", "", "") })
		wg.Wait()
		require.NoError(t, reconcileErr)
		require.Contains(t, []int{http.StatusNoContent, http.StatusConflict}, revokeCode)
		requireSubOnServer(t, env, "sub_prec_owner", server)

		// Reset: the owner's subscription goes away and the member boosts again.
		_, err := env.DB.Exec(`DELETE FROM server_subscriptions WHERE server_id = $1`, server)
		require.NoError(t, err)
		_, err = env.DB.Exec(`UPDATE bundle_boost_slots SET cooldown_until = NULL WHERE owner_user_id = $1`, member)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, member, server).Code)
	}
}

// The step-up gate must refuse when its check refuses or fails, never fall through to checkout or cancel.
func TestRequireServerBillingTx_RefusesAndPropagates(t *testing.T) {
	lookupErr := errors.New("lookup failed")
	for name, tc := range map[string]struct {
		allowed bool
		err     error
		want    error
	}{
		"allowed":       {allowed: true},
		"refused":       {want: errServerBillingForbidden},
		"lookup failed": {allowed: true, err: lookupErr, want: lookupErr},
	} {
		t.Run(name, func(t *testing.T) {
			var gotOwner string
			authorize := requireServerBillingTx(t.Context(), uuid.New(), uuid.New(),
				func(_ context.Context, _ *sql.Tx, _, _ uuid.UUID, ownerID string) (bool, error) {
					gotOwner = ownerID
					return tc.allowed, tc.err
				})
			assert.ErrorIs(t, authorize(nil, mfaenforce.Gate{OwnerID: "gate-owner"}), tc.want)
			assert.Equal(t, "gate-owner", gotOwner)
		})
	}
}
