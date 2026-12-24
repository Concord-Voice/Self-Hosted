package servers_test

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteServer_ClearsSubscriptionsEnqueuesStripeOutboxAndInvalidatesCache(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "delbillingowner")
	serverID := ts.CreateTestServer(t, owner.ID, "Delete Billing Server")

	// Seed a live Stripe subscription and a canceled one.
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES
			($1, $2, 'mach2', 'active', 'stripe', 'sub_del_live', 'cus_del_live', NOW() + INTERVAL '30 days'),
			($1, $2, 'mach1', 'canceled', 'stripe', 'sub_del_old', 'cus_del_live', NOW() - INTERVAL '1 day')
	`, serverID, owner.ID)
	require.NoError(t, err)

	ctx := context.Background()
	cache := entitlements.NewServerCache(ts.Redis, ts.DB)
	require.Equal(t, entitlements.TierMach2, cache.GetServerTier(ctx, serverID))

	delW := ts.DoRequest("DELETE", pathServersSlash+serverID, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, delW.Code)

	// server_id must be NULL for both rows.
	var nonNullCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_subscriptions WHERE server_id = $1`, serverID).Scan(&nonNullCount))
	assert.Zero(t, nonNullCount)

	var preservedServerID sql.NullString
	require.NoError(t, ts.DB.QueryRow(`SELECT server_id FROM server_subscriptions WHERE stripe_subscription_id = 'sub_del_live'`).Scan(&preservedServerID))
	assert.False(t, preservedServerID.Valid)

	// Only the live Stripe subscription is enqueued in server_billing_cancel_outbox.
	var outboxCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_billing_cancel_outbox WHERE stripe_subscription_id = 'sub_del_live'`).Scan(&outboxCount))
	assert.Equal(t, 1, outboxCount)
	var oldOutboxCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_billing_cancel_outbox WHERE stripe_subscription_id = 'sub_del_old'`).Scan(&oldOutboxCount))
	assert.Zero(t, oldOutboxCount)

	// Cache key was invalidated and now resolves Groundspeed.
	assert.Equal(t, entitlements.TierGroundspeed, cache.GetServerTier(ctx, serverID))
}

func TestDeleteServer_DetachesBundleBoostSlotWithoutCooldownPenalty(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "delbundleowner")
	serverID := ts.CreateTestServer(t, owner.ID, "Delete Bundle Slot Server")

	var subID, slotID string
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, 'premium', 'hypersonic_mach2', 'active', 'stripe', NOW() + INTERVAL '30 days', 'cus_del_bundle', 'sub_del_bundle')
		RETURNING id::text
	`, owner.ID).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach2', $3, NOW())
		RETURNING id::text
	`, subID, owner.ID, serverID).Scan(&slotID))
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'bundle_slot', $3, NOW(), NOW() + INTERVAL '30 days')
	`, serverID, owner.ID, slotID)
	require.NoError(t, err)

	delW := ts.DoRequest("DELETE", pathServersSlash+serverID, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, delW.Code)

	var assigned sql.NullString
	var cooldown sql.NullTime
	require.NoError(t, ts.DB.QueryRow(`SELECT assigned_server_id, cooldown_until FROM bundle_boost_slots WHERE id = $1`, slotID).Scan(&assigned, &cooldown))
	assert.False(t, assigned.Valid, "slot must be detached")
	assert.False(t, cooldown.Valid, "DeleteServer must NOT arm cooldown penalty")

	var subStatus string
	require.NoError(t, ts.DB.QueryRow(`SELECT status FROM subscriptions WHERE id = $1`, subID).Scan(&subStatus))
	assert.Equal(t, "active", subStatus, "personal bundle subscription must stay active")

	var srvSubStatus string
	require.NoError(t, ts.DB.QueryRow(`SELECT status FROM server_subscriptions WHERE bundle_slot_id = $1`, slotID).Scan(&srvSubStatus))
	assert.Equal(t, "canceled", srvSubStatus)
}

func TestDeleteServer_DissolvesAfterburnerPoolsAndEnqueuesCancelOutbox(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "delabowner")
	member := ts.CreateTestUser(t, "delabmem")
	serverID := ts.CreateTestServer(t, owner.ID, "Delete Afterburner Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	poolID := uuid.New()
	pledgeID := uuid.New()
	_, err := ts.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'active')
	`, poolID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_subscription_id)
		VALUES ($1, $2, $3, 1500, 1575, 'active', 'sub_ab_srv_del')
	`, pledgeID, poolID, member.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, afterburner_pool_id, current_period_start, current_period_end)
		VALUES ($1, 'mach2', 'active', 'afterburner', $2, NOW(), NOW() + INTERVAL '30 days')
	`, serverID, poolID)
	require.NoError(t, err)

	delW := ts.DoRequest("DELETE", pathServersSlash+serverID, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, delW.Code)

	var poolState, dissolveReason, pledgeState, srvSubStatus string
	var outboxCnt int
	require.NoError(t, ts.DB.QueryRow(`SELECT state, dissolve_reason FROM afterburner_pools WHERE id = $1`, poolID).Scan(&poolState, &dissolveReason))
	require.NoError(t, ts.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&pledgeState))
	require.NoError(t, ts.DB.QueryRow(`SELECT status FROM server_subscriptions WHERE afterburner_pool_id = $1`, poolID).Scan(&srvSubStatus))
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pledge_id = $1 AND action = 'cancel_sub_now'`, pledgeID).Scan(&outboxCnt))
	assert.Equal(t, "dissolved", poolState)
	assert.Equal(t, "server_deleted", dissolveReason)
	assert.Equal(t, "canceled", pledgeState)
	assert.Equal(t, "canceled", srvSubStatus)
	assert.Equal(t, 1, outboxCnt)
}
