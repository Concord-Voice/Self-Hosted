package servers_test

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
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
