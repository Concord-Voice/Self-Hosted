package entitlements_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func insertServer(t *testing.T, ts *testhelpers.TestServer) string {
	t.Helper()
	owner := insertUser(t, ts)
	return ts.CreateTestServer(t, owner, "Resolver Test Server")
}

func insertServerSub(t *testing.T, ts *testhelpers.TestServer, serverID *string, tier, status string, periodEnd *time.Time) {
	t.Helper()
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, current_period_end)
		VALUES ($1, $2, $3, 'code', $4)
	`, serverID, tier, status, periodEnd)
	require.NoError(t, err)
}

func TestResolveServerTier_LiveSubscriptions(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()

	// No subscription -> Groundspeed.
	sNone := insertServer(t, ts)
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, ts.DB, sNone))

	// Non-existent / invalid server IDs -> Groundspeed.
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, ts.DB, uuid.New().String()))
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, ts.DB, "not-a-uuid"))

	// Active, trialing, past_due with future period end resolve to their Mach tier.
	future := time.Now().Add(24 * time.Hour)
	sMach1 := insertServer(t, ts)
	insertServerSub(t, ts, &sMach1, entitlements.TierMach1, "active", &future)
	assert.Equal(t, entitlements.TierMach1, entitlements.ResolveServerTier(ctx, ts.DB, sMach1))

	sMach2 := insertServer(t, ts)
	insertServerSub(t, ts, &sMach2, entitlements.TierMach2, "trialing", &future)
	assert.Equal(t, entitlements.TierMach2, entitlements.ResolveServerTier(ctx, ts.DB, sMach2))

	sMach3 := insertServer(t, ts)
	insertServerSub(t, ts, &sMach3, entitlements.TierMach3, "past_due", nil)
	assert.Equal(t, entitlements.TierMach3, entitlements.ResolveServerTier(ctx, ts.DB, sMach3))

	// Expired period end or canceled status -> Groundspeed.
	past := time.Now().Add(-1 * time.Hour)
	sExpired := insertServer(t, ts)
	insertServerSub(t, ts, &sExpired, entitlements.TierMach2, "active", &past)
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, ts.DB, sExpired))

	sCanceled := insertServer(t, ts)
	insertServerSub(t, ts, &sCanceled, entitlements.TierMach3, "canceled", &future)
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, ts.DB, sCanceled))

	// Batch resolution returns all live tiers and fails closed for the rest.
	got := entitlements.ResolveServerTiers(ctx, ts.DB, []string{sNone, sMach1, sMach2, sMach3, sExpired, sCanceled, sMach2})
	assert.Equal(t, map[string]string{
		sNone:     entitlements.TierGroundspeed,
		sMach1:    entitlements.TierMach1,
		sMach2:    entitlements.TierMach2,
		sMach3:    entitlements.TierMach3,
		sExpired:  entitlements.TierGroundspeed,
		sCanceled: entitlements.TierGroundspeed,
	}, got)
}

func TestServerCache_CanonicalizesUUIDForInvalidation(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := entitlements.NewServerCache(ts.Redis, ts.DB)
	ctx := context.Background()

	sid := uuid.New()
	upper := strings.ToUpper(sid.String())

	require.NoError(t, cache.SetServerTier(ctx, upper, entitlements.TierMach2))
	assert.Equal(t, entitlements.TierMach2, cache.GetServerTier(ctx, sid.String()))
	assert.Equal(t, entitlements.TierMach2, cache.GetServerTier(ctx, upper))

	require.NoError(t, entitlements.OnServerTierChange(ctx, cache, nil, sid, entitlements.TierMach2, entitlements.TierGroundspeed))
	assert.Equal(t, entitlements.TierGroundspeed, cache.GetServerTier(ctx, upper))
}

func TestResolveServerTierCheckedTx_SixHourRenewalBuffer(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	owner := insertUser(t, ts)

	// Create a parent subscription + bundle_boost_slot for bundle_slot tests.
	var subID, slotID string
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, 'premium', 'hypersonic_mach2', 'active', 'stripe', NOW() + INTERVAL '30 days', 'cus_buf', 'sub_buf')
		RETURNING id::text
	`, owner).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
		VALUES ($1, $2, 'mach2')
		RETURNING id::text
	`, subID, owner).Scan(&slotID))

	// bundle_slot 2 hours past period_end -> still live within 6h renewal buffer.
	sWithin := insertServer(t, ts)
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'bundle_slot', $3, NOW() - INTERVAL '2 hours')
	`, sWithin, owner, slotID)
	require.NoError(t, err)
	tier, err := entitlements.ResolveServerTierCheckedTx(ctx, ts.DB, sWithin)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, tier)

	// bundle_slot 7 hours past period_end -> expired (Groundspeed).
	sPast := insertServer(t, ts)
	var slotID2 string
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'stripe', NOW() + INTERVAL '30 days', 'cus_buf2', 'sub_buf2')
		RETURNING id::text
	`, owner).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
		VALUES ($1, $2, 'mach1')
		RETURNING id::text
	`, subID, owner).Scan(&slotID2))
	_, err = ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW() - INTERVAL '7 hours')
	`, sPast, owner, slotID2)
	require.NoError(t, err)
	tier, err = entitlements.ResolveServerTierCheckedTx(ctx, ts.DB, sPast)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tier)

	// code source has NO 6h renewal buffer: 10 seconds past period_end -> Groundspeed.
	sCode := insertServer(t, ts)
	past := time.Now().Add(-10 * time.Second)
	insertServerSub(t, ts, &sCode, entitlements.TierMach2, "active", &past)
	tier, err = entitlements.ResolveServerTierCheckedTx(ctx, ts.DB, sCode)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tier)

	// Permanent bundle_slot (current_period_end IS NULL) resolves to mach3 in single & batch queries.
	sPerm := insertServer(t, ts)
	var permSubID, permSlotID string
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach3', 'active', 'code', NULL)
		RETURNING id::text
	`, owner).Scan(&permSubID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
		VALUES ($1, $2, 'mach3')
		RETURNING id::text
	`, permSubID, owner).Scan(&permSlotID))
	_, err = ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_end)
		VALUES ($1, $2, 'mach3', 'active', 'bundle_slot', $3, NULL)
	`, sPerm, owner, permSlotID)
	require.NoError(t, err)
	tier, err = entitlements.ResolveServerTierCheckedTx(ctx, ts.DB, sPerm)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach3, tier)
	batch := entitlements.ResolveServerTiers(ctx, ts.DB, []string{sPerm})
	assert.Equal(t, entitlements.TierMach3, batch[sPerm])
}

func TestResolveServerTierForInstanceTx_SelfHostedShortCircuits(t *testing.T) {
	ctx := context.Background()

	closedDB, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	require.NoError(t, closedDB.Close())

	for _, tc := range []struct {
		name         string
		q            entitlements.Querier
		serverID     string
		instanceType string
	}{
		{
			name:         "nil querier",
			q:            nil,
			serverID:     uuid.NewString(),
			instanceType: config.InstanceTypeSelfHosted,
		},
		{
			name:         "typed nil db",
			q:            (*sql.DB)(nil),
			serverID:     "",
			instanceType: config.InstanceTypeSelfHosted,
		},
		{
			name:         "closed db is never queried",
			q:            closedDB,
			serverID:     "not-a-uuid",
			instanceType: "  SELF-HOSTED  ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tier, resolveErr := entitlements.ResolveServerTierForInstanceTx(ctx, tc.q, tc.serverID, tc.instanceType)
			require.NoError(t, resolveErr)
			assert.Equal(t, entitlements.TierSelfHost, tier)
		})
	}
}

func TestResolveServerTierForInstanceTx_SaaSFailsClosedWithoutDB(t *testing.T) {
	ctx := context.Background()

	for _, instanceType := range []string{config.InstanceTypeSaaS, "", "unknown-instance"} {
		tier, err := entitlements.ResolveServerTierForInstanceTx(ctx, nil, uuid.NewString(), instanceType)
		require.NoError(t, err)
		assert.Equal(t, entitlements.TierGroundspeed, tier)
	}

	closedDB, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	require.NoError(t, closedDB.Close())

	tier, err := entitlements.ResolveServerTierForInstanceTx(ctx, closedDB, uuid.NewString(), config.InstanceTypeSaaS)
	require.Error(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tier)
}

func TestResolveServerTierForInstanceTx_DatabaseAndTx(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()

	sNone := insertServer(t, ts)
	sMach2 := insertServer(t, ts)
	future := time.Now().Add(24 * time.Hour)
	insertServerSub(t, ts, &sMach2, entitlements.TierMach2, "active", &future)

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })

	// Self-hosted still resolves to TierSelfHost inside a transaction even with no subscription row.
	tier, err := entitlements.ResolveServerTierForInstanceTx(ctx, tx, sNone, config.InstanceTypeSelfHosted)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierSelfHost, tier)

	// SaaS resolves live subscription row inside tx and fails closed to Groundspeed when absent.
	tier, err = entitlements.ResolveServerTierForInstanceTx(ctx, tx, sMach2, config.InstanceTypeSaaS)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, tier)

	tier, err = entitlements.ResolveServerTierForInstanceTx(ctx, tx, sNone, config.InstanceTypeSaaS)
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tier)

	// Invalid or empty server IDs fail closed to Groundspeed under SaaS.
	for _, badID := range []string{"", "not-a-uuid"} {
		tier, err = entitlements.ResolveServerTierForInstanceTx(ctx, tx, badID, config.InstanceTypeSaaS)
		require.NoError(t, err)
		assert.Equal(t, entitlements.TierGroundspeed, tier)
	}
}
