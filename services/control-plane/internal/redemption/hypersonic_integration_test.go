package redemption_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/redemption"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantHypersonicMach1_60DaysAndStackingInvariants(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	user := ts.CreateTestUser(t, "hypersonic_user")
	userID := uuid.MustParse(user.ID)
	serverID := uuid.MustParse(ts.CreateTestServer(t, user.ID, "Boosted"))

	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())
	engine := redemption.NewEngine(ts.DB, redemption.NewCatalog(), nil)

	// Mint & redeem 60-day hypersonic_mach1 code.
	hypCodes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach1, "days": 60},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	before := time.Now()
	out, err := engine.Redeem(ctx, userID, hypCodes[0].Plaintext)
	require.NoError(t, err)
	assert.Equal(t, "Hypersonic (Mach 1) unlocked for 60 days", out.Description)

	var subID, slotID uuid.UUID
	var plan string
	var periodEnd time.Time
	require.NoError(t, ts.DB.QueryRow(`
		SELECT id, plan, current_period_end FROM subscriptions
		WHERE user_id = $1 AND source = 'code' AND status = 'active'`, userID).Scan(&subID, &plan, &periodEnd))
	assert.Equal(t, redemption.PlanHypersonicMach1, plan)
	assert.WithinDuration(t, before.AddDate(0, 0, 60), periodEnd, 15*time.Second)

	var tier string
	require.NoError(t, ts.DB.QueryRow(`
		SELECT id, tier FROM bundle_boost_slots WHERE subscription_id = $1`, subID).Scan(&slotID, &tier))
	assert.Equal(t, "mach1", tier)

	// Assign the slot to a server so stacking must extend server_subscriptions too.
	_, err = ts.DB.Exec(`UPDATE bundle_boost_slots SET assigned_server_id = $1, assigned_at = NOW() WHERE id = $2`, serverID, slotID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW(), $4)`, serverID, userID, slotID, periodEnd)
	require.NoError(t, err)

	// Stack a legacy supersonic 1-month code: plan stays hypersonic_mach1 and server sub extends.
	supCodes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"months": 1},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, userID, supCodes[0].Plaintext)
	require.NoError(t, err)

	var afterPlan string
	var afterEnd, srvEnd time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT plan, current_period_end FROM subscriptions WHERE id = $1`, subID).Scan(&afterPlan, &afterEnd))
	assert.Equal(t, redemption.PlanHypersonicMach1, afterPlan)
	assert.True(t, afterEnd.After(periodEnd.AddDate(0, 0, 27)))
	require.NoError(t, ts.DB.QueryRow(`
		SELECT current_period_end FROM server_subscriptions
		WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status = 'active'`, slotID).Scan(&srvEnd))
	assert.WithinDuration(t, afterEnd, srvEnd, time.Second)

	// Stacking hypersonic_mach1 onto an existing supersonic code upgrades plan & creates boost slot.
	user2 := ts.CreateTestUser(t, "upgrade_user")
	user2ID := uuid.MustParse(user2.ID)
	supOnly, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanSupersonic, "months": 1},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, user2ID, supOnly[0].Plaintext)
	require.NoError(t, err)

	upgCode, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach1, "days": 60},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, user2ID, upgCode[0].Plaintext)
	require.NoError(t, err)

	var upgPlan string
	var upgSubID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`SELECT id, plan FROM subscriptions WHERE user_id = $1 AND source = 'code'`, user2ID).Scan(&upgSubID, &upgPlan))
	assert.Equal(t, redemption.PlanHypersonicMach1, upgPlan)
	var gotTier sql.NullString
	require.NoError(t, ts.DB.QueryRow(`SELECT tier FROM bundle_boost_slots WHERE subscription_id = $1`, upgSubID).Scan(&gotTier))
	assert.Equal(t, "mach1", gotTier.String)
}

func TestIssueDurationValidation(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())
	_, err := issuer.Issue(context.Background(), redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"days": 60, "months": 2},
		Count:       1,
		SingleUse:   true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mutually exclusive")

	_, err = issuer.Issue(context.Background(), redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"days": 0},
		Count:       1,
		SingleUse:   true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mutually exclusive")
}

type recordingServerNotifier struct {
	calls [][3]string
}

func (r *recordingServerNotifier) OnServerTierChange(_ context.Context, serverID uuid.UUID, oldTier, newTier string) {
	r.calls = append(r.calls, [3]string{serverID.String(), oldTier, newTier})
}

func TestGrantHypersonicMach1_NotifiesServerTierChangeOnLapsedExtend(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	user := ts.CreateTestUser(t, "lapsed_hyp_user")
	userID := uuid.MustParse(user.ID)
	serverID := uuid.MustParse(ts.CreateTestServer(t, user.ID, "Lapsed Boosted"))

	// Seed an unswept code subscription + assigned bundle_slot that lapsed >6h ago.
	lapsedEnd := time.Now().Add(-12 * time.Hour)
	var subID, slotID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'code', $2)
		RETURNING id`, userID, lapsedEnd).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach1', $3, NOW() - INTERVAL '30 days')
		RETURNING id`, subID, userID, serverID).Scan(&slotID))
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW() - INTERVAL '30 days', $4)`, serverID, userID, slotID, lapsedEnd)
	require.NoError(t, err)

	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())
	srvNotifier := &recordingServerNotifier{}
	engine := redemption.NewEngine(ts.DB, redemption.NewCatalog(), nil)
	engine.SetServerNotifier(srvNotifier)

	codes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach1, "days": 60},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, userID, codes[0].Plaintext)
	require.NoError(t, err)

	require.Len(t, srvNotifier.calls, 1)
	assert.Equal(t, [3]string{serverID.String(), "groundspeed", "mach1"}, srvNotifier.calls[0])
}

func TestGrantPermanentHypersonicMach3_StackingAndValidation(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	user := ts.CreateTestUser(t, "perm_mach3_user")
	userID := uuid.MustParse(user.ID)

	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())
	engine := redemption.NewEngine(ts.DB, redemption.NewCatalog(), nil)

	// Validation: permanent cannot be non-single-use or combined with months/days.
	_, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach3, "permanent": true},
		Count:       1,
		SingleUse:   false,
		ExpiresAt:   func() *time.Time { exp := time.Now().Add(24 * time.Hour); return &exp }(),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "single_use=true")

	_, err = issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach3, "permanent": true, "months": 1},
		Count:       1,
		SingleUse:   true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "permanent grants cannot be combined")

	_, err = issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach3, "permanent": "yes"},
		Count:       1,
		SingleUse:   true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "boolean")

	// Mint and redeem permanent hypersonic_mach3 code.
	codes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach3, "permanent": true},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	out, err := engine.Redeem(ctx, userID, codes[0].Plaintext)
	require.NoError(t, err)
	assert.Equal(t, "Permanent Hypersonic (Mach 3) unlocked", out.Description)

	var subID uuid.UUID
	var plan string
	var periodEnd sql.NullTime
	require.NoError(t, ts.DB.QueryRow(`
		SELECT id, plan, current_period_end FROM subscriptions
		WHERE user_id = $1 AND source = 'code' AND status = 'active'`, userID).Scan(&subID, &plan, &periodEnd))
	assert.Equal(t, redemption.PlanHypersonicMach3, plan)
	assert.False(t, periodEnd.Valid, "permanent grant must have NULL current_period_end")

	var slotTier string
	require.NoError(t, ts.DB.QueryRow(`SELECT tier FROM bundle_boost_slots WHERE subscription_id = $1`, subID).Scan(&slotTier))
	assert.Equal(t, "mach3", slotTier)

	// Stacking a lower-tier timed code preserves hypersonic_mach3 AND permanent NULL period end.
	lowerCodes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:   redemption.GrantPremiumSubscription,
		GrantParams: map[string]any{"plan": redemption.PlanHypersonicMach1, "days": 30},
		Count:       1,
		SingleUse:   true,
		Context:     redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	_, err = engine.Redeem(ctx, userID, lowerCodes[0].Plaintext)
	require.NoError(t, err)

	require.NoError(t, ts.DB.QueryRow(`SELECT plan, current_period_end FROM subscriptions WHERE id = $1`, subID).Scan(&plan, &periodEnd))
	assert.Equal(t, redemption.PlanHypersonicMach3, plan)
	assert.False(t, periodEnd.Valid, "stacking a timed code must not downgrade a permanent grant")
}
