package redemption

import (
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDaysFromParams(t *testing.T) {
	assert.Equal(t, 0, daysFromParams(nil))
	assert.Equal(t, 0, daysFromParams(map[string]any{}))
	assert.Equal(t, 60, daysFromParams(map[string]any{"days": json.Number("60")}))
	assert.Equal(t, 30, daysFromParams(map[string]any{"days": float64(30)}))
	assert.Equal(t, 7, daysFromParams(map[string]any{"days": int(7)}))
	assert.Equal(t, 0, daysFromParams(map[string]any{"days": float64(1.5)}))
	assert.Equal(t, 0, daysFromParams(map[string]any{"days": json.Number("not-a-number")}))
	assert.Equal(t, 0, daysFromParams(map[string]any{"days": 0}))
	assert.Equal(t, 0, daysFromParams(map[string]any{"days": -5}))
	assert.Equal(t, 0, daysFromParams(map[string]any{"days": "bad"}))
	assert.Equal(t, maxPremiumDays, daysFromParams(map[string]any{"days": maxPremiumDays + 10}))
}

func TestPlanHelpersAndDescriptions(t *testing.T) {
	assert.Equal(t, "mach1", includedMachTierForPlan(PlanHypersonicMach1))
	assert.Equal(t, "mach3", includedMachTierForPlan(PlanHypersonicMach3))
	assert.Equal(t, "", includedMachTierForPlan(PlanSupersonic))
	assert.Equal(t, "", includedMachTierForPlan(PlanWing))

	assert.Equal(t, PlanHypersonicMach1, resolveEffectivePlan(PlanHypersonicMach1, false, sql.NullString{}))
	assert.Equal(t, PlanHypersonicMach1, resolveEffectivePlan(PlanSupersonic, true, sql.NullString{String: PlanHypersonicMach1, Valid: true}))
	assert.Equal(t, PlanHypersonicMach3, resolveEffectivePlan(PlanHypersonicMach1, true, sql.NullString{String: PlanHypersonicMach3, Valid: true}))
	assert.Equal(t, PlanWing, resolveEffectivePlan(PlanWing, true, sql.NullString{String: PlanSupersonic, Valid: true}))

	assert.Equal(t, "Permanent Hypersonic (Mach 3) unlocked", formatPremiumGrantDescription(PlanHypersonicMach3, true, 0, 0))
	assert.Equal(t, "Permanent Supersonic unlocked", formatPremiumGrantDescription(PlanSupersonic, true, 0, 0))
	assert.Equal(t, "Hypersonic (Mach 1) unlocked for 1 day", formatPremiumGrantDescription(PlanHypersonicMach1, false, 1, 1))
	assert.Equal(t, "Hypersonic (Mach 1) unlocked for 60 days", formatPremiumGrantDescription(PlanHypersonicMach1, false, 60, 1))
	assert.Equal(t, "Hypersonic (Mach 1) unlocked for 1 month", formatPremiumGrantDescription(PlanHypersonicMach1, false, 0, 1))
	assert.Equal(t, "Hypersonic (Mach 1) unlocked for 3 months", formatPremiumGrantDescription(PlanHypersonicMach1, false, 0, 3))
	assert.Equal(t, "Premium unlocked for 1 day", formatPremiumGrantDescription(PlanWing, false, 1, 1))
	assert.Equal(t, "Premium unlocked for 30 days", formatPremiumGrantDescription(PlanWing, false, 30, 1))
	assert.Equal(t, "Premium unlocked for 1 month", formatPremiumGrantDescription(PlanSupersonic, false, 0, 1))
	assert.Equal(t, "Premium unlocked for 12 months", formatPremiumGrantDescription(PlanSupersonic, false, 0, 12))

	require.Error(t, validateDurationParams(map[string]any{"days": 1, "months": 1}))
	require.Error(t, validateDurationParams(map[string]any{"days": 0}))
	require.NoError(t, validateDurationParams(nil))

	perm, err := validatePermanentParams(map[string]any{"permanent": true})
	require.NoError(t, err)
	assert.True(t, perm)
	_, err = validatePermanentParams(map[string]any{"permanent": true, "days": 30})
	require.Error(t, err)
	_, err = validatePermanentParams(map[string]any{"permanent": true, "months": 12})
	require.Error(t, err)
	_, err = validatePermanentParams(map[string]any{"permanent": "yes"})
	require.Error(t, err)
}
