package subscriptions

import (
	"context"
	"database/sql"
	"errors"
)

// BoostSlotDTO describes the caller's included Mach boost slot on a bundled
// subscription (Hypersonic or Wing + Mach).
type BoostSlotDTO struct {
	SlotID           string  `json:"slot_id"`
	Tier             string  `json:"tier"`
	AssignedServerID *string `json:"assigned_server_id,omitempty"`
	AssignedAt       *string `json:"assigned_at,omitempty"`
	CooldownUntil    *string `json:"cooldown_until,omitempty"`
}

const boostSlotQuery = `SELECT b.id::text, b.tier, b.assigned_server_id::text, b.assigned_at, b.cooldown_until
	FROM bundle_boost_slots b
	JOIN subscriptions s ON s.id = b.subscription_id
	WHERE b.owner_user_id = $1
	  AND s.tier = 'premium'
	  AND s.plan IN (
		'hypersonic_mach1', 'hypersonic_mach2', 'hypersonic_mach3',
		'wing_mach1', 'wing_mach2', 'wing_mach3',
		'squadron4_mach1', 'squadron4_mach2', 'squadron4_mach3',
		'squadron8_mach1', 'squadron8_mach2', 'squadron8_mach3',
		'squadron12_mach1', 'squadron12_mach2', 'squadron12_mach3'
	  )
	  AND s.status IN ('active', 'trialing', 'past_due')
	  AND (
		(s.source = 'stripe' AND s.current_period_end > NOW() - INTERVAL '6 hours')
		OR (s.source = 'code' AND (s.current_period_end IS NULL OR s.current_period_end > NOW()))
	  )
	ORDER BY CASE WHEN s.source = 'stripe' THEN 0 ELSE 1 END,
	         s.current_period_end DESC NULLS FIRST,
	         s.created_at DESC,
	         s.id
	LIMIT 1`

func (h *Handler) readBoostSlot(ctx context.Context, userID string) (*BoostSlotDTO, error) {
	var slotID, tier string
	var serverID sql.NullString
	var assignedAt, cooldownUntil sql.NullTime
	err := h.db.QueryRowContext(ctx, boostSlotQuery, userID).
		Scan(&slotID, &tier, &serverID, &assignedAt, &cooldownUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &BoostSlotDTO{
		SlotID:           slotID,
		Tier:             tier,
		AssignedServerID: nullStringPtr(serverID),
		AssignedAt:       nullTimeString(assignedAt),
		CooldownUntil:    nullTimeString(cooldownUntil),
	}, nil
}
