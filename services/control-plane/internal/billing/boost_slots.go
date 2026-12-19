package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
)

const (
	// EventBoostSlotUpdated is the user-scoped WebSocket event emitted when a
	// subscriber assigns, moves, or revokes their included Mach boost slot.
	EventBoostSlotUpdated = "subscription_boost_slot_updated"

	boostSlotCooldownDuration = 72 * time.Hour
	boostSlotMaxBody          = 1 << 10

	boostSlotErrNoSlot          = "no_boost_slot"
	boostSlotErrNotMember       = "not_server_member"
	boostSlotErrAlreadyBoosted  = "server_already_boosted"
	boostSlotErrCooldown        = "boost_cooldown"
	boostSlotErrUnassigned      = "slot_unassigned"
	boostSlotErrServerNotFound  = "server_not_found"
)

type boostSlotAssignRequest struct {
	ServerID string `json:"server_id"`
}

type boostSlotDTO struct {
	SlotID           string  `json:"slot_id"`
	Tier             string  `json:"tier"`
	AssignedServerID *string `json:"assigned_server_id,omitempty"`
	AssignedAt       *string `json:"assigned_at,omitempty"`
	CooldownUntil    *string `json:"cooldown_until,omitempty"`
}

type boostSlotRow struct {
	slotID           uuid.UUID
	subscriptionID   uuid.UUID
	stripeSubID      string
	ownerUserID      uuid.UUID
	tier             string
	assignedServerID uuid.NullUUID
	assignedAt       sql.NullTime
	cooldownUntil    sql.NullTime
	periodEnd        time.Time
	subStatus        string
}

func (r boostSlotRow) dto() boostSlotDTO {
	d := boostSlotDTO{
		SlotID: r.slotID.String(),
		Tier:   r.tier,
	}
	if r.assignedServerID.Valid {
		s := r.assignedServerID.UUID.String()
		d.AssignedServerID = &s
	}
	if r.assignedAt.Valid {
		s := r.assignedAt.Time.UTC().Format(time.RFC3339)
		d.AssignedAt = &s
	}
	if r.cooldownUntil.Valid {
		s := r.cooldownUntil.Time.UTC().Format(time.RFC3339)
		d.CooldownUntil = &s
	}
	return d
}

// lockBoostSlotServers locks the given non-nil server IDs in ascending UUID
// order (FOR SHARE) to satisfy the canonical users -> servers lock order.
func lockBoostSlotServers(ctx context.Context, tx *sql.Tx, serverIDs ...uuid.UUID) (map[uuid.UUID]bool, error) {
	seen := make(map[uuid.UUID]bool, len(serverIDs))
	unique := make([]uuid.UUID, 0, len(serverIDs))
	for _, id := range serverIDs {
		if id != uuid.Nil && !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	if len(unique) == 0 {
		return map[uuid.UUID]bool{}, nil
	}
	sort.Slice(unique, func(i, j int) bool { return unique[i].String() < unique[j].String() })
	rows, err := tx.QueryContext(ctx, `SELECT id FROM servers WHERE id = ANY($1::uuid[]) ORDER BY id FOR SHARE`, pq.Array(unique))
	if err != nil {
		return nil, fmt.Errorf("billing: boost slot: lock servers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	present := make(map[uuid.UUID]bool, len(unique))
	for rows.Next() {
		var id uuid.UUID
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, fmt.Errorf("billing: boost slot: scan locked server: %w", scanErr)
		}
		present[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("billing: boost slot: iterate locked servers: %w", err)
	}
	return present, nil
}

// reconcileBoostSlot keeps bundle_boost_slots and its linked
// server_subscriptions (source='bundle_slot') row synchronized with the parent
// subscription inside Reconcile's transaction. Caller holds the subscription
// advisory lock, payer users lock, and any existing assigned server FOR SHARE.
func (s *Service) reconcileBoostSlot(ctx context.Context, tx *sql.Tx, in reconcileInput, out *reconcileOutcome) error {
	var subUUID uuid.UUID
	var ownerID uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT id, user_id FROM subscriptions WHERE stripe_subscription_id = $1`, in.subID).
		Scan(&subUUID, &ownerID); err != nil {
		return fmt.Errorf("billing: boost slot: read subscription id: %w", err)
	}

	machTier := ""
	if in.fields.Plan.Valid && in.fields.Malformed == "" && !isTerminalStatus(in.fields.Status) {
		machTier = includedMachTier(in.fields.Plan.String)
	}

	var slotID uuid.UUID
	var assignedServer uuid.NullUUID
	err := tx.QueryRowContext(ctx, `
		SELECT id, assigned_server_id
		FROM bundle_boost_slots
		WHERE subscription_id = $1
		FOR UPDATE
	`, subUUID).Scan(&slotID, &assignedServer)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("billing: boost slot: read slot: %w", err)
	}
	slotExists := err == nil

	// Non-boost plan or terminal subscription: revoke any assigned boost.
	if machTier == "" {
		if !slotExists {
			return nil
		}
		return s.detachBoostSlotTx(ctx, tx, slotID, assignedServer, out)
	}

	if !slotExists {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
			VALUES ($1, $2, $3)
			ON CONFLICT (subscription_id) DO UPDATE SET
				tier = EXCLUDED.tier,
				updated_at = NOW()
		`, subUUID, ownerID, machTier)
		if err != nil {
			return fmt.Errorf("billing: boost slot: upsert slot: %w", err)
		}
		return nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		SET tier = $2, updated_at = NOW()
		WHERE id = $1
	`, slotID, machTier); err != nil {
		return fmt.Errorf("billing: boost slot: update tier: %w", err)
	}

	if !assignedServer.Valid {
		return nil
	}
	return s.syncBoostSlotServerSubTx(ctx, tx, slotID, assignedServer, machTier, in, out)
}

func (s *Service) syncBoostSlotServerSubTx(
	ctx context.Context, tx *sql.Tx, slotID uuid.UUID, assignedServer uuid.NullUUID, machTier string, in reconcileInput, out *reconcileOutcome,
) error {
	serverID := assignedServer.UUID
	before, err := resolveServerTierTx(ctx, tx, serverID)
	if err != nil {
		return fmt.Errorf("billing: boost slot: resolve server tier before: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT sp_boost_slot_sync`); err != nil {
		return fmt.Errorf("billing: boost slot: savepoint: %w", err)
	}
	_, execErr := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET tier = $2,
		    status = $3,
		    current_period_end = $4,
		    updated_at = NOW()
		WHERE bundle_slot_id = $1
		  AND source = 'bundle_slot'
		  AND status IN ('active', 'trialing', 'past_due', 'paused', 'unpaid')
	`, slotID, machTier, in.fields.Status, in.fields.PeriodEnd)
	if execErr != nil {
		var pqErr *pq.Error
		if errors.As(execErr, &pqErr) && pqErr.Code == "23505" {
			if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT sp_boost_slot_sync`); rbErr != nil {
				return fmt.Errorf("billing: boost slot: rollback savepoint: %w", rbErr)
			}
			if _, relErr := tx.ExecContext(ctx, `RELEASE SAVEPOINT sp_boost_slot_sync`); relErr != nil {
				return fmt.Errorf("billing: boost slot: release savepoint: %w", relErr)
			}
			return s.detachBoostSlotTx(ctx, tx, slotID, assignedServer, out)
		}
		return fmt.Errorf("billing: boost slot: sync server_subscription: %w", execErr)
	}
	if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT sp_boost_slot_sync`); err != nil {
		return fmt.Errorf("billing: boost slot: release savepoint: %w", err)
	}
	after, err := resolveServerTierTx(ctx, tx, serverID)
	if err != nil {
		return fmt.Errorf("billing: boost slot: resolve server tier after: %w", err)
	}
	if before != after {
		if err := syncVanityInviteGraceTx(ctx, tx, serverID, before, after); err != nil {
			return fmt.Errorf("billing: boost slot: sync vanity grace: %w", err)
		}
		out.serverID = serverID
		out.serverBefore = before
		out.serverAfter = after
	}
	return nil
}

func (s *Service) detachBoostSlotTx(ctx context.Context, tx *sql.Tx, slotID uuid.UUID, assignedServer uuid.NullUUID, out *reconcileOutcome) error {
	var before string
	if assignedServer.Valid {
		var err error
		if before, err = resolveServerTierTx(ctx, tx, assignedServer.UUID); err != nil {
			return fmt.Errorf("billing: boost slot: resolve before detach: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		SET assigned_server_id = NULL,
		    requested_by_user_id = NULL,
		    updated_at = NOW()
		WHERE id = $1
	`, slotID); err != nil {
		return fmt.Errorf("billing: boost slot: clear assignment: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL,
		    status = 'canceled',
		    updated_at = NOW()
		WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status <> 'canceled'
	`, slotID); err != nil {
		return fmt.Errorf("billing: boost slot: cancel linked server_subscription: %w", err)
	}
	if assignedServer.Valid {
		after, err := resolveServerTierTx(ctx, tx, assignedServer.UUID)
		if err != nil {
			return fmt.Errorf("billing: boost slot: resolve after detach: %w", err)
		}
		if before != after {
			if err := syncVanityInviteGraceTx(ctx, tx, assignedServer.UUID, before, after); err != nil {
				return fmt.Errorf("billing: boost slot: sync vanity grace on detach: %w", err)
			}
			out.serverID = assignedServer.UUID
			out.serverBefore = before
			out.serverAfter = after
		}
	}
	return nil
}

const (
	loadCallerBoostSlotSQL = `
		SELECT b.id, b.subscription_id, s.stripe_subscription_id, b.owner_user_id, b.tier,
		       b.assigned_server_id, b.assigned_at, b.cooldown_until, s.current_period_end, s.status
		FROM bundle_boost_slots b
		JOIN subscriptions s ON s.id = b.subscription_id
		WHERE b.owner_user_id = $1
		  AND s.source = 'stripe'
		  AND s.tier = 'premium'
		  AND s.plan IN (
			'hypersonic_mach1', 'hypersonic_mach2', 'hypersonic_mach3',
			'wing_mach1', 'wing_mach2', 'wing_mach3',
			'squadron4_mach1', 'squadron4_mach2', 'squadron4_mach3',
			'squadron8_mach1', 'squadron8_mach2', 'squadron8_mach3',
			'squadron12_mach1', 'squadron12_mach2', 'squadron12_mach3'
		  )
		  AND s.status IN ('active', 'trialing', 'past_due')
		  AND s.current_period_end > NOW() - INTERVAL '6 hours'
		ORDER BY s.current_period_end DESC, s.created_at DESC, s.id
		LIMIT 1`

	lockCallerBoostSlotSQL = `
		SELECT b.id, b.subscription_id, s.stripe_subscription_id, b.owner_user_id, b.tier,
		       b.assigned_server_id, b.assigned_at, b.cooldown_until, s.current_period_end, s.status
		FROM bundle_boost_slots b
		JOIN subscriptions s ON s.id = b.subscription_id
		WHERE b.id = $1 AND b.owner_user_id = $2
		  AND s.source = 'stripe'
		  AND s.tier = 'premium'
		  AND s.plan IN (
			'hypersonic_mach1', 'hypersonic_mach2', 'hypersonic_mach3',
			'wing_mach1', 'wing_mach2', 'wing_mach3',
			'squadron4_mach1', 'squadron4_mach2', 'squadron4_mach3',
			'squadron8_mach1', 'squadron8_mach2', 'squadron8_mach3',
			'squadron12_mach1', 'squadron12_mach2', 'squadron12_mach3'
		  )
		  AND s.status IN ('active', 'trialing', 'past_due')
		  AND s.current_period_end > NOW() - INTERVAL '6 hours'
		FOR UPDATE OF b`
)

// AssignBoostSlotServer handles PUT /api/v1/billing/boost-slot/server.
func (s *Service) AssignBoostSlotServer(c *gin.Context) {
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}
	targetServerID, ok := parseBoostSlotAssignServerID(c)
	if !ok {
		return
	}

	ctx := c.Request.Context()
	slot, ok := s.preflightBoostSlotAssign(ctx, c, userID, targetServerID)
	if !ok {
		return
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		s.Log.Error("billing: boost slot begin failed", logKeyUserID, userID.String(), logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return
	}
	defer func() { _ = tx.Rollback() }()

	updated, ok := s.lockAndVerifyBoostSlotAssignTx(ctx, c, tx, slot, userID, targetServerID)
	if !ok {
		return
	}
	if updated.assignedServerID.Valid && updated.assignedServerID.UUID == targetServerID {
		c.JSON(http.StatusOK, gin.H{"slot": updated.dto()})
		return
	}

	now := s.now()
	if updated.cooldownUntil.Valid && updated.cooldownUntil.Time.After(now) {
		c.JSON(http.StatusConflict, gin.H{
			"error":        boostSlotErrCooldown,
			"available_at": updated.cooldownUntil.Time.UTC().Format(time.RFC3339),
		})
		return
	}

	moveOut, ok := s.applyBoostSlotAssignTx(ctx, c, tx, userID, targetServerID, &updated, now)
	if !ok {
		return
	}
	if err := tx.Commit(); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return
	}

	s.publishBoostSlotAssignEvents(ctx, updated.stripeSubID, userID, targetServerID, updated, moveOut)
	c.JSON(http.StatusOK, gin.H{"slot": updated.dto()})
}

func parseBoostSlotAssignServerID(c *gin.Context) (uuid.UUID, bool) {
	var targetServerID uuid.UUID
	_, ok := bindStrictJSON(c, boostSlotMaxBody, func(r boostSlotAssignRequest) bool {
		parsed, parseErr := uuid.Parse(r.ServerID)
		if parseErr != nil || parsed == uuid.Nil {
			return false
		}
		targetServerID = parsed
		return true
	})
	return targetServerID, ok
}

func (s *Service) publishBoostSlotAssignEvents(ctx context.Context, stripeSubID string, userID, targetServerID uuid.UUID, updated boostSlotRow, moveOut boostSlotAssignOutcome) {
	if moveOut.oldServerID != uuid.Nil && moveOut.oldBefore != moveOut.oldAfter {
		s.pushServerTier(ctx, stripeSubID, moveOut.oldServerID, moveOut.oldBefore, moveOut.oldAfter)
	}
	if moveOut.newBefore != moveOut.newAfter {
		s.pushServerTier(ctx, stripeSubID, targetServerID, moveOut.newBefore, moveOut.newAfter)
	}
	s.notifyBoostSlot(ctx, userID, updated.dto())
}

type boostSlotAssignOutcome struct {
	oldServerID         uuid.UUID
	oldBefore, oldAfter string
	newBefore, newAfter string
}

func (s *Service) preflightBoostSlotAssign(ctx context.Context, c *gin.Context, userID, targetServerID uuid.UUID) (boostSlotRow, bool) {
	slot, err := s.loadCallerBoostSlotUnlocked(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			abortWebhook(c, http.StatusNotFound, boostSlotErrNoSlot)
			return boostSlotRow{}, false
		}
		s.Log.Error("billing: boost slot lookup failed", logKeyUserID, userID.String(), logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	var isMember bool
	if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		targetServerID, userID).Scan(&isMember); err != nil {
		s.Log.Error("billing: boost slot membership check failed", logKeyUserID, userID.String(), logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if !isMember {
		abortWebhook(c, http.StatusForbidden, boostSlotErrNotMember)
		return boostSlotRow{}, false
	}
	return slot, true
}

func (s *Service) lockAndVerifyBoostSlotAssignTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, slot boostSlotRow, userID, targetServerID uuid.UUID,
) (boostSlotRow, bool) {
	if _, err := tx.ExecContext(ctx, seatAdvisoryLockSQL, slot.stripeSubID); err != nil {
		s.Log.Error("billing: boost slot advisory lock failed", logKeyUserID, userID.String(), logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if _, err := lockUsersAsc(ctx, tx, []uuid.UUID{userID}); err != nil {
		s.Log.Error("billing: boost slot lock user failed", logKeyUserID, userID.String(), logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	var lockedAssigned uuid.NullUUID
	if err := tx.QueryRowContext(ctx, `SELECT assigned_server_id FROM bundle_boost_slots WHERE id = $1`, slot.slotID).
		Scan(&lockedAssigned); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			abortWebhook(c, http.StatusNotFound, boostSlotErrNoSlot)
			return boostSlotRow{}, false
		}
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	present, err := lockBoostSlotServers(ctx, tx, lockedAssigned.UUID, targetServerID)
	if err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if !present[targetServerID] {
		abortWebhook(c, http.StatusNotFound, boostSlotErrServerNotFound)
		return boostSlotRow{}, false
	}
	updated, err := loadLockedBoostSlotTx(ctx, tx, slot.slotID, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			abortWebhook(c, http.StatusNotFound, boostSlotErrNoSlot)
			return boostSlotRow{}, false
		}
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	var isMember bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		targetServerID, userID).Scan(&isMember); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if !isMember {
		abortWebhook(c, http.StatusForbidden, boostSlotErrNotMember)
		return boostSlotRow{}, false
	}
	return updated, true
}

func (s *Service) applyBoostSlotAssignTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, userID, targetServerID uuid.UUID, updated *boostSlotRow, now time.Time,
) (boostSlotAssignOutcome, bool) {
	var out boostSlotAssignOutcome
	armCooldown := updated.assignedServerID.Valid
	if updated.assignedServerID.Valid {
		out.oldServerID = updated.assignedServerID.UUID
		before, after, err := detachSlotServerBeforeMoveTx(ctx, tx, updated.slotID, out.oldServerID)
		if err != nil {
			abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
			return boostSlotAssignOutcome{}, false
		}
		out.oldBefore, out.oldAfter = before, after
	}

	newBefore, err := resolveServerTierTx(ctx, tx, targetServerID)
	if err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotAssignOutcome{}, false
	}
	out.newBefore = newBefore

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO server_subscriptions
			(server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, $3, $4, 'bundle_slot', $5, NOW(), $6)
	`, targetServerID, userID, updated.tier, updated.subStatus, updated.slotID, updated.periodEnd); err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			abortWebhook(c, http.StatusConflict, boostSlotErrAlreadyBoosted)
			return boostSlotAssignOutcome{}, false
		}
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotAssignOutcome{}, false
	}

	nextCooldown := updated.cooldownUntil
	if armCooldown {
		nextCooldown = sql.NullTime{Time: now.Add(boostSlotCooldownDuration), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		SET assigned_server_id = $2,
		    requested_by_user_id = NULL,
		    assigned_at = $3,
		    cooldown_until = $4,
		    updated_at = NOW()
		WHERE id = $1
	`, updated.slotID, targetServerID, now, nextCooldown); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotAssignOutcome{}, false
	}

	newAfter, err := resolveServerTierTx(ctx, tx, targetServerID)
	if err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotAssignOutcome{}, false
	}
	if out.newBefore != newAfter {
		if err := syncVanityInviteGraceTx(ctx, tx, targetServerID, out.newBefore, newAfter); err != nil {
			abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
			return boostSlotAssignOutcome{}, false
		}
	}
	out.newAfter = newAfter
	updated.assignedServerID = uuid.NullUUID{UUID: targetServerID, Valid: true}
	updated.assignedAt = sql.NullTime{Time: now, Valid: true}
	updated.cooldownUntil = nextCooldown
	return out, true
}

func detachSlotServerBeforeMoveTx(ctx context.Context, tx *sql.Tx, slotID, oldServerID uuid.UUID) (before, after string, err error) {
	if before, err = resolveServerTierTx(ctx, tx, oldServerID); err != nil {
		return "", "", err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL, status = 'canceled', updated_at = NOW()
		WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status <> 'canceled'
	`, slotID); err != nil {
		return "", "", err
	}
	if after, err = resolveServerTierTx(ctx, tx, oldServerID); err != nil {
		return "", "", err
	}
	if before != after {
		if err := syncVanityInviteGraceTx(ctx, tx, oldServerID, before, after); err != nil {
			return "", "", err
		}
	}
	return before, after, nil
}

// RevokeBoostSlotServer handles DELETE /api/v1/billing/boost-slot/server.
func (s *Service) RevokeBoostSlotServer(c *gin.Context) {
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return
	}
	ctx := c.Request.Context()
	slot, err := s.loadCallerBoostSlotUnlocked(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			abortWebhook(c, http.StatusNotFound, boostSlotErrNoSlot)
			return
		}
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return
	}
	defer func() { _ = tx.Rollback() }()

	current, ok := s.lockBoostSlotForRevokeTx(ctx, c, tx, slot, userID)
	if !ok {
		return
	}
	serverID := current.assignedServerID.UUID
	before, after, cooldownUntil, ok := s.applyBoostSlotRevokeTx(ctx, c, tx, current.slotID, serverID, current.cooldownUntil)
	if !ok {
		return
	}
	if err := tx.Commit(); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return
	}

	current.assignedServerID = uuid.NullUUID{}
	current.cooldownUntil = sql.NullTime{Time: cooldownUntil, Valid: true}
	if before != after {
		s.pushServerTier(ctx, current.stripeSubID, serverID, before, after)
	}
	s.notifyBoostSlot(ctx, userID, current.dto())
	c.Status(http.StatusNoContent)
}

func (s *Service) lockBoostSlotForRevokeTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, slot boostSlotRow, userID uuid.UUID,
) (boostSlotRow, bool) {
	if _, err := tx.ExecContext(ctx, seatAdvisoryLockSQL, slot.stripeSubID); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if _, err := lockUsersAsc(ctx, tx, []uuid.UUID{userID}); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	var lockedAssigned uuid.NullUUID
	if err := tx.QueryRowContext(ctx, `SELECT assigned_server_id FROM bundle_boost_slots WHERE id = $1`, slot.slotID).
		Scan(&lockedAssigned); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			abortWebhook(c, http.StatusNotFound, boostSlotErrNoSlot)
			return boostSlotRow{}, false
		}
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if lockedAssigned.Valid {
		if _, err := lockBoostSlotServers(ctx, tx, lockedAssigned.UUID); err != nil {
			abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
			return boostSlotRow{}, false
		}
	}
	current, err := loadLockedBoostSlotTx(ctx, tx, slot.slotID, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			abortWebhook(c, http.StatusNotFound, boostSlotErrNoSlot)
			return boostSlotRow{}, false
		}
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return boostSlotRow{}, false
	}
	if !current.assignedServerID.Valid {
		abortWebhook(c, http.StatusConflict, boostSlotErrUnassigned)
		return boostSlotRow{}, false
	}
	return current, true
}

func (s *Service) applyBoostSlotRevokeTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, slotID, serverID uuid.UUID, existingCooldown sql.NullTime,
) (before, after string, cooldownUntil time.Time, ok bool) {
	var err error
	if before, err = resolveServerTierTx(ctx, tx, serverID); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return "", "", time.Time{}, false
	}
	cooldownUntil = s.now().Add(boostSlotCooldownDuration)
	if existingCooldown.Valid && existingCooldown.Time.After(cooldownUntil) {
		cooldownUntil = existingCooldown.Time
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		SET assigned_server_id = NULL,
		    requested_by_user_id = NULL,
		    cooldown_until = $2,
		    updated_at = NOW()
		WHERE id = $1
	`, slotID, cooldownUntil); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return "", "", time.Time{}, false
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL, status = 'canceled', updated_at = NOW()
		WHERE bundle_slot_id = $1 AND source = 'bundle_slot' AND status <> 'canceled'
	`, slotID); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return "", "", time.Time{}, false
	}
	if after, err = resolveServerTierTx(ctx, tx, serverID); err != nil {
		abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
		return "", "", time.Time{}, false
	}
	if before != after {
		if err := syncVanityInviteGraceTx(ctx, tx, serverID, before, after); err != nil {
			abortWebhook(c, http.StatusServiceUnavailable, "boost_slot_unavailable")
			return "", "", time.Time{}, false
		}
	}
	return before, after, cooldownUntil, true
}

func loadLockedBoostSlotTx(ctx context.Context, tx *sql.Tx, slotID, userID uuid.UUID) (boostSlotRow, error) {
	var r boostSlotRow
	err := tx.QueryRowContext(ctx, lockCallerBoostSlotSQL, slotID, userID).Scan(
		&r.slotID, &r.subscriptionID, &r.stripeSubID, &r.ownerUserID, &r.tier,
		&r.assignedServerID, &r.assignedAt, &r.cooldownUntil, &r.periodEnd, &r.subStatus,
	)
	return r, err
}

func (s *Service) loadCallerBoostSlotUnlocked(ctx context.Context, userID uuid.UUID) (boostSlotRow, error) {
	var r boostSlotRow
	err := s.DB.QueryRowContext(ctx, loadCallerBoostSlotSQL, userID).Scan(
		&r.slotID, &r.subscriptionID, &r.stripeSubID, &r.ownerUserID, &r.tier,
		&r.assignedServerID, &r.assignedAt, &r.cooldownUntil, &r.periodEnd, &r.subStatus,
	)
	return r, err
}

func (s *Service) notifyBoostSlot(ctx context.Context, userID uuid.UUID, dto boostSlotDTO) {
	if s.Seats == nil {
		return
	}
	payload := map[string]any{
		"slot_id": dto.SlotID,
		"tier":    dto.Tier,
	}
	if dto.AssignedServerID != nil {
		payload["assigned_server_id"] = *dto.AssignedServerID
	}
	if dto.CooldownUntil != nil {
		payload["cooldown_until"] = *dto.CooldownUntil
	}
	notifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if !s.Seats.NotifySeat(notifyCtx, userID, EventBoostSlotUpdated, payload) && s.Log != nil {
		s.Log.Warn("billing: boost slot notification dropped", logKeyUserID, userID.String())
	}
}

// ErasedBoostSlot names a server whose bundle boost slot was detached by account erasure.
type ErasedBoostSlot struct {
	ServerID uuid.UUID
	OldTier  string
}

// OnBoostSlotsErased invalidates server caches and pushes server_tier_changed
// after deleteAccountTx detaches an erased subscriber's bundle boost slots.
func (s *Service) OnBoostSlotsErased(ctx context.Context, slots []ErasedBoostSlot) {
	for _, sl := range slots {
		newTier := entitlements.ResolveServerTier(ctx, s.DB, sl.ServerID.String())
		if sl.OldTier != newTier {
			s.pushServerTier(ctx, "", sl.ServerID, sl.OldTier, newTier)
		}
	}
}
