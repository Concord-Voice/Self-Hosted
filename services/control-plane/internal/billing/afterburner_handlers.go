package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

const (
	afterburnerMaxBody = 4 << 10

	selectOpenAfterburnerPoolSQL = `
		SELECT id, target_tier, target_net_cents, min_pledge_net_cents, founders_pricing,
		       state, current_cycle_start, current_cycle_end, dissolve_at_cycle_end, dissolve_reason
		FROM afterburner_pools
		WHERE server_id = $1 AND state IN ('pledging', 'activating', 'active', 'dissolving')
		ORDER BY created_at DESC
		LIMIT 1`

	selectPoolFundedNetSQL = `
		SELECT COALESCE(SUM(pledge_net_cents), 0), COUNT(*)
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state IN ('pledged', 'active', 'canceling')`

	selectMyOpenPledgeSQL = `
		SELECT id, pledge_net_cents, charge_gross_cents, state, cancel_at_period_end
		FROM afterburner_pledges
		WHERE pool_id = $1 AND user_id = $2
		  AND state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling')
		LIMIT 1`

	lockPoolForUpdateSQL = `
		SELECT server_id, target_tier, target_net_cents, min_pledge_net_cents,
		       founders_pricing, state, dissolve_at_cycle_end
		FROM afterburner_pools
		WHERE id = $1 AND server_id = $2
		FOR UPDATE`
)

type createAfterburnerPoolRequest struct {
	TargetTier string `json:"target_tier"`
	MFACode    string `json:"mfa_code"`
}

type cancelAfterburnerPoolRequest struct {
	MFACode string `json:"mfa_code"`
}

type createAfterburnerPledgeRequest struct {
	PledgeNetCents int64 `json:"pledge_net_cents"`
}

type afterburnerPoolRow struct {
	id                 uuid.UUID
	serverID           uuid.UUID
	targetTier         string
	targetNetCents     int64
	minPledgeNetCents  int64
	foundersPricing    bool
	state              string
	cycleStart         sql.NullTime
	cycleEnd           sql.NullTime
	dissolveAtCycleEnd bool
	dissolveReason     sql.NullString
}

// AfterburnerStatus is GET /api/v1/servers/:id/afterburner.
// Any server member can view the active pool progress (zero contributor PII).
func (s *Service) AfterburnerStatus(c *gin.Context) {
	userUUID, serverUUID, ok := s.parseServerCaller(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: afterburner meta load failed")
	if !ok {
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}

	founders := s.foundersActive()
	resp := gin.H{
		"server_id":            serverUUID.String(),
		"allow_afterburner":    meta.allowAfterburner,
		"can_initiate":         rbac.CanInitiateAfterburner(meta.ownerID == userUUID.String(), meta.allowAfterburner, meta.effectivePerms),
		"founders_pricing":     founders,
		"min_pledge_net_cents": afterburnerMinPledgeCents(founders),
		"tiers": gin.H{
			afterburnerTierMach2: gin.H{"target_net_cents": mustTargetNet(afterburnerTierMach2, founders)},
			afterburnerTierMach3: gin.H{"target_net_cents": mustTargetNet(afterburnerTierMach3, founders)},
		},
		"pool":      nil,
		"my_pledge": nil,
	}

	pool, err := s.readOpenAfterburnerPool(ctx, serverUUID)
	if err != nil {
		s.Log.Error("billing: afterburner pool read failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
		return
	}
	if pool != nil {
		poolDTO, myPledge, pErr := s.buildAfterburnerPoolDTO(ctx, pool, userUUID)
		if pErr != nil {
			s.Log.Error("billing: afterburner pledge read failed", logKeyErrorClass, errorClass(pErr))
			abortWebhook(c, http.StatusInternalServerError, webhookErrInternal)
			return
		}
		resp["pool"] = poolDTO
		resp["my_pledge"] = myPledge
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, resp)
}

func mustTargetNet(tier string, founders bool) int64 {
	v, _ := afterburnerTargetNetCents(tier, founders)
	return v
}

func (s *Service) readOpenAfterburnerPool(ctx context.Context, serverUUID uuid.UUID) (*afterburnerPoolRow, error) {
	var p afterburnerPoolRow
	p.serverID = serverUUID
	err := s.DB.QueryRowContext(ctx, selectOpenAfterburnerPoolSQL, serverUUID).Scan(
		&p.id, &p.targetTier, &p.targetNetCents, &p.minPledgeNetCents, &p.foundersPricing,
		&p.state, &p.cycleStart, &p.cycleEnd, &p.dissolveAtCycleEnd, &p.dissolveReason,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Service) buildAfterburnerPoolDTO(ctx context.Context, p *afterburnerPoolRow, userUUID uuid.UUID) (gin.H, gin.H, error) {
	var fundedNet int64
	var contributorCount int
	if err := s.DB.QueryRowContext(ctx, selectPoolFundedNetSQL, p.id).Scan(&fundedNet, &contributorCount); err != nil {
		return nil, nil, err
	}
	poolDTO := gin.H{
		"pool_id":               p.id.String(),
		"target_tier":           p.targetTier,
		"target_net_cents":      p.targetNetCents,
		"min_pledge_net_cents":  p.minPledgeNetCents,
		"founders_pricing":      p.foundersPricing,
		"state":                 p.state,
		"funded_net_cents":      fundedNet,
		"contributor_count":     contributorCount,
		"dissolve_at_cycle_end": p.dissolveAtCycleEnd,
	}
	if p.cycleStart.Valid {
		poolDTO["current_cycle_start"] = p.cycleStart.Time.UTC().Format(time.RFC3339)
	}
	if p.cycleEnd.Valid {
		poolDTO["current_cycle_end"] = p.cycleEnd.Time.UTC().Format(time.RFC3339)
	}
	if p.dissolveReason.Valid {
		poolDTO["dissolve_reason"] = p.dissolveReason.String
	}

	var pledgeID uuid.UUID
	var netCents, grossCents int64
	var pledgeState string
	var cancelAtEnd bool
	err := s.DB.QueryRowContext(ctx, selectMyOpenPledgeSQL, p.id, userUUID).Scan(
		&pledgeID, &netCents, &grossCents, &pledgeState, &cancelAtEnd,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return poolDTO, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	myPledge := gin.H{
		"pledge_id":            pledgeID.String(),
		"pledge_net_cents":     netCents,
		"charge_gross_cents":   grossCents,
		"state":                pledgeState,
		"cancel_at_period_end": cancelAtEnd,
	}
	return poolDTO, myPledge, nil
}

// CreateAfterburnerPool is POST /api/v1/servers/:id/afterburner/pools.
func (s *Service) CreateAfterburnerPool(c *gin.Context) {
	req, ok := bindStrictJSON(c, afterburnerMaxBody, func(r createAfterburnerPoolRequest) bool {
		return (r.TargetTier == afterburnerTierMach2 || r.TargetTier == afterburnerTierMach3) && len(r.MFACode) <= 256
	})
	if !ok {
		return
	}
	userUUID, serverUUID, ok := s.parseServerCaller(c)
	if !ok {
		return
	}
	if !s.purchaseAllowed(userUUID) {
		abortWebhook(c, http.StatusServiceUnavailable, checkoutErrPurchase)
		return
	}
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: afterburner pool create meta failed")
	if !ok {
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	if !meta.allowAfterburner {
		abortWebhook(c, http.StatusForbidden, afterburnerErrDisabled)
		return
	}
	if !rbac.CanInitiateAfterburner(meta.ownerID == userUUID.String(), meta.allowAfterburner, meta.effectivePerms) {
		abortWebhook(c, http.StatusForbidden, afterburnerErrForbidden)
		return
	}
	if meta.hasLiveSubscription {
		abortWebhook(c, http.StatusConflict, afterburnerErrActiveSub)
		return
	}

	ctx := c.Request.Context()
	if !s.enforceServerBillingMFA(c, serverUUID, userUUID, stepup.PurposeServerAfterburnerPoolCreate, req.MFACode, func(tx *sql.Tx, g mfaenforce.Gate) error {
		return s.canInitiateAfterburnerTx(ctx, tx, serverUUID, userUUID, g.OwnerID)
	}) {
		return
	}

	founders := s.foundersActive()
	targetNet, _ := afterburnerTargetNetCents(req.TargetTier, founders)
	minPledge := afterburnerMinPledgeCents(founders)
	poolID, status, errCode, err := s.insertAfterburnerPoolTx(ctx, createPoolParams{
		serverUUID: serverUUID,
		userUUID:   userUUID,
		tier:       req.TargetTier,
		targetNet:  targetNet,
		minPledge:  minPledge,
		founders:   founders,
	})
	if err != nil {
		s.Log.Error("billing: create afterburner pool failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if errCode != "" {
		abortWebhook(c, status, errCode)
		return
	}

	s.notifyAfterburnerPoolUpdated(ctx, serverUUID, poolID, afterburnerStatePledging)
	c.JSON(http.StatusCreated, gin.H{
		"pool_id":              poolID.String(),
		"server_id":            serverUUID.String(),
		"target_tier":          req.TargetTier,
		"target_net_cents":     targetNet,
		"min_pledge_net_cents": minPledge,
		"founders_pricing":     founders,
		"state":                afterburnerStatePledging,
	})
}

func (s *Service) canInitiateAfterburnerTx(ctx context.Context, tx *sql.Tx, serverUUID, userUUID uuid.UUID, ownerID string) error {
	var allowAB, isMember bool
	if err := tx.QueryRowContext(ctx, `
		SELECT s.allow_afterburner,
		       EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $2)
		FROM servers s
		WHERE s.id = $1
	`, serverUUID.String(), userUUID.String()).Scan(&allowAB, &isMember); err != nil {
		return err
	}
	if !isMember {
		return errServerBillingForbidden
	}
	if !allowAB {
		return errAfterburnerDisabled
	}
	if ownerID == userUUID.String() {
		return nil
	}
	if s.RBAC == nil {
		return errServerBillingForbidden
	}
	perms, err := s.RBAC.ResolveServerPermissionsTx(ctx, tx, serverUUID.String(), userUUID.String())
	if err != nil {
		return err
	}
	if !rbac.CanInitiateAfterburner(false, allowAB, perms) {
		return errServerBillingForbidden
	}
	return nil
}

func (s *Service) canCancelAfterburnerTx(ctx context.Context, tx *sql.Tx, serverUUID, userUUID uuid.UUID, ownerID string) error {
	var allowAB, isMember bool
	if err := tx.QueryRowContext(ctx, `
		SELECT s.allow_afterburner,
		       EXISTS (SELECT 1 FROM server_members sm WHERE sm.server_id = s.id AND sm.user_id = $2)
		FROM servers s
		WHERE s.id = $1
	`, serverUUID.String(), userUUID.String()).Scan(&allowAB, &isMember); err != nil {
		return err
	}
	if !isMember {
		return errServerBillingForbidden
	}
	if ownerID == userUUID.String() {
		return nil
	}
	if !allowAB || s.RBAC == nil {
		return errServerBillingForbidden
	}
	perms, err := s.RBAC.ResolveServerPermissionsTx(ctx, tx, serverUUID.String(), userUUID.String())
	if err != nil {
		return err
	}
	if !rbac.CanInitiateAfterburner(false, allowAB, perms) {
		return errServerBillingForbidden
	}
	return nil
}

var errAfterburnerDisabled = errors.New("billing: afterburner disabled on server")

type createPoolParams struct {
	serverUUID uuid.UUID
	userUUID   uuid.UUID
	tier       string
	targetNet  int64
	minPledge  int64
	founders   bool
}

func (s *Service) insertAfterburnerPoolTx(ctx context.Context, p createPoolParams) (poolID uuid.UUID, status int, errCode string, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, 0, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var allowAB bool
	err = tx.QueryRowContext(ctx, `SELECT allow_afterburner FROM servers WHERE id = $1 FOR SHARE`, p.serverUUID).Scan(&allowAB)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, http.StatusForbidden, serverBillingErrForbidden, nil
	}
	if err != nil {
		return uuid.Nil, 0, "", err
	}
	if !allowAB {
		return uuid.Nil, http.StatusForbidden, afterburnerErrDisabled, nil
	}

	var hasLiveSub bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM server_subscriptions
			WHERE server_id = $1
			  AND status IN ('active', 'trialing', 'past_due')
			  AND (
				current_period_end IS NULL
				OR (source = 'code' AND current_period_end > NOW())
				OR (source IN ('stripe', 'bundle_slot', 'afterburner') AND current_period_end > NOW() - INTERVAL '6 hours')
			  )
		)
	`, p.serverUUID).Scan(&hasLiveSub); err != nil {
		return uuid.Nil, 0, "", err
	}
	if hasLiveSub {
		return uuid.Nil, http.StatusConflict, afterburnerErrActiveSub, nil
	}

	err = tx.QueryRowContext(ctx, `
		INSERT INTO afterburner_pools
			(server_id, created_by_user_id, target_tier, target_net_cents, min_pledge_net_cents, founders_pricing, state)
		VALUES ($1, $2, $3, $4, $5, $6, 'pledging')
		RETURNING id
	`, p.serverUUID, p.userUUID, p.tier, p.targetNet, p.minPledge, p.founders).Scan(&poolID)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return uuid.Nil, http.StatusConflict, afterburnerErrPoolExists, nil
		}
		return uuid.Nil, 0, "", err
	}
	if err := tx.Commit(); err != nil {
		return uuid.Nil, 0, "", err
	}
	return poolID, http.StatusCreated, "", nil
}

// CancelAfterburnerPool is DELETE /api/v1/servers/:id/afterburner/pools/:pool_id.
func (s *Service) CancelAfterburnerPool(c *gin.Context) {
	userUUID, serverUUID, ok := s.parseServerCaller(c)
	if !ok {
		return
	}
	poolUUID, err := uuid.Parse(c.Param("pool_id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, afterburnerErrInvalidPoolID)
		return
	}
	req, ok := bindOptionalJSON[cancelAfterburnerPoolRequest](c, afterburnerMaxBody)
	if !ok {
		return
	}
	if len(req.MFACode) > 256 {
		abortWebhook(c, http.StatusBadRequest, portalErrInvalid)
		return
	}
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: afterburner cancel meta failed")
	if !ok {
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}
	isOwner := meta.ownerID == userUUID.String()
	if !isOwner && !rbac.CanInitiateAfterburner(false, meta.allowAfterburner, meta.effectivePerms) {
		abortWebhook(c, http.StatusForbidden, afterburnerErrForbidden)
		return
	}

	ctx := c.Request.Context()
	if !s.enforceServerBillingMFA(c, serverUUID, userUUID, stepup.PurposeServerAfterburnerPoolCancel, req.MFACode, func(tx *sql.Tx, g mfaenforce.Gate) error {
		return s.canCancelAfterburnerTx(ctx, tx, serverUUID, userUUID, g.OwnerID)
	}) {
		return
	}

	newState, found, err := s.cancelAfterburnerPoolLocked(ctx, serverUUID, poolUUID)
	if err != nil {
		s.Log.Error("billing: cancel afterburner pool failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if !found {
		abortWebhook(c, http.StatusNotFound, afterburnerErrPoolNotFound)
		return
	}

	s.notifyAfterburnerPoolUpdated(ctx, serverUUID, poolUUID, newState)
	c.AbortWithStatus(http.StatusNoContent)
}

func (s *Service) cancelAfterburnerPoolLocked(ctx context.Context, serverUUID, poolUUID uuid.UUID) (string, bool, error) {
	conn, err := s.lockAfterburnerPool(ctx, poolUUID)
	if err != nil {
		return "", false, err
	}
	defer unlockAfterburnerPool(conn, poolUUID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback() }()

	var p afterburnerPoolRow
	err = tx.QueryRowContext(ctx, lockPoolForUpdateSQL, poolUUID, serverUUID).Scan(
		&p.serverID, &p.targetTier, &p.targetNetCents, &p.minPledgeNetCents,
		&p.foundersPricing, &p.state, &p.dissolveAtCycleEnd,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}

	newState, err := applyPoolCancelTx(ctx, tx, poolUUID, p.state)
	if err != nil {
		return "", false, err
	}
	if newState == "" {
		return "", false, nil
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return newState, true, nil
}

func applyPoolCancelTx(ctx context.Context, tx *sql.Tx, poolUUID uuid.UUID, curState string) (string, error) {
	switch curState {
	case afterburnerStatePledging:
		if _, err := tx.ExecContext(ctx, `
			UPDATE afterburner_pools
			SET state = 'canceled', dissolve_reason = 'admin_canceled', updated_at = NOW()
			WHERE id = $1
		`, poolUUID); err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE afterburner_pledges
			SET state = 'canceled', updated_at = NOW()
			WHERE pool_id = $1 AND state IN ('setup_pending', 'pledged')
		`, poolUUID); err != nil {
			return "", err
		}
		return afterburnerStateCanceled, nil
	case afterburnerStateActivating, afterburnerStateActive:
		if _, err := tx.ExecContext(ctx, `
			UPDATE afterburner_pools
			SET dissolve_at_cycle_end = TRUE, dissolve_reason = 'admin_canceled', updated_at = NOW()
			WHERE id = $1
		`, poolUUID); err != nil {
			return "", err
		}
		return curState, nil
	default:
		return "", nil
	}
}

// CreateAfterburnerPledge is POST /api/v1/servers/:id/afterburner/pools/:pool_id/pledges.
func (s *Service) CreateAfterburnerPledge(c *gin.Context) {
	req, ok := bindStrictJSON(c, afterburnerMaxBody, func(r createAfterburnerPledgeRequest) bool {
		return r.PledgeNetCents > 0
	})
	if !ok {
		return
	}
	userUUID, serverUUID, ok := s.parseServerCaller(c)
	if !ok {
		return
	}
	poolUUID, err := uuid.Parse(c.Param("pool_id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, afterburnerErrInvalidPoolID)
		return
	}
	if !s.purchaseAllowed(userUUID) {
		abortWebhook(c, http.StatusServiceUnavailable, checkoutErrPurchase)
		return
	}
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: afterburner pledge meta failed")
	if !ok {
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}

	ctx := c.Request.Context()
	pledgeID, grossCents, status, errCode, err := s.reserveAfterburnerPledgeTx(ctx, serverUUID, poolUUID, userUUID, req.PledgeNetCents)
	if err != nil {
		s.Log.Error("billing: reserve afterburner pledge failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if errCode != "" {
		abortWebhook(c, status, errCode)
		return
	}

	cus, err := s.ensureCustomer(ctx, userUUID)
	if err != nil {
		s.expirePendingPledge(ctx, pledgeID)
		s.logCheckoutFailure(err, "")
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}

	sess, usedCus, err := s.openAfterburnerSetupSession(ctx, serverUUID, poolUUID, pledgeID, userUUID, cus)
	if err != nil {
		s.expirePendingPledge(ctx, pledgeID)
		s.logCheckoutFailure(err, "")
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}

	res, err := s.DB.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET stripe_customer_id = $2, stripe_checkout_session_id = $3, updated_at = NOW()
		WHERE id = $1 AND state = 'setup_pending'
	`, pledgeID, usedCus, sess.ID)
	if err != nil {
		s.expireUnheldSession(ctx, sess.ID, usedCus)
		s.expirePendingPledge(ctx, pledgeID)
		s.Log.Error("billing: save afterburner checkout session failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if affected, err := res.RowsAffected(); err != nil || affected == 0 {
		s.expireUnheldSession(ctx, sess.ID, usedCus)
		if err != nil {
			s.expirePendingPledge(ctx, pledgeID)
			abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
			return
		}
		abortWebhook(c, http.StatusConflict, afterburnerErrNotPledgeable)
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"pledge_id":          pledgeID.String(),
		"pledge_net_cents":   req.PledgeNetCents,
		"charge_gross_cents": grossCents,
		"url":                sess.URL,
		"expires_at":         time.Unix(sess.ExpiresAt, 0).UTC().Format(time.RFC3339),
	})
}

func (s *Service) reserveAfterburnerPledgeTx(
	ctx context.Context,
	serverUUID, poolUUID, userUUID uuid.UUID,
	pledgeNetCents int64,
) (pledgeID uuid.UUID, grossCents int64, status int, errCode string, err error) {
	conn, err := s.lockAfterburnerPool(ctx, poolUUID)
	if err != nil {
		return uuid.Nil, 0, 0, "", err
	}
	defer unlockAfterburnerPool(conn, poolUUID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, 0, 0, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var p afterburnerPoolRow
	err = tx.QueryRowContext(ctx, lockPoolForUpdateSQL, poolUUID, serverUUID).Scan(
		&p.serverID, &p.targetTier, &p.targetNetCents, &p.minPledgeNetCents,
		&p.foundersPricing, &p.state, &p.dissolveAtCycleEnd,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, 0, http.StatusNotFound, afterburnerErrPoolNotFound, nil
	}
	if err != nil {
		return uuid.Nil, 0, 0, "", err
	}
	if (p.state != afterburnerStatePledging && p.state != afterburnerStateActive) || p.dissolveAtCycleEnd {
		return uuid.Nil, 0, http.StatusConflict, afterburnerErrNotPledgeable, nil
	}
	if pledgeNetCents < p.minPledgeNetCents || pledgeNetCents > p.targetNetCents {
		return uuid.Nil, 0, http.StatusBadRequest, afterburnerErrInvalidPledge, nil
	}

	grossCents = GrossChargeCents(pledgeNetCents)
	err = tx.QueryRowContext(ctx, `
		INSERT INTO afterburner_pledges (pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, $4, 'setup_pending')
		RETURNING id
	`, poolUUID, userUUID, pledgeNetCents, grossCents).Scan(&pledgeID)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return uuid.Nil, 0, http.StatusConflict, afterburnerErrAlreadyPledged, nil
		}
		return uuid.Nil, 0, 0, "", err
	}
	if err := tx.Commit(); err != nil {
		return uuid.Nil, 0, 0, "", err
	}
	return pledgeID, grossCents, http.StatusCreated, "", nil
}

func (s *Service) expirePendingPledge(ctx context.Context, pledgeID uuid.UUID) {
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), mapTimeout)
	defer cancel()
	_, _ = s.DB.ExecContext(c, `
		UPDATE afterburner_pledges SET state = 'expired', updated_at = NOW()
		WHERE id = $1 AND state = 'setup_pending'
	`, pledgeID)
}

func (s *Service) openAfterburnerSetupSession(
	ctx context.Context,
	serverUUID, poolUUID, pledgeID, userUUID uuid.UUID,
	cus string,
) (*stripe.CheckoutSession, string, error) {
	session, err := s.createAfterburnerSetupSession(ctx, serverUUID, poolUUID, pledgeID, userUUID, cus)
	if err == nil {
		return session, cus, nil
	}
	if !isCustomerMissing(err) {
		return nil, "", err
	}
	if cErr := s.confirmCustomerDeleted(ctx, cus); cErr != nil {
		return nil, "", fmt.Errorf("billing: afterburner checkout: customer %s missing: %w", cus, cErr)
	}
	fresh, rErr := s.replaceStaleCustomer(ctx, userUUID, cus)
	if rErr != nil {
		return nil, "", rErr
	}
	session, err = s.createAfterburnerSetupSession(ctx, serverUUID, poolUUID, pledgeID, userUUID, fresh)
	if err != nil {
		return nil, "", err
	}
	return session, fresh, nil
}

func (s *Service) createAfterburnerSetupSession(
	ctx context.Context,
	serverUUID, poolUUID, pledgeID, userUUID uuid.UUID,
	cus string,
) (*stripe.CheckoutSession, error) {
	meta := map[string]string{
		metadataKeyKind:                kindAfterburner,
		metadataKeyAfterburnerPoolID:   poolUUID.String(),
		metadataKeyAfterburnerPledgeID: pledgeID.String(),
		metadataKeyServerID:            serverUUID.String(),
		metadataKeyUserID:              userUUID.String(),
		metadataKeyEnv:                 s.Environment,
	}
	params := &stripe.CheckoutSessionCreateParams{
		Mode:                      stripe.String(string(stripe.CheckoutSessionModeSetup)),
		Currency:                  stripe.String(catalogCurrency),
		Customer:                  stripe.String(cus),
		AllowedPaymentMethodTypes: stripe.StringSlice([]string{"card"}),
		ExpiresAt:                 stripe.Int64(s.now().Add(checkoutSessionTTL).Unix()),
		SuccessURL:                stripe.String(ReturnURLCheckoutSuccess),
		CancelURL:                 stripe.String(ReturnURLCheckoutCancel),
		ClientReferenceID:         stripe.String(pledgeID.String()),
		Metadata:                  meta,
		SetupIntentData:           &stripe.CheckoutSessionCreateSetupIntentDataParams{Metadata: meta},
	}
	params.SetIdempotencyKey("ab:setup:" + pledgeID.String() + ":" + cus)
	sess, err := s.Stripe.V1CheckoutSessions.Create(ctx, params)
	if err != nil {
		return nil, withStage("create_checkout_session", fmt.Errorf("billing: afterburner setup session: %w", err))
	}
	if !s.mappingHeld(ctx, userUUID, cus) {
		s.expireUnheldSession(ctx, sess.ID, cus)
		return nil, withStage(stageEnsureCustomer, errMappingChanged)
	}
	return sess, nil
}

// WithdrawAfterburnerPledge is DELETE /api/v1/servers/:id/afterburner/pools/:pool_id/pledges/me.
func (s *Service) WithdrawAfterburnerPledge(c *gin.Context) {
	userUUID, serverUUID, ok := s.parseServerCaller(c)
	if !ok {
		return
	}
	poolUUID, err := uuid.Parse(c.Param("pool_id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, afterburnerErrInvalidPoolID)
		return
	}
	ctx := c.Request.Context()
	meta, ok := s.loadServerMetaOrAbort(c, serverUUID.String(), userUUID.String(), "billing: afterburner withdraw meta failed")
	if !ok {
		return
	}
	if !meta.isMember {
		abortWebhook(c, http.StatusForbidden, serverBillingErrForbidden)
		return
	}

	poolState, sessionToExpire, found, err := s.withdrawPledgeLocked(ctx, serverUUID, poolUUID, userUUID)
	if err != nil {
		s.Log.Error("billing: withdraw afterburner pledge failed", logKeyErrorClass, errorClass(err))
		abortWebhook(c, http.StatusServiceUnavailable, portalErrUnavailable)
		return
	}
	if !found {
		abortWebhook(c, http.StatusNotFound, afterburnerErrPledgeNotFound)
		return
	}
	if sessionToExpire != "" {
		_, _ = s.Stripe.V1CheckoutSessions.Expire(ctx, sessionToExpire, nil)
	}

	s.notifyAfterburnerPoolUpdated(ctx, serverUUID, poolUUID, poolState)
	c.AbortWithStatus(http.StatusNoContent)
}

func (s *Service) withdrawPledgeLocked(ctx context.Context, serverUUID, poolUUID, userUUID uuid.UUID) (poolState, expireSessionID string, found bool, err error) {
	conn, err := s.lockAfterburnerPool(ctx, poolUUID)
	if err != nil {
		return "", "", false, err
	}
	defer unlockAfterburnerPool(conn, poolUUID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return "", "", false, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := tx.QueryRowContext(ctx, `
		SELECT state FROM afterburner_pools WHERE id = $1 AND server_id = $2 FOR SHARE
	`, poolUUID, serverUUID).Scan(&poolState); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false, nil
		}
		return "", "", false, err
	}

	var pledgeID uuid.UUID
	var pledgeState string
	var sessID sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT id, state, stripe_checkout_session_id
		FROM afterburner_pledges
		WHERE pool_id = $1 AND user_id = $2
		  AND state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling')
		FOR UPDATE
	`, poolUUID, userUUID).Scan(&pledgeID, &pledgeState, &sessID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}

	expireSessionID, err = applyWithdrawPledgeTx(ctx, tx, poolUUID, pledgeID, pledgeState, sessID)
	if err != nil {
		return "", "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", "", false, err
	}
	return poolState, expireSessionID, true, nil
}

func applyWithdrawPledgeTx(
	ctx context.Context,
	tx *sql.Tx,
	poolUUID, pledgeID uuid.UUID,
	pledgeState string,
	sessID sql.NullString,
) (string, error) {
	switch pledgeState {
	case afterburnerPledgeSetupPending, afterburnerPledgePledged, afterburnerPledgeQueuedNextCycle:
		if _, err := tx.ExecContext(ctx, `
			UPDATE afterburner_pledges SET state = 'canceled', updated_at = NOW() WHERE id = $1
		`, pledgeID); err != nil {
			return "", err
		}
		if pledgeState == afterburnerPledgeSetupPending && sessID.Valid {
			return sessID.String, nil
		}
		return "", nil
	case afterburnerPledgeActive:
		if _, err := tx.ExecContext(ctx, `
			UPDATE afterburner_pledges
			SET state = 'canceling', cancel_at_period_end = TRUE, updated_at = NOW()
			WHERE id = $1
		`, pledgeID); err != nil {
			return "", err
		}
		key := "ab:cancel_at_end:" + poolUUID.String() + ":" + pledgeID.String()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
			VALUES ($1, $2, 'cancel_sub_at_period_end', $3)
			ON CONFLICT (idempotency_key) DO NOTHING
		`, poolUUID, pledgeID, key); err != nil {
			return "", err
		}
		return "", nil
	default:
		return "", nil
	}
}

func (s *Service) parseServerCaller(c *gin.Context) (userUUID, serverUUID uuid.UUID, ok bool) {
	var err error
	userUUID, err = uuid.Parse(c.GetString("user_id"))
	if err != nil {
		abortWebhook(c, http.StatusUnauthorized, portalErrUnauth)
		return uuid.Nil, uuid.Nil, false
	}
	serverUUID, err = uuid.Parse(c.Param("id"))
	if err != nil {
		abortWebhook(c, http.StatusBadRequest, afterburnerErrInvalidServerID)
		return uuid.Nil, uuid.Nil, false
	}
	return userUUID, serverUUID, true
}

func bindOptionalJSON[T any](c *gin.Context, maxBytes int64) (T, bool) {
	var zero T
	if c.Request.Body == nil || c.Request.ContentLength == 0 {
		return zero, true
	}
	return bindStrictJSON(c, maxBytes, func(T) bool { return true })
}
