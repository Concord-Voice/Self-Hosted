package invites

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurefence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/vanityinvite"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

const (
	vanityCooldownDuration = 24 * time.Hour
	vanityHoldbackDuration = 7 * 24 * time.Hour
	vanityGraceDuration    = 30 * 24 * time.Hour
	vanityMaxBodyBytes     = 1024

	errCodeVanityMach2    = "vanity_invite_mach2"
	errCodeVanityTaken    = "vanity_slug_taken"
	errCodeVanityCooldown = "vanity_invite_cooldown"

	errMsgInternalError      = "Internal error"
	errMsgCheckManagePerm    = "Failed to check manage server permission"
	errMsgInvalidRequestBody = "Invalid request body"
	errMsgInsufficientPerms  = "insufficient permissions"
)

var (
	errVanitySlugTaken        = errors.New("vanity slug taken")
	errVanityNotAllowed       = errors.New("vanity invite requires Mach 2")
	errVanityInsufficientPerm = errors.New("insufficient permissions")
)

type vanityCooldownError struct {
	until time.Time
}

func (e *vanityCooldownError) Error() string {
	return "vanity invite cooldown active"
}

type vanityGraceAnchorError struct {
	holderServerID string
	graceEnd       time.Time
}

func (e *vanityGraceAnchorError) Error() string { return errVanitySlugTaken.Error() }
func (e *vanityGraceAnchorError) Unwrap() error { return errVanitySlugTaken }

// SetMFAVerifier wires the inline MFA verifier for vanity invite mutations.
func (h *Handler) SetMFAVerifier(v stepup.MFATxCodeVerifier) { h.mfaVerifier = v }

// HasMFAVerifier reports whether an MFA verifier has been wired.
func (h *Handler) HasMFAVerifier() bool { return h.mfaVerifier != nil }

// SetRedis wires the Redis client for step-up attempt budgets and grace reads.
func (h *Handler) SetRedis(r *redis.Client) { h.redis = r }

// HasRedis reports whether a Redis client has been wired.
func (h *Handler) HasRedis() bool { return h.redis != nil }

// SetInstanceType sets the deployment instance type (saas vs self-hosted).
func (h *Handler) SetInstanceType(instanceType string) { h.instanceType = instanceType }

func (h *Handler) effectiveServerTierTx(ctx context.Context, tx *sql.Tx, serverID string) (string, error) {
	if config.IsSelfHostedInstance(h.instanceType) {
		return entitlements.TierSelfHost, nil
	}
	return entitlements.ResolveServerTierCheckedTx(ctx, tx, serverID)
}

type vanityInviteRow struct {
	serverID     string
	slug         sql.NullString
	useCount     int64
	updatedAt    time.Time
	graceExpires sql.NullTime
	cooldown     sql.NullTime
}

type putVanityInviteRequest struct {
	Slug    string `json:"slug"`
	MFACode string `json:"mfa_code"`
}

func decodePutVanityRequest(c *gin.Context) (putVanityInviteRequest, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, vanityMaxBodyBytes)
	var req putVanityInviteRequest
	if err := c.ShouldBindBodyWithJSON(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Request body too large"})
			return putVanityInviteRequest{}, false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return putVanityInviteRequest{}, false
	}
	cached, _ := c.Get(gin.BodyBytesKey)
	raw, isBytes := cached.([]byte)
	if !isBytes || !json.Valid(raw) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return putVanityInviteRequest{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var strict putVanityInviteRequest
	if err := dec.Decode(&strict); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return putVanityInviteRequest{}, false
	}
	return strict, true
}

// GetVanityInvite returns the server's vanity invite status. Managers receive
// full status and grace/cooldown metadata; invite-only members see only an
// active slug.
func (h *Handler) GetVanityInvite(c *gin.Context) {
	parsed, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	serverID := parsed.String()
	canManage, canRead, ok := h.authorizeVanityRead(c, serverID, c.GetString("user_id"))
	if !ok {
		return
	}
	if !canRead {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return
	}

	ctx := c.Request.Context()
	row, found, err := h.loadVanityRow(ctx, h.db, serverID)
	if err != nil {
		h.log.Error("Failed to query vanity invite", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return
	}

	entitled := entitlements.ForServer(h.getServerTier(ctx, serverID)).AllowVanityInvite
	if !found || !row.slug.Valid {
		c.JSON(http.StatusOK, buildVanityDTO(nil, entitled, canManage, row))
		return
	}
	if !entitled {
		var okReconcile bool
		row, entitled, okReconcile = h.resolveDowngradedGetRow(c, serverID, row)
		if !okReconcile {
			return
		}
	}

	var slugPtr *string
	if row.slug.Valid {
		slugPtr = &row.slug.String
	}
	c.JSON(http.StatusOK, buildVanityDTO(slugPtr, entitled, canManage, row))
}

func (h *Handler) authorizeVanityRead(c *gin.Context, serverID, userID string) (canManage, canRead, ok bool) {
	ctx := c.Request.Context()
	canManage, err := h.resolver.HasPermission(ctx, serverID, userID, "", rbac.PermManageServer)
	if err != nil {
		h.log.Error(errMsgCheckManagePerm, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return false, false, false
	}
	if canManage {
		return true, true, true
	}
	canInvite, err := h.resolver.HasPermission(ctx, serverID, userID, "", rbac.PermInvite)
	if err != nil {
		h.log.Error("Failed to check invite permission", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return false, false, false
	}
	return false, canInvite, true
}

func (h *Handler) resolveDowngradedGetRow(c *gin.Context, serverID string, row vanityInviteRow) (vanityInviteRow, bool, bool) {
	now := time.Now().UTC()
	graceEnd, stillDowngraded, err := h.reconcileDowngradedVanityGet(c.Request.Context(), serverID, now)
	if err != nil {
		h.log.Error("Failed to reconcile downgraded vanity invite", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return row, false, false
	}
	if !stillDowngraded {
		row.graceExpires = sql.NullTime{}
		return row, true, true
	}
	if !graceEnd.After(now) {
		row.slug = sql.NullString{}
		row.useCount = 0
		row.graceExpires = sql.NullTime{}
		return row, false, true
	}
	row.graceExpires = sql.NullTime{Time: graceEnd, Valid: true}
	return row, false, true
}

func buildVanityDTO(slug *string, entitled, canManage bool, row vanityInviteRow) gin.H {
	active := slug != nil && entitled
	if !canManage {
		if !active {
			return gin.H{"slug": nil, "active": false, "can_manage": false}
		}
		return gin.H{"slug": *slug, "active": true, "can_manage": false}
	}

	var pausedReason any
	var graceAt any
	if slug != nil && !entitled {
		pausedReason = "tier_downgraded"
		if row.graceExpires.Valid {
			graceAt = row.graceExpires.Time.UTC().Format(time.RFC3339)
		}
	}
	var updatedAt any
	if slug != nil && !row.updatedAt.IsZero() {
		updatedAt = row.updatedAt.UTC().Format(time.RFC3339)
	}
	var cooldownAt any
	if row.cooldown.Valid && row.cooldown.Time.After(time.Now().UTC()) {
		cooldownAt = row.cooldown.Time.UTC().Format(time.RFC3339)
	}
	return gin.H{
		"slug":             slug,
		"active":           active,
		"paused_reason":    pausedReason,
		"grace_expires_at": graceAt,
		"use_count":        row.useCount,
		"updated_at":       updatedAt,
		"cooldown_until":   cooldownAt,
		"can_manage":       true,
	}
}

type vanityGateConfirm struct {
	code    string
	grace   stepup.GraceRead
	charged stepup.Charged
}

func (h *Handler) chargeVanityGate(c *gin.Context, serverID, userID, code string) (vanityGateConfirm, bool) {
	ctx := c.Request.Context()
	charged, e := stepup.ChargeAttempt(ctx, stepup.DangerousActionBudget(h.redis), userID, code)
	if e != nil {
		mfaenforce.WriteError(c, h.log, e, nil)
		return vanityGateConfirm{}, false
	}
	confirm := vanityGateConfirm{code: code, charged: charged}
	server, sErr := uuid.Parse(serverID)
	actor, aErr := uuid.Parse(userID)
	if sErr == nil && aErr == nil {
		confirm.grace = stepup.NewGraceStore(h.redis).Read(ctx, stepup.GraceActorFromContext(c, actor),
			stepup.DangerousActionGraceScope(server, int64(rbac.PermManageServer)))
	}
	return confirm, true
}

func (h *Handler) settleVanityGate(ctx context.Context, outcome mfaenforce.Outcome, in vanityGateConfirm, userID string) {
	mfaenforce.Settle(ctx, h.log, outcome, stepup.DangerousActionBudget(h.redis), stepup.NewGraceStore(h.redis),
		in.grace, userID)
}

// PutVanityInvite claims or updates a server's custom vanity invite slug.
func (h *Handler) PutVanityInvite(c *gin.Context) {
	parsed, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	serverID := parsed.String()
	req, ok := decodePutVanityRequest(c)
	if !ok {
		return
	}
	// Pre-transaction validation always enforces grammar, structural/route-colliding
	// slugs, and Tier-1/2 slurs/profanity. Brand/authority checks run inside
	// putVanityInviteTx after reading server_reserved_term_allowlist.
	targetSlug, valErr := vanityinvite.ValidateSlugWithOptions(req.Slug, vanityinvite.ValidateOptions{SkipBrandReserved: true})
	if valErr != nil {
		var ve *vanityinvite.ValidationError
		if errors.As(valErr, &ve) {
			c.JSON(http.StatusBadRequest, gin.H{"error": ve.Message, "code": ve.Code})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid custom invite link", "code": vanityinvite.CodeInvalidSlug})
		return
	}

	userID := c.GetString("user_id")
	if !h.requireManageServerPrecheck(c, serverID, userID) {
		return
	}
	ctx := c.Request.Context()
	if !entitlements.ForServer(h.getServerTier(ctx, serverID)).AllowVanityInvite {
		c.JSON(http.StatusForbidden, gin.H{"error": "Custom invite links require Mach 2 or higher", "code": errCodeVanityMach2})
		return
	}

	confirm, ok := h.chargeVanityGate(c, serverID, userID, req.MFACode)
	if !ok {
		return
	}

	row, outcome, err := h.putVanityInviteTx(ctx, serverID, userID, middleware.TokenCredentialEpoch(c), targetSlug, confirm)
	if err != nil {
		var anchorErr *vanityGraceAnchorError
		if errors.As(err, &anchorErr) {
			h.persistFallbackGraceAnchor(ctx, anchorErr.holderServerID, anchorErr.graceEnd)
		}
		if rErr := stepup.RefundIfBusy(ctx, err, confirm.charged); rErr != nil {
			h.log.Warn("Could not refund busy vanity gate attempt", "error", rErr)
		}
		h.writeVanityMutationError(c, err)
		return
	}

	h.settleVanityGate(ctx, outcome, confirm, userID)
	c.JSON(http.StatusOK, buildVanityDTO(&row.slug.String, true, true, row))
}

func (h *Handler) requireManageServerPrecheck(c *gin.Context, serverID, userID string) bool {
	hasPerm, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", rbac.PermManageServer)
	if permErr != nil {
		h.log.Error(errMsgCheckManagePerm, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInternalError})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	return true
}

func (h *Handler) beginVanityMutationTx(
	ctx context.Context, serverID, userID, tokenEpoch, targetSlug string,
) (*sql.Tx, mfaenforce.Gate, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, mfaenforce.Gate{}, err
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
		_ = tx.Rollback()
		return nil, mfaenforce.Gate{}, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('concord.vanity_invite.server:' || $1, 0))`, serverID); err != nil {
		_ = tx.Rollback()
		return nil, mfaenforce.Gate{}, err
	}
	if targetSlug != "" {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('concord.vanity_invite.slug:' || $1, 0))`, targetSlug); err != nil {
			_ = tx.Rollback()
			return nil, mfaenforce.Gate{}, err
		}
	}
	g, err := mfaenforce.LockGateTx(ctx, tx, serverID, userID, stepup.LockForShare, mfaenforce.ServerForShare, tokenEpoch)
	if err != nil {
		_ = tx.Rollback()
		return nil, mfaenforce.Gate{}, err
	}
	if err := h.requireManageServerTx(ctx, tx, serverID, userID); err != nil {
		_ = tx.Rollback()
		return nil, mfaenforce.Gate{}, err
	}
	return tx, g, nil
}

func (h *Handler) putVanityInviteTx(
	ctx context.Context, serverID, userID, tokenEpoch, targetSlug string, confirm vanityGateConfirm,
) (vanityInviteRow, mfaenforce.Outcome, error) {
	tx, g, err := h.beginVanityMutationTx(ctx, serverID, userID, tokenEpoch, targetSlug)
	if err != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, err
	}
	defer func() { _ = tx.Rollback() }()

	tier, tierErr := h.effectiveServerTierTx(ctx, tx, serverID)
	if tierErr != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, tierErr
	}
	if !entitlements.ForServer(tier).AllowVanityInvite {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, errVanityNotAllowed
	}

	var reservedExempt bool
	if qErr := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM server_reserved_term_allowlist WHERE server_id = $1)`,
		serverID,
	).Scan(&reservedExempt); qErr != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, fmt.Errorf("read reserved term allowlist: %w", qErr)
	}
	if _, valErr := vanityinvite.ValidateSlugWithOptions(targetSlug, vanityinvite.ValidateOptions{SkipBrandReserved: reservedExempt}); valErr != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, valErr
	}

	outcome, stepErr := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier,
		ActorID:  userID,
		Purpose:  stepup.PurposeServerVanityInviteSet,
		Code:     confirm.code,
		Grace:    confirm.grace,
	}, true)
	if stepErr != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, stepErr
	}

	row, err := h.applyPutVanityTx(ctx, tx, serverID, userID, targetSlug)
	if err != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, err
	}
	if err := tx.Commit(); err != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, err
	}
	return row, outcome, nil
}

func (h *Handler) requireManageServerTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil {
		if errors.Is(err, rbac.ErrNotMember) {
			return errVanityInsufficientPerm
		}
		return err
	}
	if !perms.Has(rbac.PermManageServer) {
		return errVanityInsufficientPerm
	}
	return nil
}

func (h *Handler) applyPutVanityTx(ctx context.Context, tx *sql.Tx, serverID, userID, targetSlug string) (vanityInviteRow, error) {
	now := time.Now().UTC()
	ownRow, noop, err := h.preparePutVanityTx(ctx, tx, serverID, targetSlug, now)
	if err != nil {
		return vanityInviteRow{}, err
	}
	if noop {
		return ownRow, nil
	}

	cooldownUntil := now.Add(vanityCooldownDuration)
	var out vanityInviteRow
	err = tx.QueryRowContext(ctx, `
		INSERT INTO server_vanity_invites (server_id, slug, use_count, created_by, created_at, updated_at, grace_expires_at, cooldown_until)
		VALUES ($1, $2, 0, $3, $4, $4, NULL, $5)
		ON CONFLICT (server_id) DO UPDATE SET
			slug             = EXCLUDED.slug,
			use_count        = 0,
			created_by       = EXCLUDED.created_by,
			updated_at       = EXCLUDED.updated_at,
			grace_expires_at = NULL,
			cooldown_until   = EXCLUDED.cooldown_until
		RETURNING server_id, slug, use_count, updated_at, grace_expires_at, cooldown_until
	`, serverID, targetSlug, userID, now, cooldownUntil).Scan(
		&out.serverID, &out.slug, &out.useCount, &out.updatedAt, &out.graceExpires, &out.cooldown,
	)
	if err != nil {
		return vanityInviteRow{}, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log (id, server_id, actor_id, action, target_type, target_id, metadata, created_at)
		VALUES ($1, $2, $3, 'server.vanity_invite_set', 'server', $2, '{}'::jsonb, $4)
	`, uuid.New().String(), serverID, userID, now); err != nil {
		return vanityInviteRow{}, err
	}
	return out, nil
}

func (h *Handler) preparePutVanityTx(
	ctx context.Context, tx *sql.Tx, serverID, targetSlug string, now time.Time,
) (vanityInviteRow, bool, error) {
	ownRow, hasOwn, holderRow, hasHolder, err := lockVanityCandidatesTx(ctx, tx, serverID, targetSlug)
	if err != nil {
		return vanityInviteRow{}, false, err
	}
	if hasOwn && ownRow.slug.Valid && ownRow.slug.String == targetSlug {
		return ownRow, true, nil
	}
	if hasOwn && ownRow.cooldown.Valid && ownRow.cooldown.Time.After(now) {
		return vanityInviteRow{}, false, &vanityCooldownError{until: ownRow.cooldown.Time}
	}
	if hasHolder {
		if err := h.reclaimOrRejectHolderTx(ctx, tx, holderRow, now); err != nil {
			return vanityInviteRow{}, false, err
		}
	}
	oldSlug := ""
	if hasOwn && ownRow.slug.Valid {
		oldSlug = ownRow.slug.String
	}
	// Invites first. SweepEnded turns a deleted invite into a reservation in one
	// commit, so a code that is no longer an invite is already reserved.
	if err := checkRandomInviteDisjointTx(ctx, tx, targetSlug); err != nil {
		return vanityInviteRow{}, false, err
	}
	if err := checkAndClearHoldbacksTx(ctx, tx, serverID, targetSlug, oldSlug, now); err != nil {
		return vanityInviteRow{}, false, err
	}
	if oldSlug != "" {
		if err := upsertHoldbackTx(ctx, tx, oldSlug, serverID, "changed", now); err != nil {
			return vanityInviteRow{}, false, err
		}
	}
	return ownRow, false, nil
}

// DeleteVanityInvite clears a server's vanity invite slug (always permitted
// even while downgraded or within the 24h cooldown) and places it in a 7-day
// holdback unless already past its 30-day downgrade grace window.
func (h *Handler) DeleteVanityInvite(c *gin.Context) {
	parsed, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	serverID := parsed.String()
	stepIn, sErr := stepup.ReadOptionalStepUp(c)
	if sErr != nil {
		mfaenforce.WriteError(c, h.log, sErr, nil)
		return
	}

	userID := c.GetString("user_id")
	if !h.requireManageServerPrecheck(c, serverID, userID) {
		return
	}
	ctx := c.Request.Context()

	confirm, ok := h.chargeVanityGate(c, serverID, userID, stepIn.MFACode)
	if !ok {
		return
	}

	row, outcome, err := h.deleteVanityInviteTx(ctx, serverID, userID, middleware.TokenCredentialEpoch(c), confirm)
	if err != nil {
		if rErr := stepup.RefundIfBusy(ctx, err, confirm.charged); rErr != nil {
			h.log.Warn("Could not refund busy vanity gate attempt", "error", rErr)
		}
		h.writeVanityMutationError(c, err)
		return
	}

	h.settleVanityGate(ctx, outcome, confirm, userID)
	c.JSON(http.StatusOK, buildVanityDTO(nil, true, true, row))
}

func (h *Handler) deleteVanityInviteTx(
	ctx context.Context, serverID, userID, tokenEpoch string, confirm vanityGateConfirm,
) (vanityInviteRow, mfaenforce.Outcome, error) {
	tx, g, err := h.beginVanityMutationTx(ctx, serverID, userID, tokenEpoch, "")
	if err != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, err
	}
	defer func() { _ = tx.Rollback() }()

	outcome, stepErr := mfaenforce.Require(ctx, tx, g, mfaenforce.Confirm{
		Verifier: h.mfaVerifier,
		ActorID:  userID,
		Purpose:  stepup.PurposeServerVanityInviteDelete,
		Code:     confirm.code,
		Grace:    confirm.grace,
	}, true)
	if stepErr != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, stepErr
	}

	row, err := h.executeDeleteVanityTx(ctx, tx, serverID, userID)
	if err != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, err
	}
	if err := tx.Commit(); err != nil {
		return vanityInviteRow{}, mfaenforce.Unconfirmed, err
	}
	return row, outcome, nil
}

func (h *Handler) executeDeleteVanityTx(ctx context.Context, tx *sql.Tx, serverID, userID string) (vanityInviteRow, error) {
	now := time.Now().UTC()
	row, found, err := loadVanityRowForUpdateTx(ctx, tx, serverID)
	if err != nil || !found || !row.slug.Valid {
		return row, err
	}

	inGraceOrEntitled, err := h.isVanityEligibleForHoldbackTx(ctx, tx, row, now)
	if err != nil {
		return vanityInviteRow{}, err
	}
	if inGraceOrEntitled {
		if err := upsertHoldbackTx(ctx, tx, row.slug.String, serverID, "deleted", now); err != nil {
			return vanityInviteRow{}, err
		}
	}

	if err := tx.QueryRowContext(ctx, `
		UPDATE server_vanity_invites
		SET slug = NULL, use_count = 0, grace_expires_at = NULL, updated_at = $2
		WHERE server_id = $1
		RETURNING server_id, slug, use_count, updated_at, grace_expires_at, cooldown_until
	`, serverID, now).Scan(
		&row.serverID, &row.slug, &row.useCount, &row.updatedAt, &row.graceExpires, &row.cooldown,
	); err != nil {
		return vanityInviteRow{}, err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_log (id, server_id, actor_id, action, target_type, target_id, metadata, created_at)
		VALUES ($1, $2, $3, 'server.vanity_invite_delete', 'server', $2, '{}'::jsonb, $4)
	`, uuid.New().String(), serverID, userID, now)
	return row, err
}

func (h *Handler) writeVanityMutationError(c *gin.Context, err error) {
	var ve *vanityinvite.ValidationError
	if errors.As(err, &ve) {
		c.JSON(http.StatusBadRequest, gin.H{"error": ve.Message, "code": ve.Code})
		return
	}
	if errors.Is(err, errVanityInsufficientPerm) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return
	}
	if errors.Is(err, errVanityNotAllowed) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Custom invite links require Mach 2 or higher", "code": errCodeVanityMach2})
		return
	}
	if errors.Is(err, errVanitySlugTaken) {
		c.JSON(http.StatusConflict, gin.H{"error": "This custom invite link is not available", "code": errCodeVanityTaken})
		return
	}
	var cdErr *vanityCooldownError
	if errors.As(err, &cdErr) {
		secs := int(time.Until(cdErr.until).Seconds())
		if secs < 1 {
			secs = 1
		}
		c.Header("Retry-After", strconv.Itoa(secs))
		c.JSON(http.StatusTooManyRequests, gin.H{
			"error":          "You can change your custom invite link once every 24 hours",
			"code":           errCodeVanityCooldown,
			"cooldown_until": cdErr.until.UTC().Format(time.RFC3339),
		})
		return
	}
	mfaenforce.WriteError(c, h.log, err, func(ctx *gin.Context) {
		ctx.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
	})
}

func (h *Handler) loadVanityRow(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, serverID string) (vanityInviteRow, bool, error) {
	var row vanityInviteRow
	err := q.QueryRowContext(ctx, `
		SELECT server_id, slug, use_count, updated_at, grace_expires_at, cooldown_until
		FROM server_vanity_invites
		WHERE server_id = $1
	`, serverID).Scan(
		&row.serverID, &row.slug, &row.useCount, &row.updatedAt, &row.graceExpires, &row.cooldown,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return vanityInviteRow{}, false, nil
	}
	if err != nil {
		return vanityInviteRow{}, false, err
	}
	return row, true, nil
}

func loadVanityRowForUpdateTx(ctx context.Context, tx *sql.Tx, serverID string) (vanityInviteRow, bool, error) {
	var row vanityInviteRow
	err := tx.QueryRowContext(ctx, `
		SELECT server_id, slug, use_count, updated_at, grace_expires_at, cooldown_until
		FROM server_vanity_invites
		WHERE server_id = $1
		FOR UPDATE
	`, serverID).Scan(
		&row.serverID, &row.slug, &row.useCount, &row.updatedAt, &row.graceExpires, &row.cooldown,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return vanityInviteRow{}, false, nil
	}
	if err != nil {
		return vanityInviteRow{}, false, err
	}
	return row, true, nil
}

func lockVanityCandidatesTx(
	ctx context.Context, tx *sql.Tx, serverID, targetSlug string,
) (own vanityInviteRow, hasOwn bool, holder vanityInviteRow, hasHolder bool, err error) {
	rows, qErr := tx.QueryContext(ctx, `
		SELECT server_id, slug, use_count, updated_at, grace_expires_at, cooldown_until
		FROM server_vanity_invites
		WHERE server_id = $1 OR slug = $2
		ORDER BY server_id
		FOR UPDATE
	`, serverID, targetSlug)
	if qErr != nil {
		return own, false, holder, false, qErr
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var r vanityInviteRow
		if scanErr := rows.Scan(&r.serverID, &r.slug, &r.useCount, &r.updatedAt, &r.graceExpires, &r.cooldown); scanErr != nil {
			return own, false, holder, false, scanErr
		}
		if r.serverID == serverID {
			own = r
			hasOwn = true
		} else {
			holder = r
			hasHolder = true
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return own, false, holder, false, rErr
	}
	return own, hasOwn, holder, hasHolder, nil
}

func (h *Handler) reclaimOrRejectHolderTx(ctx context.Context, tx *sql.Tx, holder vanityInviteRow, now time.Time) error {
	tier, err := h.effectiveServerTierTx(ctx, tx, holder.serverID)
	if err != nil {
		return err
	}
	if entitlements.ForServer(tier).AllowVanityInvite {
		return errVanitySlugTaken
	}
	graceEnd, err := effectiveGraceExpiresAtTx(ctx, tx, holder, now)
	if err != nil {
		return err
	}
	if graceEnd.After(now) {
		if !holder.graceExpires.Valid {
			return &vanityGraceAnchorError{holderServerID: holder.serverID, graceEnd: graceEnd}
		}
		return errVanitySlugTaken
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE server_vanity_invites
		SET slug = NULL, use_count = 0, grace_expires_at = NULL, updated_at = $2
		WHERE server_id = $1
	`, holder.serverID, now)
	return err
}

func (h *Handler) persistFallbackGraceAnchor(ctx context.Context, serverID string, graceEnd time.Time) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Warn("Failed to begin fallback grace anchor tx", "server_id", serverID, "error", err)
		return
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
		return
	}
	liveTier, tierErr := h.effectiveServerTierTx(ctx, tx, serverID)
	if tierErr != nil || entitlements.ForServer(liveTier).AllowVanityInvite {
		return
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_vanity_invites
		SET grace_expires_at = $2
		WHERE server_id = $1 AND slug IS NOT NULL AND grace_expires_at IS NULL
	`, serverID, graceEnd); err != nil {
		h.log.Warn("Failed to persist fallback grace anchor", "server_id", serverID, "error", err)
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Warn("Failed to commit fallback grace anchor", "server_id", serverID, "error", err)
	}
}

func (h *Handler) isVanityEligibleForHoldbackTx(ctx context.Context, tx *sql.Tx, row vanityInviteRow, now time.Time) (bool, error) {
	tier, err := h.effectiveServerTierTx(ctx, tx, row.serverID)
	if err != nil {
		return false, err
	}
	if entitlements.ForServer(tier).AllowVanityInvite {
		return true, nil
	}
	graceEnd, err := effectiveGraceExpiresAtTx(ctx, tx, row, now)
	if err != nil {
		return false, err
	}
	return graceEnd.After(now), nil
}

func (h *Handler) reconcileDowngradedVanityGet(ctx context.Context, serverID string, now time.Time) (time.Time, bool, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return time.Time{}, true, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
		return time.Time{}, true, err
	}

	locked, found, err := loadVanityRowForUpdateTx(ctx, tx, serverID)
	if err != nil || !found || !locked.slug.Valid {
		return time.Time{}, true, err
	}
	liveTier, tierErr := h.effectiveServerTierTx(ctx, tx, serverID)
	if tierErr != nil {
		return time.Time{}, true, tierErr
	}
	if entitlements.ForServer(liveTier).AllowVanityInvite {
		return time.Time{}, false, nil
	}
	graceEnd, err := effectiveGraceExpiresAtTx(ctx, tx, locked, now)
	if err != nil {
		return time.Time{}, true, err
	}
	if !graceEnd.After(now) {
		if _, err := tx.ExecContext(ctx, `
			UPDATE server_vanity_invites
			SET slug = NULL, use_count = 0, grace_expires_at = NULL, updated_at = $2
			WHERE server_id = $1
		`, serverID, now); err != nil {
			return time.Time{}, true, err
		}
	} else if !locked.graceExpires.Valid {
		if _, err := tx.ExecContext(ctx, `
			UPDATE server_vanity_invites
			SET grace_expires_at = $2, updated_at = $3
			WHERE server_id = $1 AND grace_expires_at IS NULL
		`, serverID, graceEnd, now); err != nil {
			return time.Time{}, true, err
		}
	}
	if err := tx.Commit(); err != nil {
		return time.Time{}, true, err
	}
	return graceEnd, true, nil
}

func effectiveGraceExpiresAtTx(ctx context.Context, tx *sql.Tx, row vanityInviteRow, now time.Time) (time.Time, error) {
	if row.graceExpires.Valid {
		return row.graceExpires.Time.UTC(), nil
	}
	var maxEnd sql.NullTime
	err := tx.QueryRowContext(ctx, `
		SELECT MAX(
			CASE WHEN source = 'stripe' THEN current_period_end + INTERVAL '6 hours'
			     ELSE current_period_end
			END
		)
		FROM server_subscriptions
		WHERE server_id = $1
		  AND tier IN ('mach2', 'mach3')
		  AND current_period_end IS NOT NULL
	`, row.serverID).Scan(&maxEnd)
	if err != nil {
		return time.Time{}, err
	}
	if maxEnd.Valid && !maxEnd.Time.After(now) {
		return maxEnd.Time.UTC().Add(vanityGraceDuration), nil
	}
	return now.Add(vanityGraceDuration), nil
}

func checkAndClearHoldbacksTx(ctx context.Context, tx *sql.Tx, serverID, targetSlug, oldSlug string, now time.Time) error {
	slugs := []string{targetSlug}
	if oldSlug != "" && oldSlug != targetSlug {
		slugs = append(slugs, oldSlug)
	}
	slices.Sort(slugs)

	rows, err := tx.QueryContext(ctx, `
		SELECT slug, previous_server_id, held_until
		FROM server_vanity_invite_holdbacks
		WHERE slug = ANY($1::varchar[])
		ORDER BY slug
		FOR UPDATE
	`, pq.Array(slugs))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	hasTargetRow := false
	for rows.Next() {
		var slug string
		var prevServerID sql.NullString
		var heldUntil time.Time
		if scanErr := rows.Scan(&slug, &prevServerID, &heldUntil); scanErr != nil {
			return scanErr
		}
		if slug == targetSlug {
			hasTargetRow = true
			if heldUntil.After(now) && (!prevServerID.Valid || prevServerID.String != serverID) {
				return errVanitySlugTaken
			}
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return rErr
	}
	if !hasTargetRow {
		return nil
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM server_vanity_invite_holdbacks WHERE slug = $1`, targetSlug)
	return err
}

func checkRandomInviteDisjointTx(ctx context.Context, tx *sql.Tx, targetSlug string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_invites WHERE LOWER(code) = $1)`, targetSlug).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return errVanitySlugTaken
	}
	return nil
}

func upsertHoldbackTx(ctx context.Context, tx *sql.Tx, slug, serverID, reason string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO server_vanity_invite_holdbacks (slug, previous_server_id, held_until, reason, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (slug) DO UPDATE SET
			previous_server_id = EXCLUDED.previous_server_id,
			held_until         = EXCLUDED.held_until,
			reason             = EXCLUDED.reason,
			created_at         = EXCLUDED.created_at
	`, slug, serverID, now.Add(vanityHoldbackDuration), reason, now)
	return err
}

func (h *Handler) joinVanityInviteTx(
	ctx context.Context, tx *sql.Tx, spec presencehook.Spec, rawCode, userID string,
) (joinResult, error) {
	slug := vanityinvite.NormalizeLookup(rawCode)
	var serverID string
	err := tx.QueryRowContext(ctx, `
		SELECT server_id
		FROM server_vanity_invites
		WHERE slug = $1
		FOR NO KEY UPDATE
	`, slug).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		return joinResult{}, &joinRejection{status: http.StatusNotFound, msg: errMsgInvalidInviteCode}
	}
	if err != nil {
		return joinResult{}, fmt.Errorf("query vanity invite: %w", err)
	}

	tier, tierErr := h.effectiveServerTierTx(ctx, tx, serverID)
	if tierErr != nil {
		return joinResult{}, fmt.Errorf("check vanity tier: %w", tierErr)
	}
	if !entitlements.ForServer(tier).AllowVanityInvite {
		return joinResult{}, &joinRejection{status: http.StatusNotFound, msg: errMsgInvalidInviteCode}
	}

	if status, msg, checkErr := checkBanAndMembership(tx, serverID, userID); checkErr != nil {
		return joinResult{}, fmt.Errorf("check ban/membership: %w", checkErr)
	} else if status != 0 {
		return joinResult{}, &joinRejection{status: status, msg: msg}
	}

	plan, captureErr := presencehook.Capture(ctx, h.graphPresence, tx, spec)
	if captureErr != nil {
		return joinResult{}, fmt.Errorf("capture vanity join presence: %w", captureErr)
	}

	if addErr := addMemberToServer(tx, serverID, userID, ""); addErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("add member to server: %w", addErr)
	}
	if _, useErr := tx.ExecContext(ctx, `UPDATE server_vanity_invites SET use_count = use_count + 1 WHERE server_id = $1`, serverID); useErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("increment vanity use count: %w", useErr)
	}
	if queued, fenceErr := erasurefence.OwnerErasureQueuedTx(ctx, tx, serverID); fenceErr != nil || queued {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		if fenceErr != nil {
			return joinResult{}, fmt.Errorf("check owner erasure: %w", fenceErr)
		}
		return joinResult{}, &joinRejection{status: http.StatusNotFound, msg: errMsgInvalidInviteCode}
	}

	timedOutUntil, timeoutErr := readMemberTimeoutTx(tx, serverID, userID)
	if timeoutErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("read restored timeout: %w", timeoutErr)
	}

	server, rawTag, fetchErr := h.fetchServer(tx, serverID)
	if fetchErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("fetch server: %w", fetchErr)
	}

	return joinResult{server: server, serverID: serverID, rawTag: rawTag, timedOutUntil: timedOutUntil},
		presencehook.Complete(ctx, h.graphPresence, tx, plan)
}

func (h *Handler) resolvePublicPreview(ctx context.Context, code string) (publicInvitePreview, bool, error) {
	if len(code) == 8 {
		preview, err := h.lookupPublicInvitePreview(code)
		if err == nil {
			return preview, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return publicInvitePreview{}, false, err
		}
	}
	if !vanityinvite.IsValidLookupSlug(code) {
		return publicInvitePreview{}, false, nil
	}
	var preview publicInvitePreview
	err := h.db.QueryRowContext(ctx, `
		SELECT s.id, s.name, s.icon_url, s.tag_text, s.tag_icon, s.tag_color
		FROM server_vanity_invites svi
		INNER JOIN servers s ON svi.server_id = s.id
		WHERE svi.slug = $1
		  AND NOT EXISTS (SELECT 1 FROM account_erasure_jobs j WHERE j.user_id = s.owner_id)
	`, vanityinvite.NormalizeLookup(code)).Scan(
		&preview.serverID, &preview.serverName, &preview.serverIcon,
		&preview.tagText, &preview.tagIcon, &preview.tagColor,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return publicInvitePreview{}, false, nil
	}
	if err != nil {
		return publicInvitePreview{}, false, err
	}
	if !entitlements.ForServer(h.getServerTier(ctx, preview.serverID)).AllowVanityInvite {
		return publicInvitePreview{}, false, nil
	}
	return preview, true, nil
}

type inviteInfoResult struct {
	serverID          string
	serverName        string
	serverIcon        *string
	serverBanner      *string
	memberCount       int
	tagText           sql.NullString
	tagIcon           sql.NullString
	tagColor          sql.NullString
	isDirectoryInvite bool
	effectiveNSFW     bool
	valid             bool
}

func (h *Handler) resolveInviteInfo(ctx context.Context, code string) (inviteInfoResult, bool, error) {
	if len(code) == 8 {
		info, found, err := h.lookupInviteInfoRandom(ctx, code)
		if err != nil || found {
			return info, found, err
		}
	}
	if !vanityinvite.IsValidLookupSlug(code) {
		return inviteInfoResult{}, false, nil
	}
	var info inviteInfoResult
	err := h.db.QueryRowContext(ctx, `
		SELECT svi.server_id, s.name, s.icon_url, s.banner_url,
		       (SELECT COUNT(*) FROM server_members WHERE server_id = s.id),
		       s.tag_text, s.tag_icon, s.tag_color
		FROM server_vanity_invites svi
		INNER JOIN servers s ON svi.server_id = s.id
		WHERE svi.slug = $1
		  AND NOT EXISTS (SELECT 1 FROM account_erasure_jobs j WHERE j.user_id = s.owner_id)
	`, vanityinvite.NormalizeLookup(code)).Scan(
		&info.serverID, &info.serverName, &info.serverIcon, &info.serverBanner,
		&info.memberCount, &info.tagText, &info.tagIcon, &info.tagColor,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return inviteInfoResult{}, false, nil
	}
	if err != nil {
		return inviteInfoResult{}, false, err
	}
	if !entitlements.ForServer(h.getServerTier(ctx, info.serverID)).AllowVanityInvite {
		return inviteInfoResult{}, false, nil
	}
	info.valid = true
	return info, true, nil
}

func (h *Handler) lookupInviteInfoRandom(ctx context.Context, code string) (inviteInfoResult, bool, error) {
	var (
		info      inviteInfoResult
		expiresAt *time.Time
		isRevoked bool
		maxUses   *int
		useCount  int
	)
	err := h.db.QueryRowContext(ctx, `
		SELECT si.server_id, si.expires_at, si.is_revoked, si.max_uses, si.use_count,
		       si.is_directory_invite, COALESCE(sdl.effective_nsfw, FALSE),
		       s.name, s.icon_url, s.banner_url,
		       (SELECT COUNT(*) FROM server_members WHERE server_id = s.id),
		       s.tag_text, s.tag_icon, s.tag_color
		FROM server_invites si
		INNER JOIN servers s ON si.server_id = s.id
		LEFT JOIN server_directory_listings sdl ON sdl.server_id = s.id
		WHERE si.code = $1
		  AND NOT EXISTS (SELECT 1 FROM account_erasure_jobs j WHERE j.user_id = s.owner_id)
	`, code).Scan(
		&info.serverID, &expiresAt, &isRevoked, &maxUses, &useCount,
		&info.isDirectoryInvite, &info.effectiveNSFW,
		&info.serverName, &info.serverIcon, &info.serverBanner, &info.memberCount,
		&info.tagText, &info.tagIcon, &info.tagColor,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return inviteInfoResult{}, false, nil
	}
	if err != nil {
		return inviteInfoResult{}, false, err
	}
	info.valid = inviteUsable(isRevoked, expiresAt, maxUses, useCount, time.Now().UTC())
	return info, true, nil
}
