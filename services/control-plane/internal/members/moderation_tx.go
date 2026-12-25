package members

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/gin-gonic/gin"
)

// beginModerationTx opens a transaction and acquires the canonical I-ORDER lock
// prefix before any child-row statement:
//  1. server visibility advisory lock
//  2. login-family writer barrier
//  3. actor and target users rows in sorted order (FOR NO KEY UPDATE)
//  4. servers row FOR SHARE (returns sql.ErrNoRows if the server is gone)
func (h *Handler) beginModerationTx(ctx context.Context, serverID, actorID, targetUserID string) (*sql.Tx, error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	rollback := func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Moderation transaction rollback failed", "error", rbErr, "server_id", serverID)
		}
	}

	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		rollback()
		return nil, fmt.Errorf("lock server visibility: %w", err)
	}
	if _, err := loginfamily.AcquireWriterBarrierTx(ctx, tx); err != nil {
		rollback()
		return nil, fmt.Errorf("acquire writer barrier: %w", err)
	}
	if err := lockModerationUsersTx(ctx, tx, actorID, targetUserID); err != nil {
		rollback()
		return nil, err
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM servers WHERE id = $1 FOR SHARE`, serverID).Scan(&exists); err != nil {
		rollback()
		return nil, err
	}
	return tx, nil
}

// runModerationTx executes fn inside beginModerationTx, maps vanished server
// or target errors to 404 notFoundMsg, commits when fn returns ok=true and
// err==nil, and confirms the returned AuditReceipt after commit.
func (h *Handler) runModerationTx(
	c *gin.Context,
	serverID, actorID, targetUserID, notFoundMsg, failMsg string,
	fn func(ctx context.Context, tx *sql.Tx) (rbac.AuditReceipt, bool, error),
) bool {
	ctx := c.Request.Context()
	tx, err := h.beginModerationTx(ctx, serverID, actorID, targetUserID)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, errModerationTargetGone) {
		c.JSON(http.StatusNotFound, gin.H{"error": notFoundMsg})
		return false
	}
	if err != nil {
		h.log.Error(failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return false
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Moderation transaction rollback failed", "error", rbErr, "server_id", serverID)
		}
	}()

	receipt, ok, err := fn(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": notFoundMsg})
		return false
	}
	if err != nil {
		h.log.Error(failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return false
	}
	if !ok {
		return false
	}
	if err := tx.Commit(); err != nil {
		h.log.Error(failMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
		return false
	}
	receipt.Confirm(ctx)
	return true
}
