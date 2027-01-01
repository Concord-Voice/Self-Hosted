package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
)

const (
	errMsgAccountInRecovery = "Account is currently in recovery"
	errMsgAuthUnavailable   = "Authentication temporarily unavailable"
	inRecoveryStateName     = "in_recovery"
	inRecoveryQueryTimeout  = 2 * time.Second
)

// rejectInRecovery rejects requests for accounts currently in in_recovery.
// Always active regardless of ACCOUNT_RECOVERY_WINDOW and fails closed (503)
// on database errors.
func (h *Handler) rejectInRecovery(c *gin.Context, userID string) bool {
	inRecovery, err := middleware.CheckInRecovery(c.Request.Context(), h.db, h.redis, userID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgAuthUnavailable})
		return true
	}
	if inRecovery {
		writeAccountInRecovery(c)
		return true
	}
	return false
}

// rejectInRecoveryTx checks account_recovery_states inside an open transaction
// so callers holding a users row lock never acquire a second pool connection.
// Always active regardless of ACCOUNT_RECOVERY_WINDOW and fails closed (503)
// on database errors.
func rejectInRecoveryTx(c *gin.Context, tx *sql.Tx, userID string) bool {
	ctx, cancel := context.WithTimeout(c.Request.Context(), inRecoveryQueryTimeout)
	defer cancel()

	var state string
	err := tx.QueryRowContext(
		ctx,
		`SELECT state FROM account_recovery_states WHERE user_id = $1`,
		userID,
	).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgAuthUnavailable})
		return true
	}
	if state == inRecoveryStateName {
		writeAccountInRecovery(c)
		return true
	}
	return false
}

func writeAccountInRecovery(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusForbidden, gin.H{
		"error":      errMsgAccountInRecovery,
		"error_code": middleware.ErrCodeAccountInRecovery,
	})
}
