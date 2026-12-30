package middleware

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

// RequireSetupCompleted enforces that accounts created under mandatory sign-up
// MFA (users.setup_completed_at IS NULL) cannot access protected application
// routes or mint WebSocket tickets until they enroll a qualifying possession
// factor (#110, spec §6.16). Fails closed on missing user (401) or DB errors (503).
func RequireSetupCompleted(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID := c.GetString("user_id")
		if userID == "" {
			abortUnauthorized(c)
			return
		}
		if db == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Service unavailable"})
			c.Abort()
			return
		}

		var completed bool
		err := db.QueryRowContext(c.Request.Context(),
			`SELECT setup_completed_at IS NOT NULL FROM users WHERE id = $1`, userID,
		).Scan(&completed)
		if errors.Is(err, sql.ErrNoRows) {
			abortUnauthorized(c)
			return
		}
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Authentication temporarily unavailable"})
			c.Abort()
			return
		}
		if !completed {
			c.JSON(http.StatusForbidden, gin.H{
				"error":      "MFA setup is required before using this account",
				"error_code": "mfa_setup_required",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}
