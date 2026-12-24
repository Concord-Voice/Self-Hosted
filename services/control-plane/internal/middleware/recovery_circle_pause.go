package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// RecoveryCirclePaused stops public social recovery while preserving stored configuration.
func RecoveryCirclePaused(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
		"error":      "Recovery Circle recovery is temporarily paused. Use another recovery method.",
		"error_code": "recovery_circle_paused",
	})
}

// RecoveryCircleSetupPaused stops creating or replacing a Recovery Circle while
// social recovery is paused. Reading and deleting a saved one stay available.
func RecoveryCircleSetupPaused(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
		"error":      "Recovery Circle setup is temporarily paused. A saved Recovery Circle is not changed.",
		"error_code": "recovery_circle_paused",
	})
}
