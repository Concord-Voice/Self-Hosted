package reportcontract

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Handler is the route surface mounted on POST /api/v1/reports and
// POST /api/v1/reports/screenshots. Standalone self-hosted deployments always
// mount NewDisabledHandler.
type Handler interface {
	Submit(c *gin.Context)
	UploadScreenshot(c *gin.Context)
	Enabled() bool
}

// DisabledHandler refuses all report submissions and screenshot uploads before
// reading request bodies, logging payload bytes, or touching storage.
type DisabledHandler struct{}

// NewDisabledHandler returns the fail-closed self-hosted reporting handler.
func NewDisabledHandler() *DisabledHandler {
	return &DisabledHandler{}
}

// Enabled always returns false for DisabledHandler.
func (*DisabledHandler) Enabled() bool {
	return false
}

// Submit rejects authenticated report submissions with 503 reporting_disabled.
func (*DisabledHandler) Submit(c *gin.Context) {
	refuseDisabled(c)
}

// UploadScreenshot rejects authenticated screenshot uploads with 503 reporting_disabled.
func (*DisabledHandler) UploadScreenshot(c *gin.Context) {
	refuseDisabled(c)
}

func refuseDisabled(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if c.GetString("user_id") == "" {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "reporting_disabled"})
}
