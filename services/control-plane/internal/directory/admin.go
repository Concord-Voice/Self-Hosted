package directory

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	eventDirectoryServerDelisted   = "directory_server_delisted"
	eventDirectoryServerReinstated = "directory_server_reinstated"
)

var errAdminServerNotFound = errors.New("directory admin: server not found")

// AdminGate is the issuer-authz middleware for Airspace moderation endpoints.
// Unset token disables the endpoints with 503; mismatching tokens return 403
// and record a denied entry in admin_audit_log.
func (h *Handler) AdminGate() gin.HandlerFunc {
	return func(c *gin.Context) {
		if h.adminToken == "" {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
				"error": "directory moderation is not enabled on this server",
			})
			return
		}
		provided := c.GetHeader("X-Admin-Token")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(h.adminToken)) != 1 {
			actor := sanitizeAdminActor(c.GetString("user_id"))
			if h.adminAudit != nil {
				evType := eventDirectoryServerDelisted
				if strings.HasSuffix(c.FullPath(), "/reinstate") {
					evType = eventDirectoryServerReinstated
				}
				if err := h.adminAudit.Write(c.Request.Context(), admin.AuditEvent{
					Actor:     actor,
					EventType: evType,
					Result:    admin.AuditDenied,
					SourceRef: "http_admin_token",
					Detail:    map[string]any{"path": c.FullPath()},
				}); err != nil {
					// Do not include the error: a driver error can carry database or request details.
					h.log.Warn("directory admin denied audit write failed", "event_type", evType)
				}
			}
			h.log.Warn("directory admin denied", "user_id", actor)
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden"})
			return
		}
		c.Next()
	}
}

// AdminDelistServer handles POST /api/v1/admin/directory/servers/:id/delist.
func (h *Handler) AdminDelistServer(c *gin.Context) {
	serverID := c.Param("id")
	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid server ID"})
		return
	}

	var req AdminDelistRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	reason, err := ValidateDelistReason(req.Reason, true)
	if err != nil {
		writeValidationOrBadRequest(c, err)
		return
	}

	if h.adminAudit == nil {
		h.log.Error("Admin directory delist failed: audit log unwired")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delist server"})
		return
	}
	actor := sanitizeAdminActor(c.GetString("user_id"))
	ctx := c.Request.Context()
	var delistedAt time.Time

	ev := admin.AuditEvent{
		Actor:     actor,
		EventType: eventDirectoryServerDelisted,
		Result:    admin.AuditSuccess,
		SourceRef: "http_admin_token",
		Detail: map[string]any{
			"server_id": serverID,
			"reason":    reason,
		},
	}

	err = h.adminAudit.WriteWith(ctx, ev, func(tx *sql.Tx, _ *admin.AuditEvent) error {
		var one int
		qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM servers WHERE id = $1 FOR NO KEY UPDATE`, serverID).Scan(&one)
		if errors.Is(qErr, sql.ErrNoRows) {
			return errAdminServerNotFound
		}
		if qErr != nil {
			return fmt.Errorf("lock server for delist: %w", qErr)
		}

		if qErr := tx.QueryRowContext(ctx, `
			INSERT INTO server_directory_listings (
				server_id, is_listed, listed_at, delisted_at, delisted_reason, updated_at
			) VALUES ($1, FALSE, NULL, NOW(), $2, NOW())
			ON CONFLICT (server_id) DO UPDATE SET
				is_listed       = FALSE,
				listed_at       = NULL,
				delisted_at     = NOW(),
				delisted_reason = EXCLUDED.delisted_reason,
				updated_at      = NOW()
			RETURNING delisted_at
		`, serverID, reason).Scan(&delistedAt); qErr != nil {
			return fmt.Errorf("delist directory listing: %w", qErr)
		}

		return revokeActiveDirectoryInvitesTx(ctx, tx, serverID)
	})
	if errors.Is(err, errAdminServerNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		return
	}
	if err != nil {
		h.log.Error("Admin directory delist failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delist server"})
		return
	}

	h.log.Info("Server delisted from directory", "server_id", serverID, "actor", actor)
	c.JSON(http.StatusOK, gin.H{
		"server_id":       serverID,
		"is_listed":       false,
		"delisted_at":     delistedAt,
		"delisted_reason": reason,
	})
}

// AdminReinstateServer handles POST /api/v1/admin/directory/servers/:id/reinstate.
func (h *Handler) AdminReinstateServer(c *gin.Context) {
	serverID := c.Param("id")
	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid server ID"})
		return
	}

	var req AdminReinstateRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
			return
		}
	}
	reason, err := ValidateDelistReason(req.Reason, false)
	if err != nil {
		writeValidationOrBadRequest(c, err)
		return
	}

	if h.adminAudit == nil {
		h.log.Error("Admin directory reinstate failed: audit log unwired")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reinstate server"})
		return
	}
	actor := sanitizeAdminActor(c.GetString("user_id"))
	ctx := c.Request.Context()

	detail := map[string]any{"server_id": serverID}
	if reason != "" {
		detail["reason"] = reason
	}
	ev := admin.AuditEvent{
		Actor:     actor,
		EventType: eventDirectoryServerReinstated,
		Result:    admin.AuditSuccess,
		SourceRef: "http_admin_token",
		Detail:    detail,
	}

	err = h.adminAudit.WriteWith(ctx, ev, func(tx *sql.Tx, _ *admin.AuditEvent) error {
		var one int
		qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM servers WHERE id = $1 FOR NO KEY UPDATE`, serverID).Scan(&one)
		if errors.Is(qErr, sql.ErrNoRows) {
			return errAdminServerNotFound
		}
		if qErr != nil {
			return fmt.Errorf("lock server for reinstate: %w", qErr)
		}

		if _, qErr := tx.ExecContext(ctx, `
			UPDATE server_directory_listings
			SET delisted_at = NULL, delisted_reason = NULL, updated_at = NOW()
			WHERE server_id = $1
		`, serverID); qErr != nil {
			return fmt.Errorf("reinstate directory listing: %w", qErr)
		}
		return nil
	})
	if errors.Is(err, errAdminServerNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		return
	}
	if err != nil {
		h.log.Error("Admin directory reinstate failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reinstate server"})
		return
	}

	h.log.Info("Server reinstated in directory", "server_id", serverID, "actor", actor)
	c.JSON(http.StatusOK, gin.H{
		"server_id":  serverID,
		"reinstated": true,
	})
}

func sanitizeAdminActor(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
