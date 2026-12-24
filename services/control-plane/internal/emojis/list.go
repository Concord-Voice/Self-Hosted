package emojis

import (
	"context"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/gin-gonic/gin"
)

type myServerEmojis struct {
	ServerID string               `json:"server_id"`
	Limit    int                  `json:"limit"`
	Count    int                  `json:"count"`
	Emojis   []models.ServerEmoji `json:"emojis"`
}

// ListMyEmojis returns all custom emojis across servers the caller belongs to.
// GET /api/v1/users/me/emojis
func (h *Handler) ListMyEmojis(c *gin.Context) {
	ctx := c.Request.Context()
	userID := c.GetString(ctxKeyUserID)

	rows, err := h.db.QueryContext(ctx, `
		SELECT se.id, se.server_id, se.name, se.mime_type, se.file_size,
		       se.width, se.height, se.is_animated, se.uploader_id,
		       se.created_at, se.updated_at
		FROM server_emojis se
		INNER JOIN server_members sm ON sm.server_id = se.server_id
		WHERE sm.user_id = $1
		ORDER BY se.server_id, se.created_at ASC, se.id ASC
	`, userID)
	if err != nil {
		h.log.Error("Failed to query user emojis", jsonKeyError, err)
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return
	}
	defer h.closeRows(rows)

	serverIDs := make([]string, 0)
	byServer := make(map[string][]models.ServerEmoji)
	for rows.Next() {
		var e models.ServerEmoji
		if err := rows.Scan(
			&e.ID, &e.ServerID, &e.Name, &e.MimeType, &e.FileSize,
			&e.Width, &e.Height, &e.IsAnimated, &e.UploaderID,
			&e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			h.log.Error("Failed to scan user emoji", jsonKeyError, err)
			c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
			return
		}
		if _, exists := byServer[e.ServerID]; !exists {
			serverIDs = append(serverIDs, e.ServerID)
		}
		byServer[e.ServerID] = append(byServer[e.ServerID], e)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Failed to iterate user emojis", jsonKeyError, err)
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return
	}

	tiers := h.resolveServerTiers(ctx, serverIDs)
	servers := make([]myServerEmojis, 0, len(serverIDs))
	for _, sid := range serverIDs {
		emojis := byServer[sid]
		limit := entitlements.ForServer(tiers[sid]).MaxServerCustomEmoji
		computeAvailability(emojis, limit)
		servers = append(servers, myServerEmojis{
			ServerID: sid,
			Limit:    limit,
			Count:    len(emojis),
			Emojis:   emojis,
		})
	}

	c.JSON(http.StatusOK, gin.H{"servers": servers})
}

// ListEmojis returns all custom emojis for a server, annotated with availability.
// GET /api/v1/servers/:id/emojis
func (h *Handler) ListEmojis(c *gin.Context) {
	serverUUID, ok := parseCanonicalUUID(c.Param(paramServerID))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{jsonKeyError: errMsgInvalidServerID})
		return
	}
	serverID := serverUUID.String()
	userID := c.GetString(ctxKeyUserID)
	ctx := c.Request.Context()

	var isMember bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&isMember); err != nil {
		h.log.Error("Failed to check server membership for emojis", jsonKeyError, err)
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return
	}
	if !isMember {
		c.JSON(http.StatusForbidden, gin.H{jsonKeyError: "Not a member of this server"})
		return
	}

	tier := h.resolveServerTier(ctx, serverID)
	limit := entitlements.ForServer(tier).MaxServerCustomEmoji

	rows, err := h.db.QueryContext(ctx, `
		SELECT id, server_id, name, mime_type, file_size,
		       width, height, is_animated, uploader_id,
		       created_at, updated_at
		FROM server_emojis
		WHERE server_id = $1
		ORDER BY created_at ASC, id ASC
	`, serverID)
	if err != nil {
		h.log.Error("Failed to query server emojis", jsonKeyError, err)
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return
	}
	defer h.closeRows(rows)

	emojis := make([]models.ServerEmoji, 0)
	for rows.Next() {
		var e models.ServerEmoji
		if err := rows.Scan(
			&e.ID, &e.ServerID, &e.Name, &e.MimeType, &e.FileSize,
			&e.Width, &e.Height, &e.IsAnimated, &e.UploaderID,
			&e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			h.log.Error("Failed to scan server emoji", jsonKeyError, err)
			c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
			return
		}
		emojis = append(emojis, e)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Failed to iterate server emojis", jsonKeyError, err)
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return
	}

	computeAvailability(emojis, limit)
	c.JSON(http.StatusOK, gin.H{
		"emojis": emojis,
		"count":  len(emojis),
		"limit":  limit,
	})
}

func (h *Handler) resolveServerTier(ctx context.Context, serverID string) string {
	if h.serverTiers == nil {
		return entitlements.TierGroundspeed
	}
	return h.serverTiers.GetServerTier(ctx, serverID)
}

func (h *Handler) resolveServerTiers(ctx context.Context, serverIDs []string) map[string]string {
	if h.serverTiers == nil || len(serverIDs) == 0 {
		return map[string]string{}
	}
	return h.serverTiers.GetServerTiers(ctx, serverIDs)
}
