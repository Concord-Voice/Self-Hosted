package members

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/gin-gonic/gin"
)

type banPageRow struct {
	BannedMember
	ReasonTruncated bool `json:"reason_truncated,omitempty"`
}

// serveBanPage runs after the existing ban permission check. Legacy callers
// keep the bare array. A moderation action never depends on the number of bans.
func (h *Handler) serveBanPage(c *gin.Context, viewer, server string) bool {
	p, err := collection.Parse(c, collection.Bans, viewer, server, "")
	if err != nil {
		collection.BadRequest(c)
		return true
	}
	if !p.Enabled {
		return false
	}
	items, err := h.banItems(c.Request.Context(), server, p)
	if err == nil {
		err = p.Render(c, "bans", nil, items)
	}
	if err != nil {
		h.log.Error("Failed to fetch ban page", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch bans"})
	}
	return true
}

func (h *Handler) banItems(ctx context.Context, server string, p collection.Page) (items []collection.Item, err error) {
	var afterID, afterTime any
	if p.After != nil {
		afterID, afterTime = p.After.ID, p.After.Time
	}
	rows, err := h.db.QueryContext(ctx, `
 SELECT sb.id,sb.user_id,u.username,u.display_name,u.avatar_url,
        sb.banned_by,bu.username,left(sb.reason,512),sb.created_at,
        coalesce(char_length(sb.reason)>512,false)
 FROM server_bans sb
 JOIN users u ON sb.user_id=u.id
 LEFT JOIN users bu ON sb.banned_by=bu.id
 WHERE sb.server_id=$1 AND (
   $2::uuid IS NULL OR
   ($3::timestamptz IS NULL AND (sb.created_at IS NOT NULL OR sb.id<$2)) OR
   (sb.created_at,sb.id)<($3,$2))
 ORDER BY sb.created_at DESC NULLS FIRST,sb.id DESC LIMIT $4`, server, afterID, afterTime, p.Limit+1)
	if err != nil {
		return nil, fmt.Errorf("select ban page: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close ban page rows: %w", closeErr)
		}
	}()
	items = make([]collection.Item, 0, p.Limit+1)
	for rows.Next() {
		var b banPageRow
		var created *time.Time
		if err := rows.Scan(&b.ID, &b.UserID, &b.Username, &b.DisplayName, &b.AvatarURL, &b.BannedBy, &b.BannedByName, &b.Reason, &created, &b.ReasonTruncated); err != nil {
			return nil, fmt.Errorf("scan ban: %w", err)
		}
		if created != nil {
			b.CreatedAt = created.Format(time.RFC3339Nano)
		}
		items = append(items, collection.Item{Key: collection.Key{ID: b.ID, Time: created}, Value: b})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ban page: %w", err)
	}
	return items, nil
}
