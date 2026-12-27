package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/gin-gonic/gin"
)

func (h *Handler) serveChannelOverridePage(c *gin.Context, serverID, channelID, userID string) bool {
	page, err := collection.Parse(c, collection.ChannelOverrides, userID, channelID, "")
	if err != nil {
		collection.BadRequest(c)
		return true
	}
	if !page.Enabled {
		return false
	}

	var (
		set   Permission
		items []collection.Item
	)
	if !h.withOverrideReadTx(c, "channel override page read", func(ctx context.Context, tx *sql.Tx) bool {
		var readErr error
		set, readErr = readOverrideScope(ctx, tx, serverID, effectiveScope{id: channelID})
		switch {
		case errors.Is(readErr, errEffectiveScopeNotFound):
			respondOverrideScopeNotFound(c, false)
			return false
		case readErr != nil:
			h.log.Error("Failed to query channel override page", "error", readErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}
		items, readErr = queryChannelOverridePage(ctx, tx, channelID, page)
		if readErr != nil {
			h.log.Error("Failed to query channel override page", "error", readErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}
		return true
	}) {
		return true
	}
	if err := page.Render(c, "overrides", gin.H{
		"overridable_permissions": overridablePermissionsWire(set),
		"capabilities":            overrideListCapabilities(),
	}, items); err != nil {
		h.log.Error("Failed to render channel override page", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
	}
	return true
}

func (h *Handler) serveCategoryOverridePage(c *gin.Context, serverID, categoryID, userID string) bool {
	page, err := collection.Parse(c, collection.CategoryOverrides, userID, categoryID, "")
	if err != nil {
		collection.BadRequest(c)
		return true
	}
	if !page.Enabled {
		return false
	}

	var items []collection.Item
	if !h.withOverrideReadTx(c, "category override page read", func(ctx context.Context, tx *sql.Tx) bool {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM channel_groups WHERE id = $1 AND server_id = $2)`, categoryID, serverID).Scan(&exists); err != nil {
			h.log.Error("Failed to query category override page", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}
		if !exists {
			respondOverrideScopeNotFound(c, true)
			return false
		}
		var readErr error
		items, readErr = queryCategoryOverridePage(ctx, tx, categoryID, page)
		if readErr != nil {
			h.log.Error("Failed to query category override page", "error", readErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}
		return true
	}) {
		return true
	}
	if err := page.Render(c, "overrides", gin.H{
		"overridable_permissions":         overridablePermissionsWire(ChannelOverridablePermissions),
		"overridable_permissions_by_type": overridablePermissionsByType(),
		"capabilities":                    overrideListCapabilities(),
	}, items); err != nil {
		h.log.Error("Failed to render category override page", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
	}
	return true
}

// The target class is non-null. Within it, sort a NULL timestamp after all
// actual timestamps, then compare IDs in either bucket.
const afterOverride = `
 AND ($2::text IS NULL OR target_type>$2 OR
      (target_type=$2 AND (
       (created_at IS NULL AND ($3::timestamptz IS NOT NULL OR id>$4)) OR
       (created_at,id)>($3,$4))))
 ORDER BY target_type ASC, created_at ASC NULLS LAST, id ASC LIMIT $5`

func queryChannelOverridePage(ctx context.Context, tx *sql.Tx, channelID string, page collection.Page) ([]collection.Item, error) {
	const query = `SELECT id, target_type, target_id, allow, inactive_any_rank, deny, created_at, updated_at
 FROM channel_permission_overrides WHERE channel_id=$1` + afterOverride
	return queryOverridePage(ctx, tx, query, channelID, page, false)
}

func queryCategoryOverridePage(ctx context.Context, tx *sql.Tx, categoryID string, page collection.Page) ([]collection.Item, error) {
	const query = `SELECT id, target_type, target_id, allow, inactive_any_rank, deny, created_at, updated_at
 FROM category_permission_overrides WHERE category_id=$1` + afterOverride
	return queryOverridePage(ctx, tx, query, categoryID, page, true)
}

func queryOverridePage(ctx context.Context, tx *sql.Tx, query, parentID string, page collection.Page, category bool) (items []collection.Item, err error) {
	var target, created, id any
	if after := page.After; after != nil {
		target, created, id = after.Target, after.Time, after.ID
	}
	rows, err := tx.QueryContext(ctx, query, parentID, target, created, id, page.Limit+1)
	if err != nil {
		return nil, fmt.Errorf("query override page: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close override page rows: %w", closeErr)
		}
	}()
	items = make([]collection.Item, 0, page.Limit+1)
	for rows.Next() {
		var row ChannelOverride
		var inactive int64
		var at, updated *time.Time
		if err := rows.Scan(&row.ID, &row.TargetType, &row.TargetID, &row.Allow, &inactive, &row.Deny, &at, &updated); err != nil {
			return nil, fmt.Errorf("scan override page: %w", err)
		}
		row.Allow = mergeAnyRank(row.Allow, inactive)
		row.ChannelID = parentID
		if at != nil {
			row.CreatedAt = at.UTC().Format(time.RFC3339Nano)
		}
		if updated != nil {
			row.UpdatedAt = updated.UTC().Format(time.RFC3339Nano)
		}
		item := collection.Item{Key: collection.Key{ID: row.ID, Time: at, Target: row.TargetType}, Value: row}
		if category {
			item.Value = CategoryOverride{ID: row.ID, CategoryID: parentID, TargetType: row.TargetType, TargetID: row.TargetID, Allow: row.Allow, Deny: row.Deny, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt}
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate override page: %w", err)
	}
	return items, nil
}
