package channels

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/gin-gonic/gin"
)

func (h *Handler) serveChannelPage(c *gin.Context, server, viewer string) bool {
	page, err := collection.Parse(c, collection.Channels, viewer, server, "")
	if err != nil {
		collection.BadRequest(c)
		return true
	}
	if !page.Enabled {
		return false
	}
	ctx := c.Request.Context()
	items, err := h.visibleChannelPage(ctx, server, viewer, &page)
	var meta gin.H
	if err == nil && page.After == nil {
		meta, err = h.embeddedChannelGroups(ctx, server, viewer, page.Limit)
	}
	if err == nil {
		err = page.Render(c, "channels", meta, items)
	}
	if err != nil {
		h.log.Error("Failed to list channel page", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannels})
	}
	return true
}

// Use the very same group read and signed continuation as the standalone
// route. Reserve half the envelope for channels. A group name is varchar(100).
func (h *Handler) embeddedChannelGroups(ctx context.Context, server, viewer string, limit int) (gin.H, error) {
	page, err := collection.New(ctx, collection.Groups, viewer, server, "")
	if err != nil {
		return nil, err
	}
	page.Limit = limit
	groups, revision, err := h.groupSnapshot(ctx, page, server)
	if err != nil {
		return nil, err
	}
	body, _, err := page.Build("channel_groups", nil, groups, collection.MaxBytes/2)
	if err != nil {
		return nil, err
	}
	var embedded struct {
		Groups json.RawMessage `json:"channel_groups"`
		Next   *string         `json:"next_cursor"`
	}
	if err := json.Unmarshal(body, &embedded); err != nil {
		return nil, fmt.Errorf("decode embedded groups: %w", err)
	}
	return gin.H{"channel_groups": embedded.Groups, "channel_groups_next_cursor": embedded.Next, "channel_groups_order_revision": revision}, nil
}

// A bounded candidate window can be entirely hidden. The sealed continuation
// advances past the final examined candidate only when the visible rows fit.
// Build uses the last emitted key when either a byte or a row limit cuts first.
func (h *Handler) visibleChannelPage(ctx context.Context, server, viewer string, page *collection.Page) (items []collection.Item, err error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, fmt.Errorf("open channel page: %w", err)
	}
	defer func() {
		if e := tx.Rollback(); e != nil && !errors.Is(e, sql.ErrTxDone) {
			err = errors.Join(err, e)
		}
	}()
	candidates, err := channelCandidates(ctx, tx, server, page.After)
	if err != nil {
		return nil, err
	}
	if len(candidates) > collection.MaxLimit {
		candidates = candidates[:collection.MaxLimit]
		page.More = &candidates[len(candidates)-1].Key
	}
	ids := make([]string, 0, len(candidates))
	for _, it := range candidates {
		ids = append(ids, it.Key.ID)
	}
	visible, err := channelperm.VisibleChannels(ctx, tx, server, []string{viewer}, ids)
	if err != nil {
		return nil, fmt.Errorf("resolve visible channel page: %w", err)
	}
	allowed := make(map[string]bool, len(visible[viewer]))
	for _, id := range visible[viewer] {
		allowed[id] = true
	}
	for _, it := range candidates {
		if allowed[it.Key.ID] {
			items = append(items, it)
			if len(items) > page.Limit {
				break
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("finish channel page: %w", err)
	}
	return items, nil
}

type pagedChannel struct {
	models.Channel
	Created             *time.Time `json:"created_at"`
	Updated             *time.Time `json:"updated_at"`
	DescriptionDeferred bool       `json:"description_deferred,omitempty"`
}

func channelCandidates(ctx context.Context, tx *sql.Tx, server string, after *collection.Key) (items []collection.Item, err error) {
	var pos, created, id any
	if after != nil {
		pos, created, id = after.Position, after.Time, after.ID
	}
	rows, err := tx.QueryContext(ctx, `
 SELECT id,server_id,name,type,is_nsfw,
        CASE WHEN octet_length(description)<=$6 THEN description END,
        coalesce(octet_length(description)>$6,false),
        emoji,audio_quality_tier,group_id,linked_voice_channel_id,sync_permissions,position,
        expiration_window_seconds,expiration_updated_at,expiration_revision,expiration_backfill_mode IS NOT NULL,
        expiration_window_seconds IS NOT NULL AND expiration_include_pinned,created_at,updated_at
 FROM channels
 WHERE server_id=$1 AND ($2::integer IS NULL OR position>$2 OR
  (position=$2 AND ((created_at IS NULL AND ($3::timestamptz IS NOT NULL OR id>$4))
   OR (created_at,id)>($3,$4))))
 ORDER BY position ASC,created_at ASC NULLS LAST,id ASC LIMIT $5`,
		server, pos, created, id, collection.MaxLimit+1, collection.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("select channel page: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close channel page rows: %w", closeErr)
		}
	}()
	for rows.Next() {
		var ch pagedChannel
		err := rows.Scan(&ch.ID, &ch.ServerID, &ch.Name, &ch.Type, &ch.IsNSFW, &ch.Description, &ch.DescriptionDeferred, &ch.Emoji, &ch.AudioQualityTier, &ch.GroupID,
			&ch.LinkedVoiceChannelID, &ch.SyncPermissions, &ch.Position, &ch.ExpirationWindowSeconds, &ch.ExpirationUpdatedAt, &ch.ExpirationRevision,
			&ch.ExpirationBackfillPending, &ch.ExpirationIncludePinned, &ch.Created, &ch.Updated)
		if err != nil {
			return nil, fmt.Errorf("scan channel page: %w", err)
		}
		reduced := ch
		reduced.Description = nil
		reduced.DescriptionDeferred = true
		items = append(items, collection.Item{Key: collection.Key{ID: ch.ID, Time: ch.Created, Position: ch.Position}, Value: ch, Small: reduced})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate channel page: %w", err)
	}
	return items, nil
}
