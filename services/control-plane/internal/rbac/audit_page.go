package rbac

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/gin-gonic/gin"
)

type auditPageRow struct {
	AuditEntry
	MetadataDeferred bool `json:"metadata_deferred,omitempty"`
	ReasonTruncated  bool `json:"reason_truncated,omitempty"`
}

// serveAuditPage leaves legacy offset and limit parsing to GetAuditLog.
func (h *Handler) serveAuditPage(c *gin.Context, server string) bool {
	p, err := collection.Parse(c, collection.Audit, c.GetString("user_id"), server, "")
	if err != nil {
		collection.BadRequest(c)
		return true
	}
	if !p.Enabled {
		return false
	}
	entries, err := h.audit.pageItems(c.Request.Context(), server, p)
	if err == nil {
		err = p.Render(c, "entries", gin.H{"limit": p.Limit}, entries)
	}
	if err != nil {
		h.log.Error("Failed to fetch audit page", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch audit log"})
	}
	return true
}

func (a *AuditWriter) pageItems(ctx context.Context, server string, p collection.Page) (items []collection.Item, err error) {
	var afterID, afterTime any
	if p.After != nil {
		afterID, afterTime = p.After.ID, p.After.Time
	}
	// Bound the historical field in the projection only. The underlying audit
	// record remains intact. Defer exceptional metadata as a single unit.
	rows, err := a.db.QueryContext(ctx, `
 SELECT id,server_id,actor_id,action,target_type,target_id,created_at,
        CASE WHEN octet_length(preview::text)<=$5 THEN preview END,
        coalesce(octet_length(preview::text)>$5,false),truncated
 FROM (
  SELECT id,server_id,actor_id,action,target_type,target_id,created_at,
    CASE WHEN jsonb_typeof(metadata->'reason')='string'
         THEN jsonb_set(metadata,'{reason}',to_jsonb(left(metadata->>'reason',512))) ELSE metadata END AS preview,
    coalesce(jsonb_typeof(metadata->'reason')='string' AND char_length(metadata->>'reason')>512,false) AS truncated
  FROM audit_log
  WHERE server_id=$1 AND (created_at > NOW() - INTERVAL '45 days') IS NOT FALSE AND (
    $2::uuid IS NULL OR
    ($3::timestamptz IS NULL AND (created_at IS NOT NULL OR id<$2)) OR
    (created_at,id)<($3,$2))
  ORDER BY created_at DESC NULLS FIRST,id DESC LIMIT $4
 ) AS page ORDER BY created_at DESC NULLS FIRST,id DESC`, server, afterID, afterTime, p.Limit+1, collection.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("select audit page: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close audit page rows: %w", closeErr)
		}
	}()
	items = make([]collection.Item, 0, p.Limit+1)
	for rows.Next() {
		var e auditPageRow
		var created *time.Time
		var meta []byte
		if err := rows.Scan(&e.ID, &e.ServerID, &e.ActorID, &e.Action, &e.TargetType, &e.TargetID, &created, &meta, &e.MetadataDeferred, &e.ReasonTruncated); err != nil {
			return nil, fmt.Errorf("scan audit page: %w", err)
		}
		if created != nil {
			e.CreatedAt = created.Format(time.RFC3339Nano)
		}
		small := e
		small.MetadataDeferred = true
		if len(meta) > 0 {
			e.Metadata, err = decodeAuditMetadata(e.Action, meta)
			if err != nil {
				return nil, fmt.Errorf("decode audit page: %w", err)
			}
		}
		items = append(items, collection.Item{Key: collection.Key{ID: e.ID, Time: created}, Value: e, Small: small})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit page: %w", err)
	}
	return items, nil
}
