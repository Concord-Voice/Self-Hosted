package channels

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const maxChannelGroupsPerServer = 500

var (
	errGroupCapacity    = errors.New("channel group limit reached")
	errGroupRevision    = errors.New("channel group order changed")
	errGroupDestination = errors.New("invalid channel group destination")
)

// Read a sentinel beyond the movable set. Older, larger collections remain
// pageable and reducible, but we never renumber only a prefix.
type rankedGroup struct {
	id       string
	position int
}
type groupOrder []rankedGroup

func (h *Handler) readGroupOrder(ctx context.Context, tx *sql.Tx, server string) (groupOrder, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,position FROM channel_groups WHERE server_id=$1
 ORDER BY position,created_at,id LIMIT $2`, server, maxChannelGroupsPerServer+1)
	if err != nil {
		return nil, fmt.Errorf("read group ranks: %w", err)
	}
	defer h.closeRows(rows, "channel group ranks")
	var order groupOrder
	for rows.Next() {
		var g rankedGroup
		if err := rows.Scan(&g.id, &g.position); err != nil {
			return nil, fmt.Errorf("scan group rank: %w", err)
		}
		order = append(order, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate group ranks: %w", err)
	}
	return order, nil
}

func (order groupOrder) revision() string {
	if len(order) > maxChannelGroupsPerServer {
		return "over-limit"
	}
	input := make([]byte, 0, 42*len(order))
	for _, g := range order {
		input = strconv.AppendInt(input, int64(g.position), 10)
		input = append(input, ':')
		input = append(input, g.id...)
		input = append(input, ';')
	}
	digest := sha256.Sum256(input)
	return hex.EncodeToString(digest[:])
}

// All writers hold the server visibility lock. Only rows whose ordinal
// actually changed receive a fresh timestamp. Returned rows carry compatible
// post-commit updates for clients that have cached sparse ranks.
func (order groupOrder) normalize(ctx context.Context, tx *sql.Tx, server string) (groups []models.ChannelGroup, err error) {
	if len(order) > maxChannelGroupsPerServer {
		return nil, nil
	}
	changed := false
	ids := make([]string, len(order))
	for i, g := range order {
		ids[i] = g.id
		if i != g.position {
			changed = true
			order[i].position = i
		}
	}
	if !changed {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `UPDATE channel_groups AS g
 SET position=(r.ord-1)::integer,updated_at=NOW()
 FROM unnest($2::uuid[]) WITH ORDINALITY AS r(id,ord)
 WHERE g.server_id=$1 AND g.id=r.id AND g.position IS DISTINCT FROM r.ord-1
 RETURNING g.id,g.server_id,g.name,g.position,g.created_at,g.updated_at`, server, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("normalize channel group ranks: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close normalized channel groups: %w", closeErr)
		}
	}()

	groups = make([]models.ChannelGroup, 0, len(order))
	for rows.Next() {
		var group models.ChannelGroup
		if err := rows.Scan(&group.ID, &group.ServerID, &group.Name, &group.Position, &group.CreatedAt, &group.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan normalized channel group: %w", err)
		}
		groups = append(groups, group)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate normalized channel groups: %w", err)
	}
	return groups, nil
}

func (h *Handler) nextGroupPosition(ctx context.Context, tx *sql.Tx, server string) (int, []models.ChannelGroup, error) {
	order, err := h.readGroupOrder(ctx, tx, server)
	if err != nil {
		return 0, nil, err
	}
	if len(order) >= maxChannelGroupsPerServer {
		if collection.Enforced(ctx) {
			return 0, nil, errGroupCapacity
		}
		// During transition, an older client can still create groups. Ties at
		// the last representable rank are resolved by creation time and ID.
		return maxChannelGroupsPerServer - 1, nil, nil
	}
	normalized, err := order.normalize(ctx, tx, server)
	return len(order), normalized, err
}

func (h *Handler) moveGroup(ctx context.Context, tx *sql.Tx, server, id string, req UpdateChannelGroupRequest) (string, []models.ChannelGroup, error) {
	rank, err := requestedGroupRank(ctx, req)
	if err != nil {
		return "", nil, err
	}
	if rank == nil {
		return "", nil, nil
	}
	order, err := h.readGroupOrder(ctx, tx, server)
	if err != nil {
		return "", nil, err
	}
	if err := validateGroupMove(order, *rank, req.OrderRevision); err != nil {
		return "", nil, err
	}
	canonical, err := uuid.Parse(id)
	if err != nil {
		return "", nil, errGroupDestination
	}
	return order.move(ctx, tx, server, canonical.String(), *rank)
}

func requestedGroupRank(ctx context.Context, req UpdateChannelGroupRequest) (*int, error) {
	rank := req.Position
	if req.DestinationRank != nil || req.OrderRevision != nil {
		if rank != nil || req.DestinationRank == nil || req.OrderRevision == nil || *req.OrderRevision == "" {
			return nil, errGroupDestination
		}
		return req.DestinationRank, nil
	}
	if rank == nil || collection.Enforced(ctx) {
		return rank, nil
	}
	// Legacy PATCH sends an absolute position, sometimes beyond the current
	// list length. Keep the old interpretation until write enforcement starts.
	if *rank < 0 || *rank >= maxChannelGroupsPerServer {
		return nil, errGroupDestination
	}
	return nil, nil
}

func validateGroupMove(order groupOrder, rank int, revision *string) error {
	if rank < 0 || rank >= len(order) || rank >= maxChannelGroupsPerServer {
		return errGroupDestination
	}
	if len(order) > maxChannelGroupsPerServer {
		return errGroupCapacity
	}
	if revision != nil && *revision != order.revision() {
		return errGroupRevision
	}
	return nil
}

func (order groupOrder) move(ctx context.Context, tx *sql.Tx, server, id string, rank int) (string, []models.ChannelGroup, error) {
	original := slices.IndexFunc(order, func(g rankedGroup) bool { return g.id == id })
	if original < 0 {
		return "", nil, sql.ErrNoRows
	}
	target := order[original]
	order = slices.Delete(order, original, original+1)
	order = slices.Insert(order, rank, target)
	normalized, err := order.normalize(ctx, tx, server)
	if err != nil {
		return "", nil, err
	}
	return order.revision(), normalized, nil
}

func (h *Handler) refuseGroupOrder(c *gin.Context, tx *sql.Tx, err error, fault string) {
	if rb := tx.Rollback(); rb != nil && !errors.Is(rb, sql.ErrTxDone) {
		h.log.Error(logMsgGroupRollbackFailed, "error", rb)
		c.JSON(http.StatusInternalServerError, gin.H{"error": fault})
		return
	}
	switch {
	case errors.Is(err, errGroupCapacity):
		collection.LimitError(c, "channel_groups", maxChannelGroupsPerServer)
	case errors.Is(err, errGroupDestination):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid channel group rank or revision"})
	case errors.Is(err, errGroupRevision):
		c.JSON(http.StatusConflict, gin.H{"error": "Channel group order changed, retry", "code": "order_changed"})
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": errChannelGroupNotFound})
	default:
		h.log.Error(fault, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": fault})
	}
}

// The revision and returned rows must describe the same snapshot, including
// when a move commits between the two queries.
func (h *Handler) groupSnapshot(ctx context.Context, page collection.Page, server string) ([]collection.Item, string, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, "", fmt.Errorf("begin group page: %w", err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			h.log.Error(logMsgGroupRollbackFailed, "error", err)
		}
	}()
	items, err := h.channelGroupPage(ctx, tx, page, server)
	if err != nil {
		return nil, "", err
	}
	order, err := h.readGroupOrder(ctx, tx, server)
	if err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("finish group page: %w", err)
	}
	return items, order.revision(), nil
}
