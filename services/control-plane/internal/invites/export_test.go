package invites

import (
	"context"
	"database/sql"
)

// CreatePendingKeyRequestsForTest runs the post-join key-request step on its
// own, so a test can drive it with a chosen context or around a concurrent
// visibility write.
func (h *Handler) CreatePendingKeyRequestsForTest(parent context.Context, serverID, userID string) {
	h.createPendingKeyRequests(parent, serverID, userID)
}

// InsertVisiblePendingKeyRequestsForTest exposes the insert statement, so a
// test can hand it a channel ID the resolver would never return.
func InsertVisiblePendingKeyRequestsForTest(
	ctx context.Context, tx *sql.Tx, serverID, userID string, channelIDs []string,
) ([]string, error) {
	return insertVisiblePendingKeyRequests(ctx, tx, serverID, userID, channelIDs)
}
