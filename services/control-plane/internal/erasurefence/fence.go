// Package erasurefence keeps members out of a server whose owner's account
// erasure is queued. The erasure deletes the server with the account, and its
// owner confirmed only the members present when the erasure was requested.
package erasurefence

import (
	"context"
	"database/sql"
)

// OwnerNotErasing is a predicate for a query that names the server row `s`.
// It is false while the server's owner has a queued erasure, so an invite
// preview reports such a server's invites as invalid, as the join does.
const OwnerNotErasing = `NOT EXISTS (SELECT 1 FROM account_erasure_jobs j WHERE j.user_id = s.owner_id)`

// OwnerErasureQueuedTx reports whether the server's owner has a queued
// erasure. Call it after the transaction's server_members insert, and roll
// back when it reports true. That insert's foreign-key check locks the server
// row FOR KEY SHARE, which conflicts with the FOR UPDATE the erasure request
// takes on every server its account owns before it queues the job. So an
// insert made while the request holds the server waits for its commit, and
// this later statement then sees the job; an insert that commits first is
// counted by the request's owned-server confirmation. Taking no lock before
// the insert keeps a server deleted in between reported by the insert.
func OwnerErasureQueuedTx(ctx context.Context, tx *sql.Tx, serverID string) (bool, error) {
	var queued bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM servers s WHERE s.id = $1 AND NOT `+OwnerNotErasing+`)`,
		serverID).Scan(&queued)
	return queued, err
}
