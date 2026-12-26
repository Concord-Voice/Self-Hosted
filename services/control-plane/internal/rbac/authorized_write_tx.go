package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
)

// AuthorizedWriteRequest identifies the actor, server, session credential
// epoch, and required server permission for WithServerAuthorizedWriteTx.
type AuthorizedWriteRequest struct {
	ServerID   string
	ActorID    string
	TokenEpoch string
	Perm       Permission
}

// ErrAuthorizedWriteDenied is returned when the in-transaction permission
// re-check finds the actor no longer holds the required server permission.
var ErrAuthorizedWriteDenied = errors.New("actor no longer holds the required permission")

// WithServerAuthorizedWriteTx runs write inside a READ COMMITTED transaction
// prefixed with:
//  1. pg_advisory_xact_lock_shared on the server visibility key
//  2. credepoch.GuardFamilyTx (writer barrier + users FOR SHARE)
//  3. ResolveServerPermissionsTx + Has(req.Perm)
//
// Because the lock is shared, two callers do not block each other, while any
// exclusive-lock revoker (role mutations, kick, ban, ownership transfer)
// serializes cleanly with this write. Callers must NEVER acquire the
// exclusive lock inside write (upgrading shared->exclusive deadlocks).
// Note: the MFA enforcement toggle locks servers FOR NO KEY UPDATE rather than
// the exclusive advisory key, so it is ordered by read-after-commit only.
func WithServerAuthorizedWriteTx(
	ctx context.Context,
	db *sql.DB,
	resolver *Resolver,
	req AuthorizedWriteRequest,
	write func(ctx context.Context, tx *sql.Tx) error,
) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin authorized write tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			_ = rbErr
		}
	}()

	if err := LockServerVisibilityCaptureShared(ctx, tx, req.ServerID); err != nil {
		return err
	}
	if err := credepoch.GuardFamilyTx(ctx, tx, req.ActorID, req.TokenEpoch); err != nil {
		return err
	}
	actorPerms, err := resolver.ResolveServerPermissionsTx(ctx, tx, req.ServerID, req.ActorID)
	if err != nil {
		return err
	}
	if !actorPerms.Has(req.Perm) {
		return ErrAuthorizedWriteDenied
	}
	if err := write(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit authorized write tx: %w", err)
	}
	return nil
}
