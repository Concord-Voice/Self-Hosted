package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/lib/pq"
)

// OverrideTargetLimit is the maximum combined override targets on one parent.
const OverrideTargetLimit = 100

// ErrOverrideTargetLimit reports an attempted override target growth past the limit.
var ErrOverrideTargetLimit = errors.New("override target limit reached")

func validateOverrideTargetTx(ctx context.Context, tx *sql.Tx, serverID, targetType, targetID string) error {
	var exists bool
	var err error
	switch targetType {
	case "role":
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1 AND server_id = $2)`, targetID, serverID).Scan(&exists)
	case "user":
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM server_members WHERE user_id = $1 AND server_id = $2)`, targetID, serverID).Scan(&exists)
	default:
		return errInvalidOverrideTarget
	}
	if err != nil {
		return fmt.Errorf("validate override target: %w", err)
	}
	if exists {
		return nil
	}
	if targetType == "role" {
		return errForeignRoleTarget
	}
	return errInvalidOverrideTarget
}

// EnsureChannelOverrideCapacityTx permits replacement of an existing target
// and otherwise gates only a new target while collection enforcement is active.
// The caller owns the server visibility and channel authority locks.
func EnsureChannelOverrideCapacityTx(ctx context.Context, tx *sql.Tx, channelID, targetType, targetID string) error {
	if !collection.Enforced(ctx) {
		return nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = $2 AND target_id = $3)`, channelID, targetType, targetID).Scan(&exists); err != nil {
		return fmt.Errorf("check existing channel override target: %w", err)
	}
	if exists {
		return nil
	}
	return checkChannelOverrideTargetLimitTx(ctx, tx, channelID)
}

// EnsureCategoryOverrideCapacityTx permits replacement of an existing target
// and otherwise gates only a new target while collection enforcement is active.
// The caller owns the server visibility and category authority locks.
func EnsureCategoryOverrideCapacityTx(ctx context.Context, tx *sql.Tx, categoryID, targetType, targetID string) error {
	if !collection.Enforced(ctx) {
		return nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM category_permission_overrides WHERE category_id = $1 AND target_type = $2 AND target_id = $3)`, categoryID, targetType, targetID).Scan(&exists); err != nil {
		return fmt.Errorf("check existing category override target: %w", err)
	}
	if exists {
		return nil
	}
	return checkCategoryOverrideTargetLimitTx(ctx, tx, categoryID)
}

func checkChannelOverrideTargetLimitTx(ctx context.Context, tx *sql.Tx, channelID string) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM channel_permission_overrides WHERE channel_id = $1 LIMIT $2) AS capped`, channelID, OverrideTargetLimit).Scan(&count); err != nil {
		return fmt.Errorf("count channel override targets: %w", err)
	}
	if count >= OverrideTargetLimit {
		return ErrOverrideTargetLimit
	}
	return nil
}

func checkCategoryOverrideTargetLimitTx(ctx context.Context, tx *sql.Tx, categoryID string) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM category_permission_overrides WHERE category_id = $1 LIMIT $2) AS capped`, categoryID, OverrideTargetLimit).Scan(&count); err != nil {
		return fmt.Errorf("count category override targets: %w", err)
	}
	if count >= OverrideTargetLimit {
		return ErrOverrideTargetLimit
	}
	return nil
}

// EnsureCategoryOverrideSyncCapacityTx refuses copying an over-limit category
// into a synchronized child. Existing over-limit children remain reducible.
// The caller owns the server visibility and exact category child locks.
func EnsureCategoryOverrideSyncCapacityTx(ctx context.Context, tx *sql.Tx, categoryID string) error {
	if !collection.Enforced(ctx) {
		return nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM category_permission_overrides WHERE category_id = $1 LIMIT $2) AS capped`, categoryID, OverrideTargetLimit+1).Scan(&count); err != nil {
		return fmt.Errorf("count category override sync targets: %w", err)
	}
	if count > OverrideTargetLimit {
		return ErrOverrideTargetLimit
	}
	return nil
}

// An existing, oversized category may receive neutral edits. Its full sync must
// not introduce any new target on a child while the source is over policy.
// Apply the same membership, role and linked-chat filters as the copy.
func checkCategoryPropagationTx(ctx context.Context, tx *sql.Tx, categoryID string, childIDs []string) error {
	if len(childIDs) == 0 {
		return nil
	}
	if err := EnsureCategoryOverrideSyncCapacityTx(ctx, tx, categoryID); !errors.Is(err, ErrOverrideTargetLimit) {
		return err
	}
	var growth bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM category_permission_overrides o
 JOIN channel_groups g ON g.id=o.category_id
 JOIN channels ch ON ch.server_id=g.server_id AND ch.id=ANY($2::uuid[]) AND ch.linked_voice_channel_id IS NULL
 WHERE o.category_id=$1 AND
 (o.target_type<>'role' OR EXISTS(SELECT 1 FROM roles r WHERE r.server_id=g.server_id AND r.id=o.target_id))
 AND (o.target_type<>'user' OR EXISTS(SELECT 1 FROM server_members m WHERE m.server_id=g.server_id AND m.user_id=o.target_id))
 AND NOT EXISTS(SELECT 1 FROM channel_permission_overrides existing
 WHERE existing.channel_id=ch.id AND existing.target_type=o.target_type AND existing.target_id=o.target_id)
 )`, categoryID, pq.Array(childIDs)).Scan(&growth)
	if err != nil {
		return fmt.Errorf("check override propagation: %w", err)
	}
	if growth {
		return ErrOverrideTargetLimit
	}
	return nil
}
