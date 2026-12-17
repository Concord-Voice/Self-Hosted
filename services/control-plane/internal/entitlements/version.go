package entitlements

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"
)

const bumpUserEntitlementVersionSQL = `
	UPDATE users
	SET entitlement_version = entitlement_version + 1
	WHERE id = $1
	RETURNING entitlement_version`

// BumpUserEntitlementVersionTx atomically increments users.entitlement_version
// inside an active transaction and returns the new monotonic version. Callers
// locking multiple users MUST acquire users FOR UPDATE in ascending UUID order
// before calling this helper.
func BumpUserEntitlementVersionTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (int64, error) {
	if tx == nil {
		return 0, fmt.Errorf("bump user entitlement version: nil tx")
	}
	var version int64
	if err := tx.QueryRowContext(ctx, bumpUserEntitlementVersionSQL, userID).Scan(&version); err != nil {
		return 0, fmt.Errorf("bump user entitlement version: %w", err)
	}
	return version, nil
}

// BumpUserEntitlementVersionDB atomically increments users.entitlement_version
// outside a multi-row transaction (for example, post-erasure seat cleanup).
func BumpUserEntitlementVersionDB(ctx context.Context, db *sql.DB, userID uuid.UUID) (int64, error) {
	if db == nil {
		return 0, fmt.Errorf("bump user entitlement version: nil db")
	}
	var version int64
	if err := db.QueryRowContext(ctx, bumpUserEntitlementVersionSQL, userID).Scan(&version); err != nil {
		return 0, fmt.Errorf("bump user entitlement version: %w", err)
	}
	return version, nil
}
