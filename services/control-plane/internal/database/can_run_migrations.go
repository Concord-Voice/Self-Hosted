package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// canRunMigrationsQuery is true when the current role can apply migrations
// here: it may create objects in schema public and, once the version table
// exists, it holds its owner's rights. A superuser passes both checks.
const canRunMigrationsQuery = `
SELECT has_schema_privilege('public', 'CREATE')
   AND COALESCE(
         (SELECT pg_has_role(c.relowner, 'USAGE')
            FROM pg_catalog.pg_class c
           WHERE c.oid = to_regclass('public.schema_migrations')),
         true)`

// queryRower is the one method the probe needs, so it runs on a pool or a
// transaction alike.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// CanRunMigrationsTx reports whether the transaction's current role can apply
// the control plane's migrations. The runtime role cannot: it has no CREATE on
// public and is not a member of the version table's owner.
func CanRunMigrationsTx(ctx context.Context, tx *sql.Tx) (bool, error) {
	return canRunMigrations(ctx, tx)
}

// CanRunMigrations runs the same probe in a read-only transaction on db.
func CanRunMigrations(ctx context.Context, db *sql.DB) (ok bool, err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, fmt.Errorf("begin migration rights probe: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			ok = false
			err = errors.Join(err, fmt.Errorf("roll back migration rights probe: %w", rollbackErr))
		}
	}()
	return canRunMigrations(ctx, tx)
}

func canRunMigrations(ctx context.Context, q queryRower) (bool, error) {
	var ok bool
	if err := q.QueryRowContext(ctx, canRunMigrationsQuery).Scan(&ok); err != nil {
		return false, fmt.Errorf("probe migration rights: %w", err)
	}
	return ok, nil
}
