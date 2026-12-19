package main

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func TestRollback236PreservesServerSubscriptionCheck(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is required for the PostgreSQL rollback test")
	}

	migrations, err := filepath.Abs(filepath.Join("..", "..", "migrations"))
	require.NoError(t, err)
	first231, err := os.ReadFile(filepath.Join("..", "..", "internal", "database", "testdata", "000231_server_subscriptions.first.up.sql"))
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		inherited bool
	}{
		{name: "original_231"},
		{name: "amended_231", inherited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := rollback236Schema(t, databaseURL)
			_, err := db.ExecContext(t.Context(), `
				CREATE TABLE users (id uuid PRIMARY KEY);
				CREATE TABLE servers (id uuid PRIMARY KEY);
				CREATE TABLE roles (permissions bigint NOT NULL);
			`)
			require.NoError(t, err)
			_, err = db.ExecContext(t.Context(), string(first231))
			require.NoError(t, err)

			var inheritedOID uint32
			if tc.inherited {
				// Reproduce the amended 231's constraint, including on Hosted
				// where the 231 migration file still has its original body.
				_, err := db.ExecContext(t.Context(), `
					ALTER TABLE server_subscriptions
					ADD CONSTRAINT server_subscriptions_code_no_stripe_ids_check
					CHECK (source <> 'code' OR (stripe_subscription_id IS NULL AND stripe_customer_id IS NULL))
				`)
				require.NoError(t, err)
				inheritedOID = rollback236ConstraintOID(t, db)
			}

			// The two histories differ only in the state coming from 231.
			// Use the real 236 up and the same runner the CLI uses for down.
			m := initMigrate(migrations)
			t.Cleanup(func() {
				sourceErr, dbErr := m.Close()
				require.NoError(t, sourceErr)
				require.NoError(t, dbErr)
			})
			require.NoError(t, m.Force(235))
			require.NoError(t, m.Steps(1))
			before := rollback236ConstraintOID(t, db)
			if tc.inherited {
				require.Equal(t, inheritedOID, before, "forward migration must leave the inherited check alone")
			}

			runDown(m, 1)
			requireRollback235(t, m)
			require.Equal(t, before, rollback236ConstraintOID(t, db), "rollback must preserve the same constraint")

			// Cross the boundary again in a single operation that also rolls
			// back 237. That migration must still remove its own column.
			require.NoError(t, m.Steps(2))
			runDown(m, 2)
			requireRollback235(t, m)
			require.Equal(t, before, rollback236ConstraintOID(t, db))
			var adjacentColumnExists bool
			require.NoError(t, db.QueryRowContext(t.Context(), `
				SELECT EXISTS (
					SELECT 1 FROM pg_attribute
					WHERE attrelid = 'users'::regclass
					  AND attname = 'entitlement_version' AND NOT attisdropped
				)
			`).Scan(&adjacentColumnExists))
			require.False(t, adjacentColumnExists, "rollback must apply migration 237 down normally")
		})
	}
}

func requireRollback235(t *testing.T, m *migrate.Migrate) {
	t.Helper()
	version, dirty, err := m.Version()
	require.NoError(t, err)
	require.Equal(t, uint(235), version)
	require.False(t, dirty)
}

func rollback236Schema(t *testing.T, databaseURL string) *sql.DB {
	t.Helper()
	owner, err := sql.Open("postgres", databaseURL)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })

	schema := "rollback236_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pq.QuoteIdentifier(schema)
	// nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- test-only generated and quoted schema identifier.
	_, err = owner.ExecContext(t.Context(), "CREATE SCHEMA "+identifier)
	require.NoError(t, err)
	t.Cleanup(func() {
		// nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query -- drop only the generated test schema.
		_, err := owner.Exec("DROP SCHEMA " + identifier + " CASCADE")
		require.NoError(t, err)
	})

	dsn, err := url.Parse(databaseURL)
	require.NoError(t, err)
	query := dsn.Query()
	query.Set("search_path", schema)
	dsn.RawQuery = query.Encode()
	t.Setenv("DATABASE_URL", dsn.String())
	t.Setenv("ENVIRONMENT", "test")

	db, err := sql.Open("postgres", dsn.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	var currentSchema string
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&currentSchema))
	require.Equal(t, schema, currentSchema)
	return db
}

func rollback236ConstraintOID(t *testing.T, db *sql.DB) uint32 {
	t.Helper()
	var oid uint32
	var validated bool
	err := db.QueryRowContext(t.Context(), `
		SELECT oid, convalidated
		FROM pg_constraint
		WHERE conrelid = 'server_subscriptions'::regclass
		  AND conname = 'server_subscriptions_code_no_stripe_ids_check'
	`).Scan(&oid, &validated)
	require.NoError(t, err, "server-subscription check must exist")
	require.True(t, validated)
	return oid
}
