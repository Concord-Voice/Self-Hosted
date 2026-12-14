package database

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// closedPool is a pool that refuses every call without reaching a server.
func closedPool(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	return db
}

// The pool form of the probe answers for the pool's own role: the owner may
// apply migrations, the runtime role may not.
func TestCanRunMigrations_PoolAnswersForItsRole(t *testing.T) {
	testdb.SetupTestDB(t)
	ctx := context.Background()

	ok, err := CanRunMigrations(ctx, testdb.AdminDB(t))
	require.NoError(t, err)
	assert.True(t, ok, "the owner")

	ok, err = CanRunMigrations(ctx, testdb.RuntimeDB(t))
	require.NoError(t, err)
	assert.False(t, ok, "the runtime role")
}

func TestCanRunMigrations_BeginFailureIsAnError(t *testing.T) {
	ok, err := CanRunMigrations(context.Background(), closedPool(t))
	require.ErrorContains(t, err, "begin migration rights probe")
	assert.False(t, ok)
}

// A probe that cannot run reports an error, never "may not migrate".
func TestCanRunMigrationsTx_QueryFailureIsAnError(t *testing.T) {
	testdb.SetupTestDB(t)
	tx, err := testdb.AdminDB(t).BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.Exec(`SELECT 1/0`)
	require.Error(t, err)

	ok, err := CanRunMigrationsTx(context.Background(), tx)
	require.ErrorContains(t, err, "probe migration rights")
	assert.False(t, ok)
}

func TestRenewOpsMetricsReaderLogin_RefusesWithoutAUsablePool(t *testing.T) {
	ctx := context.Background()
	assert.ErrorIs(t, RenewOpsMetricsReaderLogin(ctx, nil), ErrOpsMetricsReaderRenew)
	err := RenewOpsMetricsReaderLogin(ctx, closedPool(t))
	assert.ErrorIs(t, err, ErrOpsMetricsReaderRenew)
	assert.Equal(t, ErrOpsMetricsReaderRenew.Error(), err.Error(), "the driver error is never wrapped")
}

func TestOpsMetricsReaderPasswordIsNull_ReportsAFailedRead(t *testing.T) {
	isNull, err := opsMetricsReaderPasswordIsNull(context.Background(), closedPool(t))
	require.ErrorContains(t, err, "read operations metrics reader password state")
	assert.False(t, isNull)
}

func TestActivateOpsMetricsReaderLogin_RefusesInvalidConfiguration(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		db   *sql.DB
		role string
	}{
		"no pool":       {nil, opsMetricsReaderFixtureRole},
		"bad role name": {closedPool(t), "postgres"},
	} {
		t.Run(name, func(t *testing.T) {
			secret, err := activateOpsMetricsReaderLogin(ctx, tc.db, tc.role)
			require.EqualError(t, err, "operations metrics reader activation configuration is invalid")
			assert.Empty(t, secret)
		})
	}
}
