package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// opsMetricsRuntimeDB opens a pool as this database's runtime login role. The
// owner pool gives the role LOGIN with a random password inside this test
// only, and takes it away again at cleanup.
func opsMetricsRuntimeDB(t *testing.T) (owner, runtime *sql.DB, reader string) {
	t.Helper()
	testdb.SetupTestDB(t)
	owner = testdb.AdminDB(t)
	ctx := context.Background()
	var dbName string
	require.NoError(t, owner.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dbName))
	_, login := RuntimeRoleNames(dbName)
	raw := make([]byte, 24)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	secret := hex.EncodeToString(raw)
	//nolint:gosec // test-only: a derived role name and a random hex literal.
	_, err = owner.ExecContext(ctx, `ALTER ROLE `+pq.QuoteIdentifier(login)+` LOGIN PASSWORD `+pq.QuoteLiteral(secret))
	require.NoError(t, err)
	t.Cleanup(func() {
		//nolint:gosec // test-only: a derived role name.
		_, cleanupErr := owner.ExecContext(context.Background(), `ALTER ROLE `+pq.QuoteIdentifier(login)+` NOLOGIN PASSWORD NULL`)
		assert.NoError(t, cleanupErr)
	})
	parsed, err := url.Parse(testdb.DatabaseURL())
	require.NoError(t, err)
	parsed.User = url.UserPassword(login, secret)
	runtime, err = sql.Open("postgres", parsed.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = runtime.Close() })
	var current string
	require.NoError(t, runtime.QueryRowContext(ctx, `SELECT current_user`).Scan(&current))
	require.Equal(t, login, current)
	require.NoError(t, owner.QueryRowContext(ctx,
		`SELECT 'concord_ops_metrics_reader_' || md5(current_database())`).Scan(&reader))
	t.Cleanup(func() { assert.NoError(t, disableOpsMetricsReaderLogin(context.Background(), owner, reader)) })
	return owner, runtime, reader
}

func opsMetricsReaderLoginState(t *testing.T, owner *sql.DB, reader string) (canLogin, passwordNull bool) {
	t.Helper()
	require.NoError(t, owner.QueryRow(`SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE rolname = $1`,
		reader).Scan(&canLogin, &passwordNull))
	return canLogin, passwordNull
}

func TestOpsMetricsReaderWrappers_RuntimeCannotAlterRoleDirectly(t *testing.T) {
	_, runtime, reader := opsMetricsRuntimeDB(t)
	//nolint:gosec // test-only: a derived role name.
	_, err := runtime.Exec(`ALTER ROLE ` + pq.QuoteIdentifier(reader) + ` NOLOGIN`)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	assert.Equal(t, "42501", string(pqErr.Code))
}

func TestOpsMetricsReaderWrappers_EnableDisableOnRuntimePool(t *testing.T) {
	owner, runtime, reader := opsMetricsRuntimeDB(t)
	ctx := context.Background()

	secret, err := activateOpsMetricsReaderLogin(ctx, runtime, reader)
	require.NoError(t, err)
	assert.Regexp(t, opsMetricsReaderSecretPattern, secret)
	canLogin, passwordNull := opsMetricsReaderLoginState(t, owner, reader)
	assert.True(t, canLogin)
	assert.False(t, passwordNull)
	var bounded bool
	require.NoError(t, owner.QueryRow(`SELECT rolvaliduntil <= now() + interval '1 day 1 minute'
		FROM pg_roles WHERE rolname = $1`, reader).Scan(&bounded))
	assert.True(t, bounded)

	require.NoError(t, disableOpsMetricsReaderLogin(ctx, runtime, reader))
	canLogin, passwordNull = opsMetricsReaderLoginState(t, owner, reader)
	assert.False(t, canLogin)
	assert.True(t, passwordNull)
	isNull, err := opsMetricsReaderPasswordIsNull(ctx, runtime)
	require.NoError(t, err)
	assert.True(t, isNull)
}

func TestOpsMetricsReaderWrappers_SecretShapeIsChecked(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("A", 96), strings.Repeat("a", 95), strings.Repeat("0", 97), strings.Repeat("g", 96)} {
		assert.False(t, validOpsMetricsReaderSecret(bad), bad)
	}
	assert.True(t, validOpsMetricsReaderSecret(strings.Repeat("0a", 48)))
}

func TestOpsMetricsReaderWrappers_TerminateEndsOnlyReaderSessions(t *testing.T) {
	owner, runtime, reader := opsMetricsRuntimeDB(t)
	ctx := context.Background()
	secret, err := activateOpsMetricsReaderLogin(ctx, runtime, reader)
	require.NoError(t, err)
	readerURL, err := buildOpsMetricsReaderURL(testdb.DatabaseURL(), secret, reader)
	require.NoError(t, err)
	readerDB, err := sql.Open("postgres", readerURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readerDB.Close() })
	readerDB.SetMaxOpenConns(1)
	require.NoError(t, readerDB.PingContext(ctx))

	require.NoError(t, disableOpsMetricsReaderLogin(ctx, runtime, reader))
	var remaining int
	require.NoError(t, owner.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE usename = $1`, reader).Scan(&remaining))
	assert.Zero(t, remaining)
	require.NoError(t, runtime.PingContext(ctx), "the runtime's own session survives")
	require.NoError(t, owner.PingContext(ctx), "the owner's session survives")
}

func TestOpsMetricsReaderWrappers_Renew(t *testing.T) {
	owner, runtime, reader := opsMetricsRuntimeDB(t)
	ctx := context.Background()
	require.NoError(t, disableOpsMetricsReaderLogin(ctx, runtime, reader))
	err := RenewOpsMetricsReaderLogin(ctx, runtime)
	require.ErrorIs(t, err, ErrOpsMetricsReaderRenew)
	assert.Equal(t, ErrOpsMetricsReaderRenew.Error(), err.Error(), "one constant error, no wrapped driver error")

	secret, err := activateOpsMetricsReaderLogin(ctx, runtime, reader)
	require.NoError(t, err)
	_, err = owner.Exec(`DO $$ BEGIN EXECUTE format('ALTER ROLE %I VALID UNTIL %L',
		'concord_ops_metrics_reader_' || md5(current_database()), (now() + interval '1 hour')::text); END $$`)
	require.NoError(t, err)
	require.NoError(t, RenewOpsMetricsReaderLogin(ctx, runtime))
	var renewed bool
	require.NoError(t, owner.QueryRow(`SELECT rolvaliduntil > now() + interval '23 hours'
		FROM pg_roles WHERE rolname = $1`, reader).Scan(&renewed))
	assert.True(t, renewed)
	assert.Regexp(t, opsMetricsReaderSecretPattern, secret)
}

func TestOpsMetricsReaderWrappers_ErrorsNeverCarryTheDriverError(t *testing.T) {
	refused := opsMetricsWrapperError("activate operations metrics reader login", &pq.Error{Code: "55000", Message: "carries a statement"})
	assert.EqualError(t, refused, "activate operations metrics reader login: wrapper_refused")
	var pqErr *pq.Error
	assert.False(t, errors.As(refused, &pqErr))
	denied := opsMetricsWrapperError("disable operations metrics reader login", &pq.Error{Code: "42501"})
	assert.EqualError(t, denied, "disable operations metrics reader login: wrapper_refused")
	other := opsMetricsWrapperError("disable operations metrics reader login", sql.ErrConnDone)
	assert.EqualError(t, other, "disable operations metrics reader login: database_unavailable")
}
