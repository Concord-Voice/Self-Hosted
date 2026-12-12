package testdb

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dbroles"
)

func TestRuntimeURL_SwapsOnlyTheUser(t *testing.T) {
	owner := "postgres://concord:owner-pw@db.example:6543/concord_test?sslmode=disable&connect_timeout=5" // #nosec G101 -- fixture URL, not a credential
	got, err := runtimeURLFor(owner)
	require.NoError(t, err)
	u, err := url.Parse(got)
	require.NoError(t, err)
	_, login := dbroles.RuntimeRoleNames("concord_test")
	require.Equal(t, login, u.User.Username())
	pw, ok := u.User.Password()
	require.True(t, ok)
	require.Len(t, pw, 64)
	require.NotContains(t, got, "owner-pw")
	require.Equal(t, "db.example:6543", u.Host)
	require.Equal(t, "/concord_test", u.Path)
	require.Equal(t, "disable", u.Query().Get("sslmode"))
	require.Equal(t, "5", u.Query().Get("connect_timeout"))

	other, err := runtimeURLFor(strings.Replace(owner, "owner-pw", "other-pw", 1))
	require.NoError(t, err)
	require.NotEqual(t, got, other, "the password derives from the owner credential")
}

func TestRuntimeURL_RefusesURLWithoutDatabase(t *testing.T) {
	_, err := runtimeURLFor("postgres://concord:pw@localhost:5432")
	require.Error(t, err)
}

func TestRuntimeDB_IsRuntimeRoleAndAdminDBIsOwner(t *testing.T) {
	require.NotEmpty(t, os.Getenv("DATABASE_URL"), "explicit isolated database required")
	owner, cleanup := SetupTestDB(t)
	defer cleanup()
	db := RuntimeDB(t, owner)

	var dbName, user string
	require.NoError(t, db.QueryRow(`SELECT current_database(), current_user`).Scan(&dbName, &user))
	_, login := dbroles.RuntimeRoleNames(dbName)
	// Mutation: open RuntimeDB with the owner URL.
	require.Equal(t, login, user)

	ownerURL, err := url.Parse(DatabaseURL())
	require.NoError(t, err)
	var adminUser string
	require.NoError(t, AdminDB(t).QueryRow(`SELECT current_user`).Scan(&adminUser))
	require.Equal(t, ownerURL.User.Username(), adminUser)

	_, err = db.Exec(`CREATE TABLE testdb_runtime_probe (x int)`)
	require.ErrorContains(t, err, "42501")
}

func TestEnsureRuntimeLogin_LockTimeoutFailsClosedWithoutPassword(t *testing.T) {
	require.NotEmpty(t, os.Getenv("DATABASE_URL"), "explicit isolated database required")
	_, cleanup := SetupTestDB(t)
	defer cleanup()
	admin := AdminDB(t)
	runtimeURL, err := RuntimeDatabaseURL()
	require.NoError(t, err)
	u, err := url.Parse(runtimeURL)
	require.NoError(t, err)
	login := u.User.Username()
	pw, _ := u.User.Password()

	// Hold the bootstrap lock elsewhere and make the derived login fail, so
	// the bootstrap has to wait for the lock.
	holder, err := admin.Conn(context.Background())
	require.NoError(t, err)
	defer func() { _ = holder.Close() }()
	_, err = holder.ExecContext(context.Background(), `SELECT pg_advisory_lock($1)`, runtimeLoginLockID)
	require.NoError(t, err)
	defer func() {
		_, _ = holder.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, runtimeLoginLockID)
	}()
	_, err = admin.Exec(`ALTER ROLE "` + login + `" NOLOGIN`)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, ensureRuntimeLogin(context.Background(), AdminDB(t), runtimeURL))
	})

	previous := runtimeLoginLockTimeout
	runtimeLoginLockTimeout = 300 * time.Millisecond
	defer func() { runtimeLoginLockTimeout = previous }()
	err = ensureRuntimeLogin(context.Background(), admin, runtimeURL)
	// Mutation: ALTER ROLE without the lock, or echo the URL in the error.
	require.ErrorIs(t, err, errRuntimeLoginLock)
	require.NotContains(t, err.Error(), pw)
	require.NotContains(t, err.Error(), DatabaseURL())
}
