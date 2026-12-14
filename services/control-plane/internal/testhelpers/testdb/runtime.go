package testdb

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dbroles"
)

// runtimeLoginLockID serialises the runtime login bootstrap across test
// processes that share one database. It differs from testDBAdvisoryLockID so
// a process holding the shared test lock never waits on itself.
const runtimeLoginLockID int64 = 0x434f4e434f5250 // "CONCORP"

// runtimeLoginLockTimeout bounds the bootstrap's wait for runtimeLoginLockID.
// A variable only so the package's own test can shorten it.
var runtimeLoginLockTimeout = 30 * time.Second

// errRuntimeLoginLock is the fixed bootstrap refusal when the lock wait times
// out. It names no URL, role password or verifier.
var errRuntimeLoginLock = errors.New("testdb: timed out waiting for the runtime login bootstrap lock")

// RuntimeDatabaseURL returns DatabaseURL with its user swapped for the
// database's runtime login role (dbroles.RuntimeRoleNames) and a password
// derived from the owner URL. Host, database and query parameters are kept.
func RuntimeDatabaseURL() (string, error) {
	return runtimeURLFor(DatabaseURL())
}

func runtimeURLFor(ownerURL string) (string, error) {
	u, err := url.Parse(ownerURL)
	if err != nil {
		return "", errors.New("testdb: parse database URL")
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		return "", errors.New("testdb: database URL names no database")
	}
	_, login := dbroles.RuntimeRoleNames(dbName)
	password, err := runtimePassword(u, dbName)
	if err != nil {
		return "", err
	}
	u.User = url.UserPassword(login, password)
	return u.String(), nil
}

// runtimePassword derives the runtime login password for a test database from
// the owner credential. It is deterministic, so every test process derives the
// same value, and uses PBKDF2 because its input is a password. It exists only
// in test helpers; production generates a random runtime password.
func runtimePassword(owner *url.URL, dbName string) (string, error) {
	ownerPassword, _ := owner.User.Password()
	key, err := pbkdf2.Key(sha256.New, ownerPassword, []byte("concord-test-runtime-login\x00"+dbName), runtimePasswordIterations, 32)
	if err != nil {
		return "", errors.New("testdb: derive runtime password")
	}
	return hex.EncodeToString(key), nil
}

// runtimePasswordIterations keeps the derivation cheap enough to run on every
// pool open.
const runtimePasswordIterations = 4096

// ensureRuntimeLogin gives the runtime login role LOGIN and the derived
// password when it cannot already sign in with it. It runs on the owner pool
// under runtimeLoginLockID so concurrent packages do not race.
func ensureRuntimeLogin(ctx context.Context, owner *sql.DB, runtimeURL string) error {
	if runtimeLoginWorks(ctx, runtimeURL) {
		return nil
	}
	u, err := url.Parse(runtimeURL)
	if err != nil {
		return errors.New("testdb: parse runtime database URL")
	}
	login := u.User.Username()
	password, _ := u.User.Password()

	conn, err := owner.Conn(ctx)
	if err != nil {
		return fmt.Errorf("testdb: reserve runtime login bootstrap connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	lockCtx, cancel := context.WithTimeout(ctx, runtimeLoginLockTimeout)
	defer cancel()
	tx, err := conn.BeginTx(lockCtx, nil)
	if err != nil {
		return fmt.Errorf("testdb: begin runtime login bootstrap: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(lockCtx, `SELECT pg_advisory_xact_lock($1)`, runtimeLoginLockID); err != nil {
		if errors.Is(lockCtx.Err(), context.DeadlineExceeded) {
			return errRuntimeLoginLock
		}
		return errors.New("testdb: take the runtime login bootstrap lock")
	}
	if runtimeLoginWorks(ctx, runtimeURL) {
		return nil
	}
	// Only constant SQL is sent: the role and password travel as bound,
	// transaction-local settings, and the server quotes them with format().
	// Errors are reported without their text, which can echo the password.
	if _, err := tx.ExecContext(ctx, `SELECT set_config('concord.runtime_login', $1, true), set_config('concord.runtime_password', $2, true)`, login, password); err != nil {
		return errors.New("testdb: stage the runtime login role LOGIN")
	}
	if _, err := tx.ExecContext(ctx, runtimeLoginGrantSQL); err != nil {
		return errors.New("testdb: grant the runtime login role LOGIN")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("testdb: commit the runtime login bootstrap")
	}
	return nil
}

// runtimeLoginGrantSQL reads the role and password from the settings staged
// in the same transaction, so the statement text holds neither.
const runtimeLoginGrantSQL = `DO $$BEGIN
 EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L',
  current_setting('concord.runtime_login'), current_setting('concord.runtime_password'));
END$$`

func runtimeLoginWorks(ctx context.Context, runtimeURL string) bool {
	db, err := sql.Open("postgres", runtimeURL)
	if err != nil {
		return false
	}
	defer func() { _ = db.Close() }()
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return db.PingContext(pingCtx) == nil
}

// adminPools holds one owner pool per test, so a fixture that calls AdminDB
// for every statement does not open a pool for each.
var adminPools sync.Map

// AdminDB opens a pool as the database owner for fixtures that need more than
// the runtime role may do: TRUNCATE, replica-mode statements, DDL and role
// changes. The pool is shared by every call of one test and closes when that
// test ends. Call it only from a test that already holds SetupTestDB's lock.
func AdminDB(t testing.TB) *sql.DB {
	t.Helper()
	if cached, ok := adminPools.Load(t); ok {
		return cached.(*sql.DB)
	}
	db, err := sql.Open("postgres", DatabaseURL())
	if err != nil {
		t.Fatalf("testdb: failed to open owner database: %v", err)
	}
	db.SetMaxOpenConns(3)
	db.SetMaxIdleConns(1)
	adminPools.Store(t, db)
	t.Cleanup(func() {
		adminPools.Delete(t)
		if err := db.Close(); err != nil {
			t.Errorf("testdb: failed to close owner database: %v", err)
		}
	})
	return db
}
