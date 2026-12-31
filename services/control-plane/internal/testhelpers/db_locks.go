package testhelpers

import (
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// AdvisoryLockCounts returns how many backends hold and how many wait on the
// bigint advisory lock key. PostgreSQL stores a bigint advisory key as classid
// (high 32 bits) and objid (low 32 bits) with objsubid 1.
//
// It returns an error instead of failing the test, so it is safe inside a
// require.Eventually condition, which runs off the test goroutine.
func AdvisoryLockCounts(db *sql.DB, key int64) (granted, waiting int, err error) {
	high := int64(uint64(key) >> 32)       //nolint:gosec // bit split of the advisory key
	low := int64(uint64(key) & 0xffffffff) //nolint:gosec // bit split of the advisory key
	err = db.QueryRow(`
		SELECT COUNT(*) FILTER (WHERE granted), COUNT(*) FILTER (WHERE NOT granted)
		FROM pg_locks
		WHERE locktype = 'advisory' AND objsubid = 1
		  AND classid::bigint = $1 AND objid::bigint = $2`, high, low).Scan(&granted, &waiting)
	return granted, waiting, err
}

// AdvisoryLockWaiters counts the backends blocked on the advisory lock key.
func AdvisoryLockWaiters(db *sql.DB, key int64) (int, error) {
	_, waiting, err := AdvisoryLockCounts(db, key)
	return waiting, err
}

// RequireAdvisoryLockWaiters waits until at least want backends are blocked on
// the advisory lock key. The poll query's error is returned to Eventually as
// "not yet", never as a failure from the polling goroutine.
func RequireAdvisoryLockWaiters(t *testing.T, db *sql.DB, key int64, want int, msg string) {
	t.Helper()
	require.Eventually(t, func() bool {
		waiting, err := AdvisoryLockWaiters(db, key)
		return err == nil && waiting >= want
	}, 5*time.Second, 10*time.Millisecond, msg)
}

// RequireAdvisoryLockHeld waits until some backend holds the advisory lock key.
func RequireAdvisoryLockHeld(t *testing.T, db *sql.DB, key int64, msg string) {
	t.Helper()
	require.Eventually(t, func() bool {
		granted, _, err := AdvisoryLockCounts(db, key)
		return err == nil && granted >= 1
	}, 5*time.Second, 10*time.Millisecond, msg)
}

// OpenDBWithParams opens a second pool on the test database with extra DSN
// parameters appended (for example "default_transaction_isolation=repeatable%20read").
// The pool closes at cleanup.
func OpenDBWithParams(t *testing.T, params string) *sql.DB {
	t.Helper()
	dsn := dbtest.DatabaseURL()
	if params != "" {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn += sep + params
	}
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// hideTableSQL holds constant statements for each table a test may hide, so no
// statement is built from a caller's string. Add a table here to hide it.
var hideTableSQL = map[string]struct{ hidden, hide, restore string }{
	"channel_permission_overrides": {
		hidden:  "channel_permission_overrides_hidden_for_test",
		hide:    `ALTER TABLE channel_permission_overrides RENAME TO channel_permission_overrides_hidden_for_test`,
		restore: `ALTER TABLE channel_permission_overrides_hidden_for_test RENAME TO channel_permission_overrides`,
	},
	"pending_key_requests": {
		hidden:  "pending_key_requests_hidden_for_test",
		hide:    `ALTER TABLE pending_key_requests RENAME TO pending_key_requests_hidden_for_test`,
		restore: `ALTER TABLE pending_key_requests_hidden_for_test RENAME TO pending_key_requests`,
	},
	"account_key_bindings": {
		hidden:  "account_key_bindings_hidden_for_test",
		hide:    `ALTER TABLE account_key_bindings RENAME TO account_key_bindings_hidden_for_test`,
		restore: `ALTER TABLE account_key_bindings_hidden_for_test RENAME TO account_key_bindings`,
	},
	"credential_upgrade_tickets": {
		hidden:  "credential_upgrade_tickets_hidden_for_test",
		hide:    `ALTER TABLE credential_upgrade_tickets RENAME TO credential_upgrade_tickets_hidden_for_test`,
		restore: `ALTER TABLE credential_upgrade_tickets_hidden_for_test RENAME TO credential_upgrade_tickets`,
	},
	"pending_registrations": {
		hidden:  "pending_registrations_hidden_for_test",
		hide:    `ALTER TABLE pending_registrations RENAME TO pending_registrations_hidden_for_test`,
		restore: `ALTER TABLE pending_registrations_hidden_for_test RENAME TO pending_registrations`,
	},
	"server_identity": {
		hidden:  "server_identity_hidden_for_test",
		hide:    `ALTER TABLE server_identity RENAME TO server_identity_hidden_for_test`,
		restore: `ALTER TABLE server_identity_hidden_for_test RENAME TO server_identity`,
	},
	"user_preferences": {
		hidden:  "user_preferences_hidden_for_test",
		hide:    `ALTER TABLE user_preferences RENAME TO user_preferences_hidden_for_test`,
		restore: `ALTER TABLE user_preferences_hidden_for_test RENAME TO user_preferences`,
	},
}

// HideTable renames table so statements on it fail. The returned restore is
// idempotent and also runs at cleanup. It fails the test when a renamed table
// from an earlier, killed run is still there, rather than papering over it.
func HideTable(t *testing.T, db *sql.DB, table string) (restore func()) {
	t.Helper()
	stmts, ok := hideTableSQL[table]
	require.True(t, ok, "HideTable has no statements for %s; add them to hideTableSQL", table)
	var leftover bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, stmts.hidden).Scan(&leftover))
	require.False(t, leftover,
		"leftover table %s from an earlier killed run; rename it back to %s before rerunning", stmts.hidden, table)
	_, err := AdminDB(t).Exec(stmts.hide)
	require.NoError(t, err)
	var once sync.Once
	restore = func() {
		once.Do(func() {
			if _, err := AdminDB(t).Exec(stmts.restore); err != nil {
				t.Errorf("restore %s: %v", table, err)
			}
		})
	}
	t.Cleanup(restore)
	return restore
}
