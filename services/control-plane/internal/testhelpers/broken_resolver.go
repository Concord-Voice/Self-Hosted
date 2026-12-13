package testhelpers

import (
	"database/sql"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// BrokenResolver returns a *rbac.Resolver whose backing database is closed, so
// every permission computation (HasPermission / GetEffectivePermissions) fails
// with an error instead of returning a boolean.
//
// Pair it with a WORKING *sql.DB on the handler under test: the handler's own
// pre-permission queries (membership lookups, etc.) run on that working DB and
// still succeed, so control reaches — and isolates — the handler's
// `if permErr != nil { ... HTTP 500 }` branch. The full-router integration
// tests cannot otherwise reach that branch, because a healthy resolver never
// errors on a valid request; this is the sanctioned error-injection seam for
// covering those defensive 500 paths.
//
// The cache is backed by the supplied (working) Redis so a fresh lookup misses
// the cache and falls through to the closed DB (an empty/poisoned cache would
// otherwise short-circuit before the DB query).
func BrokenResolver(t *testing.T, rdb *redis.Client) *rbac.Resolver {
	t.Helper()
	closed, err := sql.Open("postgres", dbtest.DatabaseURL())
	require.NoError(t, err)
	// Close immediately: every subsequent query returns "sql: database is closed".
	require.NoError(t, closed.Close())
	return rbac.NewResolver(closed, rbac.NewPermissionCache(rdb), logger.New("test"))
}

// RefusePendingKeyRequestInserts makes every INSERT into pending_key_requests
// fail until the returned restore runs (it also runs at cleanup). With atCommit
// the refusal is a deferred constraint trigger, so the INSERT succeeds and the
// COMMIT fails, which reaches a handler's commit-error branch.
func RefusePendingKeyRequestInserts(t *testing.T, db *sql.DB, atCommit bool) (restore func()) {
	t.Helper()
	// REPLACE and DROP IF EXISTS let a run that was killed before cleanup be
	// followed by a fresh one instead of wedging on the leftovers.
	_, err := AdminDB(t).Exec(`CREATE OR REPLACE FUNCTION test_refuse_insert() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'insert refused by test'; END $$`)
	require.NoError(t, err)
	done := false
	restore = func() {
		if done {
			return
		}
		done = true
		if _, err := AdminDB(t).Exec(`DROP TRIGGER IF EXISTS test_refuse_insert ON pending_key_requests`); err != nil {
			t.Errorf("drop refuse-insert trigger: %v", err)
		}
		if _, err := AdminDB(t).Exec(`DROP FUNCTION IF EXISTS test_refuse_insert()`); err != nil {
			t.Errorf("drop refuse-insert function: %v", err)
		}
	}
	t.Cleanup(restore)
	create := `CREATE TRIGGER test_refuse_insert BEFORE INSERT ON pending_key_requests
		FOR EACH ROW EXECUTE FUNCTION test_refuse_insert()`
	if atCommit {
		create = `CREATE CONSTRAINT TRIGGER test_refuse_insert AFTER INSERT ON pending_key_requests
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_refuse_insert()`
	}
	_, err = AdminDB(t).Exec(`DROP TRIGGER IF EXISTS test_refuse_insert ON pending_key_requests`)
	require.NoError(t, err)
	_, err = AdminDB(t).Exec(create)
	require.NoError(t, err)
	return restore
}
