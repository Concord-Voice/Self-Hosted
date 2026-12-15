package admin_test

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// ownerPool is the database owner's pool for fixtures that write what the
// runtime role may not: direct audit rows and their cleanup, SET ROLE to the
// audit role, and DDL. The code under test keeps the runtime pool.
func ownerPool(t testing.TB) *sql.DB {
	t.Helper()
	return testdb.AdminDB(t)
}
