//go:build integration

package expiration

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// ownerPool is the database owner's pool for fixtures that need more than the
// runtime role may do: DDL, triggers, functions and owner-only tables. The code
// under test keeps the runtime pool.
func ownerPool(t testing.TB) *sql.DB {
	t.Helper()
	return testdb.AdminDB(t)
}
