package database_test

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// setupOwnerDB migrates the test database and returns an owner pool. The
// migration fixtures in this package run DDL, replay down and up migrations
// and rewrite roles, which the runtime role of testhelpers.SetupTestDB may not
// do. The owner pool closes before SetupTestDB's cleanup truncates.
func setupOwnerDB(t *testing.T) (*sql.DB, func()) {
	t.Helper()
	_, cleanup := testhelpers.SetupTestDB(t)
	return testdb.AdminDB(t), cleanup
}

// setupOwnerServer is setupOwnerDB for tests that take the whole test server:
// the server keeps its runtime pool, and ts.DB becomes the owner pool the
// fixtures run their DDL on.
func setupOwnerServer(t *testing.T) *testhelpers.TestServer {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	ts.DB = testdb.AdminDB(t)
	return ts
}
