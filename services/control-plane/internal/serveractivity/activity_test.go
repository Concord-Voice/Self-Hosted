package serveractivity_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serveractivity"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func activityFixture(t *testing.T) (*sql.DB, string, string, time.Time) {
	t.Helper()
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner := testhelpers.CreateUser(t, db)
	member := testhelpers.CreateUser(t, db)
	server := testhelpers.CreateServer(t, db, owner)
	testhelpers.AddServerMember(t, db, server, member)
	var joined time.Time
	require.NoError(t, db.QueryRow(`SELECT joined_at FROM server_members WHERE server_id=$1 AND user_id=$2`, server, member).Scan(&joined))
	return db, server.String(), member.String(), joined
}

// Records must be transaction-bound and tied to exactly the same membership
// incarnation. The message and voice paths use this helper after admission.
func TestRecordCurrentTx_CurrentMembershipOnly(t *testing.T) {
	db, serverID, userID, joined := activityFixture(t)
	ctx := context.Background()

	t.Run("committed activity is monotonic", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, serveractivity.RecordCurrentTx(ctx, tx, serverID, userID, joined))
		require.NoError(t, tx.Commit())
		var first time.Time
		require.NoError(t, db.QueryRow(`SELECT last_server_activity_at FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, userID).Scan(&first))

		tx, err = db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, serveractivity.RecordCurrentTx(ctx, tx, serverID, userID, joined))
		require.NoError(t, tx.Commit())
		var second time.Time
		require.NoError(t, db.QueryRow(`SELECT last_server_activity_at FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, userID).Scan(&second))
		assert.False(t, second.Before(first), "a later accepted event must not move activity backwards")
	})

	t.Run("rollback leaves no aggregate", func(t *testing.T) {
		owner := testhelpers.CreateUser(t, db)
		member := testhelpers.CreateUser(t, db)
		server := testhelpers.CreateServer(t, db, owner)
		testhelpers.AddServerMember(t, db, server, member)
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, serveractivity.RecordCurrentTx(ctx, tx, server.String(), member.String(), time.Now().Add(time.Second)))
		require.NoError(t, tx.Rollback())
		var n int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, server, member).Scan(&n))
		assert.Zero(t, n, "rolled-back writes must not become activity evidence")
	})

	t.Run("wrong incarnation is refused", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		err = serveractivity.RecordTx(ctx, tx, serverID, userID, joined.Add(-time.Second))
		require.ErrorIs(t, err, serveractivity.ErrMembershipIncarnationChanged)
		require.NoError(t, tx.Rollback())
	})
}
