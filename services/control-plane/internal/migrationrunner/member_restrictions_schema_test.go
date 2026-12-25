package migrationrunner_test

import (
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func memberRestrictionsMigrationSQL(t *testing.T, direction string) string {
	t.Helper()
	dir := strings.TrimPrefix(controlPlaneMigrations(t), "file://")
	name := "000267_create_server_member_restrictions." + direction + ".sql"
	contents, err := fs.ReadFile(os.DirFS(dir), name)
	require.NoError(t, err)
	require.NotEmpty(t, contents)
	return string(contents)
}

func TestMemberRestrictionsSchema(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "restrictschemaowner")
	member := ts.CreateTestUser(t, "restrictschemamember")
	serverID := ts.CreateTestServer(t, owner.ID, "Restrict Schema")

	// Deafen without mute violates CHECK constraint (SQLSTATE 23514).
	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, server_muted, server_deafened)
		 VALUES ($1, $2, false, true)`,
		serverID, member.ID,
	)
	require.Error(t, err)
	var pgErr *pq.Error
	require.ErrorAs(t, err, &pgErr)
	assert.Equal(t, "23514", string(pgErr.Code))

	// Valid muted+deafened row succeeds.
	_, err = ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, timed_out_until, server_muted, server_deafened)
		 VALUES ($1, $2, $3, true, true)`,
		serverID, member.ID, time.Now().UTC().Add(time.Hour),
	)
	require.NoError(t, err)
}

func TestMemberRestrictionsCascade(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "restrictcascowner")
	memberA := ts.CreateTestUser(t, "restrictcasca")
	memberB := ts.CreateTestUser(t, "restrictcascb")
	serverA := ts.CreateTestServer(t, owner.ID, "Restrict Casc A")
	serverB := ts.CreateTestServer(t, owner.ID, "Restrict Casc B")

	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, server_muted) VALUES ($1, $2, true), ($3, $4, true)`,
		serverA, memberA.ID, serverB, memberB.ID,
	)
	require.NoError(t, err)

	_, err = ts.DB.Exec(`DELETE FROM servers WHERE id = $1`, serverA)
	require.NoError(t, err)
	var countA int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_member_restrictions WHERE server_id = $1`, serverA).Scan(&countA))
	assert.Zero(t, countA)

	_, err = ts.DB.Exec(`DELETE FROM users WHERE id = $1`, memberB.ID)
	require.NoError(t, err)
	var countB int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_member_restrictions WHERE user_id = $1`, memberB.ID).Scan(&countB))
	assert.Zero(t, countB)
}

func TestMemberRestrictionsDownRefusesLiveTombstone(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	db := ownerPool(t)
	owner := ts.CreateTestUser(t, "restrictdownowner")
	member := ts.CreateTestUser(t, "restrictdownmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Restrict Down")

	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tx.Rollback()) })

	_, err = tx.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, server_muted) VALUES ($1, $2, true)`,
		serverID, member.ID,
	)
	require.NoError(t, err)

	_, err = tx.Exec(`SAVEPOINT before_live_down`)
	require.NoError(t, err)
	_, downErr := tx.Exec(memberRestrictionsMigrationSQL(t, "down"))
	require.Error(t, downErr)
	var pgErr *pq.Error
	require.ErrorAs(t, downErr, &pgErr)
	assert.Equal(t, "23514", string(pgErr.Code))

	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT before_live_down`)
	require.NoError(t, err)

	// Expired-only row allows down, and up restores the table.
	_, err = tx.Exec(`UPDATE server_member_restrictions SET server_muted = false, server_deafened = false, timed_out_until = NOW() - INTERVAL '1 minute' WHERE server_id = $1 AND user_id = $2`, serverID, member.ID)
	require.NoError(t, err)
	_, err = tx.Exec(memberRestrictionsMigrationSQL(t, "down"))
	require.NoError(t, err)
	var exists bool
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('server_member_restrictions') IS NOT NULL`).Scan(&exists))
	assert.False(t, exists)

	_, err = tx.Exec(memberRestrictionsMigrationSQL(t, "up"))
	require.NoError(t, err)
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('server_member_restrictions') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists)
}
