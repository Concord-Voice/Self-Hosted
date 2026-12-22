package database_test

import (
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration000240UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000240_airspace_public_directory.up.sql")
}

func migration000240DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000240_airspace_public_directory.down.sql")
}

func migration000241UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000241_server_invites_directory_unique_idx.up.sql")
}

func migration000241DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000241_server_invites_directory_unique_idx.down.sql")
}

func migration000242UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000242_server_invites_directory_constraint_validate.up.sql")
}

func migration000242DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000242_server_invites_directory_constraint_validate.down.sql")
}

func TestMigration000240_SchemaAndConstraints(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	require.True(t, migration000238ColumnPresent(t, tx, "servers", "description"))
	require.True(t, migration000238ColumnPresent(t, tx, "server_invites", "is_directory_invite"))
	require.True(t, migration000238ColumnPresent(t, tx, "server_directory_listings", "effective_nsfw"))
	require.True(t, migration000238ColumnPresent(t, tx, "server_directory_listings", "search_document"))

	var createdByNullable string
	require.NoError(t, tx.QueryRow(`
		SELECT is_nullable
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'server_invites'
		  AND column_name = 'created_by'
	`).Scan(&createdByNullable))
	assert.Equal(t, "YES", createdByNullable)

	ownerID := uuid.NewString()
	serverID := uuid.NewString()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'hash')`,
		ownerID, "m240_owner_"+ownerID[:8], "m240_"+ownerID[:8]+"@example.com")
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'M240 Server', $2)`,
		serverID, ownerID)
	require.NoError(t, err)

	// Non-directory invite without created_by must fail CHECK constraint.
	_, err = tx.Exec(`SAVEPOINT sp_bad_invite`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO server_invites (id, server_id, code, created_by, is_directory_invite)
		VALUES ($1, $2, 'M240BAD1', NULL, FALSE)
	`, uuid.NewString(), serverID)
	require.Error(t, err)
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT sp_bad_invite`)
	require.NoError(t, err)

	// Directory invite without created_by must succeed.
	_, err = tx.Exec(`
		INSERT INTO server_invites (id, server_id, code, created_by, max_uses, expires_at, is_directory_invite)
		VALUES ($1, $2, 'M240DIR1', NULL, NULL, NULL, TRUE)
	`, uuid.NewString(), serverID)
	require.NoError(t, err)

	// Second active directory invite for the same server must fail unique partial index.
	_, err = tx.Exec(`SAVEPOINT sp_dup_dir_invite`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO server_invites (id, server_id, code, created_by, max_uses, expires_at, is_directory_invite)
		VALUES ($1, $2, 'M240DIR2', NULL, NULL, NULL, TRUE)
	`, uuid.NewString(), serverID)
	require.Error(t, err)
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT sp_dup_dir_invite`)
	require.NoError(t, err)

	// Multiple revoked directory invites are permitted.
	_, err = tx.Exec(`
		INSERT INTO server_invites (id, server_id, code, created_by, max_uses, expires_at, is_directory_invite, is_revoked)
		VALUES ($1, $2, 'M240REV1', NULL, NULL, NULL, TRUE, TRUE)
	`, uuid.NewString(), serverID)
	require.NoError(t, err)

	// Verify effective_nsfw generated column and listed/delisted CHECK constraint.
	_, err = tx.Exec(`
		INSERT INTO server_directory_listings (server_id, is_listed, is_nsfw, auto_nsfw)
		VALUES ($1, TRUE, FALSE, TRUE)
	`, serverID)
	require.NoError(t, err)

	var effectiveNSFW bool
	require.NoError(t, tx.QueryRow(
		`SELECT effective_nsfw FROM server_directory_listings WHERE server_id = $1`, serverID,
	).Scan(&effectiveNSFW))
	assert.True(t, effectiveNSFW)

	_, err = tx.Exec(`
		UPDATE server_directory_listings SET delisted_at = NOW() WHERE server_id = $1
	`, serverID)
	require.Error(t, err)
}

func TestMigration000240_GuardedDownAndReUp(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up240 := migration000240UpSQL(t)
	down240 := migration000240DownSQL(t)
	up241 := migration000241UpSQL(t)
	down241 := migration000241DownSQL(t)
	up242 := migration000242UpSQL(t)
	down242 := migration000242DownSQL(t)

	ownerID := uuid.NewString()
	serverID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'hash')`,
		ownerID, "m240_down_"+ownerID[:8], "m240_down_"+ownerID[:8]+"@example.com")
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'M240 Down Server', $2)`,
		serverID, ownerID)
	require.NoError(t, err)
	defer func() {
		_, _ = db.Exec(`DELETE FROM server_directory_listings WHERE server_id = $1`, serverID)
		_, _ = db.Exec(`DELETE FROM server_invites WHERE server_id = $1`, serverID)
		_, _ = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID)
		_, _ = db.Exec(`DELETE FROM users WHERE id = $1`, ownerID)
	}()

	// 1. Guarded down refuses when active listing exists.
	_, err = db.Exec(`INSERT INTO server_directory_listings (server_id, is_listed) VALUES ($1, TRUE)`, serverID)
	require.NoError(t, err)
	assertDownRefused000240(t, db, down240)

	// A never-published draft has no invite, delisting timestamp or server
	// description to trip the other guards. Its saved settings still matter.
	_, err = db.Exec(`UPDATE server_directory_listings
		SET is_listed = FALSE, primary_language = 'fr', tags = ARRAY['music']
		WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	assertDownRefused000240(t, db, down240)
	var language, tag string
	require.NoError(t, db.QueryRow(`SELECT primary_language, tags[1]
		FROM server_directory_listings WHERE server_id = $1`, serverID).Scan(&language, &tag))
	assert.Equal(t, "fr", language)
	assert.Equal(t, "music", tag)

	_, err = db.Exec(`DELETE FROM server_directory_listings WHERE server_id = $1`, serverID)
	require.NoError(t, err)

	// 2. Guarded down refuses when directory invite exists.
	_, err = db.Exec(`
		INSERT INTO server_invites (id, server_id, code, created_by, is_directory_invite)
		VALUES ($1, $2, 'M240DWN1', NULL, TRUE)
	`, uuid.NewString(), serverID)
	require.NoError(t, err)
	assertDownRefused000240(t, db, down240)
	_, err = db.Exec(`DELETE FROM server_invites WHERE server_id = $1`, serverID)
	require.NoError(t, err)

	// 3. Guarded down refuses when servers.description is non-null.
	_, err = db.Exec(`UPDATE servers SET description = 'desc' WHERE id = $1`, serverID)
	require.NoError(t, err)
	assertDownRefused000240(t, db, down240)
	_, err = db.Exec(`UPDATE servers SET description = NULL WHERE id = $1`, serverID)
	require.NoError(t, err)

	// 4. Clean down (242 -> 241 -> 240) and re-up (240 -> 241 -> 242).
	_, err = db.Exec(down242)
	require.NoError(t, err)
	_, err = db.Exec(down241)
	require.NoError(t, err)
	_, err = db.Exec(down240)
	require.NoError(t, err)
	_, err = db.Exec(up240)
	require.NoError(t, err)
	_, err = db.Exec(up241)
	require.NoError(t, err)
	_, err = db.Exec(up242)
	require.NoError(t, err)
}

func assertDownRefused000240(t *testing.T, db *sql.DB, downSQL string) {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(downSQL)
	require.Error(t, err)
	var pqErr *pq.Error
	if assert.ErrorAs(t, err, &pqErr) {
		assert.Equal(t, "23001", string(pqErr.Code), "expected restrict_violation (23001)")
	}
}
