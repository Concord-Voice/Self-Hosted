package database_test

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration000217UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000217_server_tags.up.sql")
}

func migration000217DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000217_server_tags.down.sql")
}

func migration000218UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000218_users_badge_server_id_idx.up.sql")
}

func migration000218DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000218_users_badge_server_id_idx.down.sql")
}

type migration217Queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func migration000217ColumnsPresent(t *testing.T, q migration217Queryer) (hasBadge bool, serverTagCols int, hasConstraint bool) {
	t.Helper()
	require.NoError(t, q.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = 'users'
			  AND column_name = 'badge_server_id'
		)`).Scan(&hasBadge))
	require.NoError(t, q.QueryRow(`
		SELECT COUNT(*) FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'servers'
		  AND column_name IN ('tag_text', 'tag_icon', 'tag_color')`).Scan(&serverTagCols))
	require.NoError(t, q.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = 'servers_tag_tuple_consistency'
		)`).Scan(&hasConstraint))
	return hasBadge, serverTagCols, hasConstraint
}

func migration000218IndexValid(t *testing.T, q migration217Queryer) (present bool, valid bool) {
	t.Helper()
	err := q.QueryRow(`
		SELECT i.indisvalid
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema()
		  AND c.relname = 'idx_users_badge_server_id'`).Scan(&valid)
	if err == sql.ErrNoRows {
		return false, false
	}
	require.NoError(t, err)
	return true, valid
}

func TestMigration000217_ServersTagTupleConsistencyConstraint(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	owner := testhelpers.CreateUser(t, db)
	serverID := testhelpers.CreateServer(t, db, owner)

	validCases := []struct {
		name  string
		text  any
		icon  any
		color any
	}{
		{name: "CONTROL valid 3-column tuple", text: "APEX", icon: "shield", color: "cobalt"},
		{name: "CONTROL 2-char minimum", text: "go", icon: "star", color: "rose"},
		{name: "CONTROL 5-char 20-byte utf8 boundary", text: "𠀀𠀀𠀀𠀀𠀀", icon: "flame", color: "ember"},
		{name: "CONTROL all-NULL tuple", text: nil, icon: nil, color: nil},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := db.Exec(
				`UPDATE servers SET tag_text = $2, tag_icon = $3, tag_color = $4 WHERE id = $1`,
				serverID, tc.text, tc.icon, tc.color,
			)
			require.NoError(t, err)
		})
	}

	invalidCases := []struct {
		name  string
		text  any
		icon  any
		color any
	}{
		{name: "partial tuple text only", text: "APEX", icon: nil, color: nil},
		{name: "partial tuple text and icon only", text: "APEX", icon: "shield", color: nil},
		{name: "partial tuple missing text", text: nil, icon: "shield", color: "cobalt"},
		{name: "1-char tag_text", text: "A", icon: "shield", color: "cobalt"},
		{name: "6-char tag_text", text: "ABCDEF", icon: "shield", color: "cobalt"},
		{name: "empty tag_icon", text: "APEX", icon: "", color: "cobalt"},
		{name: "empty tag_color", text: "APEX", icon: "shield", color: ""},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := db.Exec(
				`UPDATE servers SET tag_text = $2, tag_icon = $3, tag_color = $4 WHERE id = $1`,
				serverID, tc.text, tc.icon, tc.color,
			)
			migrationRequirePQError(t, err, "23514", "servers_tag_tuple_consistency")
		})
	}
}

func TestMigration000217_DownRefusesWhenTagOrBadgeDataExists(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	down := migration000217DownSQL(t)
	owner := testhelpers.CreateUser(t, db)
	serverID := testhelpers.CreateServer(t, db, owner)

	t.Run("refuses when servers.tag_text is non-null", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		_, err = tx.Exec(
			`UPDATE servers SET tag_text = 'APEX', tag_icon = 'shield', tag_color = 'cobalt' WHERE id = $1`,
			serverID,
		)
		require.NoError(t, err)

		_, err = tx.Exec(down)
		migrationRequirePQError(t, err, "23001", "")
		assert.Contains(t, err.Error(), "servers tag columns contain non-null data")
	})

	t.Run("refuses when users.badge_server_id is non-null", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		_, err = tx.Exec(`UPDATE users SET badge_server_id = $2 WHERE id = $1`, owner, serverID)
		require.NoError(t, err)

		_, err = tx.Exec(down)
		migrationRequirePQError(t, err, "23001", "")
		assert.Contains(t, err.Error(), "users.badge_server_id contains non-null data")
	})

	t.Run("checks servers tag columns only after holding ACCESS EXCLUSIVE lock", func(t *testing.T) {
		t.Cleanup(func() {
			_, _ = db.Exec(`UPDATE servers SET tag_text = NULL, tag_icon = NULL, tag_color = NULL WHERE id = $1`, serverID)
		})
		migrationRequireGuardRunsUnderLock(t, db, down, "servers", "servers tag columns contain non-null data",
			func(tx *sql.Tx) error {
				_, err := tx.Exec(
					`UPDATE servers SET tag_text = 'APEX', tag_icon = 'shield', tag_color = 'cobalt' WHERE id = $1`,
					serverID,
				)
				return err
			})
	})

	t.Run("checks users.badge_server_id only after holding ACCESS EXCLUSIVE lock", func(t *testing.T) {
		t.Cleanup(func() {
			_, _ = db.Exec(`UPDATE users SET badge_server_id = NULL WHERE id = $1`, owner)
		})
		migrationRequireGuardRunsUnderLock(t, db, down, "users", "users.badge_server_id contains non-null data",
			func(tx *sql.Tx) error {
				_, err := tx.Exec(`UPDATE users SET badge_server_id = $2 WHERE id = $1`, owner, serverID)
				return err
			})
	})

	t.Run("succeeds in rolled-back tx when tag and badge data are empty", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		_, err = tx.Exec(down)
		require.NoError(t, err)

		hasBadge, serverTagCols, hasConstraint := migration000217ColumnsPresent(t, tx)
		assert.False(t, hasBadge)
		assert.Zero(t, serverTagCols)
		assert.False(t, hasConstraint)
	})

	hasBadge, serverTagCols, hasConstraint := migration000217ColumnsPresent(t, db)
	assert.True(t, hasBadge)
	assert.Equal(t, 3, serverTagCols)
	assert.True(t, hasConstraint)
}

func TestMigration000217And000218_UpDownUpRoundTrip(t *testing.T) {
	up217 := migration000217UpSQL(t)
	down217 := migration000217DownSQL(t)
	up218 := migration000218UpSQL(t)
	down218 := migration000218DownSQL(t)

	// SetupTestDB registers its cleanup first; our cleanup runs before it (LIFO)
	// so the shared DB is always restored to 000217+000218 before truncation.
	db, _ := testhelpers.SetupTestDB(t)
	t.Cleanup(func() {
		hasBadge, serverTagCols, hasConstraint := migration000217ColumnsPresent(t, db)
		if !hasBadge || serverTagCols != 3 || !hasConstraint {
			if _, err := db.Exec(up217); err != nil {
				t.Errorf("cleanup: restore 000217: %v", err)
			}
		}
		if present, valid := migration000218IndexValid(t, db); !present || !valid {
			if _, err := db.Exec(up218); err != nil {
				t.Errorf("cleanup: restore 000218: %v", err)
			}
		}
	})

	hasBadge, serverTagCols, hasConstraint := migration000217ColumnsPresent(t, db)
	require.True(t, hasBadge)
	require.Equal(t, 3, serverTagCols)
	require.True(t, hasConstraint)
	present, valid := migration000218IndexValid(t, db)
	require.True(t, present)
	require.True(t, valid)

	// 000218 down -> 000217 down (plus idempotent repeat) -> 000217 up -> 000218 up.
	_, err := db.Exec(down218)
	require.NoError(t, err, "000218 down must drop partial index concurrently")
	present, _ = migration000218IndexValid(t, db)
	assert.False(t, present, "idx_users_badge_server_id must be gone after 000218 down")

	_, err = db.Exec(down217)
	require.NoError(t, err, "000217 down must succeed when tag and badge data are empty")
	hasBadge, serverTagCols, hasConstraint = migration000217ColumnsPresent(t, db)
	assert.False(t, hasBadge)
	assert.Zero(t, serverTagCols)
	assert.False(t, hasConstraint)

	_, err = db.Exec(down217)
	require.NoError(t, err, "000217 down must be idempotent")

	_, err = db.Exec(up217)
	require.NoError(t, err, "000217 up must re-apply cleanly")
	hasBadge, serverTagCols, hasConstraint = migration000217ColumnsPresent(t, db)
	assert.True(t, hasBadge)
	assert.Equal(t, 3, serverTagCols)
	assert.True(t, hasConstraint)

	_, err = db.Exec(up218)
	require.NoError(t, err, "000218 up must recreate partial index concurrently")
	present, valid = migration000218IndexValid(t, db)
	assert.True(t, present)
	assert.True(t, valid)
}
