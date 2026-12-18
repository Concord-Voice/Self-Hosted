package database_test

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	migration000238PrivacyRefusal = "cannot roll back 000238_channel_nsfw_and_privacy_gate: privacy_settings.nsfw_access_enabled contains enabled rows"
	migration000238ChannelRefusal = "cannot roll back 000238_channel_nsfw_and_privacy_gate: channels.is_nsfw contains enabled rows"
)

func migration000238UpSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000238_channel_nsfw_and_privacy_gate.up.sql")
}

func migration000238DownSQL(t *testing.T) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000238_channel_nsfw_and_privacy_gate.down.sql")
}

func migration000238ColumnPresent(t *testing.T, tx *sql.Tx, table, column string) bool {
	t.Helper()
	var exists bool
	err := tx.QueryRow(
		`SELECT EXISTS (
			SELECT 1
			FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = $1
			  AND column_name = $2
		)`,
		table, column,
	).Scan(&exists)
	require.NoError(t, err)
	return exists
}

func TestMigration000238_UpDownSymmetry(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	up := migration000238UpSQL(t)
	down := migration000238DownSQL(t)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	require.True(t, migration000238ColumnPresent(t, tx, "channels", "is_nsfw"))
	require.True(t, migration000238ColumnPresent(t, tx, "privacy_settings", "nsfw_access_enabled"))

	var dataType, isNullable, colDefault string
	require.NoError(t, tx.QueryRow(
		`SELECT data_type, is_nullable, column_default
		 FROM information_schema.columns
		 WHERE table_schema = current_schema()
		   AND table_name = 'channels'
		   AND column_name = 'is_nsfw'`,
	).Scan(&dataType, &isNullable, &colDefault))
	assert.Equal(t, "boolean", dataType)
	assert.Equal(t, "NO", isNullable)
	assert.Equal(t, "false", colDefault)

	require.NoError(t, tx.QueryRow(
		`SELECT data_type, is_nullable, column_default
		 FROM information_schema.columns
		 WHERE table_schema = current_schema()
		   AND table_name = 'privacy_settings'
		   AND column_name = 'nsfw_access_enabled'`,
	).Scan(&dataType, &isNullable, &colDefault))
	assert.Equal(t, "boolean", dataType)
	assert.Equal(t, "NO", isNullable)
	assert.Equal(t, "false", colDefault)

	beforeChannels := migrationSchemaSnapshot(t, tx, "channels")
	beforePrivacy := migrationSchemaSnapshot(t, tx, "privacy_settings")

	_, err = tx.Exec(down)
	require.NoError(t, err, "down migration must succeed when no rows have enabled flags")
	assert.False(t, migration000238ColumnPresent(t, tx, "channels", "is_nsfw"))
	assert.False(t, migration000238ColumnPresent(t, tx, "privacy_settings", "nsfw_access_enabled"))

	// Idempotent second down must succeed cleanly.
	_, err = tx.Exec(down)
	require.NoError(t, err, "a repeated down migration must be idempotent")

	_, err = tx.Exec(up)
	require.NoError(t, err, "up migration must re-apply cleanly after down")
	assert.Equal(t, beforeChannels, migrationSchemaSnapshot(t, tx, "channels"))
	assert.Equal(t, beforePrivacy, migrationSchemaSnapshot(t, tx, "privacy_settings"))
}

func TestMigration000238_DownGuardsRestrictViolation(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migration000238DownSQL(t)

	owner := testhelpers.CreateUser(t, db)
	serverID := testhelpers.CreateServer(t, db, owner)

	t.Run("refuses when privacy_settings.nsfw_access_enabled is TRUE", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		_, err = tx.Exec(
			`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)`,
			owner,
		)
		require.NoError(t, err)

		_, err = tx.Exec(down)
		migrationRequirePQError(t, err, "23001", "")
		assert.Contains(t, err.Error(), migration000238PrivacyRefusal)
	})

	t.Run("refuses when channels.is_nsfw is TRUE", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		_, err = tx.Exec(
			`INSERT INTO channels (id, server_id, name, type, position, is_nsfw)
			 VALUES ($1, $2, 'nsfw-guard-room', 'text', 0, TRUE)`,
			uuid.New(), serverID,
		)
		require.NoError(t, err)

		_, err = tx.Exec(down)
		migrationRequirePQError(t, err, "23001", "")
		assert.Contains(t, err.Error(), migration000238ChannelRefusal)
	})

	t.Run("succeeds when privacy_settings and channels rows have FALSE flags", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		_, err = tx.Exec(
			`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, FALSE)`,
			owner,
		)
		require.NoError(t, err)
		_, err = tx.Exec(
			`INSERT INTO channels (id, server_id, name, type, position, is_nsfw)
			 VALUES ($1, $2, 'sfw-room', 'text', 0, FALSE)`,
			uuid.New(), serverID,
		)
		require.NoError(t, err)

		_, err = tx.Exec(down)
		require.NoError(t, err)
		assert.False(t, migration000238ColumnPresent(t, tx, "privacy_settings", "nsfw_access_enabled"))
		assert.False(t, migration000238ColumnPresent(t, tx, "channels", "is_nsfw"))
	})

	t.Run("checks privacy_settings under ACCESS EXCLUSIVE lock", func(t *testing.T) {
		lockedUser := testhelpers.CreateUser(t, db)
		t.Cleanup(func() {
			_, _ = db.Exec(`DELETE FROM privacy_settings WHERE user_id = $1`, lockedUser)
		})
		migrationRequireGuardRunsUnderLock(t, db, down, "privacy_settings", migration000238PrivacyRefusal,
			func(tx *sql.Tx) error {
				_, err := tx.Exec(
					`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, TRUE)`,
					lockedUser,
				)
				return err
			})
		_, err := db.Exec(`DELETE FROM privacy_settings WHERE user_id = $1`, lockedUser)
		require.NoError(t, err)
	})

	t.Run("checks channels under ACCESS EXCLUSIVE lock", func(t *testing.T) {
		migrationRequireGuardRunsUnderLock(t, db, down, "channels", migration000238ChannelRefusal,
			func(tx *sql.Tx) error {
				_, err := tx.Exec(
					`INSERT INTO channels (id, server_id, name, type, position, is_nsfw)
					 VALUES ($1, $2, 'nsfw-lock-room', 'text', 0, TRUE)`,
					uuid.New(), serverID,
				)
				return err
			})
	})
}

func TestMigration000239_ChannelsTopLevelPartialIndexExists(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	var indexDef string
	err := db.QueryRow(
		`SELECT indexdef
		 FROM pg_indexes
		 WHERE schemaname = current_schema()
		   AND tablename = 'channels'
		   AND indexname = 'idx_channels_server_top_level'`,
	).Scan(&indexDef)
	require.NoError(t, err, "partial index idx_channels_server_top_level must exist after migrations")
	assert.Contains(t, indexDef, "(server_id)")
	assert.Contains(t, indexDef, "WHERE (linked_voice_channel_id IS NULL)")
}
