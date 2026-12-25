package database_test

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func columnMaxLen(t *testing.T, db *sql.DB, tableName, columnName string) int {
	t.Helper()
	var maxLen int
	err := db.QueryRow(`
		SELECT character_maximum_length
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = $1
		  AND column_name = $2
	`, tableName, columnName).Scan(&maxLen)
	require.NoError(t, err)
	return maxLen
}

func TestMigration000262_UpDownUpAndSchemaInvariants(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up262 := migrationReadFile(t, "../../migrations/000262_create_server_emojis.up.sql")
	down262 := migrationReadFile(t, "../../migrations/000262_create_server_emojis.down.sql")

	var exists bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass('public.server_emojis') IS NOT NULL`).Scan(&exists))
	require.True(t, exists, "server_emojis table must exist after 000262 up")
	assert.Equal(t, 64, columnMaxLen(t, db, "message_reactions", "emoji"))
	assert.Equal(t, 64, columnMaxLen(t, db, "dm_message_reactions", "emoji"))

	// Verify CHECK constraints on server_emojis inside a rolled-back transaction.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	uid := uuid.New()
	serverID := uuid.New()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig262u', 'mig262u@example.com', 'h')`, uid)
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Mig262 Server', $2)`, serverID, uid)
	require.NoError(t, err)

	emojiID := uuid.New()
	validKey := "emojis/" + serverID.String() + "/" + emojiID.String()

	assertCheckViolation := func(savepointName, wantConstraint, query string, args ...any) {
		t.Helper()
		_, spErr := tx.Exec("SAVEPOINT " + savepointName)
		require.NoError(t, spErr)

		_, execErr := tx.Exec(query, args...)
		require.Error(t, execErr, "expected CHECK constraint %s violation", wantConstraint)
		var pqErr *pq.Error
		require.True(t, errors.As(execErr, &pqErr), "expected *pq.Error, got %T: %v", execErr, execErr)
		assert.Equal(t, "23514", string(pqErr.Code), "expected SQLSTATE 23514 (check_violation)")
		assert.Equal(t, wantConstraint, pqErr.Constraint)

		_, spErr = tx.Exec("ROLLBACK TO SAVEPOINT " + savepointName)
		require.NoError(t, spErr)
		_, spErr = tx.Exec("RELEASE SAVEPOINT " + savepointName)
		require.NoError(t, spErr)
	}

	assertCheckViolation("sp_bad_name", "server_emojis_name_format", `
		INSERT INTO server_emojis (id, server_id, name, storage_key, mime_type, file_size, width, height, is_animated, uploader_id)
		VALUES ($1, $2, 'bad-name', $3, 'image/png', 100, 64, 64, FALSE, $4)
	`, emojiID, serverID, validKey, uid)

	assertCheckViolation("sp_animated_mime", "server_emojis_animated_mime", `
		INSERT INTO server_emojis (id, server_id, name, storage_key, mime_type, file_size, width, height, is_animated, uploader_id)
		VALUES ($1, $2, 'good_name', $3, 'image/png', 100, 64, 64, TRUE, $4)
	`, emojiID, serverID, validKey, uid)

	assertCheckViolation("sp_storage_key", "server_emojis_storage_key_format", `
		INSERT INTO server_emojis (id, server_id, name, storage_key, mime_type, file_size, width, height, is_animated, uploader_id)
		VALUES ($1, $2, 'good_name', 'emojis/wrong/key', 'image/png', 100, 64, 64, FALSE, $3)
	`, emojiID, serverID, uid)
	require.NoError(t, tx.Rollback())

	// Clean down -> up round-trip on an empty table/columns.
	_, err = db.Exec(down262)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow(`SELECT to_regclass('public.server_emojis') IS NOT NULL`).Scan(&exists))
	assert.False(t, exists, "server_emojis must be dropped after clean 000262 down")
	assert.Equal(t, 32, columnMaxLen(t, db, "message_reactions", "emoji"))
	assert.Equal(t, 32, columnMaxLen(t, db, "dm_message_reactions", "emoji"))

	_, err = db.Exec(up262)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow(`SELECT to_regclass('public.server_emojis') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists, "server_emojis must exist after re-applying 000262 up")
	assert.Equal(t, 64, columnMaxLen(t, db, "message_reactions", "emoji"))
	assert.Equal(t, 64, columnMaxLen(t, db, "dm_message_reactions", "emoji"))
}

func TestMigration000262_DownGuardsRestrictViolation(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	down262 := migrationReadFile(t, "../../migrations/000262_create_server_emojis.down.sql")

	assertRestrictViolation := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		var pqErr *pq.Error
		require.True(t, errors.As(err, &pqErr), "expected *pq.Error, got %T: %v", err, err)
		assert.Equal(t, "23001", string(pqErr.Code), "expected SQLSTATE 23001 (restrict_violation)")
	}

	t.Run("refuses down when server_emojis row exists", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		uid := uuid.New()
		serverID := uuid.New()
		emojiID := uuid.New()
		_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig262g1', 'mig262g1@example.com', 'h')`, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Guard Srv', $2)`, serverID, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`
			INSERT INTO server_emojis (id, server_id, name, storage_key, mime_type, file_size, width, height, is_animated, uploader_id)
			VALUES ($1, $2, 'guard_emoji', $3, 'image/png', 100, 64, 64, FALSE, $4)
		`, emojiID, serverID, "emojis/"+serverID.String()+"/"+emojiID.String(), uid)
		require.NoError(t, err)

		_, err = tx.Exec(down262)
		assertRestrictViolation(t, err)
	})

	t.Run("refuses down when custom channel reaction exists", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		uid := uuid.New()
		serverID := uuid.New()
		channelID := uuid.New()
		msgID := uuid.New()
		_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig262g2', 'mig262g2@example.com', 'h')`, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Guard Srv 2', $2)`, serverID, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'general', 'text')`, channelID, serverID)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version) VALUES ($1, $2, $3, 'hi', 1)`, msgID, channelID, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO message_reactions (id, message_id, user_id, emoji) VALUES ($1, $2, $3, $4)`,
			uuid.New(), msgID, uid, "custom:"+uuid.NewString())
		require.NoError(t, err)

		_, err = tx.Exec(down262)
		assertRestrictViolation(t, err)
	})

	t.Run("refuses down when custom DM reaction exists", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)

		uid := uuid.New()
		convID := uuid.New()
		msgID := uuid.New()
		_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig262g3', 'mig262g3@example.com', 'h')`, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO dm_conversations (id, created_by) VALUES ($1, $2)`, convID, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO dm_messages (id, conversation_id, user_id, content, key_version) VALUES ($1, $2, $3, 'hi', 1)`, msgID, convID, uid)
		require.NoError(t, err)
		_, err = tx.Exec(`INSERT INTO dm_message_reactions (id, message_id, user_id, emoji) VALUES ($1, $2, $3, $4)`,
			uuid.New(), msgID, uid, "custom:"+uuid.NewString())
		require.NoError(t, err)

		_, err = tx.Exec(down262)
		assertRestrictViolation(t, err)
	})
}

func TestMigration000262_ForeignKeyCascades(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)

	ownerID := testdb.CreateUser(t, db)
	uploaderID := testdb.CreateUser(t, db)
	serverID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Cascade Server', $2)`, serverID, ownerID)
	require.NoError(t, err)

	emoji1 := uuid.New()
	emoji2 := uuid.New()
	_, err = db.Exec(`
		INSERT INTO server_emojis (id, server_id, name, storage_key, mime_type, file_size, width, height, is_animated, uploader_id)
		VALUES
			($1, $2, 'stay_after_user_delete', $3, 'image/png', 100, 64, 64, FALSE, $4),
			($5, $2, 'cascade_on_server_delete', $6, 'image/gif', 200, 64, 64, TRUE, $7)
	`, emoji1, serverID, "emojis/"+serverID.String()+"/"+emoji1.String(), uploaderID,
		emoji2, "emojis/"+serverID.String()+"/"+emoji2.String(), ownerID)
	require.NoError(t, err)

	// Deleting uploader must SET NULL on uploader_id and preserve the emoji row.
	_, err = db.Exec(`DELETE FROM users WHERE id = $1`, uploaderID)
	require.NoError(t, err)

	var remainingUploader sql.NullString
	err = db.QueryRow(`SELECT uploader_id FROM server_emojis WHERE id = $1`, emoji1).Scan(&remainingUploader)
	require.NoError(t, err, "emoji must survive uploader deletion")
	assert.False(t, remainingUploader.Valid, "uploader_id must become NULL on uploader deletion")

	// Deleting server must CASCADE-delete all server_emojis for that server.
	_, err = db.Exec(`DELETE FROM servers WHERE id = $1`, serverID)
	require.NoError(t, err)

	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM server_emojis WHERE server_id = $1`, serverID).Scan(&count))
	assert.Equal(t, 0, count, "server deletion must cascade server_emojis")
}
