package voice_test

import (
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireCheckConstraintViolation(t *testing.T, err error, wantConstraint string) {
	t.Helper()
	require.Error(t, err)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	assert.Equal(t, "23514", string(pqErr.Code))
	assert.Equal(t, wantConstraint, pqErr.Constraint)
}

func TestVoiceSoftPresenceColumnsAndConstraints(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "softmig")
	peer := ts.CreateTestUser(t, "softmig_peer")
	serverID := ts.CreateTestServer(t, user.ID, "SoftMigServer")
	channelID := ts.CreateVoiceChannel(t, serverID, "SoftMigVC")
	conversationID := ts.CreateDMConversation(t, user.ID, peer.ID)

	now := time.Now().UTC().Truncate(time.Microsecond)

	t.Run("voice_participants", func(t *testing.T) {
		// Default connected row has NULL pair.
		_, err := ts.DB.Exec(
			`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`,
			channelID, user.ID,
		)
		require.NoError(t, err)

		var disconnectedAt, disconnectExpiresAt sql.NullTime
		require.NoError(t, ts.DB.QueryRow(
			`SELECT disconnected_at, disconnect_expires_at FROM voice_participants WHERE channel_id = $1 AND user_id = $2`,
			channelID, user.ID,
		).Scan(&disconnectedAt, &disconnectExpiresAt))
		assert.False(t, disconnectedAt.Valid)
		assert.False(t, disconnectExpiresAt.Valid)

		// Half-populated pair (only disconnected_at) MUST violate pair CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE voice_participants SET disconnected_at = $1 WHERE channel_id = $2 AND user_id = $3`,
			now, channelID, user.ID,
		)
		requireCheckConstraintViolation(t, err, "voice_participants_soft_disconnect_pair")

		// Half-populated pair (only disconnect_expires_at) MUST violate pair CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE voice_participants SET disconnect_expires_at = $1 WHERE channel_id = $2 AND user_id = $3`,
			now.Add(60*time.Second), channelID, user.ID,
		)
		requireCheckConstraintViolation(t, err, "voice_participants_soft_disconnect_pair")

		// Inverted order MUST violate order CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE channel_id = $3 AND user_id = $4`,
			now, now.Add(-time.Second), channelID, user.ID,
		)
		requireCheckConstraintViolation(t, err, "voice_participants_soft_disconnect_order")

		// Equal timestamps satisfy >= order CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE channel_id = $3 AND user_id = $4`,
			now, now, channelID, user.ID,
		)
		require.NoError(t, err)

		// Valid 60s pair succeeds.
		expiresAt := now.Add(60 * time.Second)
		_, err = ts.DB.Exec(
			`UPDATE voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE channel_id = $3 AND user_id = $4`,
			now, expiresAt, channelID, user.ID,
		)
		require.NoError(t, err)

		require.NoError(t, ts.DB.QueryRow(
			`SELECT disconnected_at, disconnect_expires_at FROM voice_participants WHERE channel_id = $1 AND user_id = $2`,
			channelID, user.ID,
		).Scan(&disconnectedAt, &disconnectExpiresAt))
		require.True(t, disconnectedAt.Valid)
		require.True(t, disconnectExpiresAt.Valid)
		assert.True(t, now.Equal(disconnectedAt.Time))
		assert.True(t, expiresAt.Equal(disconnectExpiresAt.Time))

		// Reclaim reset to NULL pair succeeds.
		_, err = ts.DB.Exec(
			`UPDATE voice_participants SET disconnected_at = NULL, disconnect_expires_at = NULL WHERE channel_id = $1 AND user_id = $2`,
			channelID, user.ID,
		)
		require.NoError(t, err)
	})

	t.Run("dm_voice_participants", func(t *testing.T) {
		// Default connected row has NULL pair.
		_, err := ts.DB.Exec(
			`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2)`,
			conversationID, user.ID,
		)
		require.NoError(t, err)

		var disconnectedAt, disconnectExpiresAt sql.NullTime
		require.NoError(t, ts.DB.QueryRow(
			`SELECT disconnected_at, disconnect_expires_at FROM dm_voice_participants WHERE conversation_id = $1 AND user_id = $2`,
			conversationID, user.ID,
		).Scan(&disconnectedAt, &disconnectExpiresAt))
		assert.False(t, disconnectedAt.Valid)
		assert.False(t, disconnectExpiresAt.Valid)

		// Half-populated pair (only disconnected_at) MUST violate pair CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE dm_voice_participants SET disconnected_at = $1 WHERE conversation_id = $2 AND user_id = $3`,
			now, conversationID, user.ID,
		)
		requireCheckConstraintViolation(t, err, "dm_voice_participants_soft_disconnect_pair")

		// Half-populated pair (only disconnect_expires_at) MUST violate pair CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE dm_voice_participants SET disconnect_expires_at = $1 WHERE conversation_id = $2 AND user_id = $3`,
			now.Add(60*time.Second), conversationID, user.ID,
		)
		requireCheckConstraintViolation(t, err, "dm_voice_participants_soft_disconnect_pair")

		// Inverted order MUST violate order CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE dm_voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE conversation_id = $3 AND user_id = $4`,
			now, now.Add(-time.Second), conversationID, user.ID,
		)
		requireCheckConstraintViolation(t, err, "dm_voice_participants_soft_disconnect_order")

		// Equal timestamps satisfy >= order CHECK constraint.
		_, err = ts.DB.Exec(
			`UPDATE dm_voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE conversation_id = $3 AND user_id = $4`,
			now, now, conversationID, user.ID,
		)
		require.NoError(t, err)

		// Valid 60s pair succeeds.
		expiresAt := now.Add(60 * time.Second)
		_, err = ts.DB.Exec(
			`UPDATE dm_voice_participants SET disconnected_at = $1, disconnect_expires_at = $2 WHERE conversation_id = $3 AND user_id = $4`,
			now, expiresAt, conversationID, user.ID,
		)
		require.NoError(t, err)

		require.NoError(t, ts.DB.QueryRow(
			`SELECT disconnected_at, disconnect_expires_at FROM dm_voice_participants WHERE conversation_id = $1 AND user_id = $2`,
			conversationID, user.ID,
		).Scan(&disconnectedAt, &disconnectExpiresAt))
		require.True(t, disconnectedAt.Valid)
		require.True(t, disconnectExpiresAt.Valid)
		assert.True(t, now.Equal(disconnectedAt.Time))
		assert.True(t, expiresAt.Equal(disconnectExpiresAt.Time))

		// Reclaim reset to NULL pair succeeds.
		_, err = ts.DB.Exec(
			`UPDATE dm_voice_participants SET disconnected_at = NULL, disconnect_expires_at = NULL WHERE conversation_id = $1 AND user_id = $2`,
			conversationID, user.ID,
		)
		require.NoError(t, err)
	})

	t.Run("partial_indexes_and_down_up_round_trip", func(t *testing.T) {
		upBytes, err := os.ReadFile("../../migrations/000216_voice_soft_presence.up.sql")
		require.NoError(t, err)
		downBytes, err := os.ReadFile("../../migrations/000216_voice_soft_presence.down.sql")
		require.NoError(t, err)

		tx, err := testhelpers.AdminDB(t).Begin() // migration DDL needs the owner
		require.NoError(t, err)
		defer func() {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				t.Errorf("rollback failed: %v", rbErr)
			}
		}()

		assertObjectsPresent := func(want int) {
			t.Helper()
			var colCount int
			require.NoError(t, tx.QueryRow(`
				SELECT COUNT(*) FROM information_schema.columns
				WHERE table_schema = current_schema()
				  AND table_name IN ('voice_participants', 'dm_voice_participants')
				  AND column_name IN ('disconnected_at', 'disconnect_expires_at')
			`).Scan(&colCount))
			assert.Equal(t, want, colCount)

			var conCount int
			require.NoError(t, tx.QueryRow(`
				SELECT COUNT(*) FROM pg_constraint c
				JOIN pg_namespace n ON n.oid = c.connamespace
				WHERE n.nspname = current_schema()
				  AND c.conname IN (
				      'voice_participants_soft_disconnect_pair',
				      'voice_participants_soft_disconnect_order',
				      'dm_voice_participants_soft_disconnect_pair',
				      'dm_voice_participants_soft_disconnect_order'
				  )
			`).Scan(&conCount))
			assert.Equal(t, want, conCount)

			var idxCount int
			require.NoError(t, tx.QueryRow(`
				SELECT COUNT(*) FROM pg_indexes
				WHERE schemaname = current_schema()
				  AND indexname IN (
				      'idx_voice_participants_disconnect_expires',
				      'idx_voice_participants_user_soft_disconnect',
				      'idx_dm_voice_participants_disconnect_expires',
				      'idx_dm_voice_participants_user_soft_disconnect'
				  )
			`).Scan(&idxCount))
			assert.Equal(t, want, idxCount)
		}

		// Initial migrated state has all 4 columns, 4 constraints, and 4 partial indexes.
		assertObjectsPresent(4)

		// Down removes all of them cleanly.
		_, err = tx.Exec(string(downBytes))
		require.NoError(t, err)
		assertObjectsPresent(0)

		// Second down is idempotent.
		_, err = tx.Exec(string(downBytes))
		require.NoError(t, err)
		assertObjectsPresent(0)

		// Re-applying up restores all 4 columns, 4 constraints, and 4 partial indexes.
		_, err = tx.Exec(string(upBytes))
		require.NoError(t, err)
		assertObjectsPresent(4)
	})
}
