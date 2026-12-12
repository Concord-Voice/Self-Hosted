package dm

import (
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type dmFenceRow struct {
	revoked, successor int
	reason             string
	revokedBy          sql.NullString
}

func seedEpochOneKeys(t *testing.T, db *sql.DB, convID string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO dm_channel_keys (conversation_id, user_id, wrapped_key, key_version)
		SELECT conversation_id, user_id, 'wrapped-v1', 1 FROM dm_participants WHERE conversation_id = $1`, convID)
	require.NoError(t, err)
}

func dmFenceRows(t *testing.T, db *sql.DB, convID string) []dmFenceRow {
	t.Helper()
	rows, err := db.Query(`SELECT revoked_epoch, successor_epoch, reason, revoked_by::text
		FROM dm_key_revocations WHERE conversation_id = $1 ORDER BY revoked_epoch`, convID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []dmFenceRow
	for rows.Next() {
		var r dmFenceRow
		require.NoError(t, rows.Scan(&r.revoked, &r.successor, &r.reason, &r.revokedBy))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

func requireOneFence(t *testing.T, db *sql.DB, convID, reason string, actor uuid.UUID) {
	t.Helper()
	rows := dmFenceRows(t, db, convID)
	require.Len(t, rows, 1)
	require.Equal(t, 1, rows[0].revoked)
	require.Equal(t, 2, rows[0].successor)
	require.Equal(t, reason, rows[0].reason)
	require.True(t, rows[0].revokedBy.Valid)
	require.Equal(t, actor.String(), rows[0].revokedBy.String)
}

func TestRemoveMemberFencesCurrentEpoch(t *testing.T) {
	db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, false)
	seedEpochOneKeys(t, db, convID)

	r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
	require.Equal(t, 200, r.Code, r.Body.String())
	requireOneFence(t, db, convID, "member_removed", creator)
}

func TestRemoveMemberActivePathFencesCurrentEpoch(t *testing.T) {
	db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, true)
	seedEpochOneKeys(t, db, convID)

	r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
	require.Equal(t, 200, r.Code, r.Body.String())
	requireOneFence(t, db, convID, "member_removed", creator)
}

func TestSelfLeaveFencesWithMemberLeft(t *testing.T) {
	db, convID, _, target, h, _ := seedMemberRemovalFixture(t, false)
	seedEpochOneKeys(t, db, convID)

	r := invokeRemoveMember(t, h, convID, target.String(), target.String())
	require.Equal(t, 200, r.Code, r.Body.String())
	requireOneFence(t, db, convID, "member_left", target)
}

func TestRemoveMemberWithoutKeysWritesNoFence(t *testing.T) {
	db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, false)

	r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
	require.Equal(t, 200, r.Code, r.Body.String())
	require.Empty(t, dmFenceRows(t, db, convID))
}
