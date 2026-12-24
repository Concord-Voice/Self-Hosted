package dm

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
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

// TestRemoveMemberRollbackLeavesNoFence: a removal that fails rolls the fence
// back with the participant row. Three failures: the existing presence capture
// failure, a failed delete of the member's pending key request, and a failure
// at commit, after every write of the removal transaction, the fence included.
func TestRemoveMemberRollbackLeavesNoFence(t *testing.T) {
	t.Run("capture failure", func(t *testing.T) {
		db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, true)
		seedEpochOneKeys(t, db, convID)
		h.activePlans = failingRemovalRail{db: db, t: t}

		r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
		require.Equal(t, 500, r.Code, r.Body.String())
		requireRemovalRolledBack(t, db, convID, target)
	})
	t.Run("pending key request delete failure", func(t *testing.T) {
		db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, false)
		seedEpochOneKeys(t, db, convID)
		admin := dbtest.AdminDB(t) // DDL needs the owner
		_, err := admin.Exec(`ALTER TABLE dm_pending_key_requests RENAME TO dm_pending_key_requests_hidden_for_test`)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := admin.Exec(`ALTER TABLE dm_pending_key_requests_hidden_for_test RENAME TO dm_pending_key_requests`)
			require.NoError(t, err)
		})

		r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
		require.Equal(t, 500, r.Code, r.Body.String())
		requireRemovalRolledBack(t, db, convID, target)
	})
	t.Run("commit failure after the fence", func(t *testing.T) {
		db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, false)
		seedEpochOneKeys(t, db, convID)
		admin := dbtest.AdminDB(t) // DDL needs the owner
		_, err := admin.Exec(`
			CREATE FUNCTION fail_dm_fence_commit_test() RETURNS trigger AS $$
			BEGIN RAISE EXCEPTION 'dm fence commit test failure'; END $$ LANGUAGE plpgsql;
			CREATE CONSTRAINT TRIGGER fail_dm_fence_commit_test AFTER INSERT ON dm_key_revocations
				DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_dm_fence_commit_test();`)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, err := admin.Exec(`DROP TRIGGER IF EXISTS fail_dm_fence_commit_test ON dm_key_revocations;
				DROP FUNCTION IF EXISTS fail_dm_fence_commit_test()`)
			require.NoError(t, err)
		})

		r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
		require.Equal(t, 500, r.Code, r.Body.String())
		requireRemovalRolledBack(t, db, convID, target)
	})
}

func requireRemovalRolledBack(t *testing.T, db *sql.DB, convID string, target uuid.UUID) {
	t.Helper()
	require.Equal(t, 1, countRows(t, db,
		`SELECT count(*) FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, convID, target),
		"the participant remains")
	require.Empty(t, dmFenceRows(t, db, convID), "the fence rolls back with the removal")
	require.Equal(t, 1, countRows(t, db,
		`SELECT count(*) FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2 AND key_version = 1`, convID, target),
		"the departing member's key is not purged")
}

// TestRemoveMemberThenSendAtOldEpochIsRefused: after a removal, a remaining
// member's REST message write at the fenced epoch is refused with
// epoch_revoked naming the successor, and the stored message is unchanged.
// (A DM send is WebSocket-only; the hub's under-lock refusal is covered in
// internal/websocket/hub_epoch_test.go.)
func TestRemoveMemberThenSendAtOldEpochIsRefused(t *testing.T) {
	db, convID, creator, target, h, _ := seedMemberRemovalFixture(t, false)
	seedEpochOneKeys(t, db, convID)
	messageID := uuid.New()
	_, err := db.Exec(`INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version)
		VALUES ($1, $2, $3, $4, 'user', 1)`, messageID, convID, creator, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 40)))
	require.NoError(t, err)

	r := invokeRemoveMember(t, h, convID, creator.String(), target.String())
	require.Equal(t, 200, r.Code, r.Body.String())

	body, err := json.Marshal(map[string]any{"content": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 40)), "key_version": 1})
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Set("user_id", creator.String())
	c.Params = gin.Params{{Key: "id", Value: convID}, {Key: "message_id", Value: messageID.String()}}
	c.Request = httptest.NewRequest("PATCH", "/", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	withActor(t, db, c, creator.String())
	h.UpdateMessage(c)

	require.Equal(t, 409, recorder.Code, recorder.Body.String())
	var resp map[string]any
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &resp))
	require.Equal(t, "epoch_revoked", resp["code"])
	require.EqualValues(t, 2, resp["current_epoch"])
	var keyVersion int
	require.NoError(t, db.QueryRow(`SELECT key_version FROM dm_messages WHERE id = $1`, messageID).Scan(&keyVersion))
	require.Equal(t, 1, keyVersion)
}
