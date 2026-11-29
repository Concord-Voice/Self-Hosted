package channels_test

// #452 Phase 8 B1: PATCH /channels/:id refuses every type change with a 400,
// re-checks the type under the channel row lock so a request that raced past the
// preflight read is refused too, and a synced group move keeps purging the key
// state of a member who loses VIEW.

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const typeChangeRefusalBody = `{"error":"Channel type cannot be changed"}`

// viewBitFor returns the VIEW bit a channel of the given type admits in an
// override row.
func viewBitFor(channelType string) int64 {
	if channelType == "voice" {
		return int64(rbac.PermViewVoiceChannels)
	}
	return int64(rbac.PermViewTextChannels)
}

// channelFingerprint reads the channel row and its override rows as one string,
// so "unchanged" is a single comparison that includes updated_at.
func channelFingerprint(t *testing.T, ts *testhelpers.TestServer, channelID string) string {
	t.Helper()
	var channel, overrides string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT concat_ws('|', name, type, emoji, group_id::text, updated_at::text) FROM channels WHERE id = $1`, channelID).Scan(&channel))
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COALESCE(string_agg(concat_ws('|', id, target_type, target_id, allow, deny, updated_at::text), ';' ORDER BY id), '')
		 FROM channel_permission_overrides WHERE channel_id = $1`, channelID).Scan(&overrides))
	return channel + "#" + overrides
}

// channelOfType makes a channel of channelType (the row is flipped by SQL, which
// the database still allows) with one ordinary override row for a member.
func channelOfType(t *testing.T, channelType string) (ts *testhelpers.TestServer, owner testhelpers.TestUser, serverID, channelID string) {
	t.Helper()
	ts, owner, serverID, channelID = setupWithChannel(t)
	_, err := ts.DB.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, channelType, channelID)
	require.NoError(t, err)
	member := ts.CreateTestUser(t, "refusal-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	insertTypeChangeOverride(t, ts, channelID, "user", member.ID, 0, viewBitFor(channelType))
	return ts, owner, serverID, channelID
}

func TestUpdateChannel_RefusesEveryTypeChange(t *testing.T) {
	types := []string{"text", "voice", "bulletin"}
	for _, from := range types {
		for _, to := range types {
			if from == to {
				continue
			}
			t.Run(from+" to "+to, func(t *testing.T) {
				ts, owner, _, channelID := channelOfType(t, from)
				before := channelFingerprint(t, ts, channelID)

				w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
					"name": "renamed-by-refused-request", "type": to,
				}, testhelpers.AuthHeaders(owner.AccessToken))

				require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
				assert.JSONEq(t, typeChangeRefusalBody, w.Body.String())
				assert.Equal(t, before, channelFingerprint(t, ts, channelID), "the channel row and its override rows are unchanged")
				assert.Zero(t, rowCount(t, ts, `SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID))
			})
		}
	}

	for _, same := range types {
		t.Run("control: "+same+" renamed keeps its type", func(t *testing.T) {
			ts, owner, _, channelID := channelOfType(t, same)
			overridesBefore := rowCount(t, ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID)

			w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
				"name": "renamed-ok", "type": same,
			}, testhelpers.AuthHeaders(owner.AccessToken))

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND name = 'renamed-ok' AND type = $2`, channelID, same))
			assert.Equal(t, overridesBefore, rowCount(t, ts,
				`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID), "the override rows are kept")
		})
	}
}

// A request preflights one type, then waits behind a committed change of the
// stored type. The locked re-check inside the write transaction refuses it and
// writes nothing. Only direct SQL can change the type now.
func TestUpdateChannel_TypeChangedAfterPreflightIsRefusedUnderLock(t *testing.T) {
	t.Run("ordinary update", func(t *testing.T) {
		ts, owner, serverID, channelID := channelOfType(t, "text")
		barrier, probe := holdGroupMutationVisibility(t, ts, serverID)
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			result <- ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
				"name": "raced-rename", "type": "text",
			}, testhelpers.AuthHeaders(owner.AccessToken))
		}()
		dbtest.WaitForAdvisoryLockWaiter(t, probe, mustGroupVisibilityKey(t, serverID))

		_, err := barrier.Exec(`UPDATE channels SET type = 'voice' WHERE id = $1`, channelID)
		require.NoError(t, err)
		require.NoError(t, barrier.Commit())
		before := channelFingerprint(t, ts, channelID)

		var w *httptest.ResponseRecorder
		select {
		case w = <-result:
		case <-time.After(10 * time.Second):
			t.Fatal("channel update did not finish after the barrier released")
		}
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.JSONEq(t, typeChangeRefusalBody, w.Body.String())
		assert.Equal(t, before, channelFingerprint(t, ts, channelID), "the raced request wrote nothing")
	})

	t.Run("synced group move", func(t *testing.T) {
		ts, owner, serverID, _, otherGroupID, channelID, _, _ := syncedChildWithDeleteWriterRows(t)
		barrier, probe := holdGroupMutationVisibility(t, ts, serverID)
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			result <- ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
				"name": "raced-move", "type": "text", "group_id": otherGroupID,
			}, testhelpers.AuthHeaders(owner.AccessToken))
		}()
		dbtest.WaitForAdvisoryLockWaiter(t, probe, mustGroupVisibilityKey(t, serverID))

		_, err := barrier.Exec(`UPDATE channels SET type = 'voice' WHERE id = $1`, channelID)
		require.NoError(t, err)
		require.NoError(t, barrier.Commit())
		before := channelFingerprint(t, ts, channelID)

		var w *httptest.ResponseRecorder
		select {
		case w = <-result:
		case <-time.After(10 * time.Second):
			t.Fatal("channel move did not finish after the barrier released")
		}
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.JSONEq(t, typeChangeRefusalBody, w.Body.String())
		assert.Equal(t, before, channelFingerprint(t, ts, channelID), "the raced move wrote nothing")
		assert.Zero(t, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND group_id = $2`, channelID, otherGroupID), "the channel did not move")
	})
}

// A synced move that takes a member's VIEW away purges that member's wrapped
// key and pending request and records one rotation. The deleted
// TestUpdateChannel_TextToVoicePurgesDeniedDurableKeyState covered the same
// capture and revoke path through a type change.
func TestUpdateChannel_SyncedMoveLosingViewPurgesKeyState(t *testing.T) {
	ts, owner, serverID, _, channelID := newSyncedChild(t, "text", func(*testhelpers.TestServer, string) []syncedCategoryRow { return nil })
	member := ts.CreateTestUser(t, "synced-move-loses-view")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	bystander := ts.CreateTestUser(t, "synced-move-keeps-view")
	ts.AddMemberToServer(t, serverID, bystander.ID, roleMember)

	// The target category denies View Text to @everyone and re-allows it to the
	// bystander's own user row, so only the member loses VIEW.
	targetGroup := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'private-category', 1)`, targetGroup, serverID)
	require.NoError(t, err)
	for _, r := range []syncedCategoryRow{
		{"role", everyoneRoleID(t, ts, serverID), 0, int64(rbac.PermViewTextChannels)},
		{"user", bystander.ID, int64(rbac.PermViewTextChannels), 0},
	} {
		_, err = ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
			VALUES (gen_random_uuid(), $1, $2, $3, $4, $5)`, targetGroup, r.targetType, r.targetID, r.allow, r.deny)
		require.NoError(t, err)
	}
	for _, u := range []testhelpers.TestUser{member, bystander} {
		_, err = ts.DB.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, $3, 1)`,
			channelID, u.ID, testhelpers.ValidCiphertext())
		require.NoError(t, err)
		_, err = ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, u.ID)
		require.NoError(t, err)
	}

	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": "moved-private", "type": "text", "group_id": targetGroup,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireStillSynced(t, ts, channelID, "text", targetGroup)
	const keyQ = `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`
	const pendQ = `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`
	assert.Zero(t, rowCount(t, ts, keyQ, channelID, member.ID), "the member who lost VIEW loses the wrapped key")
	assert.Zero(t, rowCount(t, ts, pendQ, channelID, member.ID), "and the pending request")
	assert.Equal(t, 1, rowCount(t, ts, keyQ, channelID, bystander.ID), "control: a member who kept VIEW keeps the key")
	assert.Equal(t, 1, rowCount(t, ts, pendQ, channelID, bystander.ID), "and the pending request")
	assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID), "one rotation")
}
