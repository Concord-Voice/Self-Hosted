package dm_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireCallFrame reads the next dm_call_event and checks its identity.
func requireCallFrame(t *testing.T, frame visibilityWSFrame, convID, ringID, callerID, status string) map[string]any {
	t.Helper()
	assert.Equal(t, convID, frame.Data["conversation_id"])
	assert.Equal(t, ringID, frame.Data["message_id"], "every state of one call shares one row ID")
	assert.NotEmpty(t, frame.Data["created_at"])
	payload := testhelpers.JSONField[map[string]any](t, frame.Data, "call_event_payload")
	assert.Equal(t, ringID, payload["ring_id"])
	assert.Equal(t, callerID, payload["caller_user_id"])
	assert.Equal(t, status, payload["status"])
	return payload
}

func getCallEvent(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, convID string) (event any, present bool) {
	t.Helper()
	w := ts.DoRequest(http.MethodGet, pathDMConversationsPrefix+convID+pathVoiceParts, nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, w, &body)
	event, present = body["call_event"]
	return event, present
}

// One call publishes started, then answered, under one identity, and stores
// nothing until it ends (#98).
func TestLiveCallEvent_RingThenAccept(t *testing.T) {
	ts := setupTS(t)
	t.Cleanup(dm.ResetPendingDMCallsForTest)
	caller := ts.CreateTestUser(t, "live_call_caller")
	callee := ts.CreateTestUser(t, "live_call_callee")
	convID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	calleeConn := connectVisibilityWS(t, ts, callee.AccessToken, convID, true)

	event, present := getCallEvent(t, ts, callee, convID)
	assert.True(t, present, "an idle conversation confirms that no call is live")
	assert.Nil(t, event)

	ringID := ringForTest(t, ts, caller, convID)
	started := requireCallFrame(t, readVisibilityFrame(t, calleeConn, "dm_call_event"), convID, ringID, caller.ID, "started")
	assert.NotContains(t, started, "ended_at")
	assert.NotContains(t, started, "answered_at")
	assert.Equal(t, []any{caller.ID}, started["participant_user_ids"], "a live event must not list who was rung")

	event, _ = getCallEvent(t, ts, callee, convID)
	snapshot, ok := event.(map[string]any)
	require.True(t, ok, "a pending ring is in the snapshot")
	requireCallFrame(t, visibilityWSFrame{Data: map[string]any{
		"conversation_id": convID, "message_id": snapshot["message_id"],
		"created_at": snapshot["created_at"], "call_event_payload": snapshot["call_event_payload"],
	}}, convID, ringID, caller.ID, "started")

	w := ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+convID+pathVoiceJoin,
		map[string]any{"ring_id": ringID}, testhelpers.AuthHeaders(callee.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	answered := requireCallFrame(t, readVisibilityFrame(t, calleeConn, "dm_call_event"), convID, ringID, caller.ID, "answered")
	assert.NotEmpty(t, answered["answered_at"])
	assert.Equal(t, started["started_at"], answered["started_at"])

	// Until media reports a participant, the server cannot date the answer.
	_, present = getCallEvent(t, ts, callee, convID)
	assert.False(t, present)

	_, err := ts.DB.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2)`, convID, caller.ID)
	require.NoError(t, err)
	event, _ = getCallEvent(t, ts, callee, convID)
	snapshot, ok = event.(map[string]any)
	require.True(t, ok, "an answered call is in the snapshot")
	assert.Equal(t, ringID, snapshot["message_id"])
	assert.Equal(t, "answered", testhelpers.JSONField[map[string]any](t, snapshot, "call_event_payload")["status"])

	var stored int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM dm_messages WHERE conversation_id = $1`, convID).Scan(&stored))
	assert.Zero(t, stored, "live states are never stored")
}

// A canceled ring stores its row under the ring ID and publishes it.
func TestLiveCallEvent_CancelPublishesStoredRow(t *testing.T) {
	ts := setupTS(t)
	t.Cleanup(dm.ResetPendingDMCallsForTest)
	caller := ts.CreateTestUser(t, "live_cancel_caller")
	callee := ts.CreateTestUser(t, "live_cancel_callee")
	convID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	_, err := ts.DB.Exec(`UPDATE dm_conversations SET expiration_window_seconds = 3600 WHERE id = $1`, convID)
	require.NoError(t, err)
	calleeConn := connectVisibilityWS(t, ts, callee.AccessToken, convID, true)

	ringID := ringForTest(t, ts, caller, convID)
	live := readVisibilityFrame(t, calleeConn, "dm_call_event")
	assert.Contains(t, live.Data, "expires_at")
	assert.Nil(t, live.Data["expires_at"], "a live state is not stored, so it cannot expire")
	w := ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+convID+pathVoiceCancel, nil, testhelpers.AuthHeaders(caller.AccessToken))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	frame := readVisibilityFrame(t, calleeConn, "dm_call_event")
	payload := requireCallFrame(t, frame, convID, ringID, caller.ID, "canceled")
	assert.NotEmpty(t, payload["ended_at"])

	var storedID string
	var expiresAt time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT id, expires_at FROM dm_messages WHERE conversation_id = $1`, convID).Scan(&storedID, &expiresAt))
	assert.Equal(t, ringID, storedID)
	assert.Equal(t, expiresAt.UTC().Format(time.RFC3339Nano), frame.Data["expires_at"], "a client compares this with dm_purged's expires_before")

	event, present := getCallEvent(t, ts, callee, convID)
	assert.True(t, present)
	assert.Nil(t, event)
}

// Participants without a lease mean the lease was lost, so the snapshot must not
// claim that the call ended.
func TestLiveCallEvent_UnknownWhenLeaseIsMissing(t *testing.T) {
	ts := setupTS(t)
	caller := ts.CreateTestUser(t, "live_unknown_caller")
	callee := ts.CreateTestUser(t, "live_unknown_callee")
	convID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	_, err := ts.DB.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2)`, convID, caller.ID)
	require.NoError(t, err)

	_, present := getCallEvent(t, ts, callee, convID)
	assert.False(t, present)

	// Rows past the lease window are left over from a lost terminal event.
	_, err = ts.DB.Exec(`UPDATE dm_voice_participants SET lifecycle_event_at = NOW() - $2 * INTERVAL '1 second' WHERE conversation_id = $1`,
		convID, int(dm.DMVoiceCallLeaseTTL.Seconds())+5)
	require.NoError(t, err)
	event, present := getCallEvent(t, ts, callee, convID)
	assert.True(t, present)
	assert.Nil(t, event)
}

// A call that nobody was rung for has no live row.
func TestLiveCallEvent_DirectCallHasNoLiveRow(t *testing.T) {
	ts := setupTS(t)
	caller := ts.CreateTestUser(t, "live_direct_caller")
	callee := ts.CreateTestUser(t, "live_direct_callee")
	convID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	require.NoError(t, dm.RefreshDMVoiceCallLease(t.Context(), ts.Redis, dm.VoiceCallLease{
		ConversationID: uuid.MustParse(convID), CallID: uuid.New(), CallerUserID: uuid.MustParse(caller.ID),
	}, time.Minute, true))

	event, present := getCallEvent(t, ts, callee, convID)
	assert.True(t, present)
	assert.Nil(t, event)
}

// A refused ring never gets a row, so it must not leave a marker that keeps the
// snapshot unknown.
func TestLiveCallEvent_RefusedRingLeavesTheAnswerKnown(t *testing.T) {
	ts := setupTS(t)
	caller := ts.CreateTestUser(t, "live_refused_caller")
	convID := ts.CreateGroupDMConversation(t, caller.ID,
		ts.CreateTestUser(t, "live_refused_a").ID, ts.CreateTestUser(t, "live_refused_b").ID)

	w := ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+convID+pathVoiceRing, nil,
		testhelpers.AuthHeaders(caller.AccessToken))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	event, present := getCallEvent(t, ts, caller, convID)
	assert.True(t, present)
	assert.Nil(t, event)
}
