package voice_test

import (
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A completed call's history row respawns a thread the callee hid, and the
// callee's client learns it only from the published visibility frame (#2822).
func TestHandleRoomEmpty_DMSummaryRespawnPublishesToHiddenParticipant(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	hub, baseURL := newVoiceReplicaHub(t, ts)
	sub := newTestSubscriberWithHub(ts, hub)

	caller := ts.CreateTestUser(t, "respawn_summary_caller")
	callee := ts.CreateTestUser(t, "respawn_summary_callee")
	convID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	_, err := ts.DB.Exec(`UPDATE dm_participants SET hidden_at = clock_timestamp() - interval '1 minute'
		WHERE conversation_id = $1 AND user_id = $2`, convID, callee.ID)
	require.NoError(t, err)

	conn := connectVoiceWireClientAtURL(t, ts, hub, baseURL, callee)
	synchronizeVoiceWireClient(t, conn)

	endedAt := time.Now().UTC()
	callID := uuid.NewString()
	authorizeDMCallHistory(t, ts, convID, caller.ID, callID, callID)
	sub.HandleRoomEmptyAt(mustJSON(t, map[string]interface{}{
		"channelId":          convID,
		"callId":             callID,
		"ringId":             callID,
		"callerUserId":       caller.ID,
		"participantUserIds": []string{caller.ID, callee.ID},
		"startedAt":          endedAt.Add(-time.Minute).Format(time.RFC3339),
		"timestamp":          endedAt.Format(time.RFC3339),
	}), endedAt)

	frame := waitForVoiceWireType(t, conn, "dm_conversation_hidden")
	assert.Equal(t, convID, frame.Data["conversation_id"])
	assert.Contains(t, frame.Data, "hidden_at")
	assert.Nil(t, frame.Data["hidden_at"], "a respawn publishes the visible (null) state")

	// The stored row follows, under the call ID (#98).
	row := waitForVoiceWireType(t, conn, "dm_call_event")
	assert.Equal(t, convID, row.Data["conversation_id"])
	assert.Equal(t, callID, row.Data["message_id"])
	assert.Contains(t, row.Data, "expires_at")
	payload, ok := row.Data["call_event_payload"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "completed", payload["status"])
	assert.EqualValues(t, 60, payload["duration_seconds"])
}

// A call row inside history that a participant cleared stays hidden from them, even
// when its terminal event is delivered again (#98).
func TestHandleRoomEmpty_DMSummarySkipsParticipantWhoClearedTheCall(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	hub, baseURL := newVoiceReplicaHub(t, ts)
	sub := newTestSubscriberWithHub(ts, hub)

	caller := ts.CreateTestUser(t, "cleared_summary_caller")
	callee := ts.CreateTestUser(t, "cleared_summary_callee")
	convID := ts.CreateDMConversation(t, caller.ID, callee.ID)
	conn := connectVoiceWireClientAtURL(t, ts, hub, baseURL, callee)
	synchronizeVoiceWireClient(t, conn)

	end := func(endedAt time.Time) string {
		callID := uuid.NewString()
		authorizeDMCallHistory(t, ts, convID, caller.ID, callID, callID)
		message := mustJSON(t, map[string]interface{}{
			"channelId":          convID,
			"callId":             callID,
			"ringId":             callID,
			"callerUserId":       caller.ID,
			"participantUserIds": []string{caller.ID, callee.ID},
			"startedAt":          endedAt.Add(-time.Minute).Format(time.RFC3339),
			"timestamp":          endedAt.Format(time.RFC3339),
		})
		sub.HandleRoomEmptyAt(message, endedAt)
		return callID
	}
	now := time.Now().UTC()
	_, err := ts.DB.Exec(`INSERT INTO dm_message_hidden_ranges (user_id, conversation_id, hidden_from, hidden_to, includes_own)
		VALUES ($1, $2, $3, $4, TRUE)`, callee.ID, convID, now.Add(-time.Hour), now.Add(-time.Minute))
	require.NoError(t, err)

	cleared := end(now.Add(-10 * time.Minute))
	visible := end(now)

	// Frames of one conversation keep their order, so the first row seen decides.
	assert.Equal(t, visible, waitForVoiceWireType(t, conn, "dm_call_event").Data["message_id"])
	var stored int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_messages WHERE id = $1`, cleared).Scan(&stored))
	assert.Equal(t, 1, stored, "the cleared call is stored, only its frame is withheld")
}
