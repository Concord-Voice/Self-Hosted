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
	sub.HandleRoomEmptyAt(mustJSON(t, map[string]interface{}{
		"channelId":          convID,
		"callId":             callID,
		"callerUserId":       caller.ID,
		"participantUserIds": []string{caller.ID, callee.ID},
		"startedAt":          endedAt.Add(-time.Minute).Format(time.RFC3339),
		"timestamp":          endedAt.Format(time.RFC3339),
	}), endedAt)

	frame := waitForVoiceWireType(t, conn, "dm_conversation_hidden")
	assert.Equal(t, convID, frame.Data["conversation_id"])
	assert.Contains(t, frame.Data, "hidden_at")
	assert.Nil(t, frame.Data["hidden_at"], "a respawn publishes the visible (null) state")

	// The stored row follows, under the call ID, before room_empty (#98).
	row := waitForVoiceWireType(t, conn, "dm_call_event")
	assert.Equal(t, convID, row.Data["conversation_id"])
	assert.Equal(t, callID, row.Data["message_id"])
	payload, ok := row.Data["call_event_payload"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "completed", payload["status"])
	assert.EqualValues(t, 60, payload["duration_seconds"])
}
