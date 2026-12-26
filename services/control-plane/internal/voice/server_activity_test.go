package voice_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A successful server voice.joined records one aggregate event. Duplicate
// joins and heartbeats retain their lifecycle responsibilities without turning
// the periodic control traffic into a false "last activity" signal.
func TestVoiceLifecycle_RecordsOnlyAcceptedServerJoins(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)
	member := ts.CreateTestUser(t, "voice-activity-member")
	serverID := ts.CreateTestServer(t, member.ID, "Voice Activity")
	channelID := ts.CreateVoiceChannel(t, serverID, "voice")
	join := map[string]any{
		"channelId": channelID,
		"userId":    member.ID,
		"username":  member.Username,
		"timestamp": "2026-12-26T09:00:00Z",
	}

	sub.HandleJoined(mustJSON(t, join))
	var first string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&first))
	require.NotEmpty(t, first)

	// The same join is a replay. It may refresh a voice lease but must not
	// manufacture another qualifying activity write.
	sub.HandleJoined(mustJSON(t, join))
	var afterReplay string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&afterReplay))
	assert.Equal(t, first, afterReplay)

	sub.HandleHeartbeat(mustJSON(t, map[string]any{
		"channelId": channelID,
		"userIds":   []string{member.ID},
		"timestamp": "2026-12-26T09:01:00Z",
	}))
	var afterHeartbeat string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&afterHeartbeat))
	assert.Equal(t, first, afterHeartbeat, "voice heartbeat must not update Last Server Activity")

	peer := ts.CreateTestUser(t, "voice-activity-dm-peer")
	conversationID := ts.CreateDMConversation(t, member.ID, peer.ID)
	sub.HandleJoined(mustJSON(t, map[string]any{
		"channelId": conversationID,
		"callId":    "a1c08591-01ca-43c8-80e2-d7e06f4ce0fc",
		"userId":    member.ID,
		"username":  member.Username,
		"timestamp": "2026-12-26T09:02:00Z",
	}))
	var afterDM string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&afterDM))
	assert.Equal(t, first, afterDM, "an accepted DM voice join must not update Last Server Activity")
}
