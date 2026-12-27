package voice_test

import (
	"testing"
	"time"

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
	now := time.Now().UTC().Truncate(time.Microsecond)
	join := map[string]any{
		"channelId": channelID,
		"userId":    member.ID,
		"username":  member.Username,
		"timestamp": now.Format(time.RFC3339Nano),
	}

	frame := admittedServerJoin(t, ts, join)
	sub.HandleJoined(frame)
	var first string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&first))
	require.NotEmpty(t, first)

	// The same join is a replay. It may refresh a voice lease but must not
	// manufacture another qualifying activity write.
	sub.HandleJoined(frame)
	var afterReplay string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&afterReplay))
	assert.Equal(t, first, afterReplay)

	sub.HandleHeartbeat(mustJSON(t, map[string]any{
		"channelId": channelID,
		"userIds":   []string{member.ID},
		"timestamp": now.Format(time.RFC3339Nano),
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
		"timestamp": now.Format(time.RFC3339Nano),
	}))
	var afterDM string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&afterDM))
	assert.Equal(t, first, afterDM, "an accepted DM voice join must not update Last Server Activity")
}

// A stale membership must not turn an old media-plane event into fresh server
// activity. Voice participant convergence remains independent of membership
// telemetry because cross-server moves can briefly observe a prior participant.
func TestVoiceLifecycle_SkipsActivityForAbsentOrStaleMembership(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	t.Run("absent membership keeps lifecycle without activity", func(t *testing.T) {
		owner := ts.CreateTestUser(t, "voice-activity-owner")
		outsider := ts.CreateTestUser(t, "voice-activity-outsider")
		serverID := ts.CreateTestServer(t, owner.ID, "Voice lifecycle bridge")
		channelID := ts.CreateVoiceChannel(t, serverID, "voice")
		handleAdmittedServerJoin(t, ts, sub, map[string]any{
			"channelId": channelID,
			"userId":    outsider.ID,
			"username":  outsider.Username,
			"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		})
		assert.True(t, voiceParticipantExists(t, ts.DB, channelID, outsider.ID),
			"a cross-server lifecycle participant must remain converged")
		var observations int
		require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, outsider.ID).Scan(&observations))
		assert.Zero(t, observations, "an absent membership cannot receive activity evidence")
	})

	t.Run("pre-membership event keeps lifecycle without activity", func(t *testing.T) {
		member := ts.CreateTestUser(t, "voice-activity-stale-member")
		serverID := ts.CreateTestServer(t, member.ID, "Fresh membership")
		channelID := ts.CreateVoiceChannel(t, serverID, "voice")
		var joinedAt time.Time
		require.NoError(t, ts.DB.QueryRow(`SELECT joined_at FROM server_members WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&joinedAt))
		handleAdmittedServerJoin(t, ts, sub, map[string]any{
			"channelId": channelID,
			"userId":    member.ID,
			"username":  member.Username,
			"timestamp": joinedAt.Add(-time.Minute).Format(time.RFC3339Nano),
		})
		assert.True(t, voiceParticipantExists(t, ts.DB, channelID, member.ID),
			"the accepted lifecycle event must still converge the participant")
		var observations int
		require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, member.ID).Scan(&observations))
		assert.Zero(t, observations, "an event before joined_at must not advance a fresh membership")
	})
}
