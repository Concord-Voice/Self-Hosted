package voice

import (
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSoftPresenceNormalizeDisconnectKindUnit(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty fails closed to explicit", raw: "", want: voiceDisconnectKindExplicit},
		{name: "unknown fails closed to explicit", raw: "transport_drop", want: voiceDisconnectKindExplicit},
		{name: "whitespace fails closed to explicit", raw: " unclean ", want: voiceDisconnectKindExplicit},
		{name: "uppercase fails closed to explicit", raw: "UNCLEAN", want: voiceDisconnectKindExplicit},
		{name: "explicit preserved", raw: "explicit", want: voiceDisconnectKindExplicit},
		{name: "forced preserved", raw: "forced", want: voiceDisconnectKindForced},
		{name: "unclean preserved", raw: "unclean", want: voiceDisconnectKindUnclean},
	}

	assert.Equal(t, 60*time.Second, softPresenceGraceTTL)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, normalizeDisconnectKind(tc.raw))
		})
	}
}

func TestSoftPresenceBuildServerVoiceStateUpdateUnit(t *testing.T) {
	channelID := uuid.NewString()
	serverID := uuid.NewString()
	userID := uuid.NewString()
	joinedAt := time.Date(2026, 12, 10, 20, 55, 0, 123456000, time.UTC)
	eventAt := time.Date(2026, 12, 10, 20, 56, 0, 654321000, time.UTC)
	discAt := time.Date(2026, 12, 10, 20, 57, 0, 111111000, time.UTC)
	expAt := discAt.Add(softPresenceGraceTTL)

	t.Run("joined with empty avatar and display name omits both rather than emitting empty string", func(t *testing.T) {
		meta := &voiceParticipantBroadcastMeta{
			username:         "alice",
			displayName:      "",
			avatarURL:        "",
			isMuted:          true,
			isDeafened:       false,
			isVideoOn:        true,
			isScreenSharing:  false,
			serverMuted:      true,
			serverDeafened:   false,
			joinedAt:         joinedAt,
			lifecycleEventAt: eventAt,
		}
		data := buildServerVoiceStateUpdateData(channelID, serverID, userID, "joined", meta, false, time.Time{})
		assert.Equal(t, channelID, data["channel_id"])
		assert.Equal(t, serverID, data["server_id"])
		assert.Equal(t, userID, data["user_id"])
		assert.Equal(t, "joined", data["action"])
		assert.Equal(t, "alice", data["username"])
		_, hasDisplayName := data["display_name"]
		_, hasAvatarURL := data["avatar_url"]
		_, hasReclaimed := data["reclaimed"]
		assert.False(t, hasDisplayName, "empty display_name must be omitted")
		assert.False(t, hasAvatarURL, "empty avatar_url must be omitted (MediaURL rejects empty strings)")
		assert.False(t, hasReclaimed, "non-reclaim join omits reclaimed flag")
		assert.Equal(t, true, data["is_muted"])
		assert.Equal(t, false, data["is_deafened"])
		assert.Equal(t, true, data["is_video_on"])
		assert.Equal(t, false, data["is_screen_sharing"])
		assert.Equal(t, true, data["server_muted"])
		assert.Equal(t, false, data["server_deafened"])
		assert.Equal(t, joinedAt.Format(time.RFC3339Nano), data["joined_at"])
		assert.Equal(t, "connected", data["connection_state"])
		assert.Equal(t, eventAt.UnixMicro(), data["event_ts_us"])
	})

	t.Run("reclaimed join emits reclaimed true and populated avatar_url", func(t *testing.T) {
		meta := &voiceParticipantBroadcastMeta{
			username:         "alice",
			displayName:      "Alice",
			avatarURL:        "/api/v1/media/avatars/" + userID,
			joinedAt:         joinedAt,
			lifecycleEventAt: eventAt,
		}
		data := buildServerVoiceStateUpdateData(channelID, serverID, userID, "joined", meta, true, time.Time{})
		assert.Equal(t, "Alice", data["display_name"])
		assert.Equal(t, "/api/v1/media/avatars/"+userID, data["avatar_url"])
		assert.Equal(t, true, data["reclaimed"])
		assert.Equal(t, "connected", data["connection_state"])
		assert.Equal(t, eventAt.UnixMicro(), data["event_ts_us"])
	})

	t.Run("soft_disconnected emits timestamps connection_state and microsecond cursor", func(t *testing.T) {
		meta := &voiceParticipantBroadcastMeta{
			username:            "alice",
			displayName:         "Alice",
			avatarURL:           "/api/v1/media/avatars/" + userID,
			isMuted:             true,
			serverDeafened:      true,
			joinedAt:            joinedAt,
			lifecycleEventAt:    discAt,
			disconnectedAt:      &discAt,
			disconnectExpiresAt: &expAt,
		}
		data := buildServerVoiceStateUpdateData(channelID, serverID, userID, "soft_disconnected", meta, false, time.Time{})
		assert.Equal(t, "soft_disconnected", data["action"])
		assert.Equal(t, "soft_disconnected", data["connection_state"])
		assert.Equal(t, discAt.Format(time.RFC3339Nano), data["disconnected_at"])
		assert.Equal(t, expAt.Format(time.RFC3339Nano), data["disconnect_expires_at"])
		assert.Equal(t, discAt.UnixMicro(), data["event_ts_us"])
		assert.Equal(t, true, data["is_muted"])
		assert.Equal(t, true, data["server_deafened"])
	})
}

func TestSoftPresenceBuildDMVoiceStateUpdateUnit(t *testing.T) {
	convID := uuid.NewString()
	userID := uuid.NewString()
	callID := uuid.New()
	discAt := time.Date(2026, 12, 10, 21, 0, 0, 222222000, time.UTC)
	expAt := discAt.Add(softPresenceGraceTTL)

	meta := &voiceParticipantBroadcastMeta{
		username:            "bob",
		displayName:         "",
		avatarURL:           "",
		isMuted:             false,
		isDeafened:          true,
		joinedAt:            discAt.Add(-time.Minute),
		lifecycleEventAt:    discAt,
		disconnectedAt:      &discAt,
		disconnectExpiresAt: &expAt,
	}
	data := buildDMVoiceStateUpdateData(convID, userID, "soft_disconnected", callID, meta, false, time.Time{})
	assert.Equal(t, convID, data["conversation_id"])
	assert.Equal(t, userID, data["user_id"])
	assert.Equal(t, callID.String(), data["call_id"])
	assert.Equal(t, "soft_disconnected", data["action"])
	assert.Equal(t, "soft_disconnected", data["connection_state"])
	assert.Equal(t, discAt.Format(time.RFC3339Nano), data["disconnected_at"])
	assert.Equal(t, expAt.Format(time.RFC3339Nano), data["disconnect_expires_at"])
	assert.Equal(t, discAt.UnixMicro(), data["event_ts_us"])
	_, hasAvatar := data["avatar_url"]
	_, hasDisplayName := data["display_name"]
	_, hasServerMuted := data["server_muted"]
	_, hasServerDeafened := data["server_deafened"]
	assert.False(t, hasAvatar, "empty avatar_url must be omitted on DM delta")
	assert.False(t, hasDisplayName, "empty display_name must be omitted on DM delta")
	assert.False(t, hasServerMuted, "DM delta must not include server_muted")
	assert.False(t, hasServerDeafened, "DM delta must not include server_deafened")
}

func TestNATSSubscriberRichPresenceLogGuard(t *testing.T) {
	source, err := os.ReadFile("nats.go") // #nosec G304 -- fixed sibling source file
	require.NoError(t, err)
	findings, err := richPresenceLifecycleLogFindings("nats.go", source)
	require.NoError(t, err)
	require.Empty(t, findings, "NATSSubscriber log calls in nats.go must obey the closed allowlist")
}
