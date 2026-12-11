package voice

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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

func TestParseDismissSoftPresenceRequestUnit(t *testing.T) {
	chID := uuid.New()
	convID := uuid.New()

	t.Run("accepts empty nil whitespace and valid scoped payloads", func(t *testing.T) {
		parsed, errMsg := parseDismissSoftPresenceRequest(nil)
		require.Empty(t, errMsg)
		assert.Empty(t, parsed.scope)
		assert.Equal(t, uuid.Nil, parsed.channelID)
		assert.Equal(t, uuid.Nil, parsed.conversationID)

		for _, raw := range []string{"", "   \n\t ", "{}"} {
			p, parseMsg := parseDismissSoftPresenceRequest(strings.NewReader(raw))
			require.Empty(t, parseMsg, "raw=%q", raw)
			assert.Empty(t, p.scope)
			assert.Equal(t, uuid.Nil, p.channelID)
			assert.Equal(t, uuid.Nil, p.conversationID)
		}

		p, errMsg := parseDismissSoftPresenceRequest(strings.NewReader(`{"scope":"server_channel"}`))
		require.Empty(t, errMsg)
		assert.Equal(t, softPresenceScopeServerChannel, p.scope)
		assert.Equal(t, uuid.Nil, p.channelID)

		p, errMsg = parseDismissSoftPresenceRequest(strings.NewReader(`{"channel_id":"` + chID.String() + `"}`))
		require.Empty(t, errMsg)
		assert.Equal(t, softPresenceScopeServerChannel, p.scope)
		assert.Equal(t, chID, p.channelID)

		p, errMsg = parseDismissSoftPresenceRequest(strings.NewReader(`{"scope":"server_channel","channel_id":"` + chID.String() + `"}`))
		require.Empty(t, errMsg)
		assert.Equal(t, softPresenceScopeServerChannel, p.scope)
		assert.Equal(t, chID, p.channelID)

		p, errMsg = parseDismissSoftPresenceRequest(strings.NewReader(`{"scope":"dm_call"}`))
		require.Empty(t, errMsg)
		assert.Equal(t, softPresenceScopeDMCall, p.scope)
		assert.Equal(t, uuid.Nil, p.conversationID)

		p, errMsg = parseDismissSoftPresenceRequest(strings.NewReader(`{"conversation_id":"` + convID.String() + `"}`))
		require.Empty(t, errMsg)
		assert.Equal(t, softPresenceScopeDMCall, p.scope)
		assert.Equal(t, convID, p.conversationID)

		p, errMsg = parseDismissSoftPresenceRequest(strings.NewReader(`{"scope":"dm_call","conversation_id":"` + convID.String() + `"}`))
		require.Empty(t, errMsg)
		assert.Equal(t, softPresenceScopeDMCall, p.scope)
		assert.Equal(t, convID, p.conversationID)
	})

	t.Run("rejects malformed unknown mismatched and dual-id payloads fail-closed", func(t *testing.T) {
		invalidCases := []struct {
			name string
			raw  string
		}{
			{name: "malformed json", raw: `{"scope":`},
			{name: "trailing garbage", raw: `{}{}`},
			{name: "unknown field", raw: `{"extra":"nope"}`},
			{name: "oversized body", raw: `{"scope":"` + strings.Repeat("a", maxSoftPresenceDismissBytes+10) + `"}`},
			{name: "unknown scope", raw: `{"scope":"dm_conversation"}`},
			{name: "invalid channel uuid", raw: `{"channel_id":"not-a-uuid"}`},
			{name: "nil channel uuid", raw: `{"channel_id":"` + uuid.Nil.String() + `"}`},
			{name: "invalid conversation uuid", raw: `{"conversation_id":"not-a-uuid"}`},
			{name: "nil conversation uuid", raw: `{"conversation_id":"` + uuid.Nil.String() + `"}`},
			{name: "both channel and conversation ids", raw: `{"channel_id":"` + chID.String() + `","conversation_id":"` + convID.String() + `"}`},
			{name: "mismatched dm_call with channel_id", raw: `{"scope":"dm_call","channel_id":"` + chID.String() + `"}`},
			{name: "mismatched server_channel with conversation_id", raw: `{"scope":"server_channel","conversation_id":"` + convID.String() + `"}`},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				_, errMsg := parseDismissSoftPresenceRequest(strings.NewReader(tc.raw))
				require.NotEmpty(t, errMsg)
			})
		}
	})
}

func TestDismissSoftPresenceHandlerValidationUnit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{}

	t.Run("missing authenticated user fails closed with 401", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/voice/soft-presence/dismiss", strings.NewReader(`{}`))
		h.DismissSoftPresence(c)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("invalid request body fails closed with 400 before touching db", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Set("user_id", uuid.NewString())
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/voice/soft-presence/dismiss",
			strings.NewReader(`{"scope":"server_channel","conversation_id":"`+uuid.NewString()+`"}`))
		h.DismissSoftPresence(c)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestApplyParticipantSoftPresenceMetadataUnit(t *testing.T) {
	userID := uuid.NewString()
	eventAt := time.Date(2026, 12, 10, 21, 10, 0, 123456000, time.UTC)
	discAt := eventAt.Add(15 * time.Second)
	expAt := discAt.Add(softPresenceGraceTTL)

	t.Run("connected participant omits disconnect timestamps", func(t *testing.T) {
		p := Participant{
			UserID:   userID,
			Username: "alice",
			JoinedAt: eventAt.Format(time.RFC3339Nano),
		}
		applyParticipantSoftPresenceMetadata(&p, sql.NullTime{}, sql.NullTime{}, eventAt)
		assert.Equal(t, "connected", p.ConnectionState)
		assert.Nil(t, p.DisconnectedAt)
		assert.Nil(t, p.DisconnectExpiresAt)
		assert.Equal(t, eventAt.UnixMicro(), p.EventTsUs)

		raw, err := json.Marshal(p)
		require.NoError(t, err)
		var decoded map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &decoded))
		assert.Equal(t, "connected", decoded["connection_state"])
		_, hasDisc := decoded["disconnected_at"]
		_, hasExp := decoded["disconnect_expires_at"]
		assert.False(t, hasDisc)
		assert.False(t, hasExp)
		tsVal, ok := decoded["event_ts_us"].(float64)
		require.True(t, ok)
		assert.Equal(t, float64(eventAt.UnixMicro()), tsVal)
	})

	t.Run("soft-disconnected participant includes timestamps and event_ts_us", func(t *testing.T) {
		p := Participant{
			UserID:   userID,
			Username: "bob",
			JoinedAt: eventAt.Format(time.RFC3339Nano),
		}
		applyParticipantSoftPresenceMetadata(
			&p,
			sql.NullTime{Time: discAt, Valid: true},
			sql.NullTime{Time: expAt, Valid: true},
			discAt,
		)
		assert.Equal(t, "soft_disconnected", p.ConnectionState)
		require.NotNil(t, p.DisconnectedAt)
		require.NotNil(t, p.DisconnectExpiresAt)
		assert.Equal(t, discAt, *p.DisconnectedAt)
		assert.Equal(t, expAt, *p.DisconnectExpiresAt)
		assert.Equal(t, discAt.UnixMicro(), p.EventTsUs)

		raw, err := json.Marshal(p)
		require.NoError(t, err)
		var decoded map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &decoded))
		assert.Equal(t, "soft_disconnected", decoded["connection_state"])
		discStr, ok := decoded["disconnected_at"].(string)
		require.True(t, ok)
		assert.Equal(t, discAt.Format(time.RFC3339Nano), discStr)
		expStr, ok := decoded["disconnect_expires_at"].(string)
		require.True(t, ok)
		assert.Equal(t, expAt.Format(time.RFC3339Nano), expStr)
	})
}

func TestSoftPresenceReaperNilSafetyAndShutdownUnit(t *testing.T) {
	assert.Equal(t, 2*time.Second, softPresenceReaperInterval)
	assert.Equal(t, 100, softPresenceReaperBatchLimit)

	var nilSub *NATSSubscriber
	_, err := nilSub.ReconcileExpiredSoftDisconnectedServerVoice(context.Background(), 10)
	require.Error(t, err)
	_, err = nilSub.ReconcileExpiredSoftDisconnectedDMVoice(context.Background(), 10)
	require.Error(t, err)

	emptySub := &NATSSubscriber{}
	_, err = emptySub.ReconcileExpiredSoftDisconnectedServerVoice(context.Background(), 10)
	require.Error(t, err)
	_, err = emptySub.ReconcileExpiredSoftDisconnectedDMVoice(context.Background(), 10)
	require.Error(t, err)

	// StartSoftPresenceReaper on nil/db-less subscriber returns without adding to wg.
	var wg sync.WaitGroup
	nilSub.StartSoftPresenceReaper(context.Background(), &wg)
	emptySub.StartSoftPresenceReaper(context.Background(), &wg)
	wg.Wait()

	// Exercise the ticker loop & clean WaitGroup drain on context cancellation.
	origInterval := softPresenceReaperInterval
	softPresenceReaperInterval = 5 * time.Millisecond
	t.Cleanup(func() { softPresenceReaperInterval = origInterval })

	ctx, cancel := context.WithCancel(context.Background())
	// Pre-cancel before starting so the goroutine exits cleanly without hitting a DB.
	cancel()
	subWithDummyDB := &NATSSubscriber{db: &sql.DB{}}
	subWithDummyDB.StartSoftPresenceReaper(ctx, &wg)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("StartSoftPresenceReaper did not drain cleanly on cancelled context")
	}
}
