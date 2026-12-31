package voice_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	concordws "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func connectSoftPresenceWSClient(
	t *testing.T,
	ts *testhelpers.TestServer,
	user testhelpers.TestUser,
	v2Capable bool,
) *gorillaWS.Conn {
	t.Helper()
	httpServer := httptest.NewServer(ts.Router)
	t.Cleanup(httpServer.Close)

	issued := ts.DoRequest(http.MethodPost, "/api/v1/auth/ws-ticket", nil,
		testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, issued.Code)
	var body struct {
		Ticket string `json:"ticket"`
	}
	testhelpers.ParseJSON(t, issued, &body)
	require.NotEmpty(t, body.Ticket)

	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") +
		"/api/v1/ws?ticket=" + body.Ticket + "&activity_rich_presence=1"
	if v2Capable {
		wsURL += "&voice_roster_v2=1"
	}
	conn, resp, err := gorillaWS.DefaultDialer.Dial(wsURL, nil)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	t.Cleanup(func() { _ = conn.Close() })
	require.NotNil(t, resp)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	return conn
}

func waitForVoiceStateAction(
	t *testing.T,
	conn *gorillaWS.Conn,
	wantType, wantAction, wantUserID string,
) voiceWireEnvelope {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(voiceWireWait)))
	for {
		var envelope voiceWireEnvelope
		require.NoError(t, conn.ReadJSON(&envelope))
		if envelope.Type != wantType {
			continue
		}
		action, _ := envelope.Data["action"].(string)
		if action != wantAction {
			continue
		}
		if wantUserID != "" {
			uid, _ := envelope.Data["user_id"].(string)
			if uid != wantUserID {
				continue
			}
		}
		return envelope
	}
}

func waitForVoiceStateActionInChannel(
	t *testing.T,
	conn *gorillaWS.Conn,
	wantType, wantAction, wantUserID, wantChannelID string,
) voiceWireEnvelope {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(voiceWireWait)))
	for {
		var envelope voiceWireEnvelope
		require.NoError(t, conn.ReadJSON(&envelope))
		if envelope.Type != wantType {
			continue
		}
		action, _ := envelope.Data["action"].(string)
		if action != wantAction {
			continue
		}
		if wantUserID != "" {
			uid, _ := envelope.Data["user_id"].(string)
			if uid != wantUserID {
				continue
			}
		}
		if wantChannelID != "" {
			cid, _ := envelope.Data["channel_id"].(string)
			if cid != wantChannelID {
				continue
			}
		}
		return envelope
	}
}

func requireNoVoiceStateAction(
	t *testing.T,
	conn *gorillaWS.Conn,
	wantType, forbiddenAction string,
) {
	t.Helper()
	// Use a connection_ready_probe causal barrier instead of a read timeout:
	// gorilla/websocket permanently poisons subsequent reads after a timeout.
	require.NoError(t, conn.WriteJSON(map[string]interface{}{
		"type": "connection_ready_probe",
		"data": map[string]interface{}{"protocol_version": 2},
	}))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	for {
		var envelope voiceWireEnvelope
		require.NoError(t, conn.ReadJSON(&envelope))
		if envelope.Type == wantType {
			action, _ := envelope.Data["action"].(string)
			require.NotEqual(t, forbiddenAction, action,
				"received forbidden %s action %q on client", wantType, forbiddenAction)
		}
		if envelope.Type == "connection_ready" {
			return
		}
	}
}

func queryServerVoiceSoftDisconnectTimes(
	t *testing.T,
	db *sql.DB,
	channelID, userID string,
) (sql.NullTime, sql.NullTime, time.Time) {
	t.Helper()
	var discAt, expAt sql.NullTime
	var eventAt time.Time
	require.NoError(t, db.QueryRow(`
		SELECT disconnected_at, disconnect_expires_at, lifecycle_event_at
		FROM voice_participants
		WHERE channel_id = $1 AND user_id = $2
	`, channelID, userID).Scan(&discAt, &expAt, &eventAt))
	return discAt, expAt, eventAt
}

func queryDMVoiceSoftDisconnectTimes(
	t *testing.T,
	db *sql.DB,
	conversationID, userID string,
) (sql.NullTime, sql.NullTime, time.Time) {
	t.Helper()
	var discAt, expAt sql.NullTime
	var eventAt time.Time
	require.NoError(t, db.QueryRow(`
		SELECT disconnected_at, disconnect_expires_at, lifecycle_event_at
		FROM dm_voice_participants
		WHERE conversation_id = $1 AND user_id = $2
	`, conversationID, userID).Scan(&discAt, &expAt, &eventAt))
	return discAt, expAt, eventAt
}

func TestServerVoiceUncleanDisconnectEntersSoftPresenceAndHoldsMoveGrant(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	owner := ts.CreateTestUser(t, "sp_srv_owner")
	target := ts.CreateTestUser(t, "sp_srv_target")
	viewerV2 := ts.CreateTestUser(t, "sp_srv_viewer_v2")
	viewerLegacy := ts.CreateTestUser(t, "sp_srv_viewer_leg")

	avatarPath := "/api/v1/media/avatars/" + target.ID
	_, err := ts.DB.Exec(
		`UPDATE users SET display_name = $2, avatar_url = $3 WHERE id = $1`,
		target.ID, "Target Display", avatarPath,
	)
	require.NoError(t, err)

	serverID := ts.CreateTestServer(t, owner.ID, "SoftPresence Server")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	ts.AddMemberToServer(t, serverID, viewerV2.ID, "admin")
	ts.AddMemberToServer(t, serverID, viewerLegacy.ID, "admin")

	publicVC := ts.CreateVoiceChannel(t, serverID, "public-vc")
	restrictedVC := ts.CreateVoiceChannel(t, serverID, "restricted-vc")
	hideVoiceChannel(t, ts, serverID, restrictedVC)
	// Grant both viewers explicit PermViewVoiceChannels on restrictedVC because
	// AddMemberToServer(..., "admin") does not carry PermAdministrator and the
	// @all deny override intentionally hides restrictedVC from non-authorized users.
	ts.CreateChannelOverride(t, restrictedVC, "user", viewerV2.ID, int64(rbac.PermViewVoiceChannels), 0)
	ts.CreateChannelOverride(t, restrictedVC, "user", viewerLegacy.ID, int64(rbac.PermViewVoiceChannels), 0)

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	// Join public VC, then move into restricted VC to receive a move_granted temp override.
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": publicVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	moveResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": restrictedVC},
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, moveResp.Code)
	require.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

	// Target joins restricted VC, then age granted_at past the 60s move grace.
	joinedRestrictedAt := base.Add(time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": restrictedVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": joinedRestrictedAt.Format(time.RFC3339Nano),
	})
	_, err = ts.DB.Exec(`
		UPDATE channel_permission_overrides
		SET granted_at = clock_timestamp() - INTERVAL '2 minutes'
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
	`, restrictedVC, target.ID)
	require.NoError(t, err)

	// Connect both a v2 WS client and a legacy WS client subscribed to serverID.
	v2Conn := connectSoftPresenceWSClient(t, ts, viewerV2, true)
	legacyConn := connectSoftPresenceWSClient(t, ts, viewerLegacy, false)
	subscribeVoiceWireServer(t, v2Conn, serverID)
	subscribeVoiceWireServer(t, legacyConn, serverID)
	synchronizeVoiceWireClient(t, v2Conn)
	synchronizeVoiceWireClient(t, legacyConn)

	// Deliver unclean voice.left.
	uncleanAt := joinedRestrictedAt.Add(time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      restrictedVC,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanAt.Format(time.RFC3339Nano),
	}))

	discAt, expAt, eventAt := queryServerVoiceSoftDisconnectTimes(t, ts.DB, restrictedVC, target.ID)
	require.True(t, discAt.Valid, "unclean disconnect must set disconnected_at")
	require.True(t, expAt.Valid, "unclean disconnect must set disconnect_expires_at")
	assert.Equal(t, 60*time.Second, expAt.Time.Sub(discAt.Time))

	// v2 client receives enriched soft_disconnected; legacy client MUST NOT.
	softFrame := waitForVoiceStateAction(t, v2Conn, "voice_state_update", "soft_disconnected", target.ID)
	assert.Equal(t, restrictedVC, softFrame.Data["channel_id"])
	assert.Equal(t, serverID, softFrame.Data["server_id"])
	assert.Equal(t, "soft_disconnected", softFrame.Data["connection_state"])
	assert.Equal(t, avatarPath, softFrame.Data["avatar_url"])
	assert.Equal(t, "Target Display", softFrame.Data["display_name"])
	assert.Equal(t, float64(eventAt.UTC().UnixMicro()), softFrame.Data["event_ts_us"])
	assert.NotEmpty(t, softFrame.Data["disconnected_at"])
	assert.NotEmpty(t, softFrame.Data["disconnect_expires_at"])

	requireNoVoiceStateAction(t, legacyConn, "voice_state_update", "soft_disconnected")

	// Temp-SBAC hold: orphanTemporaryGrantEligibleTx MUST return false even though granted_at is 2m old.
	eligible, err := voice.OrphanTemporaryGrantEligibleForTest(context.Background(), ts.DB, restrictedVC, target.ID)
	require.NoError(t, err)
	assert.False(t, eligible, "move_granted must be held throughout the 60s soft-disconnect window")
	assert.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

	// ServerMove MUST refuse moving a soft-disconnected user.
	moveWhileSoft := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": publicVC},
		testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusConflict, moveWhileSoft.Code, "ServerMove must refuse moving a soft-disconnected user")

	// AuthorizeJoin MUST still succeed while move_granted is held.
	joinResp := ts.DoRequest(http.MethodPost, "/api/v1/channels/"+restrictedVC+"/voice/join", nil,
		testhelpers.AuthHeaders(target.AccessToken))
	assert.Equal(t, http.StatusOK, joinResp.Code, "reclaim AuthorizeJoin must succeed while move_granted is held")

	// Review Focus #1: duplicate unclean voice.left MUST NOT extend disconnect_expires_at.
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      restrictedVC,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanAt.Add(2 * time.Second).Format(time.RFC3339Nano),
	}))
	discAt2, expAt2, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, restrictedVC, target.ID)
	require.True(t, discAt2.Valid)
	require.True(t, expAt2.Valid)
	assert.True(t, discAt.Time.Equal(discAt2.Time), "duplicate unclean leave must not shift disconnected_at")
	assert.True(t, expAt.Time.Equal(expAt2.Time), "duplicate unclean leave must not extend disconnect_expires_at")

	// Heartbeat without target and server room_empty MUST preserve unexpired soft-disconnected row
	// and suppress room_empty broadcast.
	sub.HandleHeartbeat(mustJSON(t, map[string]interface{}{
		"channelId": restrictedVC,
		"userIds":   []string{},
		"timestamp": uncleanAt.Add(3 * time.Second).Format(time.RFC3339Nano),
	}))
	assert.True(t, voiceParticipantExists(t, ts.DB, restrictedVC, target.ID))

	sub.HandleRoomEmpty(mustJSON(t, map[string]interface{}{
		"channelId": restrictedVC,
		"timestamp": uncleanAt.Add(4 * time.Second).Format(time.RFC3339Nano),
	}))
	assert.True(t, voiceParticipantExists(t, ts.DB, restrictedVC, target.ID))
	requireNoVoiceStateAction(t, v2Conn, "voice_state_update", "room_empty")

	// Review Focus #1: reclaim via voice.joined, then deliver stale unclean voice.left -> fenced out!
	reclaimAt := uncleanAt.Add(5 * time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": restrictedVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": reclaimAt.Format(time.RFC3339Nano),
	})
	reclaimedFrame := waitForVoiceStateAction(t, v2Conn, "voice_state_update", "joined", target.ID)
	assert.Equal(t, true, reclaimedFrame.Data["reclaimed"])
	assert.Equal(t, "connected", reclaimedFrame.Data["connection_state"])

	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      restrictedVC,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanAt.Add(2 * time.Second).Format(time.RFC3339Nano),
	}))
	discAfterStale, expAfterStale, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, restrictedVC, target.ID)
	assert.False(t, discAfterStale.Valid, "stale unclean voice.left must not clobber a newer join")
	assert.False(t, expAfterStale.Valid)
}

func TestServerVoiceReclaimEmitsReclaimedTrueAndClearsSoftDisconnect(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	owner := ts.CreateTestUser(t, "sp_rec_owner")
	viewer := ts.CreateTestUser(t, "sp_rec_viewer")
	avatarPath := "/api/v1/media/avatars/" + owner.ID
	_, err := ts.DB.Exec(`UPDATE users SET display_name = 'Owner Name', avatar_url = $2 WHERE id = $1`, owner.ID, avatarPath)
	require.NoError(t, err)

	serverID := ts.CreateTestServer(t, owner.ID, "SoftPresence Reclaim")
	ts.AddMemberToServer(t, serverID, viewer.ID, roleMember)
	channelID := ts.CreateVoiceChannel(t, serverID, "reclaim-vc")

	v2Conn := connectSoftPresenceWSClient(t, ts, viewer, true)
	subscribeVoiceWireServer(t, v2Conn, serverID)
	synchronizeVoiceWireClient(t, v2Conn)

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-5 * time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": channelID,
		"userId":    owner.ID,
		"username":  owner.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	initialJoin := waitForVoiceStateAction(t, v2Conn, "voice_state_update", "joined", owner.ID)
	_, hasReclaimed := initialJoin.Data["reclaimed"]
	assert.False(t, hasReclaimed)
	assert.Equal(t, avatarPath, initialJoin.Data["avatar_url"])
	assert.Equal(t, "connected", initialJoin.Data["connection_state"])

	uncleanAt := base.Add(time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      channelID,
		"userId":         owner.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanAt.Format(time.RFC3339Nano),
	}))
	softFrame := waitForVoiceStateAction(t, v2Conn, "voice_state_update", "soft_disconnected", owner.ID)
	softTs, ok := softFrame.Data["event_ts_us"].(float64)
	require.True(t, ok)

	reclaimAt := uncleanAt.Add(time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": channelID,
		"userId":    owner.ID,
		"username":  owner.Username,
		"timestamp": reclaimAt.Format(time.RFC3339Nano),
	})
	reclaimFrame := waitForVoiceStateAction(t, v2Conn, "voice_state_update", "joined", owner.ID)
	assert.Equal(t, true, reclaimFrame.Data["reclaimed"])
	assert.Equal(t, "connected", reclaimFrame.Data["connection_state"])
	assert.Equal(t, avatarPath, reclaimFrame.Data["avatar_url"])
	reclaimTs, ok := reclaimFrame.Data["event_ts_us"].(float64)
	require.True(t, ok)
	assert.Greater(t, reclaimTs, softTs, "reclaim event_ts_us must strictly exceed soft_disconnected event_ts_us")

	discAt, expAt, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, channelID, owner.ID)
	assert.False(t, discAt.Valid)
	assert.False(t, expAt.Valid)
}

func TestCrossScopeJoinAutoDismissesPriorSoftDisconnectAndRevokesTempSBAC(t *testing.T) {
	t.Run("server soft-disconnect dismissed on join to different server VC", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		sub := newTestSubscriber(ts)

		owner := ts.CreateTestUser(t, "sp_xs_owner")
		target := ts.CreateTestUser(t, "sp_xs_target")
		serverID := ts.CreateTestServer(t, owner.ID, "CrossScope Server")
		ts.AddMemberToServer(t, serverID, target.ID, roleMember)

		vcPublic := ts.CreateVoiceChannel(t, serverID, "xs-public")
		vcRestricted := ts.CreateVoiceChannel(t, serverID, "xs-restricted")
		hideVoiceChannel(t, ts, serverID, vcRestricted)

		ownerConn := connectSoftPresenceWSClient(t, ts, owner, true)
		subscribeVoiceWireServer(t, ownerConn, serverID)
		synchronizeVoiceWireClient(t, ownerConn)

		base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
		handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
			"channelId": vcPublic,
			"userId":    target.ID,
			"username":  target.Username,
			"timestamp": base.Format(time.RFC3339Nano),
		})
		moveResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathMove),
			map[string]interface{}{"target_channel_id": vcRestricted},
			testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, moveResp.Code)
		require.True(t, moveTempOverrideExists(t, ts, vcRestricted, target.ID))

		handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
			"channelId": vcRestricted,
			"userId":    target.ID,
			"username":  target.Username,
			"timestamp": base.Add(time.Second).Format(time.RFC3339Nano),
		})
		sub.HandleLeft(mustJSON(t, map[string]interface{}{
			"channelId":      vcRestricted,
			"userId":         target.ID,
			"disconnectKind": "unclean",
			"timestamp":      base.Add(2 * time.Second).Format(time.RFC3339Nano),
		}))
		waitForVoiceStateAction(t, ownerConn, "voice_state_update", "soft_disconnected", target.ID)

		// Now target joins vcPublic -> vcRestricted soft-disconnect must be atomically finalized!
		handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
			"channelId": vcPublic,
			"userId":    target.ID,
			"username":  target.Username,
			"timestamp": base.Add(3 * time.Second).Format(time.RFC3339Nano),
		})

		assert.False(t, voiceParticipantExists(t, ts.DB, vcRestricted, target.ID), "prior soft-disconnected VC row must be deleted")
		assert.True(t, voiceParticipantExists(t, ts.DB, vcPublic, target.ID), "new VC row must be active")
		assert.False(t, moveTempOverrideExists(t, ts, vcRestricted, target.ID), "move_granted override must be revoked atomically")

		var revCount int
		require.NoError(t, ts.DB.QueryRow(
			`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1 AND reason = 'temp_access_revoked'`,
			vcRestricted,
		).Scan(&revCount))
		assert.GreaterOrEqual(t, revCount, 1, "CSK rotation must be recorded on temp-SBAC revocation")

		leftFrame := waitForVoiceStateActionInChannel(t, ownerConn, "voice_state_update", "left", target.ID, vcRestricted)
		assert.Equal(t, vcRestricted, leftFrame.Data["channel_id"])
	})

	t.Run("server soft-disconnect dismissed on join to DM call", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		sub := newTestSubscriber(ts)

		owner := ts.CreateTestUser(t, "sp_xs_dm_owner")
		target := ts.CreateTestUser(t, "sp_xs_dm_target")
		serverID := ts.CreateTestServer(t, owner.ID, "CrossScope DM Server")
		ts.AddMemberToServer(t, serverID, target.ID, roleMember)

		vcPublic := ts.CreateVoiceChannel(t, serverID, "xs-dm-public")
		vcRestricted := ts.CreateVoiceChannel(t, serverID, "xs-dm-restricted")
		hideVoiceChannel(t, ts, serverID, vcRestricted)
		convID := ts.CreateDMConversation(t, owner.ID, target.ID)
		convUUID := uuid.MustParse(convID)
		callID := uuid.New()

		require.NoError(t, dm.RefreshDMVoiceCallLease(
			context.Background(), ts.Redis,
			dm.VoiceCallLease{
				ConversationID: convUUID,
				CallID:         callID,
				CallerUserID:   uuid.MustParse(target.ID),
			},
			dm.DMVoiceCallLeaseTTL,
			true,
		))

		ownerConn := connectSoftPresenceWSClient(t, ts, owner, true)
		subscribeVoiceWireServer(t, ownerConn, serverID)
		synchronizeVoiceWireClient(t, ownerConn)

		base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
		handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
			"channelId": vcPublic,
			"userId":    target.ID,
			"username":  target.Username,
			"timestamp": base.Format(time.RFC3339Nano),
		})
		moveResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathMove),
			map[string]interface{}{"target_channel_id": vcRestricted},
			testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, moveResp.Code)
		handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
			"channelId": vcRestricted,
			"userId":    target.ID,
			"username":  target.Username,
			"timestamp": base.Add(time.Second).Format(time.RFC3339Nano),
		})
		sub.HandleLeft(mustJSON(t, map[string]interface{}{
			"channelId":      vcRestricted,
			"userId":         target.ID,
			"disconnectKind": "unclean",
			"timestamp":      base.Add(2 * time.Second).Format(time.RFC3339Nano),
		}))
		waitForVoiceStateAction(t, ownerConn, "voice_state_update", "soft_disconnected", target.ID)

		// Target joins DM call -> Server VC restricted soft-disconnect + move_granted must be atomically revoked.
		sub.HandleJoined(mustJSON(t, map[string]interface{}{
			"channelId": convID,
			"callId":    callID.String(),
			"userId":    target.ID,
			"username":  target.Username,
			"timestamp": base.Add(3 * time.Second).Format(time.RFC3339Nano),
		}))

		assert.True(t, dmVoiceParticipantExists(t, ts.DB, convID, target.ID))
		assert.False(t, voiceParticipantExists(t, ts.DB, vcRestricted, target.ID))
		assert.False(t, moveTempOverrideExists(t, ts, vcRestricted, target.ID))

		var revCount int
		require.NoError(t, ts.DB.QueryRow(
			`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1 AND reason = 'temp_access_revoked'`,
			vcRestricted,
		).Scan(&revCount))
		assert.GreaterOrEqual(t, revCount, 1)

		leftFrame := waitForVoiceStateActionInChannel(t, ownerConn, "voice_state_update", "left", target.ID, vcRestricted)
		assert.Equal(t, vcRestricted, leftFrame.Data["channel_id"])
	})
}

func TestDMVoiceSoftPresenceActivePeerVsLastPeerTermination(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	peerA := ts.CreateTestUser(t, "sp_dm_peera")
	peerB := ts.CreateTestUser(t, "sp_dm_peerb")
	_, err := ts.DB.Exec(`
		INSERT INTO friendships (requester_id, addressee_id, status)
		VALUES ($1, $2, 'accepted')
	`, peerA.ID, peerB.ID)
	require.NoError(t, err)
	convID := ts.CreateDMConversation(t, peerA.ID, peerB.ID)
	convUUID := uuid.MustParse(convID)
	callID := uuid.New()

	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: convUUID,
			CallID:         callID,
			CallerUserID:   uuid.MustParse(peerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	peerBV2Conn := connectSoftPresenceWSClient(t, ts, peerB, true)
	peerBLegacyConn := connectSoftPresenceWSClient(t, ts, peerB, false)
	synchronizeVoiceWireClient(t, peerBV2Conn)
	synchronizeVoiceWireClient(t, peerBLegacyConn)

	var disconnects atomic.Int32
	sub.SetDisconnectAllRichPresenceClientsHookForTest(func() {
		disconnects.Add(1)
	})

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerA.ID,
		"username":  peerA.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	}))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerB.ID,
		"username":  peerB.Username,
		"timestamp": base.Add(time.Second).Format(time.RFC3339Nano),
	}))
	joinedV2Frame := waitForVoiceStateAction(t, peerBV2Conn, "dm_voice_state_update", "joined", peerB.ID)
	assert.Equal(t, callID.String(), joinedV2Frame.Data["call_id"], "dm_voice_state_update(joined) must include active call_id")
	joinedLegacyFrame := waitForVoiceStateAction(t, peerBLegacyConn, "dm_voice_state_update", "joined", peerB.ID)
	assert.Equal(t, callID.String(), joinedLegacyFrame.Data["call_id"])

	// Peer A drops unclean while Peer B is active -> Peer A becomes soft_disconnected.
	uncleanA := base.Add(2 * time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerA.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanA.Format(time.RFC3339Nano),
	}))
	assert.Equal(t, int32(0), disconnects.Load(), "DM unclean soft-disconnect must not disconnect Rich Presence clients")

	discAt, expAt, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	require.True(t, discAt.Valid)
	require.True(t, expAt.Valid)
	assert.Equal(t, 60*time.Second, expAt.Time.Sub(discAt.Time))

	// Verify peerBLegacyConn never receives dm_voice_state_update(soft_disconnected)
	// before ClearPrivateCall's privacy clear-then-close finishes.
	require.NoError(t, peerBLegacyConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	for {
		var env voiceWireEnvelope
		readErr := peerBLegacyConn.ReadJSON(&env)
		if readErr != nil {
			break
		}
		if env.Type == "dm_voice_state_update" {
			action, _ := env.Data["action"].(string)
			require.NotEqual(t, "soft_disconnected", action, "legacy client must not receive soft_disconnected")
		}
	}

	// Reconnect peerB's v2 WS observer after ClearPrivateCall's expected
	// privacy-clear close and verify voice_roster_snapshot + subsequent room_empty.
	peerBV2Observer := connectSoftPresenceWSClient(t, ts, peerB, true)
	snapAfterSoft := waitForVoiceWireType(t, peerBV2Observer, "voice_roster_snapshot")
	dmCallsMap, ok := snapAfterSoft.Data["dm_calls"].(map[string]interface{})
	require.True(t, ok)
	dmEntryMap, ok := dmCallsMap[convID].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, callID.String(), dmEntryMap["call_id"])
	synchronizeVoiceWireClient(t, peerBV2Observer)

	// Heartbeat listing only active Peer B MUST preserve Peer A's soft-disconnected row.
	sub.HandleHeartbeat(mustJSON(t, map[string]interface{}{
		"channelId":    convID,
		"callId":       callID.String(),
		"callerUserId": peerA.ID,
		"userIds":      []string{peerB.ID},
		"timestamp":    uncleanA.Add(time.Second).Format(time.RFC3339Nano),
	}))
	assert.True(t, dmVoiceParticipantExists(t, ts.DB, convID, peerA.ID), "DM heartbeat must preserve unexpired soft-disconnected peer")

	// Review Focus #3: Peer B (last active peer) drops unclean -> falls through to hard delete,
	// then voice.room_empty clears BOTH Peer A and Peer B, persists call_event, and frees VoiceCallLease,
	// all with ZERO replica-wide DisconnectAllRichPresenceClients() calls.
	leaveB := uncleanA.Add(2 * time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerB.ID,
		"disconnectKind": "unclean",
		"timestamp":      leaveB.Format(time.RFC3339Nano),
	}))
	assert.False(t, dmVoiceParticipantExists(t, ts.DB, convID, peerB.ID), "last active DM peer must hard-delete rather than soft-disconnect")
	assert.Equal(t, int32(0), disconnects.Load(), "last active DM peer unclean drop must not disconnect Rich Presence clients")

	roomEmptyAt := leaveB.Add(time.Second)
	authorizeDMCallHistory(t, ts, convID, peerA.ID, callID.String(), callID.String())
	sub.HandleRoomEmpty(mustJSON(t, map[string]interface{}{
		"channelId":          convID,
		"callId":             callID.String(),
		"ringId":             callID.String(),
		"callerUserId":       peerA.ID,
		"participantUserIds": []string{peerA.ID, peerB.ID},
		"startedAt":          base.Format(time.RFC3339Nano),
		"timestamp":          roomEmptyAt.Format(time.RFC3339Nano),
	}))

	assert.Equal(t, int32(0), disconnects.Load(), "terminating a DM call with a soft-disconnected peer must trigger 0 DisconnectAllRichPresenceClients() calls")
	assert.False(t, dmVoiceParticipantExists(t, ts.DB, convID, peerA.ID), "voice.room_empty must delete soft-disconnected peer")
	assert.False(t, dmVoiceParticipantExists(t, ts.DB, convID, peerB.ID))

	// WS observer remains connected and receives room_empty.
	roomEmptyFrame := waitForVoiceStateAction(t, peerBV2Observer, "dm_voice_state_update", "room_empty", "")
	assert.Equal(t, convID, roomEmptyFrame.Data["conversation_id"])
	assert.Equal(t, callID.String(), roomEmptyFrame.Data["call_id"])

	var callEventCount int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM dm_messages WHERE conversation_id = $1 AND type = 'call_event'`,
		convID,
	).Scan(&callEventCount))
	assert.GreaterOrEqual(t, callEventCount, 1, "voice.room_empty must persist call_event")

	// Subsequent ring MUST succeed (no 409 Conflict from trapped VoiceCallLease).
	ringResp := ts.DoRequest(http.MethodPost, "/api/v1/dm/conversations/"+convID+"/voice/ring", nil,
		testhelpers.AuthHeaders(peerA.AccessToken))
	assert.Equal(t, http.StatusOK, ringResp.Code, "re-ringing DM after room_empty must not hit 409 Conflict")
}

// clearRecordingHub records the clear plans it passes on to the real hub. The hub
// may close a viewer's socket without the clear frame when another write is in
// flight, so the plan is where a test can assert who is told, without a race.
type clearRecordingHub struct {
	*concordws.Hub
	clears []presence.DeliveryPlan
}

func (h *clearRecordingHub) DeliverRichPresenceClearsThenDisconnect(
	ctx context.Context,
	plans []presence.DeliveryPlan,
	recipients map[uuid.UUID]bool,
) error {
	h.clears = append(h.clears, plans...)
	return h.Hub.DeliverRichPresenceClearsThenDisconnect(ctx, plans, recipients)
}

func TestDMVoiceSoftPresenceClearsRichPresenceAndRefreshesGroupPeers(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	delivery := &clearRecordingHub{Hub: ts.Hub}
	sub := newTestSubscriberWithDelivery(ts, ts.Hub, nil, delivery)

	var disconnects atomic.Int32
	sub.SetDisconnectAllRichPresenceClientsHookForTest(func() {
		disconnects.Add(1)
	})

	peerA := ts.CreateTestUser(t, "sp_gdm_peera")
	peerB := ts.CreateTestUser(t, "sp_gdm_peerb")
	peerC := ts.CreateTestUser(t, "sp_gdm_peerc")
	convID := ts.CreateGroupDMConversation(t, peerA.ID, peerB.ID, peerC.ID)
	convUUID := uuid.MustParse(convID)
	callID := uuid.New()

	_, err := ts.DB.Exec(`
		INSERT INTO user_presence_settings
			(user_id, master_enabled, private_call_tier, private_call_show_details)
		VALUES ($1, TRUE, $4, TRUE), ($2, TRUE, $4, TRUE), ($3, TRUE, $4, TRUE)
	`, peerA.ID, peerB.ID, peerC.ID, presence.TierOff)
	require.NoError(t, err)

	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: convUUID,
			CallID:         callID,
			CallerUserID:   uuid.MustParse(peerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	// No participant is connected before Peer A drops. Clearing Peer A closes every
	// viewer's socket, and a participant whose last socket closes goes offline,
	// which hides that participant's own Rich Presence in the background. That
	// would race the assertions on Peer B below. The clear is asserted on its
	// delivery plan instead.
	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	for idx, u := range []testhelpers.TestUser{peerA, peerB, peerC} {
		sub.HandleJoined(mustJSON(t, map[string]interface{}{
			"channelId": convID,
			"callId":    callID.String(),
			"userId":    u.ID,
			"username":  u.Username,
			"timestamp": base.Add(time.Duration(idx) * time.Second).Format(time.RFC3339Nano),
		}))
	}

	store := presence.NewActivityStore(ts.Redis)
	for _, u := range []testhelpers.TestUser{peerA, peerB, peerC} {
		state, found, getErr := store.Get(context.Background(), uuid.MustParse(u.ID), presence.CategoryPrivateCall)
		require.NoError(t, getErr)
		require.True(t, found, "active Group DM peer %s must have Private Call Rich Presence", u.Username)
		var payload presence.PrivateCallPayload
		require.NoError(t, json.Unmarshal(state.Payload, &payload))
		assert.Equal(t, 3, payload.ParticipantCount)
	}

	// Peer A drops unclean while Peer B and Peer C remain active:
	// Peer A's Private Call Rich Presence must clear synchronously and Peer B/C's participant_count must drop 3 -> 2.
	uncleanA := base.Add(4 * time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerA.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanA.Format(time.RFC3339Nano),
	}))
	assert.Equal(t, int32(0), disconnects.Load(), "Group DM soft-disconnect must not disconnect Rich Presence clients")
	require.Len(t, delivery.clears, 1, "only the soft-disconnected peer must be cleared")
	assert.Equal(t, uuid.MustParse(peerA.ID), delivery.clears[0].SenderID)
	assert.Equal(t, presence.CategoryPrivateCall, delivery.clears[0].Category)
	assert.Equal(t, map[uuid.UUID]bool{
		uuid.MustParse(peerB.ID): true,
		uuid.MustParse(peerC.ID): true,
	}, delivery.clears[0].ClearRecipients)

	_, peerAFound, err := store.Get(context.Background(), uuid.MustParse(peerA.ID), presence.CategoryPrivateCall)
	require.NoError(t, err)
	assert.False(t, peerAFound, "soft-disconnected Group DM peer must have Private Call Rich Presence cleared synchronously")

	for _, u := range []testhelpers.TestUser{peerB, peerC} {
		state, found, getErr := store.Get(context.Background(), uuid.MustParse(u.ID), presence.CategoryPrivateCall)
		require.NoError(t, getErr)
		require.True(t, found, "remaining active Group DM peer %s must retain Private Call Rich Presence", u.Username)
		var payload presence.PrivateCallPayload
		require.NoError(t, json.Unmarshal(state.Payload, &payload))
		assert.Equal(t, 2, payload.ParticipantCount, "remaining active Group DM peer %s must immediately reflect participant_count=2", u.Username)
	}

	// Peer B connects now to observe Peer A's soft_disconnected state and the reclaim.
	peerBV2Conn := connectSoftPresenceWSClient(t, ts, peerB, true)
	snapFrame := waitForVoiceWireType(t, peerBV2Conn, "voice_roster_snapshot")
	dmCalls, ok := snapFrame.Data["dm_calls"].(map[string]interface{})
	require.True(t, ok, "v2 client must receive dm_calls in voice_roster_snapshot")
	dmEntry, ok := dmCalls[convID].(map[string]interface{})
	require.True(t, ok, "v2 snapshot must include active Group DM call")
	assert.Equal(t, callID.String(), dmEntry["call_id"])
	participants, ok := dmEntry["participants"].([]interface{})
	require.True(t, ok)
	foundPeerASoft := false
	for _, rawP := range participants {
		pMap, _ := rawP.(map[string]interface{})
		if pMap["user_id"] == peerA.ID && pMap["connection_state"] == "soft_disconnected" {
			foundPeerASoft = true
		}
	}
	assert.True(t, foundPeerASoft, "v2 snapshot must reflect Peer A as soft_disconnected")
	synchronizeVoiceWireClient(t, peerBV2Conn)

	// Peer A reclaims -> dm_voice_state_update(joined) carries reclaimed=true AND active call_id,
	// and Peer B/C participant_count returns to 3 with 0 Rich Presence disconnects.
	reclaimA := uncleanA.Add(2 * time.Second)
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerA.ID,
		"username":  peerA.Username,
		"timestamp": reclaimA.Format(time.RFC3339Nano),
	}))
	reclaimFrame := waitForVoiceStateAction(t, peerBV2Conn, "dm_voice_state_update", "joined", peerA.ID)
	assert.Equal(t, true, reclaimFrame.Data["reclaimed"])
	assert.Equal(t, callID.String(), reclaimFrame.Data["call_id"], "reclaimed dm_voice_state_update(joined) must include active call_id")
	assert.Equal(t, int32(0), disconnects.Load())

	for _, u := range []testhelpers.TestUser{peerA, peerB, peerC} {
		state, found, getErr := store.Get(context.Background(), uuid.MustParse(u.ID), presence.CategoryPrivateCall)
		require.NoError(t, getErr)
		require.True(t, found)
		var payload presence.PrivateCallPayload
		require.NoError(t, json.Unmarshal(state.Payload, &payload))
		assert.Equal(t, 3, payload.ParticipantCount)
	}
}

func TestGroupDMVoiceSoftPresenceBroadcastsLiveSoftDisconnected(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	peerA := ts.CreateTestUser(t, "sp_gdmlive_peera")
	peerB := ts.CreateTestUser(t, "sp_gdmlive_peerb")
	observer := ts.CreateTestUser(t, "sp_gdmlive_obs")
	convID := ts.CreateGroupDMConversation(t, peerA.ID, peerB.ID, observer.ID)
	callID := uuid.New()

	_, err := ts.DB.Exec(`
		INSERT INTO user_presence_settings (user_id, master_enabled, private_call_tier, private_call_show_details)
		VALUES ($1, TRUE, $4, TRUE), ($2, TRUE, $4, TRUE), ($3, TRUE, $4, TRUE)
	`, peerA.ID, peerB.ID, observer.ID, presence.TierOff)
	require.NoError(t, err)

	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(convID),
			CallID:         callID,
			CallerUserID:   uuid.MustParse(peerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	// Observer is a Group DM participant not in the voice call (so not in Peer A's
	// Private Call Rich Presence audience and never disconnected by privacy clear).
	obsV2Conn := connectSoftPresenceWSClient(t, ts, observer, true)
	obsLegacyConn := connectSoftPresenceWSClient(t, ts, observer, false)
	synchronizeVoiceWireClient(t, obsV2Conn)
	synchronizeVoiceWireClient(t, obsLegacyConn)

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	for idx, u := range []testhelpers.TestUser{peerA, peerB} {
		sub.HandleJoined(mustJSON(t, map[string]interface{}{
			"channelId": convID,
			"callId":    callID.String(),
			"userId":    u.ID,
			"username":  u.Username,
			"timestamp": base.Add(time.Duration(idx) * time.Second).Format(time.RFC3339Nano),
		}))
	}
	waitForVoiceStateAction(t, obsV2Conn, "dm_voice_state_update", "joined", peerB.ID)

	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerA.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(4 * time.Second).Format(time.RFC3339Nano),
	}))

	_, _, eventAt := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	softFrame := waitForVoiceStateAction(t, obsV2Conn, "dm_voice_state_update", "soft_disconnected", peerA.ID)
	assert.Equal(t, convID, softFrame.Data["conversation_id"])
	assert.Equal(t, callID.String(), softFrame.Data["call_id"])
	assert.Equal(t, "soft_disconnected", softFrame.Data["connection_state"])
	assert.Equal(t, float64(eventAt.UTC().UnixMicro()), softFrame.Data["event_ts_us"])
	assert.NotEmpty(t, softFrame.Data["disconnected_at"])
	assert.NotEmpty(t, softFrame.Data["disconnect_expires_at"])
	require.NoError(t, obsLegacyConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	for {
		var env voiceWireEnvelope
		if readErr := obsLegacyConn.ReadJSON(&env); readErr != nil {
			break
		}
		if env.Type == "dm_voice_state_update" {
			action, _ := env.Data["action"].(string)
			require.NotEqual(t, "soft_disconnected", action, "legacy Group DM observer must not receive soft_disconnected")
		}
	}
}

func TestAuthorizeJoinReapsExpiredSoftDisconnectAndRevokesHeldMoveGrant(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	owner := ts.CreateTestUser(t, "sp_expjoin_owner")
	target := ts.CreateTestUser(t, "sp_expjoin_target")

	serverID := ts.CreateTestServer(t, owner.ID, "Expired Soft Join Server")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	publicVC := ts.CreateVoiceChannel(t, serverID, "public-vc")
	restrictedVC := ts.CreateVoiceChannel(t, serverID, "restricted-vc")
	hideVoiceChannel(t, ts, serverID, restrictedVC)

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": publicVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	moveResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": restrictedVC},
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, moveResp.Code)
	require.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": restrictedVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Add(time.Second).Format(time.RFC3339Nano),
	})
	_, err := ts.DB.Exec(`
		UPDATE channel_permission_overrides
		SET granted_at = clock_timestamp() - INTERVAL '2 minutes'
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2
	`, restrictedVC, target.ID)
	require.NoError(t, err)

	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      restrictedVC,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(2 * time.Second).Format(time.RFC3339Nano),
	}))
	require.True(t, voiceParticipantExists(t, ts.DB, restrictedVC, target.ID))
	require.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

	// Expire the soft-disconnect deadline WITHOUT running the background reaper.
	_, err = ts.DB.Exec(`
		UPDATE voice_participants
		SET disconnected_at = clock_timestamp() - INTERVAL '61 seconds',
		    disconnect_expires_at = clock_timestamp() - INTERVAL '1 second'
		WHERE channel_id = $1 AND user_id = $2
	`, restrictedVC, target.ID)
	require.NoError(t, err)

	// AuthorizeJoin MUST eagerly reap the expired slot + revoke its held move_granted
	// override before RBAC evaluation, returning 403 Forbidden.
	joinResp := ts.DoRequest(http.MethodPost, "/api/v1/channels/"+restrictedVC+"/voice/join", nil,
		testhelpers.AuthHeaders(target.AccessToken))
	assert.Equal(t, http.StatusForbidden, joinResp.Code,
		"AuthorizeJoin must reject post-deadline reconnect even before the background reaper ticks")
	assert.False(t, voiceParticipantExists(t, ts.DB, restrictedVC, target.ID),
		"expired soft-disconnected row must be deleted during pre-join reap")
	assert.False(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID),
		"held move_granted override must be revoked during pre-join reap")

	var revCount int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1 AND reason = 'temp_access_revoked'`,
		restrictedVC,
	).Scan(&revCount))
	assert.GreaterOrEqual(t, revCount, 1, "temp_access_revoked key rotation must be recorded")
}

func TestDMVoiceHeartbeatReclaimsSoftDisconnectedParticipantWithReclaimedTrue(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	peerA := ts.CreateTestUser(t, "sp_hb_peera")
	peerB := ts.CreateTestUser(t, "sp_hb_peerb")
	_, err := ts.DB.Exec(`
		INSERT INTO friendships (requester_id, addressee_id, status)
		VALUES ($1, $2, 'accepted')
	`, peerA.ID, peerB.ID)
	require.NoError(t, err)
	convID := ts.CreateDMConversation(t, peerA.ID, peerB.ID)
	convUUID := uuid.MustParse(convID)
	callID := uuid.New()

	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: convUUID,
			CallID:         callID,
			CallerUserID:   uuid.MustParse(peerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerA.ID,
		"username":  peerA.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	}))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerB.ID,
		"username":  peerB.Username,
		"timestamp": base.Add(time.Second).Format(time.RFC3339Nano),
	}))

	uncleanA := base.Add(2 * time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerA.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanA.Format(time.RFC3339Nano),
	}))
	discAt, _, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	require.True(t, discAt.Valid, "Peer A must be soft-disconnected before heartbeat reclaim")

	peerBV2Conn := connectSoftPresenceWSClient(t, ts, peerB, true)
	synchronizeVoiceWireClient(t, peerBV2Conn)

	// Media-plane heartbeat reports Peer A active again (e.g., missed voice.joined):
	// DB clears disconnected_at AND WS receives dm_voice_state_update(joined, reclaimed: true).
	hbAt := uncleanA.Add(2 * time.Second)
	sub.HandleHeartbeat(mustJSON(t, map[string]interface{}{
		"channelId":    convID,
		"callId":       callID.String(),
		"callerUserId": peerA.ID,
		"userIds":      []string{peerA.ID, peerB.ID},
		"timestamp":    hbAt.Format(time.RFC3339Nano),
	}))

	discAfter, expAfter, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	assert.False(t, discAfter.Valid, "heartbeat reclaim must clear disconnected_at")
	assert.False(t, expAfter.Valid, "heartbeat reclaim must clear disconnect_expires_at")

	reclaimFrame := waitForVoiceStateAction(t, peerBV2Conn, "dm_voice_state_update", "joined", peerA.ID)
	assert.Equal(t, convID, reclaimFrame.Data["conversation_id"])
	assert.Equal(t, callID.String(), reclaimFrame.Data["call_id"])
	assert.Equal(t, true, reclaimFrame.Data["reclaimed"],
		"DM heartbeat reclaim of soft-disconnected peer must emit reclaimed=true")
}

func TestDMVoiceFreshJoinAfterSoftDisconnectExpiryBeforeReaper(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	peerA := ts.CreateTestUser(t, "sp_dmexp_peera")
	peerB := ts.CreateTestUser(t, "sp_dmexp_peerb")
	_, err := ts.DB.Exec(`
		INSERT INTO friendships (requester_id, addressee_id, status)
		VALUES ($1, $2, 'accepted')
	`, peerA.ID, peerB.ID)
	require.NoError(t, err)
	convID := ts.CreateDMConversation(t, peerA.ID, peerB.ID)
	convUUID := uuid.MustParse(convID)
	callID := uuid.New()

	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: convUUID,
			CallID:         callID,
			CallerUserID:   uuid.MustParse(peerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerA.ID,
		"username":  peerA.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	}))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerB.ID,
		"username":  peerB.Username,
		"timestamp": base.Add(time.Second).Format(time.RFC3339Nano),
	}))

	uncleanA := base.Add(2 * time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerA.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanA.Format(time.RFC3339Nano),
	}))

	// Expire Peer A's soft-disconnect grace window WITHOUT running the reaper.
	_, err = ts.DB.Exec(`
		UPDATE dm_voice_participants
		SET disconnected_at = clock_timestamp() - INTERVAL '61 seconds',
		    disconnect_expires_at = clock_timestamp() - INTERVAL '1 second'
		WHERE conversation_id = $1 AND user_id = $2
	`, convID, peerA.ID)
	require.NoError(t, err)

	peerBV2Conn := connectSoftPresenceWSClient(t, ts, peerB, true)
	synchronizeVoiceWireClient(t, peerBV2Conn)

	// Fresh DM voice.joined after expiry MUST clear the expired soft-disconnect
	// row and broadcast joined with reclaimed omitted/false (NOT a grace reclaim).
	freshJoinAt := uncleanA.Add(2 * time.Second)
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID,
		"callId":    callID.String(),
		"userId":    peerA.ID,
		"username":  peerA.Username,
		"timestamp": freshJoinAt.Format(time.RFC3339Nano),
	}))

	discAfter, expAfter, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	assert.False(t, discAfter.Valid, "fresh DM join after expiry must clear disconnected_at")
	assert.False(t, expAfter.Valid, "fresh DM join after expiry must clear disconnect_expires_at")

	joinedFrame := waitForVoiceStateAction(t, peerBV2Conn, "dm_voice_state_update", "joined", peerA.ID)
	assert.Equal(t, convID, joinedFrame.Data["conversation_id"])
	assert.Equal(t, callID.String(), joinedFrame.Data["call_id"])
	reclaimedVal, hasReclaimed := joinedFrame.Data["reclaimed"]
	assert.False(t, hasReclaimed && reclaimedVal == true,
		"fresh DM join after soft-disconnect expiry must NOT set reclaimed=true")
}

func TestServerVoiceHeartbeatReclaimsSoftDisconnectedParticipantWithReclaimedTrue(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	owner := ts.CreateTestUser(t, "sp_srvhb_owner")
	target := ts.CreateTestUser(t, "sp_srvhb_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Server Heartbeat Reclaim")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	vc := ts.CreateVoiceChannel(t, serverID, "hb-reclaim-vc")

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": vc,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	uncleanAt := base.Add(time.Second)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      vc,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      uncleanAt.Format(time.RFC3339Nano),
	}))
	discAt, _, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, vc, target.ID)
	require.True(t, discAt.Valid, "target must be soft-disconnected before heartbeat reclaim")

	ownerV2Conn := connectSoftPresenceWSClient(t, ts, owner, true)
	subscribeVoiceWireServer(t, ownerV2Conn, serverID)
	synchronizeVoiceWireClient(t, ownerV2Conn)

	// Media-plane heartbeat reports target active again -> DB clears soft-disconnect
	// and v2 WS receives voice_state_update(joined, reclaimed: true, connection_state: connected).
	hbAt := uncleanAt.Add(2 * time.Second)
	sub.HandleHeartbeat(mustJSON(t, map[string]interface{}{
		"channelId": vc,
		"userIds":   []string{target.ID},
		"timestamp": hbAt.Format(time.RFC3339Nano),
	}))

	discAfter, expAfter, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, vc, target.ID)
	assert.False(t, discAfter.Valid, "server heartbeat reclaim must clear disconnected_at")
	assert.False(t, expAfter.Valid, "server heartbeat reclaim must clear disconnect_expires_at")

	reclaimFrame := waitForVoiceStateAction(t, ownerV2Conn, "voice_state_update", "joined", target.ID)
	assert.Equal(t, vc, reclaimFrame.Data["channel_id"])
	assert.Equal(t, serverID, reclaimFrame.Data["server_id"])
	assert.Equal(t, true, reclaimFrame.Data["reclaimed"], "server heartbeat reclaim must emit reclaimed=true")
	assert.Equal(t, "connected", reclaimFrame.Data["connection_state"])
}

func connectSoftPresenceReplicaWSClient(
	t *testing.T,
	ts *testhelpers.TestServer,
	replicaURL string,
	user testhelpers.TestUser,
) *gorillaWS.Conn {
	t.Helper()
	issued := ts.DoRequest(http.MethodPost, "/api/v1/auth/ws-ticket", nil,
		testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, issued.Code)
	var body struct {
		Ticket string `json:"ticket"`
	}
	testhelpers.ParseJSON(t, issued, &body)
	require.NotEmpty(t, body.Ticket)

	wsURL := "ws" + strings.TrimPrefix(replicaURL, "http") +
		"/api/v1/ws?ticket=" + body.Ticket + "&activity_rich_presence=1&voice_roster_v2=1"
	conn, resp, err := gorillaWS.DefaultDialer.Dial(wsURL, nil)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	t.Cleanup(func() { _ = conn.Close() })
	require.NotNil(t, resp)
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	return conn
}

func TestTwoReplicaHubsConvergeSoftDisconnectBroadcasts(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	winner := newTestSubscriber(ts)
	replicaHub, replicaURL := newVoiceReplicaHub(t, ts)
	loser := newTestSubscriberWithHub(ts, replicaHub)

	var winnerDisconnects, loserDisconnects atomic.Int32
	winner.SetDisconnectAllRichPresenceClientsHookForTest(func() { winnerDisconnects.Add(1) })
	loser.SetDisconnectAllRichPresenceClientsHookForTest(func() { loserDisconnects.Add(1) })

	// 1. Server VC multi-replica unclean disconnect convergence.
	owner := ts.CreateTestUser(t, "sp_rep_srv_owner")
	target := ts.CreateTestUser(t, "sp_rep_srv_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Two Replica SoftPresence")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	vc := ts.CreateVoiceChannel(t, serverID, "rep-vc")

	winnerConn := connectSoftPresenceWSClient(t, ts, owner, true)
	loserConn := connectSoftPresenceReplicaWSClient(t, ts, replicaURL, owner)
	subscribeVoiceWireServer(t, winnerConn, serverID)
	subscribeVoiceWireServer(t, loserConn, serverID)
	synchronizeVoiceWireClient(t, winnerConn)
	synchronizeVoiceWireClient(t, loserConn)

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	joinedPayload := admittedServerJoin(t, ts, map[string]interface{}{
		"channelId": vc,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	winner.HandleJoined(joinedPayload)
	loser.HandleJoined(joinedPayload)
	waitForVoiceStateAction(t, winnerConn, "voice_state_update", "joined", target.ID)

	uncleanPayload := mustJSON(t, map[string]interface{}{
		"channelId":      vc,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(time.Second).Format(time.RFC3339Nano),
	})
	winner.HandleLeft(uncleanPayload)
	discAfterWinner, expAfterWinner, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, vc, target.ID)
	require.True(t, discAfterWinner.Valid)

	loser.HandleLeft(uncleanPayload)
	discAfterLoser, expAfterLoser, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, vc, target.ID)
	assert.True(t, discAfterWinner.Time.Equal(discAfterLoser.Time), "losing replica must not mutate disconnected_at")
	assert.True(t, expAfterWinner.Time.Equal(expAfterLoser.Time), "losing replica must not extend disconnect_expires_at")

	winnerSoft := waitForVoiceStateAction(t, winnerConn, "voice_state_update", "soft_disconnected", target.ID)
	loserSoft := waitForVoiceStateAction(t, loserConn, "voice_state_update", "soft_disconnected", target.ID)
	assert.Equal(t, winnerSoft.Data["disconnected_at"], loserSoft.Data["disconnected_at"])
	assert.Equal(t, winnerSoft.Data["disconnect_expires_at"], loserSoft.Data["disconnect_expires_at"])
	assert.Equal(t, winnerSoft.Data["event_ts_us"], loserSoft.Data["event_ts_us"])
	assert.Equal(t, int32(0), winnerDisconnects.Load())
	assert.Equal(t, int32(0), loserDisconnects.Load())

	// 2. DM call multi-replica unclean disconnect convergence.
	peerA := ts.CreateTestUser(t, "sp_rep_dm_peera")
	peerB := ts.CreateTestUser(t, "sp_rep_dm_peerb")
	dmObserver := ts.CreateTestUser(t, "sp_rep_dm_obs")
	convID := ts.CreateGroupDMConversation(t, peerA.ID, peerB.ID, dmObserver.ID)
	_, err := ts.DB.Exec(`
		INSERT INTO user_presence_settings (user_id, master_enabled, private_call_tier, private_call_show_details)
		VALUES ($1, TRUE, $4, TRUE), ($2, TRUE, $4, TRUE), ($3, TRUE, $4, TRUE)
	`, peerA.ID, peerB.ID, dmObserver.ID, presence.TierOff)
	require.NoError(t, err)
	callID := uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(convID),
			CallID:         callID,
			CallerUserID:   uuid.MustParse(peerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	dmWinnerConn := connectSoftPresenceWSClient(t, ts, dmObserver, true)
	dmLoserConn := connectSoftPresenceReplicaWSClient(t, ts, replicaURL, dmObserver)
	synchronizeVoiceWireClient(t, dmWinnerConn)
	synchronizeVoiceWireClient(t, dmLoserConn)

	for idx, u := range []testhelpers.TestUser{peerA, peerB} {
		payload := mustJSON(t, map[string]interface{}{
			"channelId": convID,
			"callId":    callID.String(),
			"userId":    u.ID,
			"username":  u.Username,
			"timestamp": base.Add(time.Duration(idx+2) * time.Second).Format(time.RFC3339Nano),
		})
		winner.HandleJoined(payload)
	}
	waitForVoiceStateAction(t, dmWinnerConn, "dm_voice_state_update", "joined", peerB.ID)
	winnerDisconnects.Store(0)
	loserDisconnects.Store(0)

	dmUnclean := mustJSON(t, map[string]interface{}{
		"channelId":      convID,
		"callId":         callID.String(),
		"userId":         peerA.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(5 * time.Second).Format(time.RFC3339Nano),
	})
	winner.HandleLeft(dmUnclean)
	dmDiscWinner, dmExpWinner, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	require.True(t, dmDiscWinner.Valid)

	loser.HandleLeft(dmUnclean)
	dmDiscLoser, dmExpLoser, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, convID, peerA.ID)
	assert.True(t, dmDiscWinner.Time.Equal(dmDiscLoser.Time), "losing DM replica must not mutate disconnected_at")
	assert.True(t, dmExpWinner.Time.Equal(dmExpLoser.Time), "losing DM replica must not extend disconnect_expires_at")

	dmWinnerSoft := waitForVoiceStateAction(t, dmWinnerConn, "dm_voice_state_update", "soft_disconnected", peerA.ID)
	dmLoserSoft := waitForVoiceStateAction(t, dmLoserConn, "dm_voice_state_update", "soft_disconnected", peerA.ID)
	assert.Equal(t, callID.String(), dmLoserSoft.Data["call_id"])
	assert.Equal(t, dmWinnerSoft.Data["disconnected_at"], dmLoserSoft.Data["disconnected_at"])
	assert.Equal(t, dmWinnerSoft.Data["disconnect_expires_at"], dmLoserSoft.Data["disconnect_expires_at"])
	assert.Equal(t, dmWinnerSoft.Data["event_ts_us"], dmLoserSoft.Data["event_ts_us"])
	assert.Equal(t, int32(0), winnerDisconnects.Load())
	assert.Equal(t, int32(0), loserDisconnects.Load())

	// Also verify 2-replica server heartbeat reclaim replay preserves reclaimed=true
	// and lifecycleEventAt so the losing replica emits joined(reclaimed=true) to its local Hub.
	// Reconnect fresh server WS observers because ClearServerVoice in step 1 closes
	// Rich Presence viewers via DeliverRichPresenceClearsThenDisconnect.
	srvWinnerConn := connectSoftPresenceWSClient(t, ts, owner, true)
	srvLoserConn := connectSoftPresenceReplicaWSClient(t, ts, replicaURL, owner)
	require.NoError(t, srvWinnerConn.WriteJSON(map[string]interface{}{
		"type": "subscribe_server", "data": map[string]interface{}{"server_id": serverID},
	}))
	require.NoError(t, srvLoserConn.WriteJSON(map[string]interface{}{
		"type": "subscribe_server", "data": map[string]interface{}{"server_id": serverID},
	}))
	synchronizeVoiceWireClient(t, srvWinnerConn)
	synchronizeVoiceWireClient(t, srvLoserConn)

	srvHeartbeatPayload := mustJSON(t, map[string]interface{}{
		"channelId": vc,
		"userIds":   []string{target.ID},
		"timestamp": base.Add(4 * time.Second).Format(time.RFC3339Nano),
	})
	winner.HandleHeartbeat(srvHeartbeatPayload)
	loser.HandleHeartbeat(srvHeartbeatPayload)

	srvWinnerReclaim := waitForVoiceStateActionInChannel(t, srvWinnerConn, "voice_state_update", "joined", target.ID, vc)
	srvLoserReclaim := waitForVoiceStateActionInChannel(t, srvLoserConn, "voice_state_update", "joined", target.ID, vc)
	assert.Equal(t, true, srvWinnerReclaim.Data["reclaimed"])
	assert.Equal(t, true, srvLoserReclaim.Data["reclaimed"],
		"losing replica must preserve reclaimed=true via serverVoiceMutationReplay on heartbeat reclaim")
	assert.Equal(t, srvWinnerReclaim.Data["event_ts_us"], srvLoserReclaim.Data["event_ts_us"],
		"losing replica must preserve committed lifecycleEventAt via serverVoiceMutationReplay")
}

// TestCrossScopeSoftDisconnectCleanupFencesNewerDisconnects verifies that a
// delayed post-commit cross-scope cleanup from an older join A cannot delete a
// newer soft-disconnect in server channel B (nor its held move_granted SBAC
// override) or in DM conversation B, while still finalizing older soft-disconnects
// whose lifecycle_event_at <= triggerEventAt.
func TestCrossScopeSoftDisconnectCleanupFencesNewerDisconnects(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "sp_fence_owner")
	target := ts.CreateTestUser(t, "sp_fence_target")
	peer := ts.CreateTestUser(t, "sp_fence_peer")
	serverID := ts.CreateTestServer(t, owner.ID, "Cross Scope Fence Server")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	vcOlder := ts.CreateVoiceChannel(t, serverID, "older-vc")
	vcJoinA := ts.CreateVoiceChannel(t, serverID, "join-a-vc")
	vcNewerB := ts.CreateVoiceChannel(t, serverID, "newer-b-vc")

	_, err := ts.DB.Exec(`
		INSERT INTO friendships (requester_id, addressee_id, status)
		VALUES ($1, $2, 'accepted')
	`, target.ID, peer.ID)
	require.NoError(t, err)
	dmNewer := ts.CreateDMConversation(t, target.ID, peer.ID)
	dmCallID := uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(
		ctx, ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(dmNewer),
			CallID:         dmCallID,
			CallerUserID:   uuid.MustParse(target.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))

	base := time.Now().UTC().Truncate(time.Microsecond).Add(-20 * time.Second)

	// 1. Target joins older VC and soft-disconnects BEFORE join A.
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": vcOlder,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      vcOlder,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(2 * time.Second).Format(time.RFC3339Nano),
	}))
	olderDiscAt, _, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, vcOlder, target.ID)
	require.True(t, olderDiscAt.Valid)

	// Trigger timestamp representing join A committing at base+5s.
	joinATriggerAt := base.Add(5 * time.Second)

	// 2. Target subsequently joins newer server VC B (with a held move_granted
	// override) and newer DM call, then soft-disconnects from both AFTER joinATriggerAt.
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": vcNewerB,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Add(7 * time.Second).Format(time.RFC3339Nano),
	})
	_, err = ts.DB.Exec(`
		INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, 'user', $2, $3, 0, true, 'move_granted', clock_timestamp())
	`, vcNewerB, target.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak))
	require.NoError(t, err)
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      vcNewerB,
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(9 * time.Second).Format(time.RFC3339Nano),
	}))

	// Re-insert older soft-disconnect row so both an older row and a newer row
	// coexist when the delayed join A cleanup fires.
	_, err = ts.DB.Exec(`
		INSERT INTO voice_participants (channel_id, user_id, joined_at, disconnected_at, disconnect_expires_at, lifecycle_event_at)
		VALUES ($1, $2, $3, $4, $5, $4)
		ON CONFLICT (channel_id, user_id) DO UPDATE
		SET disconnected_at = EXCLUDED.disconnected_at,
		    disconnect_expires_at = EXCLUDED.disconnect_expires_at,
		    lifecycle_event_at = EXCLUDED.lifecycle_event_at
	`, vcOlder, target.ID, base, base.Add(2*time.Second), time.Now().UTC().Add(50*time.Second))
	require.NoError(t, err)

	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": dmNewer,
		"callId":    dmCallID.String(),
		"userId":    peer.ID,
		"username":  peer.Username,
		"timestamp": base.Add(10 * time.Second).Format(time.RFC3339Nano),
	}))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": dmNewer,
		"callId":    dmCallID.String(),
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Add(11 * time.Second).Format(time.RFC3339Nano),
	}))
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      dmNewer,
		"callId":         dmCallID.String(),
		"userId":         target.ID,
		"disconnectKind": "unclean",
		"timestamp":      base.Add(12 * time.Second).Format(time.RFC3339Nano),
	}))

	// Ensure newer server VC B soft-disconnect is still present before delayed cleanup
	// (the DM join at +10s cleaned vcNewerB at +9s; re-mark vcNewerB at +13s so both
	// newer server VC B and newer DM B are strictly newer than joinATriggerAt).
	_, err = ts.DB.Exec(`
		INSERT INTO voice_participants (channel_id, user_id, joined_at, disconnected_at, disconnect_expires_at, lifecycle_event_at)
		VALUES ($1, $2, $3, $4, $5, $4)
		ON CONFLICT (channel_id, user_id) DO UPDATE
		SET disconnected_at = EXCLUDED.disconnected_at,
		    disconnect_expires_at = EXCLUDED.disconnect_expires_at,
		    lifecycle_event_at = EXCLUDED.lifecycle_event_at
	`, vcNewerB, target.ID, base.Add(7*time.Second), base.Add(13*time.Second), time.Now().UTC().Add(55*time.Second))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, 'user', $2, $3, 0, true, 'move_granted', clock_timestamp())
		ON CONFLICT (channel_id, target_type, target_id) DO UPDATE SET is_temporary = true, temporary_reason = 'move_granted'
	`, vcNewerB, target.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak))
	require.NoError(t, err)

	// 3. Delayed post-commit cleanup from join A (triggerEventAt = base+5s) runs.
	targetUUID := uuid.MustParse(target.ID)
	sub.FinalizeOtherScopeSoftDisconnectsForTest(ctx, targetUUID, uuid.MustParse(vcJoinA), uuid.Nil, joinATriggerAt)

	// Older soft-disconnect (lifecycle_event_at = base+2s <= joinATriggerAt) MUST be finalized.
	var olderCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, vcOlder, target.ID).Scan(&olderCount))
	assert.Equal(t, 0, olderCount, "older soft-disconnect <= triggerEventAt must be finalized")

	// Newer server VC B soft-disconnect AND its move_granted override MUST survive.
	newerDiscAt, _, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, vcNewerB, target.ID)
	assert.True(t, newerDiscAt.Valid, "newer server soft-disconnect > triggerEventAt must survive delayed older join cleanup")
	var moveGrantedCount int
	require.NoError(t, ts.DB.QueryRow(`
		SELECT COUNT(*) FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2 AND is_temporary = TRUE AND temporary_reason = 'move_granted'
	`, vcNewerB, target.ID).Scan(&moveGrantedCount))
	assert.Equal(t, 1, moveGrantedCount, "move_granted override for newer soft-disconnect must survive delayed older join cleanup")

	// Newer DM soft-disconnect MUST survive.
	newerDMDiscAt, _, _ := queryDMVoiceSoftDisconnectTimes(t, ts.DB, dmNewer, target.ID)
	assert.True(t, newerDMDiscAt.Valid, "newer DM soft-disconnect > triggerEventAt must survive delayed older join cleanup")

	// 4. Direct locked finalizers MUST also reject rows newer than maxLifecycleEventAt
	// even if discovered before the row's lifecycle advanced.
	removedServer, err := sub.FinalizeServerVoiceSoftDisconnectBeforeForTest(
		ctx, uuid.MustParse(serverID), uuid.MustParse(vcNewerB), targetUUID, joinATriggerAt,
	)
	require.NoError(t, err)
	assert.False(t, removedServer, "locked server finalizer must reject row with lifecycle_event_at > maxLifecycleEventAt")

	removedDM, err := sub.FinalizePrivateVoiceSoftDisconnectBeforeForTest(
		ctx, uuid.MustParse(dmNewer), targetUUID, joinATriggerAt,
	)
	require.NoError(t, err)
	assert.False(t, removedDM, "locked DM finalizer must reject row with lifecycle_event_at > maxLifecycleEventAt")
}

func TestLoadServerVoiceMutationReplayDeletesInvalidReclaimPayloads(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)
	ctx := context.Background()

	senderID := uuid.New()
	targetID := uuid.New()
	baseEventAt := time.Date(2026, 7, 16, 2, 30, 0, 0, time.UTC)

	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "reclaim with added",
			payload: `{"target_room_id":"` + targetID.String() + `","added":true,"reclaimed":true,"removed_room_ids":[]}`,
		},
		{
			name:    "negative event time",
			payload: `{"target_room_id":"` + targetID.String() + `","added":false,"reclaimed":true,"removed_room_ids":[],"lifecycle_event_at_us":-1}`,
		},
		{
			name:    "non-boolean reclaimed",
			payload: `{"target_room_id":"` + targetID.String() + `","added":false,"removed_room_ids":[],"reclaimed":"yes"}`,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eventAt := baseEventAt.Add(time.Duration(idx+1) * time.Second)
			replayKey := "voice:result:server:" + senderID.String() + ":" + strconv.FormatInt(eventAt.UnixMicro(), 10)
			require.NoError(t, ts.Redis.Set(ctx, replayKey, tc.payload, presence.ActivityStateTTL).Err())

			err := sub.LoadServerVoiceMutationReplayForTest(ctx, senderID, targetID, eventAt)
			require.Error(t, err)
			assert.Zero(t, ts.Redis.Exists(ctx, replayKey).Val(),
				"rejected replay payload must be deleted from Redis")
		})
	}
}
