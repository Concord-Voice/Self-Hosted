package voice_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pathSoftPresenceDismiss = "/api/v1/voice/soft-presence/dismiss"

func countServerVoiceParticipantRow(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM voice_participants WHERE channel_id = $1 AND user_id = $2`,
		channelID, userID,
	).Scan(&count))
	return count
}

func countDMVoiceParticipantRow(t *testing.T, ts *testhelpers.TestServer, conversationID, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM dm_voice_participants WHERE conversation_id = $1 AND user_id = $2`,
		conversationID, userID,
	).Scan(&count))
	return count
}

func countChannelKeyRevocations(t *testing.T, ts *testhelpers.TestServer, channelID string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`,
		channelID,
	).Scan(&count))
	return count
}

func countActivePresencePlans(t *testing.T, ts *testhelpers.TestServer, userID, category string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM presence_active_pending_plans WHERE user_id = $1 AND category = $2`,
		userID, category,
	).Scan(&count))
	return count
}

func seedSoftDisconnectedRestrictedMember(
	t *testing.T,
	ts *testhelpers.TestServer,
	owner, target testhelpers.TestUser,
	serverID, publicVC, restrictedVC string,
) {
	t.Helper()
	sub := newTestSubscriber(ts)
	base := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": publicVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": base.Format(time.RFC3339Nano),
	})
	require.True(t, voiceParticipantExists(t, ts.DB, publicVC, target.ID), "target must be active in publicVC before move")
	moveResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": restrictedVC},
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, moveResp.Code)
	require.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

	joinedAt := base.Add(time.Second)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": restrictedVC,
		"userId":    target.ID,
		"username":  target.Username,
		"timestamp": joinedAt.Format(time.RFC3339Nano),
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
		"timestamp":      joinedAt.Add(time.Second).Format(time.RFC3339Nano),
	}))
	discAt, expAt, _ := queryServerVoiceSoftDisconnectTimes(t, ts.DB, restrictedVC, target.ID)
	require.True(t, discAt.Valid)
	require.True(t, expAt.Valid)
}

func TestDismissSoftPresenceServerVCRevokesTempSBACAndIsIdempotent(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "dismiss_owner")
	target := ts.CreateTestUser(t, "dismiss_target")
	other := ts.CreateTestUser(t, "dismiss_other")

	serverID := ts.CreateTestServer(t, owner.ID, "Dismiss Server")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	ts.AddMemberToServer(t, serverID, other.ID, roleMember)

	publicVC := ts.CreateVoiceChannel(t, serverID, "dismiss-public-vc")
	restrictedVC := ts.CreateVoiceChannel(t, serverID, "dismiss-restricted-vc")
	hideVoiceChannel(t, ts, serverID, restrictedVC)

	seedSoftDisconnectedRestrictedMember(t, ts, owner, target, serverID, publicVC, restrictedVC)

	// Unauthenticated request fails closed with 401.
	unauthResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss, map[string]interface{}{}, nil)
	require.Equal(t, http.StatusUnauthorized, unauthResp.Code)

	// Invalid inputs fail closed with 400.
	badPayloads := []map[string]interface{}{
		{"scope": "unknown_scope"},
		{"channel_id": "not-a-uuid"},
		{"channel_id": uuid.Nil.String()},
		{"conversation_id": "not-a-uuid"},
		{"channel_id": restrictedVC, "conversation_id": uuid.NewString()},
		{"scope": "dm_call", "channel_id": restrictedVC},
		{"scope": "server_channel", "conversation_id": uuid.NewString()},
	}
	for _, payload := range badPayloads {
		badResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss, payload,
			testhelpers.AuthHeaders(target.AccessToken))
		require.Equal(t, http.StatusBadRequest, badResp.Code, "payload %+v must return 400", payload)
	}

	// Adversarial: another user cannot dismiss target's soft-presence slot.
	otherResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss,
		map[string]interface{}{"scope": "server_channel", "channel_id": restrictedVC},
		testhelpers.AuthHeaders(other.AccessToken))
	require.Equal(t, http.StatusOK, otherResp.Code)
	var otherBody struct {
		Dismissed bool `json:"dismissed"`
	}
	testhelpers.ParseJSON(t, otherResp, &otherBody)
	assert.False(t, otherBody.Dismissed)
	assert.Equal(t, 1, countServerVoiceParticipantRow(t, ts, restrictedVC, target.ID))
	assert.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

	// Active (disconnected_at IS NULL) user calling /dismiss must never be removed.
	sub := newTestSubscriber(ts)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": publicVC,
		"userId":    other.ID,
		"username":  other.Username,
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	})
	activeResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss, map[string]interface{}{},
		testhelpers.AuthHeaders(other.AccessToken))
	require.Equal(t, http.StatusOK, activeResp.Code)
	var activeBody struct {
		Dismissed bool `json:"dismissed"`
	}
	testhelpers.ParseJSON(t, activeResp, &activeBody)
	assert.False(t, activeBody.Dismissed)
	assert.Equal(t, 1, countServerVoiceParticipantRow(t, ts, publicVC, other.ID), "active row must remain untouched")

	// Connect owner WS to observe the broadcast "left" event.
	ownerConn := connectSoftPresenceWSClient(t, ts, owner, true)
	subscribeVoiceWireServer(t, ownerConn, serverID)
	synchronizeVoiceWireClient(t, ownerConn)

	revocationsBefore := countChannelKeyRevocations(t, ts, restrictedVC)

	// Target dismisses their own soft-disconnected server VC slot (empty body).
	dismissResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss, nil,
		testhelpers.AuthHeaders(target.AccessToken))
	require.Equal(t, http.StatusOK, dismissResp.Code)
	var dismissBody struct {
		Dismissed bool   `json:"dismissed"`
		Scope     string `json:"scope"`
		ChannelID string `json:"channel_id"`
	}
	testhelpers.ParseJSON(t, dismissResp, &dismissBody)
	assert.True(t, dismissBody.Dismissed)
	assert.Equal(t, "server_channel", dismissBody.Scope)
	assert.Equal(t, restrictedVC, dismissBody.ChannelID)

	assert.Equal(t, 0, countServerVoiceParticipantRow(t, ts, restrictedVC, target.ID))
	assert.False(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))
	assert.Greater(t, countChannelKeyRevocations(t, ts, restrictedVC), revocationsBefore)

	leftFrame := waitForVoiceStateAction(t, ownerConn, "voice_state_update", "left", target.ID)
	assert.Equal(t, restrictedVC, leftFrame.Data["channel_id"])

	// Repeat call is idempotent and returns dismissed: false.
	repeatResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss, map[string]interface{}{},
		testhelpers.AuthHeaders(target.AccessToken))
	require.Equal(t, http.StatusOK, repeatResp.Code)
	var repeatBody struct {
		Dismissed bool `json:"dismissed"`
	}
	testhelpers.ParseJSON(t, repeatResp, &repeatBody)
	assert.False(t, repeatBody.Dismissed)

	// DM soft-disconnect dismiss path.
	dmPeerA := ts.CreateTestUser(t, "dismiss_dm_a")
	dmPeerB := ts.CreateTestUser(t, "dismiss_dm_b")
	convID := ts.CreateDMConversation(t, dmPeerA.ID, dmPeerB.ID)
	callID := uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(convID),
			CallID:         callID,
			CallerUserID:   uuid.MustParse(dmPeerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))
	dmBase := time.Now().UTC().Truncate(time.Microsecond).Add(-5 * time.Second)
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID, "callId": callID.String(),
		"userId": dmPeerA.ID, "username": dmPeerA.Username,
		"timestamp": dmBase.Format(time.RFC3339Nano),
	}))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID, "callId": callID.String(),
		"userId": dmPeerB.ID, "username": dmPeerB.Username,
		"timestamp": dmBase.Add(time.Millisecond).Format(time.RFC3339Nano),
	}))
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId": convID, "callId": callID.String(),
		"userId": dmPeerA.ID, "disconnectKind": "unclean",
		"timestamp": dmBase.Add(2 * time.Millisecond).Format(time.RFC3339Nano),
	}))

	dmPeerBConn := connectSoftPresenceWSClient(t, ts, dmPeerB, true)
	synchronizeVoiceWireClient(t, dmPeerBConn)

	dmDismissResp := ts.DoRequest(http.MethodPost, pathSoftPresenceDismiss,
		map[string]interface{}{"scope": "dm_call", "conversation_id": convID},
		testhelpers.AuthHeaders(dmPeerA.AccessToken))
	require.Equal(t, http.StatusOK, dmDismissResp.Code)
	var dmDismissBody struct {
		Dismissed      bool   `json:"dismissed"`
		Scope          string `json:"scope"`
		ConversationID string `json:"conversation_id"`
	}
	testhelpers.ParseJSON(t, dmDismissResp, &dmDismissBody)
	assert.True(t, dmDismissBody.Dismissed)
	assert.Equal(t, "dm_call", dmDismissBody.Scope)
	assert.Equal(t, convID, dmDismissBody.ConversationID)
	assert.Equal(t, 0, countDMVoiceParticipantRow(t, ts, convID, dmPeerA.ID))
	assert.Equal(t, 1, countDMVoiceParticipantRow(t, ts, convID, dmPeerB.ID))

	dmLeftFrame := waitForVoiceStateAction(t, dmPeerBConn, "dm_voice_state_update", "left", dmPeerA.ID)
	assert.Equal(t, convID, dmLeftFrame.Data["conversation_id"])
}

func TestSoftPresenceReaperExpiresServerAndDMParticipants(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	owner := ts.CreateTestUser(t, "reaper_owner")
	expiredTarget := ts.CreateTestUser(t, "reaper_srv_exp")
	unexpiredTarget := ts.CreateTestUser(t, "reaper_srv_live")
	dmPeerA := ts.CreateTestUser(t, "reaper_dm_exp")
	dmPeerB := ts.CreateTestUser(t, "reaper_dm_act")

	serverID := ts.CreateTestServer(t, owner.ID, "Reaper Server")
	ts.AddMemberToServer(t, serverID, expiredTarget.ID, roleMember)
	ts.AddMemberToServer(t, serverID, unexpiredTarget.ID, roleMember)

	publicVC := ts.CreateVoiceChannel(t, serverID, "reaper-public")
	restrictedVC := ts.CreateVoiceChannel(t, serverID, "reaper-restricted")
	hideVoiceChannel(t, ts, serverID, restrictedVC)

	seedSoftDisconnectedRestrictedMember(t, ts, owner, expiredTarget, serverID, publicVC, restrictedVC)

	// Second user is soft-disconnected in publicVC but NOT yet expired.
	now := time.Now().UTC().Truncate(time.Microsecond)
	handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
		"channelId": publicVC,
		"userId":    unexpiredTarget.ID,
		"username":  unexpiredTarget.Username,
		"timestamp": now.Add(-4 * time.Second).Format(time.RFC3339Nano),
	})
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      publicVC,
		"userId":         unexpiredTarget.ID,
		"disconnectKind": "unclean",
		"timestamp":      now.Add(-3 * time.Second).Format(time.RFC3339Nano),
	}))

	// Backdate expiredTarget's disconnect_expires_at into the past.
	_, err := ts.DB.Exec(`
		UPDATE voice_participants
		SET disconnected_at = clock_timestamp() - INTERVAL '65 seconds',
		    disconnect_expires_at = clock_timestamp() - INTERVAL '1 second'
		WHERE channel_id = $1 AND user_id = $2
	`, restrictedVC, expiredTarget.ID)
	require.NoError(t, err)

	// Set up DM call with Peer A soft-disconnected (expired) and Peer B active.
	convID := ts.CreateDMConversation(t, dmPeerA.ID, dmPeerB.ID)
	callID := uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(convID),
			CallID:         callID,
			CallerUserID:   uuid.MustParse(dmPeerA.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID, "callId": callID.String(),
		"userId": dmPeerA.ID, "username": dmPeerA.Username,
		"timestamp": now.Add(-5 * time.Second).Format(time.RFC3339Nano),
	}))
	sub.HandleJoined(mustJSON(t, map[string]interface{}{
		"channelId": convID, "callId": callID.String(),
		"userId": dmPeerB.ID, "username": dmPeerB.Username,
		"timestamp": now.Add(-4 * time.Second).Format(time.RFC3339Nano),
	}))
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId": convID, "callId": callID.String(),
		"userId": dmPeerA.ID, "disconnectKind": "unclean",
		"timestamp": now.Add(-3 * time.Second).Format(time.RFC3339Nano),
	}))
	_, err = ts.DB.Exec(`
		UPDATE dm_voice_participants
		SET disconnected_at = clock_timestamp() - INTERVAL '65 seconds',
		    disconnect_expires_at = clock_timestamp() - INTERVAL '1 second'
		WHERE conversation_id = $1 AND user_id = $2
	`, convID, dmPeerA.ID)
	require.NoError(t, err)

	ownerConn := connectSoftPresenceWSClient(t, ts, owner, true)
	subscribeVoiceWireServer(t, ownerConn, serverID)
	synchronizeVoiceWireClient(t, ownerConn)

	dmPeerBConn := connectSoftPresenceWSClient(t, ts, dmPeerB, true)
	synchronizeVoiceWireClient(t, dmPeerBConn)

	// Drain any pre-existing clear plans from the earlier soft-disconnect step so
	// we prove the reaper itself records fresh terminal active-presence plans.
	_, err = ts.DB.Exec(`DELETE FROM presence_active_pending_plans WHERE user_id IN ($1, $2)`,
		expiredTarget.ID, dmPeerA.ID)
	require.NoError(t, err)

	revocationsBefore := countChannelKeyRevocations(t, ts, restrictedVC)
	serverPlansBefore := countActivePresencePlans(t, ts, expiredTarget.ID, "server_voice")
	dmPlansBefore := countActivePresencePlans(t, ts, dmPeerA.ID, "private_call")

	serverRemoved, err := sub.ReconcileExpiredSoftDisconnectedServerVoice(context.Background(), 100)
	require.NoError(t, err)
	assert.Equal(t, 1, serverRemoved)

	dmRemoved, err := sub.ReconcileExpiredSoftDisconnectedDMVoice(context.Background(), 100)
	require.NoError(t, err)
	assert.Equal(t, 1, dmRemoved)

	// Expired rows removed, unexpired and active rows preserved.
	assert.Equal(t, 0, countServerVoiceParticipantRow(t, ts, restrictedVC, expiredTarget.ID))
	assert.Equal(t, 1, countServerVoiceParticipantRow(t, ts, publicVC, unexpiredTarget.ID))
	assert.Equal(t, 0, countDMVoiceParticipantRow(t, ts, convID, dmPeerA.ID))
	assert.Equal(t, 1, countDMVoiceParticipantRow(t, ts, convID, dmPeerB.ID))

	// Temp-SBAC revoked + CSK rotated + activepresence plans recorded.
	assert.False(t, moveTempOverrideExists(t, ts, restrictedVC, expiredTarget.ID))
	assert.Greater(t, countChannelKeyRevocations(t, ts, restrictedVC), revocationsBefore)
	assert.Greater(t, countActivePresencePlans(t, ts, expiredTarget.ID, "server_voice"), serverPlansBefore)
	assert.Greater(t, countActivePresencePlans(t, ts, dmPeerA.ID, "private_call"), dmPlansBefore)

	// Both WS "left" events delivered.
	srvLeft := waitForVoiceStateAction(t, ownerConn, "voice_state_update", "left", expiredTarget.ID)
	assert.Equal(t, restrictedVC, srvLeft.Data["channel_id"])

	dmLeft := waitForVoiceStateAction(t, dmPeerBConn, "dm_voice_state_update", "left", dmPeerA.ID)
	assert.Equal(t, convID, dmLeft.Data["conversation_id"])
}

func TestServerDisconnectAndRevokeTempAccessOnSoftDisconnectedUser(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "mod_soft_owner")
	plainMember := ts.CreateTestUser(t, "mod_soft_plain")
	blindMover := ts.CreateTestUser(t, "mod_soft_blind")
	target := ts.CreateTestUser(t, "mod_soft_target")

	serverID := ts.CreateTestServer(t, owner.ID, "Mod Soft Server")
	ts.AddMemberToServer(t, serverID, plainMember.ID, roleMember)
	ts.AddMemberToServer(t, serverID, blindMover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	// Give blindMover MOVE_MEMBERS at server level (higher rank than target), but
	// restrictedVC denies @everyone ViewVoice so blindMover cannot see restrictedVC.
	moverRole := ts.CreateTestRole(t, serverID, "BlindMover", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, blindMover.ID, moverRole)

	publicVC := ts.CreateVoiceChannel(t, serverID, "mod-soft-public")
	restrictedVC := ts.CreateVoiceChannel(t, serverID, "mod-soft-restricted")
	hideVoiceChannel(t, ts, serverID, restrictedVC)

	t.Run("ServerDisconnect ejects soft-disconnected user directly in Postgres and enforces RBAC", func(t *testing.T) {
		seedSoftDisconnectedRestrictedMember(t, ts, owner, target, serverID, publicVC, restrictedVC)

		// Adversarial 1: plain member without PermMoveMembers gets 403 and row is untouched.
		noPermResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathDisconnect),
			nil, testhelpers.AuthHeaders(plainMember.AccessToken))
		require.Equal(t, http.StatusForbidden, noPermResp.Code)
		assert.Equal(t, 1, countServerVoiceParticipantRow(t, ts, restrictedVC, target.ID))
		assert.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

		// Adversarial 2: mover who cannot VIEW restrictedVC gets 409 (no hidden-channel leak) and row is untouched.
		blindResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathDisconnect),
			nil, testhelpers.AuthHeaders(blindMover.AccessToken))
		require.Equal(t, http.StatusConflict, blindResp.Code)
		assert.Equal(t, 1, countServerVoiceParticipantRow(t, ts, restrictedVC, target.ID))
		assert.True(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))

		ownerConn := connectSoftPresenceWSClient(t, ts, owner, true)
		subscribeVoiceWireServer(t, ownerConn, serverID)
		synchronizeVoiceWireClient(t, ownerConn)
		revocationsBefore := countChannelKeyRevocations(t, ts, restrictedVC)

		// Authorized owner disconnects soft-disconnected target with no live SFU socket.
		dcResp := ts.DoRequest(http.MethodPost, voiceEnforcePath(serverID, target.ID, pathDisconnect),
			nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusAccepted, dcResp.Code)

		assert.Equal(t, 0, countServerVoiceParticipantRow(t, ts, restrictedVC, target.ID))
		assert.False(t, moveTempOverrideExists(t, ts, restrictedVC, target.ID))
		assert.Greater(t, countChannelKeyRevocations(t, ts, restrictedVC), revocationsBefore)

		leftFrame := waitForVoiceStateAction(t, ownerConn, "voice_state_update", "left", target.ID)
		assert.Equal(t, restrictedVC, leftFrame.Data["channel_id"])
	})

	t.Run("RevokeTempAccess ejects soft-disconnected user atomically and rotates CSK", func(t *testing.T) {
		// Use a fresh target user so subtest 1's Redis voice lifecycle fence
		// timestamp cannot reject subtest 2's backdated join event.
		revokeTarget := ts.CreateTestUser(t, "mod_soft_target_revoke")
		ts.AddMemberToServer(t, serverID, revokeTarget.ID, roleMember)

		seedSoftDisconnectedRestrictedMember(t, ts, owner, revokeTarget, serverID, publicVC, restrictedVC)

		ownerConn := connectSoftPresenceWSClient(t, ts, owner, true)
		subscribeVoiceWireServer(t, ownerConn, serverID)
		synchronizeVoiceWireClient(t, ownerConn)
		revocationsBefore := countChannelKeyRevocations(t, ts, restrictedVC)

		revokeResp := ts.DoRequest(http.MethodDelete, voiceEnforcePath(serverID, revokeTarget.ID, pathTempAccess),
			map[string]interface{}{"channel_id": restrictedVC},
			testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, revokeResp.Code)
		var revokeBody struct {
			Revoked bool `json:"revoked"`
		}
		testhelpers.ParseJSON(t, revokeResp, &revokeBody)
		assert.True(t, revokeBody.Revoked)

		assert.Equal(t, 0, countServerVoiceParticipantRow(t, ts, restrictedVC, revokeTarget.ID))
		assert.False(t, moveTempOverrideExists(t, ts, restrictedVC, revokeTarget.ID))
		assert.Greater(t, countChannelKeyRevocations(t, ts, restrictedVC), revocationsBefore)

		leftFrame := waitForVoiceStateAction(t, ownerConn, "voice_state_update", "left", revokeTarget.ID)
		assert.Equal(t, restrictedVC, leftFrame.Data["channel_id"])
	})
}

func TestGetVoiceParticipantsIncludesSoftDisconnectedMetadataAndExcludesExpired(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	sub := newTestSubscriber(ts)

	owner := ts.CreateTestUser(t, "rest_meta_owner")
	activeUser := ts.CreateTestUser(t, "rest_meta_active")
	softUser := ts.CreateTestUser(t, "rest_meta_soft")
	expiredUser := ts.CreateTestUser(t, "rest_meta_expired")

	serverID := ts.CreateTestServer(t, owner.ID, "REST Meta Server")
	ts.AddMemberToServer(t, serverID, activeUser.ID, roleMember)
	ts.AddMemberToServer(t, serverID, softUser.ID, roleMember)
	ts.AddMemberToServer(t, serverID, expiredUser.ID, roleMember)

	vc := ts.CreateVoiceChannel(t, serverID, "rest-meta-vc")
	now := time.Now().UTC().Truncate(time.Microsecond)

	for i, u := range []testhelpers.TestUser{activeUser, softUser, expiredUser} {
		handleAdmittedServerJoin(t, ts, sub, map[string]interface{}{
			"channelId": vc,
			"userId":    u.ID,
			"username":  u.Username,
			"timestamp": now.Add(time.Duration(i-10) * time.Second).Format(time.RFC3339Nano),
		})
	}
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      vc,
		"userId":         softUser.ID,
		"disconnectKind": "unclean",
		"timestamp":      now.Add(-2 * time.Second).Format(time.RFC3339Nano),
	}))
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      vc,
		"userId":         expiredUser.ID,
		"disconnectKind": "unclean",
		"timestamp":      now.Add(-2 * time.Second).Format(time.RFC3339Nano),
	}))
	_, err := ts.DB.Exec(`
		UPDATE voice_participants
		SET disconnected_at = clock_timestamp() - INTERVAL '65 seconds',
		    disconnect_expires_at = clock_timestamp() - INTERVAL '1 second'
		WHERE channel_id = $1 AND user_id = $2
	`, vc, expiredUser.ID)
	require.NoError(t, err)

	// 1. Server VC REST participants endpoint.
	srvResp := ts.DoRequest(http.MethodGet, "/api/v1/channels/"+vc+"/voice/participants", nil,
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, srvResp.Code)
	type participantItem struct {
		UserID              string  `json:"user_id"`
		ConnectionState     string  `json:"connection_state"`
		DisconnectedAt      *string `json:"disconnected_at"`
		DisconnectExpiresAt *string `json:"disconnect_expires_at"`
		EventTsUs           int64   `json:"event_ts_us"`
	}
	var srvBody struct {
		Participants []participantItem `json:"participants"`
	}
	testhelpers.ParseJSON(t, srvResp, &srvBody)
	require.Len(t, srvBody.Participants, 2, "expired soft-disconnected user must be excluded before reaper runs")

	byID := make(map[string]participantItem, len(srvBody.Participants))
	for _, p := range srvBody.Participants {
		byID[p.UserID] = p
	}
	require.Contains(t, byID, activeUser.ID)
	require.Contains(t, byID, softUser.ID)
	require.NotContains(t, byID, expiredUser.ID)

	assert.Equal(t, "connected", byID[activeUser.ID].ConnectionState)
	assert.Nil(t, byID[activeUser.ID].DisconnectedAt)
	assert.Nil(t, byID[activeUser.ID].DisconnectExpiresAt)
	assert.Positive(t, byID[activeUser.ID].EventTsUs)

	assert.Equal(t, "soft_disconnected", byID[softUser.ID].ConnectionState)
	assert.NotNil(t, byID[softUser.ID].DisconnectedAt)
	assert.NotNil(t, byID[softUser.ID].DisconnectExpiresAt)
	assert.Positive(t, byID[softUser.ID].EventTsUs)

	// 2. DM voice REST participants endpoint.
	dmConv := ts.CreateGroupDMConversation(t, owner.ID, activeUser.ID, softUser.ID, expiredUser.ID)
	callID := uuid.New()
	require.NoError(t, dm.RefreshDMVoiceCallLease(
		context.Background(), ts.Redis,
		dm.VoiceCallLease{
			ConversationID: uuid.MustParse(dmConv),
			CallID:         callID,
			CallerUserID:   uuid.MustParse(activeUser.ID),
		},
		dm.DMVoiceCallLeaseTTL,
		true,
	))
	for i, u := range []testhelpers.TestUser{activeUser, softUser, expiredUser} {
		sub.HandleJoined(mustJSON(t, map[string]interface{}{
			"channelId": dmConv,
			"callId":    callID.String(),
			"userId":    u.ID,
			"username":  u.Username,
			"timestamp": now.Add(time.Duration(i-10) * time.Second).Format(time.RFC3339Nano),
		}))
	}
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      dmConv,
		"callId":         callID.String(),
		"userId":         softUser.ID,
		"disconnectKind": "unclean",
		"timestamp":      now.Add(-2 * time.Second).Format(time.RFC3339Nano),
	}))
	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId":      dmConv,
		"callId":         callID.String(),
		"userId":         expiredUser.ID,
		"disconnectKind": "unclean",
		"timestamp":      now.Add(-2 * time.Second).Format(time.RFC3339Nano),
	}))
	_, err = ts.DB.Exec(`
		UPDATE dm_voice_participants
		SET disconnected_at = clock_timestamp() - INTERVAL '65 seconds',
		    disconnect_expires_at = clock_timestamp() - INTERVAL '1 second'
		WHERE conversation_id = $1 AND user_id = $2
	`, dmConv, expiredUser.ID)
	require.NoError(t, err)

	dmResp := ts.DoRequest(http.MethodGet, "/api/v1/dm/conversations/"+dmConv+"/voice/participants", nil,
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, dmResp.Code)
	var dmBody struct {
		Participants []participantItem `json:"participants"`
	}
	testhelpers.ParseJSON(t, dmResp, &dmBody)
	require.Len(t, dmBody.Participants, 2, "expired soft-disconnected DM user must be excluded before reaper runs")

	dmByID := make(map[string]participantItem, len(dmBody.Participants))
	for _, p := range dmBody.Participants {
		dmByID[p.UserID] = p
	}
	require.Contains(t, dmByID, activeUser.ID)
	require.Contains(t, dmByID, softUser.ID)
	require.NotContains(t, dmByID, expiredUser.ID)

	assert.Equal(t, "connected", dmByID[activeUser.ID].ConnectionState)
	assert.Nil(t, dmByID[activeUser.ID].DisconnectedAt)
	assert.Nil(t, dmByID[activeUser.ID].DisconnectExpiresAt)
	assert.Positive(t, dmByID[activeUser.ID].EventTsUs)

	assert.Equal(t, "soft_disconnected", dmByID[softUser.ID].ConnectionState)
	assert.NotNil(t, dmByID[softUser.ID].DisconnectedAt)
	assert.NotNil(t, dmByID[softUser.ID].DisconnectExpiresAt)
	assert.Positive(t, dmByID[softUser.ID].EventTsUs)
}
