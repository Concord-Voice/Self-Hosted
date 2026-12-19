package websocket

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedWSNSFWAgeRecord(t *testing.T, setup *hubTestSetup, userID uuid.UUID, validAge, nsfwAuth bool) {
	t.Helper()
	_, err := setup.db.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, $2, $3, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		userID.String(), validAge, nsfwAuth,
	)
	require.NoError(t, err)
}

func seedWSNSFWPrivacy(t *testing.T, setup *hubTestSetup, userID uuid.UUID, enabled bool) {
	t.Helper()
	_, err := setup.db.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, $2)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = EXCLUDED.nsfw_access_enabled`,
		userID.String(), enabled,
	)
	require.NoError(t, err)
}

func validWSCiphertext() string {
	return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func readWSErrorMessage(t *testing.T, client *Client) string {
	t.Helper()
	resp := readClientMsg(t, client)
	require.Equal(t, "error", resp["type"], "expected error frame, got %+v", resp)
	data, ok := resp["data"].(map[string]interface{})
	require.True(t, ok, "expected data map in error frame, got %+v", resp)
	msg, _ := data[keyMessage].(string)
	return msg
}

func TestWebSocket_NSFWAccessGate(t *testing.T) {
	setup := setupMessageTest(t)

	_, err := setup.db.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, setup.convID)
	require.NoError(t, err)

	sfwChannelID := uuid.New().String()
	_, err = setup.db.Exec(
		`INSERT INTO channels (id, server_id, name, type, is_nsfw) VALUES ($1, $2, 'sfw-ws', 'text', FALSE)`,
		sfwChannelID, setup.user2.String(),
	)
	require.NoError(t, err)

	t.Run("handleSubscribe rejects ineligible users with nsfw_access_required and preserves RBAC precedence", func(t *testing.T) {
		noAgeClient := addHubMemberClient(t, setup, "ws_noage")
		setup.hub.handleSubscribe(IncomingMessage{
			Type: "subscribe", UserID: noAgeClient.UserID, ClientID: noAgeClient.ID,
			Data: map[string]interface{}{keyChannelID: setup.convID},
		})
		assert.Equal(t, errMsgNSFWAccessRequired, readWSErrorMessage(t, noAgeClient))
		assert.False(t, noAgeClient.Channels[uuid.MustParse(setup.convID)])

		// 16yo user (valid_age=true, nsfw_auth=false) with opt-in enabled must still fail.
		teenClient := addHubMemberClient(t, setup, "ws_teen16")
		seedWSNSFWAgeRecord(t, setup, teenClient.UserID, true, false)
		seedWSNSFWPrivacy(t, setup, teenClient.UserID, true)
		setup.hub.handleSubscribe(IncomingMessage{
			Type: "subscribe", UserID: teenClient.UserID, ClientID: teenClient.ID,
			Data: map[string]interface{}{keyChannelID: setup.convID},
		})
		assert.Equal(t, errMsgNSFWAccessRequired, readWSErrorMessage(t, teenClient))

		// 18+ adult with nsfw_access_enabled=false must fail.
		optedOutClient := addHubMemberClient(t, setup, "ws_optedout")
		seedWSNSFWAgeRecord(t, setup, optedOutClient.UserID, true, true)
		seedWSNSFWPrivacy(t, setup, optedOutClient.UserID, false)
		setup.hub.handleSubscribe(IncomingMessage{
			Type: "subscribe", UserID: optedOutClient.UserID, ClientID: optedOutClient.ID,
			Data: map[string]interface{}{keyChannelID: setup.convID},
		})
		assert.Equal(t, errMsgNSFWAccessRequired, readWSErrorMessage(t, optedOutClient))

		// Member lacking PermViewTextChannels gets standard RBAC error, not nsfw_access_required.
		noViewClient := addHubMemberClient(t, setup, "ws_noview")
		_, err := setup.db.Exec(
			`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
			 VALUES ($1, 'user', $2, 0, $3)`,
			setup.convID, noViewClient.UserID.String(), testPermViewTextChannels,
		)
		require.NoError(t, err)
		setup.hub.handleSubscribe(IncomingMessage{
			Type: "subscribe", UserID: noViewClient.UserID, ClientID: noViewClient.ID,
			Data: map[string]interface{}{keyChannelID: setup.convID},
		})
		assert.Equal(t, "Not authorized to subscribe to this channel", readWSErrorMessage(t, noViewClient))

		// Unverified user can subscribe to SFW channel.
		setup.hub.handleSubscribe(IncomingMessage{
			Type: "subscribe", UserID: noAgeClient.UserID, ClientID: noAgeClient.ID,
			Data: map[string]interface{}{keyChannelID: sfwChannelID},
		})
		respSFW := readClientMsg(t, noAgeClient)
		assert.Equal(t, "subscribed", respSFW["type"])
	})

	t.Run("handleSubscribe and handleMessage allow eligible 18+ opted-in user and block ineligible send", func(t *testing.T) {
		eligibleClient := addHubMemberClient(t, setup, "ws_eligible")
		seedWSNSFWAgeRecord(t, setup, eligibleClient.UserID, true, true)
		seedWSNSFWPrivacy(t, setup, eligibleClient.UserID, true)

		setup.hub.handleSubscribe(IncomingMessage{
			Type: "subscribe", UserID: eligibleClient.UserID, ClientID: eligibleClient.ID,
			Data: map[string]interface{}{keyChannelID: setup.convID},
		})
		subResp := readClientMsg(t, eligibleClient)
		assert.Equal(t, "subscribed", subResp["type"])

		// Eligible user can send a message.
		setup.hub.handleMessage(setup.live(t, IncomingMessage{
			Type: "message", UserID: eligibleClient.UserID, ClientID: eligibleClient.ID,
			Data: map[string]interface{}{
				keyChannelID:  setup.convID,
				"content":     validWSCiphertext(),
				"key_version": float64(1),
				keyNonce:      "nonce-ok",
			},
		}))
		ackResp := readClientMsg(t, eligibleClient)
		assert.Equal(t, "message_ack", ackResp["type"], "expected message_ack, got %+v", ackResp)

		// Ineligible user (even if previously subscribed) cannot send a message and persists 0 rows.
		ineligClient := addHubMemberClient(t, setup, "ws_send_denied")
		seedWSNSFWAgeRecord(t, setup, ineligClient.UserID, true, true)
		seedWSNSFWPrivacy(t, setup, ineligClient.UserID, false)
		ineligClient.Channels[uuid.MustParse(setup.convID)] = true

		var beforeCount int
		require.NoError(t, setup.db.QueryRow(
			`SELECT COUNT(*) FROM messages WHERE channel_id = $1 AND user_id = $2`,
			setup.convID, ineligClient.UserID.String(),
		).Scan(&beforeCount))

		ineligLive := setup.live(t, IncomingMessage{
			Type: "message", UserID: ineligClient.UserID, ClientID: ineligClient.ID,
			Data: map[string]interface{}{
				keyChannelID:  setup.convID,
				"content":     validWSCiphertext(),
				"key_version": float64(1),
				keyNonce:      "nonce-deny",
			},
		})
		setup.hub.handleMessage(ineligLive)
		assert.Equal(t, errMsgNSFWAccessRequired, readWSErrorMessage(t, ineligClient))

		var afterCount int
		require.NoError(t, setup.db.QueryRow(
			`SELECT COUNT(*) FROM messages WHERE channel_id = $1 AND user_id = $2`,
			setup.convID, ineligClient.UserID.String(),
		).Scan(&afterCount))
		assert.Equal(t, beforeCount, afterCount)

		// Transactional persistMessageWithExpiry also refuses ineligible user directly (closes TOCTOU).
		var joinedAt time.Time
		require.NoError(t, setup.db.QueryRow(
			`SELECT joined_at FROM server_members WHERE server_id = $1 AND user_id = $2`,
			setup.user2.String(), ineligClient.UserID.String(),
		).Scan(&joinedAt))
		_, _, _, _, _, persistErr, _ := setup.hub.persistMessageWithExpiry(persistMessageParams{
			channelUUID:           uuid.MustParse(setup.convID),
			userID:                ineligClient.UserID,
			credEpoch:             ineligLive.CredEpoch,
			identity:              ineligLive.accessIdentity(),
			membershipIncarnation: joinedAt,
			content:               validWSCiphertext(),
			keyVersion:            1,
		})
		assert.Equal(t, errMsgNSFWAccessRequired, persistErr)
	})

	t.Run("delivery filter drops ineligible subscribers and prunes stale subscription, while typing refuses ineligible user", func(t *testing.T) {
		chUUID := uuid.MustParse(setup.convID)
		srvUUID := setup.user2

		eligClient := addHubMemberClient(t, setup, "ws_dlv_elig")
		seedWSNSFWAgeRecord(t, setup, eligClient.UserID, true, true)
		seedWSNSFWPrivacy(t, setup, eligClient.UserID, true)

		ineligClient := addHubMemberClient(t, setup, "ws_dlv_inelig")
		seedWSNSFWAgeRecord(t, setup, ineligClient.UserID, true, true)
		seedWSNSFWPrivacy(t, setup, ineligClient.UserID, false)

		if setup.hub.channelSubscriptions[chUUID] == nil {
			setup.hub.channelSubscriptions[chUUID] = make(map[uuid.UUID]bool)
		}
		setup.hub.channelSubscriptions[chUUID][eligClient.ID] = true
		eligClient.Channels[chUUID] = true
		setup.hub.channelSubscriptions[chUUID][ineligClient.ID] = true
		ineligClient.Channels[chUUID] = true

		// Ineligible client cannot emit typing into NSFW channel.
		setup.hub.handleTyping(IncomingMessage{
			Type: "typing", UserID: ineligClient.UserID, ClientID: ineligClient.ID,
			Data: map[string]interface{}{keyChannelID: setup.convID, keyIsTyping: true},
		})
		select {
		case raw := <-setup.hub.broadcast:
			t.Fatalf("unexpected typing broadcast from ineligible user: %+v", raw)
		default:
		}

		// Delivery check filters out ineligible subscriber and marks definitive=true for pruning.
		res := setup.hub.checkChannelDeliveryPermissionsContext(context.Background(), channelDeliveryRequest{
			kind:      channelDeliveryBroadcast,
			serverID:  srvUUID,
			channelID: chUUID,
			viewPerm:  testPermViewTextChannels,
			isNSFW:    true,
			data:      []byte(`{"type":"message"}`),
			recipients: []channelDeliveryRecipient{
				{clientID: eligClient.ID, userID: eligClient.UserID},
				{clientID: ineligClient.ID, userID: ineligClient.UserID},
			},
		}, setup.hub.channelPermissionChecker, securityEventProbe{})
		setup.hub.applyBroadcastDeliveryResult(res)

		// Eligible client receives the broadcast; ineligible client gets nothing and is pruned.
		select {
		case <-eligClient.Send:
		case <-time.After(time.Second):
			t.Fatal("expected eligible client to receive broadcast")
		}
		select {
		case msg := <-ineligClient.Send:
			t.Fatalf("ineligible client must not receive NSFW broadcast: %s", string(msg))
		default:
		}
		assert.False(t, setup.hub.channelSubscriptions[chUUID][ineligClient.ID], "ineligible subscriber must be pruned")
		assert.False(t, ineligClient.Channels[chUUID], "ineligible client channel membership must be pruned")
	})
}

type failingWSConnector struct{}

func (failingWSConnector) Connect(context.Context) (driver.Conn, error) { return failingWSConn{}, nil }
func (failingWSConnector) Driver() driver.Driver                        { return failingWSConnector{} }
func (failingWSConnector) Open(string) (driver.Conn, error)             { return failingWSConn{}, nil }

type failingWSConn struct{}

func (failingWSConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (failingWSConn) Close() error                        { return nil }
func (failingWSConn) Begin() (driver.Tx, error)           { return nil, errors.New("tx failed") }
func (failingWSConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, errors.New("injected ws db failure")
}

var _ driver.QueryerContext = failingWSConn{}

func TestNSFWAccessHelpers_ErrorAndCacheBranches(t *testing.T) {
	uid1 := uuid.New()
	uid2 := uuid.New()

	t.Run("canUserAccessNSFW returns error on nil db and failing db", func(t *testing.T) {
		hNil := &Hub{}
		allowed, err := hNil.canUserAccessNSFW(context.Background(), uid1)
		assert.False(t, allowed)
		assert.Error(t, err)

		failDB := sql.OpenDB(failingWSConnector{})
		defer func() { _ = failDB.Close() }()
		hFail := &Hub{db: failDB}
		allowed, err = hFail.canUserAccessNSFW(context.Background(), uid1)
		assert.False(t, allowed)
		assert.Error(t, err)
	})

	t.Run("authorizeChannelNSFWAccess sends generic error on DB failure", func(t *testing.T) {
		failDB := sql.OpenDB(failingWSConnector{})
		defer func() { _ = failDB.Close() }()
		h := &Hub{
			db:      failDB,
			clients: make(map[uuid.UUID]*Client),
		}
		client := &Client{ID: uuid.New(), Send: make(chan []byte, 4)}
		h.clients[client.ID] = client

		ok := h.authorizeChannelNSFWAccess(IncomingMessage{ClientID: client.ID}, uid1, &channelContext{isNSFW: true})
		assert.False(t, ok)
		assert.Equal(t, "Failed to verify channel access", readWSErrorMessage(t, client))
	})

	t.Run("enforcePersistNSFWAccessTx returns errMsgFailedSaveMessage on rolled-back tx", func(t *testing.T) {
		setup := setupMessageTest(t)
		tx, err := setup.db.Begin()
		require.NoError(t, err)
		require.NoError(t, tx.Rollback())

		msg := enforcePersistNSFWAccessTx(context.Background(), tx, uid1, true)
		assert.Equal(t, errMsgFailedSaveMessage, msg)
	})

	t.Run("applyNSFWDeliveryFilter handles pre-denied, cached, canceled, and DB-error cases", func(t *testing.T) {
		failDB := sql.OpenDB(failingWSConnector{})
		defer func() { _ = failDB.Close() }()
		h := &Hub{db: failDB}

		decisions := []channelDeliveryDecision{
			{userID: uid1, allowed: false},
			{userID: uid2, allowed: true},
			{userID: uid2, allowed: true}, // hits cache on second occurrence
		}
		out, hadFailure := h.applyNSFWDeliveryFilter(context.Background(), channelDeliveryRequest{isNSFW: true}, decisions)
		assert.True(t, hadFailure)
		assert.False(t, out[1].allowed)
		assert.False(t, out[1].definitive)
		assert.False(t, out[2].allowed)
		assert.False(t, out[2].definitive)

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		decisionsCancel := []channelDeliveryDecision{{userID: uid1, allowed: true}}
		outCancel, hadFailureCancel := h.applyNSFWDeliveryFilter(canceledCtx, channelDeliveryRequest{isNSFW: true}, decisionsCancel)
		assert.False(t, hadFailureCancel)
		assert.True(t, outCancel[0].allowed)

		// Direct lookup with canceled context during failing DB returns ok=false.
		_, ok := h.lookupNSFWDeliveryDecision(canceledCtx, uid1, map[uuid.UUID]nsfwDeliveryDecision{})
		assert.False(t, ok)
	})
}

type permitAllNSFWVoiceVis struct {
	ChannelPermissionChecker
}

func (permitAllNSFWVoiceVis) FilterVisibleChannelIDsForUser(_ context.Context, _ string, channelIDs []string) ([]string, error) {
	return channelIDs, nil
}

func (permitAllNSFWVoiceVis) FilterVisibleUsersForChannelsFresh(_ context.Context, _ string, channelIDs, candidateUserIDs []string) (map[string][]string, error) {
	out := make(map[string][]string, len(channelIDs))
	for _, chID := range channelIDs {
		out[chID] = candidateUserIDs
	}
	return out, nil
}

func TestVoiceBootstrapAndCounts_NSFWAccessGate(t *testing.T) {
	setup := setupMessageTest(t)
	ctx := context.Background()

	ineligible := addHubMemberClient(t, setup, "vb_inelig")
	eligible := addHubMemberClient(t, setup, "vb_elig")
	seedWSNSFWAgeRecord(t, setup, eligible.UserID, true, true)
	seedWSNSFWPrivacy(t, setup, eligible.UserID, true)

	serverID := setup.user2
	sfwVoiceID := uuid.New()
	nsfwVoiceID := uuid.New()
	_, err := setup.db.Exec(
		`INSERT INTO channels (id, server_id, name, type, is_nsfw) VALUES
		 ($1, $3, 'vb-sfw-voice', 'voice', FALSE),
		 ($2, $3, 'vb-nsfw-voice', 'voice', TRUE)`,
		sfwVoiceID.String(), nsfwVoiceID.String(), serverID.String(),
	)
	require.NoError(t, err)

	_, err = setup.db.Exec(
		`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $3), ($2, $3)`,
		sfwVoiceID.String(), nsfwVoiceID.String(), setup.user1.String(),
	)
	require.NoError(t, err)

	setup.hub.channelPermissionChecker = permitAllNSFWVoiceVis{setup.hub.channelPermissionChecker}

	t.Run("queryBootstrapServerVoiceRows excludes NSFW voice channels for ineligible viewers", func(t *testing.T) {
		ineligRows, ineligChans, err := setup.hub.queryBootstrapServerVoiceRows(ctx, ineligible.UserID)
		require.NoError(t, err)
		assert.Contains(t, ineligChans, sfwVoiceID.String())
		assert.NotContains(t, ineligChans, nsfwVoiceID.String())
		for _, row := range ineligRows {
			assert.NotEqual(t, nsfwVoiceID.String(), row.channelID)
		}

		eligRows, eligChans, err := setup.hub.queryBootstrapServerVoiceRows(ctx, eligible.UserID)
		require.NoError(t, err)
		assert.Contains(t, eligChans, sfwVoiceID.String())
		assert.Contains(t, eligChans, nsfwVoiceID.String())
		assert.GreaterOrEqual(t, len(eligRows), 2)
	})

	t.Run("computeVisibleCountsForServer and filterSubscribedVoiceCounts enforce NSFW gate", func(t *testing.T) {
		occupancy, err := setup.hub.queryVoiceChannelOccupancy(ctx)
		require.NoError(t, err)
		serverOcc := occupancy[serverID]
		require.Len(t, serverOcc, 2)

		perUser, ok := setup.hub.computeVisibleCountsForServer(
			ctx, permitAllNSFWVoiceVis{}, serverID, serverOcc, []uuid.UUID{ineligible.UserID, eligible.UserID},
		)
		require.True(t, ok)
		assert.Equal(t, 1, perUser[ineligible.UserID], "ineligible member must only count SFW voice channel")
		assert.Equal(t, 2, perUser[eligible.UserID], "eligible member counts both SFW and NSFW voice channels")

		ineligCounts, failedInelig := setup.hub.filterSubscribedVoiceCounts(ctx, ineligible.UserID, []uuid.UUID{serverID}, occupancy)
		assert.Empty(t, failedInelig)
		assert.Equal(t, 1, ineligCounts[serverID.String()])

		eligCounts, failedElig := setup.hub.filterSubscribedVoiceCounts(ctx, eligible.UserID, []uuid.UUID{serverID}, occupancy)
		assert.Empty(t, failedElig)
		assert.Equal(t, 2, eligCounts[serverID.String()])
	})

	t.Run("count NSFW filters fail closed on DB error", func(t *testing.T) {
		failDB := sql.OpenDB(failingWSConnector{})
		defer func() { _ = failDB.Close() }()
		hFail := &Hub{db: failDB}

		channels := []voiceChannelOccupancy{
			{serverID: serverID, channelID: nsfwVoiceID, count: 1, isNSFW: true},
		}
		_, ok := hFail.filterNSFWVisibleCounts(ctx, channels, []string{eligible.UserID.String()}, map[string][]string{
			nsfwVoiceID.String(): {eligible.UserID.String()},
		})
		assert.False(t, ok)

		_, ok = hFail.filterNSFWSubscribedVoiceChannels(ctx, eligible.UserID, []string{nsfwVoiceID.String()}, map[string]voiceChannelOccupancy{
			nsfwVoiceID.String(): channels[0],
		})
		assert.False(t, ok)
	})
}
