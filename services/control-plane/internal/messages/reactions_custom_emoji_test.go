package messages_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedCustomEmoji(t *testing.T, ts *testhelpers.TestServer, serverID, uploaderID, name string, isAnimated bool, createdAt time.Time) string {
	t.Helper()
	emojiID := uuid.NewString()
	mimeType := "image/png"
	if isAnimated {
		mimeType = "image/gif"
	}
	_, err := ts.DB.Exec(`
		INSERT INTO server_emojis (
			id, server_id, name, storage_key, storage_backend,
			mime_type, file_size, width, height, is_animated,
			uploader_id, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, NULL, $5, 128, 64, 64, $6, $7, $8, $8)
	`, emojiID, serverID, name, models.EmojiStorageKey(serverID, emojiID), mimeType, isAnimated, uploaderID, createdAt)
	require.NoError(t, err)
	return emojiID
}

type reactionWSObserver struct {
	frames chan string
}

func dialReactionWS(t *testing.T, ts *testhelpers.TestServer, u testhelpers.TestUser, subMsg map[string]any, expectedAck string) *reactionWSObserver {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+u.AccessToken)
	conn, _, err := gorillaWS.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", headers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, conn.WriteJSON(subMsg))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == expectedAck {
			break
		}
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))

	obs := &reactionWSObserver{frames: make(chan string, 64)}
	go func() {
		for {
			_, raw, readErr := conn.ReadMessage()
			if readErr != nil {
				close(obs.frames)
				return
			}
			select {
			case obs.frames <- string(raw):
			default:
			}
		}
	}()
	return obs
}

func (o *reactionWSObserver) nextReactionEvent(t *testing.T, wantType string) map[string]any {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case raw, ok := <-o.frames:
			require.True(t, ok, "ws closed before %s", wantType)
			var frame map[string]any
			if err := json.Unmarshal([]byte(raw), &frame); err != nil {
				continue
			}
			if frame["type"] == wantType {
				return frame
			}
		case <-deadline:
			require.FailNow(t, "timed out waiting for reaction WS event", wantType)
			return nil
		}
	}
}

func TestCustomEmojiReaction_TokenValidationAndNotFoundUniformity(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cemoji_val_own")
	stranger := ts.CreateTestUser(t, "cemoji_val_stranger")

	targetServer := ts.CreateTestServer(t, owner.ID, "Target Server")
	targetChan := ts.CreateTestChannel(t, targetServer, "general")
	chanMsgID := ts.CreateTestMessage(t, targetChan, owner, testContent)

	otherServer := ts.CreateTestServer(t, stranger.ID, "Stranger Server")
	otherEmojiID := seedCustomEmoji(t, ts, otherServer, stranger.ID, "stranger_emoji", false, time.Now().UTC())

	dmConv := ts.CreateDMConversation(t, owner.ID, stranger.ID)
	dmMsgID := insertDMMessageDirect(t, ts, dmConv, owner.ID, testContent)

	// Non-canonical custom emoji tokens are rejected with 400.
	upperUUID := strings.ToUpper(otherEmojiID)
	for _, badToken := range []string{
		"custom:" + upperUUID,
		"custom:{" + otherEmojiID + "}",
		"custom:not-a-uuid",
		"custom: " + otherEmojiID,
	} {
		w := ts.DoRequest(http.MethodPut, reactURL(chanMsgID), emojiBody(badToken), testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, w.Code, "expected 400 for %q", badToken)
	}

	// Nonexistent UUID and non-member source server UUID both return uniform 404 emoji_not_found
	// across channel and DM reactions.
	nonexistentToken := models.FormatCustomEmojiToken(uuid.NewString())
	nonMemberToken := models.FormatCustomEmojiToken(otherEmojiID)
	for _, tc := range []struct {
		name  string
		msgID string
		token string
	}{
		{name: "channel nonexistent", msgID: chanMsgID, token: nonexistentToken},
		{name: "channel non-member source", msgID: chanMsgID, token: nonMemberToken},
		{name: "dm nonexistent", msgID: dmMsgID, token: nonexistentToken},
		{name: "dm non-member source", msgID: dmMsgID, token: nonMemberToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := ts.DoRequest(http.MethodPut, reactURL(tc.msgID), emojiBody(tc.token), testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
			var body map[string]any
			testhelpers.ParseJSON(t, w, &body)
			assert.Equal(t, "emoji_not_found", body["code"])
		})
	}
}

func TestCustomEmojiReaction_ExternalPermissionAndDM(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cext_own")
	member := ts.CreateTestUser(t, "cext_mem")

	// Server A (target) and Server B (source of external emoji).
	serverA := ts.CreateTestServer(t, owner.ID, "Server A")
	channelA := ts.CreateTestChannel(t, serverA, "general")
	ts.AddMemberToServer(t, serverA, member.ID, "member")
	msgID := ts.CreateTestMessage(t, channelA, owner, testContent)

	serverB := ts.CreateTestServer(t, owner.ID, "Server B")
	ts.AddMemberToServer(t, serverB, member.ID, "member")
	extEmojiID := seedCustomEmoji(t, ts, serverB, owner.ID, "ext_party", true, time.Now().UTC())
	extToken := models.FormatCustomEmojiToken(extEmojiID)

	// Deny PermUseExternalEmoji on @all in Server A.
	_, err := ts.DB.Exec(`
		UPDATE roles
		SET permissions = permissions & ~$1::bigint
		WHERE server_id = $2 AND is_default = TRUE
	`, int64(rbac.PermUseExternalEmoji), serverA)
	require.NoError(t, err)
	// Clear RBAC cache so updated @all role takes effect immediately.
	require.NoError(t, redistest.Reset(t.Context(), ts.Redis))

	// Cross-server channel reaction fails with 403 external_emoji_forbidden when lacking permission.
	wDenied := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(extToken), testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusForbidden, wDenied.Code, wDenied.Body.String())
	var denyBody map[string]any
	testhelpers.ParseJSON(t, wDenied, &denyBody)
	assert.Equal(t, "external_emoji_forbidden", denyBody["code"])

	// Grant PermUseExternalEmoji via role -> succeeds.
	extRole := ts.CreateTestRole(t, serverA, "ext_emoji_role", 5, int64(rbac.PermUseExternalEmoji))
	ts.AssignRoleToUser(t, serverA, member.ID, extRole)

	wAllowed := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(extToken), testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, wAllowed.Code, wAllowed.Body.String())
	var addResp struct {
		Action   string                  `json:"action"`
		Reaction *models.ReactionSummary `json:"reaction"`
	}
	testhelpers.ParseJSON(t, wAllowed, &addResp)
	assert.Equal(t, "added", addResp.Action)
	require.NotNil(t, addResp.Reaction)
	require.NotNil(t, addResp.Reaction.CustomEmoji)
	assert.Equal(t, extEmojiID, addResp.Reaction.CustomEmoji.ID)
	assert.Equal(t, serverB, addResp.Reaction.CustomEmoji.ServerID)
	assert.Equal(t, "ext_party", addResp.Reaction.CustomEmoji.Name)
	assert.True(t, addResp.Reaction.CustomEmoji.IsAnimated)
	assert.Equal(t, models.EmojiMediaURL(serverB, extEmojiID), addResp.Reaction.CustomEmoji.URL)

	// DM allows active emoji from any server the user belongs to.
	dmConv := ts.CreateDMConversation(t, owner.ID, member.ID)
	dmMsgID := insertDMMessageDirect(t, ts, dmConv, owner.ID, testContent)
	wDM := ts.DoRequest(http.MethodPut, reactURL(dmMsgID), emojiBody(extToken), testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, wDM.Code, wDM.Body.String())
	var dmResp struct {
		Action   string                  `json:"action"`
		Reaction *models.ReactionSummary `json:"reaction"`
	}
	testhelpers.ParseJSON(t, wDM, &dmResp)
	assert.Equal(t, "added", dmResp.Action)
	require.NotNil(t, dmResp.Reaction)
	require.NotNil(t, dmResp.Reaction.CustomEmoji)
	assert.Equal(t, extEmojiID, dmResp.Reaction.CustomEmoji.ID)
}

func TestCustomEmojiReaction_DowngradeLockedAddRejectedAndRemoveFirstSucceeds(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "clock_own")
	member := ts.CreateTestUser(t, "clock_mem")

	// Source server with 101 emojis on Groundspeed -> 101st (index 100) is downgrade-locked.
	srcServer := ts.CreateTestServer(t, owner.ID, "Source Server")
	ts.AddMemberToServer(t, srcServer, member.ID, "member")
	base := time.Now().UTC().Add(-200 * time.Minute)
	for i := 0; i < 100; i++ {
		seedCustomEmoji(t, ts, srcServer, owner.ID, fmt.Sprintf("active_%02d", i), false, base.Add(time.Duration(i)*time.Minute))
	}
	lockedEmojiID := seedCustomEmoji(t, ts, srcServer, owner.ID, "locked_101", false, base.Add(150*time.Minute))
	lockedToken := models.FormatCustomEmojiToken(lockedEmojiID)

	// Target channel + DM message.
	targetServer := ts.CreateTestServer(t, owner.ID, "Target Server")
	targetChan := ts.CreateTestChannel(t, targetServer, "general")
	ts.AddMemberToServer(t, targetServer, member.ID, "member")
	chanMsgID := ts.CreateTestMessage(t, targetChan, owner, testContent)
	dmConv := ts.CreateDMConversation(t, owner.ID, member.ID)
	dmMsgID := insertDMMessageDirect(t, ts, dmConv, owner.ID, testContent)

	// Adding a downgrade-locked emoji fails with 403 emoji_unavailable on channel and DM.
	for _, msgID := range []string{chanMsgID, dmMsgID} {
		w := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(lockedToken), testhelpers.AuthHeaders(member.AccessToken))
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, w, &body)
		assert.Equal(t, "emoji_unavailable", body["code"])
	}

	// Remove-first succeeds when emoji is downgrade-locked, deleted, source server left, or PermUseExternalEmoji revoked.
	seedChannelReaction := func(msgID, emoji string) {
		_, err := ts.DB.Exec(`
			INSERT INTO message_reactions (id, message_id, user_id, emoji)
			VALUES ($1, $2, $3, $4)
		`, uuid.NewString(), msgID, member.ID, emoji)
		require.NoError(t, err)
	}
	seedDMReaction := func(msgID, emoji string) {
		_, err := ts.DB.Exec(`
			INSERT INTO dm_message_reactions (id, message_id, user_id, emoji)
			VALUES ($1, $2, $3, $4)
		`, uuid.NewString(), msgID, member.ID, emoji)
		require.NoError(t, err)
	}

	// 1) Downgrade-locked remove succeeds (channel + DM).
	seedChannelReaction(chanMsgID, lockedToken)
	seedDMReaction(dmMsgID, lockedToken)
	for _, msgID := range []string{chanMsgID, dmMsgID} {
		w := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(lockedToken), testhelpers.AuthHeaders(member.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)
		var resp map[string]any
		testhelpers.ParseJSON(t, w, &resp)
		assert.Equal(t, "removed", resp["action"])
	}

	// 2) Deleted emoji remove succeeds (channel + DM).
	deletedToken := models.FormatCustomEmojiToken(uuid.NewString())
	seedChannelReaction(chanMsgID, deletedToken)
	seedDMReaction(dmMsgID, deletedToken)
	for _, msgID := range []string{chanMsgID, dmMsgID} {
		w := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(deletedToken), testhelpers.AuthHeaders(member.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)
		var resp map[string]any
		testhelpers.ParseJSON(t, w, &resp)
		assert.Equal(t, "removed", resp["action"])
	}

	// 3) Source server left + PermUseExternalEmoji revoked: remove still succeeds.
	activeEmojiID := seedCustomEmoji(t, ts, srcServer, owner.ID, "active_remove", false, base.Add(-10*time.Minute))
	activeToken := models.FormatCustomEmojiToken(activeEmojiID)
	seedChannelReaction(chanMsgID, activeToken)
	seedDMReaction(dmMsgID, activeToken)

	_, err := ts.DB.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, srcServer, member.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		UPDATE roles
		SET permissions = permissions & ~$1::bigint
		WHERE server_id = $2 AND is_default = TRUE
	`, int64(rbac.PermUseExternalEmoji), targetServer)
	require.NoError(t, err)
	require.NoError(t, redistest.Reset(t.Context(), ts.Redis))

	for _, msgID := range []string{chanMsgID, dmMsgID} {
		w := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(activeToken), testhelpers.AuthHeaders(member.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)
		var resp map[string]any
		testhelpers.ParseJSON(t, w, &resp)
		assert.Equal(t, "removed", resp["action"])
	}
}

func TestCustomEmojiReaction_BatchHydrationPinsDMsAndBroadcasts(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)
	u1 := ts.CreateTestUser(t, "chyd_u1")
	u2 := ts.CreateTestUser(t, "chyd_u2")

	serverID := ts.CreateTestServer(t, u1.ID, "Hydration Server")
	ts.AddMemberToServer(t, serverID, u2.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	chanMsgID := ts.CreateTestMessage(t, channelID, u1, testContent)

	dmConv := ts.CreateDMConversation(t, u1.ID, u2.ID)
	dmMsgID := insertDMMessageDirect(t, ts, dmConv, u1.ID, testContent)

	emojiID := seedCustomEmoji(t, ts, serverID, u1.ID, "hydrate_wave", true, time.Now().UTC())
	token := models.FormatCustomEmojiToken(emojiID)

	// Pin the channel message so GetChannelPins returns it.
	wPin := ts.DoRequest(http.MethodPost, pinAPIMsg+chanMsgID+pinPath, nil, testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, wPin.Code)

	// Observe WS broadcasts on channel and DM.
	chanWS := dialReactionWS(t, ts, u2, map[string]any{"type": "subscribe", "data": map[string]any{"channel_id": channelID}}, "subscribed")
	dmWS := dialReactionWS(t, ts, u2, map[string]any{"type": "subscribe_dm", "data": map[string]any{"conversation_id": dmConv}}, "dm_subscribed")

	// ToggleReaction on channel attaches custom_emoji in response and WS broadcast.
	wChanPut := ts.DoRequest(http.MethodPut, reactURL(chanMsgID), emojiBody(token), testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, wChanPut.Code, wChanPut.Body.String())

	chanFrame := chanWS.nextReactionEvent(t, "message_reaction_added")
	chanData := testhelpers.JSONField[map[string]any](t, chanFrame, "data")
	chanSummary := testhelpers.JSONField[map[string]any](t, chanData, "reaction_summary")
	chanCustom := testhelpers.JSONField[map[string]any](t, chanSummary, "custom_emoji")
	assert.Equal(t, emojiID, chanCustom["id"])
	assert.Equal(t, serverID, chanCustom["server_id"])
	assert.Equal(t, "hydrate_wave", chanCustom["name"])
	assert.Equal(t, models.EmojiMediaURL(serverID, emojiID), chanCustom["url"])
	assert.Equal(t, true, chanCustom["is_animated"])

	// ToggleReaction on DM attaches custom_emoji in response and WS broadcast.
	wDMPut := ts.DoRequest(http.MethodPut, reactURL(dmMsgID), emojiBody(token), testhelpers.AuthHeaders(u1.AccessToken))
	require.Equal(t, http.StatusOK, wDMPut.Code, wDMPut.Body.String())

	dmFrame := dmWS.nextReactionEvent(t, "message_reaction_added")
	dmData := testhelpers.JSONField[map[string]any](t, dmFrame, "data")
	dmSummary := testhelpers.JSONField[map[string]any](t, dmData, "reaction_summary")
	dmCustom := testhelpers.JSONField[map[string]any](t, dmSummary, "custom_emoji")
	assert.Equal(t, emojiID, dmCustom["id"])

	// Verify batch hydration on GetMessages, GetChannelPins, dm.GetMessages, and GetReactions.
	assertHydrated := func(present bool) {
		t.Helper()
		// 1) Channel GetMessages
		wMsgs := ts.DoRequest(http.MethodGet, "/api/v1/channels/"+channelID+"/messages", nil, testhelpers.AuthHeaders(u1.AccessToken))
		require.Equal(t, http.StatusOK, wMsgs.Code)
		var msgsResp struct {
			Messages []models.MessageWithUser `json:"messages"`
		}
		testhelpers.ParseJSON(t, wMsgs, &msgsResp)
		require.Len(t, msgsResp.Messages, 1)
		require.Len(t, msgsResp.Messages[0].Reactions, 1)
		if present {
			require.NotNil(t, msgsResp.Messages[0].Reactions[0].CustomEmoji)
			assert.Equal(t, "hydrate_wave", msgsResp.Messages[0].Reactions[0].CustomEmoji.Name)
		} else {
			assert.Nil(t, msgsResp.Messages[0].Reactions[0].CustomEmoji)
		}

		// 2) GetChannelPins
		wPins := ts.DoRequest(http.MethodGet, "/api/v1/channels/"+channelID+"/pins", nil, testhelpers.AuthHeaders(u1.AccessToken))
		require.Equal(t, http.StatusOK, wPins.Code)
		var pinsResp struct {
			PinnedMessages []models.MessageWithUser `json:"pinned_messages"`
		}
		testhelpers.ParseJSON(t, wPins, &pinsResp)
		require.Len(t, pinsResp.PinnedMessages, 1)
		require.Len(t, pinsResp.PinnedMessages[0].Reactions, 1)
		if present {
			require.NotNil(t, pinsResp.PinnedMessages[0].Reactions[0].CustomEmoji)
		} else {
			assert.Nil(t, pinsResp.PinnedMessages[0].Reactions[0].CustomEmoji)
		}

		// 3) dm.GetMessages
		wDMMsgs := ts.DoRequest(http.MethodGet, "/api/v1/dm/conversations/"+dmConv+"/messages", nil, testhelpers.AuthHeaders(u1.AccessToken))
		require.Equal(t, http.StatusOK, wDMMsgs.Code)
		var dmMsgsResp struct {
			Messages []struct {
				ID        string                   `json:"id"`
				Reactions []models.ReactionSummary `json:"reactions"`
			} `json:"messages"`
		}
		testhelpers.ParseJSON(t, wDMMsgs, &dmMsgsResp)
		require.Len(t, dmMsgsResp.Messages, 1)
		require.Len(t, dmMsgsResp.Messages[0].Reactions, 1)
		if present {
			require.NotNil(t, dmMsgsResp.Messages[0].Reactions[0].CustomEmoji)
		} else {
			assert.Nil(t, dmMsgsResp.Messages[0].Reactions[0].CustomEmoji)
		}

		// 4) GetReactions (channel & DM)
		for _, id := range []string{chanMsgID, dmMsgID} {
			wGet := ts.DoRequest(http.MethodGet, reactURL(id), nil, testhelpers.AuthHeaders(u1.AccessToken))
			require.Equal(t, http.StatusOK, wGet.Code)
			var getResp struct {
				Reactions []models.ReactionSummary `json:"reactions"`
			}
			testhelpers.ParseJSON(t, wGet, &getResp)
			require.Len(t, getResp.Reactions, 1)
			if present {
				require.NotNil(t, getResp.Reactions[0].CustomEmoji)
			} else {
				assert.Nil(t, getResp.Reactions[0].CustomEmoji)
			}
		}
	}

	assertHydrated(true)

	// Delete the emoji from server_emojis; reactions remain, custom_emoji is omitted gracefully.
	_, err := ts.DB.Exec(`DELETE FROM server_emojis WHERE id = $1`, emojiID)
	require.NoError(t, err)

	assertHydrated(false)
}

func TestCustomEmojiReaction_SameServerWithoutExternalPermAndSelfHostedUncapped(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "csame_own")
	member := ts.CreateTestUser(t, "csame_mem")

	serverID := ts.CreateTestServer(t, owner.ID, "Same Server")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	msgID := ts.CreateTestMessage(t, channelID, owner, testContent)

	// Deny PermUseExternalEmoji on @all; same-server custom emoji reaction must still succeed.
	_, err := ts.DB.Exec(`
		UPDATE roles
		SET permissions = permissions & ~$1::bigint
		WHERE server_id = $2 AND is_default = TRUE
	`, int64(rbac.PermUseExternalEmoji), serverID)
	require.NoError(t, err)
	require.NoError(t, redistest.Reset(t.Context(), ts.Redis))

	base := time.Now().UTC().Add(-200 * time.Minute)
	for i := 0; i < 100; i++ {
		seedCustomEmoji(t, ts, serverID, owner.ID, fmt.Sprintf("same_%03d", i), false, base.Add(time.Duration(i)*time.Minute))
	}
	sameFirstQuery, err := ts.DB.Query(`SELECT id FROM server_emojis WHERE server_id = $1 ORDER BY created_at ASC LIMIT 1`, serverID)
	require.NoError(t, err)
	var firstEmojiID string
	require.True(t, sameFirstQuery.Next())
	require.NoError(t, sameFirstQuery.Scan(&firstEmojiID))
	require.NoError(t, sameFirstQuery.Close())

	wSame := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(models.FormatCustomEmojiToken(firstEmojiID)), testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, wSame.Code, wSame.Body.String())

	// Also add a standard unicode reaction to verify mixed hydration omits CustomEmoji on unicode.
	wUni := ts.DoRequest(http.MethodPut, reactURL(msgID), emojiBody("👍"), testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, wUni.Code, wUni.Body.String())

	wGet := ts.DoRequest(http.MethodGet, reactURL(msgID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, wGet.Code)
	var getResp struct {
		Reactions []models.ReactionSummary `json:"reactions"`
	}
	testhelpers.ParseJSON(t, wGet, &getResp)
	require.Len(t, getResp.Reactions, 2)
	for _, r := range getResp.Reactions {
		if r.Emoji == "👍" {
			assert.Nil(t, r.CustomEmoji)
		} else {
			require.NotNil(t, r.CustomEmoji)
		}
	}

	// Self-hosted instance allows reacting with 101st emoji without cap lock.
	extraEmojiID := seedCustomEmoji(t, ts, serverID, owner.ID, "selfhost_extra", false, base.Add(150*time.Minute))
	t.Setenv("INSTANCE_TYPE", "self-hosted")
	tsSH := setupTS(t)
	wSH := tsSH.DoRequest(http.MethodPut, reactURL(msgID), emojiBody(models.FormatCustomEmojiToken(extraEmojiID)), testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, wSH.Code, wSH.Body.String())
}
