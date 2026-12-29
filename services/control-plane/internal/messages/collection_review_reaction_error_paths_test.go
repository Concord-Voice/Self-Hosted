package messages_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func collectionReviewHookedChannelMessage(t *testing.T) (*testhelpers.TestServer, *stmthook.Hook, testhelpers.TestUser, string, string) {
	t.Helper()
	hook, db := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, db)
	owner := ts.CreateTestUser(t, "review_hook_channel_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Review hook channel")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	return ts, hook, owner, channelID, messageID
}

func TestCollectionReviewChannelReactionPageReadFailuresAreGeneric(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "emoji summaries", query: "?page=v1"},
		{name: "reactor identities", query: "?page=v1&view=users&emoji=%F0%9F%91%8D"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, hook, owner, _, messageID := collectionReviewHookedChannelMessage(t)
			require.Equal(t, http.StatusOK, ts.DoRequest(http.MethodPut, reactURL(messageID), emojiBody("👍"), testhelpers.AuthHeaders(owner.AccessToken)).Code)
			hook.ArmArg([]string{"FROM message_reactions mr"}, messageID, nil, stmthook.ErrInjected)

			response := ts.DoRequest(http.MethodGet, reactURL(messageID)+tc.query, nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
			assert.JSONEq(t, `{"error":"Failed to fetch reactions"}`, response.Body.String())
			seen, hookErr := hook.Report()
			require.Equal(t, 1, seen)
			require.NoError(t, hookErr)
		})
	}
}

func TestCollectionReviewNegotiatedPinReactionReadFailuresAreGeneric(t *testing.T) {
	t.Run("channel pins", func(t *testing.T) {
		ts, hook, owner, channelID, messageID := collectionReviewHookedChannelMessage(t)
		_, err := ts.DB.Exec(`UPDATE messages SET pinned_at = NOW(), pinned_by = $1 WHERE id = $2`, owner.ID, messageID)
		require.NoError(t, err)
		hook.Arm([]string{"WITH grouped AS ("}, nil, stmthook.ErrInjected)

		response := ts.DoRequest(http.MethodGet, "/api/v1/channels/"+channelID+"/pins?reaction_summary=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
		assert.JSONEq(t, `{"error":"Failed to fetch reactions"}`, response.Body.String())
		seen, hookErr := hook.Report()
		require.Equal(t, 1, seen)
		require.NoError(t, hookErr)
	})

	t.Run("DM pins", func(t *testing.T) {
		hook, db := stmthook.Open(t)
		ts := testhelpers.SetupTestServerWithRouterDB(t, db)
		owner := ts.CreateTestUser(t, "review_hook_dm_owner")
		peer := ts.CreateTestUser(t, "review_hook_dm_peer")
		conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
		var messageID string
		err := ts.DB.QueryRow(`
			INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version, pinned_at, pinned_by)
			VALUES (gen_random_uuid(), $1, $2, 'review pinned', 'user', 1, NOW(), $2)
			RETURNING id`, conversationID, owner.ID).Scan(&messageID)
		require.NoError(t, err)
		hook.Arm([]string{"FROM dm_message_reactions mr"}, nil, stmthook.ErrInjected)

		response := ts.DoRequest(http.MethodGet, "/api/v1/channels/"+conversationID+"/pins?reaction_summary=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
		assert.JSONEq(t, `{"error":"Failed to fetch reactions"}`, response.Body.String())
		seen, hookErr := hook.Report()
		require.Equal(t, 1, seen)
		require.NoError(t, hookErr)
	})
}
