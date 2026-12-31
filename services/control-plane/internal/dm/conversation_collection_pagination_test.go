package dm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type conversationPageResponse struct {
	Conversations []struct {
		ID                  string        `json:"id"`
		Participants        []interface{} `json:"participants"`
		LastMessage         interface{}   `json:"last_message"`
		UnreadCount         int           `json:"unread_count"`
		LastMessageDeferred bool          `json:"last_message_deferred"`
	} `json:"conversations"`
	NextCursor *string `json:"next_cursor"`
}

func getConversationPage(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, query string) conversationPageResponse {
	t.Helper()
	response := ts.DoRequest(http.MethodGet, pathDMConversations+query, nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body conversationPageResponse
	testhelpers.ParseJSON(t, response, &body)
	return body
}

func TestNegotiatedConversationPageWalksTiedActivityExactlyOnce(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "conversation_page_owner")
	peers := []testhelpers.TestUser{
		ts.CreateTestUser(t, "conversation_page_peer_one"),
		ts.CreateTestUser(t, "conversation_page_peer_two"),
		ts.CreateTestUser(t, "conversation_page_peer_three"),
	}
	conversationIDs := make([]string, 0, len(peers))
	for _, peer := range peers {
		ts.CreateFriendship(t, owner.ID, peer.ID, statusAccepted)
		conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
		insertDMMessage(t, ts, conversationID, owner.ID, "same activity time")
		conversationIDs = append(conversationIDs, conversationID)
	}
	sharedTime := time.Date(2026, time.December, 26, 12, 0, 0, 0, time.UTC)
	_, err := ts.DB.Exec(`UPDATE dm_messages SET created_at = $1 WHERE conversation_id = ANY($2::uuid[])`, sharedTime, "{"+strings.Join(conversationIDs, ",")+"}")
	require.NoError(t, err)

	first := getConversationPage(t, ts, owner, "?page=v1&limit=2")
	require.Len(t, first.Conversations, 2)
	require.NotNil(t, first.NextCursor)
	second := getConversationPage(t, ts, owner, "?page=v1&limit=2&cursor="+url.QueryEscape(*first.NextCursor))
	require.Len(t, second.Conversations, 1)
	assert.Nil(t, second.NextCursor)

	seen := map[string]bool{}
	for _, page := range []conversationPageResponse{first, second} {
		for _, conversation := range page.Conversations {
			assert.False(t, seen[conversation.ID], "cursor walk must not repeat a tied conversation")
			seen[conversation.ID] = true
		}
	}
	assert.Len(t, seen, len(conversationIDs))
	for _, conversationID := range conversationIDs {
		assert.True(t, seen[conversationID])
	}
}

func TestNegotiatedConversationPageReturnsBoundedParticipantFixtureAndDefersOversizedPreview(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "conversation_page_group_owner")
	peer := ts.CreateTestUser(t, "conversation_page_group_peer")
	conversationID := createTestGroup(t, ts, owner, peer)
	for i := 0; i < 23; i++ {
		member := ts.CreateTestUser(t, fmt.Sprintf("conversation_page_group_member_%d", i))
		_, err := ts.DB.Exec(`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`, conversationID, member.ID)
		require.NoError(t, err)
	}
	insertDMMessage(t, ts, conversationID, owner.ID, strings.Repeat("x", 300*1024))

	page := getConversationPage(t, ts, owner, "?page=v1&limit=1")
	require.Len(t, page.Conversations, 1)
	conversation := page.Conversations[0]
	assert.Equal(t, conversationID, conversation.ID)
	assert.Len(t, conversation.Participants, 25)
	assert.True(t, conversation.LastMessageDeferred)
	assert.Nil(t, conversation.LastMessage)
}

func TestDMHistoryNegotiatedReactionSummaryBoundsLegacyOverflow(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "dm_reaction_summary_owner")
	peer := ts.CreateTestUser(t, "dm_reaction_summary_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
	messageID := insertDMMessage(t, ts, conversationID, owner.ID, "reaction summary overflow")
	emojis := []string{"😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😉", "😊", "🙂", "🙃", "😍", "😘", "😎", "🤓", "🤖", "🎉", "🔥", "👍", "❤️"}
	for _, emoji := range emojis {
		_, err := ts.DB.Exec(`INSERT INTO dm_message_reactions (id, message_id, user_id, emoji) VALUES (gen_random_uuid(), $1, $2, $3)`, messageID, owner.ID, emoji)
		require.NoError(t, err)
	}

	response := ts.DoRequest(http.MethodGet, pathDMConversationsPrefix+conversationID+"/messages?reaction_summary=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body struct {
		Messages []struct {
			ID                  string           `json:"id"`
			Reactions           []map[string]any `json:"reactions"`
			ReactionsNextCursor *string          `json:"reactions_next_cursor"`
		} `json:"messages"`
	}
	testhelpers.ParseJSON(t, response, &body)
	require.Len(t, body.Messages, 1)
	message := body.Messages[0]
	require.Equal(t, messageID, message.ID)
	require.Len(t, message.Reactions, 20)
	require.NotNil(t, message.ReactionsNextCursor)
	for _, reaction := range message.Reactions {
		assert.NotContains(t, reaction, "users")
		assert.Contains(t, reaction, "count")
		assert.Contains(t, reaction, "me")
	}

	// The embedded continuation is scoped to the same message and returns the
	// historical identity which did not fit in the bounded summary.
	page := ts.DoRequest(http.MethodGet, "/api/v1/messages/"+messageID+"/reactions?page=v1&cursor="+url.QueryEscape(*message.ReactionsNextCursor), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	var continuation struct {
		Reactions  []map[string]any `json:"reactions"`
		NextCursor *string          `json:"next_cursor"`
	}
	testhelpers.ParseJSON(t, page, &continuation)
	assert.Len(t, continuation.Reactions, 1)
	assert.Nil(t, continuation.NextCursor)
}

func TestDMHistoryRejectsMalformedNegotiatedReactionSummary(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "dm_reaction_summary_bad_owner")
	peer := ts.CreateTestUser(t, "dm_reaction_summary_bad_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)

	for _, query := range []string{"?reaction_summary=v2", "?reaction_summary=v1&reaction_summary=v1"} {
		response := ts.DoRequest(http.MethodGet, pathDMConversationsPrefix+conversationID+"/messages"+query, nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	}
}

func TestDMReactionUsersUseNegotiatedExplicitPage(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "dm_reaction_users_owner")
	peer := ts.CreateTestUser(t, "dm_reaction_users_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
	messageID := insertDMMessage(t, ts, conversationID, owner.ID, "DM reaction users")
	for _, reactor := range []testhelpers.TestUser{owner, peer} {
		response := ts.DoRequest(http.MethodPut, "/api/v1/messages/"+messageID+"/reactions", map[string]any{"emoji": "👍"}, testhelpers.AuthHeaders(reactor.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	}

	response := ts.DoRequest(http.MethodGet, "/api/v1/messages/"+messageID+"/reactions?page=v1&view=users&emoji="+url.QueryEscape("👍")+"&limit=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body struct {
		Users []struct {
			UserID string `json:"user_id"`
		} `json:"users"`
		NextCursor *string `json:"next_cursor"`
	}
	testhelpers.ParseJSON(t, response, &body)
	require.Len(t, body.Users, 1)
	assert.Contains(t, []string{owner.ID, peer.ID}, body.Users[0].UserID)
	require.NotNil(t, body.NextCursor)
}

func TestEnforcedGroupCreationDoesNotQuotaGrandfatheredMembershipsOrExposeHiddenGroups(t *testing.T) {
	ts := setupTS(t)
	member := ts.CreateTestUser(t, "grandfathered_membership_member")
	creator := ts.CreateTestUser(t, "grandfathered_membership_creator")
	fixtureIDs := make([]string, 0, 52)
	for i := 0; i < 52; i++ {
		var conversationID string
		err := ts.DB.QueryRow(`
			INSERT INTO dm_conversations (id, is_group, created_by)
			VALUES (gen_random_uuid(), true, $1)
			RETURNING id`, creator.ID).Scan(&conversationID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`, conversationID, member.ID)
		require.NoError(t, err)
		fixtureIDs = append(fixtureIDs, conversationID)
	}
	hiddenID := fixtureIDs[0]
	_, err := ts.DB.Exec(`UPDATE dm_participants SET hidden_at = NOW() WHERE conversation_id = $1 AND user_id = $2`, hiddenID, member.ID)
	require.NoError(t, err)

	// The enforcement marker models the rollout middleware. Group creation must
	// remain available for an account with more than fifty prior memberships.
	ts.CreateFriendship(t, creator.ID, member.ID, statusAccepted)
	payload, err := json.Marshal(map[string]any{"user_ids": []string{member.ID}, "name": "Grandfathered membership join"})
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodPost, pathDMConversations+pathGroup, bytes.NewReader(payload))
	request.Header = testhelpers.AuthHeaders(creator.AccessToken)
	request = request.WithContext(collection.WithEnforcement(request.Context()))
	response := httptest.NewRecorder()
	ts.Router.ServeHTTP(response, request)
	require.Equal(t, http.StatusCreated, response.Code, response.Body.String())

	first := getConversationPage(t, ts, member, "?page=v1&limit=50")
	require.Len(t, first.Conversations, 50)
	require.NotNil(t, first.NextCursor)
	second := getConversationPage(t, ts, member, "?page=v1&limit=50&cursor="+url.QueryEscape(*first.NextCursor))
	require.Len(t, second.Conversations, 2)
	assert.Nil(t, second.NextCursor)

	seen := map[string]bool{}
	for _, page := range []conversationPageResponse{first, second} {
		for _, conversation := range page.Conversations {
			assert.False(t, seen[conversation.ID], "continuation must not duplicate a conversation")
			assert.NotEqual(t, hiddenID, conversation.ID, "ordinary conversation traversal must not expose a hidden membership")
			seen[conversation.ID] = true
		}
	}
	assert.Len(t, seen, 52, "51 visible grandfathered fixtures plus the newly created group remain traversable")
}
