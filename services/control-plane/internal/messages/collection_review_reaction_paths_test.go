package messages_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectionReviewReactionSummaryValidationRejectsAmbiguousForms(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review_summary_validation_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Review summary validation")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	ts.CreateTestMessage(t, channelID, owner, testContent)

	for _, path := range []string{
		"/api/v1/channels/" + channelID + "/messages?reaction_summary=v2",
		"/api/v1/channels/" + channelID + "/messages?reaction_summary=v1&reaction_summary=v1",
		"/api/v1/channels/" + channelID + "/pins?reaction_summary=v2",
		"/api/v1/channels/" + channelID + "/pins?reaction_summary=v1&reaction_summary=v1",
	} {
		response := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, response, &body)
		assert.Equal(t, "Invalid reaction summary", body["error"])
	}
}

func TestCollectionReviewChannelHistoryAndPinsExposeReactionContinuation(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review_channel_overflow_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Review channel overflow")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	emojis := []string{"😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😉", "😊", "🙂", "🙃", "😍", "😘", "😎", "🤓", "🤖", "🎉", "🔥", "👍", "❤️"}
	for _, emoji := range emojis {
		_, err := ts.DB.Exec(`INSERT INTO message_reactions (id, message_id, user_id, emoji) VALUES (gen_random_uuid(), $1, $2, $3)`, messageID, owner.ID, emoji)
		require.NoError(t, err)
	}
	_, err := ts.DB.Exec(`UPDATE messages SET pinned_at = NOW(), pinned_by = $1 WHERE id = $2`, owner.ID, messageID)
	require.NoError(t, err)

	for _, route := range []struct {
		path  string
		field string
	}{
		{path: "/api/v1/channels/" + channelID + "/messages?reaction_summary=v1", field: "messages"},
		{path: "/api/v1/channels/" + channelID + "/pins?reaction_summary=v1", field: "pinned_messages"},
	} {
		response := ts.DoRequest(http.MethodGet, route.path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, response, &body)
		field := route.field
		items := testhelpers.JSONField[[]interface{}](t, body, field)
		require.Len(t, items, 1)
		message := testhelpers.JSONAs[map[string]any](t, items[0], "message")
		reactions := testhelpers.JSONField[[]interface{}](t, message, "reactions")
		assert.Len(t, reactions, 20)
		assert.NotEmpty(t, message["reactions_next_cursor"])
		for _, raw := range reactions {
			reaction := testhelpers.JSONAs[map[string]any](t, raw, "reaction")
			assert.Equal(t, float64(1), reaction["count"])
			assert.Equal(t, true, reaction["me"])
			assert.NotContains(t, reaction, "users")
		}
	}

	page := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&limit=20", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	var first struct {
		Reactions  []map[string]any `json:"reactions"`
		NextCursor *string          `json:"next_cursor"`
	}
	testhelpers.ParseJSON(t, page, &first)
	require.Len(t, first.Reactions, 20)
	require.NotNil(t, first.NextCursor)
	last := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&cursor="+url.QueryEscape(*first.NextCursor), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, last.Code, last.Body.String())
	testhelpers.ParseJSON(t, last, &first)
	assert.Len(t, first.Reactions, 1)
	assert.Nil(t, first.NextCursor)
}
