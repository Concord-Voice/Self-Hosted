package messages_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The negotiated summary deliberately has no inline identities. A caller must
// make the scoped view=users request for a single emoji instead.
func TestNegotiatedReactionsKeepExactSummaryAndPageUsersOnDemand(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "reaction_page_owner")
	first := ts.CreateTestUser(t, "reaction_page_first")
	second := ts.CreateTestUser(t, "reaction_page_second")
	third := ts.CreateTestUser(t, "reaction_page_third")
	serverID := ts.CreateTestServer(t, owner.ID, "Reaction pagination")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	for _, reactor := range []testhelpers.TestUser{first, second, third} {
		ts.AddMemberToServer(t, serverID, reactor.ID, "member")
		response := ts.DoRequest(http.MethodPut, reactURL(messageID), emojiBody("👍"), testhelpers.AuthHeaders(reactor.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	}

	t.Run("summary has exact count and viewer state but no identities", func(t *testing.T) {
		response := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1", nil, testhelpers.AuthHeaders(first.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())

		var body struct {
			Reactions []map[string]any `json:"reactions"`
		}
		testhelpers.ParseJSON(t, response, &body)
		require.Len(t, body.Reactions, 1)
		assert.Equal(t, "👍", body.Reactions[0]["emoji"])
		assert.Equal(t, float64(3), body.Reactions[0]["count"])
		assert.Equal(t, true, body.Reactions[0]["me"])
		assert.NotContains(t, body.Reactions[0], "users")
	})

	t.Run("people lookup is a scoped cursor traversal", func(t *testing.T) {
		query := "?page=v1&view=users&emoji=" + url.QueryEscape("👍") + "&limit=1"
		seen := map[string]bool{}
		for query != "" {
			response := ts.DoRequest(http.MethodGet, reactURL(messageID)+query, nil, testhelpers.AuthHeaders(owner.AccessToken))
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())

			var body struct {
				Users []struct {
					ID string `json:"user_id"`
				} `json:"users"`
				NextCursor *string `json:"next_cursor"`
			}
			testhelpers.ParseJSON(t, response, &body)
			require.Len(t, body.Users, 1)
			assert.NotEmpty(t, body.Users[0].ID)
			assert.False(t, seen[body.Users[0].ID], "keyset traversal must not repeat an identity")
			seen[body.Users[0].ID] = true
			if body.NextCursor == nil || *body.NextCursor == "" {
				query = ""
			} else {
				query = "?page=v1&view=users&emoji=" + url.QueryEscape("👍") + "&limit=1&cursor=" + url.QueryEscape(*body.NextCursor)
			}
		}
		assert.Equal(t, map[string]bool{first.ID: true, second.ID: true, third.ID: true}, seen)
	})
}

func TestNegotiatedReactionPeopleLookupRejectsMissingOrMalformedEmoji(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "reaction_page_scope_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Reaction pagination scope")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	require.Equal(t, http.StatusOK, ts.DoRequest(http.MethodPut, reactURL(messageID), emojiBody("👍"), testhelpers.AuthHeaders(owner.AccessToken)).Code)

	t.Run("missing emoji is invalid", func(t *testing.T) {
		response := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&view=users", nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	})
	t.Run("absent valid emoji is an empty non-enumerating page", func(t *testing.T) {
		response := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&view=users&emoji="+url.QueryEscape("❤️"), nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body struct {
			Users      []any   `json:"users"`
			NextCursor *string `json:"next_cursor"`
		}
		testhelpers.ParseJSON(t, response, &body)
		assert.Empty(t, body.Users)
		assert.Nil(t, body.NextCursor)
	})
}

func enforcedReactionRequest(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, messageID, emoji string) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(emojiBody(emoji))
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodPut, reactURL(messageID), bytes.NewReader(payload))
	request.Header = testhelpers.AuthHeaders(user.AccessToken)
	request = request.WithContext(collection.WithEnforcement(request.Context()))
	response := httptest.NewRecorder()
	ts.Router.ServeHTTP(response, request)
	return response
}

func TestEnforcedReactionLimitAllowsExistingSymbolAndRefusesTwentyFirst(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "reaction_limit_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Reaction limit")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	emojis := []string{"😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😉", "😊", "🙂", "🙃", "😍", "😘", "😎", "🤓", "🤖", "🎉", "🔥", "👍", "❤️"}

	for _, emoji := range emojis[:20] {
		response := enforcedReactionRequest(t, ts, owner, messageID, emoji)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	}

	t.Run("existing symbol can still toggle off at capacity", func(t *testing.T) {
		response := enforcedReactionRequest(t, ts, owner, messageID, emojis[0])
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, response, &body)
		assert.Equal(t, "removed", body["action"])
	})

	t.Run("new symbol fills freed slot", func(t *testing.T) {
		response := enforcedReactionRequest(t, ts, owner, messageID, emojis[20])
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	})

	t.Run("twenty first distinct symbol is rejected", func(t *testing.T) {
		response := enforcedReactionRequest(t, ts, owner, messageID, emojis[0])
		require.Equal(t, http.StatusConflict, response.Code, response.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, response, &body)
		assert.Equal(t, "collection_limit", body["code"])
		assert.Equal(t, "reactions", body["collection"])
		assert.Equal(t, float64(collection.ReactionLimit), body["limit"])
	})
}

func TestEnforcedReactionLimitSerializesIndependentLastSlotAdds(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "reaction_limit_race_owner")
	first := ts.CreateTestUser(t, "reaction_limit_race_first")
	second := ts.CreateTestUser(t, "reaction_limit_race_second")
	serverID := ts.CreateTestServer(t, owner.ID, "Reaction limit race")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	ts.AddMemberToServer(t, serverID, first.ID, "member")
	ts.AddMemberToServer(t, serverID, second.ID, "member")
	seed := []string{"😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😉", "😊", "🙂", "🙃", "😍", "😘", "😎", "🤓", "🤖", "🎉", "🔥"}
	for _, emoji := range seed {
		require.Equal(t, http.StatusOK, enforcedReactionRequest(t, ts, owner, messageID, emoji).Code)
	}

	start := make(chan struct{})
	responses := make(chan int, 2)
	var wg sync.WaitGroup
	for _, attempt := range []struct {
		user  testhelpers.TestUser
		emoji string
	}{{first, "👍"}, {second, "❤️"}} {
		attempt := attempt
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			responses <- enforcedReactionRequest(t, ts, attempt.user, messageID, attempt.emoji).Code
		}()
	}
	close(start)
	wg.Wait()
	close(responses)

	status := map[int]int{}
	for code := range responses {
		status[code]++
	}
	assert.Equal(t, 1, status[http.StatusOK])
	assert.Equal(t, 1, status[http.StatusConflict])
}

func TestChannelHistoryPinsAndToggleNegotiatedReactionSummaries(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "reaction_summary_channel_owner")
	member := ts.CreateTestUser(t, "reaction_summary_channel_member")
	serverID := ts.CreateTestServer(t, owner.ID, "Reaction summary channel")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	for _, reactor := range []testhelpers.TestUser{owner, member} {
		require.Equal(t, http.StatusOK, ts.DoRequest(http.MethodPut, reactURL(messageID), emojiBody("👍"), testhelpers.AuthHeaders(reactor.AccessToken)).Code)
	}
	_, err := ts.DB.Exec(`UPDATE messages SET pinned_at = NOW(), pinned_by = $1 WHERE id = $2`, owner.ID, messageID)
	require.NoError(t, err)

	assertNameFree := func(t *testing.T, message map[string]any) {
		t.Helper()
		reactions := testhelpers.JSONField[[]interface{}](t, message, "reactions")
		require.Len(t, reactions, 1)
		reaction := testhelpers.JSONAs[map[string]any](t, reactions[0], "reaction")
		assert.Equal(t, float64(2), reaction["count"])
		assert.Equal(t, true, reaction["me"])
		assert.NotContains(t, reaction, "users")
	}

	for _, path := range []string{
		"/api/v1/channels/" + channelID + "/messages?reaction_summary=v1",
		"/api/v1/channels/" + channelID + "/pins?reaction_summary=v1",
	} {
		response := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, response, &body)
		field := "messages"
		if strings.Contains(path, "/pins") {
			field = "pinned_messages"
		}
		items := testhelpers.JSONField[[]interface{}](t, body, field)
		require.Len(t, items, 1)
		assertNameFree(t, testhelpers.JSONAs[map[string]any](t, items[0], "message"))
	}

	response := ts.DoRequest(http.MethodPut, reactURL(messageID)+"?reaction_summary=v1", emojiBody("🎉"), testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var toggle map[string]any
	testhelpers.ParseJSON(t, response, &toggle)
	reaction := testhelpers.JSONField[map[string]any](t, toggle, "reaction")
	assert.NotContains(t, reaction, "users")
	assert.Equal(t, float64(1), reaction["count"])
}

func TestEnforcedReactionLimitAllowsSecondActorOnExistingEmoji(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "reaction_limit_second_owner")
	member := ts.CreateTestUser(t, "reaction_limit_second_member")
	serverID := ts.CreateTestServer(t, owner.ID, "Reaction limit second actor")
	channelID := ts.CreateTestChannel(t, serverID, "general")
	messageID := ts.CreateTestMessage(t, channelID, owner, testContent)
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	emojis := []string{"😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😉", "😊", "🙂", "🙃", "😍", "😘", "😎", "🤓", "🤖", "🎉", "🔥", "👍"}
	for _, emoji := range emojis {
		require.Equal(t, http.StatusOK, enforcedReactionRequest(t, ts, owner, messageID, emoji).Code)
	}

	added := enforcedReactionRequest(t, ts, member, messageID, "👍")
	require.Equal(t, http.StatusOK, added.Code, added.Body.String())
	var addBody map[string]any
	testhelpers.ParseJSON(t, added, &addBody)
	assert.Equal(t, "added", addBody["action"])

	page := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1", nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	var summary struct {
		Reactions []map[string]any `json:"reactions"`
	}
	testhelpers.ParseJSON(t, page, &summary)
	var thumbs map[string]any
	for _, reaction := range summary.Reactions {
		if reaction["emoji"] == "👍" {
			thumbs = reaction
			break
		}
	}
	require.NotNil(t, thumbs)
	assert.Equal(t, float64(2), thumbs["count"])
	assert.Equal(t, true, thumbs["me"])
	assert.NotContains(t, thumbs, "users")

	refused := enforcedReactionRequest(t, ts, member, messageID, "❤️")
	require.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())

	removed := enforcedReactionRequest(t, ts, member, messageID, "👍")
	require.Equal(t, http.StatusOK, removed.Code, removed.Body.String())
	var removeBody map[string]any
	testhelpers.ParseJSON(t, removed, &removeBody)
	assert.Equal(t, "removed", removeBody["action"])
}

func TestCollectionReviewDMReactionOverflowPagingPinAndToggle(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review_dm_reaction_owner")
	peer := ts.CreateTestUser(t, "review_dm_reaction_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
	var messageID string
	err := ts.DB.QueryRow(`
		INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version)
		VALUES (gen_random_uuid(), $1, $2, 'review overflow', 'user', 1)
		RETURNING id`, conversationID, owner.ID).Scan(&messageID)
	require.NoError(t, err)
	emojis := []string{"😀", "😁", "😂", "😃", "😄", "😅", "😆", "😇", "😉", "😊", "🙂", "🙃", "😍", "😘", "😎", "🤓", "🤖", "🎉", "🔥", "👍", "❤️"}
	for _, emoji := range emojis {
		_, err := ts.DB.Exec(`INSERT INTO dm_message_reactions (id, message_id, user_id, emoji) VALUES (gen_random_uuid(), $1, $2, $3)`, messageID, owner.ID, emoji)
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`UPDATE dm_messages SET pinned_at = NOW(), pinned_by = $1 WHERE id = $2`, owner.ID, messageID)
	require.NoError(t, err)

	first := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&limit=20", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	var reactionPage struct {
		Reactions  []map[string]any `json:"reactions"`
		NextCursor *string          `json:"next_cursor"`
	}
	testhelpers.ParseJSON(t, first, &reactionPage)
	require.Len(t, reactionPage.Reactions, 20)
	require.NotNil(t, reactionPage.NextCursor)
	for _, reaction := range reactionPage.Reactions {
		assert.Equal(t, float64(1), reaction["count"])
		assert.Equal(t, true, reaction["me"])
		assert.NotContains(t, reaction, "users")
	}

	last := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&cursor="+url.QueryEscape(*reactionPage.NextCursor), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, last.Code, last.Body.String())
	testhelpers.ParseJSON(t, last, &reactionPage)
	assert.Len(t, reactionPage.Reactions, 1)
	assert.Nil(t, reactionPage.NextCursor)

	pins := ts.DoRequest(http.MethodGet, "/api/v1/channels/"+conversationID+"/pins?reaction_summary=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, pins.Code, pins.Body.String())
	var pinBody struct {
		Pinned []map[string]any `json:"pinned_messages"`
	}
	testhelpers.ParseJSON(t, pins, &pinBody)
	require.Len(t, pinBody.Pinned, 1)
	assert.Len(t, testhelpers.JSONField[[]interface{}](t, pinBody.Pinned[0], "reactions"), 20)
	assert.NotEmpty(t, pinBody.Pinned[0]["reactions_next_cursor"])

	toggle := ts.DoRequest(http.MethodPut, reactURL(messageID)+"?reaction_summary=v1", emojiBody("🤯"), testhelpers.AuthHeaders(peer.AccessToken))
	require.Equal(t, http.StatusOK, toggle.Code, toggle.Body.String())
	var toggleBody map[string]any
	testhelpers.ParseJSON(t, toggle, &toggleBody)
	summary := testhelpers.JSONField[map[string]any](t, toggleBody, "reaction")
	assert.Equal(t, "🤯", summary["emoji"])
	assert.Equal(t, float64(1), summary["count"])
	assert.Equal(t, true, summary["me"])
	assert.NotContains(t, summary, "users")
}

func TestCollectionReviewDMReactorPageScopesCursorAndFailsClosed(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review_dm_reactors_owner")
	peer := ts.CreateTestUser(t, "review_dm_reactors_peer")
	outsider := ts.CreateTestUser(t, "review_dm_reactors_outsider")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
	var messageID string
	err := ts.DB.QueryRow(`
		INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version)
		VALUES (gen_random_uuid(), $1, $2, 'reactor page', 'user', 1)
		RETURNING id`, conversationID, owner.ID).Scan(&messageID)
	require.NoError(t, err)
	for _, reactor := range []testhelpers.TestUser{owner, peer} {
		response := ts.DoRequest(http.MethodPut, reactURL(messageID), emojiBody("👍"), testhelpers.AuthHeaders(reactor.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	}

	first := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&view=users&emoji="+url.QueryEscape("👍")+"&limit=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	var page struct {
		Users []struct {
			UserID string `json:"user_id"`
		} `json:"users"`
		NextCursor *string `json:"next_cursor"`
	}
	testhelpers.ParseJSON(t, first, &page)
	require.Len(t, page.Users, 1)
	require.NotNil(t, page.NextCursor)
	assert.Contains(t, []string{owner.ID, peer.ID}, page.Users[0].UserID)
	firstUserID := page.Users[0].UserID
	cursor := *page.NextCursor

	second := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&view=users&emoji="+url.QueryEscape("👍")+"&limit=1&cursor="+url.QueryEscape(cursor), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, second.Code, second.Body.String())
	testhelpers.ParseJSON(t, second, &page)
	require.Len(t, page.Users, 1)
	assert.Contains(t, []string{owner.ID, peer.ID}, page.Users[0].UserID)
	assert.NotEqual(t, firstUserID, page.Users[0].UserID)
	assert.Nil(t, page.NextCursor)

	for _, path := range []string{
		reactURL(messageID) + "?page=v1&view=users&emoji=&limit=1",
		reactURL(messageID) + "?page=v1&view=users&emoji=" + url.QueryEscape("❤️") + "&limit=1&cursor=" + url.QueryEscape(cursor),
	} {
		response := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	}

	unavailable := ts.DoRequest(http.MethodGet, reactURL(messageID)+"?page=v1&view=users&emoji="+url.QueryEscape("👍"), nil, testhelpers.AuthHeaders(outsider.AccessToken))
	assert.Equal(t, http.StatusNotFound, unavailable.Code, unavailable.Body.String())
}
