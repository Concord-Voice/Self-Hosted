package dm_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectionReviewConversationPageIncludesPersonalThreadAndExcludesHiddenConversation(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "collection_review_personal_owner")
	peer := ts.CreateTestUser(t, "collection_review_personal_peer")

	personal := ts.DoRequest(http.MethodPost, pathDMConversations+pathPersonal, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, personal.Code, personal.Body.String())
	var personalBody struct {
		Conversation struct {
			ID         string `json:"id"`
			IsPersonal bool   `json:"is_personal"`
		} `json:"conversation"`
	}
	testhelpers.ParseJSON(t, personal, &personalBody)
	require.True(t, personalBody.Conversation.IsPersonal)
	require.NotEmpty(t, personalBody.Conversation.ID)

	visibleID := ts.CreateDMConversation(t, owner.ID, peer.ID)
	hiddenPeer := ts.CreateTestUser(t, "collection_review_hidden_peer")
	hiddenID := ts.CreateDMConversation(t, owner.ID, hiddenPeer.ID)
	_, err := ts.DB.Exec(`UPDATE dm_participants SET hidden_at = clock_timestamp() WHERE conversation_id = $1 AND user_id = $2`, hiddenID, owner.ID)
	require.NoError(t, err)

	first := getConversationPage(t, ts, owner, "?page=v1&limit=1")
	require.Len(t, first.Conversations, 1)
	require.NotNil(t, first.NextCursor)
	second := getConversationPage(t, ts, owner, "?page=v1&limit=1&cursor="+url.QueryEscape(*first.NextCursor))
	require.Len(t, second.Conversations, 1)
	assert.Nil(t, second.NextCursor)

	seen := map[string]bool{
		first.Conversations[0].ID:  true,
		second.Conversations[0].ID: true,
	}
	assert.True(t, seen[personalBody.Conversation.ID], "personal thread stays visible in the negotiated page")
	assert.True(t, seen[visibleID])
	assert.False(t, seen[hiddenID], "hidden memberships stay absent from selection and hydration")
}

func TestCollectionReviewConversationPageRejectsMalformedCursorWithoutDetails(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "collection_review_invalid_cursor")

	response := ts.DoRequest(http.MethodGet, pathDMConversations+"?page=v1&cursor=not-a-cursor", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	assert.NotContains(t, response.Body.String(), "\"conversations\"")
}

func TestCollectionReviewConversationPageQueryFailureReturnsNoConversationDetails(t *testing.T) {
	hook, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	owner := ts.CreateTestUser(t, "collection_review_query_failure")
	peer := ts.CreateTestUser(t, "collection_review_query_failure_peer")
	ts.CreateDMConversation(t, owner.ID, peer.ID)

	hook.Arm([]string{"SELECT dc.id, COALESCE(dm.created_at, dc.created_at) AS sort_time"}, nil, stmthook.ErrInjected)
	response := ts.DoRequest(http.MethodGet, pathDMConversations+"?page=v1&limit=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	assert.NotContains(t, response.Body.String(), "\"conversations\"")
	assert.Contains(t, response.Body.String(), "Failed to fetch conversations")
}

func TestCollectionReviewConversationPageFailsClosedWhenVisibilityChangesBeforeHydration(t *testing.T) {
	hook, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	owner := ts.CreateTestUser(t, "collection_review_hydration_owner")
	peer := ts.CreateTestUser(t, "collection_review_hydration_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)

	fired := false
	hook.Arm(
		[]string{
			"SELECT dc.id, COALESCE(dm.created_at, dc.created_at) AS sort_time",
			"SELECT dc.id, dc.is_group, dc.is_personal, dc.name, dc.icon_url, dc.created_by",
		},
		func() error {
			fired = true
			_, err := ts.DB.Exec(`UPDATE dm_participants SET hidden_at = clock_timestamp() WHERE conversation_id = $1 AND user_id = $2`, conversationID, owner.ID)
			return err
		},
		nil,
	)

	response := ts.DoRequest(http.MethodGet, pathDMConversations+"?page=v1&limit=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	assert.True(t, fired)
	assert.NotContains(t, response.Body.String(), conversationID)
	assert.NotContains(t, response.Body.String(), "\"conversations\"")
}

func TestCollectionReviewConversationEmptyInboxHasConsistentLegacyAndNegotiatedResponses(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "collection_review_empty_inbox")

	for _, query := range []string{"", "?page=v1&limit=2"} {
		response := ts.DoRequest(http.MethodGet, pathDMConversations+query, nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body conversationPageResponse
		testhelpers.ParseJSON(t, response, &body)
		assert.Empty(t, body.Conversations)
		assert.Nil(t, body.NextCursor)
	}
}

func TestCollectionReviewConversationPageHydrationFailureReturnsNoPartialData(t *testing.T) {
	hook, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	owner := ts.CreateTestUser(t, "collection_review_hydration_fault_owner")
	peer := ts.CreateTestUser(t, "collection_review_hydration_fault_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)

	hook.Arm([]string{
		"SELECT dc.id, COALESCE(dm.created_at, dc.created_at) AS sort_time",
		"SELECT dc.id, dc.is_group, dc.is_personal, dc.name, dc.icon_url, dc.created_by",
	}, nil, stmthook.ErrInjected)
	response := ts.DoRequest(http.MethodGet, pathDMConversations+"?page=v1&limit=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	assert.NotContains(t, response.Body.String(), conversationID)
	assert.NotContains(t, response.Body.String(), "\"conversations\"")
	assert.Contains(t, response.Body.String(), "Failed to fetch conversations")
}

func TestCollectionReviewLegacyConversationParticipantFailureReturnsNoPartialData(t *testing.T) {
	hook, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	owner := ts.CreateTestUser(t, "collection_review_participant_fault_owner")
	peer := ts.CreateTestUser(t, "collection_review_participant_fault_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)

	hook.Arm([]string{"SELECT dp.conversation_id, u.id, u.username"}, nil, stmthook.ErrInjected)
	response := ts.DoRequest(http.MethodGet, pathDMConversations, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	assert.NotContains(t, response.Body.String(), conversationID)
	assert.NotContains(t, response.Body.String(), "\"conversations\"")
	assert.Contains(t, response.Body.String(), "Failed to fetch conversations")
}

func TestCollectionReviewNegotiatedDMReactionFailureReturnsNoMessagePayload(t *testing.T) {
	hook, routerDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, routerDB)
	owner := ts.CreateTestUser(t, "collection_review_reaction_fault_owner")
	peer := ts.CreateTestUser(t, "collection_review_reaction_fault_peer")
	conversationID := ts.CreateDMConversation(t, owner.ID, peer.ID)
	messageID := insertDMMessage(t, ts, conversationID, owner.ID, "reaction summary failure")

	hook.Arm([]string{"WITH grouped AS ("}, nil, stmthook.ErrInjected)
	response := ts.DoRequest(http.MethodGet, pathDMConversationsPrefix+conversationID+"/messages?reaction_summary=v1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	assert.NotContains(t, response.Body.String(), messageID)
	assert.NotContains(t, response.Body.String(), "\"messages\"")
	assert.Contains(t, response.Body.String(), "Failed to fetch reactions")
}
