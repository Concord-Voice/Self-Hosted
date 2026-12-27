package dm_test

import (
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func admitDMHistoryItem(t *testing.T, ts *testhelpers.TestServer, authorID, conversationID, messageID string, action string, viewers ...string) {
	t.Helper()
	operationID := uuid.New()
	familyID := uuid.New()
	nonce := uuid.New()
	binding := make([]byte, 32)
	digest := sha256.Sum256([]byte(operationID.String()))
	_, err := ts.DB.Exec(`INSERT INTO erasure_history_tracking (id) VALUES (TRUE) ON CONFLICT DO NOTHING`)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO erasure_history_operations
		(operation_id, subject_id, family_id, binding, nonce, action, review_revision, scope_revision, capability_version, disclosure_version, manifest, receipt_digest, state, expires_at, receipt_expires_at, admitted_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'review', 'scope', '2', 'test', '{}'::jsonb, $7, 'erasure_in_progress', $8, $8, NOW())`,
		operationID, authorID, familyID, binding, nonce, action, digest[:], time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO erasure_history_items (operation_id, kind, item_id, context_id, epoch, authored) VALUES ($1, 'dm', $2, $3, 1, TRUE)`, operationID, messageID, conversationID)
	require.NoError(t, err)
	for _, viewerID := range viewers {
		_, err = ts.DB.Exec(`INSERT INTO erasure_history_reader_grants (operation_id, kind, item_id, viewer_id) VALUES ($1, 'dm', $2, $3)`, operationID, messageID, viewerID)
		require.NoError(t, err)
	}
}

func historyMessages(t *testing.T, ts *testhelpers.TestServer, token, conversationID string) []interface{} {
	t.Helper()
	w := ts.DoRequest("GET", pathDMConversationsPrefix+conversationID+pathMessages, nil, testhelpers.AuthHeaders(token))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	return testhelpers.JSONField[[]interface{}](t, body, "messages")
}

func TestGetMessages_ErasureHistoryKeepsCiphertextWithoutDeletedAuthorIdentity(t *testing.T) {
	ts := setupTS(t)
	author := ts.CreateTestUser(t, "history-author")
	peer := ts.CreateTestUser(t, "history-peer")
	later := ts.CreateTestUser(t, "history-later")
	ts.CreateFriendship(t, author.ID, peer.ID, statusAccepted)
	conversationID := ts.CreateDMConversation(t, author.ID, peer.ID)
	messageID := insertDMMessage(t, ts, conversationID, author.ID, "original-ciphertext")
	admitDMHistoryItem(t, ts, author.ID, conversationID, messageID, "keep_eligible", peer.ID)
	_, err := ts.DB.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, conversationID, later.ID)
	require.NoError(t, err)

	messages := historyMessages(t, ts, peer.AccessToken, conversationID)
	require.Len(t, messages, 1)
	message := testhelpers.JSONElem[map[string]interface{}](t, messages, 0)
	assert.Equal(t, "original-ciphertext", message["content"])
	assert.Equal(t, true, message["author_deleted"])
	_, hasUserID := message["user_id"]
	_, hasUsername := message["username"]
	assert.False(t, hasUserID, "a departed author has no live profile identifier")
	assert.False(t, hasUsername, "a departed author has no profile affordance")

	assert.Empty(t, historyMessages(t, ts, later.AccessToken, conversationID), "a later participant cannot manufacture historical entitlement")
	for _, tc := range []struct {
		viewer testhelpers.TestUser
		unread int
	}{{peer, 1}, {later, 0}} {
		page := getConversationPage(t, ts, tc.viewer, "?page=v1&limit=1")
		require.Len(t, page.Conversations, 1)
		assert.Equal(t, tc.unread, page.Conversations[0].UnreadCount)
	}
	for _, endpoint := range []string{"list", "paged", "single"} {
		preview := dmLastMessageJSON(t, ts, peer.AccessToken, conversationID, endpoint)
		require.NotNil(t, preview, endpoint)
		assert.Equal(t, "original-ciphertext", preview["content"], endpoint)
		assert.Equal(t, true, preview["author_deleted"], endpoint)
		assert.NotContains(t, preview, "user_id", endpoint)
		assert.Nil(t, dmLastMessageJSON(t, ts, later.AccessToken, conversationID, endpoint), endpoint)
	}
}

func TestGetMessages_ErasureHistoryPurgeDeniesAuthoredCiphertext(t *testing.T) {
	ts := setupTS(t)
	author := ts.CreateTestUser(t, "history-purge-author")
	peer := ts.CreateTestUser(t, "history-purge-peer")
	ts.CreateFriendship(t, author.ID, peer.ID, statusAccepted)
	conversationID := ts.CreateDMConversation(t, author.ID, peer.ID)
	messageID := insertDMMessage(t, ts, conversationID, author.ID, "purged-ciphertext")
	admitDMHistoryItem(t, ts, author.ID, conversationID, messageID, "purge_authored", peer.ID)

	assert.Empty(t, historyMessages(t, ts, peer.AccessToken, conversationID), "purge action denies every viewer the authored item")
	for _, endpoint := range []string{"list", "paged", "single"} {
		assert.Nil(t, dmLastMessageJSON(t, ts, peer.AccessToken, conversationID, endpoint), endpoint)
	}
}
