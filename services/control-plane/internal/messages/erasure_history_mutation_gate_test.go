package messages_test

import (
	"crypto/sha256"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func admitHistoryItemWithoutGrant(t *testing.T, ts *testhelpers.TestServer, subjectID, kind, messageID, pinnedID, contextID, serverID string) {
	t.Helper()
	_, err := ts.DB.Exec(`INSERT INTO erasure_history_tracking(id) VALUES(true) ON CONFLICT DO NOTHING`)
	require.NoError(t, err)
	op := uuid.New()
	digest := sha256.Sum256([]byte(op.String()))
	_, err = ts.DB.Exec(`INSERT INTO erasure_history_operations (operation_id, subject_id, family_id, binding, nonce, action, review_revision, scope_revision, capability_version, disclosure_version, manifest, receipt_digest, state, expires_at, receipt_expires_at, admitted_at) VALUES ($1,$2,$3,$4,$5,'keep_eligible','review','scope','2','test','{}'::jsonb,$6,'erasure_in_progress',$7,$7,NOW())`, op, subjectID, uuid.New(), make([]byte, 32), uuid.New(), digest[:], time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO erasure_history_items (operation_id, kind, item_id, context_id, server_id, authored) VALUES ($1,$2,$3,$4,NULLIF($5,'')::uuid,TRUE),
    ($1,$2,$6,$4,NULLIF($5,'')::uuid,TRUE)`, op, kind, messageID, contextID, serverID, pinnedID)
	require.NoError(t, err)
}

func checkHistoricalMutationDenials(t *testing.T, ts *testhelpers.TestServer, later testhelpers.TestUser, messageID, pinnedID, kind string) {
	t.Helper()
	for _, tc := range []struct {
		name, method, path string
		body               any
	}{
		{"reaction write", http.MethodPut, reactURL(messageID), emojiBody("👍")},
		{"reaction read", http.MethodGet, reactURL(messageID), nil},
		{"reaction summaries", http.MethodGet, reactURL(messageID) + "?page=v1", nil},
		{"reactor list", http.MethodGet, reactURL(messageID) + "?page=v1&view=users&emoji=ok", nil},
		{"pin", http.MethodPost, pinAPIMsg + messageID + pinPath, nil},
		{"unpin", http.MethodDelete, pinAPIMsg + pinnedID + pinPath, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := ts.DoRequest(tc.method, tc.path, tc.body, testhelpers.AuthHeaders(later.AccessToken))
			assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		})
	}
	query := `SELECT (SELECT pinned_at FROM messages WHERE id=$1),
        (SELECT pinned_at FROM messages WHERE id=$2),
        (SELECT count(*) FROM message_reactions WHERE message_id=$1)`
	if kind == "dm" {
		query = `SELECT (SELECT pinned_at FROM dm_messages WHERE id=$1),
        (SELECT pinned_at FROM dm_messages WHERE id=$2),
        (SELECT count(*) FROM dm_message_reactions WHERE message_id=$1)`
	}
	var unpinned, pinned sql.NullTime
	var reactions int
	require.NoError(t, ts.DB.QueryRow(query, messageID, pinnedID).Scan(&unpinned, &pinned, &reactions))
	assert.False(t, unpinned.Valid)
	assert.True(t, pinned.Valid)
	assert.Zero(t, reactions)
}

func TestChannelMutationRejectsErasureHistoryItemWithoutReaderGrant(t *testing.T) {
	ts := setupTS(t)
	author := ts.CreateTestUser(t, "gatechannel")
	later := ts.CreateTestUser(t, "gatelater")
	serverID := ts.CreateTestServer(t, later.ID, "History channel")
	ts.AddMemberToServer(t, serverID, author.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "history")
	messageID := ts.CreateTestMessage(t, channelID, author, testContent)
	pinnedID := ts.CreateTestMessage(t, channelID, author, testContent)
	w := ts.DoRequest(http.MethodPost, pinAPIMsg+pinnedID+pinPath, nil, testhelpers.AuthHeaders(later.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	admitHistoryItemWithoutGrant(t, ts, author.ID, "channel", messageID, pinnedID, channelID, serverID)
	checkHistoricalMutationDenials(t, ts, later, messageID, pinnedID, "channel")
}

func TestDMMutationRejectsErasureHistoryItemWithoutReaderGrant(t *testing.T) {
	ts := setupTS(t)
	author := ts.CreateTestUser(t, "gatedm")
	later := ts.CreateTestUser(t, "gatedmlater")
	conversationID := ts.CreateDMConversation(t, author.ID, later.ID)
	messageID := insertDMMessageDirect(t, ts, conversationID, author.ID, testContent)
	pinnedID := insertDMMessageDirect(t, ts, conversationID, author.ID, testContent)
	w := ts.DoRequest(http.MethodPost, pinAPIMsg+pinnedID+pinPath, nil, testhelpers.AuthHeaders(later.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	admitHistoryItemWithoutGrant(t, ts, author.ID, "dm", messageID, pinnedID, conversationID, "")
	checkHistoricalMutationDenials(t, ts, later, messageID, pinnedID, "dm")
}
