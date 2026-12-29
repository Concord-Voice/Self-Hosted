package channels_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnreadCountsHideErasureHistoryItemWithoutReaderGrant(t *testing.T) {
	ts := setupTS(t)
	author := ts.CreateTestUser(t, "history-unread-author")
	later := ts.CreateTestUser(t, "history-unread-later")
	serverID := ts.CreateTestServer(t, author.ID, "History unread server")
	ts.AddMemberToServer(t, serverID, later.ID, roleMember)
	channelID := ts.CreateTestChannel(t, serverID, "history-unread")
	messageID := ts.CreateTestMessage(t, channelID, author, testhelpers.ValidCiphertext())

	operationID := uuid.New()
	digest := sha256.Sum256([]byte(operationID.String()))
	_, err := ts.DB.Exec(`INSERT INTO erasure_history_tracking(id) VALUES(true)`)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO erasure_history_operations
			(operation_id, subject_id, family_id, binding, nonce, action,
			 review_revision, scope_revision, capability_version, disclosure_version,
			 manifest, receipt_digest, state, expires_at, receipt_expires_at, admitted_at)
		VALUES ($1, $2, $3, $4, $5, 'keep_eligible', 'review', 'scope', '2', 'test',
			'{}'::jsonb, $6, 'erasure_in_progress', $7, $7, NOW())`,
		operationID, author.ID, uuid.New(), make([]byte, 32), uuid.New(), digest[:], time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO erasure_history_items (operation_id, kind, item_id, context_id, server_id, authored)
		VALUES ($1, 'channel', $2, $3, $4, TRUE)`, operationID, messageID, channelID, serverID)
	require.NoError(t, err)

	counts := ts.DoRequest(http.MethodGet, pathServersPrefix+serverID+"/unread", nil,
		testhelpers.AuthHeaders(later.AccessToken))
	require.Equal(t, http.StatusOK, counts.Code, counts.Body.String())
	var countBody struct {
		Unreads []struct {
			ChannelID string `json:"channel_id"`
			Unread    int    `json:"unread_count"`
		} `json:"unreads"`
	}
	require.NoError(t, json.Unmarshal(counts.Body.Bytes(), &countBody))
	require.Len(t, countBody.Unreads, 1)
	assert.Equal(t, channelID, countBody.Unreads[0].ChannelID)
	assert.Zero(t, countBody.Unreads[0].Unread,
		"historical item without a reader grant must not raise unread count")

	channelIDs, serverIDs := serverUnreadStatus(t, ts, later)
	assert.Empty(t, channelIDs)
	assert.Empty(t, serverIDs)

	_, err = ts.DB.Exec(`INSERT INTO erasure_history_reader_grants(operation_id,kind,item_id,viewer_id)
        VALUES($1,'channel',$2,$3)`, operationID, messageID, later.ID)
	require.NoError(t, err)
	channelIDs, serverIDs = serverUnreadStatus(t, ts, later)
	assert.Contains(t, channelIDs, channelID)
	assert.Contains(t, serverIDs, serverID)
}
