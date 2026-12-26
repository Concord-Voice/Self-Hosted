package messages_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Last Server Activity covers committed messages in server channels only. A DM
// must never leak into a server-scoped moderation aggregate.
func TestSendMessage_RecordsOnlyServerActivity(t *testing.T) {
	ts := setupTS(t)
	author := ts.CreateTestUser(t, "activity-author")
	serverID := ts.CreateTestServer(t, author.ID, "Activity Server")
	serverChannelID := ts.CreateTestChannel(t, serverID, "general")

	serverResponse := ts.DoRequest(http.MethodPost, "/api/v1/messages", map[string]any{
		"channel_id":  serverChannelID,
		"content":     testhelpers.ValidCiphertext(),
		"key_version": 1,
	}, testhelpers.AuthHeaders(author.AccessToken))
	require.Equal(t, http.StatusCreated, serverResponse.Code, serverResponse.Body.String())

	var records int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM server_member_activity WHERE server_id=$1 AND user_id=$2 AND last_server_activity_at IS NOT NULL`, serverID, author.ID).Scan(&records))
	assert.Equal(t, 1, records, "a committed server-channel message records aggregate activity")

	// DM message delivery has no POST route in this control plane. The canonical
	// persisted-DM fixture is used here to ensure that a DM row cannot alter the
	// server aggregate through a shared write hook.
	var beforeDM string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, author.ID).Scan(&beforeDM))
	peer := ts.CreateTestUser(t, "activity-dm-peer")
	conversationID := ts.CreateDMConversation(t, author.ID, peer.ID)
	insertDMMessageDirect(t, ts, conversationID, author.ID, testhelpers.ValidCiphertext())
	var afterDM string
	require.NoError(t, ts.DB.QueryRow(`SELECT last_server_activity_at::text FROM server_member_activity WHERE server_id=$1 AND user_id=$2`, serverID, author.ID).Scan(&afterDM))
	assert.Equal(t, beforeDM, afterDM, "a DM message must not update Last Server Activity")

}
