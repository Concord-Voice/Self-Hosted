package members_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListChannelMembers_InvalidUUID(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cminvalid")

	w := ts.DoRequest("GET", "/api/v1/channels/not-a-uuid/members", nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestListChannelMembers_NotFoundAndNonMemberReturnIdentical404(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cm404owner")
	outsider := ts.CreateTestUser(t, "cm404out")
	serverID := ts.CreateTestServer(t, owner.ID, "CM 404 Server")
	channelID := ts.CreateTestChannel(t, serverID, "secret")

	missingResp := ts.DoRequest("GET", "/api/v1/channels/00000000-0000-0000-0000-000000000001/members", nil, testhelpers.AuthHeaders(owner.AccessToken))
	outsiderResp := ts.DoRequest("GET", "/api/v1/channels/"+channelID+"/members", nil, testhelpers.AuthHeaders(outsider.AccessToken))

	assert.Equal(t, http.StatusNotFound, missingResp.Code)
	assert.Equal(t, http.StatusNotFound, outsiderResp.Code)
	assert.Equal(t, missingResp.Body.String(), outsiderResp.Body.String())
}

func TestListChannelMembers_RespectsSBACOverridesAndAntiOracle(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cmowner")
	allowed := ts.CreateTestUser(t, "cmallowed")
	denied := ts.CreateTestUser(t, "cmdenied")
	serverID := ts.CreateTestServer(t, owner.ID, "SBAC Member Server")
	ts.AddMemberToServer(t, serverID, allowed.ID, "member")
	ts.AddMemberToServer(t, serverID, denied.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "restricted")

	// Grant default role ViewTextChannels so baseline visibility is clear.
	var defaultRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`,
		serverID,
	).Scan(&defaultRoleID))
	_, err := ts.DB.Exec(
		`UPDATE roles SET permissions = $1 WHERE id = $2`,
		int64(rbac.PermViewTextChannels), defaultRoleID,
	)
	require.NoError(t, err)

	// Deny the `denied` user via SBAC channel override.
	_, err = ts.DB.Exec(`
		INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
		VALUES ($1, 'user', $2, 0, $3)
	`, channelID, denied.ID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)

	// Owner sees owner + allowed, never denied.
	ownerResp := ts.DoRequest("GET", "/api/v1/channels/"+channelID+"/members", nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusOK, ownerResp.Code)
	var ownerBody struct {
		Members []struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
		} `json:"members"`
	}
	testhelpers.ParseJSON(t, ownerResp, &ownerBody)
	ids := make([]string, 0, len(ownerBody.Members))
	for _, m := range ownerBody.Members {
		ids = append(ids, m.UserID)
	}
	assert.ElementsMatch(t, []string{owner.ID, allowed.ID}, ids)

	// Allowed viewer also sees only owner + allowed, and owner's role is masked.
	allowedResp := ts.DoRequest("GET", "/api/v1/channels/"+channelID+"/members", nil, testhelpers.AuthHeaders(allowed.AccessToken))
	assert.Equal(t, http.StatusOK, allowedResp.Code)
	var allowedBody struct {
		Members []struct {
			UserID string `json:"user_id"`
			Role   string `json:"role"`
		} `json:"members"`
	}
	testhelpers.ParseJSON(t, allowedResp, &allowedBody)
	require.Len(t, allowedBody.Members, 2)
	for _, m := range allowedBody.Members {
		if m.UserID == owner.ID {
			assert.NotEqual(t, "owner", m.Role, "owner role must be masked for non-owner viewers")
		}
	}

	// Denied member receives the exact same 404 body as a nonexistent channel.
	deniedResp := ts.DoRequest("GET", "/api/v1/channels/"+channelID+"/members", nil, testhelpers.AuthHeaders(denied.AccessToken))
	missingResp := ts.DoRequest("GET", "/api/v1/channels/00000000-0000-0000-0000-000000000001/members", nil, testhelpers.AuthHeaders(denied.AccessToken))
	assert.Equal(t, http.StatusNotFound, deniedResp.Code)
	assert.Equal(t, missingResp.Body.String(), deniedResp.Body.String())
}

func TestListChannelMembers_LinkedVoiceChatUsesVoiceAuthority(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "cmvoiceowner")
	viewer := ts.CreateTestUser(t, "cmvoiceview")
	blocked := ts.CreateTestUser(t, "cmvoiceblock")
	serverID := ts.CreateTestServer(t, owner.ID, "Linked Voice Server")
	ts.AddMemberToServer(t, serverID, viewer.ID, "member")
	ts.AddMemberToServer(t, serverID, blocked.ID, "member")

	var voiceID string
	err := ts.DB.QueryRow(`
		INSERT INTO channels (server_id, name, type)
		VALUES ($1, 'lounge', 'voice')
		RETURNING id
	`, serverID).Scan(&voiceID)
	require.NoError(t, err)
	var chatID string
	err = ts.DB.QueryRow(`
		INSERT INTO channels (server_id, name, type, linked_voice_channel_id)
		VALUES ($1, 'lounge-chat', 'text', $2)
		RETURNING id
	`, serverID, voiceID).Scan(&chatID)
	require.NoError(t, err)

	var defaultRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`,
		serverID,
	).Scan(&defaultRoleID))
	_, err = ts.DB.Exec(
		`UPDATE roles SET permissions = $1 WHERE id = $2`,
		int64(rbac.PermViewVoiceChannels|rbac.PermViewTextChannels), defaultRoleID,
	)
	require.NoError(t, err)

	// Deny blocked user on the parent voice channel.
	_, err = ts.DB.Exec(`
		INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
		VALUES ($1, 'user', $2, 0, $3)
	`, voiceID, blocked.ID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)

	resp := ts.DoRequest("GET", "/api/v1/channels/"+chatID+"/members", nil, testhelpers.AuthHeaders(viewer.AccessToken))
	assert.Equal(t, http.StatusOK, resp.Code)
	var body struct {
		Members []struct {
			UserID string `json:"user_id"`
		} `json:"members"`
	}
	testhelpers.ParseJSON(t, resp, &body)
	ids := make([]string, 0, len(body.Members))
	for _, m := range body.Members {
		ids = append(ids, m.UserID)
	}
	assert.ElementsMatch(t, []string{owner.ID, viewer.ID}, ids)
}
