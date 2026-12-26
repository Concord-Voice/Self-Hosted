package messages_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedHistoryGateFixture(t *testing.T, channelType string) (*testhelpers.TestServer, testhelpers.TestUser, testhelpers.TestUser, string, string) {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "histowner")
	member := ts.CreateTestUser(t, "histmember")
	serverID := ts.CreateTestServer(t, owner.ID, "History Gate Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	var channelID string
	if channelType == "text" {
		channelID = ts.CreateTestChannel(t, serverID, "hist-ch")
	} else {
		channelID = uuid.NewString()
		_, err := ts.DB.Exec(
			`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'hist-ch', $3)`,
			channelID, serverID, channelType,
		)
		require.NoError(t, err)
	}
	return ts, owner, member, serverID, channelID
}

func readHistoryRoutes(channelID string) []string {
	return []string{
		"/api/v1/channels/" + channelID + "/messages",
		"/api/v1/channels/" + channelID + "/messages/bulk",
		"/api/v1/channels/" + channelID + "/pins",
	}
}

func TestHistoryViewGate_ViewDenyForbidden(t *testing.T) {
	ts, _, member, serverID, channelID := seedHistoryGateFixture(t, "text")
	ts.CreateChannelOverride(t, channelID, "user", member.ID, 0, int64(rbac.PermViewTextChannels))

	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	effective, err := resolver.ResolveEffectivePermissionsUncached(t.Context(), serverID, member.ID, channelID)
	require.NoError(t, err)
	require.True(t, effective.Has(rbac.PermReadMessageHistory))
	require.False(t, effective.Has(rbac.PermViewTextChannels))

	for _, path := range readHistoryRoutes(channelID) {
		resp := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(member.AccessToken))
		assert.Equal(t, http.StatusForbidden, resp.Code, "expected 403 on %s when VIEW is denied", path)
	}
}

func TestHistoryViewGate_ReadHistoryDenyForbidden(t *testing.T) {
	ts, _, member, serverID, channelID := seedHistoryGateFixture(t, "text")
	ts.CreateChannelOverride(t, channelID, "user", member.ID, 0, int64(rbac.PermReadMessageHistory))

	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	effective, err := resolver.ResolveEffectivePermissionsUncached(t.Context(), serverID, member.ID, channelID)
	require.NoError(t, err)
	require.True(t, effective.Has(rbac.PermViewTextChannels))
	require.False(t, effective.Has(rbac.PermReadMessageHistory))

	for _, path := range readHistoryRoutes(channelID) {
		resp := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(member.AccessToken))
		assert.Equal(t, http.StatusForbidden, resp.Code, "expected 403 on %s when ReadMessageHistory is denied", path)
	}
}

func TestHistoryViewGate_UnknownTypeForbiddenForOwner(t *testing.T) {
	ts, owner, member, serverID, channelID := seedHistoryGateFixture(t, "stage")
	admin := ts.CreateTestUser(t, "histadmin")
	ts.AddMemberToServer(t, serverID, admin.ID, "member")
	adminRoleID := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO roles (id, server_id, name, permissions, is_default) VALUES ($1, $2, 'stage-admin', $3, FALSE)`,
		adminRoleID, serverID, int64(rbac.PermAdministrator),
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
		serverID, admin.ID, adminRoleID,
	)
	require.NoError(t, err)

	for _, actor := range []testhelpers.TestUser{member, admin, owner} {
		for _, path := range readHistoryRoutes(channelID) {
			resp := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(actor.AccessToken))
			assert.Equal(t, http.StatusForbidden, resp.Code, "expected 403 on %s for unknown channel type", path)
		}
	}
}

func TestHistoryViewGate_LinkedVoiceChatViewDenyForbidden(t *testing.T) {
	ts, _, member, serverID, voiceID := seedHistoryGateFixture(t, "voice")
	linkedChatID := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id) VALUES ($1, $2, 'voice-chat', 'text', $3)`,
		linkedChatID, serverID, voiceID,
	)
	require.NoError(t, err)
	ts.CreateChannelOverride(t, voiceID, "user", member.ID, 0, int64(rbac.PermViewVoiceChannels))

	for _, path := range readHistoryRoutes(linkedChatID) {
		resp := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(member.AccessToken))
		assert.Equal(t, http.StatusForbidden, resp.Code, "expected 403 on linked chat %s when voice VIEW is denied", path)
	}
}

func TestHistoryViewGate_ViewerAllowed(t *testing.T) {
	ts, _, member, _, channelID := seedHistoryGateFixture(t, "text")

	for _, path := range readHistoryRoutes(channelID) {
		resp := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(member.AccessToken))
		assert.Equal(t, http.StatusOK, resp.Code, "expected 200 on %s for permitted viewer", path)
	}
}
