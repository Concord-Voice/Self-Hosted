package messages_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedReactionMessage(t *testing.T, ts *testhelpers.TestServer, channelID string, author testhelpers.TestUser) string {
	t.Helper()
	msgID := ts.CreateTestMessage(t, channelID, author, testhelpers.ValidCiphertext())
	_, err := ts.DB.Exec(
		`INSERT INTO message_reactions (message_id, user_id, emoji) VALUES ($1, $2, '👍')`,
		msgID, author.ID,
	)
	require.NoError(t, err)
	return msgID
}

func TestReactionsViewGate_ViewDenyForbidden(t *testing.T) {
	ts, owner, member, serverID, channelID := seedHistoryGateFixture(t, "text")
	msgID := seedReactionMessage(t, ts, channelID, owner)
	ts.CreateChannelOverride(t, channelID, "user", member.ID, 0, int64(rbac.PermViewTextChannels))

	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	effective, err := resolver.ResolveEffectivePermissionsUncached(t.Context(), serverID, member.ID, channelID)
	require.NoError(t, err)
	require.True(t, effective.Has(rbac.PermReadMessageHistory))
	require.False(t, effective.Has(rbac.PermViewTextChannels))

	resp := ts.DoRequest(http.MethodGet, "/api/v1/messages/"+msgID+"/reactions", nil, testhelpers.AuthHeaders(member.AccessToken))
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.NotContains(t, resp.Body.String(), "👍")
	assert.NotContains(t, resp.Body.String(), owner.ID)
}

func TestReactionsViewGate_ReadHistoryDenyForbidden(t *testing.T) {
	ts, owner, member, _, channelID := seedHistoryGateFixture(t, "text")
	msgID := seedReactionMessage(t, ts, channelID, owner)
	ts.CreateChannelOverride(t, channelID, "user", member.ID, 0, int64(rbac.PermReadMessageHistory))

	resp := ts.DoRequest(http.MethodGet, "/api/v1/messages/"+msgID+"/reactions", nil, testhelpers.AuthHeaders(member.AccessToken))
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.NotContains(t, resp.Body.String(), "👍")
}

func TestReactionsViewGate_UnknownTypeForbiddenForOwner(t *testing.T) {
	ts, owner, member, _, channelID := seedHistoryGateFixture(t, "stage")
	msgID := seedReactionMessage(t, ts, channelID, owner)

	for _, actor := range []testhelpers.TestUser{member, owner} {
		resp := ts.DoRequest(http.MethodGet, "/api/v1/messages/"+msgID+"/reactions", nil, testhelpers.AuthHeaders(actor.AccessToken))
		assert.Equal(t, http.StatusForbidden, resp.Code)
		assert.NotContains(t, resp.Body.String(), "👍")
	}
}

func TestReactionsViewGate_ViewerAllowed(t *testing.T) {
	ts, owner, member, _, channelID := seedHistoryGateFixture(t, "text")
	msgID := seedReactionMessage(t, ts, channelID, owner)

	resp := ts.DoRequest(http.MethodGet, "/api/v1/messages/"+msgID+"/reactions", nil, testhelpers.AuthHeaders(member.AccessToken))
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Contains(t, resp.Body.String(), "👍")
}
