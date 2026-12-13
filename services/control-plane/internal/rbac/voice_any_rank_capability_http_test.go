package rbac_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVoiceAnyRankCapability_HTTPContract(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	channelID := ts.CreateVoiceChannel(t, serverID, "voice-any-rank-capability")

	roles := getJSONMap(t, ts, rolesPath(serverID), owner.AccessToken)
	roleCapabilities, ok := roles["capabilities"].(map[string]any)
	require.True(t, ok, "role-list capabilities must be an object")
	assert.Equal(t, true, roleCapabilities["voice_any_rank"])

	overrides := getJSONMap(t, ts, channelOverridesPath(channelID), owner.AccessToken)
	overrideCapabilities, ok := overrides["capabilities"].(map[string]any)
	require.True(t, ok, "override-list capabilities must be an object")
	assert.Equal(t, true, overrideCapabilities["voice_any_rank"])

	perms := ts.DoRequest(http.MethodGet, channelPermissionsPath(channelID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, perms.Code, perms.Body.String())
	var permissionsBody map[string]any
	testhelpers.ParseJSON(t, perms, &permissionsBody)
	permissionsCapabilities, ok := permissionsBody["capabilities"].(map[string]any)
	require.True(t, ok, "channel-permissions capabilities must be an object")
	_, advertised := permissionsCapabilities["voice_any_rank"]
	assert.False(t, advertised, "computed channel permissions must not advertise the role-editor feature")
}
