package servers_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowRoleSubscriptionManagement_OwnerOnlyToggle(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "submgmtowner")
	manager := ts.CreateTestUser(t, "submgmtmgr")

	// CreateServer defaults allow_role_subscription_management to false.
	createW := ts.DoRequest("POST", "/api/v1/servers", map[string]interface{}{
		"name": "SubMgmt Server",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, createW.Code)
	var createBody map[string]interface{}
	testhelpers.ParseJSON(t, createW, &createBody)
	createdServer, ok := createBody["server"].(map[string]interface{})
	require.True(t, ok, "create response should contain server object")
	serverID, ok := createdServer["id"].(string)
	require.True(t, ok, "created server should contain id")
	assert.Equal(t, false, createdServer["allow_role_subscription_management"])

	// GetServer and ListServers report false initially.
	getW := ts.DoRequest("GET", pathServersSlash+serverID, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, getW.Code)
	var getBody map[string]interface{}
	testhelpers.ParseJSON(t, getW, &getBody)
	getServer, ok := getBody["server"].(map[string]interface{})
	require.True(t, ok, "get response should contain server object")
	assert.Equal(t, false, getServer["allow_role_subscription_management"])

	listW := ts.DoRequest("GET", "/api/v1/servers", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, listW.Code)
	var listBody map[string]interface{}
	testhelpers.ParseJSON(t, listW, &listBody)
	listServers, ok := listBody["servers"].([]interface{})
	require.True(t, ok, "list response should contain servers array")
	require.Len(t, listServers, 1)
	firstServer, ok := listServers[0].(map[string]interface{})
	require.True(t, ok, "list item should be server object")
	assert.Equal(t, false, firstServer["allow_role_subscription_management"])

	// Grant non-owner member PermManageServer.
	ts.AddMemberToServer(t, serverID, manager.ID, "member")
	mgrRole := ts.CreateTestRole(t, serverID, "ServerManager", 5, int64(rbac.PermManageServer))
	ts.AssignRoleToUser(t, serverID, manager.ID, mgrRole)

	// Non-owner trying to change false -> true receives 403 owner_only_setting.
	nonOwnerEnableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":                               "SubMgmt Server",
		"allow_role_subscription_management": true,
	}, testhelpers.AuthHeaders(manager.AccessToken))
	require.Equal(t, http.StatusForbidden, nonOwnerEnableW.Code)
	var errBody map[string]interface{}
	testhelpers.ParseJSON(t, nonOwnerEnableW, &errBody)
	assert.Equal(t, "owner_only_setting", errBody["code"])

	// Non-owner re-sending unchanged false succeeds.
	nonOwnerSameW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":                               "SubMgmt Server Renamed",
		"allow_role_subscription_management": false,
	}, testhelpers.AuthHeaders(manager.AccessToken))
	require.Equal(t, http.StatusOK, nonOwnerSameW.Code)

	// Owner can enable it.
	ownerEnableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":                               "SubMgmt Server Renamed",
		"allow_role_subscription_management": true,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, ownerEnableW.Code)
	var ownerEnableBody map[string]interface{}
	testhelpers.ParseJSON(t, ownerEnableW, &ownerEnableBody)
	ownerEnableServer, ok := ownerEnableBody["server"].(map[string]interface{})
	require.True(t, ok, "owner enable response should contain server object")
	assert.Equal(t, true, ownerEnableServer["allow_role_subscription_management"])

	// Non-owner trying to change true -> false receives 403 owner_only_setting.
	nonOwnerDisableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":                               "SubMgmt Server Renamed",
		"allow_role_subscription_management": false,
	}, testhelpers.AuthHeaders(manager.AccessToken))
	require.Equal(t, http.StatusForbidden, nonOwnerDisableW.Code)
	var disableErrBody map[string]interface{}
	testhelpers.ParseJSON(t, nonOwnerDisableW, &disableErrBody)
	assert.Equal(t, "owner_only_setting", disableErrBody["code"])

	// Owner can disable it back to false.
	ownerDisableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":                               "SubMgmt Server Renamed",
		"allow_role_subscription_management": false,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, ownerDisableW.Code)
	var ownerDisableBody map[string]interface{}
	testhelpers.ParseJSON(t, ownerDisableW, &ownerDisableBody)
	ownerDisableServer, ok := ownerDisableBody["server"].(map[string]interface{})
	require.True(t, ok, "owner disable response should contain server object")
	assert.Equal(t, false, ownerDisableServer["allow_role_subscription_management"])
}
