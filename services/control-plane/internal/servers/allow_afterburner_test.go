package servers_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowAfterburner_OwnerOnlyToggleAndPoolDisable(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "abowner")
	manager := ts.CreateTestUser(t, "abmgr")

	createW := ts.DoRequest("POST", "/api/v1/servers", map[string]interface{}{
		"name": "Afterburner Server",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, createW.Code)
	var createBody struct {
		Server struct {
			ID               string `json:"id"`
			AllowAfterburner bool   `json:"allow_afterburner"`
		} `json:"server"`
	}
	testhelpers.ParseJSON(t, createW, &createBody)
	serverID := createBody.Server.ID
	assert.False(t, createBody.Server.AllowAfterburner)

	getW := ts.DoRequest("GET", pathServersSlash+serverID, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, getW.Code)
	var getBody struct {
		Server struct {
			AllowAfterburner bool `json:"allow_afterburner"`
		} `json:"server"`
	}
	testhelpers.ParseJSON(t, getW, &getBody)
	assert.False(t, getBody.Server.AllowAfterburner)

	listW := ts.DoRequest("GET", "/api/v1/servers", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, listW.Code)
	var listBody struct {
		Servers []struct {
			AllowAfterburner bool `json:"allow_afterburner"`
		} `json:"servers"`
	}
	testhelpers.ParseJSON(t, listW, &listBody)
	require.Len(t, listBody.Servers, 1)
	assert.False(t, listBody.Servers[0].AllowAfterburner)

	ts.AddMemberToServer(t, serverID, manager.ID, "member")
	mgrRole := ts.CreateTestRole(t, serverID, "ServerManager", 5, int64(rbac.PermManageServer))
	ts.AssignRoleToUser(t, serverID, manager.ID, mgrRole)

	nonOwnerEnableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":              "Afterburner Server",
		"allow_afterburner": true,
	}, testhelpers.AuthHeaders(manager.AccessToken))
	require.Equal(t, http.StatusForbidden, nonOwnerEnableW.Code)
	var errBody map[string]interface{}
	testhelpers.ParseJSON(t, nonOwnerEnableW, &errBody)
	assert.Equal(t, "owner_only_setting", errBody["code"])

	// Owner enables allow_afterburner.
	ownerEnableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":              "Afterburner Server",
		"allow_afterburner": true,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, ownerEnableW.Code)
	var enableBody struct {
		Server struct {
			AllowAfterburner bool `json:"allow_afterburner"`
		} `json:"server"`
	}
	testhelpers.ParseJSON(t, ownerEnableW, &enableBody)
	assert.True(t, enableBody.Server.AllowAfterburner)

	// Seed a pledging pool + pledge; toggling allow_afterburner to false cancels them.
	poolID := uuid.New()
	_, err := ts.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'pledging')
	`, poolID, serverID)
	require.NoError(t, err)
	pledgeID := uuid.New()
	_, err = ts.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, 500, 546, 'pledged')
	`, pledgeID, poolID, manager.ID)
	require.NoError(t, err)

	ownerDisableW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":              "Afterburner Server",
		"allow_afterburner": false,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, ownerDisableW.Code)
	var disableBody struct {
		Server struct {
			AllowAfterburner bool `json:"allow_afterburner"`
		} `json:"server"`
	}
	testhelpers.ParseJSON(t, ownerDisableW, &disableBody)
	assert.False(t, disableBody.Server.AllowAfterburner)

	var poolState, dissolveReason, pledgeState string
	require.NoError(t, ts.DB.QueryRow(`SELECT state, dissolve_reason FROM afterburner_pools WHERE id = $1`, poolID).Scan(&poolState, &dissolveReason))
	require.NoError(t, ts.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&pledgeState))
	assert.Equal(t, "canceled", poolState)
	assert.Equal(t, "afterburner_disabled", dissolveReason)
	assert.Equal(t, "canceled", pledgeState)

	// Seed an active pool; toggling allow_afterburner to false sets dissolve_at_cycle_end = TRUE.
	activePoolID := uuid.New()
	_, err = ts.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach3', 3499, 500, 'active')
	`, activePoolID, serverID)
	require.NoError(t, err)

	ownerDisableActiveW := ts.DoRequest("PATCH", pathServersSlash+serverID, map[string]interface{}{
		"name":              "Afterburner Server",
		"allow_afterburner": false,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, ownerDisableActiveW.Code)

	var activeState, activeReason string
	var dissolveAtCycleEnd bool
	require.NoError(t, ts.DB.QueryRow(`
		SELECT state, dissolve_at_cycle_end, dissolve_reason FROM afterburner_pools WHERE id = $1
	`, activePoolID).Scan(&activeState, &dissolveAtCycleEnd, &activeReason))
	assert.Equal(t, "active", activeState)
	assert.True(t, dissolveAtCycleEnd)
	assert.Equal(t, "afterburner_disabled", activeReason)
}
