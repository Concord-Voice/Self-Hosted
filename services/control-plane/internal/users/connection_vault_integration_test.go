package users_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const connectionVaultURL = "/api/v1/users/me/connection-vault"

func testVaultCiphertext(seed byte, n int) string {
	raw := make([]byte, n)
	for i := range raw {
		raw[i] = byte((int(seed) + i) % 251)
	}
	return "b1:" + base64.StdEncoding.EncodeToString(raw)
}

func TestConnectionVaultCRUDAndCASConflicts(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "vaultowner")
	other := ts.CreateTestUser(t, "vaultother")

	// Unauthenticated requests are refused.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		unauth := ts.DoRequest(method, connectionVaultURL, nil, nil)
		assert.Equal(t, http.StatusUnauthorized, unauth.Code, method)
	}

	// Initially absent.
	absent := ts.DoRequest(http.MethodGet, connectionVaultURL, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, absent.Code, absent.Body.String())
	assert.JSONEq(t, `{"connection_vault":null}`, absent.Body.String())

	// Oversize body rejected with 413.
	oversize := ts.DoRequest(http.MethodPut, connectionVaultURL, map[string]interface{}{
		"encrypted_data":   "b1:" + strings.Repeat("A", 270*1024),
		"expected_version": 0,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusRequestEntityTooLarge, oversize.Code)

	// Invalid requests rejected before DB write.
	badPut := ts.DoRequest(http.MethodPut, connectionVaultURL, map[string]interface{}{
		"encrypted_data": "not-b1", "expected_version": 0,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, badPut.Code)

	badDelete := ts.DoRequest(http.MethodDelete, connectionVaultURL+"?expected_version=0", nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, badDelete.Code)

	// Delete while absent returns 409 conflict with current_version=0.
	delAbsent := ts.DoRequest(http.MethodDelete, connectionVaultURL+"?expected_version=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusConflict, delAbsent.Code, delAbsent.Body.String())

	// Create at expected_version=0.
	v1Data := testVaultCiphertext(1, 64)
	created := ts.DoRequest(http.MethodPut, connectionVaultURL, map[string]interface{}{
		"encrypted_data": v1Data, "expected_version": 0,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, created.Code, created.Body.String())
	var createResp struct {
		Version int `json:"version"`
	}
	testhelpers.ParseJSON(t, created, &createResp)
	assert.Equal(t, 1, createResp.Version)

	// Stale create conflicts.
	staleCreate := ts.DoRequest(http.MethodPut, connectionVaultURL, map[string]interface{}{
		"encrypted_data": testVaultCiphertext(2, 64), "expected_version": 0,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusConflict, staleCreate.Code, staleCreate.Body.String())

	// Update at expected_version=1 -> version 2.
	v2Data := testVaultCiphertext(3, 64)
	updated := ts.DoRequest(http.MethodPut, connectionVaultURL, map[string]interface{}{
		"encrypted_data": v2Data, "expected_version": 1,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, updated.Code, updated.Body.String())
	var updateResp struct {
		Version int `json:"version"`
	}
	testhelpers.ParseJSON(t, updated, &updateResp)
	assert.Equal(t, 2, updateResp.Version)

	// Another user cannot see, overwrite, or delete owner's vault.
	otherGet := ts.DoRequest(http.MethodGet, connectionVaultURL, nil, testhelpers.AuthHeaders(other.AccessToken))
	require.Equal(t, http.StatusOK, otherGet.Code)
	assert.JSONEq(t, `{"connection_vault":null}`, otherGet.Body.String())

	otherDel := ts.DoRequest(http.MethodDelete, connectionVaultURL+"?expected_version=2", nil, testhelpers.AuthHeaders(other.AccessToken))
	assert.Equal(t, http.StatusConflict, otherDel.Code)

	// Owner reads v2 back.
	got := ts.DoRequest(http.MethodGet, connectionVaultURL, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	var gotBody struct {
		Vault *struct {
			EncryptedData string `json:"encrypted_data"`
			Version       int    `json:"version"`
		} `json:"connection_vault"`
	}
	testhelpers.ParseJSON(t, got, &gotBody)
	require.NotNil(t, gotBody.Vault)
	assert.Equal(t, v2Data, gotBody.Vault.EncryptedData)
	assert.Equal(t, 2, gotBody.Vault.Version)

	// Stale delete fails; matching delete succeeds.
	staleDel := ts.DoRequest(http.MethodDelete, connectionVaultURL+"?expected_version=1", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusConflict, staleDel.Code)

	deleted := ts.DoRequest(http.MethodDelete, connectionVaultURL+"?expected_version=2", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, deleted.Code, deleted.Body.String())
	assert.JSONEq(t, `{"deleted":true}`, deleted.Body.String())

	afterDel := ts.DoRequest(http.MethodGet, connectionVaultURL, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, afterDel.Code)
	assert.JSONEq(t, `{"connection_vault":null}`, afterDel.Body.String())
}

func TestConnectionVaultSelfHostedEndpointsForbidden(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "self-hosted")
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "vaultselfhost")

	for _, tc := range []struct {
		method string
		path   string
		body   map[string]interface{}
	}{
		{http.MethodGet, connectionVaultURL, nil},
		{http.MethodPut, connectionVaultURL, map[string]interface{}{"encrypted_data": testVaultCiphertext(1, 32), "expected_version": 0}},
		{http.MethodDelete, connectionVaultURL + "?expected_version=1", nil},
	} {
		resp := ts.DoRequest(tc.method, tc.path, tc.body, testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusForbidden, resp.Code, tc.method)
		var body map[string]interface{}
		testhelpers.ParseJSON(t, resp, &body)
		assert.Equal(t, "connection_vault_unavailable", body["code"])
	}
}

func TestConnectionVaultPasswordChangeRotationAndLegacyRefusal(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", "saas")
	ts := setupTS(t)

	t.Run("absent assertion does not create row", func(t *testing.T) {
		user := ts.CreateTestUser(t, "vaultabsent")
		domains := legacyLinkPreviewSyncDomains()
		domains["connection_vault"] = map[string]interface{}{"expected_version": 0}
		resp := ts.DoRequest(http.MethodPost, urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var body struct {
			SyncDomainVersions map[string]int `json:"sync_domain_versions"`
		}
		testhelpers.ParseJSON(t, resp, &body)
		assert.Equal(t, 0, body.SyncDomainVersions["connection_vault"])
		var count int
		require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM connection_vaults WHERE user_id = $1`, user.ID).Scan(&count))
		assert.Equal(t, 0, count)
	})

	t.Run("preserve marker leaves ciphertext untouched", func(t *testing.T) {
		user := ts.CreateTestUser(t, "vaultpreserve")
		oldCiphertext := testVaultCiphertext(7, 64)
		_, err := ts.DB.Exec(
			`INSERT INTO connection_vaults (user_id, encrypted_data, version) VALUES ($1, $2, 4)`,
			user.ID, oldCiphertext,
		)
		require.NoError(t, err)
		domains := legacyLinkPreviewSyncDomains()
		domains["connection_vault"] = map[string]interface{}{"expected_version": 4}
		resp := ts.DoRequest(http.MethodPost, urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var body struct {
			SyncDomainVersions map[string]int `json:"sync_domain_versions"`
		}
		testhelpers.ParseJSON(t, resp, &body)
		assert.Equal(t, 4, body.SyncDomainVersions["connection_vault"])
		var stored string
		var version int
		require.NoError(t, ts.DB.QueryRow(`SELECT encrypted_data, version FROM connection_vaults WHERE user_id = $1`, user.ID).Scan(&stored, &version))
		assert.Equal(t, oldCiphertext, stored)
		assert.Equal(t, 4, version)
	})

	t.Run("legacy omission, stale rollback, and atomic rotation", func(t *testing.T) {
		user := ts.CreateTestUser(t, "vaultrotate")
		oldCiphertext := testVaultCiphertext(10, 64)
		newCiphertext := testVaultCiphertext(20, 64)

		_, err := ts.DB.Exec(
			`INSERT INTO connection_vaults (user_id, encrypted_data, version) VALUES ($1, $2, 2)`,
			user.ID, oldCiphertext,
		)
		require.NoError(t, err)

		// Legacy client omitting connection_vault is refused with 409 client_update_required.
		refused := ts.DoRequest(http.MethodPost, urlUsersMePassword, changePasswordBody(user, nil), testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
		var refusedBody map[string]interface{}
		testhelpers.ParseJSON(t, refused, &refusedBody)
		assert.Equal(t, "client_update_required", refusedBody["code"])
		assertPasswordUnchanged(t, ts, user)

		// Stale version rolls back cleanly.
		staleDomains := legacyLinkPreviewSyncDomains()
		staleDomains["connection_vault"] = map[string]interface{}{
			"encrypted_data":   newCiphertext,
			"expected_version": 9,
		}
		staleResp := ts.DoRequest(http.MethodPost, urlUsersMePassword, changePasswordBody(user, staleDomains), testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusConflict, staleResp.Code, staleResp.Body.String())
		var staleBody map[string]interface{}
		testhelpers.ParseJSON(t, staleResp, &staleBody)
		assert.Equal(t, "sync_domain_version_conflict", staleBody["code"])
		assert.Equal(t, "connection_vault", staleBody["domain"])
		assert.Equal(t, float64(2), staleBody["current_version"])
		assertPasswordUnchanged(t, ts, user)

		// Matching rotation succeeds atomically and bumps version to 3.
		okDomains := legacyLinkPreviewSyncDomains()
		okDomains["connection_vault"] = map[string]interface{}{
			"encrypted_data":   newCiphertext,
			"expected_version": 2,
		}
		okResp := ts.DoRequest(http.MethodPost, urlUsersMePassword, changePasswordBody(user, okDomains), testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusOK, okResp.Code, okResp.Body.String())
		var okBody struct {
			SyncDomainVersions map[string]int `json:"sync_domain_versions"`
		}
		testhelpers.ParseJSON(t, okResp, &okBody)
		assert.Equal(t, 3, okBody.SyncDomainVersions["connection_vault"])

		var stored string
		var version int
		require.NoError(t, ts.DB.QueryRow(
			`SELECT encrypted_data, version FROM connection_vaults WHERE user_id = $1`, user.ID,
		).Scan(&stored, &version))
		assert.Equal(t, newCiphertext, stored)
		assert.Equal(t, 3, version)
	})
}
