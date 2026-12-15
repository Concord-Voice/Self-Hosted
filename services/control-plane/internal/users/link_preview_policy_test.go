package users_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const linkPreviewPolicyURL = "/api/v1/users/me/link-preview-policy"

func putLinkPreviewPolicy(t *testing.T, ts *testhelpers.TestServer, token string, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	return ts.DoRequest(http.MethodPut, linkPreviewPolicyURL, body, testhelpers.AuthHeaders(token))
}

func TestLinkPreviewPolicyLifecycleAndGeneralPreferencesIsolation(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicylifecycle")

	absent := ts.DoRequest(http.MethodGet, linkPreviewPolicyURL, nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, absent.Code, absent.Body.String())
	assert.JSONEq(t, `{"link_preview_policy":null}`, absent.Body.String())

	created := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": "b2xkLXBvbGljeQ==", "expected_version": 0,
	})
	require.Equal(t, http.StatusOK, created.Code, created.Body.String())

	var beforeCiphertext string
	var beforeVersion int
	var beforeUpdatedAt time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT encrypted_data, version, updated_at FROM link_preview_policies WHERE user_id = $1`, user.ID).Scan(&beforeCiphertext, &beforeVersion, &beforeUpdatedAt))
	preferences := ts.DoRequest(http.MethodPut, "/api/v1/users/me/preferences", map[string]interface{}{
		"encrypted_data": "bmV3LWdlbmVyYWwtcHJlZnM=",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, preferences.Code, preferences.Body.String())

	var afterCiphertext string
	var afterVersion int
	var afterUpdatedAt time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT encrypted_data, version, updated_at FROM link_preview_policies WHERE user_id = $1`, user.ID).Scan(&afterCiphertext, &afterVersion, &afterUpdatedAt))
	assert.Equal(t, beforeCiphertext, afterCiphertext)
	assert.Equal(t, beforeVersion, afterVersion)
	assert.Equal(t, beforeUpdatedAt, afterUpdatedAt)

	got := ts.DoRequest(http.MethodGet, linkPreviewPolicyURL, nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	var gotBody struct {
		Policy *struct {
			EncryptedData string `json:"encrypted_data"`
			Version       int    `json:"version"`
		} `json:"link_preview_policy"`
	}
	testhelpers.ParseJSON(t, got, &gotBody)
	require.NotNil(t, gotBody.Policy)
	assert.Equal(t, "b2xkLXBvbGljeQ==", gotBody.Policy.EncryptedData)
	assert.Equal(t, 1, gotBody.Policy.Version)
}

func TestLinkPreviewPolicyVersionConstraintsAndAccountIsolation(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "linkpolicyowner")
	other := ts.CreateTestUser(t, "linkpolicyother")

	seedPreferences := ts.DoRequest(http.MethodPut, "/api/v1/users/me/preferences", map[string]interface{}{"encrypted_data": "cHJlZnM="}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, seedPreferences.Code, seedPreferences.Body.String())
	staleSource := putLinkPreviewPolicy(t, ts, owner.AccessToken, map[string]interface{}{
		"encrypted_data": "cG9saWN5", "expected_version": 0, "expected_preferences_version": 2,
	})
	require.Equal(t, http.StatusConflict, staleSource.Code, staleSource.Body.String())
	var sourceConflict map[string]interface{}
	testhelpers.ParseJSON(t, staleSource, &sourceConflict)
	assert.Equal(t, "version_conflict", sourceConflict["code"])
	assert.Equal(t, float64(0), sourceConflict["current_version"])

	created := putLinkPreviewPolicy(t, ts, owner.AccessToken, map[string]interface{}{"encrypted_data": "cG9saWN5", "expected_version": 0})
	require.Equal(t, http.StatusOK, created.Code, created.Body.String())
	staleTarget := putLinkPreviewPolicy(t, ts, owner.AccessToken, map[string]interface{}{"encrypted_data": "bmV3", "expected_version": 0})
	require.Equal(t, http.StatusConflict, staleTarget.Code, staleTarget.Body.String())

	otherRead := ts.DoRequest(http.MethodGet, linkPreviewPolicyURL, nil, testhelpers.AuthHeaders(other.AccessToken))
	require.Equal(t, http.StatusOK, otherRead.Code, otherRead.Body.String())
	assert.JSONEq(t, `{"link_preview_policy":null}`, otherRead.Body.String())
	otherWrite := putLinkPreviewPolicy(t, ts, other.AccessToken, map[string]interface{}{"encrypted_data": "bmV3", "expected_version": 1})
	require.Equal(t, http.StatusConflict, otherWrite.Code, otherWrite.Body.String())
}

func TestLinkPreviewPolicyConcurrentCreateAndValidation(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicyconcurrent")
	start := make(chan struct{})
	codes := make(chan int, 2)
	var wait sync.WaitGroup
	for _, ciphertext := range []string{"YQ==", "Yg=="} {
		wait.Add(1)
		go func(ciphertext string) {
			defer wait.Done()
			<-start
			codes <- putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{"encrypted_data": ciphertext, "expected_version": 0}).Code
		}(ciphertext)
	}
	close(start)
	wait.Wait()
	close(codes)
	var results []int
	for code := range codes {
		results = append(results, code)
	}
	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusConflict}, results)

	for _, body := range []map[string]interface{}{
		{},
		{"encrypted_data": "not-base64", "expected_version": 1},
		{"encrypted_data": "YQ==", "expected_version": -1},
		{"encrypted_data": "YQ==", "expected_version": 1, "unexpected": true},
		{"encrypted_data": "YQ==", "expected_version": 1, "expected_preferences_version": nil},
	} {
		response := putLinkPreviewPolicy(t, ts, user.AccessToken, body)
		assert.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	}

	maximum := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": strings.Repeat("A", 196_608), "expected_version": 1,
	})
	require.Equal(t, http.StatusOK, maximum.Code, maximum.Body.String())
	over := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": strings.Repeat("A", 196_609), "expected_version": 2,
	})
	assert.Equal(t, http.StatusBadRequest, over.Code, over.Body.String())
}

func TestLinkPreviewPolicyRequiresAuthentication(t *testing.T) {
	ts := setupTS(t)
	get := ts.DoRequest(http.MethodGet, linkPreviewPolicyURL, nil, nil)
	assert.Equal(t, http.StatusUnauthorized, get.Code)
	put := ts.DoRequest(http.MethodPut, linkPreviewPolicyURL, map[string]interface{}{"encrypted_data": "YQ==", "expected_version": 0}, nil)
	assert.Equal(t, http.StatusUnauthorized, put.Code)
}

func TestLinkPreviewPolicyRevokedSessionCannotOverwriteAfterPasswordRotation(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "linkpolicyrotatedsession")
	created := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": "b2xkLXBvbGljeQ==", "expected_version": 0,
	})
	require.Equal(t, http.StatusOK, created.Code, created.Body.String())

	domains := legacyLinkPreviewSyncDomains()
	domains["link_preview_policy"] = map[string]interface{}{"expected_version": 1}
	rotated := ts.DoRequest(http.MethodPost, urlUsersMePassword, changePasswordBody(user, domains), testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, rotated.Code, rotated.Body.String())

	staleWrite := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": "bmV3LXBvbGljeQ==", "expected_version": 1,
	})
	assert.Equal(t, http.StatusUnauthorized, staleWrite.Code)

	ciphertext, version, found := readLinkPreviewPolicy(t, ts, user.ID)
	require.True(t, found)
	assert.Equal(t, "b2xkLXBvbGljeQ==", ciphertext)
	assert.Equal(t, 1, version)
}

const policyUserLock = `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1 FOR NO KEY UPDATE`

func TestLinkPreviewPolicyRequiresCurrentFamilyAtWrite(t *testing.T) {
	ts, boundary := testhelpers.SetupStaleBoundaryServer(t)
	user := ts.CreateTestUser(t, "policyfamily")
	seedLinkPreviewPolicy(t, ts, user.ID, "b2xk", 1)
	require.NoError(t, boundary.ArmRevocation(user.AccessToken))
	boundary.Hook.ArmArg([]string{policyUserLock}, user.ID, nil, nil)

	response := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": "bmV3", "expected_version": 1,
	})
	require.Equal(t, http.StatusUnauthorized, response.Code)
	boundary.RequireRevoked(t)
	requireUsersEpochGuard(t, boundary, 1)
	data, version, found := readLinkPreviewPolicy(t, ts, user.ID)
	require.True(t, found)
	assert.Equal(t, "b2xk", data)
	assert.Equal(t, 1, version)
}

func TestCredEpochRaceLinkPreviewPolicyCreateRejected(t *testing.T) {
	ts, boundary := testhelpers.SetupStaleBoundaryServer(t)
	user := ts.CreateTestUser(t, "racepolicy")
	require.NoError(t, boundary.Arm(user.AccessToken))
	boundary.Hook.ArmArg([]string{policyUserLock}, user.ID, nil, nil)

	response := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{
		"encrypted_data": "c3RhbGUtcG9saWN5", "expected_version": 0,
	})
	assert.Equal(t, http.StatusUnauthorized, response.Code, "locked epoch comparison must reject the admitted stale policy write")
	boundary.RequireRotated(t)
	requireUsersEpochGuard(t, boundary, 1)

	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM link_preview_policies WHERE user_id = $1`, user.ID,
	).Scan(&count))
	assert.Zero(t, count, "rejected stale request must not create a policy row")
}

func TestLinkPreviewPolicyImportRequiresCurrentSource(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "policyimport")
	body := map[string]interface{}{
		"encrypted_data": "aW1wb3J0", "expected_version": 0, "expected_preferences_version": 1,
	}
	// A confirmed missing source is not permission to create a policy from a stale snapshot.
	missing := putLinkPreviewPolicy(t, ts, user.AccessToken, body)
	require.Equal(t, http.StatusConflict, missing.Code, missing.Body.String())
	_, _, found := readLinkPreviewPolicy(t, ts, user.ID)
	require.False(t, found)
	preferences := ts.DoRequest(http.MethodPut, "/api/v1/users/me/preferences", map[string]interface{}{"encrypted_data": "cHJlZnM="}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, preferences.Code, preferences.Body.String())
	imported := putLinkPreviewPolicy(t, ts, user.AccessToken, body)
	require.Equal(t, http.StatusOK, imported.Code, imported.Body.String())
	body["encrypted_data"] = "b3RoZXI="
	duplicate := putLinkPreviewPolicy(t, ts, user.AccessToken, body)
	require.Equal(t, http.StatusConflict, duplicate.Code)
	var conflict struct {
		Current int `json:"current_version"`
	}
	testhelpers.ParseJSON(t, duplicate, &conflict)
	assert.Equal(t, 1, conflict.Current)
	ciphertext, version, found := readLinkPreviewPolicy(t, ts, user.ID)
	require.True(t, found)
	assert.Equal(t, "aW1wb3J0", ciphertext)
	assert.Equal(t, 1, version)
}

func TestLinkPreviewPolicyWriteFailurePreservesStoredChoice(t *testing.T) {
	const lock = policyUserLock
	for _, tc := range []struct {
		name         string
		statements   []string
		importSource bool
		existing     bool
	}{
		{"lock_user", []string{lock}, false, false},
		{"guard_family", []string{lock, "SELECT family_id, access_expires_at FROM login_family_sids"}, false, true},
		{"read_preferences_version", []string{lock, "SELECT version FROM user_preferences"}, true, false},
		{"read_policy_version", []string{lock, "SELECT version FROM link_preview_policies"}, false, false},
		{"insert", []string{lock, "INSERT INTO link_preview_policies"}, false, false},
		{"update", []string{lock, "UPDATE link_preview_policies"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, boundary := testhelpers.SetupStaleBoundaryServer(t)
			user := ts.CreateTestUser(t, "policywritefail")
			const next = "Y2hhbmdlZA=="
			body := map[string]interface{}{"encrypted_data": next, "expected_version": 0}
			if tc.importSource {
				body["expected_preferences_version"] = 1
			}
			if tc.existing {
				created := putLinkPreviewPolicy(t, ts, user.AccessToken, map[string]interface{}{"encrypted_data": "b2xk", "expected_version": 0})
				require.Equal(t, http.StatusOK, created.Code)
				body["expected_version"] = 1
			}
			logs := ts.CaptureLogs(t)
			require.NoError(t, boundary.ArmControl(user.AccessToken))
			boundary.Hook.ArmArg(tc.statements, user.ID, nil, stmthook.ErrInjected)
			response := putLinkPreviewPolicy(t, ts, user.AccessToken, body)
			require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
			require.NoError(t, boundary.Check())
			requireUsersEpochGuard(t, boundary, len(tc.statements))
			assert.Contains(t, logs.String(), "error_class="+tc.name)
			assert.NotContains(t, logs.String(), next)
			assert.NotContains(t, response.Body.String(), next)
			ciphertext, version, found := readLinkPreviewPolicy(t, ts, user.ID)
			require.Equal(t, tc.existing, found)
			if tc.existing {
				assert.Equal(t, "b2xk", ciphertext)
				assert.Equal(t, 1, version)
			}
		})
	}
}

func TestLinkPreviewPolicyRejectsInvalidRequestsWithoutPersistence(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "policyinvalidbody")
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"invalid JSON", `{"encrypted_data":`, http.StatusBadRequest},
		{"second document", `{"encrypted_data":"YQ==","expected_version":0} {}`, http.StatusBadRequest},
		{"trailing fragment", `{"encrypted_data":"YQ==","expected_version":0} {`, http.StatusBadRequest},
		{"string version", `{"encrypted_data":"YQ==","expected_version":"0"}`, http.StatusBadRequest},
		{"numeric ciphertext", `{"encrypted_data":1,"expected_version":0}`, http.StatusBadRequest},
		{"multiline ciphertext", `{"encrypted_data":"YQ==\n","expected_version":0}`, http.StatusBadRequest},
		{"string source version", `{"encrypted_data":"YQ==","expected_version":0,"expected_preferences_version":"1"}`, http.StatusBadRequest},
		{"source on update", `{"encrypted_data":"YQ==","expected_version":1,"expected_preferences_version":1}`, http.StatusBadRequest},
		{"zero source version", `{"encrypted_data":"YQ==","expected_version":0,"expected_preferences_version":0}`, http.StatusBadRequest},
		{"oversized request", `{"encrypted_data":"` + strings.Repeat("A", 256*1024) + `","expected_version":0}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, linkPreviewPolicyURL, strings.NewReader(tc.body))
			req.Header = testhelpers.AuthHeaders(user.AccessToken)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			ts.Router.ServeHTTP(w, req)
			assert.Equal(t, tc.status, w.Code, w.Body.String())
			_, _, found := readLinkPreviewPolicy(t, ts, user.ID)
			assert.False(t, found)
		})
	}
}
