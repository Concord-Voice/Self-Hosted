package users_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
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
	var absentBody struct {
		Policy *struct{} `json:"link_preview_policy"`
	}
	testhelpers.ParseJSON(t, absent, &absentBody)
	assert.Nil(t, absentBody.Policy)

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
	var otherBody struct {
		Policy *struct{} `json:"link_preview_policy"`
	}
	testhelpers.ParseJSON(t, otherRead, &otherBody)
	assert.Nil(t, otherBody.Policy)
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

func TestCredEpochRaceLinkPreviewPolicyCreateRejected(t *testing.T) {
	ts, boundary := testhelpers.SetupStaleBoundaryServer(t)
	user := ts.CreateTestUser(t, "racepolicy")
	require.NoError(t, boundary.Arm(user.AccessToken))
	boundary.Hook.ArmArg([]string{`SELECT credential_epoch FROM users WHERE id = $1 FOR NO KEY UPDATE`}, user.ID, nil, nil)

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
