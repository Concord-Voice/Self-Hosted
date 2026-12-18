package users_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type privacyNSFWPayload struct {
	Privacy struct {
		NSFWAccessEnabled bool `json:"nsfw_access_enabled"`
	} `json:"privacy"`
}

type privacyNSFWErrorPayload struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func seedPrivacyNSFWAgeRecord(t *testing.T, ts *testhelpers.TestServer, userID string, validAge, nsfwAuth bool) {
	t.Helper()
	_, err := ts.DB.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, $2, $3, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		userID, validAge, nsfwAuth,
	)
	require.NoError(t, err)
}

func countPrivacySettingsRows(t *testing.T, ts *testhelpers.TestServer, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM privacy_settings WHERE user_id = $1`, userID,
	).Scan(&count))
	return count
}

func TestGetPrivacySettings_DefaultNSFWAccessDisabled(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "privacydefaultuser")

	require.Zero(t, countPrivacySettingsRows(t, ts, user.ID), "new user should have no privacy_settings row yet")

	w := ts.DoRequest(http.MethodGet, "/api/v1/users/me/privacy", nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, w.Code)

	var resp privacyNSFWPayload
	testhelpers.ParseJSON(t, w, &resp)
	assert.False(t, resp.Privacy.NSFWAccessEnabled)
}

func TestUpdatePrivacySettings_NSFWGateRefusesIneligibleUsersWithoutCreatingRow(t *testing.T) {
	ts := setupTS(t)

	cases := []struct {
		name      string
		seedAge   bool
		validAge  bool
		nsfwAuth  bool
		userLabel string
	}{
		{
			name:      "unverified user (no age_verification_records row)",
			seedAge:   false,
			userLabel: "nsfwunverified",
		},
		{
			name:      "underage user (valid_age=false, nsfw_auth=false)",
			seedAge:   true,
			validAge:  false,
			nsfwAuth:  false,
			userLabel: "nsfwunderagebothfalse",
		},
		{
			name:      "underage flag mismatch (valid_age=false, nsfw_auth=true)",
			seedAge:   true,
			validAge:  false,
			nsfwAuth:  true,
			userLabel: "nsfwvalidagefalse",
		},
		{
			name:      "verified teen (valid_age=true, nsfw_auth=false)",
			seedAge:   true,
			validAge:  true,
			nsfwAuth:  false,
			userLabel: "nsfwauthfalse",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user := ts.CreateTestUser(t, tc.userLabel)
			if tc.seedAge {
				seedPrivacyNSFWAgeRecord(t, ts, user.ID, tc.validAge, tc.nsfwAuth)
			}
			require.Zero(t, countPrivacySettingsRows(t, ts, user.ID))

			w := ts.DoRequest(http.MethodPatch, "/api/v1/users/me/privacy", map[string]bool{
				"nsfw_access_enabled": true,
			}, testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, http.StatusForbidden, w.Code)

			var errResp privacyNSFWErrorPayload
			testhelpers.ParseJSON(t, w, &errResp)
			assert.Equal(t, "nsfw_age_verification_required", errResp.Code)
			assert.Zero(t, countPrivacySettingsRows(t, ts, user.ID),
				"403 refusal must not materialize a privacy_settings row")
		})
	}
}

func TestUpdatePrivacySettings_NSFWEnableAndDisableTransitions(t *testing.T) {
	ts := setupTS(t)

	t.Run("verified adult can enable then disable nsfw_access_enabled", func(t *testing.T) {
		adult := ts.CreateTestUser(t, "nsfwadult")
		seedPrivacyNSFWAgeRecord(t, ts, adult.ID, true, true)

		enableW := ts.DoRequest(http.MethodPatch, "/api/v1/users/me/privacy", map[string]bool{
			"nsfw_access_enabled": true,
		}, testhelpers.AuthHeaders(adult.AccessToken))
		require.Equal(t, http.StatusOK, enableW.Code)

		var enableResp privacyNSFWPayload
		testhelpers.ParseJSON(t, enableW, &enableResp)
		assert.True(t, enableResp.Privacy.NSFWAccessEnabled)

		var stored bool
		require.NoError(t, ts.DB.QueryRow(
			`SELECT nsfw_access_enabled FROM privacy_settings WHERE user_id = $1`, adult.ID,
		).Scan(&stored))
		assert.True(t, stored)

		getW := ts.DoRequest(http.MethodGet, "/api/v1/users/me/privacy", nil, testhelpers.AuthHeaders(adult.AccessToken))
		require.Equal(t, http.StatusOK, getW.Code)
		var getResp privacyNSFWPayload
		testhelpers.ParseJSON(t, getW, &getResp)
		assert.True(t, getResp.Privacy.NSFWAccessEnabled)

		disableW := ts.DoRequest(http.MethodPatch, "/api/v1/users/me/privacy", map[string]bool{
			"nsfw_access_enabled": false,
		}, testhelpers.AuthHeaders(adult.AccessToken))
		require.Equal(t, http.StatusOK, disableW.Code)

		var disableResp privacyNSFWPayload
		testhelpers.ParseJSON(t, disableW, &disableResp)
		assert.False(t, disableResp.Privacy.NSFWAccessEnabled)

		require.NoError(t, ts.DB.QueryRow(
			`SELECT nsfw_access_enabled FROM privacy_settings WHERE user_id = $1`, adult.ID,
		).Scan(&stored))
		assert.False(t, stored)
	})

	t.Run("unverified user can set nsfw_access_enabled false unconditionally", func(t *testing.T) {
		unverified := ts.CreateTestUser(t, "nsfwdisableunverified")
		require.Zero(t, countPrivacySettingsRows(t, ts, unverified.ID))

		w := ts.DoRequest(http.MethodPatch, "/api/v1/users/me/privacy", map[string]bool{
			"nsfw_access_enabled": false,
		}, testhelpers.AuthHeaders(unverified.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)

		var resp privacyNSFWPayload
		testhelpers.ParseJSON(t, w, &resp)
		assert.False(t, resp.Privacy.NSFWAccessEnabled)
	})

	t.Run("unauthenticated request is rejected with 401", func(t *testing.T) {
		w := ts.DoRequest(http.MethodPatch, "/api/v1/users/me/privacy", map[string]bool{
			"nsfw_access_enabled": true,
		}, nil)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
}

type recordingVoiceNSFWEnforcer struct {
	userIDs []string
}

func (r *recordingVoiceNSFWEnforcer) RecheckUserNSFW(userID string) {
	r.userIDs = append(r.userIDs, userID)
}

func TestUpdatePrivacySettings_NSFWOptOutTriggersVoiceEnforcer(t *testing.T) {
	ts := setupTS(t)
	adult := ts.CreateTestUser(t, "nsfw_voice_optout")
	seedPrivacyNSFWAgeRecord(t, ts, adult.ID, true, true)

	h := users.NewHandler(ts.DB, logger.NewWithWriter(io.Discard), ts.Hub, nil, nil, testCredFence(t, ts.DB), nil)
	h.SetRedis(ts.Redis)
	rec := &recordingVoiceNSFWEnforcer{}
	h.SetVoiceNSFWEnforcer(rec)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", adult.ID)
		c.Next()
	})
	router.PATCH("/api/v1/users/me/privacy", h.UpdatePrivacySettings)

	sendPatch := func(enabled bool) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]bool{"nsfw_access_enabled": enabled})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/users/me/privacy", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	wEnable := sendPatch(true)
	require.Equal(t, http.StatusOK, wEnable.Code, wEnable.Body.String())
	assert.Empty(t, rec.userIDs, "enabling nsfw_access_enabled must not trigger eviction")

	wDisable := sendPatch(false)
	require.Equal(t, http.StatusOK, wDisable.Code, wDisable.Body.String())
	assert.Equal(t, []string{adult.ID}, rec.userIDs, "disabling nsfw_access_enabled must trigger RecheckUserNSFW")
}
