package voice_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type voiceNSFWJoinResponse struct {
	Allowed bool   `json:"allowed"`
	Error   string `json:"error"`
	Code    string `json:"code"`
}

func seedVoiceNSFWAgeRecord(t *testing.T, ts *testhelpers.TestServer, userID string, validAge, nsfwAuth bool) {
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

func seedVoiceNSFWPrivacy(t *testing.T, ts *testhelpers.TestServer, userID string, enabled bool) {
	t.Helper()
	_, err := ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, $2)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = EXCLUDED.nsfw_access_enabled`,
		userID, enabled,
	)
	require.NoError(t, err)
}

func TestAuthorizeJoin_NSFWAccessGate(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "vnsfwowner")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Voice Server")

	nsfwVoiceID := ts.CreateVoiceChannel(t, serverID, "nsfw-voice-room")
	_, err := ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwVoiceID)
	require.NoError(t, err)

	sfwVoiceID := ts.CreateVoiceChannel(t, serverID, "sfw-voice-room")

	setupMember := func(label string, seedAge, validAge, nsfwAuth, seedPrivacy, privacyEnabled bool) testhelpers.TestUser {
		u := ts.CreateTestUser(t, label)
		ts.AddMemberToServer(t, serverID, u.ID, roleMember)
		if seedAge {
			seedVoiceNSFWAgeRecord(t, ts, u.ID, validAge, nsfwAuth)
		}
		if seedPrivacy {
			seedVoiceNSFWPrivacy(t, ts, u.ID, privacyEnabled)
		}
		return u
	}

	ineligibleCases := []struct {
		name           string
		label          string
		seedAge        bool
		validAge       bool
		nsfwAuth       bool
		seedPrivacy    bool
		privacyEnabled bool
	}{
		{
			name:  "unverified user",
			label: "vnsfw_unverified",
		},
		{
			name:           "16yo user (valid_age=true, nsfw_auth=false)",
			label:          "vnsfw_teen16",
			seedAge:        true,
			validAge:       true,
			nsfwAuth:       false,
			seedPrivacy:    true,
			privacyEnabled: true,
		},
		{
			name:           "underage user (valid_age=false)",
			label:          "vnsfw_underage",
			seedAge:        true,
			validAge:       false,
			nsfwAuth:       true,
			seedPrivacy:    true,
			privacyEnabled: true,
		},
		{
			name:           "18+ adult with nsfw_access_enabled=false",
			label:          "vnsfw_disabled",
			seedAge:        true,
			validAge:       true,
			nsfwAuth:       true,
			seedPrivacy:    true,
			privacyEnabled: false,
		},
	}

	for _, tc := range ineligibleCases {
		t.Run("refuses "+tc.name+" on NSFW voice channel with 403 nsfw_access_required", func(t *testing.T) {
			member := setupMember(tc.label, tc.seedAge, tc.validAge, tc.nsfwAuth, tc.seedPrivacy, tc.privacyEnabled)

			w := ts.DoRequest(http.MethodPost, pathChannelsPrefix+nsfwVoiceID+pathVoiceJoin, nil, testhelpers.AuthHeaders(member.AccessToken))
			require.Equal(t, http.StatusForbidden, w.Code)

			var resp voiceNSFWJoinResponse
			testhelpers.ParseJSON(t, w, &resp)
			assert.False(t, resp.Allowed)
			assert.Equal(t, "nsfw_access_required", resp.Code)

			// Same member can join non-NSFW voice channel.
			sfwW := ts.DoRequest(http.MethodPost, pathChannelsPrefix+sfwVoiceID+pathVoiceJoin, nil, testhelpers.AuthHeaders(member.AccessToken))
			require.Equal(t, http.StatusOK, sfwW.Code)
			var sfwResp voiceNSFWJoinResponse
			testhelpers.ParseJSON(t, sfwW, &sfwResp)
			assert.True(t, sfwResp.Allowed)
		})
	}

	t.Run("allows eligible 18+ opted-in member on NSFW voice channel", func(t *testing.T) {
		adult := setupMember("vnsfw_eligible", true, true, true, true, true)

		w := ts.DoRequest(http.MethodPost, pathChannelsPrefix+nsfwVoiceID+pathVoiceJoin, nil, testhelpers.AuthHeaders(adult.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)

		var resp voiceNSFWJoinResponse
		testhelpers.ParseJSON(t, w, &resp)
		assert.True(t, resp.Allowed)
	})
}
