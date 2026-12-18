package voice_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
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

func TestGetParticipants_NSFWAccessGate(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "vpnsfwowner")
	serverID := ts.CreateTestServer(t, owner.ID, "VP NSFW Gate")

	nsfwVoiceID := ts.CreateVoiceChannel(t, serverID, "vp-nsfw-room")
	_, err := ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwVoiceID)
	require.NoError(t, err)
	sfwVoiceID := ts.CreateVoiceChannel(t, serverID, "vp-sfw-room")

	// Seed active voice participant in both channels so 200 responses return non-empty lists.
	for _, chID := range []string{nsfwVoiceID, sfwVoiceID} {
		_, err = ts.DB.Exec(
			`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`,
			chID, owner.ID,
		)
		require.NoError(t, err)
	}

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

	t.Run("ineligible members get 403 nsfw_access_required on NSFW voice channel and 200 on SFW", func(t *testing.T) {
		ineligible := []struct {
			name           string
			label          string
			seedAge        bool
			validAge       bool
			nsfwAuth       bool
			seedPrivacy    bool
			privacyEnabled bool
		}{
			{name: "unverified", label: "vp_unverified"},
			{name: "teen16", label: "vp_teen16", seedAge: true, validAge: true, nsfwAuth: false, seedPrivacy: true, privacyEnabled: true},
			{name: "adult_opted_out", label: "vp_opted_out", seedAge: true, validAge: true, nsfwAuth: true, seedPrivacy: true, privacyEnabled: false},
		}
		for _, tc := range ineligible {
			u := setupMember(tc.label, tc.seedAge, tc.validAge, tc.nsfwAuth, tc.seedPrivacy, tc.privacyEnabled)
			w := ts.DoRequest(http.MethodGet, pathChannelsPrefix+nsfwVoiceID+pathVoiceParticipants, nil, testhelpers.AuthHeaders(u.AccessToken))
			require.Equal(t, http.StatusForbidden, w.Code, "case=%s body=%s", tc.name, w.Body.String())
			var resp voiceNSFWJoinResponse
			testhelpers.ParseJSON(t, w, &resp)
			assert.Equal(t, "nsfw_access_required", resp.Code, "case=%s", tc.name)

			sfwW := ts.DoRequest(http.MethodGet, pathChannelsPrefix+sfwVoiceID+pathVoiceParticipants, nil, testhelpers.AuthHeaders(u.AccessToken))
			require.Equal(t, http.StatusOK, sfwW.Code, "case=%s body=%s", tc.name, sfwW.Body.String())
		}
	})

	t.Run("ViewVoice-denied member gets generic RBAC 403 before NSFW gate", func(t *testing.T) {
		hiddenUser := setupMember("vp_hidden_unverified", false, false, false, false, false)
		ts.CreateChannelOverride(t, nsfwVoiceID, "user", hiddenUser.ID, 0, int64(rbac.PermViewVoiceChannels))

		w := ts.DoRequest(http.MethodGet, pathChannelsPrefix+nsfwVoiceID+pathVoiceParticipants, nil, testhelpers.AuthHeaders(hiddenUser.AccessToken))
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		var resp voiceNSFWJoinResponse
		testhelpers.ParseJSON(t, w, &resp)
		assert.Empty(t, resp.Code, "RBAC refusal must not leak nsfw_access_required")
	})

	t.Run("eligible 18+ opted-in member receives 200 participant list", func(t *testing.T) {
		adult := setupMember("vp_eligible", true, true, true, true, true)
		w := ts.DoRequest(http.MethodGet, pathChannelsPrefix+nsfwVoiceID+pathVoiceParticipants, nil, testhelpers.AuthHeaders(adult.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body map[string]interface{}
		testhelpers.ParseJSON(t, w, &body)
		assert.Len(t, testhelpers.JSONField[[]interface{}](t, body, "participants"), 1)
	})
}

func TestPermissionEnforcer_NSFWVoiceEviction(t *testing.T) {
	t.Run("SFW to NSFW channel flip evicts ineligible and retains eligible", func(t *testing.T) {
		rig := setupEnforcerRig(t)
		defer rig.enforcer.Close()

		owner := rig.ts.CreateTestUser(t, "evict_flip_owner")
		ineligible := rig.ts.CreateTestUser(t, "evict_flip_inelig")
		eligible := rig.ts.CreateTestUser(t, "evict_flip_elig")

		serverID := rig.ts.CreateTestServer(t, owner.ID, "NSFW Flip Evict")
		rig.ts.AddMemberToServer(t, serverID, ineligible.ID, roleMember)
		rig.ts.AddMemberToServer(t, serverID, eligible.ID, roleMember)
		seedVoiceNSFWAgeRecord(t, rig.ts, eligible.ID, true, true)
		seedVoiceNSFWPrivacy(t, rig.ts, eligible.ID, true)

		voiceID := rig.ts.CreateVoiceChannel(t, serverID, "flip-voice")
		rig.addVoiceParticipant(t, voiceID, ineligible.ID)
		rig.addVoiceParticipant(t, voiceID, eligible.ID)

		_, err := rig.ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, voiceID)
		require.NoError(t, err)

		rig.enforcer.RecheckChannel(serverID, voiceID)

		discPayload := waitPayloadFor(t, rig.disc, "ineligible disconnect", map[string]bool{ineligible.ID: true})
		assert.Equal(t, voiceID, discPayload["channelId"])

		permPayload := waitPayloadFor(t, rig.perms, "eligible permissions", map[string]bool{eligible.ID: true})
		assert.Equal(t, voiceID, permPayload["channelId"])
		assertNoEnforcementFor(t, rig.disc, rig.perms, ineligible.ID)
	})

	t.Run("NSFW opt-out evicts user from NSFW voice channel only", func(t *testing.T) {
		rig := setupEnforcerRig(t)
		defer rig.enforcer.Close()

		owner := rig.ts.CreateTestUser(t, "evict_opt_owner")
		adult := rig.ts.CreateTestUser(t, "evict_opt_adult")
		serverID := rig.ts.CreateTestServer(t, owner.ID, "NSFW OptOut Evict")
		rig.ts.AddMemberToServer(t, serverID, adult.ID, roleMember)
		seedVoiceNSFWAgeRecord(t, rig.ts, adult.ID, true, true)
		seedVoiceNSFWPrivacy(t, rig.ts, adult.ID, true)

		nsfwVoiceID := rig.ts.CreateVoiceChannel(t, serverID, "optout-nsfw")
		_, err := rig.ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwVoiceID)
		require.NoError(t, err)
		sfwVoiceID := rig.ts.CreateVoiceChannel(t, serverID, "optout-sfw")

		rig.addVoiceParticipant(t, nsfwVoiceID, adult.ID)
		rig.addVoiceParticipant(t, sfwVoiceID, adult.ID)

		seedVoiceNSFWPrivacy(t, rig.ts, adult.ID, false)
		rig.enforcer.RecheckUserNSFW(adult.ID)

		discPayload := waitPayloadFor(t, rig.disc, "nsfw channel disconnect", map[string]bool{adult.ID: true})
		assert.Equal(t, nsfwVoiceID, discPayload["channelId"])
		assertNoPayload(t, rig.disc, "no disconnect for sfw channel")
	})

	t.Run("join-vs-NSFW race backstop via RecheckParticipant evicts ineligible joiner", func(t *testing.T) {
		rig := setupEnforcerRig(t)
		defer rig.enforcer.Close()

		owner := rig.ts.CreateTestUser(t, "evict_race_owner")
		ineligible := rig.ts.CreateTestUser(t, "evict_race_inelig")
		serverID := rig.ts.CreateTestServer(t, owner.ID, "NSFW Race Evict")
		rig.ts.AddMemberToServer(t, serverID, ineligible.ID, roleMember)

		nsfwVoiceID := rig.ts.CreateVoiceChannel(t, serverID, "race-nsfw")
		_, err := rig.ts.DB.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwVoiceID)
		require.NoError(t, err)

		rig.enforcer.RecheckParticipant(nsfwVoiceID, ineligible.ID)

		discPayload := waitPayloadFor(t, rig.disc, "race disconnect", map[string]bool{ineligible.ID: true})
		assert.Equal(t, nsfwVoiceID, discPayload["channelId"])
	})
}
