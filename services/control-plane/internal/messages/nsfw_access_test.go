package messages_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type messageNSFWErrorPayload struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func seedMessagesNSFWAgeRecord(t *testing.T, ts *testhelpers.TestServer, userID string, validAge, nsfwAuth bool) {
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

func seedMessagesNSFWPrivacy(t *testing.T, ts *testhelpers.TestServer, userID string, enabled bool) {
	t.Helper()
	_, err := ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, $2)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = EXCLUDED.nsfw_access_enabled`,
		userID, enabled,
	)
	require.NoError(t, err)
}

func setMessagesChannelNSFW(t *testing.T, ts *testhelpers.TestServer, channelID string, isNSFW bool) {
	t.Helper()
	_, err := ts.DB.Exec(`UPDATE channels SET is_nsfw = $2 WHERE id = $1`, channelID, isNSFW)
	require.NoError(t, err)
}

func requireNSFWAccessDenied(t *testing.T, w *httptest.ResponseRecorder, action string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, "%s expected 403, body=%s", action, w.Body.String())
	var payload messageNSFWErrorPayload
	testhelpers.ParseJSON(t, w, &payload)
	assert.Equal(t, "nsfw_access_required", payload.Code, "%s must return code nsfw_access_required", action)
}

func TestMessagesEndpoints_NSFWAccessGate(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "msgnsfwowner")
	serverID := ts.CreateTestServer(t, owner.ID, "NSFW Messages Server")
	nsfwChannelID := ts.CreateTestChannel(t, serverID, "nsfw-chat")
	setMessagesChannelNSFW(t, ts, nsfwChannelID, true)
	sfwChannelID := ts.CreateTestChannel(t, serverID, "sfw-chat")

	// Seed an ineligible user builder; every user gets "admin" role so RBAC
	// permits all 9 endpoints and only the NSFW gate refuses.
	setupMember := func(label string, seedAge, validAge, nsfwAuth, seedPrivacy, privacyEnabled bool) testhelpers.TestUser {
		u := ts.CreateTestUser(t, label)
		ts.AddMemberToServer(t, serverID, u.ID, "admin")
		if seedAge {
			seedMessagesNSFWAgeRecord(t, ts, u.ID, validAge, nsfwAuth)
		}
		if seedPrivacy {
			seedMessagesNSFWPrivacy(t, ts, u.ID, privacyEnabled)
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
			name:  "unverified user (no age record)",
			label: "msgnsfw_unverified",
		},
		{
			name:           "16yo user (valid_age=true, nsfw_auth=false, opt-in ignored)",
			label:          "msgnsfw_teen16",
			seedAge:        true,
			validAge:       true,
			nsfwAuth:       false,
			seedPrivacy:    true,
			privacyEnabled: true,
		},
		{
			name:           "underage record (valid_age=false, nsfw_auth=true)",
			label:          "msgnsfw_underage",
			seedAge:        true,
			validAge:       false,
			nsfwAuth:       true,
			seedPrivacy:    true,
			privacyEnabled: true,
		},
		{
			name:           "18+ adult with nsfw_access_enabled=false",
			label:          "msgnsfw_disabled",
			seedAge:        true,
			validAge:       true,
			nsfwAuth:       true,
			seedPrivacy:    true,
			privacyEnabled: false,
		},
	}

	for _, tc := range ineligibleCases {
		t.Run("refuses "+tc.name+" across all 9 message/pin/reaction endpoints", func(t *testing.T) {
			actor := setupMember(tc.label, tc.seedAge, tc.validAge, tc.nsfwAuth, tc.seedPrivacy, tc.privacyEnabled)
			headers := testhelpers.AuthHeaders(actor.AccessToken)
			// Seed messages authored by actor so UpdateMessage also passes ownership check before NSFW gate.
			actorMsgID := ts.CreateTestMessage(t, nsfwChannelID, actor, testhelpers.ValidCiphertext())

			// 1. GetMessages
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodGet, fmt.Sprintf("/api/v1/channels/%s/messages", nsfwChannelID), nil, headers,
			), "GetMessages")

			// 2. GetMessagesBulk
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodGet, fmt.Sprintf("/api/v1/channels/%s/messages/bulk", nsfwChannelID), nil, headers,
			), "GetMessagesBulk")

			// 3. SendMessage
			beforeCount := countMessagesByChannelAndUser(t, ts, nsfwChannelID, actor.ID)
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodPost, "/api/v1/messages", map[string]any{
					"channel_id":  nsfwChannelID,
					"content":     testhelpers.ValidCiphertext(),
					"key_version": 1,
				}, headers,
			), "SendMessage")
			assert.Equal(t, beforeCount, countMessagesByChannelAndUser(t, ts, nsfwChannelID, actor.ID),
				"SendMessage refusal must not persist a message")

			// 4. UpdateMessage
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodPatch, "/api/v1/messages/"+actorMsgID, map[string]any{
					"content":     testhelpers.ValidCiphertext(),
					"key_version": 1,
				}, headers,
			), "UpdateMessage")

			// 5. DeleteMessage
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodDelete, "/api/v1/messages/"+actorMsgID, nil, headers,
			), "DeleteMessage")

			// 6. SuppressEmbeds
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodPost, fmt.Sprintf("/api/v1/messages/%s/suppress-embeds", actorMsgID), nil, headers,
			), "SuppressEmbeds")

			// 7. PinMessage
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodPost, fmt.Sprintf("/api/v1/messages/%s/pin", actorMsgID), nil, headers,
			), "PinMessage")

			// 8. GetChannelPins
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodGet, fmt.Sprintf("/api/v1/channels/%s/pins", nsfwChannelID), nil, headers,
			), "GetChannelPins")

			// 9. ToggleReaction
			requireNSFWAccessDenied(t, ts.DoRequest(
				http.MethodPut, fmt.Sprintf("/api/v1/messages/%s/reactions", actorMsgID), map[string]string{
					"emoji": "👍",
				}, headers,
			), "ToggleReaction")
		})
	}

	exerciseSuccess := func(t *testing.T, actor testhelpers.TestUser, channelID string) {
		t.Helper()
		headers := testhelpers.AuthHeaders(actor.AccessToken)
		editAndPinMsgID := ts.CreateTestMessage(t, channelID, actor, testhelpers.ValidCiphertext())
		deleteMsgID := ts.CreateTestMessage(t, channelID, actor, testhelpers.ValidCiphertext())

		wGet := ts.DoRequest(http.MethodGet, fmt.Sprintf("/api/v1/channels/%s/messages", channelID), nil, headers)
		assert.Equal(t, http.StatusOK, wGet.Code)

		wBulk := ts.DoRequest(http.MethodGet, fmt.Sprintf("/api/v1/channels/%s/messages/bulk", channelID), nil, headers)
		assert.Equal(t, http.StatusOK, wBulk.Code)

		wSend := ts.DoRequest(http.MethodPost, "/api/v1/messages", map[string]any{
			"channel_id":  channelID,
			"content":     testhelpers.ValidCiphertext(),
			"key_version": 1,
		}, headers)
		assert.Equal(t, http.StatusCreated, wSend.Code)

		wEdit := ts.DoRequest(http.MethodPatch, "/api/v1/messages/"+editAndPinMsgID, map[string]any{
			"content":     testhelpers.ValidCiphertext(),
			"key_version": 1,
		}, headers)
		assert.Equal(t, http.StatusOK, wEdit.Code)

		wSuppress := ts.DoRequest(http.MethodPost, fmt.Sprintf("/api/v1/messages/%s/suppress-embeds", editAndPinMsgID), nil, headers)
		assert.Equal(t, http.StatusOK, wSuppress.Code)

		wPin := ts.DoRequest(http.MethodPost, fmt.Sprintf("/api/v1/messages/%s/pin", editAndPinMsgID), nil, headers)
		assert.Equal(t, http.StatusOK, wPin.Code)

		wPins := ts.DoRequest(http.MethodGet, fmt.Sprintf("/api/v1/channels/%s/pins", channelID), nil, headers)
		assert.Equal(t, http.StatusOK, wPins.Code)

		wReact := ts.DoRequest(http.MethodPut, fmt.Sprintf("/api/v1/messages/%s/reactions", editAndPinMsgID), map[string]string{
			"emoji": "👍",
		}, headers)
		assert.Equal(t, http.StatusOK, wReact.Code)

		wDelete := ts.DoRequest(http.MethodDelete, "/api/v1/messages/"+deleteMsgID, nil, headers)
		assert.Equal(t, http.StatusOK, wDelete.Code)
	}

	t.Run("allows eligible 18+ opted-in user across all 9 endpoints on NSFW channel", func(t *testing.T) {
		eligible := setupMember("msgnsfw_eligible", true, true, true, true, true)
		exerciseSuccess(t, eligible, nsfwChannelID)
	})

	t.Run("allows unverified user across all 9 endpoints on non-NSFW channel", func(t *testing.T) {
		unverifiedSFW := setupMember("msgsfw_unverified", false, false, false, false, false)
		exerciseSuccess(t, unverifiedSFW, sfwChannelID)
	})

	t.Run("returns standard RBAC 403 rather than nsfw_access_required when unprivileged member lacks channel view on NSFW channel", func(t *testing.T) {
		targetMsgID := ts.CreateTestMessage(t, nsfwChannelID, owner, testhelpers.ValidCiphertext())
		deniedMember := ts.CreateTestUser(t, "msgnsfw_rbac_denied")
		ts.AddMemberToServer(t, serverID, deniedMember.ID, "member")
		ts.CreateChannelOverride(t, nsfwChannelID, "user", deniedMember.ID, 0, int64(rbac.PermViewTextChannels|rbac.PermReadMessageHistory|rbac.PermSendMessages|rbac.PermPinMessages))

		headers := testhelpers.AuthHeaders(deniedMember.AccessToken)
		requireRBACForbidden := func(w *httptest.ResponseRecorder, action string) {
			t.Helper()
			require.Equal(t, http.StatusForbidden, w.Code, "%s expected 403, body=%s", action, w.Body.String())
			var payload messageNSFWErrorPayload
			testhelpers.ParseJSON(t, w, &payload)
			assert.NotEqual(t, "nsfw_access_required", payload.Code, "%s must not leak nsfw_access_required before RBAC", action)
		}

		wToggle := ts.DoRequest(http.MethodPut, fmt.Sprintf("/api/v1/messages/%s/reactions", targetMsgID), map[string]string{
			"emoji": "👍",
		}, headers)
		requireRBACForbidden(wToggle, "ToggleReaction")

		wGetReacts := ts.DoRequest(http.MethodGet, fmt.Sprintf("/api/v1/messages/%s/reactions", targetMsgID), nil, headers)
		requireRBACForbidden(wGetReacts, "GetReactions")

		wPin := ts.DoRequest(http.MethodPost, fmt.Sprintf("/api/v1/messages/%s/pin", targetMsgID), nil, headers)
		requireRBACForbidden(wPin, "PinMessage")

		wUnpin := ts.DoRequest(http.MethodDelete, fmt.Sprintf("/api/v1/messages/%s/pin", targetMsgID), nil, headers)
		requireRBACForbidden(wUnpin, "UnpinMessage")
	})
}
