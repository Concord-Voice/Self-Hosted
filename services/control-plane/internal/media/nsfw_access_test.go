package media

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mediaNSFWErrorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func seedMediaNSFWAgeRecord(t *testing.T, ts *testSetup, userID string, validAge, nsfwAuth bool) {
	t.Helper()
	_, err := ts.db.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, $2, $3, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		userID, validAge, nsfwAuth,
	)
	require.NoError(t, err)
}

func seedMediaNSFWPrivacy(t *testing.T, ts *testSetup, userID string, enabled bool) {
	t.Helper()
	_, err := ts.db.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, $2)
		 ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = EXCLUDED.nsfw_access_enabled`,
		userID, enabled,
	)
	require.NoError(t, err)
}

func addMediaMemberWithPerms(t *testing.T, ts *testSetup, serverID, userID, roleName string, perms rbac.Permission) {
	t.Helper()
	_, err := ts.db.Exec(
		`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`,
		serverID, userID,
	)
	require.NoError(t, err)
	ts.createTestRoleWithPerms(t, serverID, userID, roleName, perms)
}

func newMediaGinContext() (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	return c, w
}

func TestMediaChannelAccess_NSFWGate(t *testing.T) {
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	rdb := mediaTestRedis(t)
	resolver := rbac.NewResolver(db, rbac.NewPermissionCache(rdb), logger.New("test"))
	ts := mediaTestWithResolver(t, db, resolver)

	ownerID := ts.createTestUser(t, "mediansfw_owner")
	serverID := ts.createTestServer(t, ownerID, "Media NSFW Server")

	nsfwChannelID := ts.createTestChannel(t, serverID, "nsfw-media")
	_, err := ts.db.Exec(`UPDATE channels SET is_nsfw = TRUE WHERE id = $1`, nsfwChannelID)
	require.NoError(t, err)

	sfwChannelID := ts.createTestChannel(t, serverID, "sfw-media")

	fullChannelPerms := rbac.PermViewTextChannels | rbac.PermReadMessageHistory | rbac.PermSendMessages | rbac.PermAttachFiles

	setupMember := func(label string, perms rbac.Permission, seedAge, validAge, nsfwAuth, seedPrivacy, privacyEnabled bool) string {
		uid := ts.createTestUser(t, label)
		addMediaMemberWithPerms(t, ts, serverID, uid, "role_"+label, perms)
		if seedAge {
			seedMediaNSFWAgeRecord(t, ts, uid, validAge, nsfwAuth)
		}
		if seedPrivacy {
			seedMediaNSFWPrivacy(t, ts, uid, privacyEnabled)
		}
		return uid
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
			label: "mnsfw_unverified",
		},
		{
			name:           "16yo user (valid_age=true, nsfw_auth=false)",
			label:          "mnsfw_teen16",
			seedAge:        true,
			validAge:       true,
			nsfwAuth:       false,
			seedPrivacy:    true,
			privacyEnabled: true,
		},
		{
			name:           "underage user (valid_age=false)",
			label:          "mnsfw_underage",
			seedAge:        true,
			validAge:       false,
			nsfwAuth:       true,
			seedPrivacy:    true,
			privacyEnabled: true,
		},
		{
			name:           "18+ adult with nsfw_access_enabled=false",
			label:          "mnsfw_disabled",
			seedAge:        true,
			validAge:       true,
			nsfwAuth:       true,
			seedPrivacy:    true,
			privacyEnabled: false,
		},
	}

	fileID := uuid.NewString()

	for _, tc := range ineligibleCases {
		t.Run("refuses "+tc.name+" on NSFW channel for upload and download", func(t *testing.T) {
			uid := setupMember(tc.label, fullChannelPerms, tc.seedAge, tc.validAge, tc.nsfwAuth, tc.seedPrivacy, tc.privacyEnabled)

			// Direct channelAccessAllowed check (zero required bit & ReadMessageHistory bit).
			allowedUpload, errUpload := ts.handler.channelAccessAllowed(t.Context(), uid, nsfwChannelID, 0)
			assert.False(t, allowedUpload)
			assert.ErrorIs(t, errUpload, errMediaNSFWAccessRequired)

			allowedDownload, errDownload := ts.handler.channelAccessAllowed(t.Context(), uid, nsfwChannelID, rbac.PermReadMessageHistory)
			assert.False(t, allowedDownload)
			assert.ErrorIs(t, errDownload, errMediaNSFWAccessRequired)

			// userHasChannelAccess returns 403 nsfw_access_required.
			upCtx, upW := newMediaGinContext()
			assert.False(t, ts.handler.userHasChannelAccess(upCtx, uid, nsfwChannelID))
			require.Equal(t, http.StatusForbidden, upW.Code)
			var upErr mediaNSFWErrorBody
			require.NoError(t, json.Unmarshal(upW.Body.Bytes(), &upErr))
			assert.Equal(t, "nsfw_access_required", upErr.Code)

			// userCanDownloadAttachment returns 403 nsfw_access_required.
			dlCtx, dlW := newMediaGinContext()
			assert.False(t, ts.handler.userCanDownloadAttachment(dlCtx, uid, ownerID, fileID, &nsfwChannelID, nil))
			require.Equal(t, http.StatusForbidden, dlW.Code)
			var dlErr mediaNSFWErrorBody
			require.NoError(t, json.Unmarshal(dlW.Body.Bytes(), &dlErr))
			assert.Equal(t, "nsfw_access_required", dlErr.Code)

			// Same ineligible member is allowed on non-NSFW channel.
			sfwUpCtx, sfwUpW := newMediaGinContext()
			assert.True(t, ts.handler.userHasChannelAccess(sfwUpCtx, uid, sfwChannelID))
			assert.Equal(t, http.StatusOK, sfwUpW.Code)

			sfwDlCtx, sfwDlW := newMediaGinContext()
			assert.True(t, ts.handler.userCanDownloadAttachment(sfwDlCtx, uid, ownerID, fileID, &sfwChannelID, nil))
			assert.Equal(t, http.StatusOK, sfwDlW.Code)
		})
	}

	t.Run("allows eligible 18+ opted-in member on NSFW channel", func(t *testing.T) {
		adultID := setupMember("mnsfw_eligible", fullChannelPerms, true, true, true, true, true)

		allowedUpload, err := ts.handler.channelAccessAllowed(t.Context(), adultID, nsfwChannelID, 0)
		require.NoError(t, err)
		assert.True(t, allowedUpload)

		allowedDownload, err := ts.handler.channelAccessAllowed(t.Context(), adultID, nsfwChannelID, rbac.PermReadMessageHistory)
		require.NoError(t, err)
		assert.True(t, allowedDownload)

		upCtx, _ := newMediaGinContext()
		assert.True(t, ts.handler.userHasChannelAccess(upCtx, adultID, nsfwChannelID))

		dlCtx, _ := newMediaGinContext()
		assert.True(t, ts.handler.userCanDownloadAttachment(dlCtx, adultID, ownerID, fileID, &nsfwChannelID, nil))
	})

	t.Run("member lacking view permission fails RBAC before NSFW check (returns 404 on download)", func(t *testing.T) {
		noViewAdult := setupMember("mnsfw_noview_adult", rbac.PermReadMessageHistory, true, true, true, true, true)

		allowed, err := ts.handler.channelAccessAllowed(t.Context(), noViewAdult, nsfwChannelID, rbac.PermReadMessageHistory)
		require.NoError(t, err)
		assert.False(t, allowed)

		dlCtx, dlW := newMediaGinContext()
		assert.False(t, ts.handler.userCanDownloadAttachment(dlCtx, noViewAdult, ownerID, fileID, &nsfwChannelID, nil))
		assert.Equal(t, http.StatusNotFound, dlW.Code)
	})
}
