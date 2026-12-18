package invites_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupDirectoryInviteRouter(t *testing.T) (*testhelpers.TestServer, *gin.Engine) {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	h := invites.NewHandler(ts.DB, log, ts.Hub, rbacResolver)
	h.SetServerTierResolver(newStubServerTierResolver())

	r := gin.New()
	r.GET("/api/v1/invites/:code/preview", h.GetPublicInvitePreview)
	authed := r.Group("/api/v1")
	authed.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		authed.GET("/servers/:id/invites", h.ListInvites)
		authed.DELETE("/servers/:id/invites/:invite_id", h.RevokeInvite)
		authed.GET("/invites/:code", h.GetInviteInfo)
		authed.POST("/invites/join", h.JoinServer)
	}
	return ts, r
}

func setUserNSFWAccess(t *testing.T, ts *testhelpers.TestServer, userID string, ageVerified, nsfwEnabled bool) {
	t.Helper()
	if ageVerified {
		_, err := ts.DB.Exec(`
			INSERT INTO age_verification_records (
				user_id, valid_age, nsfw_auth, jurisdiction_obligation,
				client_signature, client_version, signature_key_version, canonical_version, last_change
			) VALUES ($1, TRUE, TRUE, 1, 'test-sig', '0.2.0', 1, 1, NOW())
			ON CONFLICT (user_id) DO UPDATE SET valid_age = TRUE, nsfw_auth = TRUE
		`, userID)
		require.NoError(t, err)
	}
	_, err := ts.DB.Exec(`
		INSERT INTO privacy_settings (user_id, nsfw_access_enabled)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE SET nsfw_access_enabled = $2
	`, userID, nsfwEnabled)
	require.NoError(t, err)
}

func TestDirectoryInvites_ListProtectAndJoinGates(t *testing.T) {
	ts, r := setupDirectoryInviteRouter(t)

	owner := ts.CreateTestUser(t, "dirinv_owner")
	joiner := ts.CreateTestUser(t, "dirinv_joiner")
	banned := ts.CreateTestUser(t, "dirinv_banned")
	ownerID, ownerToken := owner.ID, owner.AccessToken
	joinerID, joinerToken := joiner.ID, joiner.AccessToken
	bannedID, bannedToken := banned.ID, banned.AccessToken

	serverID := ts.CreateTestServer(t, ownerID, "Directory Invite Server")
	dirInviteID := uuid.NewString()
	dirCode := "DRVN2345"

	_, err := ts.DB.Exec(`
		INSERT INTO server_directory_listings (server_id, is_listed, tags, listed_at, is_nsfw)
		VALUES ($1, TRUE, ARRAY['gaming','community'], NOW(), TRUE)
	`, serverID)
	require.NoError(t, err)

	_, err = ts.DB.Exec(`
		INSERT INTO server_invites (id, server_id, code, created_by, max_uses, expires_at, is_directory_invite)
		VALUES ($1, $2, $3, NULL, NULL, NULL, TRUE)
	`, dirInviteID, serverID, dirCode)
	require.NoError(t, err)

	// 1. ListInvites returns system-owned directory invite with nil created_by/creator_username.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers/"+serverID+"/invites", nil)
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var listBody struct {
		Invites []struct {
			ID                string  `json:"id"`
			Code              string  `json:"code"`
			CreatedBy         *string `json:"created_by"`
			CreatorUsername   *string `json:"creator_username"`
			IsDirectoryInvite bool    `json:"is_directory_invite"`
		} `json:"invites"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listBody))
	require.Len(t, listBody.Invites, 1)
	assert.Equal(t, dirInviteID, listBody.Invites[0].ID)
	assert.True(t, listBody.Invites[0].IsDirectoryInvite)
	assert.Nil(t, listBody.Invites[0].CreatedBy)
	assert.Nil(t, listBody.Invites[0].CreatorUsername)

	// 2. RevokeInvite refuses revoking active directory invite directly.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/invites/"+dirInviteID, nil)
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_invite_protected")

	// 3. Public preview hides NSFW directory invites.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/invites/"+dirCode+"/preview", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"valid":false`)

	// 4. GetInviteInfo and JoinServer enforce 403 nsfw_access_required for ineligible user.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/invites/"+dirCode, nil)
	req.Header.Set("Authorization", "Bearer "+joinerToken)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "nsfw_access_required")

	joinPayload, _ := json.Marshal(map[string]string{"code": dirCode})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/invites/join", bytes.NewReader(joinPayload))
	req.Header.Set("Authorization", "Bearer "+joinerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "nsfw_access_required")

	// 5. Eligible user (age verified + opted in) succeeds on GetInviteInfo and JoinServer.
	setUserNSFWAccess(t, ts, joinerID, true, true)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/invites/"+dirCode, nil)
	req.Header.Set("Authorization", "Bearer "+joinerToken)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)

	req = httptest.NewRequest(http.MethodPost, "/api/v1/invites/join", bytes.NewReader(joinPayload))
	req.Header.Set("Authorization", "Bearer "+joinerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	// Re-joining returns 409 Conflict.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/invites/join", bytes.NewReader(joinPayload))
	req.Header.Set("Authorization", "Bearer "+joinerToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code)

	// 6. Banned user is rejected with 403 even with NSFW access.
	setUserNSFWAccess(t, ts, bannedID, true, true)
	_, err = ts.DB.Exec(`INSERT INTO server_bans (server_id, user_id, banned_by) VALUES ($1, $2, $3)`, serverID, bannedID, ownerID)
	require.NoError(t, err)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/invites/join", bytes.NewReader(joinPayload))
	req.Header.Set("Authorization", "Bearer "+bannedToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// 7. Non-NSFW directory invite is visible on public preview; revoked invite returns 410 Gone on join.
	_, err = ts.DB.Exec(`UPDATE server_directory_listings SET is_nsfw = FALSE WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/invites/"+dirCode+"/preview", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"valid":true`)

	_, err = ts.DB.Exec(`UPDATE server_invites SET is_revoked = TRUE WHERE id = $1`, dirInviteID)
	require.NoError(t, err)
	other := ts.CreateTestUser(t, "dirinv_other")
	otherToken := other.AccessToken
	req = httptest.NewRequest(http.MethodPost, "/api/v1/invites/join", bytes.NewReader(joinPayload))
	req.Header.Set("Authorization", "Bearer "+otherToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusGone, rec.Code)

	// Revoked NSFW directory invite must STILL enforce 403 nsfw_access_required on GetInviteInfo.
	_, err = ts.DB.Exec(`UPDATE server_directory_listings SET is_nsfw = TRUE WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/invites/"+dirCode, nil)
	req.Header.Set("Authorization", "Bearer "+otherToken)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "nsfw_access_required")
}
