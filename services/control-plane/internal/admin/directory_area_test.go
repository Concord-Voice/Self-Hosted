package admin_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func directoryActingAdminCtx(db *sql.DB, adminID func() string) gin.HandlerFunc {
	return func(c *gin.Context) {
		id := adminID()
		var gen int64
		if db != nil && id != "" {
			_ = db.QueryRowContext(c.Request.Context(), `SELECT session_generation FROM admin_users WHERE id = $1`, id).Scan(&gen)
		}
		c.Set("admin_id", id)
		c.Set("admin_session_binding", "test-session")
		c.Set("admin_session_generation", gen)
		c.Next()
	}
}

func adminDirectoryEngine(t *testing.T, db *sql.DB, rdb *redis.Client, actingAdminID string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h, err := admin.NewHandler(db, rdb, logger.NewWithWriter(&bytes.Buffer{}), authHandlerCfg())
	require.NoError(t, err)
	r := gin.New()
	r.Use(directoryActingAdminCtx(db, func() string { return actingAdminID }))
	r.GET("/admin/api/v1/directory/servers", h.DirectoryListServers)
	r.POST("/admin/api/v1/directory/stepup", h.DirectoryStepUpBegin)
	r.POST("/admin/api/v1/directory/servers/:id/delist", h.DirectoryDelistServer)
	r.POST("/admin/api/v1/directory/servers/:id/reinstate", h.DirectoryReinstateServer)
	r.POST("/admin/api/v1/directory/servers/:id/allowlist", h.DirectoryAllowlistGrant)
	r.POST("/admin/api/v1/directory/servers/:id/allowlist/revoke", h.DirectoryAllowlistRevoke)
	return r
}

func seedDirectoryTestServer(t *testing.T, db *sql.DB, name string, listed bool, delistedReason *string) string {
	t.Helper()
	ownerID := uuid.NewString()
	serverID := uuid.NewString()
	ctx := context.Background()

	_, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, email_verified)
		VALUES ($1, $2, $3, 'test-hash', TRUE)
	`, ownerID, "diradmin_"+ownerID[:8], "diradmin_"+ownerID[:8]+"@example.com")
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `
		INSERT INTO servers (id, name, owner_id)
		VALUES ($1, $2, $3)
	`, serverID, name, ownerID)
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `
		INSERT INTO server_members (server_id, user_id, role)
		VALUES ($1, $2, 'owner')
	`, serverID, ownerID)
	require.NoError(t, err)

	if listed {
		_, err = db.ExecContext(ctx, `
			INSERT INTO server_directory_listings (
				server_id, is_listed, description, primary_language, tags, keywords, listed_at
			) VALUES ($1, TRUE, 'Test public server', 'en', ARRAY['Gaming'], ARRAY['concord'], NOW())
		`, serverID)
		require.NoError(t, err)

		_, err = db.ExecContext(ctx, `
			INSERT INTO server_invites (code, server_id, created_by, is_directory_invite, is_revoked)
			VALUES ($1, $2, NULL, TRUE, FALSE)
		`, serverID[:8], serverID)
		require.NoError(t, err)
	} else if delistedReason != nil {
		_, err = db.ExecContext(ctx, `
			INSERT INTO server_directory_listings (
				server_id, is_listed, description, primary_language, tags, keywords, delisted_at, delisted_reason
			) VALUES ($1, FALSE, 'Test delisted server', 'en', ARRAY['Community'], ARRAY['ops'], NOW(), $2)
		`, serverID, *delistedReason)
		require.NoError(t, err)
	}

	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM servers WHERE id = $1`, serverID)
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, ownerID)
	})

	return serverID
}

func directoryStepUpBegin(t *testing.T, engine *gin.Engine, action, serverID string) (string, string) {
	t.Helper()
	return stepUpBegin(t, engine, "/admin/api/v1/directory/stepup", map[string]any{
		"action":    action,
		"server_id": serverID,
	})
}

func TestAdminDirectory_ListSearchAndFilter(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	actingID, _, _ := enrolledAdmin(t, db, rdb)
	engine := adminDirectoryEngine(t, db, rdb, actingID)

	listedName := "Airspace_Listed_" + uuid.NewString()[:6]
	delistedName := "Airspace_Delisted_" + uuid.NewString()[:6]
	reason := "Terms of Service spam violation"
	listedID := seedDirectoryTestServer(t, db, listedName, true, nil)
	delistedID := seedDirectoryTestServer(t, db, delistedName, false, &reason)

	req := httptest.NewRequest(http.MethodGet, "/admin/api/v1/directory/servers?status=listed&q="+listedName, nil)
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var listResp struct {
		Servers []struct {
			ServerID       string   `json:"server_id"`
			ServerName     string   `json:"server_name"`
			MemberCount    int      `json:"member_count"`
			IsListed       bool     `json:"is_listed"`
			IsDelisted     bool     `json:"is_delisted"`
			DelistedReason *string  `json:"delisted_reason"`
			Tags           []string `json:"tags"`
			Keywords       []string `json:"keywords"`
		} `json:"servers"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
	require.Len(t, listResp.Servers, 1)
	assert.Equal(t, listedID, listResp.Servers[0].ServerID)
	assert.Equal(t, listedName, listResp.Servers[0].ServerName)
	assert.Equal(t, 1, listResp.Servers[0].MemberCount)
	assert.True(t, listResp.Servers[0].IsListed)
	assert.False(t, listResp.Servers[0].IsDelisted)
	assert.Nil(t, listResp.Servers[0].DelistedReason)

	req = httptest.NewRequest(http.MethodGet, "/admin/api/v1/directory/servers?status=delisted&q="+delistedID, nil)
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
	require.Len(t, listResp.Servers, 1)
	assert.Equal(t, delistedID, listResp.Servers[0].ServerID)
	assert.False(t, listResp.Servers[0].IsListed)
	assert.True(t, listResp.Servers[0].IsDelisted)
	require.NotNil(t, listResp.Servers[0].DelistedReason)
	assert.Equal(t, reason, *listResp.Servers[0].DelistedReason)

	req = httptest.NewRequest(http.MethodGet, "/admin/api/v1/directory/servers?q=%25_no_such_wildcard", nil)
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
	assert.Empty(t, listResp.Servers)

	for _, badQuery := range []string{
		"status=invalid",
		"limit=0",
		"limit=51",
		"limit=abc",
		"q=" + strings.Repeat("a", 101),
	} {
		req = httptest.NewRequest(http.MethodGet, "/admin/api/v1/directory/servers?"+badQuery, nil)
		rec = httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code, badQuery)
	}
}

func TestAdminDirectory_DelistAndReinstateFlow(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)
	ctx := context.Background()

	actingID, _, va := enrolledAdmin(t, db, rdb)
	engine := adminDirectoryEngine(t, db, rdb, actingID)

	serverID := seedDirectoryTestServer(t, db, "Airspace_Moderation_Target", true, nil)
	otherServerID := uuid.NewString()

	for _, badReason := range []string{"", "   ", "bad", strings.Repeat("x", 501), "bad\x00reason"} {
		rec := postJSON(engine, "/admin/api/v1/directory/servers/"+serverID+"/delist", map[string]any{
			"reason": badReason,
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code, badReason)
	}

	rec := postJSON(engine, "/admin/api/v1/directory/servers/"+serverID+"/delist", map[string]any{
		"reason": "TOS violation: spam",
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	otherHandle, otherChallenge := directoryStepUpBegin(t, engine, "delist", otherServerID)
	rec = postJSON(engine, "/admin/api/v1/directory/servers/"+serverID+"/delist", map[string]any{
		"reason": "TOS violation: spam",
		"stepup": map[string]any{
			"handle":    otherHandle,
			"assertion": signStepUp(t, va, otherChallenge, flagUP|flagUV),
		},
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	handle, challenge := directoryStepUpBegin(t, engine, "delist", serverID)
	delistReason := "Confirmed TOS abuse report #9001"
	rec = postJSON(engine, "/admin/api/v1/directory/servers/"+serverID+"/delist", map[string]any{
		"reason": delistReason,
		"stepup": map[string]any{
			"handle":    handle,
			"assertion": signStepUp(t, va, challenge, flagUP|flagUV),
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var isListed bool
	var storedDelistedAt sql.NullTime
	var storedReason sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT is_listed, delisted_at, delisted_reason
		FROM server_directory_listings WHERE server_id = $1
	`, serverID).Scan(&isListed, &storedDelistedAt, &storedReason))
	assert.False(t, isListed)
	assert.True(t, storedDelistedAt.Valid)
	assert.True(t, storedReason.Valid)
	assert.Equal(t, delistReason, storedReason.String)

	var activeInvites int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM server_invites
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
	`, serverID).Scan(&activeInvites))
	assert.Equal(t, 0, activeInvites)

	reinstateHandle, reinstateChallenge := directoryStepUpBegin(t, engine, "reinstate", serverID)
	rec = postJSON(engine, "/admin/api/v1/directory/servers/"+serverID+"/reinstate", map[string]any{
		"reason": "Appeal verified",
		"stepup": map[string]any{
			"handle":    reinstateHandle,
			"assertion": signStepUp(t, va, reinstateChallenge, flagUP|flagUV),
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT is_listed, delisted_at, delisted_reason
		FROM server_directory_listings WHERE server_id = $1
	`, serverID).Scan(&isListed, &storedDelistedAt, &storedReason))
	assert.False(t, isListed)
	assert.False(t, storedDelistedAt.Valid)
	assert.False(t, storedReason.Valid)

	missingID := uuid.NewString()
	missingHandle, missingChallenge := directoryStepUpBegin(t, engine, "delist", missingID)
	rec = postJSON(engine, "/admin/api/v1/directory/servers/"+missingID+"/delist", map[string]any{
		"reason": "Unknown server check",
		"stepup": map[string]any{
			"handle":    missingHandle,
			"assertion": signStepUp(t, va, missingChallenge, flagUP|flagUV),
		},
	})
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestAdminDirectory_AllowlistGrantAndHardRevoke(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)
	ctx := context.Background()

	actingID, _, va := enrolledAdmin(t, db, rdb)
	engine := adminDirectoryEngine(t, db, rdb, actingID)

	officialID := seedDirectoryTestServer(t, db, "Concord Voice", true, nil)
	wearerID := uuid.NewString()
	_, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, email_verified, badge_server_id)
		VALUES ($1, $2, $3, 'test-hash', TRUE, $4)
	`, wearerID, "wearer_"+wearerID[:8], "wearer_"+wearerID[:8]+"@example.com", officialID)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, wearerID)
	})

	_, err = db.ExecContext(ctx, `
		UPDATE servers SET tag_text = 'CNCRD', tag_icon = 'shield', tag_color = 'cobalt' WHERE id = $1
	`, officialID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO server_vanity_invites (server_id, slug, use_count, created_by)
		SELECT $1, 'concord', 3, owner_id FROM servers WHERE id = $1
	`, officialID)
	require.NoError(t, err)

	grantHandle, grantChallenge := directoryStepUpBegin(t, engine, "allowlist_grant", officialID)
	grantReason := "Official Concord Voice community server"
	rec := postJSON(engine, "/admin/api/v1/directory/servers/"+officialID+"/allowlist", map[string]any{
		"reason": grantReason,
		"stepup": map[string]any{
			"handle":    grantHandle,
			"assertion": signStepUp(t, va, grantChallenge, flagUP|flagUV),
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var grantResp struct {
		ServerID             string `json:"server_id"`
		IsBrandAllowlisted   bool   `json:"is_brand_allowlisted"`
		BrandAllowlistReason string `json:"brand_allowlist_reason"`
		BrandAllowlistedAt   string `json:"brand_allowlisted_at"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &grantResp))
	assert.Equal(t, officialID, grantResp.ServerID)
	assert.True(t, grantResp.IsBrandAllowlisted)
	assert.Equal(t, grantReason, grantResp.BrandAllowlistReason)
	assert.NotEmpty(t, grantResp.BrandAllowlistedAt)

	req := httptest.NewRequest(http.MethodGet, "/admin/api/v1/directory/servers?status=allowlisted&q="+officialID, nil)
	res := httptest.NewRecorder()
	engine.ServeHTTP(res, req)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	var listResp struct {
		Servers []struct {
			ServerID             string  `json:"server_id"`
			IsBrandAllowlisted   bool    `json:"is_brand_allowlisted"`
			BrandAllowlistReason *string `json:"brand_allowlist_reason"`
			BrandAllowlistedAt   *string `json:"brand_allowlisted_at"`
		} `json:"servers"`
	}
	require.NoError(t, json.Unmarshal(res.Body.Bytes(), &listResp))
	require.Len(t, listResp.Servers, 1)
	assert.True(t, listResp.Servers[0].IsBrandAllowlisted)
	require.NotNil(t, listResp.Servers[0].BrandAllowlistReason)
	assert.Equal(t, grantReason, *listResp.Servers[0].BrandAllowlistReason)
	assert.NotNil(t, listResp.Servers[0].BrandAllowlistedAt)

	revokeHandle, revokeChallenge := directoryStepUpBegin(t, engine, "allowlist_revoke", officialID)
	rec = postJSON(engine, "/admin/api/v1/directory/servers/"+officialID+"/allowlist/revoke", map[string]any{
		"reason": "Revoking exemption after audit",
		"stepup": map[string]any{
			"handle":    revokeHandle,
			"assertion": signStepUp(t, va, revokeChallenge, flagUP|flagUV),
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var revokeResp struct {
		ServerID      string `json:"server_id"`
		Revoked       bool   `json:"revoked"`
		Unlisted      bool   `json:"unlisted"`
		VanityCleared bool   `json:"vanity_cleared"`
		TagCleared    bool   `json:"tag_cleared"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &revokeResp))
	assert.Equal(t, officialID, revokeResp.ServerID)
	assert.True(t, revokeResp.Revoked)
	assert.True(t, revokeResp.Unlisted)
	assert.True(t, revokeResp.VanityCleared)
	assert.True(t, revokeResp.TagCleared)

	var isListed bool
	var delistedAt sql.NullTime
	require.NoError(t, db.QueryRowContext(ctx, `SELECT is_listed, delisted_at FROM server_directory_listings WHERE server_id = $1`, officialID).Scan(&isListed, &delistedAt))
	assert.False(t, isListed)
	assert.False(t, delistedAt.Valid)

	var activeInvites int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_invites WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE`, officialID).Scan(&activeInvites))
	assert.Equal(t, 0, activeInvites)

	var slug sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `SELECT slug FROM server_vanity_invites WHERE server_id = $1`, officialID).Scan(&slug))
	assert.False(t, slug.Valid)

	var tagText sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `SELECT tag_text FROM servers WHERE id = $1`, officialID).Scan(&tagText))
	assert.False(t, tagText.Valid)

	var badgeServer sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `SELECT badge_server_id FROM users WHERE id = $1`, wearerID).Scan(&badgeServer))
	assert.False(t, badgeServer.Valid)

	var grantAudit, revokeAudit int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_audit_log WHERE event_type = $1 AND detail->>'server_id' = $2 AND result = 'success'`, admin.EventDirectoryAllowlistGranted, officialID).Scan(&grantAudit))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_audit_log WHERE event_type = $1 AND detail->>'server_id' = $2 AND result = 'success' AND (detail->>'unlisted')::boolean = TRUE AND (detail->>'vanity_cleared')::boolean = TRUE AND (detail->>'tag_cleared')::boolean = TRUE`, admin.EventDirectoryAllowlistRevoked, officialID).Scan(&revokeAudit))
	assert.Equal(t, 1, grantAudit)
	assert.Equal(t, 1, revokeAudit)

	cleanID := seedDirectoryTestServer(t, db, "Airspace Pilots", true, nil)
	_, err = db.ExecContext(ctx, `UPDATE server_directory_listings SET keywords = ARRAY['flight'] WHERE server_id = $1`, cleanID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `UPDATE servers SET tag_text = 'APEX', tag_icon = 'shield', tag_color = 'cobalt' WHERE id = $1`, cleanID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO server_vanity_invites (server_id, slug, use_count, created_by) SELECT $1, 'airspace-pilots', 1, owner_id FROM servers WHERE id = $1`, cleanID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO server_reserved_term_allowlist (server_id, reason, granted_by) VALUES ($1, 'Temporary review', $2)`, cleanID, actingID)
	require.NoError(t, err)

	cleanHandle, cleanChallenge := directoryStepUpBegin(t, engine, "allowlist_revoke", cleanID)
	rec = postJSON(engine, "/admin/api/v1/directory/servers/"+cleanID+"/allowlist/revoke", map[string]any{
		"stepup": map[string]any{
			"handle":    cleanHandle,
			"assertion": signStepUp(t, va, cleanChallenge, flagUP|flagUV),
		},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &revokeResp))
	assert.True(t, revokeResp.Revoked)
	assert.False(t, revokeResp.Unlisted)
	assert.False(t, revokeResp.VanityCleared)
	assert.False(t, revokeResp.TagCleared)
}

func TestAdminDirectory_NilDBReturns503(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	h, err := admin.NewHandler(nil, rdb, logger.NewWithWriter(&bytes.Buffer{}), authHandlerCfg())
	require.NoError(t, err)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("admin_id", uuid.NewString())
		c.Set("admin_session_binding", "test-session")
		c.Next()
	})
	r.GET("/admin/api/v1/directory/servers", h.DirectoryListServers)
	r.POST("/admin/api/v1/directory/stepup", h.DirectoryStepUpBegin)
	r.POST("/admin/api/v1/directory/servers/:id/delist", h.DirectoryDelistServer)
	r.POST("/admin/api/v1/directory/servers/:id/reinstate", h.DirectoryReinstateServer)
	r.POST("/admin/api/v1/directory/servers/:id/allowlist", h.DirectoryAllowlistGrant)
	r.POST("/admin/api/v1/directory/servers/:id/allowlist/revoke", h.DirectoryAllowlistRevoke)

	serverID := uuid.NewString()
	req := httptest.NewRequest(http.MethodGet, "/admin/api/v1/directory/servers", nil)
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	assert.Equal(t, http.StatusServiceUnavailable, res.Code)

	assert.Equal(t, http.StatusServiceUnavailable, postJSON(r, "/admin/api/v1/directory/stepup", map[string]any{
		"action":    "allowlist_grant",
		"server_id": serverID,
	}).Code)
	assert.Equal(t, http.StatusServiceUnavailable, postJSON(r, "/admin/api/v1/directory/servers/"+serverID+"/allowlist", map[string]any{
		"reason": "Official server allowlist",
	}).Code)
	assert.Equal(t, http.StatusServiceUnavailable, postJSON(r, "/admin/api/v1/directory/servers/"+serverID+"/allowlist/revoke", map[string]any{}).Code)
}
