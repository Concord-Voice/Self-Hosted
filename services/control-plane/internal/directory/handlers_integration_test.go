package directory_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/directory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubTierResolver struct {
	mu    sync.RWMutex
	tiers map[string]string
}

func newStubTierResolver() *stubTierResolver {
	return &stubTierResolver{tiers: make(map[string]string)}
}

func (s *stubTierResolver) setTier(serverID, tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tiers[serverID] = tier
}

func (s *stubTierResolver) GetServerTier(_ context.Context, serverID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t, ok := s.tiers[serverID]; ok {
		return t
	}
	return entitlements.TierGroundspeed
}

func (s *stubTierResolver) GetServerTiers(_ context.Context, serverIDs []string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(serverIDs))
	for _, id := range serverIDs {
		if t, ok := s.tiers[id]; ok {
			out[id] = t
		} else {
			out[id] = entitlements.TierGroundspeed
		}
	}
	return out
}

type stubMFAVerifier struct {
	allow bool
}

func (s *stubMFAVerifier) IsEnabled(_ context.Context, _ string) bool {
	return s.allow
}

func (s *stubMFAVerifier) GetEnabledMethods(_ context.Context, _ string) ([]string, error) {
	return []string{"totp"}, nil
}

func (s *stubMFAVerifier) VerifyCode(_ context.Context, _ string, _ stepup.Purpose, _ string) (bool, error) {
	return s.allow, nil
}

func (s *stubMFAVerifier) VerifyCodeTx(_ context.Context, _ *sql.Tx, _ string, _ stepup.Purpose, _ string) (bool, error) {
	return s.allow, nil
}

type dirHarness struct {
	ts           *testhelpers.TestServer
	router       *gin.Engine
	handler      *directory.Handler
	chHandler    *channels.Handler
	srvHandler   *servers.Handler
	tiers        *stubTierResolver
	mfa          *stubMFAVerifier
	rbacResolver *rbac.Resolver
}

func setupDirectoryHarness(t *testing.T, adminToken string) *dirHarness {
	return setupDirectoryHarnessWithAudit(t, adminToken, nil, nil)
}

func setupDirectoryHarnessWithAudit(t *testing.T, adminToken string, adminAudit *admin.AuditLog, log *logger.Logger) *dirHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	if log == nil {
		log = logger.New("test")
	}
	if adminAudit == nil {
		adminAudit = admin.NewAuditLog(ts.DB)
	}
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	tiers := newStubTierResolver()
	mfaV := &stubMFAVerifier{allow: false}

	h := directory.NewHandler(directory.HandlerDeps{
		DB:          ts.DB,
		Log:         log,
		Redis:       ts.Redis,
		Resolver:    rbacResolver,
		ServerTiers: tiers,
		MFAVerifier: mfaV,
		AdminAudit:  adminAudit,
		AdminToken:  adminToken,
	})

	chH := channels.NewHandler(ts.DB, log, ts.Hub, rbacResolver, ts.Redis, tiers)
	auditWriter := rbac.NewAuditWriter(ts.DB, log)
	rbacHandler := rbac.NewHandler(ts.DB, log, ts.Redis, ts.Hub, rbacResolver, permCache, auditWriter)
	chH.SetAuthorityHandler(rbacHandler)
	chH.SetMFAVerifier(mfaV)
	chH.SetNSFWRatioHook(directory.SyncAutoNSFWTx)

	srvH := servers.NewHandler(ts.DB, log, ts.Hub, rbacResolver, tiers)
	srvH.SetMFAVerifier(mfaV)
	srvH.SetRedis(ts.Redis)
	srvH.SetDirectorySearchSyncHook(directory.SyncServerNameTx)

	r := gin.New()
	authed := r.Group("/api/v1")
	authed.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		authed.GET("/directory/servers", h.SearchServers)
		authed.GET("/servers/:id/directory", h.GetServerDirectory)
		authed.PUT("/servers/:id/directory", h.UpsertServerDirectory)
		authed.DELETE("/servers/:id/directory", h.DeleteServerDirectory)
		authed.POST("/servers/:id/directory/rotate-invite", h.RotateDirectoryInvite)
		authed.PATCH("/servers/:id", srvH.UpdateServer)

		authed.POST("/channels", chH.CreateChannel)
		authed.PATCH("/channels/:id", chH.UpdateChannel)
		authed.DELETE("/channels/:id", chH.DeleteChannel)

		adm := authed.Group("/admin/directory")
		adm.Use(h.AdminGate())
		{
			adm.POST("/servers/:id/delist", h.AdminDelistServer)
			adm.POST("/servers/:id/reinstate", h.AdminReinstateServer)
		}
	}

	return &dirHarness{
		ts:           ts,
		router:       r,
		handler:      h,
		chHandler:    chH,
		srvHandler:   srvH,
		tiers:        tiers,
		mfa:          mfaV,
		rbacResolver: rbacResolver,
	}
}

func TestDirectory_AdminGateKeepsForbiddenWhenDeniedAuditWriteFails(t *testing.T) {
	adminSecret := uuid.NewString()
	suppliedToken := uuid.NewString()

	auditDB, err := sql.Open("postgres", "postgres://localhost:1/unavailable?sslmode=disable")
	require.NoError(t, err)
	require.NoError(t, auditDB.Close())

	var logs bytes.Buffer
	h := setupDirectoryHarnessWithAudit(t, adminSecret, admin.NewAuditLog(auditDB), logger.NewWithWriter(&logs))
	user := h.ts.CreateTestUser(t, "audit_failure_owner")
	serverID := h.ts.CreateTestServer(t, user.ID, "Audit Failure Target")

	rec := doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+serverID+"/delist", user.AccessToken,
		map[string]any{"reason": "TOS violation"}, "X-Admin-Token", suppliedToken)

	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, logs.String(), "directory admin denied audit write failed")
	assert.NotContains(t, logs.String(), suppliedToken)
	assert.NotContains(t, logs.String(), adminSecret)
}

func doJSONReq(t *testing.T, r *gin.Engine, method, path, token string, body any, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func setDirNSFWAccess(t *testing.T, ts *testhelpers.TestServer, userID string, ageVerified, nsfwEnabled bool) {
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

func TestDirectory_LifecycleRotateAndAdminSurviveDeletion(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "dl_owner")
	adminUser := h.ts.CreateTestUser(t, "dl_admin")
	member := h.ts.CreateTestUser(t, "dl_member")
	ownerID, ownerToken := owner.ID, owner.AccessToken
	adminID, adminToken := adminUser.ID, adminUser.AccessToken
	memberID, memberToken := member.ID, member.AccessToken
	serverID := h.ts.CreateTestServer(t, ownerID, "Aerospace Hangar")

	// Grant PermManageServer to adminID via a custom role.
	roleID := uuid.NewString()
	_, err := h.ts.DB.Exec(`INSERT INTO roles (id, server_id, name, permissions, position) VALUES ($1, $2, 'DirMgr', $3, 1)`,
		roleID, serverID, int64(rbac.PermManageServer))
	require.NoError(t, err)
	_, err = h.ts.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member'), ($1, $3, 'member')`,
		serverID, adminID, memberID)
	require.NoError(t, err)
	_, err = h.ts.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
		serverID, adminID, roleID)
	require.NoError(t, err)

	// Regular member cannot GET or PUT directory settings.
	rec := doJSONReq(t, h.router, http.MethodGet, "/api/v1/servers/"+serverID+"/directory", memberToken, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Admin gets default unlisted state.
	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/servers/"+serverID+"/directory", adminToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"is_listed":false`)

	// Rotate before listing returns 409 not_listed.
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/servers/"+serverID+"/directory/rotate-invite", adminToken, nil)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "not_listed")

	// Admin opts server in.
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", adminToken, map[string]any{
		"is_listed":        true,
		"description":      "Café community for pilots",
		"primary_language": "en",
		"tags":             []string{"community", "gaming"},
		"keywords":         []string{"Flight Sim", "Aviation"},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var putResp struct {
		Directory directory.ServerDirectoryConfig `json:"directory"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &putResp))
	assert.True(t, putResp.Directory.IsListed)
	require.NotNil(t, putResp.Directory.InviteCode)
	firstCode := *putResp.Directory.InviteCode

	// Rotate invite mints a new code and revokes the old one.
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/servers/"+serverID+"/directory/rotate-invite", ownerToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var rotResp struct {
		InviteCode string `json:"invite_code"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rotResp))
	assert.NotEmpty(t, rotResp.InviteCode)
	assert.NotEqual(t, firstCode, rotResp.InviteCode)

	// Deleting the listing admin user row does NOT cascade-delete the system-owned directory invite.
	_, err = h.ts.DB.Exec(`DELETE FROM users WHERE id = $1`, adminID)
	require.NoError(t, err)
	var activeCode string
	require.NoError(t, h.ts.DB.QueryRow(`
		SELECT code FROM server_invites
		WHERE server_id = $1 AND is_directory_invite = TRUE AND is_revoked = FALSE
	`, serverID).Scan(&activeCode))
	assert.Equal(t, rotResp.InviteCode, activeCode)

	// DELETE unlists server and revokes active directory invite.
	rec = doJSONReq(t, h.router, http.MethodDelete, "/api/v1/servers/"+serverID+"/directory", ownerToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var isRevoked bool
	require.NoError(t, h.ts.DB.QueryRow(`SELECT is_revoked FROM server_invites WHERE code = $1`, activeCode).Scan(&isRevoked))
	assert.True(t, isRevoked)
}

func TestDirectory_RotateInviteReportsListingReadFailure(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "rotate_fault_owner")
	serverID := h.ts.CreateTestServer(t, owner.ID, "Rotate Fault Hangar")

	var logs bytes.Buffer
	faulty := directory.NewHandler(directory.HandlerDeps{
		DB: dbtest.OpenFaulty(t, func(query string) error {
			if strings.Contains(query, "SELECT is_listed, delisted_at") {
				return errors.New("injected listing read failure")
			}
			return nil
		}),
		Log:         logger.NewWithWriter(&logs),
		Redis:       h.ts.Redis,
		Resolver:    h.rbacResolver,
		ServerTiers: h.tiers,
		MFAVerifier: h.mfa,
	})
	r := gin.New()
	r.POST("/servers/:id/directory/rotate-invite",
		middleware.AuthRequired(testhelpers.TestJWTSecret, h.ts.Redis, h.ts.DB, nil), faulty.RotateDirectoryInvite)

	rec := doJSONReq(t, r, http.MethodPost, "/servers/"+serverID+"/directory/rotate-invite", owner.AccessToken, nil)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "not_listed")
	assert.NotContains(t, rec.Body.String(), "injected listing read failure")
	assert.Contains(t, logs.String(), "read directory listing for rotate: injected listing read failure")
}

func TestDirectory_AutoNSFWHookAndLock(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "nsfw_owner")
	ownerID, ownerToken := owner.ID, owner.AccessToken
	serverID := h.ts.CreateTestServer(t, ownerID, "NSFW Ratio Server")

	// Start with 2 SFW channels (0/2 = 0%).
	for i := 0; i < 2; i++ {
		rec := doJSONReq(t, h.router, http.MethodPost, "/api/v1/channels", ownerToken, h.ts.WithWrappedKeyVersions(t, map[string]any{
			"server_id": serverID,
			"name":      "general-" + uuid.NewString()[:4],
			"type":      "text",
			"wrapped_keys": map[string]string{
				ownerID: testhelpers.ValidCiphertext(),
			},
		}))
		require.Equal(t, http.StatusCreated, rec.Code)
	}

	// Opt in to directory (SFW).
	rec := doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	// Create 1 NSFW channel -> 1/3 = 33.3% -> auto_nsfw flips TRUE!
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/channels", ownerToken, h.ts.WithWrappedKeyVersions(t, map[string]any{
		"server_id": serverID,
		"name":      "nsfw-room",
		"type":      "text",
		"is_nsfw":   true,
		"wrapped_keys": map[string]string{
			ownerID: testhelpers.ValidCiphertext(),
		},
	}))
	require.Equal(t, http.StatusCreated, rec.Code)
	var chResp struct {
		Channel struct {
			ID string `json:"id"`
		} `json:"channel"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &chResp))

	var autoNSFW, effectiveNSFW bool
	require.NoError(t, h.ts.DB.QueryRow(`SELECT auto_nsfw, effective_nsfw FROM server_directory_listings WHERE server_id = $1`, serverID).Scan(&autoNSFW, &effectiveNSFW))
	assert.True(t, autoNSFW)
	assert.True(t, effectiveNSFW)

	// Explicit is_nsfw: false while auto_nsfw=true must fail with 409 auto_nsfw_locked.
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
		"is_nsfw":   false,
	})
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "auto_nsfw_locked")

	// Omitting is_nsfw while auto_nsfw=true succeeds and does NOT latch manual is_nsfw=true.
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed":   true,
		"description": "Updated description",
		"tags":        []string{"community", "social"},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	// Delete the NSFW channel -> 0/2 -> auto_nsfw and effective_nsfw drop back to FALSE!
	rec = doJSONReq(t, h.router, http.MethodDelete, "/api/v1/channels/"+chResp.Channel.ID, ownerToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, h.ts.DB.QueryRow(`SELECT auto_nsfw, effective_nsfw FROM server_directory_listings WHERE server_id = $1`, serverID).Scan(&autoNSFW, &effectiveNSFW))
	assert.False(t, autoNSFW)
	assert.False(t, effectiveNSFW)
}

func TestDirectory_SearchFiltersDowngradeTagsAndPagination(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "srch_owner")
	elig := h.ts.CreateTestUser(t, "srch_elig")
	inelig := h.ts.CreateTestUser(t, "srch_inelig")
	ownerID, ownerToken := owner.ID, owner.AccessToken
	eligID, eligToken := elig.ID, elig.AccessToken
	ineligID, ineligToken := inelig.ID, inelig.AccessToken
	setDirNSFWAccess(t, h.ts, eligID, true, true)
	setDirNSFWAccess(t, h.ts, ineligID, true, false) // age verified, but opted out!

	// Create 3 listed servers:
	// S1: SFW, Mach 2 with tag "PILOT", name "Alpha Squadron"
	// S2: SFW, Groundspeed (downgraded) with DB tag "DOWN" (must be suppressed!), name "Bravo Wing"
	// S3: NSFW, Mach 3 with tag "NIGHT", name "Charlie Night"
	s1 := h.ts.CreateTestServer(t, ownerID, "Alpha Squadron")
	s2 := h.ts.CreateTestServer(t, ownerID, "Bravo Wing")
	s3 := h.ts.CreateTestServer(t, ownerID, "Charlie Night")

	h.tiers.setTier(s1, entitlements.TierMach2)
	h.tiers.setTier(s2, entitlements.TierGroundspeed)
	h.tiers.setTier(s3, entitlements.TierMach3)

	_, err := h.ts.DB.Exec(`UPDATE servers SET tag_text = 'PILOT', tag_icon = 'shield', tag_color = '#112233' WHERE id = $1`, s1)
	require.NoError(t, err)
	_, err = h.ts.DB.Exec(`UPDATE servers SET tag_text = 'DOWN', tag_icon = 'star', tag_color = '#445566' WHERE id = $1`, s2)
	require.NoError(t, err)
	_, err = h.ts.DB.Exec(`UPDATE servers SET tag_text = 'NIGHT', tag_icon = 'flame', tag_color = '#778899' WHERE id = $1`, s3)
	require.NoError(t, err)

	for _, tc := range []struct {
		id     string
		lang   string
		tags   []string
		kws    []string
		nsfw   bool
		adults bool
	}{
		{s1, "en", []string{"gaming", "community"}, []string{"Elden Ring", "Café"}, false, false},
		{s2, "ja", []string{"gaming", "anime"}, []string{"Gundam"}, false, true},
		{s3, "en", []string{"community", "social"}, []string{"Late Night"}, true, true},
	} {
		rec := doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+tc.id+"/directory", ownerToken, map[string]any{
			"is_listed":        true,
			"description":      "Search fixture", // fixed: the content filter rejects some random ID prefixes
			"primary_language": tc.lang,
			"tags":             tc.tags,
			"keywords":         tc.kws,
			"is_adults_only":   tc.adults,
			"is_nsfw":          tc.nsfw,
		})
		require.Equal(t, http.StatusOK, rec.Code)
		time.Sleep(5 * time.Millisecond) // distinct listed_at timestamps
	}

	// 1. Ineligible user asking nsfw=only gets empty; asking nsfw=include gets downgraded to exclude (never sees s3).
	rec := doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?nsfw=only", ineligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"servers":[]`)

	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?nsfw=include", ineligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), s3)
	assert.Contains(t, rec.Body.String(), s1)
	assert.Contains(t, rec.Body.String(), s2)

	// 2. Eligible user asking nsfw=only sees s3.
	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?nsfw=only", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), s3)
	assert.NotContains(t, rec.Body.String(), s1)

	// 3. Downgrade-safe #2477 tag checks:
	// - General search returns server_tag: null for downgraded s2.
	// - has_tag=true excludes downgraded s2.
	// - server_tag=down returns empty; server_tag=pil returns s1; q=PILOT returns empty (tag_text not indexed in FTS!).
	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?has_tag=true", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), s1)
	assert.NotContains(t, rec.Body.String(), s2)

	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?server_tag=down", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"servers":[]`)

	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?server_tag=pil", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), s1)

	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?q=PILOT", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"servers":[]`)

	// 4. Diacritic-folded FTS query and symbol-only query.
	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?q=cafe", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), s1)

	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?q=!!!", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"servers":[]`)

	// 5. Server rename via PATCH /servers/:id updates search_document immediately.
	rec = doJSONReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+s1, ownerToken, map[string]any{
		"name": "Zephyr Squadron",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?q=zephyr", eligToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), s1)

	// 6. Deterministic name_asc pagination (limit=1 across all 3 servers for eligible user, nsfw=include).
	var seen []string
	cursor := ""
	for {
		u := "/api/v1/directory/servers?nsfw=include&sort=name_asc&limit=1"
		if cursor != "" {
			u += "&cursor=" + cursor
		}
		rec = doJSONReq(t, h.router, http.MethodGet, u, eligToken, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		var page struct {
			Servers    []directory.PublicServerListing `json:"servers"`
			NextCursor *string                         `json:"next_cursor"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
		for _, srv := range page.Servers {
			seen = append(seen, srv.Name)
		}
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	assert.Equal(t, []string{"Bravo Wing", "Charlie Night", "Zephyr Squadron"}, seen)
}

func TestDirectory_AdminDelistReinstateAndMFA(t *testing.T) {
	const adminSecret = "0123456789abcdef0123456789abcdef" //nolint:gosec // test fixture // pragma: allowlist secret
	h := setupDirectoryHarness(t, adminSecret)
	owner := h.ts.CreateTestUser(t, "adm_owner")
	ownerID, ownerToken := owner.ID, owner.AccessToken
	serverID := h.ts.CreateTestServer(t, ownerID, "Moderation Target")

	// List server first.
	rec := doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	// Wrong admin token -> 403 and writes denied audit row.
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+serverID+"/delist", ownerToken,
		map[string]any{"reason": "TOS violation"}, "X-Admin-Token", "wrong")
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Valid admin token -> delists server, revokes invite, blocks re-listing, writes audit row.
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+serverID+"/delist", ownerToken,
		map[string]any{"reason": "Repeated spam"}, "X-Admin-Token", adminSecret)
	require.Equal(t, http.StatusOK, rec.Code)

	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_delisted")

	// Reinstate clears delisted_at without auto-relisting.
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+serverID+"/reinstate", ownerToken,
		map[string]any{"reason": "Appeal accepted"}, "X-Admin-Token", adminSecret)
	require.Equal(t, http.StatusOK, rec.Code)

	var auditCount int
	require.NoError(t, h.ts.DB.QueryRow(`
		SELECT COUNT(*) FROM admin_audit_log
		WHERE event_type IN ('directory_server_delisted', 'directory_server_reinstated')
	`).Scan(&auditCount))
	assert.GreaterOrEqual(t, auditCount, 3)

	// Enable MFA on server + user; verify PUT requires mfa_code.
	_, err := h.ts.DB.Exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, serverID)
	require.NoError(t, err)
	_, err = h.ts.DB.Exec(`UPDATE users SET mfa_enabled = TRUE WHERE id = $1`, ownerID)
	require.NoError(t, err)
	_, err = h.ts.DB.Exec(`INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, enabled, confirmed) VALUES ($1, '\x00', '\x00', TRUE, TRUE)`, ownerID)
	require.NoError(t, err)

	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	h.mfa.allow = true
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+serverID+"/directory", ownerToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
		"mfa_code":  "123456",
	})
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestDirectory_SortNewestMembersFiltersAndValidation(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "sfilt_owner")
	extraMember := h.ts.CreateTestUser(t, "sfilt_mem")
	s1 := h.ts.CreateTestServer(t, owner.ID, "First")
	s2 := h.ts.CreateTestServer(t, owner.ID, "Second")

	_, err := h.ts.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, s2, extraMember.ID)
	require.NoError(t, err)

	for _, sID := range []string{s1, s2} {
		rec := doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+sID+"/directory", owner.AccessToken, map[string]any{
			"is_listed":        true,
			"primary_language": "fr",
			"tags":             []string{"gaming", "education"},
			"is_adults_only":   true,
		})
		require.Equal(t, http.StatusOK, rec.Code)
		time.Sleep(5 * time.Millisecond)
	}

	// AdminGate returns 503 when DIRECTORY_ADMIN_TOKEN is empty.
	rec := doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+s1+"/delist", owner.AccessToken,
		map[string]any{"reason": "test"}, "X-Admin-Token", "anything")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	// Invalid query parameters return 400.
	for _, badQuery := range []string{
		"?sort=recommended",
		"?limit=99",
		"?nsfw=maybe",
		"?adults_only=nope",
		"?language=xx",
		"?tags=unknown",
		"?cursor=bad",
	} {
		rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers"+badQuery, owner.AccessToken, nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "expected 400 for %s", badQuery)
	}

	// members_desc + tags + language + adults_only + has_tag=false keyset pagination.
	rec = doJSONReq(t, h.router, http.MethodGet,
		"/api/v1/directory/servers?sort=members_desc&tags=gaming,education&language=fr&adults_only=true&has_tag=false&limit=1",
		owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var page1 struct {
		Servers    []directory.PublicServerListing `json:"servers"`
		NextCursor *string                         `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page1))
	require.Len(t, page1.Servers, 1)
	assert.Equal(t, s2, page1.Servers[0].ServerID)
	require.NotNil(t, page1.NextCursor)

	rec = doJSONReq(t, h.router, http.MethodGet,
		"/api/v1/directory/servers?sort=members_desc&tags=gaming,education&language=fr&adults_only=true&has_tag=false&limit=1&cursor="+*page1.NextCursor,
		owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var page2 struct {
		Servers    []directory.PublicServerListing `json:"servers"`
		NextCursor *string                         `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page2))
	require.Len(t, page2.Servers, 1)
	assert.Equal(t, s1, page2.Servers[0].ServerID)
	assert.Nil(t, page2.NextCursor)

	// newest sort pagination.
	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?sort=newest&limit=1", owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page1))
	require.Len(t, page1.Servers, 1)
	assert.Equal(t, s2, page1.Servers[0].ServerID)
	require.NotNil(t, page1.NextCursor)

	rec = doJSONReq(t, h.router, http.MethodGet, "/api/v1/directory/servers?sort=newest&limit=1&cursor="+*page1.NextCursor, owner.AccessToken, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page2))
	require.Len(t, page2.Servers, 1)
	assert.Equal(t, s1, page2.Servers[0].ServerID)
}

func TestDirectory_SettersAndAdminErrorBranches(t *testing.T) {
	const adminSecret = "0123456789abcdef0123456789abcdef" //nolint:gosec // test fixture // pragma: allowlist secret
	h := setupDirectoryHarness(t, adminSecret)
	owner := h.ts.CreateTestUser(t, "err_owner")

	// Exercise Handler setters and Has* checks.
	assert.True(t, h.handler.HasMFAVerifier())
	assert.True(t, h.handler.HasRedis())
	h.handler.SetMFAVerifier(nil)
	assert.False(t, h.handler.HasMFAVerifier())
	h.handler.SetRedis(nil)
	assert.False(t, h.handler.HasRedis())
	h.handler.SetMFAVerifier(h.mfa)
	h.handler.SetRedis(h.ts.Redis)
	h.handler.SetServerTierResolver(h.tiers)
	h.handler.SetAdminToken(adminSecret)

	// Invalid server ID -> 400 across all endpoints.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/servers/not-a-uuid/directory"},
		{http.MethodPut, "/api/v1/servers/not-a-uuid/directory"},
		{http.MethodDelete, "/api/v1/servers/not-a-uuid/directory"},
		{http.MethodPost, "/api/v1/servers/not-a-uuid/directory/rotate-invite"},
	} {
		rec := doJSONReq(t, h.router, tc.method, tc.path, owner.AccessToken, nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	}

	// Non-existent server ID -> 404 on GET and Admin endpoints.
	missingID := uuid.NewString()
	rec := doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+missingID+"/delist", owner.AccessToken,
		map[string]any{"reason": "No such server"}, "X-Admin-Token", adminSecret)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+missingID+"/reinstate", owner.AccessToken,
		map[string]any{"reason": "No such server"}, "X-Admin-Token", adminSecret)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// Missing delist reason -> 400.
	rec = doJSONReq(t, h.router, http.MethodPost, "/api/v1/admin/directory/servers/"+missingID+"/delist", owner.AccessToken,
		map[string]any{"reason": "no"}, "X-Admin-Token", adminSecret)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestDirectory_ContentFilterOnListAndRename(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "cf_owner")

	// 1. Server with profane/slur or Concord-squatting name cannot be listed and mints no invite.
	slurServer := h.ts.CreateTestServer(t, owner.ID, "N1gg3r Hub")
	rec := doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+slurServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_disallowed")

	var inviteCount int
	require.NoError(t, h.ts.DB.QueryRow(`SELECT COUNT(*) FROM server_invites WHERE server_id = $1`, slurServer).Scan(&inviteCount))
	assert.Equal(t, 0, inviteCount)

	squatServer := h.ts.CreateTestServer(t, owner.ID, "Conc0rd Official")
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+squatServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"community", "social"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_reserved")

	// 2. Profane/slur description, keyword, and server_tag are refused when listing.
	goodServer := h.ts.CreateTestServer(t, owner.ID, "Airspace Pilots")
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+goodServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed":   true,
		"description": "Best h1tl3r memes",
		"tags":        []string{"gaming", "community"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_disallowed")

	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+goodServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed": true,
		"keywords":  []string{"f4gg0t"},
		"tags":      []string{"gaming", "community"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_disallowed")

	// Dormant tag_text on a downgraded (groundspeed) server does not block listing.
	_, err := h.ts.DB.Exec(`UPDATE servers SET tag_text = 'n4z1', tag_icon = 'shield', tag_color = 'cobalt' WHERE id = $1`, goodServer)
	require.NoError(t, err)
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+goodServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"gaming", "community"},
	})
	assert.Equal(t, http.StatusOK, rec.Code)

	// Active displayable tag_text on a Mach 2+ server IS refused if disallowed.
	h.tiers.setTier(goodServer, entitlements.TierMach2)
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+goodServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed": true,
		"tags":      []string{"gaming", "community"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_disallowed")

	// Clear tag_text, then list cleanly with benign Scunthorpe + dropped Tier-3 words.
	_, err = h.ts.DB.Exec(`UPDATE servers SET tag_text = 'PILOT' WHERE id = $1`, goodServer)
	require.NoError(t, err)
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+goodServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed":   true,
		"description": "No NSFW, welcome to our Helldivers 2 community!",
		"keywords":    []string{"Nightwatch", "Helldivers 2"},
		"tags":        []string{"gaming", "community"},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	// 3. PATCH /servers/:id refuses renaming a listed server to a slur or Conc0rd and rolls back.
	rec = doJSONReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+goodServer, owner.AccessToken, map[string]any{
		"name": "Conc0rd HQ",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_reserved")

	var persistedName string
	require.NoError(t, h.ts.DB.QueryRow(`SELECT name FROM servers WHERE id = $1`, goodServer).Scan(&persistedName))
	assert.Equal(t, "Airspace Pilots", persistedName)

	// 4. Unlisted (private) server rename is not blocked by directory contentfilter.
	privateServer := h.ts.CreateTestServer(t, owner.ID, "Private Club")
	rec = doJSONReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+privateServer, owner.AccessToken, map[string]any{
		"name": "Conc0rd Private",
	})
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestDirectory_AllowlistedServerReservedTerms(t *testing.T) {
	h := setupDirectoryHarness(t, "")
	owner := h.ts.CreateTestUser(t, "dir_allowlist_owner")
	officialServer := h.ts.CreateTestServer(t, owner.ID, "Concord Voice")

	// Non-allowlisted server named "Concord Voice" is blocked.
	rec := doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+officialServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed":   true,
		"description": "Official Concord Voice Support",
		"keywords":    []string{"Concord"},
		"tags":        []string{"community", "support"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_reserved")

	// Add explicit allowlist row.
	_, err := h.ts.DB.Exec(`
		INSERT INTO server_reserved_term_allowlist (server_id, reason, granted_by)
		VALUES ($1, 'Official Concord Voice server', 'test-admin')
	`, officialServer)
	require.NoError(t, err)

	// Allowlisted server succeeds for name, description, and keyword.
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+officialServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed":   true,
		"description": "Official Concord Voice Support",
		"keywords":    []string{"Concord"},
		"tags":        []string{"community", "support"},
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Listed rename to reserved brand phrase succeeds while allowlisted.
	rec = doJSONReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+officialServer, owner.AccessToken, map[string]any{
		"name": "Concord Voice Official",
	})
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Tier-1/2 slurs/profanity remain blocked even when allowlisted.
	rec = doJSONReq(t, h.router, http.MethodPut, "/api/v1/servers/"+officialServer+"/directory", owner.AccessToken, map[string]any{
		"is_listed":   true,
		"description": "Official Concord n1gg3r",
		"keywords":    []string{"Concord"},
		"tags":        []string{"community", "support"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "directory_listing_disallowed")
}
