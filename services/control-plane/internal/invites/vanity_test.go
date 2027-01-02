package invites_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubMFAVerifier struct {
	mu      sync.Mutex
	accept  map[stepup.Purpose]string
	methods []string
}

func (s *stubMFAVerifier) GetEnabledMethods(_ context.Context, _ string) ([]string, error) {
	if len(s.methods) == 0 {
		return []string{"totp"}, nil
	}
	return s.methods, nil
}

func (s *stubMFAVerifier) VerifyCodeTx(_ context.Context, _ *sql.Tx, _ string, purpose stepup.Purpose, code string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accept == nil {
		return false, nil
	}
	return s.accept[purpose] == code && code != "", nil
}

func newVanityTestEnv(t *testing.T) (*testhelpers.TestServer, *invites.Handler, *stubServerTierResolver) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, permCache, log)
	h := invites.NewHandler(ts.DB, log, ts.Hub, resolver)
	tiers := newStubServerTierResolver()
	verifier := &stubMFAVerifier{
		accept: map[stepup.Purpose]string{
			stepup.PurposeServerVanityInviteSet:    "123456",
			stepup.PurposeServerVanityInviteDelete: "654321",
		},
	}
	h.SetServerTierResolver(tiers)
	h.SetMFAVerifier(verifier)
	h.SetRedis(ts.Redis)
	return ts, h, tiers
}

func grantRolePerm(t *testing.T, db *sql.DB, serverID, userID uuid.UUID, perm int64) {
	t.Helper()
	roleID := uuid.New()
	_, err := db.Exec(`
		INSERT INTO roles (id, server_id, name, permissions, position)
		VALUES ($1, $2, $3, $4, 1)
	`, roleID, serverID, "role_"+roleID.String()[:8], perm)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO member_roles (server_id, user_id, role_id)
		VALUES ($1, $2, $3)
	`, serverID, userID, roleID)
	require.NoError(t, err)
}

func seedServerTierSub(t *testing.T, serverID, payerID uuid.UUID, tier, status string, periodEnd time.Time) {
	t.Helper()
	_, err := testdb.AdminDB(t).Exec(`
		INSERT INTO server_subscriptions (id, server_id, payer_user_id, tier, status, source, stripe_customer_id, stripe_subscription_id, current_period_start, current_period_end)
		VALUES ($1, $2, $3, $4, $5, 'stripe', $6, $7, $8, $9)
	`, uuid.NewString(), serverID, payerID, tier, status, "cus_"+uuid.NewString()[:8], "sub_"+uuid.NewString()[:8], periodEnd.Add(-30*24*time.Hour), periodEnd)
	require.NoError(t, err)
}

func doVanityRequest(
	t *testing.T, h *invites.Handler, method, path, userID string, body any,
) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	r := gin.New()
	authMW := func(c *gin.Context) {
		if userID != "" {
			c.Set("user_id", userID)
			testdb.AttachRememberedActor(c, userID)
		}
		c.Next()
	}
	r.GET("/api/v1/servers/:id/vanity-invite", authMW, h.GetVanityInvite)
	r.PUT("/api/v1/servers/:id/vanity-invite", authMW, h.PutVanityInvite)
	r.DELETE("/api/v1/servers/:id/vanity-invite", authMW, h.DeleteVanityInvite)
	r.POST("/api/v1/invites/join", authMW, h.JoinServer)
	r.GET("/api/v1/invites/:code", authMW, h.GetInviteInfo)
	r.GET("/api/v1/invites/:code/preview", h.GetPublicInvitePreview)

	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestVanityInvite_LifecycleCooldownHoldbackAndPermissions(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	inviter := testhelpers.CreateUser(t, ts.DB)
	member := testhelpers.CreateUser(t, ts.DB)
	joiner := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, owner.String())
	testdb.RememberActor(t, ts.DB, inviter.String())
	testdb.RememberActor(t, ts.DB, member.String())
	testdb.RememberActor(t, ts.DB, joiner.String())

	serverID := testhelpers.CreateServer(t, ts.DB, owner)
	server2ID := testhelpers.CreateServer(t, ts.DB, owner)

	testhelpers.AddServerMember(t, ts.DB, serverID, owner)
	testhelpers.AddServerMember(t, ts.DB, server2ID, owner)
	testhelpers.AddServerMember(t, ts.DB, serverID, member)
	testhelpers.AddServerMember(t, ts.DB, serverID, inviter)
	grantRolePerm(t, ts.DB, serverID, inviter, int64(rbac.PermInvite))

	// Groundspeed rejected on PUT
	w := doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "apex-guild"})
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "vanity_invite_mach2")

	// Grant Mach 2
	tiers.setTier(serverID.String(), entitlements.TierMach2)
	tiers.setTier(server2ID.String(), entitlements.TierMach2)
	seedServerTierSub(t, serverID, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))
	seedServerTierSub(t, server2ID, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))

	// Invalid / reserved / profanity checks
	for _, tc := range []struct {
		slug string
		code string
	}{
		{"a--b", "invalid_vanity_slug"},
		{"concrod", "vanity_slug_reserved"},
		{"n1gg3r", "vanity_slug_disallowed"},
	} {
		w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": tc.slug})
		require.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), tc.code)
	}

	// Dropped Tier-3 words + uppercase normalization succeed
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "Squadron"})
	require.Equal(t, http.StatusOK, w.Code)
	var dto map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dto))
	assert.Equal(t, "squadron", dto["slug"])
	assert.Equal(t, true, dto["active"])
	assert.NotNil(t, dto["cooldown_until"])

	// Idempotent re-save of same slug succeeds despite active cooldown
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "squadron"})
	require.Equal(t, http.StatusOK, w.Code)

	// Changing to a different slug within 24h returns 429 + Retry-After
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "new-squad"})
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	assert.Contains(t, w.Body.String(), "vanity_invite_cooldown")

	// Permission split on GET
	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+serverID.String()+"/vanity-invite", inviter.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	dto = nil
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dto))
	assert.Equal(t, "squadron", dto["slug"])
	assert.Equal(t, false, dto["can_manage"])
	assert.Nil(t, dto["cooldown_until"])

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+serverID.String()+"/vanity-invite", member.String(), nil)
	require.Equal(t, http.StatusForbidden, w.Code)

	// Resolution: public preview, auth info (case-insensitive), join increments use_count
	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/Squadron/preview", "", nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"valid":true`)

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/Squadron", joiner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"valid":true`)

	w = doVanityRequest(t, h, http.MethodPost, "/api/v1/invites/join", joiner.String(), map[string]any{"code": "Squadron"})
	require.Equal(t, http.StatusOK, w.Code)

	// DELETE allowed during active cooldown, puts slug in 7d holdback, preserves cooldown_until
	w = doVanityRequest(t, h, http.MethodDelete, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dto))
	assert.Nil(t, dto["slug"])
	assert.NotNil(t, dto["cooldown_until"])

	// PUT -> DELETE -> PUT bypass attempt blocked by preserved cooldown
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "new-squad"})
	require.Equal(t, http.StatusTooManyRequests, w.Code)

	// Other server blocked by 7-day holdback
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "squadron"})
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), "vanity_slug_taken")
}

func TestVanityInvite_DowngradeGraceAndMFAGate(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	stranger := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, owner.String())
	testdb.RememberActor(t, ts.DB, stranger.String())
	serverID := testhelpers.CreateServer(t, ts.DB, owner)
	server2ID := testhelpers.CreateServer(t, ts.DB, owner)
	testhelpers.AddServerMember(t, ts.DB, serverID, owner)
	testhelpers.AddServerMember(t, ts.DB, server2ID, owner)

	tiers.setTier(serverID.String(), entitlements.TierMach2)
	tiers.setTier(server2ID.String(), entitlements.TierMach2)
	seedServerTierSub(t, serverID, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))
	seedServerTierSub(t, server2ID, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))

	w := doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "grace-guild"})
	require.Equal(t, http.StatusOK, w.Code)

	// Downgrade below Mach 2: fail-closed resolution immediately, but held for 30d grace
	tiers.setTier(serverID.String(), entitlements.TierGroundspeed)
	_, err := testdb.AdminDB(t).Exec(`UPDATE server_subscriptions SET tier = 'mach1', current_period_end = NOW() - INTERVAL '1 day' WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET grace_expires_at = NOW() + INTERVAL '10 days' WHERE server_id = $1`, serverID)
	require.NoError(t, err)

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/grace-guild/preview", "", nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"valid":false`)

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/grace-guild", stranger.String(), nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	w = doVanityRequest(t, h, http.MethodPost, "/api/v1/invites/join", stranger.String(), map[string]any{"code": "grace-guild"})
	require.Equal(t, http.StatusNotFound, w.Code)

	// Downgraded GET: manager sees paused_reason; PermInvite-only sees slug:nil, active:false
	inviter := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, inviter.String())
	testhelpers.AddServerMember(t, ts.DB, serverID, inviter)
	grantRolePerm(t, ts.DB, serverID, inviter, int64(rbac.PermInvite))

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"paused_reason":"tier_downgraded"`)

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+serverID.String()+"/vanity-invite", inviter.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"slug":null`)
	assert.Contains(t, w.Body.String(), `"active":false`)

	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "grace-guild"})
	require.Equal(t, http.StatusConflict, w.Code)

	// Once grace expires, another server reclaims immediately with no extra holdback
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET grace_expires_at = NOW() - INTERVAL '1 minute' WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "grace-guild"})
	require.Equal(t, http.StatusOK, w.Code)

	// MFA dangerous-action gate check (PUT and DELETE)
	_, err = testdb.AdminDB(t).Exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, server2ID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE users SET mfa_enabled = TRUE, mfa_methods = ARRAY['totp'] WHERE id = $1`, owner)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`
		INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, key_version, enabled, confirmed, backup_codes_hash, backup_codes_used)
		VALUES ($1, '\x00', '\x00', 1, TRUE, TRUE, ARRAY['stub']::text[], ARRAY[false]::boolean[])
	`, owner)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET cooldown_until = NOW() - INTERVAL '1 minute' WHERE server_id = $1`, server2ID)
	require.NoError(t, err)

	// Missing mfa_code rejected on PUT; valid set code succeeds
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "grace-guild-2"})
	require.Equal(t, http.StatusForbidden, w.Code)
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "grace-guild-2", "mfa_code": "123456"})
	require.Equal(t, http.StatusOK, w.Code)

	// Missing mfa_code rejected on DELETE
	w = doVanityRequest(t, h, http.MethodDelete, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusForbidden, w.Code)

	// Non-manager gets insufficient permissions before MFA oracle (I7)
	w = doVanityRequest(t, h, http.MethodDelete, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", stranger.String(), nil)
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "insufficient permissions")

	// Valid mfa_code for delete purpose succeeds
	w = doVanityRequest(t, h, http.MethodDelete, "/api/v1/servers/"+server2ID.String()+"/vanity-invite", owner.String(), map[string]any{"mfa_code": "654321"})
	require.Equal(t, http.StatusOK, w.Code)
}

func TestVanityInvite_ConcurrentRace(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, owner.String())
	s1 := testhelpers.CreateServer(t, ts.DB, owner)
	s2 := testhelpers.CreateServer(t, ts.DB, owner)
	testhelpers.AddServerMember(t, ts.DB, s1, owner)
	testhelpers.AddServerMember(t, ts.DB, s2, owner)
	tiers.setTier(s1.String(), entitlements.TierMach2)
	tiers.setTier(s2.String(), entitlements.TierMach2)
	seedServerTierSub(t, s1, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))
	seedServerTierSub(t, s2, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))

	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, sid := range []uuid.UUID{s1, s2} {
		wg.Add(1)
		go func(idx int, serverID string) {
			defer wg.Done()
			w := doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID+"/vanity-invite", owner.String(), map[string]any{"slug": "race-slug"})
			codes[idx] = w.Code
		}(i, sid.String())
	}
	wg.Wait()

	assert.ElementsMatch(t, []int{http.StatusOK, http.StatusConflict}, codes)
}

func doVanityRawRequest(
	t *testing.T, h *invites.Handler, method, path, userID, rawBody string,
) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	authMW := func(c *gin.Context) {
		if userID != "" {
			c.Set("user_id", userID)
			testdb.AttachRememberedActor(c, userID)
		}
		c.Next()
	}
	r.GET("/api/v1/servers/:id/vanity-invite", authMW, h.GetVanityInvite)
	r.PUT("/api/v1/servers/:id/vanity-invite", authMW, h.PutVanityInvite)
	r.DELETE("/api/v1/servers/:id/vanity-invite", authMW, h.DeleteVanityInvite)
	r.POST("/api/v1/invites/join", authMW, h.JoinServer)
	r.GET("/api/v1/invites/:code", authMW, h.GetInviteInfo)
	r.GET("/api/v1/invites/:code/preview", h.GetPublicInvitePreview)

	req := httptest.NewRequest(method, path, strings.NewReader(rawBody))
	if rawBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestVanityInvite_FallbackGraceAnchorAndReconcileGet(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, owner.String())
	s1 := testhelpers.CreateServer(t, ts.DB, owner)
	s2 := testhelpers.CreateServer(t, ts.DB, owner)
	testhelpers.AddServerMember(t, ts.DB, s1, owner)
	testhelpers.AddServerMember(t, ts.DB, s2, owner)

	tiers.setTier(s1.String(), entitlements.TierMach2)
	tiers.setTier(s2.String(), entitlements.TierMach2)
	seedServerTierSub(t, s1, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))
	seedServerTierSub(t, s2, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))

	w := doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+s1.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "anchor-slug"})
	require.Equal(t, http.StatusOK, w.Code)

	// Downgrade s1 with NULL grace_expires_at and NO qualifying mach2/mach3 history (only mach1)
	tiers.setTier(s1.String(), entitlements.TierGroundspeed)
	_, err := testdb.AdminDB(t).Exec(`UPDATE server_subscriptions SET tier = 'mach1', current_period_end = NOW() - INTERVAL '1 day' WHERE server_id = $1`, s1)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET grace_expires_at = NULL WHERE server_id = $1`, s1)
	require.NoError(t, err)

	// Reclaim attempt from s2 returns 409 AND persists fallback grace_expires_at
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+s2.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "anchor-slug"})
	require.Equal(t, http.StatusConflict, w.Code)

	var persistedGrace sql.NullTime
	require.NoError(t, testdb.AdminDB(t).QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, s1).Scan(&persistedGrace))
	require.True(t, persistedGrace.Valid)
	assert.True(t, persistedGrace.Time.After(time.Now().UTC().Add(25*24*time.Hour)))

	// Reset grace_expires_at = NULL with expired mach2 row -> GET anchors grace_expires_at via reconcileDowngradedVanityGet
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_subscriptions SET tier = 'mach2', current_period_end = NOW() - INTERVAL '2 days' WHERE server_id = $1`, s1)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET grace_expires_at = NULL WHERE server_id = $1`, s1)
	require.NoError(t, err)

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+s1.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"paused_reason":"tier_downgraded"`)

	// Expire grace -> GET clears slug
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET grace_expires_at = NOW() - INTERVAL '1 minute' WHERE server_id = $1`, s1)
	require.NoError(t, err)
	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+s1.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"slug":null`)
}

func TestVanityInvite_ValidationErrorsAndEdgeCases(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	member := testhelpers.CreateUser(t, ts.DB)
	joiner := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, owner.String())
	testdb.RememberActor(t, ts.DB, member.String())
	testdb.RememberActor(t, ts.DB, joiner.String())
	serverID := testhelpers.CreateServer(t, ts.DB, owner)
	testhelpers.AddServerMember(t, ts.DB, serverID, owner)
	testhelpers.AddServerMember(t, ts.DB, serverID, member)

	// Invalid server UUID across GET/PUT/DELETE and accessor sanity checks
	assert.True(t, h.HasMFAVerifier())
	assert.True(t, h.HasRedis())
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		w := doVanityRequest(t, h, method, "/api/v1/servers/not-a-uuid/vanity-invite", owner.String(), map[string]any{"slug": "valid-slug"})
		require.Equal(t, http.StatusBadRequest, w.Code)
	}

	// Empty vanity state on GET and DELETE + DELETE invalid/oversized JSON
	w := doVanityRequest(t, h, http.MethodGet, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"slug":null`)

	w = doVanityRequest(t, h, http.MethodDelete, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)

	w = doVanityRawRequest(t, h, http.MethodDelete, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), "{")
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Malformed JSON, trailing JSON, oversized body on PUT; non-manager PUT
	for _, raw := range []string{"{", `{"slug":"valid-slug"} {}`, `{"unknown":1}`} {
		w = doVanityRawRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), raw)
		require.Equal(t, http.StatusBadRequest, w.Code)
	}
	oversized := `{"slug":"` + strings.Repeat("a", 1200) + `"}`
	w = doVanityRawRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), oversized)
	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
	oversizedDelete := `{"mfa_code":"` + strings.Repeat("a", 20000) + `"}`
	w = doVanityRawRequest(t, h, http.MethodDelete, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), oversizedDelete)
	require.Equal(t, http.StatusBadRequest, w.Code)

	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", member.String(), map[string]any{"slug": "valid-slug"})
	require.Equal(t, http.StatusForbidden, w.Code)

	// Colliding with existing random invite code in server_invites -> 409
	tiers.setTier(serverID.String(), entitlements.TierMach2)
	seedServerTierSub(t, serverID, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))
	_, err := testdb.AdminDB(t).Exec(`INSERT INTO server_invites (id, server_id, code, created_by) VALUES ($1, $2, 'abcd2345', $3)`, uuid.NewString(), serverID, owner)
	require.NoError(t, err)
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "abcd2345"})
	require.Equal(t, http.StatusConflict, w.Code)

	// Expired holdback is cleaned up on reclaim; selfhost bypasses Mach 2 subscription check
	_, err = testdb.AdminDB(t).Exec(`INSERT INTO server_vanity_invite_holdbacks (slug, previous_server_id, reason, held_until) VALUES ('expired-hb', $1, 'deleted', NOW() - INTERVAL '1 minute')`, serverID)
	require.NoError(t, err)
	h.SetInstanceType("selfhost")
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "expired-hb"})
	require.Equal(t, http.StatusOK, w.Code)

	// Nonexistent slug lookups & already-member join
	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/no-such-slug/preview", "", nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"valid":false`)

	w = doVanityRequest(t, h, http.MethodGet, "/api/v1/invites/no-such-slug", joiner.String(), nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	w = doVanityRequest(t, h, http.MethodPost, "/api/v1/invites/join", joiner.String(), map[string]any{"code": "no-such-slug"})
	require.Equal(t, http.StatusNotFound, w.Code)

	w = doVanityRequest(t, h, http.MethodPost, "/api/v1/invites/join", owner.String(), map[string]any{"code": "expired-hb"})
	require.Equal(t, http.StatusConflict, w.Code)

	// Deleting a downgraded server's vanity invite during active grace writes a holdback
	h.SetInstanceType("saas")
	tiers.setTier(serverID.String(), entitlements.TierGroundspeed)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_subscriptions SET tier = 'mach1', current_period_end = NOW() - INTERVAL '1 day' WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_vanity_invites SET grace_expires_at = NOW() + INTERVAL '10 days' WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	w = doVanityRequest(t, h, http.MethodDelete, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), nil)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestVanityInvite_PutBodyValidation(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	serverID := testhelpers.CreateServer(t, ts.DB, owner)
	testhelpers.AddServerMember(t, ts.DB, serverID, owner)
	tiers.setTier(serverID.String(), entitlements.TierMach2)

	r := gin.New()
	r.PUT("/api/v1/servers/:id/vanity-invite", func(c *gin.Context) {
		c.Set("user_id", owner.String())
		c.Next()
	}, h.PutVanityInvite)

	cases := []struct {
		name   string
		body   string
		status int
	}{
		{name: "malformed json", body: `{`, status: http.StatusBadRequest},
		{name: "unknown field", body: `{"slug":"alpha","extra":1}`, status: http.StatusBadRequest},
		{name: "trailing json", body: `{"slug":"alpha"}{}`, status: http.StatusBadRequest},
		{name: "oversized body", body: `{"slug":"` + strings.Repeat("a", 5000) + `"}`, status: http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			assert.Equal(t, tc.status, w.Code)
		})
	}
}

func TestVanityInvite_AllowlistedBrandSlug(t *testing.T) {
	ts, h, tiers := newVanityTestEnv(t)
	owner := testhelpers.CreateUser(t, ts.DB)
	testdb.RememberActor(t, ts.DB, owner.String())
	serverID := testhelpers.CreateServer(t, ts.DB, owner)
	testhelpers.AddServerMember(t, ts.DB, serverID, owner)
	tiers.setTier(serverID.String(), entitlements.TierMach2)
	seedServerTierSub(t, serverID, owner, entitlements.TierMach2, "active", time.Now().UTC().Add(30*24*time.Hour))

	// Non-allowlisted server cannot claim "concord".
	w := doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "concord"})
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "vanity_slug_reserved")

	// Allowlist the server.
	_, err := testdb.AdminDB(t).Exec(`
		INSERT INTO server_reserved_term_allowlist (server_id, reason, granted_by)
		VALUES ($1, 'Official Concord server', 'test-admin')
	`, serverID)
	require.NoError(t, err)

	// Structural slugs remain blocked.
	for _, structural := range []string{"api", "login"} {
		w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": structural})
		require.Equal(t, http.StatusBadRequest, w.Code, structural)
		assert.Contains(t, w.Body.String(), "vanity_slug_reserved")
	}

	// Disallowed slugs remain blocked.
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "n1gg3r"})
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "vanity_slug_disallowed")

	// Brand slug now succeeds.
	w = doVanityRequest(t, h, http.MethodPut, "/api/v1/servers/"+serverID.String()+"/vanity-invite", owner.String(), map[string]any{"slug": "concord"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"slug":"concord"`)
}
