package media_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyInviteServerIcon_VanitySlugAndFriendCodeRejection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")

	owner := testhelpers.CreateUser(t, ts.DB)
	serverID := testhelpers.CreateServer(t, ts.DB, owner)
	_, err := testdb.AdminDB(t).Exec(`UPDATE servers SET icon_url = NULL WHERE id = $1`, serverID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`
		INSERT INTO server_subscriptions (id, server_id, payer_user_id, tier, status, source, stripe_customer_id, stripe_subscription_id, current_period_start, current_period_end)
		VALUES ($1, $2, $3, 'mach2', 'active', 'stripe', 'cus_icon', 'sub_icon', NOW() - INTERVAL '1 day', NOW() + INTERVAL '29 days')
	`, uuid.NewString(), serverID, owner)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`
		INSERT INTO server_vanity_invites (server_id, slug, created_by)
		VALUES ($1, 'icon-guild', $2)
	`, serverID, owner)
	require.NoError(t, err)

	permCache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, permCache, log)
	entCache := entitlements.NewCache(ts.Redis, ts.DB)
	serverCache := entitlements.NewServerCache(ts.Redis, ts.DB)
	h := media.NewHandler(ts.DB, nil, log, &config.Config{}, resolver, entCache, serverCache)

	r := gin.New()
	r.GET("/api/v1/invites/:code/icon", h.ProxyInviteServerIcon)
	r.GET("/api/v1/friends/codes/:code/avatar", h.ProxyFriendCodeAvatar)

	// Vanity slug without icon returns uniform fallback SVG
	req := httptest.NewRequest(http.MethodGet, "/api/v1/invites/icon-guild/icon", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "image/svg+xml")

	// Percent-encoded path returns identical fallback SVG
	reqEnc := httptest.NewRequest(http.MethodGet, "/api/v1/invites/icon%2Dguild/icon", nil)
	wEnc := httptest.NewRecorder()
	r.ServeHTTP(wEnc, reqEnc)
	require.Equal(t, http.StatusOK, wEnc.Code)
	assert.Equal(t, w.Body.String(), wEnc.Body.String())

	// Friend-code avatar continues to reject vanity slugs (returns no-store fallback)
	reqFriend := httptest.NewRequest(http.MethodGet, "/api/v1/friends/codes/icon-guild/avatar", nil)
	wFriend := httptest.NewRecorder()
	r.ServeHTTP(wFriend, reqFriend)
	require.Equal(t, http.StatusOK, wFriend.Code)
	assert.Equal(t, "no-store", wFriend.Header().Get("Cache-Control"))

	// Non-nil icon_url on downgraded vanity slug still returns uniform fallback SVG
	_, err = testdb.AdminDB(t).Exec(`UPDATE servers SET icon_url = 'server-icons/test.png' WHERE id = $1`, serverID)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`UPDATE server_subscriptions SET tier = 'mach1' WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	require.NoError(t, serverCache.Invalidate(t.Context(), serverID.String()))
	reqDown := httptest.NewRequest(http.MethodGet, "/api/v1/invites/icon-guild/icon", nil)
	wDown := httptest.NewRecorder()
	r.ServeHTTP(wDown, reqDown)
	require.Equal(t, http.StatusOK, wDown.Code)
	assert.Equal(t, w.Body.String(), wDown.Body.String())
}
