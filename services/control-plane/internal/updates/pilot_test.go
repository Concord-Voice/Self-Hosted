package updates

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type stubPilotStore struct {
	exists      map[string]bool
	existsErr   error
	presignErr  error
	presignBase string
	lastParams  url.Values
	lastKey     string
}

func (s *stubPilotStore) ObjectExists(_ context.Context, key string) (bool, error) {
	if s.existsErr != nil {
		return false, s.existsErr
	}
	return s.exists[key], nil
}

func (s *stubPilotStore) PresignedGetURLWithParams(_ context.Context, key string, _ time.Duration, reqParams url.Values) (string, error) {
	if s.presignErr != nil {
		return "", s.presignErr
	}
	s.lastKey = key
	s.lastParams = reqParams
	base := s.presignBase
	if base == "" {
		base = "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/concord-voice-pilot-releases-r2-us-east/"
	}
	return base + key + "?X-Amz-Expires=60", nil
}

type stubTierChecker struct {
	tier  string
	err   error
	calls int
}

func (s *stubTierChecker) GetTierChecked(_ context.Context, _ string) (string, error) {
	s.calls++
	return s.tier, s.err
}

func setVerifiedContext(h *PilotHandler, userID, sid uuid.UUID, credEpoch string, exp time.Time) {
	h.recheckAccess = func(_ *gin.Context) (loginfamily.AccessIdentity, loginfamily.AccessGrant, error) {
		return loginfamily.AccessIdentity{
			UserID:          userID,
			SID:             sid,
			CredentialEpoch: credEpoch,
			AccessExpiresAt: exp,
		}, loginfamily.AccessGrant{
			SID:             sid,
			UserID:          userID,
			CredentialEpoch: credEpoch,
			AccessExpiresAt: exp,
			FamilyID:        uuid.New(),
		}, nil
	}
}

func newTestPilotFixture(t *testing.T) (*PilotHandler, *miniredis.Miniredis, *redis.Client, *stubPilotStore, *stubTierChecker) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	store := &stubPilotStore{
		exists: map[string]bool{
			"pilot-mac.yml": true,
			"ConcordVoice-0.7.0-pilot.1-macos-arm64.zip":        true,
			"ConcordVoice-0.7.0-pilot.1-linux-x64.AppImage.sig": true,
		},
	}
	tiers := &stubTierChecker{tier: entitlements.TierPremium}
	cfg := &config.Config{InstanceType: config.InstanceTypeSaaS}
	l := logger.New("error")
	h := NewPilotHandler(cfg, nil, rdb, nil, tiers, store, l)
	return h, mr, rdb, store, tiers
}

func TestPilotIssueTicket_SelfHostedRejectedWithoutTouchingTiers(t *testing.T) {
	h, _, _, _, tiers := newTestPilotFixture(t)
	h.cfg.InstanceType = config.InstanceTypeSelfHosted

	r := gin.New()
	r.POST("/updates/pilot/ticket", h.IssueTicket)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil)
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, pilotCacheControl, w.Header().Get("Cache-Control"))
	assert.Equal(t, 0, tiers.calls, "self-hosted must fail closed before consulting entitlements")
}

func TestPilotIssueTicket_FreeAndErrorFailClosed(t *testing.T) {
	uid := uuid.New()
	sid := uuid.New()
	exp := time.Now().Add(5 * time.Minute)

	for _, tc := range []struct {
		name string
		tier string
		err  error
	}{
		{"free tier", entitlements.TierFree, nil},
		{"tier db error", "", errors.New("db down")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _, _, tiers := newTestPilotFixture(t)
			tiers.tier = tc.tier
			tiers.err = tc.err

			setVerifiedContext(h, uid, sid, "epoch-1", exp)
			r := gin.New()
			r.POST("/updates/pilot/ticket", func(c *gin.Context) {
				c.Header("Vary", "Origin")
				h.IssueTicket(c)
			})

			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil)
			r.ServeHTTP(w, req)

			assert.Equal(t, http.StatusForbidden, w.Code)
			assert.Equal(t, pilotCacheControl, w.Header().Get("Cache-Control"))
			assert.Contains(t, w.Header().Values("Vary"), "Origin")
			assert.Contains(t, w.Header().Values("Vary"), "Authorization")
		})
	}
}

func TestPilotIssueTicket_And_SingleUseRedemption_ConcurrentReplay(t *testing.T) {
	h, _, _, store, _ := newTestPilotFixture(t)
	uid := uuid.New()
	sid := uuid.New()
	exp := time.Now().Add(5 * time.Minute)

	setVerifiedContext(h, uid, sid, "epoch-1", exp)
	r := gin.New()
	r.POST("/updates/pilot/ticket", func(c *gin.Context) {
		c.Header("Vary", "Origin")
		h.IssueTicket(c)
	})
	r.GET("/updates/pilot/:filename", func(c *gin.Context) {
		c.Header("Vary", "Origin")
		h.ServePilotUpdateAsset(c)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expires_in"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Regexp(t, pilotTicketHexRe, body.Ticket)
	assert.Equal(t, 60, body.ExpiresIn)

	// 10 concurrent goroutines try to redeem the exact same ticket:
	// exactly 1 must get 302 Found and 9 must get 401 Unauthorized.
	const workers = 10
	codes := make(chan int, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			rw := httptest.NewRecorder()
			greq := httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
			greq.Header.Set(PilotTicketHeader, body.Ticket)
			r.ServeHTTP(rw, greq)
			codes <- rw.Code
		}()
	}
	wg.Wait()
	close(codes)

	foundCount, unauthCount := 0, 0
	for code := range codes {
		switch code {
		case http.StatusFound:
			foundCount++
		case http.StatusUnauthorized:
			unauthCount++
		default:
			t.Fatalf("unexpected status code: %d", code)
		}
	}
	assert.Equal(t, 1, foundCount)
	assert.Equal(t, workers-1, unauthCount)
	assert.Equal(t, "pilot-mac.yml", store.lastKey)
	assert.Equal(t, pilotCacheControl, store.lastParams.Get("response-cache-control"))
}

func TestPilotServeAsset_RevokedPostIssuanceAndAllowlist(t *testing.T) {
	h, mr, rdb, _, tiers := newTestPilotFixture(t)
	uid := uuid.New()
	sid := uuid.New()
	exp := time.Now().Add(5 * time.Minute)

	setVerifiedContext(h, uid, sid, "epoch-1", exp)
	r := gin.New()
	r.POST("/updates/pilot/ticket", h.IssueTicket)
	r.GET("/updates/pilot/:filename", h.ServePilotUpdateAsset)

	mint := func() string {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil))
		require.Equal(t, http.StatusOK, w.Code)
		var out struct {
			Ticket string `json:"ticket"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.Ticket
	}

	// 1. Disabled user at redemption -> 403
	ticket := mint()
	require.NoError(t, rdb.Set(context.Background(), middleware.UserDisabledKey(uid.String()), "1", time.Minute).Err())
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, pilotCacheControl, w.Header().Get("Cache-Control"))
	mr.Del(middleware.UserDisabledKey(uid.String()))

	// 2. Downgraded to Free at redemption -> 403
	ticket = mint()
	tiers.tier = entitlements.TierFree
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)
	tiers.tier = entitlements.TierPremium

	// 3. Disallowed filenames -> 404 (and ticket consumed)
	for _, bad := range []string{"latest-mac.yml", "foo.cdx.json", "sboms"} {
		ticket = mint()
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/updates/pilot/"+bad, nil)
		req.Header.Set(PilotTicketHeader, ticket)
		r.ServeHTTP(w, req)
		assert.Equal(t, http.StatusNotFound, w.Code, "filename=%s", bad)
	}

	// 4. Valid .sig asset -> 302
	ticket = mint()
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/updates/pilot/ConcordVoice-0.7.0-pilot.1-linux-x64.AppImage.sig", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusFound, w.Code)
}

func TestPilotServeAsset_ErrorCases(t *testing.T) {
	h, mr, _, store, _ := newTestPilotFixture(t)
	uid := uuid.New()
	sid := uuid.New()
	setVerifiedContext(h, uid, sid, "epoch-1", time.Now().Add(5*time.Minute))

	r := gin.New()
	r.POST("/updates/pilot/ticket", h.IssueTicket)
	r.GET("/updates/pilot/:filename", h.ServePilotUpdateAsset)

	mint := func() string {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil))
		require.Equal(t, http.StatusOK, w.Code)
		var out struct {
			Ticket string `json:"ticket"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.Ticket
	}

	// Missing / malformed ticket -> 401
	for _, hdr := range []string{"", "not-a-valid-ticket"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
		if hdr != "" {
			req.Header.Set(PilotTicketHeader, hdr)
		}
		r.ServeHTTP(w, req)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	}

	// Expired ticket -> 401
	ticket := mint()
	mr.FastForward(pilotTicketTTL + time.Second)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Valid allowlisted filename missing in R2 -> 404
	ticket = mint()
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-linux.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)

	// ObjectExists error -> 503
	ticket = mint()
	store.existsErr = errors.New("r2 unreachable")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}

func TestPilotServeAsset_ResolveAccessExpiryAndErrors(t *testing.T) {
	h, _, _, _, _ := newTestPilotFixture(t)
	uid := uuid.New()
	sid := uuid.New()
	exp := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	setVerifiedContext(h, uid, sid, "epoch-1", exp)

	var seenID loginfamily.AccessIdentity
	var resolveErr error
	h.resolveAccess = func(_ context.Context, id loginfamily.AccessIdentity) (loginfamily.AccessGrant, error) {
		seenID = id
		return loginfamily.AccessGrant{}, resolveErr
	}

	r := gin.New()
	r.POST("/updates/pilot/ticket", h.IssueTicket)
	r.GET("/updates/pilot/:filename", h.ServePilotUpdateAsset)

	mint := func() string {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/updates/pilot/ticket", nil))
		require.Equal(t, http.StatusOK, w.Code)
		var out struct {
			Ticket string `json:"ticket"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out.Ticket
	}

	// 1. Valid redemption passes non-zero AccessExpiresAt matching the ticket expiry
	ticket := mint()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusFound, w.Code)
	assert.False(t, seenID.AccessExpiresAt.IsZero())
	assert.Equal(t, exp.Unix(), seenID.AccessExpiresAt.Unix())

	// 2. Denied -> 403
	ticket = mint()
	resolveErr = loginfamily.ErrDenied
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// 3. Unavailable -> 503
	ticket = mint()
	resolveErr = loginfamily.ErrUnavailable
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
	req.Header.Set(PilotTicketHeader, ticket)
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}

// Each case stores a ticket value directly and pins the refusal the redemption
// path must return for it.
func TestPilotServeAsset_RedemptionRefusals(t *testing.T) {
	uid, sid := uuid.New(), uuid.New()
	valid := fmt.Sprintf("%s:%s:epoch-1:%d", uid, sid, time.Now().Add(5*time.Minute).Unix())
	ticket := strings.Repeat("a", 64)

	closedDB := func(t *testing.T) *sql.DB {
		t.Helper()
		db, err := sql.Open("postgres", "")
		require.NoError(t, err)
		require.NoError(t, db.Close())
		return db
	}

	cases := []struct {
		name       string
		value      string
		setup      func(*testing.T, *PilotHandler, *miniredis.Miniredis)
		wantStatus int
		wantError  string
	}{
		{"empty value", "", nil, http.StatusUnauthorized, pilotInvalidTicket},
		{"wrong field count", "a:b:c", nil, http.StatusUnauthorized, pilotInvalidTicket},
		{"bad user id", fmt.Sprintf("nope:%s:epoch-1:9999999999", sid), nil, http.StatusUnauthorized, pilotInvalidTicket},
		{"bad session id", fmt.Sprintf("%s:nope:epoch-1:9999999999", uid), nil, http.StatusUnauthorized, pilotInvalidTicket},
		{"bad expiry", fmt.Sprintf("%s:%s:epoch-1:soon", uid, sid), nil, http.StatusUnauthorized, pilotInvalidTicket},
		{"access token expired", fmt.Sprintf("%s:%s:epoch-1:1", uid, sid), nil, http.StatusUnauthorized, pilotInvalidTicket},
		{"redis down", valid, func(_ *testing.T, _ *PilotHandler, mr *miniredis.Miniredis) {
			mr.SetError("down")
		}, http.StatusServiceUnavailable, pilotUnavailMessage},
		{"token theft pending", valid, func(t *testing.T, h *PilotHandler, mr *miniredis.Miniredis) {
			h.db = closedDB(t)
			require.NoError(t, mr.Set(middleware.TokenTheftBlockedKey(uid.String()), "1"))
		}, http.StatusForbidden, pilotDeniedMessage},
		{"token theft store down", valid, func(t *testing.T, h *PilotHandler, _ *miniredis.Miniredis) {
			h.db = closedDB(t)
		}, http.StatusServiceUnavailable, pilotUnavailMessage},
		{"credential epoch rotated", valid, func(t *testing.T, h *PilotHandler, mr *miniredis.Miniredis) {
			h.credFence = credepoch.New(closedDB(t), h.redis, h.log)
			require.NoError(t, mr.Set(credepoch.Key(uid.String()), "active:epoch-2"))
		}, http.StatusForbidden, pilotDeniedMessage},
		{"credential change in progress", valid, func(t *testing.T, h *PilotHandler, mr *miniredis.Miniredis) {
			h.credFence = credepoch.New(closedDB(t), h.redis, h.log)
			require.NoError(t, mr.Set(credepoch.Key(uid.String()), "blocked:op"))
		}, http.StatusForbidden, pilotDeniedMessage},
		{"credential epoch store down", valid, func(t *testing.T, h *PilotHandler, _ *miniredis.Miniredis) {
			h.credFence = credepoch.New(closedDB(t), h.redis, h.log)
		}, http.StatusServiceUnavailable, pilotUnavailMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, mr, _, _, _ := newTestPilotFixture(t)
			require.NoError(t, mr.Set(pilotTicketPrefix+ticket, tc.value))
			if tc.setup != nil {
				tc.setup(t, h, mr)
			}
			r := gin.New()
			r.GET("/updates/pilot/:filename", h.ServePilotUpdateAsset)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/updates/pilot/pilot-mac.yml", nil)
			req.Header.Set(PilotTicketHeader, ticket)
			r.ServeHTTP(w, req)

			assert.Equal(t, tc.wantStatus, w.Code)
			assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tc.wantError), w.Body.String())
		})
	}
}
