package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
)

type stubSSOProvider struct {
	name string
}

func (p stubSSOProvider) Name() string { return p.name }
func (p stubSSOProvider) AuthorizationURL(state, nonce, codeChallenge string) string {
	return "https://idp.example.test/auth?state=" + state + "&nonce=" + nonce + "&code_challenge=" + codeChallenge
}

type fakeInviteAuthAdapter struct {
	mfaEnabled  bool
	minted      bool
	lastUserID  string
	challenge   string
	mfaMethods  []string
	defaultMeth string
}

func (f *fakeInviteAuthAdapter) IssueAccessAndRefresh(_ context.Context, _ string) (string, string, string, error) {
	f.minted = true
	return "acc", "ref", "sid", nil
}
func (f *fakeInviteAuthAdapter) IssueAccessAndRefreshWithoutMFA(_ context.Context, _ string, _ sql.NullTime) (string, string, string, error) {
	f.minted = true
	return "acc", "ref", "sid", nil
}
func (f *fakeInviteAuthAdapter) IssueAccessAndRefreshBound(_ context.Context, _, _ string, _ auth.SSOIdentityLink) (string, string, string, error) {
	f.minted = true
	return "acc", "ref", "sid", nil
}
func (f *fakeInviteAuthAdapter) PrepareSSOLink(_ context.Context, _, _ string, _ auth.SSOIdentityLink) (*auth.SSOLinkChallenge, error) {
	return nil, nil
}
func (f *fakeInviteAuthAdapter) IssueMFAChallenge(_ context.Context, userID string) (string, []string, []string, interface{}, *auth.PhoneMFAOffer, bool, error) {
	f.lastUserID = userID
	if !f.mfaEnabled {
		return "", nil, nil, nil, nil, false, nil
	}
	return f.challenge, f.mfaMethods, nil, nil, nil, true, nil
}
func (f *fakeInviteAuthAdapter) ChallengeDefaultMethod(_ context.Context, _ string, _ []string) string {
	return f.defaultMeth
}
func (f *fakeInviteAuthAdapter) VerifyPassword(_ context.Context, _, _ string) (string, error) {
	return "", nil
}
func (f *fakeInviteAuthAdapter) HashPassword(_ context.Context, _ string) (string, error) {
	return "hash", nil
}
func (f *fakeInviteAuthAdapter) ValidateUsername(_ string) error         { return nil }
func (f *fakeInviteAuthAdapter) NormalizeUsername(u string) string       { return u }
func (f *fakeInviteAuthAdapter) ValidatePasswordStrength(_ string) error { return nil }
func (f *fakeInviteAuthAdapter) ResolveTier(_ context.Context, _ string) string {
	return "free"
}
func (f *fakeInviteAuthAdapter) IssueAccessAndRefreshTx(_ context.Context, _ *sql.Tx, _, _ string) (string, string, string, error) {
	f.minted = true
	return "acc", "ref", "sid", nil
}
func (f *fakeInviteAuthAdapter) IssueAccessAndRefreshWithHook(_ context.Context, _ string, _ func(context.Context, *sql.Tx) error) (string, string, string, error) {
	f.minted = true
	return "acc", "ref", "sid", nil
}
func (f *fakeInviteAuthAdapter) IssueAccessAndRefreshWithoutMFAWithHook(_ context.Context, _ string, _ sql.NullTime, _ func(context.Context, *sql.Tx) error) (string, string, string, error) {
	f.minted = true
	return "acc", "ref", "sid", nil
}

// Minimal single-row stub SQL driver for testing respondExistingSSOWithInvite without PostgreSQL.
type stubDriver struct{}
type stubConn struct{}
type stubRows struct {
	cols []string
	vals []driver.Value
	done bool
}

var (
	stubDBOnce   sync.Once
	stubUserID   string
	stubTrust    bool
	stubDisabled bool
)

func (stubDriver) Open(_ string) (driver.Conn, error)  { return stubConn{}, nil }
func (stubConn) Prepare(_ string) (driver.Stmt, error) { return nil, io.EOF }
func (stubConn) Close() error                          { return nil }
func (stubConn) Begin() (driver.Tx, error)             { return nil, io.EOF }
func (stubConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return &stubRows{
		cols: []string{"id", "trust_sso_security", "mfa_enabled_at", "disabled"},
		vals: []driver.Value{stubUserID, stubTrust, time.Now().UTC(), stubDisabled},
	}, nil
}
func (stubConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	copy(dest, r.vals)
	r.done = true
	return nil
}

func openStubDB(t *testing.T, userID string, trustSSO bool) *sql.DB {
	t.Helper()
	stubDBOnce.Do(func() { sql.Register("oauth_invite_stub", stubDriver{}) })
	stubUserID = userID
	stubTrust = trustSSO
	stubDisabled = false
	db, err := sql.Open("oauth_invite_stub", "")
	if err != nil {
		t.Fatalf("open stub db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newTestMiniredis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, rdb
}

func newTestBinding() (raw string, digest []byte) {
	b := make([]byte, 32)
	raw = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256(append([]byte("concord-sso-client-binding-v1\x00"), b...))
	return raw, sum[:]
}

func TestInitiateWithBody_ValidationAndSignIn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr, rdb := newTestMiniredis(t)
	reg := NewRegistry()
	reg.Register(stubSSOProvider{name: "google"})
	h := NewHandler(HandlerDeps{
		Registry:    reg,
		Redis:       rdb,
		AuthHandler: &fakeInviteAuthAdapter{},
	})
	r := gin.New()
	r.POST("/sso/:provider/initiate", h.InitiateWithBody)

	rawBinding, _ := newTestBinding()
	validChallenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" // pragma: allowlist secret

	// Unknown provider -> 404
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/unknown/initiate", bytes.NewBufferString(`{}`))
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}

	// Bad intent -> 400
	body, _ := json.Marshal(map[string]any{
		"intent":         "bogus",
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": validChallenge,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad intent, got %d", w.Code)
	}

	// Missing code_challenge -> 400
	body, _ = json.Marshal(map[string]any{
		"intent":       "sign_in",
		"redirect_uri": "http://127.0.0.1:43210/oauth/callback",
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing challenge, got %d", w.Code)
	}

	// Valid sign_in -> 200 with nonce and state persisted in Redis
	body, _ = json.Marshal(map[string]any{
		"intent":         "sign_in",
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": validChallenge,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid sign_in, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	state, _ := resp["state"].(string)
	if state == "" || resp["nonce"] == "" || resp["auth_url"] == "" {
		t.Fatalf("missing state/nonce/auth_url in %v", resp)
	}
	if !mr.Exists(stateKeyPrefix + state) {
		t.Fatalf("expected state record in redis")
	}
}

func TestCancel_BindingMismatchPreservesState(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr, rdb := newTestMiniredis(t)
	h := NewHandler(HandlerDeps{Redis: rdb})
	r := gin.New()
	r.POST("/sso/:provider/cancel", h.Cancel)

	victimBinding, victimDigest := newTestBinding()
	attackerBinding := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	state := "victim-state-1234567890"
	rec := ssoStateRecord{
		Provider:            "google",
		State:               state,
		ClientBindingDigest: victimDigest,
		CreatedAt:           time.Now().UTC(),
	}
	raw, _ := json.Marshal(rec)
	if err := rdb.Set(context.Background(), stateKeyPrefix+state, raw, time.Minute).Err(); err != nil {
		t.Fatalf("seed redis: %v", err)
	}

	// Attacker with wrong client binding gets 401 and MUST NOT delete victim state.
	body, _ := json.Marshal(map[string]string{"state": state})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/google/cancel", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, attackerBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for mismatched binding, got %d", w.Code)
	}
	if !mr.Exists(stateKeyPrefix + state) {
		t.Fatalf("attacker cancel MUST NOT delete victim state")
	}

	// Victim with matching binding deletes state and gets 204.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/cancel", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, victimBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for valid cancel, got %d", w.Code)
	}
	if mr.Exists(stateKeyPrefix + state) {
		t.Fatalf("expected state to be deleted after valid cancel")
	}
}

func TestCompleteRegistration_FailClosedWithoutReservationDigest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, rdb := newTestMiniredis(t)
	adapter := &fakeInviteAuthAdapter{}
	svc := serviceinvites.NewService(nil, uuid.New())
	h := NewHandler(HandlerDeps{
		Redis:          rdb,
		AuthHandler:    adapter,
		ServiceInvites: svc,
	})
	r := gin.New()
	r.POST("/sso/:provider/complete-registration", h.CompleteRegistration)

	ssoToken := "tok-no-reservation" // #nosec G101 -- synthetic test token, not a credential
	payload, _ := json.Marshal(ssoTokenPayload{
		Provider:       "google",
		ProviderUserID: "sub-1",
		ProviderEmail:  "user@example.test",
		Branch:         ssoBranchNewUser,
	})
	if err := rdb.Set(context.Background(), ssoTokenKeyPrefix+ssoToken, payload, time.Minute).Err(); err != nil {
		t.Fatalf("seed sso token: %v", err)
	}

	wrapped := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	salt := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 64))
	body, _ := json.Marshal(map[string]any{
		"sso_token":           ssoToken,
		"username":            "alice_test",
		"password":            "ValidP@ssw0rd123!",
		"wrapped_private_key": wrapped,
		"key_derivation_salt": salt,
		"public_key":          pub,
		"terms_accepted":      true,
		"privacy_accepted":    true,
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/google/complete-registration", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 fail-closed without reservation digest, got %d: %s", w.Code, w.Body.String())
	}
	if adapter.minted {
		t.Fatalf("must not mint session without reservation digest")
	}
}

func TestRespondExistingSSOWithInvite_EnforcesMFA(t *testing.T) {
	gin.SetMode(gin.TestMode)
	userID := uuid.New().String()
	db := openStubDB(t, userID, false)
	adapter := &fakeInviteAuthAdapter{
		mfaEnabled:  true,
		challenge:   "mfa-jwt-challenge",
		mfaMethods:  []string{"totp"},
		defaultMeth: "totp",
	}
	h := NewHandler(HandlerDeps{
		DB:          db,
		AuthHandler: adapter,
	})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/sso/google/session", nil)
	h.respondExistingSSOWithInvite(c, &UserInfo{
		Provider:       "google",
		ProviderUserID: "sub-mfa",
	}, &ssoStateRecord{
		Intent:                 ssoIntentCreate,
		ReservationOwnerDigest: []byte("owner"),
	})

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 MFA challenge, got %d: %s", w.Code, w.Body.String())
	}
	if adapter.minted {
		t.Fatalf("MUST NOT mint tokens when trust_sso_security=false and MFA is enabled")
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp["mfa_challenge_token"] != "mfa-jwt-challenge" {
		t.Fatalf("expected mfa_challenge_token, got %v", resp)
	}
	if resp["existing_account_fallback"] != true {
		t.Fatalf("expected existing_account_fallback=true, got %v", resp)
	}
}

func TestRespondExistingSSOWithInvite_RefusesDisabledBeforeMFA(t *testing.T) {
	gin.SetMode(gin.TestMode)
	userID := uuid.New().String()
	db := openStubDB(t, userID, false)
	stubDisabled = true
	t.Cleanup(func() { stubDisabled = false })
	adapter := &fakeInviteAuthAdapter{
		mfaEnabled: true,
		challenge:  "mfa-jwt-challenge",
		mfaMethods: []string{"totp"},
	}
	h := NewHandler(HandlerDeps{DB: db, AuthHandler: adapter})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", nil)
	h.respondExistingSSOWithInvite(c, &UserInfo{
		Provider:       CVNetProviderName,
		ProviderIssuer: "https://api.concordvoice.chat/api/v1/oidc",
		ProviderUserID: "cvp1_sub-disabled",
	}, &ssoStateRecord{
		Intent:                 ssoIntentCreate,
		ReservationOwnerDigest: []byte("owner"),
	})

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 account_disabled, got %d: %s", w.Code, w.Body.String())
	}
	if adapter.lastUserID != "" || adapter.minted {
		t.Fatalf("MUST NOT issue MFA challenge or mint tokens for disabled account")
	}
}

type stubBridgePutter struct{ err error }

func (s stubBridgePutter) Put(_ context.Context, _, _ string, _ int) error { return s.err }

func TestInitiateWithBody_AppleAndErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, rdb := newTestMiniredis(t)
	reg := NewRegistry()
	reg.Register(stubSSOProvider{name: "google"})
	reg.Register(stubSSOProvider{name: "apple"})
	validChallenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" // pragma: allowlist secret
	rawBinding, _ := newTestBinding()

	h := NewHandler(HandlerDeps{
		Registry:    reg,
		Redis:       rdb,
		AuthHandler: &fakeInviteAuthAdapter{},
		CFKV:        stubBridgePutter{},
	})
	r := gin.New()
	r.POST("/sso/:provider/initiate", h.InitiateWithBody)

	// Invalid redirect URI -> 400.
	body, _ := json.Marshal(map[string]any{
		"intent":         "sign_in",
		"redirect_uri":   "https://evil.example/cb",
		"code_challenge": validChallenge,
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad redirect, got %d", w.Code)
	}

	// Missing client binding -> 400.
	body, _ = json.Marshal(map[string]any{
		"intent":         "sign_in",
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": validChallenge,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing binding, got %d", w.Code)
	}

	// Malformed JSON -> 400.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewBufferString("{bad"))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad json, got %d", w.Code)
	}

	// Apple bridge success -> 200.
	body, _ = json.Marshal(map[string]any{
		"intent":         "sign_in",
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": validChallenge,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/apple/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for apple initiate, got %d: %s", w.Code, w.Body.String())
	}

	// Apple bridge failure -> 500.
	h.deps.CFKV = stubBridgePutter{err: io.EOF}
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/apple/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when bridge Put fails, got %d", w.Code)
	}
}

func TestCancel_ErrorPathsAndDispatch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, rdb := newTestMiniredis(t)
	h := NewHandler(HandlerDeps{Redis: rdb})
	r := gin.New()
	r.POST("/sso/:provider/cancel", h.Cancel)

	rawBinding, _ := newTestBinding()

	for _, tc := range []struct {
		name    string
		body    string
		binding string
		want    int
	}{
		{"bad json", "{bad", rawBinding, http.StatusBadRequest},
		{"empty state", `{"state":""}`, rawBinding, http.StatusBadRequest},
		{"missing binding", `{"state":"abc"}`, "", http.StatusUnauthorized},
		{"unknown state", `{"state":"missing-state"}`, rawBinding, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/sso/google/cancel", bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			if tc.binding != "" {
				req.Header.Set(clientBindingHeader, tc.binding)
			}
			r.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}

	// dispatchProviderSessionWithInvite: unknown identity + sign_in intent -> 403 service_invite_required.
	db := openStubDB(t, uuid.New().String(), true)
	h.deps.DB = db
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/sso/google/session", nil)
	h.respondExistingSSOWithInvite(c, &UserInfo{Provider: "google", ProviderUserID: "sub-x"}, &ssoStateRecord{
		Intent:                 ssoIntentCreate,
		ReservationOwnerDigest: []byte("owner"),
	})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when AuthHandler lacks ServiceInviteAuthAdapter, got %d", w.Code)
	}

	// No-MFA path and trustSSO path with fakeInviteAuthAdapter.
	for _, trust := range []bool{false, true} {
		stubDBOnce.Do(func() {})
		stubTrust = trust
		adapter := &fakeInviteAuthAdapter{mfaEnabled: false}
		h.deps.AuthHandler = adapter
		w = httptest.NewRecorder()
		c, _ = gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/sso/google/session", nil)
		h.respondExistingSSOWithInvite(c, &UserInfo{Provider: "google", ProviderUserID: "sub-y"}, &ssoStateRecord{
			Intent:                 ssoIntentCreate,
			ReservationOwnerDigest: []byte("owner"),
		})
		if w.Code != http.StatusOK || !adapter.minted {
			t.Fatalf("trust=%v: expected 200 and minted, got %d minted=%v", trust, w.Code, adapter.minted)
		}
	}
}
