package oauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
)

// reauthStubDriver provides an in-memory sql.DB stub for ReauthBegin/ReauthComplete
// unit tests without requiring a live PostgreSQL instance.
type reauthStubState struct {
	mu                sync.Mutex
	linkedProviders   map[string]bool // key: userID + "|" + provider
	ownedIdentities   map[string]bool // key: userID + "|" + provider + "|" + sub
	insertedProofHash [][]byte
	lastExecQueries   []string
	lastQuery         string
	queryErr          error
	execErr           error
}

var (
	reauthStubMu    sync.Mutex
	activeReauthStb *reauthStubState
)

type reauthStubDriver struct{}
type reauthStubConn struct{}
type reauthStubTx struct{}
type reauthStubRows struct {
	cols []string
	vals []driver.Value
	done bool
}

func init() {
	sql.Register("oauth_reauth_stub", reauthStubDriver{})
}

func newReauthStubDB(t *testing.T) (*sql.DB, *reauthStubState) {
	t.Helper()
	st := &reauthStubState{
		linkedProviders: make(map[string]bool),
		ownedIdentities: make(map[string]bool),
	}
	reauthStubMu.Lock()
	prev := activeReauthStb
	activeReauthStb = st
	reauthStubMu.Unlock()
	t.Cleanup(func() {
		reauthStubMu.Lock()
		activeReauthStb = prev
		reauthStubMu.Unlock()
	})
	db, err := sql.Open("oauth_reauth_stub", "mem")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db, st
}

func currentReauthStub() *reauthStubState {
	reauthStubMu.Lock()
	defer reauthStubMu.Unlock()
	return activeReauthStb
}

func (reauthStubDriver) Open(_ string) (driver.Conn, error) { return reauthStubConn{}, nil }
func (reauthStubConn) Prepare(_ string) (driver.Stmt, error) {
	return nil, io.EOF
}
func (reauthStubConn) Close() error              { return nil }
func (reauthStubConn) Begin() (driver.Tx, error) { return reauthStubTx{}, nil }
func (reauthStubConn) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	return reauthStubTx{}, nil
}
func (reauthStubTx) Commit() error   { return nil }
func (reauthStubTx) Rollback() error { return nil }

func (reauthStubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	st := currentReauthStub()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastQuery = query
	if st.queryErr != nil {
		return nil, st.queryErr
	}

	if strings.Contains(query, "user_sso_identities") && len(args) == 2 {
		uid, _ := args[0].Value.(string)
		prov, _ := args[1].Value.(string)
		return &reauthStubRows{
			cols: []string{"exists"},
			vals: []driver.Value{st.linkedProviders[uid+"|"+prov]},
		}, nil
	}
	if strings.Contains(query, "user_sso_identities") && len(args) == 3 {
		uid, _ := args[0].Value.(string)
		prov, _ := args[1].Value.(string)
		sub, _ := args[2].Value.(string)
		return &reauthStubRows{
			cols: []string{"exists"},
			vals: []driver.Value{st.ownedIdentities[uid+"|"+prov+"|"+sub]},
		}, nil
	}
	return &reauthStubRows{cols: []string{"exists"}, vals: []driver.Value{false}}, nil
}

func (reauthStubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	st := currentReauthStub()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.execErr != nil {
		return nil, st.execErr
	}
	st.lastExecQueries = append(st.lastExecQueries, query)
	if strings.Contains(query, "INSERT INTO sso_reauth_proofs") && len(args) >= 1 {
		if b, ok := args[0].Value.([]byte); ok {
			cp := make([]byte, len(b))
			copy(cp, b)
			st.insertedProofHash = append(st.insertedProofHash, cp)
		}
	}
	return driver.RowsAffected(1), nil
}

func (r *reauthStubRows) Columns() []string { return r.cols }
func (r *reauthStubRows) Close() error      { return nil }
func (r *reauthStubRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.vals)
	return nil
}

type noopKV struct {
	mu    sync.Mutex
	items map[string]string
}

func (k *noopKV) Put(_ context.Context, key, value string, _ int) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.items == nil {
		k.items = make(map[string]string)
	}
	k.items[key] = value
	return nil
}

func testClientBindingHeader(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func testPKCEChallenge(t *testing.T) string {
	t.Helper()
	sum := sha256.Sum256([]byte("test-verifier-for-reauth-pkce"))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func generateAppleTestKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func newReauthTestEnv(t *testing.T) (*Handler, *miniredis.Miniredis, *reauthStubState, *rsa.PrivateKey, *noopKV, func(c *gin.Context, uid string, familyID uuid.UUID, epoch string)) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	db, stub := newReauthStubDB(t)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := jwksServerForKey(t, priv, "reauth-kid")
	t.Cleanup(jwks.Close)

	googleProv, err := NewGoogleProvider(GoogleConfig{
		ClientID:     "test-client.apps.googleusercontent.com",
		RedirectURI:  "http://127.0.0.1:43210/oauth/callback",
		JWKSEndpoint: jwks.URL,
		Issuer:       "https://accounts.google.com",
	})
	require.NoError(t, err)

	appleProv, err := NewAppleProvider(AppleConfig{
		ClientID:     "chat.concordvoice.signin",
		TeamID:       "ABCDE12345",
		KeyID:        "KEYID12345",
		PrivateKey:   generateAppleTestKeyPEM(t),
		AuthEndpoint: "https://appleid.apple.com/auth/authorize",
		JWKSEndpoint: jwks.URL,
		Issuer:       "https://appleid.apple.com",
	})
	require.NoError(t, err)

	reg := NewRegistry()
	reg.Register(googleProv)
	reg.Register(appleProv)
	kv := &noopKV{}

	h := NewHandler(HandlerDeps{
		Registry: reg,
		Redis:    rdb,
		DB:       db,
		CFKV:     kv,
	})

	prevVerified := reauthVerifiedAccess
	var curGrant loginfamily.AccessGrant
	var curValid bool
	reauthVerifiedAccess = func(_ *gin.Context) (loginfamily.AccessIdentity, loginfamily.AccessGrant, bool) {
		if !curValid {
			return loginfamily.AccessIdentity{}, loginfamily.AccessGrant{}, false
		}
		return loginfamily.AccessIdentity{
			UserID:          curGrant.UserID,
			CredentialEpoch: curGrant.CredentialEpoch,
		}, curGrant, true
	}
	t.Cleanup(func() { reauthVerifiedAccess = prevVerified })

	setCaller := func(c *gin.Context, uid string, familyID uuid.UUID, epoch string) {
		parsedUID := uuid.MustParse(uid)
		c.Set("user_id", uid)
		c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{
			"sub":        uid,
			"cred_epoch": epoch,
		})
		curGrant = loginfamily.AccessGrant{
			UserID:          parsedUID,
			FamilyID:        familyID,
			CredentialEpoch: epoch,
		}
		curValid = true
	}

	return h, mr, stub, priv, kv, setCaller
}

func doReauthBegin(t *testing.T, h *Handler, setCaller func(*gin.Context, string, uuid.UUID, string), provider, uid string, familyID uuid.UUID, epoch, binding string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "provider", Value: provider}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/"+provider+"/reauth/begin", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if binding != "" {
		req.Header.Set(clientBindingHeader, binding)
	}
	c.Request = req
	setCaller(c, uid, familyID, epoch)
	h.ReauthBegin(c)
	return rec
}

func doReauthComplete(t *testing.T, h *Handler, setCaller func(*gin.Context, string, uuid.UUID, string), provider, uid string, familyID uuid.UUID, epoch, binding string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "provider", Value: provider}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/"+provider+"/reauth/complete", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if binding != "" {
		req.Header.Set(clientBindingHeader, binding)
	}
	c.Request = req
	setCaller(c, uid, familyID, epoch)
	h.ReauthComplete(c)
	return rec
}

func TestReauthBegin_GoogleSetsPromptLoginAndMaxAgeZero(t *testing.T) {
	h, mr, stub, _, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("a", 32)
	stub.linkedProviders[uid+"|google"] = true
	binding := testClientBindingHeader(t)

	rec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp struct {
		AuthURL string `json:"auth_url"`
		State   string `json:"state"`
		Nonce   string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.State)
	assert.NotEmpty(t, resp.Nonce)

	parsed, err := url.Parse(resp.AuthURL)
	require.NoError(t, err)
	q := parsed.Query()
	assert.Equal(t, "login", q.Get("prompt"))
	assert.Equal(t, "0", q.Get("max_age"))
	assert.Equal(t, "http://127.0.0.1:43210/oauth/callback", q.Get("redirect_uri"))
	assert.Equal(t, resp.State, q.Get("state"))
	assert.Equal(t, resp.Nonce, q.Get("nonce"))

	assert.True(t, mr.Exists(stateKeyPrefix+resp.State))
}

func TestReauthBegin_UnlinkedProviderReturns404(t *testing.T) {
	h, _, _, _, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("b", 32)
	binding := testClientBindingHeader(t)

	rec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposePasswordChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	var resp map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "sso_provider_not_linked", resp["error_code"])
}

func TestReauthBegin_MissingClientBindingRejected(t *testing.T) {
	h, _, stub, _, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("c", 32)
	stub.linkedProviders[uid+"|google"] = true

	rec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, "", map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}

func TestReauthComplete_GoogleHappyAndSingleUseGetDel(t *testing.T) {
	h, mr, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("d", 32)
	stub.linkedProviders[uid+"|google"] = true
	stub.ownedIdentities[uid+"|google|google-sub-123"] = true
	binding := testClientBindingHeader(t)

	beginRec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code)
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))

	now := time.Now()
	idToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          beginResp.Nonce,
		"iat":            now.Add(-30 * time.Second).Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})

	compRec := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": idToken,
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusOK, compRec.Code, compRec.Body.String())

	var compResp struct {
		Token     string `json:"sso_reauth_token"`
		Provider  string `json:"provider"`
		ExpiresIn int    `json:"expires_in"`
	}
	require.NoError(t, json.Unmarshal(compRec.Body.Bytes(), &compResp))
	assert.NotEmpty(t, compResp.Token)
	assert.Equal(t, "google", compResp.Provider)
	assert.Equal(t, 300, compResp.ExpiresIn)
	assert.False(t, mr.Exists(stateKeyPrefix+beginResp.State))
	assert.Len(t, stub.insertedProofHash, 1)

	// Replaying the same state must fail because GETDEL consumed it.
	replayRec := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": idToken,
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusUnauthorized, replayRec.Code, replayRec.Body.String())
}

func TestReauthComplete_RejectsStaleIssuedAt(t *testing.T) {
	h, _, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("e", 32)
	stub.linkedProviders[uid+"|google"] = true
	stub.ownedIdentities[uid+"|google|google-sub-123"] = true
	binding := testClientBindingHeader(t)

	beginRec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposePasswordChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code)
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))

	now := time.Now()
	staleToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          beginResp.Nonce,
		"iat":            now.Add(-6 * time.Minute).Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})

	rec := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": staleToken,
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())

	var resp map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "reauth_not_fresh", resp["error_code"])
}

func TestReauthComplete_RejectsMismatchedClientBinding(t *testing.T) {
	h, mr, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("f", 32)
	stub.linkedProviders[uid+"|google"] = true
	stub.ownedIdentities[uid+"|google|google-sub-123"] = true
	binding := testClientBindingHeader(t)
	otherBinding := testClientBindingHeader(t)

	beginRec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code)
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))

	now := time.Now()
	idToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          beginResp.Nonce,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})

	rec := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, otherBinding, map[string]any{
		"id_token": idToken,
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.False(t, mr.Exists(stateKeyPrefix+beginResp.State))
}

func TestReauthComplete_RejectsSubMismatchAndPreservesApplePrivateRelay(t *testing.T) {
	h, _, stub, priv, kv, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("1", 32)
	stub.linkedProviders[uid+"|apple"] = true
	stub.ownedIdentities[uid+"|apple|apple-sub-owner"] = true
	binding := testClientBindingHeader(t)

	beginRec := doReauthBegin(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code, beginRec.Body.String())
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))
	assert.Equal(t, "43210", kv.items[beginResp.State])

	now := time.Now()
	// Same privaterelay email, different Apple sub: MUST be rejected (no email auto-link).
	mismatchToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":              "https://appleid.apple.com",
		"aud":              "chat.concordvoice.signin",
		"sub":              "apple-sub-attacker",
		"email":            "relay-user@privaterelay.appleid.com",
		"email_verified":   "true",
		"is_private_email": "true",
		"nonce":            beginResp.Nonce,
		"nonce_supported":  true,
		"iat":              now.Add(-10 * time.Second).Unix(),
		"exp":              now.Add(time.Hour).Unix(),
	})

	rec := doReauthComplete(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"id_token": mismatchToken,
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	var resp map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "sso_identity_mismatch", resp["error_code"])

	// Now verify exact (user_id, "apple", sub) with privaterelay succeeds.
	beginRec2 := doReauthBegin(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec2.Code)
	var beginResp2 struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec2.Body.Bytes(), &beginResp2))

	ownerToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":              "https://appleid.apple.com",
		"aud":              "chat.concordvoice.signin",
		"sub":              "apple-sub-owner",
		"email":            "relay-user@privaterelay.appleid.com",
		"email_verified":   "true",
		"is_private_email": "true",
		"nonce":            beginResp2.Nonce,
		"nonce_supported":  true,
		"iat":              now.Add(-10 * time.Second).Unix(),
		"exp":              now.Add(time.Hour).Unix(),
	})

	okRec := doReauthComplete(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"id_token": ownerToken,
		"state":    beginResp2.State,
	})
	require.Equal(t, http.StatusOK, okRec.Code, okRec.Body.String())
	var okResp map[string]any
	require.NoError(t, json.Unmarshal(okRec.Body.Bytes(), &okResp))
	assert.Equal(t, "apple", okResp["provider"])
	assert.NotEmpty(t, okResp["sso_reauth_token"])
}

func TestReauthComplete_RejectsSessionBindingMismatch(t *testing.T) {
	h, _, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	otherFamilyID := uuid.New()
	epoch := strings.Repeat("2", 32)
	stub.linkedProviders[uid+"|google"] = true
	stub.ownedIdentities[uid+"|google|google-sub-123"] = true
	binding := testClientBindingHeader(t)

	beginRec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code)
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))

	now := time.Now()
	idToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          beginResp.Nonce,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})

	rec := doReauthComplete(t, h, setCaller, "google", uid, otherFamilyID, epoch, binding, map[string]any{
		"id_token": idToken,
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
}

func TestProviderSession_RejectsReauthState(t *testing.T) {
	h, _, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("3", 32)
	stub.linkedProviders[uid+"|google"] = true
	binding := testClientBindingHeader(t)

	beginRec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code)
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))

	now := time.Now()
	idToken := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          beginResp.Nonce,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})

	body, err := json.Marshal(map[string]any{
		"id_token": idToken,
		"state":    beginResp.State,
	})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "provider", Value: "google"}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/session", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, binding)
	c.Request = req
	h.ProviderSession(c)

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
}

func TestIsFreshIssuedAt_Boundaries(t *testing.T) {
	now := time.Now().UTC()
	assert.False(t, isFreshIssuedAt(nil, now))

	futureSkew := now.Add(maxReauthClockSkew + time.Second)
	assert.False(t, isFreshIssuedAt(&futureSkew, now))

	withinSkew := now.Add(maxReauthClockSkew - time.Second)
	assert.True(t, isFreshIssuedAt(&withinSkew, now))

	tooOld := now.Add(-maxReauthTokenAge - time.Second)
	assert.False(t, isFreshIssuedAt(&tooOld, now))

	atLimit := now.Add(-maxReauthTokenAge + time.Second)
	assert.True(t, isFreshIssuedAt(&atLimit, now))
}

func TestReauthBegin_UnauthenticatedAndInvalidGrant(t *testing.T) {
	h, _, _, _, _, setCaller := newReauthTestEnv(t)

	// Missing user_id completely.
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "provider", Value: "google"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/reauth/begin", strings.NewReader(`{}`))
	c.Request.Header.Set("Content-Type", "application/json")
	h.ReauthBegin(c)
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	// Mismatched verified grant (uuid.Nil family ID).
	uid := uuid.NewString()
	epoch := strings.Repeat("a", 32)
	rec2 := doReauthBegin(t, h, setCaller, "google", uid, uuid.Nil, epoch, testClientBindingHeader(t), map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusUnauthorized, rec2.Code)
}

func TestReauthBegin_UnsupportedAndDisabledProvider(t *testing.T) {
	h, _, _, _, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("a", 32)
	binding := testClientBindingHeader(t)
	body := map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	}

	rec := doReauthBegin(t, h, setCaller, "github", uid, familyID, epoch, binding, body)
	require.Equal(t, http.StatusNotFound, rec.Code)

	// Unregistered provider (empty registry).
	hEmpty := NewHandler(HandlerDeps{
		Registry: NewRegistry(),
		Redis:    h.deps.Redis,
		DB:       h.deps.DB,
		CFKV:     h.deps.CFKV,
	})
	rec2 := doReauthBegin(t, hEmpty, setCaller, "google", uid, familyID, epoch, binding, body)
	require.Equal(t, http.StatusNotFound, rec2.Code)
}

func TestReauthBegin_ValidationErrors(t *testing.T) {
	h, _, stub, _, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("a", 32)
	stub.linkedProviders[uid+"|google"] = true
	binding := testClientBindingHeader(t)

	// Malformed JSON body.
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "provider", Value: "google"}}
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/reauth/begin", strings.NewReader(`{bad`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set(clientBindingHeader, binding)
	setCaller(c, uid, familyID, epoch)
	h.ReauthBegin(c)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Oversized JSON body (413).
	oversized := `{"purpose":"` + strings.Repeat("x", maxSSORequestBytes+10) + `"}`
	recLarge := httptest.NewRecorder()
	cLarge, _ := gin.CreateTestContext(recLarge)
	cLarge.Params = gin.Params{{Key: "provider", Value: "google"}}
	cLarge.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/reauth/begin", strings.NewReader(oversized))
	cLarge.Request.Header.Set("Content-Type", "application/json")
	cLarge.Request.Header.Set(clientBindingHeader, binding)
	setCaller(cLarge, uid, familyID, epoch)
	h.ReauthBegin(cLarge)
	require.Equal(t, http.StatusRequestEntityTooLarge, recLarge.Code)

	// Invalid purpose.
	recPurpose := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        "delete_everything",
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusBadRequest, recPurpose.Code)
	assert.Contains(t, recPurpose.Body.String(), "invalid_purpose")

	// Invalid redirect URI (non-loopback).
	recRedir := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "https://evil.example.test/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusBadRequest, recRedir.Code)
	assert.Contains(t, recRedir.Body.String(), "invalid_redirect_uri")

	// Invalid code_challenge format.
	recChall := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": "short",
	})
	require.Equal(t, http.StatusBadRequest, recChall.Code)
	assert.Contains(t, recChall.Body.String(), "code_challenge_required")

	// DB unavailable on linked-provider check.
	stub.queryErr = errors.New("db down")
	recDB := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	stub.queryErr = nil
	require.Equal(t, http.StatusInternalServerError, recDB.Code)
	assert.Contains(t, recDB.Body.String(), "db_unavailable")
}

func TestReauthBegin_AppleWithoutCFKVFailsClosed(t *testing.T) {
	h, _, stub, _, _, setCaller := newReauthTestEnv(t)
	hNoKV := NewHandler(HandlerDeps{
		Registry: h.deps.Registry,
		Redis:    h.deps.Redis,
		DB:       h.deps.DB,
		CFKV:     nil,
	})
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("a", 32)
	stub.linkedProviders[uid+"|apple"] = true

	rec := doReauthBegin(t, hNoKV, setCaller, "apple", uid, familyID, epoch, testClientBindingHeader(t), map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	assert.GreaterOrEqual(t, rec.Code, 500)
}

func TestReauthComplete_ErrorPathsAndExpiredState(t *testing.T) {
	h, mr, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("9", 32)
	stub.linkedProviders[uid+"|google"] = true
	stub.ownedIdentities[uid+"|google|google-sub-123"] = true
	binding := testClientBindingHeader(t)

	// Unauthenticated caller.
	recUnauth := httptest.NewRecorder()
	cUnauth, _ := gin.CreateTestContext(recUnauth)
	cUnauth.Params = gin.Params{{Key: "provider", Value: "google"}}
	cUnauth.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/reauth/complete", strings.NewReader(`{}`))
	cUnauth.Request.Header.Set("Content-Type", "application/json")
	h.ReauthComplete(cUnauth)
	require.Equal(t, http.StatusUnauthorized, recUnauth.Code)

	// Unsupported provider.
	recProv := doReauthComplete(t, h, setCaller, "github", uid, familyID, epoch, binding, map[string]any{
		"id_token": "tok",
		"state":    "st",
	})
	require.Equal(t, http.StatusNotFound, recProv.Code)

	// Malformed JSON body.
	recBad := httptest.NewRecorder()
	cBad, _ := gin.CreateTestContext(recBad)
	cBad.Params = gin.Params{{Key: "provider", Value: "google"}}
	cBad.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/sso/google/reauth/complete", strings.NewReader(`{bad`))
	cBad.Request.Header.Set("Content-Type", "application/json")
	cBad.Request.Header.Set(clientBindingHeader, binding)
	setCaller(cBad, uid, familyID, epoch)
	h.ReauthComplete(cBad)
	require.Equal(t, http.StatusBadRequest, recBad.Code)

	// Oversized state length.
	recLongState := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": "tok",
		"state":    strings.Repeat("s", maxStateLength+1),
	})
	require.Equal(t, http.StatusBadRequest, recLongState.Code)

	// Expired state (removed from Redis before completion).
	beginRec := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginRec.Code)
	var beginResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))
	mr.Del(stateKeyPrefix + beginResp.State)

	recExp := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": "tok",
		"state":    beginResp.State,
	})
	require.Equal(t, http.StatusUnauthorized, recExp.Code)

	// Sign-in state (empty Intent) must be rejected by ReauthComplete.
	beginSignin := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
		"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": testPKCEChallenge(t),
	})
	require.Equal(t, http.StatusOK, beginSignin.Code)
	var signResp struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(beginSignin.Body.Bytes(), &signResp))
	rawState, err := mr.Get(stateKeyPrefix + signResp.State)
	require.NoError(t, err)
	var sr ssoStateRecord
	require.NoError(t, json.Unmarshal([]byte(rawState), &sr))
	sr.Intent = ""
	modState, err := json.Marshal(sr)
	require.NoError(t, err)
	require.NoError(t, mr.Set(stateKeyPrefix+signResp.State, string(modState)))

	recWrongIntent := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": "tok",
		"state":    signResp.State,
	})
	require.Equal(t, http.StatusUnauthorized, recWrongIntent.Code)

	// Helper to start a valid Google reauth state.
	startGoogle := func() (string, string) {
		r := doReauthBegin(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
			"purpose":        accountrecovery.SSOReauthPurposeEmailChange,
			"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
			"code_challenge": testPKCEChallenge(t),
		})
		require.Equal(t, http.StatusOK, r.Code)
		var out struct {
			State string `json:"state"`
			Nonce string `json:"nonce"`
		}
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &out))
		return out.State, out.Nonce
	}

	now := time.Now()

	// Google invalid id_token.
	st1, _ := startGoogle()
	recBadTok := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": "not-a-jwt",
		"state":    st1,
	})
	require.Equal(t, http.StatusUnauthorized, recBadTok.Code)
	assert.Contains(t, recBadTok.Body.String(), "invalid_id_token")

	// Google unverified email.
	st2, n2 := startGoogle()
	unverifiedGoogle := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": false,
		"nonce":          n2,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})
	recUnver := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": unverifiedGoogle,
		"state":    st2,
	})
	require.Equal(t, http.StatusForbidden, recUnver.Code)
	assert.Contains(t, recUnver.Body.String(), "oauth_email_unverified")

	// DB error on strict ownership check.
	st3, n3 := startGoogle()
	validGoogle := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          n3,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})
	stub.queryErr = errors.New("db down")
	recOwnErr := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": validGoogle,
		"state":    st3,
	})
	stub.queryErr = nil
	require.Equal(t, http.StatusInternalServerError, recOwnErr.Code)
	assert.Contains(t, recOwnErr.Body.String(), "db_unavailable")

	// DB error on proof minting.
	st4, n4 := startGoogle()
	validGoogle2 := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":            "https://accounts.google.com",
		"aud":            "test-client.apps.googleusercontent.com",
		"sub":            "google-sub-123",
		"email":          "owner@example.test",
		"email_verified": true,
		"nonce":          n4,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})
	stub.execErr = errors.New("insert failed")
	recMintErr := doReauthComplete(t, h, setCaller, "google", uid, familyID, epoch, binding, map[string]any{
		"id_token": validGoogle2,
		"state":    st4,
	})
	stub.execErr = nil
	require.Equal(t, http.StatusInternalServerError, recMintErr.Code)
	assert.Contains(t, recMintErr.Body.String(), "reauth_proof_failed")
}

func TestReauthComplete_AppleTokenValidationErrors(t *testing.T) {
	h, _, stub, priv, _, setCaller := newReauthTestEnv(t)
	uid := uuid.NewString()
	familyID := uuid.New()
	epoch := strings.Repeat("8", 32)
	stub.linkedProviders[uid+"|apple"] = true
	stub.ownedIdentities[uid+"|apple|apple-sub-owner"] = true
	binding := testClientBindingHeader(t)

	startApple := func() (string, string) {
		r := doReauthBegin(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
			"purpose":        accountrecovery.SSOReauthPurposePasswordChange,
			"redirect_uri":   "http://127.0.0.1:43210/oauth/callback",
			"code_challenge": testPKCEChallenge(t),
		})
		require.Equal(t, http.StatusOK, r.Code, r.Body.String())
		var out struct {
			State string `json:"state"`
			Nonce string `json:"nonce"`
		}
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &out))
		return out.State, out.Nonce
	}

	now := time.Now()

	// Invalid Apple id_token.
	st1, _ := startApple()
	recBad := doReauthComplete(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"id_token": "not-a-jwt",
		"state":    st1,
	})
	require.Equal(t, http.StatusUnauthorized, recBad.Code)
	assert.Contains(t, recBad.Body.String(), "invalid_id_token")

	// Unverified Apple email.
	st2, n2 := startApple()
	unverApple := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":             "https://appleid.apple.com",
		"aud":             "chat.concordvoice.signin",
		"sub":             "apple-sub-owner",
		"email":           "relay-user@privaterelay.appleid.com",
		"email_verified":  "false",
		"nonce":           n2,
		"nonce_supported": true,
		"iat":             now.Add(-10 * time.Second).Unix(),
		"exp":             now.Add(time.Hour).Unix(),
	})
	recUnver := doReauthComplete(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"id_token": unverApple,
		"state":    st2,
	})
	require.Equal(t, http.StatusForbidden, recUnver.Code)
	assert.Contains(t, recUnver.Body.String(), "oauth_email_unverified")

	// Stale Apple iat.
	st3, n3 := startApple()
	staleApple := signGoogleToken(t, priv, "reauth-kid", jwt.MapClaims{
		"iss":             "https://appleid.apple.com",
		"aud":             "chat.concordvoice.signin",
		"sub":             "apple-sub-owner",
		"email":           "relay-user@privaterelay.appleid.com",
		"email_verified":  "true",
		"nonce":           n3,
		"nonce_supported": true,
		"iat":             now.Add(-6 * time.Minute).Unix(),
		"exp":             now.Add(time.Hour).Unix(),
	})
	recStale := doReauthComplete(t, h, setCaller, "apple", uid, familyID, epoch, binding, map[string]any{
		"id_token": staleApple,
		"state":    st3,
	})
	require.Equal(t, http.StatusUnauthorized, recStale.Code)
	assert.Contains(t, recStale.Body.String(), "reauth_not_fresh")
}

func TestVerifyReauthIDToken_UnknownProvider(t *testing.T) {
	h, _, _, _, _, _ := newReauthTestEnv(t)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	sub, ok := h.verifyReauthIDToken(context.Background(), c, nil, "tok", "nonce")
	assert.False(t, ok)
	assert.Empty(t, sub)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}
