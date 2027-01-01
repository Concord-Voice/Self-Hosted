package cvnetoidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

const testOIDCIssuer = "https://api.concordvoice.chat/api/v1/oidc"

func makeTestPKCEPair() (verifier, challenge string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func newTestOIDCEnv(t *testing.T) (*sql.DB, *miniredis.Miniredis, *redis.Client, *Store, *Handler) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	ring, err := ParseKeyring(testKEK1, 1, "")
	require.NoError(t, err)
	masterSecret, err := hex.DecodeString(testKEK2)
	require.NoError(t, err)

	store := NewStore(db, ring)
	handler := NewHandler(HandlerDeps{
		Enabled:               true,
		Issuer:                testOIDCIssuer,
		AuthorizationEndpoint: "https://app.concordvoice.chat/oidc/authorize",
		PairwiseSecret:        masterSecret,
		Store:                 store,
		DB:                    db,
		Redis:                 rdb,
	})
	return db, mr, rdb, store, handler
}

func seedTestUser(t *testing.T, db *sql.DB, email, username string, verified, disabled bool) string {
	t.Helper()
	var userID string
	err := db.QueryRowContext(context.Background(), `
		INSERT INTO users (email, username, password_hash, email_verified, disabled, setup_completed_at)
		VALUES ($1, $2, 'hash', $3, $4, NOW())
		RETURNING id::text`,
		email, username, verified, disabled,
	).Scan(&userID)
	require.NoError(t, err)
	return userID
}

func newAuthedOIDCRouter(h *Handler, userID, sessionID string) *gin.Engine {
	r := gin.New()
	authMW := func(c *gin.Context) {
		if userID != "" {
			c.Set("user_id", userID)
		}
		if sessionID != "" {
			c.Set("session_id", sessionID)
		}
		c.Next()
	}
	r.GET("/.well-known/openid-configuration", h.Discovery)
	r.GET("/jwks", h.JWKS)
	r.POST("/authorize/preview", authMW, h.AuthorizePreview)
	r.POST("/authorize", authMW, h.Authorize)
	r.POST("/token", h.Token)
	return r
}

func mustStringField(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	require.True(t, ok, "expected string field %q", key)
	return v
}

func doJSONRequest(r *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w
}

func TestStore_ClientAndKeyLifecycleAndErrors(t *testing.T) {
	db, _, _, store, _ := newTestOIDCEnv(t)
	ctx := context.Background()

	// Validation errors on RegisterClient.
	_, err := store.RegisterClient(ctx, RegisterClientInput{})
	require.Error(t, err)
	_, err = store.RegisterClient(ctx, RegisterClientInput{PublicServiceID: uuid.New(), DisplayName: ""})
	require.Error(t, err)
	_, err = store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(), DisplayName: "Bad Origin", ServiceOrigin: "ftp://bad",
	})
	require.Error(t, err)
	_, err = store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID:     uuid.New(),
		DisplayName:         "Bad Loopback",
		RedirectPolicy:      RedirectPolicyLoopbackOnly,
		AllowedRedirectURIs: []string{"https://example.com/cb"},
	})
	require.Error(t, err)
	_, err = store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(), DisplayName: "No URIs", RedirectPolicy: RedirectPolicyExplicit,
	})
	require.Error(t, err)
	_, err = store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID:     uuid.New(),
		DisplayName:         "Bad Explicit URI",
		RedirectPolicy:      RedirectPolicyExplicit,
		AllowedRedirectURIs: []string{"http://insecure.example/cb"},
	})
	require.Error(t, err)
	_, err = store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(), DisplayName: "Bad Policy", RedirectPolicy: "wildcard",
	})
	require.Error(t, err)

	// Successful registration (explicit + loopback).
	explicitClient, err := store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID:     uuid.New(),
		DisplayName:         "Explicit Service",
		ServiceOrigin:       "https://service.example",
		RedirectPolicy:      RedirectPolicyExplicit,
		AllowedRedirectURIs: []string{"https://service.example/oauth/callback"},
		AllowEmailClaim:     true,
		CreatedBy:           "",
	})
	require.NoError(t, err)
	assert.Equal(t, "cli", explicitClient.CreatedBy)
	assert.NoError(t, ValidateClientRedirect(explicitClient, "https://service.example/oauth/callback"))
	assert.Error(t, ValidateClientRedirect(explicitClient, "https://evil.example/oauth/callback"))

	loopClient, err := store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "Loopback Service",
		ServiceOrigin:   "https://192.168.1.5:8443",
		RedirectPolicy:  RedirectPolicyLoopbackOnly,
	})
	require.NoError(t, err)
	assert.NoError(t, ValidateClientRedirect(loopClient, "http://127.0.0.1:43210/oauth/callback"))

	// Lookup miss + list.
	_, err = store.GetClientByClientID(ctx, "cvrp_missing")
	require.ErrorIs(t, err, ErrClientNotFound)
	clients, err := store.ListClients(ctx)
	require.NoError(t, err)
	assert.Len(t, clients, 2)

	// Update client: happy path and validation errors.
	newName := "Renamed Explicit"
	newOrigin := "https://renamed.example"
	newPolicy := RedirectPolicyExplicit
	allowEmail := false
	updated, err := store.UpdateClient(ctx, UpdateClientInput{
		ClientID:            explicitClient.ClientID,
		DisplayName:         &newName,
		ServiceOrigin:       &newOrigin,
		RedirectPolicy:      &newPolicy,
		ReplaceRedirects:    true,
		AllowedRedirectURIs: []string{"https://renamed.example/cb"},
		AllowEmailClaim:     &allowEmail,
	})
	require.NoError(t, err)
	assert.Equal(t, "Renamed Explicit", updated.DisplayName)
	assert.False(t, updated.AllowEmailClaim)

	badName := "bad\u202ename"
	_, err = store.UpdateClient(ctx, UpdateClientInput{ClientID: explicitClient.ClientID, DisplayName: &badName})
	require.Error(t, err)
	badOrigin := "ftp://nope"
	_, err = store.UpdateClient(ctx, UpdateClientInput{ClientID: explicitClient.ClientID, ServiceOrigin: &badOrigin})
	require.Error(t, err)
	_, err = store.UpdateClient(ctx, UpdateClientInput{ClientID: "cvrp_missing"})
	require.ErrorIs(t, err, ErrClientNotFound)

	// Status transitions.
	_, err = store.SetClientStatus(ctx, explicitClient.ClientID, "bogus", "")
	require.Error(t, err)
	_, err = store.SetClientStatus(ctx, "cvrp_missing", ClientStatusSuspended, "")
	require.ErrorIs(t, err, ErrClientNotFound)

	susp, err := store.SetClientStatus(ctx, explicitClient.ClientID, ClientStatusSuspended, "maint")
	require.NoError(t, err)
	assert.Equal(t, ClientStatusSuspended, susp.Status)
	active, err := store.SetClientStatus(ctx, explicitClient.ClientID, ClientStatusActive, "")
	require.NoError(t, err)
	assert.Equal(t, ClientStatusActive, active.Status)
	rev, err := store.SetClientStatus(ctx, explicitClient.ClientID, ClientStatusRevoked, "decom")
	require.NoError(t, err)
	assert.Equal(t, ClientStatusRevoked, rev.Status)
	assert.True(t, rev.RevokedAt.Valid)
	_, err = store.SetClientStatus(ctx, explicitClient.ClientID, ClientStatusActive, "")
	require.Error(t, err)

	// Signing key lifecycle + error paths.
	_, err = store.ActiveSigningKey(ctx)
	require.ErrorIs(t, err, ErrNoActiveSigningKey)

	nilRingStore := NewStore(db, nil)
	_, err = nilRingStore.StageKey(ctx)
	require.Error(t, err)

	staged, err := store.StageKey(ctx)
	require.NoError(t, err)
	assert.Equal(t, KeyStatusStaged, staged.Status)

	_, err = store.PromoteKey(ctx, "cvk_missing")
	require.Error(t, err)

	promoted, err := store.PromoteKey(ctx, staged.KID)
	require.NoError(t, err)
	assert.Equal(t, KeyStatusActive, promoted.Status)

	activeKey, err := store.ActiveSigningKey(ctx)
	require.NoError(t, err)
	assert.Equal(t, staged.KID, activeKey.KID)

	_, err = store.RevokeKey(ctx, "cvk_missing", false)
	require.Error(t, err)
	_, err = store.RevokeKey(ctx, staged.KID, false)
	require.Error(t, err)

	rotated, err := store.RotateKey(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, staged.KID, rotated.KID)

	keys, err := store.ListKeys(ctx)
	require.NoError(t, err)
	assert.Len(t, keys, 2)

	jwks, err := store.PublicJWKS(ctx)
	require.NoError(t, err)
	assert.Len(t, jwks.Keys, 2)

	revokedKey, err := store.RevokeKey(ctx, staged.KID, false)
	require.NoError(t, err)
	assert.Equal(t, KeyStatusRevoked, revokedKey.Status)

	jwks, err = store.PublicJWKS(ctx)
	require.NoError(t, err)
	assert.Len(t, jwks.Keys, 1)

	forcedRevoke, err := store.RevokeKey(ctx, rotated.KID, true)
	require.NoError(t, err)
	assert.Equal(t, KeyStatusRevoked, forcedRevoke.Status)
}

func TestHandlers_DiscoveryJWKSPreviewAuthorizeAndToken(t *testing.T) {
	db, _, _, store, h := newTestOIDCEnv(t)
	ctx := context.Background()

	_, err := store.RotateKey(ctx)
	require.NoError(t, err)

	client, err := store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "Test RP",
		ServiceOrigin:   "https://rp.example",
		RedirectPolicy:  RedirectPolicyLoopbackOnly,
		AllowEmailClaim: true,
		CreatedBy:       "test",
	})
	require.NoError(t, err)

	userID := seedTestUser(t, db, "bob@cvnet.example", "bob_cvnet", true, false)
	disabledUserID := seedTestUser(t, db, "off@cvnet.example", "off_cvnet", true, true)
	sessionID := uuid.NewString()
	redirectURI := "http://127.0.0.1:43210/oauth/callback"

	r := newAuthedOIDCRouter(h, userID, sessionID)

	// Discovery + JWKS.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "public, max-age=300", w.Header().Get("Cache-Control"))
	assert.Contains(t, w.Body.String(), testOIDCIssuer)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/jwks", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	var jwks jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &jwks))
	require.Len(t, jwks.Keys, 1)

	// Unauthenticated preview / authorize rejected.
	unauthR := newAuthedOIDCRouter(h, "", "")
	assert.Equal(t, http.StatusUnauthorized, doJSONRequest(unauthR, http.MethodPost, "/authorize/preview", map[string]any{}).Code)
	assert.Equal(t, http.StatusUnauthorized, doJSONRequest(unauthR, http.MethodPost, "/authorize", map[string]any{}).Code)

	// Disabled user preview rejected.
	disabledR := newAuthedOIDCRouter(h, disabledUserID, sessionID)
	verifier, challenge := makeTestPKCEPair()
	nonce := strings.Repeat("n", 43)
	validPreview := map[string]any{
		"client_id":             client.ClientID,
		"redirect_uri":          redirectURI,
		"response_type":         "code",
		"scope":                 "openid email",
		"state":                 "state-1",
		"nonce":                 nonce,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}
	assert.Equal(t, http.StatusForbidden, doJSONRequest(disabledR, http.MethodPost, "/authorize/preview", validPreview).Code)

	// Preview validation error paths.
	for _, tc := range []struct {
		name   string
		mutate func(m map[string]any)
	}{
		{"prompt_none", func(m map[string]any) { m["prompt"] = "none" }},
		{"bad_response_type", func(m map[string]any) { m["response_type"] = "token" }},
		{"bad_pkce_method", func(m map[string]any) { m["code_challenge_method"] = "plain" }},
		{"short_nonce", func(m map[string]any) { m["nonce"] = "short" }},
		{"unknown_client", func(m map[string]any) { m["client_id"] = "cvrp_nope" }},
		{"bad_redirect", func(m map[string]any) { m["redirect_uri"] = "http://localhost:43210/oauth/callback" }},
		{"bad_scope", func(m map[string]any) { m["scope"] = "openid profile" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := map[string]any{}
			for k, v := range validPreview {
				req[k] = v
			}
			tc.mutate(req)
			assert.Equal(t, http.StatusBadRequest, doJSONRequest(r, http.MethodPost, "/authorize/preview", req).Code)
		})
	}

	// Happy preview -> wrong user cannot consume ticket -> deny flow.
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", validPreview)
	require.Equal(t, http.StatusOK, w.Code)
	var denyPreview map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &denyPreview))
	denyTicket := mustStringField(t, denyPreview, "consent_ticket")

	otherR := newAuthedOIDCRouter(h, uuid.NewString(), uuid.NewString())
	assert.Equal(t, http.StatusForbidden, doJSONRequest(otherR, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": denyTicket, "approved": true,
	}).Code)

	// Empty / invalid ticket.
	assert.Equal(t, http.StatusBadRequest, doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": "", "approved": true,
	}).Code)
	assert.Equal(t, http.StatusBadRequest, doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": "not-a-ticket", "approved": true,
	}).Code)

	// Owner can still deny the unconsumed ticket.
	w = doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": denyTicket, "approved": false,
	})
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "access_denied")

	// Replay of consumed ticket fails.
	assert.Equal(t, http.StatusBadRequest, doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": denyTicket, "approved": true,
	}).Code)

	// Full approve -> token exchange -> replay rejection.
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", validPreview)
	require.Equal(t, http.StatusOK, w.Code)
	var okPreview map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &okPreview))
	okTicket := mustStringField(t, okPreview, "consent_ticket")

	w = doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": okTicket, "approved": true,
	})
	require.Equal(t, http.StatusOK, w.Code)
	var authResp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &authResp))
	code := mustStringField(t, authResp, "code")
	require.NotEmpty(t, code)

	// Token negative controls.
	postToken := func(form url.Values, authHeader string) *httptest.ResponseRecorder {
		tw := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		r.ServeHTTP(tw, req)
		return tw
	}
	assert.Equal(t, http.StatusBadRequest, postToken(url.Values{}, "Basic abc").Code)
	assert.Equal(t, http.StatusBadRequest, postToken(url.Values{"client_secret": {"s"}}, "").Code)
	assert.Equal(t, http.StatusBadRequest, postToken(url.Values{"grant_type": {"refresh_token"}}, "").Code)
	assert.Equal(t, http.StatusBadRequest, postToken(url.Values{"grant_type": {"authorization_code"}}, "").Code)

	// Wrong verifier burns the code.
	assert.Equal(t, http.StatusBadRequest, postToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {client.ClientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {strings.Repeat("x", 43)},
	}, "").Code)
	assert.Equal(t, http.StatusBadRequest, postToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {client.ClientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}, "").Code)

	// Mint a fresh code and complete happy token exchange.
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", validPreview)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &okPreview))
	w = doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": mustStringField(t, okPreview, "consent_ticket"), "approved": true,
	})
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &authResp))
	code = mustStringField(t, authResp, "code")

	w = postToken(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {client.ClientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}, "")
	require.Equal(t, http.StatusOK, w.Code)
	var tokResp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tokResp))
	accessToken := mustStringField(t, tokResp, "access_token")
	idToken := mustStringField(t, tokResp, "id_token")
	assert.True(t, strings.HasPrefix(accessToken, "cvnet_inert_"))
	assert.NotEmpty(t, idToken)

	parsed, err := jose.ParseSignedCompact(idToken, []jose.SignatureAlgorithm{jose.ES384})
	require.NoError(t, err)
	payload, err := parsed.Verify(&jwks.Keys[0])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	assert.Equal(t, "bob@cvnet.example", claims["email"])
	assert.Equal(t, true, claims["email_verified"])
	assert.True(t, strings.HasPrefix(mustStringField(t, claims, "sub"), "cvp1_"))

	// Invalid JSON bodies rejected.
	badJSON := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/authorize/preview", strings.NewReader("{bad"))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(badJSON, req)
	assert.Equal(t, http.StatusBadRequest, badJSON.Code)

	badJSON = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader("{bad"))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(badJSON, req)
	assert.Equal(t, http.StatusBadRequest, badJSON.Code)

	// Unknown user on preview returns 401.
	ghostR := newAuthedOIDCRouter(h, uuid.NewString(), sessionID)
	assert.Equal(t, http.StatusUnauthorized, doJSONRequest(ghostR, http.MethodPost, "/authorize/preview", validPreview).Code)

	// Client suspended after preview fails authorize with 400 invalid_client.
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", validPreview)
	require.Equal(t, http.StatusOK, w.Code)
	var suspPreview map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &suspPreview))
	_, err = store.SetClientStatus(ctx, client.ClientID, ClientStatusSuspended, "maint")
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": mustStringField(t, suspPreview, "consent_ticket"), "approved": true,
	}).Code)
	_, err = store.SetClientStatus(ctx, client.ClientID, ClientStatusActive, "")
	require.NoError(t, err)

	// Redirect policy switched after preview fails authorize with 400 invalid_request.
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", validPreview)
	require.Equal(t, http.StatusOK, w.Code)
	var policyPreview map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &policyPreview))
	explicitPolicy := RedirectPolicyExplicit
	_, err = store.UpdateClient(ctx, UpdateClientInput{
		ClientID:            client.ClientID,
		RedirectPolicy:      &explicitPolicy,
		ReplaceRedirects:    true,
		AllowedRedirectURIs: []string{"https://rp.example/cb"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": mustStringField(t, policyPreview, "consent_ticket"), "approved": true,
	}).Code)
}

func TestHandlers_RedisUnavailablePaths(t *testing.T) {
	db, mr, _, store, h := newTestOIDCEnv(t)
	ctx := context.Background()
	client, err := store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "Redis RP",
		ServiceOrigin:   "https://rp-redis.example",
		RedirectPolicy:  RedirectPolicyLoopbackOnly,
		CreatedBy:       "test",
	})
	require.NoError(t, err)
	userID := seedTestUser(t, db, "redis@cvnet.example", "redis_cvnet", true, false)
	r := newAuthedOIDCRouter(h, userID, uuid.NewString())
	_, challenge := makeTestPKCEPair()
	mr.Close()

	assert.Equal(t, http.StatusServiceUnavailable, doJSONRequest(r, http.MethodPost, "/authorize/preview", map[string]any{
		"client_id":             client.ClientID,
		"redirect_uri":          "http://127.0.0.1:43210/oauth/callback",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "s1",
		"nonce":                 strings.Repeat("n", 43),
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}).Code)
	assert.Equal(t, http.StatusServiceUnavailable, doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": "any-ticket", "approved": true,
	}).Code)
}

func TestHandlers_AllowEmailClaimFalse_NarrowsScopeAndOmitsEmail(t *testing.T) {
	db, _, _, store, h := newTestOIDCEnv(t)
	ctx := context.Background()

	_, err := store.RotateKey(ctx)
	require.NoError(t, err)

	client, err := store.RegisterClient(ctx, RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "Default No-Email RP",
		ServiceOrigin:   "https://rp-noemail.example",
		RedirectPolicy:  RedirectPolicyLoopbackOnly,
		AllowEmailClaim: false,
		CreatedBy:       "test",
	})
	require.NoError(t, err)

	// Seed a user with a verified non-empty email to prove omission is driven by AllowEmailClaim=false.
	userID := seedTestUser(t, db, "alice-handler@cvnet.example", "alice_handler", true, false)
	sessionID := uuid.NewString()
	redirectURI := "http://127.0.0.1:43210/oauth/callback"
	r := newAuthedOIDCRouter(h, userID, sessionID)

	jwksW := httptest.NewRecorder()
	r.ServeHTTP(jwksW, httptest.NewRequest(http.MethodGet, "/jwks", nil))
	require.Equal(t, http.StatusOK, jwksW.Code)
	var jwks jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(jwksW.Body.Bytes(), &jwks))
	require.Len(t, jwks.Keys, 1)

	makePreviewReq := func(scope, challenge string) map[string]any {
		return map[string]any{
			"client_id":             client.ClientID,
			"redirect_uri":          redirectURI,
			"response_type":         "code",
			"scope":                 scope,
			"state":                 "state-1",
			"nonce":                 strings.Repeat("n", 43),
			"code_challenge":        challenge,
			"code_challenge_method": "S256",
		}
	}

	exchangeCodeForToken := func(code, verifier string) map[string]any {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"client_id":     {client.ClientID},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
		tw := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ServeHTTP(tw, req)
		require.Equal(t, http.StatusOK, tw.Code, "POST /token must succeed: %s", tw.Body.String())
		var tokResp map[string]any
		require.NoError(t, json.Unmarshal(tw.Body.Bytes(), &tokResp))
		return tokResp
	}

	verifyAndDecodeIDToken := func(idToken string) map[string]any {
		parsed, pErr := jose.ParseSignedCompact(idToken, []jose.SignatureAlgorithm{jose.ES384})
		require.NoError(t, pErr, "id_token must parse as ES384 compact JWS")
		payload, vErr := parsed.Verify(&jwks.Keys[0])
		require.NoError(t, vErr, "id_token ES384 signature must verify against OP JWKS")
		var claims map[string]any
		require.NoError(t, json.Unmarshal(payload, &claims))
		return claims
	}

	// 1. AllowEmailClaim=false with scope="openid email" narrows granted_scopes to ["openid"] and omits email.
	verifier1, challenge1 := makeTestPKCEPair()
	w := doJSONRequest(r, http.MethodPost, "/authorize/preview", makePreviewReq("openid email", challenge1))
	var prev1 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &prev1))
	require.Equal(t, http.StatusOK, w.Code,
		"AuthorizePreview must accept scope=\"openid email\" and narrow granted_scopes when AllowEmailClaim=false; got %d (%v)", w.Code, prev1)
	assert.Equal(t, []any{"openid"}, prev1["granted_scopes"],
		"AuthorizePreview granted_scopes must be narrowed to [\"openid\"] when AllowEmailClaim=false")
	sharedClaims1, ok := prev1["shared_claims"].(map[string]any)
	require.True(t, ok, "AuthorizePreview response must contain shared_claims object")
	emailVal1, hasEmailKey1 := sharedClaims1["email"]
	assert.True(t, hasEmailKey1, "AuthorizePreview shared_claims must contain key \"email\" when AllowEmailClaim=false")
	assert.Nil(t, emailVal1, "AuthorizePreview shared_claims.email must be JSON null when AllowEmailClaim=false")

	w = doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": mustStringField(t, prev1, "consent_ticket"), "approved": true,
	})
	require.Equal(t, http.StatusOK, w.Code, "Authorize must approve narrowed consent_ticket: %s", w.Body.String())
	var auth1 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &auth1))

	tok1 := exchangeCodeForToken(mustStringField(t, auth1, "code"), verifier1)
	assert.Equal(t, "openid", mustStringField(t, tok1, "scope"),
		"Token response scope must be \"openid\" when AllowEmailClaim=false")
	claims1 := verifyAndDecodeIDToken(mustStringField(t, tok1, "id_token"))
	_, hasEmail1 := claims1["email"]
	_, hasVerified1 := claims1["email_verified"]
	assert.False(t, hasEmail1, "ID token must omit \"email\" claim when AllowEmailClaim=false")
	assert.False(t, hasVerified1, "ID token must omit \"email_verified\" claim when AllowEmailClaim=false")

	// 2. Unknown/invalid scopes still return 400 {"error":"invalid_scope"} when AllowEmailClaim=false.
	for _, badScope := range []string{"openid email profile", "openid profile", "email"} {
		t.Run("invalid_scope_"+strings.ReplaceAll(badScope, " ", "_"), func(t *testing.T) {
			_, ch := makeTestPKCEPair()
			bw := doJSONRequest(r, http.MethodPost, "/authorize/preview", makePreviewReq(badScope, ch))
			assert.Equal(t, http.StatusBadRequest, bw.Code,
				"unknown or invalid scope %q must return 400 when AllowEmailClaim=false", badScope)
			var errResp map[string]any
			require.NoError(t, json.Unmarshal(bw.Body.Bytes(), &errResp))
			assert.Equal(t, "invalid_scope", errResp["error"],
				"unknown or invalid scope %q must return error=invalid_scope when AllowEmailClaim=false", badScope)
		})
	}

	// 3. Mid-flight TOCTOU false -> true between AuthorizePreview and Token:
	// email scope was not granted at preview, so ID token must still omit email/email_verified.
	verifier2, challenge2 := makeTestPKCEPair()
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", makePreviewReq("openid email", challenge2))
	require.Equal(t, http.StatusOK, w.Code,
		"TOCTOU false->true: AuthorizePreview must narrow scope=\"openid email\" when AllowEmailClaim=false: %s", w.Body.String())
	var prev2 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &prev2))
	assert.Equal(t, []any{"openid"}, prev2["granted_scopes"],
		"TOCTOU false->true: AuthorizePreview must grant only [\"openid\"]")

	allowTrue := true
	_, err = store.UpdateClient(ctx, UpdateClientInput{
		ClientID:        client.ClientID,
		AllowEmailClaim: &allowTrue,
	})
	require.NoError(t, err)

	w = doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": mustStringField(t, prev2, "consent_ticket"), "approved": true,
	})
	require.Equal(t, http.StatusOK, w.Code)
	var auth2 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &auth2))

	tok2 := exchangeCodeForToken(mustStringField(t, auth2, "code"), verifier2)
	assert.Equal(t, "openid", mustStringField(t, tok2, "scope"),
		"TOCTOU false->true: Token scope must remain \"openid\" as granted at AuthorizePreview")
	claims2 := verifyAndDecodeIDToken(mustStringField(t, tok2, "id_token"))
	_, hasEmail2 := claims2["email"]
	_, hasVerified2 := claims2["email_verified"]
	assert.False(t, hasEmail2,
		"TOCTOU false->true: ID token must omit \"email\" when email scope was not granted at AuthorizePreview")
	assert.False(t, hasVerified2,
		"TOCTOU false->true: ID token must omit \"email_verified\" when email scope was not granted at AuthorizePreview")

	// 4. Mid-flight TOCTOU true -> false between AuthorizePreview and Token:
	// mintTokenResponseIDToken re-checks client.AllowEmailClaim, so ID token omits email/email_verified.
	verifier3, challenge3 := makeTestPKCEPair()
	w = doJSONRequest(r, http.MethodPost, "/authorize/preview", makePreviewReq("openid email", challenge3))
	require.Equal(t, http.StatusOK, w.Code,
		"TOCTOU true->false: AuthorizePreview with AllowEmailClaim=true must succeed: %s", w.Body.String())
	var prev3 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &prev3))
	assert.Equal(t, []any{"openid", "email"}, prev3["granted_scopes"],
		"TOCTOU true->false: AuthorizePreview with AllowEmailClaim=true must grant [\"openid\", \"email\"]")

	w = doJSONRequest(r, http.MethodPost, "/authorize", map[string]any{
		"consent_ticket": mustStringField(t, prev3, "consent_ticket"), "approved": true,
	})
	require.Equal(t, http.StatusOK, w.Code)
	var auth3 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &auth3))

	allowFalse := false
	_, err = store.UpdateClient(ctx, UpdateClientInput{
		ClientID:        client.ClientID,
		AllowEmailClaim: &allowFalse,
	})
	require.NoError(t, err)

	tok3 := exchangeCodeForToken(mustStringField(t, auth3, "code"), verifier3)
	claims3 := verifyAndDecodeIDToken(mustStringField(t, tok3, "id_token"))
	_, hasEmail3 := claims3["email"]
	_, hasVerified3 := claims3["email_verified"]
	assert.False(t, hasEmail3,
		"TOCTOU true->false: ID token must omit \"email\" because mintTokenResponseIDToken re-checks client.AllowEmailClaim")
	assert.False(t, hasVerified3,
		"TOCTOU true->false: ID token must omit \"email_verified\" because mintTokenResponseIDToken re-checks client.AllowEmailClaim")
}
