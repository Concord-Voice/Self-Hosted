package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cvnetoidc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/oauth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

type fakeE2EAuthAdapter struct {
	db               *sql.DB
	mu               sync.Mutex
	lastIssuedUserID string
}

func (f *fakeE2EAuthAdapter) recordIssuedUser(userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastIssuedUserID = userID
}

func (f *fakeE2EAuthAdapter) LastIssuedUserID() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastIssuedUserID
}

func (f *fakeE2EAuthAdapter) ResetLastIssuedUserID() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastIssuedUserID = ""
}

func (f *fakeE2EAuthAdapter) IssueAccessAndRefresh(_ context.Context, userID string) (string, string, string, error) {
	f.recordIssuedUser(userID)
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshWithoutMFA(_ context.Context, userID string, _ sql.NullTime) (string, string, string, error) {
	f.recordIssuedUser(userID)
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshBound(_ context.Context, userID, _ string, _ auth.SSOIdentityLink) (string, string, string, error) {
	f.recordIssuedUser(userID)
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) PrepareSSOLink(_ context.Context, _, _ string, _ auth.SSOIdentityLink) (*auth.SSOLinkChallenge, error) {
	return nil, nil
}
func (f *fakeE2EAuthAdapter) IssueMFAChallenge(_ context.Context, _ string) (string, []string, []string, interface{}, *auth.PhoneMFAOffer, bool, error) {
	return "", nil, nil, nil, nil, false, nil
}
func (f *fakeE2EAuthAdapter) ChallengeDefaultMethod(_ context.Context, _ string, _ []string) string {
	return ""
}
func (f *fakeE2EAuthAdapter) VerifyPassword(_ context.Context, _, _ string) (string, error) {
	return "", nil
}
func (f *fakeE2EAuthAdapter) HashPassword(_ context.Context, _ string) (string, error) {
	return "argon2id-hash", nil
}
func (f *fakeE2EAuthAdapter) ValidateUsername(_ string) error         { return nil }
func (f *fakeE2EAuthAdapter) NormalizeUsername(u string) string       { return strings.ToLower(u) }
func (f *fakeE2EAuthAdapter) ValidatePasswordStrength(_ string) error { return nil }
func (f *fakeE2EAuthAdapter) ResolveTier(_ context.Context, _ string) string {
	return "self-hosted-unlocked"
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshTx(_ context.Context, _ *sql.Tx, userID, _ string) (string, string, string, error) {
	f.recordIssuedUser(userID)
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshWithHook(ctx context.Context, userID string, hook func(context.Context, *sql.Tx) error) (string, string, string, error) {
	f.recordIssuedUser(userID)
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", "", err
	}
	defer func() { _ = tx.Rollback() }()
	if hook != nil {
		if err := hook(ctx, tx); err != nil {
			return "", "", "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", "", "", err
	}
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshWithoutMFAWithHook(ctx context.Context, userID string, _ sql.NullTime, hook func(context.Context, *sql.Tx) error) (string, string, string, error) {
	return f.IssueAccessAndRefreshWithHook(ctx, userID, hook)
}

func makePKCEPair() (verifier, challenge string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func makeBindingHeader() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateTestRSAPubKeyB64(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(der)
}

func TestCVNetSSO_EndToEndTwoServicesRotationReplayAndPolicies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	ctx := context.Background()
	const kekHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	masterSecret, err := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	require.NoError(t, err)
	ring, err := cvnetoidc.ParseKeyring(kekHex, 1, "")
	require.NoError(t, err)
	store := cvnetoidc.NewStore(db, ring)
	_, err = store.RotateKey(ctx)
	require.NoError(t, err)

	// Seed one CVNet user.
	var cvnetUserID string
	err = db.QueryRowContext(ctx, `
		INSERT INTO users (email, username, password_hash, email_verified, setup_completed_at)
		VALUES ('alice@cvnet.example', 'alice_cvnet', 'hash', TRUE, NOW())
		RETURNING id::text`,
	).Scan(&cvnetUserID)
	require.NoError(t, err)

	// Register two distinct relying services (B uses LAN metadata origin and email disabled).
	clientA, err := store.RegisterClient(ctx, cvnetoidc.RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "Service A",
		ServiceOrigin:   "https://service-a.example",
		RedirectPolicy:  cvnetoidc.RedirectPolicyLoopbackOnly,
		AllowEmailClaim: true,
		CreatedBy:       "test",
	})
	require.NoError(t, err)

	clientB, err := store.RegisterClient(ctx, cvnetoidc.RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "LAN Service B",
		ServiceOrigin:   "https://192.168.10.20:8443",
		RedirectPolicy:  cvnetoidc.RedirectPolicyLoopbackOnly,
		AllowEmailClaim: false,
		CreatedBy:       "test",
	})
	require.NoError(t, err)

	// Spin up OP HTTP server with authenticated middleware injecting CVNet user.
	var opSrv *httptest.Server
	opRouter := gin.New()
	opHandler := cvnetoidc.NewHandler(cvnetoidc.HandlerDeps{
		Enabled:               true,
		Issuer:                "http://placeholder/api/v1/oidc",
		AuthorizationEndpoint: "http://placeholder/oidc/authorize",
		PairwiseSecret:        masterSecret,
		Store:                 store,
		DB:                    db,
		Redis:                 rdb,
	})
	opRouter.GET("/api/v1/oidc/.well-known/openid-configuration", opHandler.Discovery)
	opRouter.GET("/api/v1/oidc/jwks", opHandler.JWKS)
	opRouter.POST("/api/v1/oidc/token", opHandler.Token)
	cvnetSessionID := uuid.NewString()
	authInject := func(c *gin.Context) {
		c.Set("user_id", cvnetUserID)
		c.Set("session_id", cvnetSessionID)
		c.Next()
	}
	opRouter.POST("/api/v1/oidc/authorize/preview", authInject, opHandler.AuthorizePreview)
	opRouter.POST("/api/v1/oidc/authorize", authInject, opHandler.Authorize)
	opSrv = httptest.NewServer(opRouter)
	defer opSrv.Close()

	issuer := opSrv.URL + "/api/v1/oidc"
	opHandler = cvnetoidc.NewHandler(cvnetoidc.HandlerDeps{
		Enabled:               true,
		Issuer:                issuer,
		AuthorizationEndpoint: opSrv.URL + "/oidc/authorize",
		PairwiseSecret:        masterSecret,
		Store:                 store,
		DB:                    db,
		Redis:                 rdb,
	})
	opRouter = gin.New()
	opRouter.GET("/api/v1/oidc/.well-known/openid-configuration", opHandler.Discovery)
	opRouter.GET("/api/v1/oidc/jwks", opHandler.JWKS)
	opRouter.POST("/api/v1/oidc/token", opHandler.Token)
	opRouter.POST("/api/v1/oidc/authorize/preview", authInject, opHandler.AuthorizePreview)
	opRouter.POST("/api/v1/oidc/authorize", authInject, opHandler.Authorize)
	opSrv.Config.Handler = opRouter

	// Wire RP helper.
	srvID, err := database.EnsureServerIdentity(ctx, db, "")
	require.NoError(t, err)
	inviteSvc := serviceinvites.NewService(db, srvID.PublicServiceID)
	pubKeyB64 := generateTestRSAPubKeyB64(t)
	wrappedB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	saltB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))

	newRPRouter := func(clientID, emailPolicy, agePolicy string) *gin.Engine {
		prov, pErr := oauth.NewCVNetProvider(oauth.CVNetConfig{
			Issuer:                 issuer,
			ClientID:               clientID,
			AllowInsecureHTTPInDev: true,
			AllowLoopbackInTest:    true,
			HTTPClient:             opSrv.Client(),
		})
		require.NoError(t, pErr)
		reg := oauth.NewRegistry()
		reg.Register(prov)
		h := oauth.NewHandler(oauth.HandlerDeps{
			Registry:       reg,
			Redis:          rdb,
			DB:             db,
			AuthHandler:    &fakeE2EAuthAdapter{db: db},
			ServiceInvites: inviteSvc,
			SelfHosted:     true,
			EmailPolicy:    emailPolicy,
			AgePolicy:      agePolicy,
		})
		r := gin.New()
		r.POST("/sso/:provider/initiate", h.InitiateWithBody)
		r.POST("/sso/:provider/session", h.ProviderSession)
		r.POST("/sso/:provider/complete-registration", h.CompleteRegistration)
		return r
	}

	rpA := newRPRouter(clientA.ClientID, config.EmailPolicyOptional, config.AgePolicyEnabled)
	rpB := newRPRouter(clientB.ClientID, config.EmailPolicyDisabled, config.AgePolicyDisabled)

	runAuthorizeAndToken := func(clientID, redirectURI, scope, state, nonce, challenge, verifier string) (idToken, accessToken string) {
		prevBody, err := json.Marshal(map[string]any{
			"client_id":             clientID,
			"redirect_uri":          redirectURI,
			"response_type":         "code",
			"scope":                 scope,
			"state":                 state,
			"nonce":                 nonce,
			"code_challenge":        challenge,
			"code_challenge_method": "S256",
		})
		require.NoError(t, err)
		resp, err := opSrv.Client().Post(opSrv.URL+"/api/v1/oidc/authorize/preview", "application/json", bytes.NewReader(prevBody))
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var prev struct {
			Ticket     string         `json:"consent_ticket"`
			Disclosure map[string]any `json:"disclosure"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&prev))
		assert.Equal(t, true, prev.Disclosure["unlinkability_not_guaranteed"])

		authBody, err := json.Marshal(map[string]any{"consent_ticket": prev.Ticket, "approved": true})
		require.NoError(t, err)
		resp2, err := opSrv.Client().Post(opSrv.URL+"/api/v1/oidc/authorize", "application/json", bytes.NewReader(authBody))
		require.NoError(t, err)
		defer func() { _ = resp2.Body.Close() }()
		require.Equal(t, http.StatusOK, resp2.StatusCode)
		var authResp struct {
			Code string `json:"code"`
			Iss  string `json:"iss"`
		}
		require.NoError(t, json.NewDecoder(resp2.Body).Decode(&authResp))
		assert.Equal(t, issuer, authResp.Iss)

		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", authResp.Code)
		form.Set("client_id", clientID)
		form.Set("redirect_uri", redirectURI)
		form.Set("code_verifier", verifier)
		tokResp, err := opSrv.Client().PostForm(opSrv.URL+"/api/v1/oidc/token", form)
		require.NoError(t, err)
		defer func() { _ = tokResp.Body.Close() }()
		require.Equal(t, http.StatusOK, tokResp.StatusCode)
		assert.Equal(t, "no-store", tokResp.Header.Get("Cache-Control"))
		var tok struct {
			IDToken     string `json:"id_token"`
			AccessToken string `json:"access_token"`
		}
		require.NoError(t, json.NewDecoder(tokResp.Body).Decode(&tok))
		assert.True(t, strings.HasPrefix(tok.AccessToken, "cvnet_inert_"))

		// Code replay must fail with invalid_grant.
		replayResp, err := opSrv.Client().PostForm(opSrv.URL+"/api/v1/oidc/token", form)
		require.NoError(t, err)
		defer func() { _ = replayResp.Body.Close() }()
		assert.Equal(t, http.StatusBadRequest, replayResp.StatusCode)
		return tok.IDToken, tok.AccessToken
	}

	// 1. Service A create flow (email optional + age enabled).
	invA, err := inviteSvc.Issue(ctx, serviceinvites.IssueRequest{
		Kind: serviceinvites.KindMember, TTL: time.Hour, Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)
	verA, chalA := makePKCEPair()
	bindA := makeBindingHeader()
	initBodyA, err := json.Marshal(map[string]any{
		"intent": "create", "redirect_uri": "http://127.0.0.1:43210/oauth/callback",
		"code_challenge": chalA, "service_invite_code": invA.Code,
	})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/cvnet/initiate", bytes.NewReader(initBodyA))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindA)
	rpA.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var initA struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
		Scope string `json:"scope"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initA))
	assert.Equal(t, "openid email", initA.Scope)

	idTokA, _ := runAuthorizeAndToken(clientA.ClientID, "http://127.0.0.1:43210/oauth/callback", initA.Scope, initA.State, initA.Nonce, chalA, verA)

	// OP and RP run on the same shared test DB in-process; move the OP user's email
	// aside after minting the id_token (which still carries alice@cvnet.example) so
	// Service A's CheckAddressAvailableTx models an independent RP database.
	_, err = db.ExecContext(ctx, `UPDATE users SET email = 'alice+op@cvnet.example' WHERE id = $1`, cvnetUserID)
	require.NoError(t, err)

	sessBodyA, err := json.Marshal(map[string]any{"id_token": idTokA, "state": initA.State})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", bytes.NewReader(sessBodyA))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindA)
	rpA.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var sessA struct {
		SSOToken string `json:"sso_token"`
		Email    string `json:"email"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sessA))
	assert.Equal(t, "alice@cvnet.example", sessA.Email)

	// Missing age_acknowledged rejected under AGE_POLICY=enabled.
	regBodyA, err := json.Marshal(map[string]any{
		"sso_token": sessA.SSOToken, "username": "alice_svc_a",
		"password":            "ValidP@ssw0rd123!",
		"wrapped_private_key": wrappedB64, "key_derivation_salt": saltB64, "public_key": pubKeyB64,
		"terms_accepted": true, "privacy_accepted": true, "age_acknowledged": false,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/complete-registration", bytes.NewReader(regBodyA))
	req.Header.Set("Content-Type", "application/json")
	rpA.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "age_acknowledgement_required")

	// With age_acknowledged=true succeeds.
	regBodyAOK, err := json.Marshal(map[string]any{
		"sso_token": sessA.SSOToken, "username": "alice_svc_a",
		"password":            "ValidP@ssw0rd123!",
		"wrapped_private_key": wrappedB64, "key_derivation_salt": saltB64, "public_key": pubKeyB64,
		"terms_accepted": true, "privacy_accepted": true, "age_acknowledged": true,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/complete-registration", bytes.NewReader(regBodyAOK))
	req.Header.Set("Content-Type", "application/json")
	rpA.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	// 2. Service B (EMAIL_POLICY=disabled) gets distinct pairwise sub and zero email.
	invB, err := inviteSvc.Issue(ctx, serviceinvites.IssueRequest{
		Kind: serviceinvites.KindMember, TTL: time.Hour, Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)
	verB, chalB := makePKCEPair()
	bindB := makeBindingHeader()
	initBodyB, err := json.Marshal(map[string]any{
		"intent": "create", "redirect_uri": "http://127.0.0.1:43211/oauth/callback",
		"code_challenge": chalB, "service_invite_code": invB.Code,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/initiate", bytes.NewReader(initBodyB))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindB)
	rpB.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var initB struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
		Scope string `json:"scope"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initB))
	assert.Equal(t, "openid", initB.Scope)

	idTokB, _ := runAuthorizeAndToken(clientB.ClientID, "http://127.0.0.1:43211/oauth/callback", initB.Scope, initB.State, initB.Nonce, chalB, verB)
	sessBodyB, err := json.Marshal(map[string]any{"id_token": idTokB, "state": initB.State})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", bytes.NewReader(sessBodyB))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindB)
	rpB.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var sessB struct {
		SSOToken string `json:"sso_token"`
		Email    string `json:"email"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sessB))
	assert.Empty(t, sessB.Email)

	regBodyB, err := json.Marshal(map[string]any{
		"sso_token": sessB.SSOToken, "username": "alice_svc_b",
		"password":            "ValidP@ssw0rd123!",
		"wrapped_private_key": wrappedB64, "key_derivation_salt": saltB64, "public_key": pubKeyB64,
		"terms_accepted": true, "privacy_accepted": true,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/complete-registration", bytes.NewReader(regBodyB))
	req.Header.Set("Content-Type", "application/json")
	rpB.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	// Confirm Service B user has NULL email and distinct pairwise subject from Service A.
	var emailB sql.NullString
	var subB string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT u.email, s.provider_user_id
		  FROM users u JOIN user_sso_identities s ON s.user_id = u.id
		 WHERE u.username = 'alice_svc_b'`,
	).Scan(&emailB, &subB))
	assert.False(t, emailB.Valid)

	var subA string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT s.provider_user_id
		  FROM users u JOIN user_sso_identities s ON s.user_id = u.id
		 WHERE u.username = 'alice_svc_a'`,
	).Scan(&subA))
	assert.NotEqual(t, subA, subB)

	// 3. Cross-device sign-in on Service A resolves the exact same local account with identical pairwise sub.
	verA2, chalA2 := makePKCEPair()
	bindA2 := makeBindingHeader()
	initSignIn, err := json.Marshal(map[string]any{
		"intent": "sign_in", "redirect_uri": "http://127.0.0.1:43212/oauth/callback",
		"code_challenge": chalA2,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/initiate", bytes.NewReader(initSignIn))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindA2)
	rpA.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var initA2 struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
		Scope string `json:"scope"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initA2))
	idTokA2, _ := runAuthorizeAndToken(clientA.ClientID, "http://127.0.0.1:43212/oauth/callback", initA2.Scope, initA2.State, initA2.Nonce, chalA2, verA2)

	sessBodyA2, err := json.Marshal(map[string]any{"id_token": idTokA2, "state": initA2.State})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", bytes.NewReader(sessBodyA2))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindA2)
	rpA.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"access_token"`)
}

func TestCVNetSSO_DefaultClientAllowEmailFalse_OptionalAndRequiredPolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	ctx := context.Background()
	const kekHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" // pragma: allowlist secret
	masterSecret, err := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	require.NoError(t, err)
	ring, err := cvnetoidc.ParseKeyring(kekHex, 1, "")
	require.NoError(t, err)
	store := cvnetoidc.NewStore(db, ring)
	_, err = store.RotateKey(ctx)
	require.NoError(t, err)

	// Seed an OP user with a verified, non-empty email so email omission is proven
	// to come from client policy rather than missing user email.
	var cvnetUserID string
	err = db.QueryRowContext(ctx, `
		INSERT INTO users (email, username, password_hash, email_verified, setup_completed_at)
		VALUES ('alice-default@cvnet.example', 'alice_default_op', 'hash', TRUE, NOW())
		RETURNING id::text`,
	).Scan(&cvnetUserID)
	require.NoError(t, err)

	// Default client registration leaves AllowEmailClaim=false.
	client, err := store.RegisterClient(ctx, cvnetoidc.RegisterClientInput{
		PublicServiceID: uuid.New(),
		DisplayName:     "Default RP Service",
		ServiceOrigin:   "https://default-rp.example",
		RedirectPolicy:  cvnetoidc.RedirectPolicyLoopbackOnly,
		AllowEmailClaim: false,
		CreatedBy:       "test",
	})
	require.NoError(t, err)
	require.False(t, client.AllowEmailClaim, "default registered client must have AllowEmailClaim=false")

	opRouter := gin.New()
	opSrv := httptest.NewServer(opRouter)
	defer opSrv.Close()

	issuer := opSrv.URL + "/api/v1/oidc"
	opHandler := cvnetoidc.NewHandler(cvnetoidc.HandlerDeps{
		Enabled:               true,
		Issuer:                issuer,
		AuthorizationEndpoint: opSrv.URL + "/oidc/authorize",
		PairwiseSecret:        masterSecret,
		Store:                 store,
		DB:                    db,
		Redis:                 rdb,
	})
	cvnetSessionID := uuid.NewString()
	authInject := func(c *gin.Context) {
		c.Set("user_id", cvnetUserID)
		c.Set("session_id", cvnetSessionID)
		c.Next()
	}
	opRouter.GET("/api/v1/oidc/.well-known/openid-configuration", opHandler.Discovery)
	opRouter.GET("/api/v1/oidc/jwks", opHandler.JWKS)
	opRouter.POST("/api/v1/oidc/token", opHandler.Token)
	opRouter.POST("/api/v1/oidc/authorize/preview", authInject, opHandler.AuthorizePreview)
	opRouter.POST("/api/v1/oidc/authorize", authInject, opHandler.Authorize)

	srvID, err := database.EnsureServerIdentity(ctx, db, "")
	require.NoError(t, err)
	inviteSvc := serviceinvites.NewService(db, srvID.PublicServiceID)
	pubKeyB64 := generateTestRSAPubKeyB64(t)
	wrappedB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))
	saltB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))

	newRPRouter := func(emailPolicy string) (*gin.Engine, *fakeE2EAuthAdapter) {
		prov, pErr := oauth.NewCVNetProvider(oauth.CVNetConfig{
			Issuer:                 issuer,
			ClientID:               client.ClientID,
			AllowInsecureHTTPInDev: true,
			AllowLoopbackInTest:    true,
			HTTPClient:             opSrv.Client(),
		})
		require.NoError(t, pErr)
		reg := oauth.NewRegistry()
		reg.Register(prov)
		adapter := &fakeE2EAuthAdapter{db: db}
		h := oauth.NewHandler(oauth.HandlerDeps{
			Registry:       reg,
			Redis:          rdb,
			DB:             db,
			AuthHandler:    adapter,
			ServiceInvites: inviteSvc,
			SelfHosted:     true,
			EmailPolicy:    emailPolicy,
			AgePolicy:      config.AgePolicyDisabled,
		})
		r := gin.New()
		r.POST("/sso/:provider/initiate", h.InitiateWithBody)
		r.POST("/sso/:provider/session", h.ProviderSession)
		r.POST("/sso/:provider/complete-registration", h.CompleteRegistration)
		return r, adapter
	}

	jwksResp, err := opSrv.Client().Get(opSrv.URL + "/api/v1/oidc/jwks")
	require.NoError(t, err)
	defer func() { _ = jwksResp.Body.Close() }()
	require.Equal(t, http.StatusOK, jwksResp.StatusCode)
	var jwks jose.JSONWebKeySet
	require.NoError(t, json.NewDecoder(jwksResp.Body).Decode(&jwks))
	require.Len(t, jwks.Keys, 1)

	runNarrowedOPFlow := func(redirectURI, requestedScope, state, nonce, challenge, verifier string) string {
		prevBody, mErr := json.Marshal(map[string]any{
			"client_id":             client.ClientID,
			"redirect_uri":          redirectURI,
			"response_type":         "code",
			"scope":                 requestedScope,
			"state":                 state,
			"nonce":                 nonce,
			"code_challenge":        challenge,
			"code_challenge_method": "S256",
		})
		require.NoError(t, mErr)
		prevResp, pErr := opSrv.Client().Post(opSrv.URL+"/api/v1/oidc/authorize/preview", "application/json", bytes.NewReader(prevBody))
		require.NoError(t, pErr)
		defer func() { _ = prevResp.Body.Close() }()
		var prevRaw map[string]any
		require.NoError(t, json.NewDecoder(prevResp.Body).Decode(&prevRaw))
		require.Equal(t, http.StatusOK, prevResp.StatusCode,
			"OP AuthorizePreview must narrow scope=%q when client AllowEmailClaim=false instead of rejecting with %v", requestedScope, prevRaw)
		assert.Equal(t, []any{"openid"}, prevRaw["granted_scopes"],
			"OP AuthorizePreview granted_scopes must be narrowed to [\"openid\"] when client AllowEmailClaim=false")
		sharedClaims, ok := prevRaw["shared_claims"].(map[string]any)
		require.True(t, ok, "OP AuthorizePreview response must include shared_claims object")
		emailVal, hasEmailKey := sharedClaims["email"]
		assert.True(t, hasEmailKey, "OP AuthorizePreview shared_claims must contain key \"email\" when client AllowEmailClaim=false")
		assert.Nil(t, emailVal, "OP AuthorizePreview shared_claims.email must be JSON null when client AllowEmailClaim=false")

		ticket, ok := prevRaw["consent_ticket"].(string)
		require.True(t, ok, "OP AuthorizePreview must return consent_ticket")

		authBody, mErr := json.Marshal(map[string]any{"consent_ticket": ticket, "approved": true})
		require.NoError(t, mErr)
		authResp, aErr := opSrv.Client().Post(opSrv.URL+"/api/v1/oidc/authorize", "application/json", bytes.NewReader(authBody))
		require.NoError(t, aErr)
		defer func() { _ = authResp.Body.Close() }()
		require.Equal(t, http.StatusOK, authResp.StatusCode, "OP Authorize must approve narrowed consent_ticket")
		var authOut struct {
			Code string `json:"code"`
		}
		require.NoError(t, json.NewDecoder(authResp.Body).Decode(&authOut))
		require.NotEmpty(t, authOut.Code, "OP Authorize must return authorization code")

		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", authOut.Code)
		form.Set("client_id", client.ClientID)
		form.Set("redirect_uri", redirectURI)
		form.Set("code_verifier", verifier)
		tokResp, tErr := opSrv.Client().PostForm(opSrv.URL+"/api/v1/oidc/token", form)
		require.NoError(t, tErr)
		defer func() { _ = tokResp.Body.Close() }()
		require.Equal(t, http.StatusOK, tokResp.StatusCode, "OP Token must succeed with narrowed scope")
		var tokOut struct {
			Scope   string `json:"scope"`
			IDToken string `json:"id_token"`
		}
		require.NoError(t, json.NewDecoder(tokResp.Body).Decode(&tokOut))
		assert.Equal(t, "openid", tokOut.Scope, "OP Token response scope must be \"openid\" when client AllowEmailClaim=false")
		require.NotEmpty(t, tokOut.IDToken, "OP Token must return id_token")

		parsed, jErr := jose.ParseSignedCompact(tokOut.IDToken, []jose.SignatureAlgorithm{jose.ES384})
		require.NoError(t, jErr, "id_token must parse as ES384 compact JWS")
		payload, vErr := parsed.Verify(&jwks.Keys[0])
		require.NoError(t, vErr, "id_token ES384 signature must verify against OP JWKS")
		var claims map[string]any
		require.NoError(t, json.Unmarshal(payload, &claims))
		_, hasEmailClaim := claims["email"]
		_, hasVerifiedClaim := claims["email_verified"]
		assert.False(t, hasEmailClaim, "ES384 id_token payload must omit \"email\" claim when client AllowEmailClaim=false")
		assert.False(t, hasVerifiedClaim, "ES384 id_token payload must omit \"email_verified\" claim when client AllowEmailClaim=false")

		return tokOut.IDToken
	}

	// Flow 1: EMAIL_POLICY=optional (self-hosted default).
	rpOptional, optionalAdapter := newRPRouter(config.EmailPolicyOptional)
	inv, err := inviteSvc.Issue(ctx, serviceinvites.IssueRequest{
		Kind: serviceinvites.KindMember, TTL: time.Hour, Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)
	ver1, chal1 := makePKCEPair()
	bind1 := makeBindingHeader()
	redirectURI1 := "http://127.0.0.1:43210/oauth/callback"
	initBody1, err := json.Marshal(map[string]any{
		"intent": "create", "redirect_uri": redirectURI1,
		"code_challenge": chal1, "service_invite_code": inv.Code,
	})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/cvnet/initiate", bytes.NewReader(initBody1))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bind1)
	rpOptional.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "RP initiate under EMAIL_POLICY=optional must succeed: %s", w.Body.String())
	var init1 struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
		Scope string `json:"scope"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &init1))
	assert.Equal(t, "openid email", init1.Scope, "RP initiate under EMAIL_POLICY=optional must request \"openid email\"")

	idTok1 := runNarrowedOPFlow(redirectURI1, init1.Scope, init1.State, init1.Nonce, chal1, ver1)

	sessBody1, err := json.Marshal(map[string]any{"id_token": idTok1, "state": init1.State})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", bytes.NewReader(sessBody1))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bind1)
	rpOptional.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "RP session under EMAIL_POLICY=optional must succeed without email claim: %s", w.Body.String())
	var sess1 struct {
		SSOToken string `json:"sso_token"`
		Email    string `json:"email"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sess1))
	assert.Empty(t, sess1.Email, "RP session email must be empty when client AllowEmailClaim=false")
	require.NotEmpty(t, sess1.SSOToken, "RP session must return sso_token for new user registration")

	regBody, err := json.Marshal(map[string]any{
		"sso_token":           sess1.SSOToken,
		"username":            "alice_default_client",
		"password":            "ValidP@ssw0rd123!",
		"wrapped_private_key": wrappedB64,
		"key_derivation_salt": saltB64,
		"public_key":          pubKeyB64,
		"terms_accepted":      true,
		"privacy_accepted":    true,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/complete-registration", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	rpOptional.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, "RP complete-registration under EMAIL_POLICY=optional must succeed without email: %s", w.Body.String())

	var registeredUserID string
	var storedEmail sql.NullString
	var providerEmail string
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT u.id::text, u.email, s.provider_email
		  FROM users u
		  JOIN user_sso_identities s ON s.user_id = u.id
		 WHERE u.username = 'alice_default_client'`,
	).Scan(&registeredUserID, &storedEmail, &providerEmail))
	require.NotEmpty(t, registeredUserID, "registered user ID must be non-empty")
	assert.False(t, storedEmail.Valid, "users.email must be NULL when AllowEmailClaim=false and EMAIL_POLICY=optional")
	assert.Equal(t, "", providerEmail, "user_sso_identities.provider_email must be empty string when AllowEmailClaim=false")

	// Follow-on sign_in flow on the same RP resolves the existing user.
	optionalAdapter.ResetLastIssuedUserID()
	verSignIn, chalSignIn := makePKCEPair()
	bindSignIn := makeBindingHeader()
	redirectSignIn := "http://127.0.0.1:43211/oauth/callback"
	initSignInBody, err := json.Marshal(map[string]any{
		"intent": "sign_in", "redirect_uri": redirectSignIn, "code_challenge": chalSignIn,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/initiate", bytes.NewReader(initSignInBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindSignIn)
	rpOptional.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "RP sign_in initiate under EMAIL_POLICY=optional must succeed: %s", w.Body.String())
	var initSignIn struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
		Scope string `json:"scope"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initSignIn))
	assert.Equal(t, "openid email", initSignIn.Scope, "RP sign_in initiate under EMAIL_POLICY=optional must request \"openid email\"")

	idTokSignIn := runNarrowedOPFlow(redirectSignIn, initSignIn.Scope, initSignIn.State, initSignIn.Nonce, chalSignIn, verSignIn)

	sessSignInBody, err := json.Marshal(map[string]any{"id_token": idTokSignIn, "state": initSignIn.State})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", bytes.NewReader(sessSignInBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bindSignIn)
	rpOptional.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "RP sign_in session under EMAIL_POLICY=optional must resolve existing user: %s", w.Body.String())
	var signInResp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &signInResp))
	accTok, hasAccTok := signInResp["access_token"].(string)
	assert.True(t, hasAccTok && accTok != "", "RP sign_in session must return non-empty access_token for existing user")
	assert.Equal(t, registeredUserID, optionalAdapter.LastIssuedUserID(), "sign-in must issue tokens for the newly registered alice_default_client user")

	// Flow 2: EMAIL_POLICY=required with the same AllowEmailClaim=false client fails closed at RP session.
	rpRequired, _ := newRPRouter(config.EmailPolicyRequired)
	invReq, err := inviteSvc.Issue(ctx, serviceinvites.IssueRequest{
		Kind: serviceinvites.KindMember, TTL: time.Hour, Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)
	ver2, chal2 := makePKCEPair()
	bind2 := makeBindingHeader()
	redirectURI2 := "http://127.0.0.1:43212/oauth/callback"
	initBody2, err := json.Marshal(map[string]any{
		"intent": "create", "redirect_uri": redirectURI2,
		"code_challenge": chal2, "service_invite_code": invReq.Code,
	})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/initiate", bytes.NewReader(initBody2))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bind2)
	rpRequired.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "RP initiate under EMAIL_POLICY=required must succeed: %s", w.Body.String())
	var init2 struct {
		State string `json:"state"`
		Nonce string `json:"nonce"`
		Scope string `json:"scope"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &init2))
	assert.Equal(t, "openid email", init2.Scope, "RP initiate under EMAIL_POLICY=required must request \"openid email\"")

	idTok2 := runNarrowedOPFlow(redirectURI2, init2.Scope, init2.State, init2.Nonce, chal2, ver2)

	sessBody2, err := json.Marshal(map[string]any{"id_token": idTok2, "state": init2.State})
	require.NoError(t, err)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/cvnet/session", bytes.NewReader(sessBody2))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Concord-SSO-Client-Binding", bind2)
	rpRequired.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code,
		"RP session under EMAIL_POLICY=required must fail closed with 403 when client AllowEmailClaim=false omits email: %s", w.Body.String())
	var errOut map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &errOut))
	assert.Equal(t, "oauth_email_unverified", errOut["error_code"],
		"RP session under EMAIL_POLICY=required must return error_code=oauth_email_unverified when email claim is absent")
}
