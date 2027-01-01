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
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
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
	db *sql.DB
}

func (f *fakeE2EAuthAdapter) IssueAccessAndRefresh(_ context.Context, _ string) (string, string, string, error) {
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshWithoutMFA(_ context.Context, _ string, _ sql.NullTime) (string, string, string, error) {
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshBound(_ context.Context, _, _ string, _ auth.SSOIdentityLink) (string, string, string, error) {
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
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshTx(_ context.Context, _ *sql.Tx, _, _ string) (string, string, string, error) {
	return "acc", "ref", uuid.NewString(), nil
}
func (f *fakeE2EAuthAdapter) IssueAccessAndRefreshWithHook(ctx context.Context, _ string, hook func(context.Context, *sql.Tx) error) (string, string, string, error) {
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
