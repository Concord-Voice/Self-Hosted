package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

var (
	testRSAPubOnce sync.Once
	testRSAPubB64  string
)

func getTestRSAPublicKeyB64(t *testing.T) string {
	t.Helper()
	testRSAPubOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 4096)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(t, err)
		testRSAPubB64 = base64.StdEncoding.EncodeToString(der)
	})
	return testRSAPubB64
}

func setupSSOInviteIntegration(t *testing.T) (*Handler, *gin.Engine, *serviceinvites.Service) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	_, rdb := newTestMiniredis(t)

	id, err := database.EnsureServerIdentity(context.Background(), db, "")
	require.NoError(t, err)
	svc := serviceinvites.NewService(db, id.PublicServiceID)

	reg := NewRegistry()
	reg.Register(stubSSOProvider{name: "google"})

	h := NewHandler(HandlerDeps{
		DB:          db,
		Redis:       rdb,
		Registry:    reg,
		AuthHandler: &fakeInviteAuthAdapter{},
	})
	h.SetServiceInvites(svc)

	r := gin.New()
	r.POST("/sso/:provider/initiate", h.InitiateWithBody)
	r.POST("/sso/:provider/cancel", h.Cancel)
	r.POST("/sso/:provider/complete-registration", h.CompleteRegistration)
	return h, r, svc
}

func TestSSOInviteIntegration_InitiateCancelAndFullLifecycle(t *testing.T) {
	h, r, svc := setupSSOInviteIntegration(t)
	ctx := context.Background()
	rawBinding, _ := newTestBinding()
	validChallenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	redirectURI := "http://127.0.0.1:43210/oauth/callback"

	// 1. Missing invite code with intent=create -> 403 service_invite_required.
	body, _ := json.Marshal(map[string]any{
		"intent":         ssoIntentCreate,
		"redirect_uri":   redirectURI,
		"code_challenge": validChallenge,
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), errCodeServiceInviteRequired)

	// 2. Invalid invite code -> 403 service_invite_invalid.
	body, _ = json.Marshal(map[string]any{
		"intent":              ssoIntentCreate,
		"redirect_uri":        redirectURI,
		"code_challenge":      validChallenge,
		"service_invite_code": "cvsi1.m.bad.bad",
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), errCodeServiceInviteInvalid)

	// 3. Valid invite -> initiate reserves -> cancel releases back to active.
	issued, err := svc.Issue(ctx, serviceinvites.IssueRequest{
		Kind:  serviceinvites.KindMember,
		TTL:   time.Hour,
		Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)

	body, _ = json.Marshal(map[string]any{
		"intent":              ssoIntentCreate,
		"redirect_uri":        redirectURI,
		"code_challenge":      validChallenge,
		"service_invite_code": issued.Code,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var initResp struct {
		State string `json:"state"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initResp))

	cancelBody, _ := json.Marshal(map[string]string{"state": initResp.State})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/cancel", bytes.NewReader(cancelBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)

	// 4. Unknown identity with sign_in intent -> 403 service_invite_required.
	w = httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/sso/google/session", nil)
	h.dispatchProviderSessionWithInvite(c, &UserInfo{
		Provider:       "google",
		ProviderUserID: "unknown-sub-" + uuid.New().String()[:8],
		Email:          "unknown-" + uuid.New().String()[:8] + "@example.test",
		EmailVerified:  true,
	}, &ssoStateRecord{Intent: ssoIntentSignIn})
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), errCodeServiceInviteRequired)

	// 5. Re-initiate with the released invite -> dispatchProviderSessionWithInvite (new user) -> CompleteRegistration (201).
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/initiate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(clientBindingHeader, rawBinding)
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initResp))

	rawState, err := h.deps.Redis.Get(ctx, stateKeyPrefix+initResp.State).Bytes()
	require.NoError(t, err)
	var rec ssoStateRecord
	require.NoError(t, json.Unmarshal(rawState, &rec))

	newEmail := "ssoinv-" + uuid.New().String()[:8] + "@example.test"
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/sso/google/session", nil)
	h.dispatchProviderSessionWithInvite(c, &UserInfo{
		Provider:       "google",
		ProviderUserID: "sub-new-" + uuid.New().String()[:8],
		Email:          newEmail,
		EmailVerified:  true,
	}, &rec)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var sessResp struct {
		Status   string `json:"status"`
		SSOToken string `json:"sso_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sessResp))
	require.Equal(t, "registration_required", sessResp.Status)
	require.NotEmpty(t, sessResp.SSOToken)

	compBody, _ := json.Marshal(map[string]any{
		"sso_token":           sessResp.SSOToken,
		"username":            "ssoinv_" + uuid.New().String()[:8],
		"password":            "ValidP@ssw0rd123!",
		"wrapped_private_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, auth.MaxWrappedPrivateKeyDecoded)),
		"key_derivation_salt": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, auth.MaxKeyDerivationSaltDecoded)),
		"public_key":          getTestRSAPublicKeyB64(t),
		"terms_accepted":      true,
		"privacy_accepted":    true,
	})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/sso/google/complete-registration", bytes.NewReader(compBody))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "access_token")
}
