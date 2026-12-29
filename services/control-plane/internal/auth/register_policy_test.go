package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateRegistrationPolicy_Matrix(t *testing.T) {
	baseReq := func(email string, ageConfirm bool) *RegisterRequest {
		return &RegisterRequest{
			Email:           email,
			Username:        "alice_01",
			Password:        "Str0ng!Passphrase#2026",
			AgeConfirmation: ageConfirm,
			TermsAccepted:   true,
			PrivacyAccepted: true,
		}
	}

	// SaaS required + enabled
	hSaaS := &Handler{instanceType: config.InstanceTypeSaaS}
	hSaaS.SetRegistrationPolicy(config.EmailPolicyOptional, config.AgePolicyDisabled) // ignored/pinned on SaaS
	assert.Equal(t, config.EmailPolicyRequired, hSaaS.effectiveEmailPolicy())
	assert.Equal(t, config.AgePolicyEnabled, hSaaS.effectiveAgePolicy())
	_, code, err := hSaaS.validateRegistrationPolicy(baseReq("", true))
	require.Error(t, err)
	assert.Equal(t, "invalid_email", code)
	_, code, err = hSaaS.validateRegistrationPolicy(baseReq("alice@example.com", false))
	require.Error(t, err)
	assert.Equal(t, "age_confirmation_required", code)

	// Self-hosted optional + disabled
	hSH := &Handler{instanceType: config.InstanceTypeSelfHosted}
	hSH.SetRegistrationPolicy(config.EmailPolicyOptional, config.AgePolicyDisabled)
	email, code, err := hSH.validateRegistrationPolicy(baseReq("", false))
	require.NoError(t, err)
	assert.Empty(t, email)
	assert.Empty(t, code)
	email, code, err = hSH.validateRegistrationPolicy(baseReq("Alice@Example.com", false))
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", email)
	assert.Empty(t, code)
	_, code, err = hSH.validateRegistrationPolicy(baseReq("not-an-email", false))
	require.Error(t, err)
	assert.Equal(t, "invalid_email", code)

	// Self-hosted disabled + enabled
	hDis := &Handler{instanceType: config.InstanceTypeSelfHosted}
	hDis.SetRegistrationPolicy(config.EmailPolicyDisabled, config.AgePolicyEnabled)
	_, code, err = hDis.validateRegistrationPolicy(baseReq("alice@example.com", true))
	require.Error(t, err)
	assert.Equal(t, errCodeEmailNotAccepted, code)
	_, code, err = hDis.validateRegistrationPolicy(baseReq("", false))
	require.Error(t, err)
	assert.Equal(t, "age_confirmation_required", code)
	email, code, err = hDis.validateRegistrationPolicy(baseReq("", true))
	require.NoError(t, err)
	assert.Empty(t, email)
	assert.Empty(t, code)
}

func TestResolveLoginIdentifier(t *testing.T) {
	hDis := &Handler{instanceType: config.InstanceTypeSelfHosted}
	hDis.SetRegistrationPolicy(config.EmailPolicyDisabled, config.AgePolicyDisabled)

	ident, isEmail, code, err := hDis.resolveLoginIdentifier(&LoginRequest{Identifier: "Alice"})
	require.NoError(t, err)
	assert.Equal(t, "alice", ident)
	assert.False(t, isEmail)
	assert.Empty(t, code)

	_, _, code, err = hDis.resolveLoginIdentifier(&LoginRequest{Identifier: "alice@example.com"})
	require.Error(t, err)
	assert.Equal(t, errCodeEmailLoginDisabled, code)

	hOpt := &Handler{instanceType: config.InstanceTypeSelfHosted}
	hOpt.SetRegistrationPolicy(config.EmailPolicyOptional, config.AgePolicyDisabled)

	ident, isEmail, _, err = hOpt.resolveLoginIdentifier(&LoginRequest{Identifier: "alice@example.com"})
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", ident)
	assert.True(t, isEmail)

	_, _, code, err = hOpt.resolveLoginIdentifier(&LoginRequest{Identifier: "alice", Email: "bob@example.com"})
	require.Error(t, err)
	assert.Equal(t, "invalid_request", code)

	hSaaS := &Handler{instanceType: config.InstanceTypeSaaS}
	_, _, code, err = hSaaS.resolveLoginIdentifier(&LoginRequest{Email: "not-an-email"})
	require.Error(t, err)
	assert.Equal(t, "invalid_request", code)
	_, _, code, err = hSaaS.resolveLoginIdentifier(&LoginRequest{Identifier: "not-an-email"})
	require.Error(t, err)
	assert.Equal(t, "invalid_request", code)
}

func TestRecoveryBegin_DisabledEmailPolicyReturns403(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{instanceType: config.InstanceTypeSelfHosted, log: logger.New("test")}
	h.SetRegistrationPolicy(config.EmailPolicyDisabled, config.AgePolicyDisabled)

	r := gin.New()
	r.POST("/api/v1/auth/recovery/begin", h.RecoveryBegin)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/begin", bytes.NewBufferString(`{"email":"alice@example.com"}`)))
	require.Equal(t, http.StatusForbidden, w.Code)
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, errCodeEmailRecoveryBlocked, resp["code"])
}

func TestRecoveryVerifyLocal_DisabledOnSaaS(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{instanceType: config.InstanceTypeSaaS, log: logger.New("test")}

	r := gin.New()
	r.POST("/api/v1/auth/recovery/verify-local", h.RecoveryVerifyLocal)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/verify-local", bytes.NewBufferString(`{"username":"alice","recovery_token":"abc"}`)))
	require.Equal(t, http.StatusForbidden, w.Code)

	hSH := &Handler{instanceType: config.InstanceTypeSelfHosted, log: logger.New("test")}
	rSH := gin.New()
	rSH.POST("/api/v1/auth/recovery/verify-local", hSH.RecoveryVerifyLocal)
	wSH := httptest.NewRecorder()
	rSH.ServeHTTP(wSH, httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/verify-local", bytes.NewBufferString(`{"username":"alice","recovery_token":"abc"}`)))
	require.Equal(t, http.StatusServiceUnavailable, wSH.Code)
}

func TestUnknownLoginLockoutKey_HashesIdentifier(t *testing.T) {
	k1 := unknownLoginLockoutKey("Alice@Example.com")
	k2 := unknownLoginLockoutKey("  alice@example.com ")
	assert.Equal(t, k1, k2)
	assert.NotContains(t, k1, "alice")
	assert.Contains(t, k1, "unknown:")
}

func TestCanonicalUserLockoutKey(t *testing.T) {
	assert.Equal(t, "uid:00000000-0000-0000-0000-000000000001", CanonicalUserLockoutKey(" 00000000-0000-0000-0000-000000000001 "))
}
