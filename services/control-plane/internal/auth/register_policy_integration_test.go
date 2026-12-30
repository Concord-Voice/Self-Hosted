package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testDirectPassword = "Str0ng!Passphrase#2026" // pragma: allowlist secret; #nosec G101 -- synthetic test fixture

type policyRecoveryMFAStub struct {
	MFAChecker
	methods []string
	issued  bool
}

func (s *policyRecoveryMFAStub) IsEnabled(context.Context, string) bool {
	return len(s.methods) > 0
}
func (s *policyRecoveryMFAStub) GetEnabledMethods(context.Context, string) ([]string, error) {
	return s.methods, nil
}
func (s *policyRecoveryMFAStub) GetLoginMethods(context.Context, string) ([]string, error) {
	return s.methods, nil
}
func (s *policyRecoveryMFAStub) GetRecoveryMethods(context.Context, string) ([]string, error) {
	return s.methods, nil
}
func (s *policyRecoveryMFAStub) GenerateLoginChallenge(context.Context, string, bool, string, securityevent.AuthMethod) (string, string, error) {
	return "", "", nil
}
func (s *policyRecoveryMFAStub) GenerateRecoveryChallenge(context.Context, string, string) (string, string, error) {
	return "rec-challenge-tok", "rec-challenge-jti", nil
}
func (s *policyRecoveryMFAStub) DeleteChallenge(context.Context, string) error { return nil }
func (s *policyRecoveryMFAStub) BeginWebAuthnLogin(context.Context, string, string) (interface{}, error) {
	return nil, nil
}
func (s *policyRecoveryMFAStub) IssueRecoveryTokenTx(_ context.Context, _ *sql.Tx, _, verifiedFactor string) (string, string, error) {
	s.issued = true
	return "rec-v3-" + verifiedFactor, "jti-1", nil
}
func (s *policyRecoveryMFAStub) ValidateRecoveryToken(context.Context, string) (*RecoveryClaims, error) {
	return nil, nil
}
func (s *policyRecoveryMFAStub) ValidateRecoveryClaimsTx(context.Context, *sql.Tx, *RecoveryClaims) error {
	return nil
}

// VerifyPasskeyLoginToken accepts one fixed token, as MFA would after a finished
// passkey ceremony.
func (s *policyRecoveryMFAStub) VerifyPasskeyLoginToken(_ context.Context, rawToken, _, _ string) error {
	if rawToken != "finished-passkey" {
		return errors.New("invalid passkey token")
	}
	return nil
}

func testRegisterKeyMaterial(t *testing.T) (pubB64, wrappedB64, saltB64 string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	wrapped := bytes.Repeat([]byte{0x42}, 64)
	salt := bytes.Repeat([]byte{0x24}, 32)
	return base64.StdEncoding.EncodeToString(pubDER),
		base64.StdEncoding.EncodeToString(wrapped),
		base64.StdEncoding.EncodeToString(salt)
}

func TestDirectNoEmailRegistration_WithInviteRaceAndLocalRecovery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	id, err := database.EnsureServerIdentity(context.Background(), db, "")
	require.NoError(t, err)
	inviteSvc := serviceinvites.NewService(db, id.PublicServiceID)
	issued, err := inviteSvc.Issue(context.Background(), serviceinvites.IssueRequest{
		Kind:  serviceinvites.KindMember,
		TTL:   time.Hour,
		Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)

	mini := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	mfaStub := &policyRecoveryMFAStub{}
	h := NewHandlerForInstance(db, rdb, logger.New("test"), "0123456789abcdef0123456789abcdef", nil, config.InstanceTypeSelfHosted)
	h.SetRegistrationPolicy(config.EmailPolicyDisabled, config.AgePolicyDisabled)
	h.SetServiceInvites(inviteSvc)
	h.SetMFAChecker(mfaStub)

	r := gin.New()
	r.POST("/api/v1/auth/register", h.Register)
	r.POST("/api/v1/auth/login", h.Login)
	r.POST("/api/v1/auth/refresh", h.Refresh)
	r.POST("/api/v1/auth/recovery/verify-local", h.RecoveryVerifyLocal)

	pubB64, wrappedB64, saltB64 := testRegisterKeyMaterial(t)
	makePayload := func(username string) []byte {
		b, mErr := json.Marshal(map[string]any{
			"username":            username,
			"password":            testDirectPassword,
			"age_acknowledged":    true,
			"public_key":          pubB64,
			"wrapped_private_key": wrappedB64,
			"key_derivation_salt": saltB64,
			"key_derivation_alg":  "argon2id",
			"service_invite_code": issued.Code,
		})
		require.NoError(t, mErr)
		return b
	}

	// Race two concurrent direct registrations against one single-use invite.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([]string, 2)
	names := []string{"alice101", "bob102"}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(makePayload(names[idx])))
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			codes[idx] = w.Code
			bodies[idx] = w.Body.String()
		}(i)
	}
	wg.Wait()

	createdCount := 0
	var winnerIdx int
	for i, code := range codes {
		if code == http.StatusCreated {
			createdCount++
			winnerIdx = i
		} else {
			assert.Equal(t, http.StatusForbidden, code, "loser body=%s", bodies[i])
		}
	}
	require.Equal(t, 1, createdCount, "exactly one registration must consume the single-use invite: %v", codes)

	var resp map[string]any
	require.NoError(t, json.Unmarshal([]byte(bodies[winnerIdx]), &resp))
	assert.Equal(t, false, resp["pending_verification"])
	userMap, ok := resp["user"].(map[string]any)
	require.True(t, ok)
	_, hasEmailKey := userMap["email"]
	assert.False(t, hasEmailKey)
	assert.Equal(t, false, userMap["has_email"])
	winnerName := names[winnerIdx]
	winnerID, ok := userMap["id"].(string)
	require.True(t, ok)

	// Verify DB row stores NULL email and age_acknowledged_at.
	var dbEmail sql.NullString
	var ageAck sql.NullTime
	require.NoError(t, db.QueryRow(`SELECT email, age_acknowledged_at FROM users WHERE id = $1`, winnerID).Scan(&dbEmail, &ageAck))
	assert.False(t, dbEmail.Valid)
	assert.True(t, ageAck.Valid)

	// Verify JWT carries has_email: false.
	accessToken, ok := resp["access_token"].(string)
	require.True(t, ok)
	claims, err := ValidateAccessToken(accessToken, "0123456789abcdef0123456789abcdef") // gitleaks:allow -- synthetic test value
	require.NoError(t, err)
	require.NotNil(t, claims.HasEmail)
	assert.False(t, *claims.HasEmail)

	// Issue and redeem local recovery token (no MFA -> recovery_v3 issued).
	tok, err := IssueLocalRecoveryToken(context.Background(), db, winnerName, "cli", 15*time.Minute)
	require.NoError(t, err)

	doVerify := func(rawTok string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"username": winnerName, "recovery_token": rawTok})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/verify-local", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}

	w1 := doVerify(tok.Token)
	require.Equal(t, http.StatusOK, w1.Code, "body=%s", w1.Body.String())
	assert.True(t, mfaStub.issued)
	assert.Contains(t, w1.Body.String(), "rec-v3-local_admin_token")

	// Replay rejected.
	wReplay := doVerify(tok.Token)
	require.Equal(t, http.StatusUnauthorized, wReplay.Code)

	// A token works only for the username it was issued for, and only until it expires.
	for name, tc := range map[string]struct{ setup, username string }{
		"another username": {"", "someone_else"},
		"expired":          {`UPDATE local_recovery_tokens SET created_at = NOW() - interval '2 hours', expires_at = NOW() - interval '1 hour' WHERE user_id = $1 AND consumed_at IS NULL`, winnerName},
	} {
		bound, err := IssueLocalRecoveryToken(context.Background(), db, winnerName, "cli", 15*time.Minute)
		require.NoError(t, err)
		if tc.setup != "" {
			_, err = db.Exec(tc.setup, winnerID)
			require.NoError(t, err)
		}
		_, _, err = ConsumeLocalRecoveryToken(context.Background(), db, tc.username, bound.Token)
		require.ErrorIs(t, err, ErrLocalRecoveryTokenInvalid, name)
	}

	// Credential-epoch rotation invalidates an unconsumed token.
	tok2, err := IssueLocalRecoveryToken(context.Background(), db, strings.ToUpper(winnerName), "cli", 15*time.Minute)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE users SET credential_epoch = '0123456789abcdef0123456789abcdef' WHERE id = $1`, winnerID) // gitleaks:allow -- synthetic test value
	require.NoError(t, err)
	wStale := doVerify(tok2.Token)
	require.Equal(t, http.StatusUnauthorized, wStale.Code)

	// MFA-enrolled user receives MFA challenge instead of bypassing MFA.
	tok3, err := IssueLocalRecoveryToken(context.Background(), db, winnerName, "cli", 15*time.Minute)
	require.NoError(t, err)
	mfaStub.methods = []string{"totp"}
	mfaStub.issued = false
	wMFA := doVerify(tok3.Token)
	require.Equal(t, http.StatusOK, wMFA.Code, "body=%s", wMFA.Body.String())
	assert.False(t, mfaStub.issued)
	assert.Contains(t, wMFA.Body.String(), `"mfa_required":true`)

	// Unknown token returns 401 with invalid_local_recovery_token.
	wBadTok := doVerify("not-a-real-token")
	require.Equal(t, http.StatusUnauthorized, wBadTok.Code)
	var badTokResp map[string]any
	require.NoError(t, json.Unmarshal(wBadTok.Body.Bytes(), &badTokResp))
	assert.Equal(t, "invalid_local_recovery_token", badTokResp["code"])

	// Unknown username login runs dummy Argon2id equalization and returns 401.
	unknownLoginBody, mErr := json.Marshal(map[string]string{
		"identifier": "nonexistent_user_999",
		"password":   testDirectPassword,
	})
	require.NoError(t, mErr)
	wUnknown := httptest.NewRecorder()
	unknownReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(unknownLoginBody))
	unknownReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wUnknown, unknownReq)
	require.Equal(t, http.StatusUnauthorized, wUnknown.Code)

	// Valid username login succeeds with access token (exercises non-email lookup).
	mfaStub.methods = nil
	validLoginBody, mErr := json.Marshal(map[string]string{
		"identifier": winnerName,
		"password":   testDirectPassword,
	})
	require.NoError(t, mErr)
	wLogin := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(validLoginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wLogin, loginReq)
	require.Equal(t, http.StatusOK, wLogin.Code, "body=%s", wLogin.Body.String())
	var loginResp map[string]any
	require.NoError(t, json.Unmarshal(wLogin.Body.Bytes(), &loginResp))
	assert.NotEmpty(t, loginResp["access_token"])

	// A refresh keeps has_email=false, or the account loses its verified routes.
	wRefresh := httptest.NewRecorder()
	refreshReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	refreshReq.Header.Set("X-Refresh-Token", fmt.Sprint(loginResp["refresh_token"]))
	r.ServeHTTP(wRefresh, refreshReq)
	require.Equal(t, http.StatusOK, wRefresh.Code, "body=%s", wRefresh.Body.String())
	var refreshResp map[string]any
	require.NoError(t, json.Unmarshal(wRefresh.Body.Bytes(), &refreshResp))
	refreshed, err := ValidateAccessToken(fmt.Sprint(refreshResp["access_token"]), "0123456789abcdef0123456789abcdef") // gitleaks:allow -- synthetic test value
	require.NoError(t, err)
	require.NotNil(t, refreshed.HasEmail)
	assert.False(t, *refreshed.HasEmail)

	// A finished passkey ceremony satisfies MFA at sign-in; any other token does not.
	mfaStub.methods = []string{"totp"}
	for token, wantMFA := range map[string]bool{"finished-passkey": false, "forged": true} {
		body, mErr := json.Marshal(map[string]string{"identifier": winnerName, "password": testDirectPassword, "passkey_token": token})
		require.NoError(t, mErr)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "body=%s", w.Body.String())
		assert.Equal(t, wantMFA, strings.Contains(w.Body.String(), `"mfa_required":true`), "token=%s body=%s", token, w.Body.String())
	}
	mfaStub.methods = nil

	// Duplicate username on direct no-email registration returns 409 Conflict.
	dupInvite, err := inviteSvc.Issue(context.Background(), serviceinvites.IssueRequest{
		Kind:  serviceinvites.KindMember,
		TTL:   time.Hour,
		Actor: serviceinvites.Actor{Via: serviceinvites.ViaCLI},
	})
	require.NoError(t, err)
	dupBody, mErr := json.Marshal(map[string]any{
		"username":            winnerName,
		"password":            testDirectPassword,
		"age_acknowledged":    true,
		"terms_accepted":      true,
		"privacy_accepted":    true,
		"public_key":          pubB64,
		"wrapped_private_key": wrappedB64,
		"key_derivation_salt": saltB64,
		"key_derivation_alg":  "argon2id",
		"service_invite_code": dupInvite.Code,
	})
	require.NoError(t, mErr)
	wDup := httptest.NewRecorder()
	dupReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(dupBody))
	dupReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(wDup, dupReq)
	require.Equal(t, http.StatusConflict, wDup.Code, "body=%s", wDup.Body.String())
}

// An account without an email address starts with a split credential, and signs
// in with its username.
func TestDirectNoEmailRegistration_SplitCredential(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	_, err := database.EnsureServerIdentity(context.Background(), db, "")
	require.NoError(t, err)
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	h := NewHandlerForInstance(db, rdb, logger.New("test"), "0123456789abcdef0123456789abcdef", nil, config.InstanceTypeSelfHosted)
	h.SetRegistrationPolicy(config.EmailPolicyDisabled, config.AgePolicyDisabled)
	r := gin.New()
	r.POST("/register", h.Register)
	r.POST("/settings", h.CredentialSettings)
	r.POST("/login", h.Login)
	post := func(path string, body map[string]any) *httptest.ResponseRecorder {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
		return w
	}

	d := splitcredential.Descriptor{Generation: 1}
	require.NoError(t, db.QueryRow(`SELECT credential_realm FROM server_identity`).Scan(&d.Realm))
	copy(d.Subject[:], bytes.Repeat([]byte{1}, 32))
	copy(d.Salt[:], bytes.Repeat([]byte{2}, 16))
	authText := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	pub, wrapped, _ := testRegisterKeyMaterial(t)
	w := post("/register", map[string]any{
		"username": "carol103", "password": authText, "age_acknowledged": true,
		"public_key": pub, "wrapped_private_key": wrapped,
		"key_derivation_salt": base64.StdEncoding.EncodeToString(d.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
		"credential_descriptor": d.String(),
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	w = post("/settings", map[string]any{"email": "carol@example.invalid"})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), errCodeEmailLoginDisabled)
	w = post("/settings", map[string]any{"identifier": "carol103"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var settings struct {
		Descriptor string `json:"credential_descriptor"`
		Nonce      string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &settings))
	require.Equal(t, d.String(), settings.Descriptor)
	w = post("/login", map[string]any{
		"identifier": "carol103", "auth": authText, "nonce": settings.Nonce,
		"legacy_proof": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)),
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "access_token")
}
