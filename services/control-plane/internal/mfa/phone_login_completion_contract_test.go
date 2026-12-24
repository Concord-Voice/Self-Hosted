package mfa

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func jwtRegistered(id string) jwt.RegisteredClaims { return jwt.RegisteredClaims{ID: id} }

type proofRecordingCompleter struct {
	db       *sql.DB
	called   int
	proofErr error
}

func (*proofRecordingCompleter) CompleteLogin(*gin.Context, string, bool, string, securityevent.AuthMethod) bool {
	return false
}

func (*proofRecordingCompleter) CompleteSSOLink(*gin.Context, string, string, string, string) bool {
	return false
}

func (c *proofRecordingCompleter) CompleteLoginWithProof(ctx *gin.Context, _ string, _ bool, _ string, _ securityevent.AuthMethod, proof auth.LoginProofValidator) bool {
	c.called++
	tx, err := c.db.BeginTx(ctx.Request.Context(), nil)
	if err == nil {
		c.proofErr = proof(ctx.Request.Context(), tx)
		_ = tx.Rollback()
	}
	ctx.Status(http.StatusForbidden)
	ctx.Writer.WriteHeaderNow()
	return true
}

func (*proofRecordingCompleter) CompleteSSOLinkWithProof(*gin.Context, string, string, string, string, auth.LoginProofValidator) bool {
	return false
}

func phoneCompletionContext(t *testing.T) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", nil)
	return c, w
}

func TestPhoneLoginCompletionContractRejectsIncompleteCompletersAndInvalidProofs(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	seedPolicyPhoneFactor(t, db, operations, userID, true)
	mini := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { require.NoError(t, redisClient.Close()) })
	handler.redis = redisClient

	claims := func(jti string, method securityevent.AuthMethod) *ChallengeClaims {
		return &ChallengeClaims{UserID: userID, CredentialEpoch: "", CompletionKind: CompletionKindLogin, PrimaryAuthMethod: method, RegisteredClaims: jwtRegistered(jti)}
	}

	t.Run("reused challenge is denied before a completer runs", func(t *testing.T) {
		c, w := phoneCompletionContext(t)
		require.NoError(t, redisClient.Set(t.Context(), "mfa_challenge_used:reused", "1", challengeTTL).Err())
		handler.completeVerifiedPhoneLogin(t.Context(), c, claims("reused", securityevent.AuthPassword), PhoneProof{}, false)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("missing or non-proof completer cannot mint a session", func(t *testing.T) {
		c, w := phoneCompletionContext(t)
		handler.SetLoginCompleter(nil)
		handler.completeVerifiedPhoneLogin(t.Context(), c, claims("missing", securityevent.AuthPassword), PhoneProof{}, false)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)

		c, w = phoneCompletionContext(t)
		handler.SetLoginCompleter(&recordingLoginCompleter{})
		handler.completeVerifiedPhoneLogin(t.Context(), c, claims("legacy", securityevent.AuthPassword), PhoneProof{}, false)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	t.Run("invalid primary method is rejected before proof validation", func(t *testing.T) {
		c, w := phoneCompletionContext(t)
		recorder := &proofRecordingCompleter{db: db}
		handler.SetLoginCompleter(recorder)
		handler.completeVerifiedPhoneLogin(t.Context(), c, claims("invalid-method", "unsafe"), PhoneProof{}, false)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Zero(t, recorder.called)
	})

	t.Run("proof-capable completer receives a fail-closed validator", func(t *testing.T) {
		c, w := phoneCompletionContext(t)
		recorder := &proofRecordingCompleter{db: db}
		handler.SetLoginCompleter(recorder)
		handler.completeVerifiedPhoneLogin(t.Context(), c, claims("validator", securityevent.AuthPassword), PhoneProof{}, false)
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Equal(t, 1, recorder.called)
		assert.ErrorIs(t, recorder.proofErr, auth.ErrMFAProofInvalid)
	})
}

func TestPhoneChallengeSendContractRejectsMalformedContinuations(t *testing.T) {
	mini := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { require.NoError(t, redisClient.Close()) })
	handler := NewHandler(nil, redisClient, logger.New("test"), nil, testJWTSecret, nil, "test")

	call := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		handler.PhoneChallengeSend(c)
		return w
	}

	t.Run("missing route is invalid request", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, call(`{"mfa_challenge_token":"anything"}`).Code)
	})
	t.Run("unsigned continuation is unauthorized", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, call(`{"mfa_challenge_token":"not-a-token","route":"text"}`).Code)
	})
	t.Run("valid continuation requires an available phone deployment", func(t *testing.T) {
		token, _, err := generateChallengeTokenWithTTL(ChallengeClaims{UserID: "user-1", Purpose: PurposeLogin, CompletionKind: CompletionKindLogin}, JWTSecret(testJWTSecret), challengeTTL)
		require.NoError(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, call(`{"mfa_challenge_token":"`+token+`","route":"text"}`).Code)
	})
}
