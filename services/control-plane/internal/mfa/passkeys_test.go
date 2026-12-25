package mfa

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testPasskeyJWTSecret = "test-passkey-jwt-secret-at-least-32-bytes" // #nosec G101 -- test fixture

func TestPasskeyLoginTokenSingleUseAndBinding(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := &Handler{
		redis:     rdb,
		log:       logger.New("error"),
		jwtSecret: testPasskeyJWTSecret,
	}

	ctx := context.Background()
	userID := "00000000-0000-4000-8000-000000000109"
	epoch := "epoch-1"

	tok, err := h.mintPasskeyLoginToken(userID, epoch)
	require.NoError(t, err)
	require.NotEmpty(t, tok)

	t.Run("rejects mismatched user or credential epoch without consuming token", func(t *testing.T) {
		err := h.VerifyPasskeyLoginToken(ctx, tok, "00000000-0000-4000-8000-000000000999", epoch)
		assert.Error(t, err)

		err = h.VerifyPasskeyLoginToken(ctx, tok, userID, "wrong-epoch")
		assert.Error(t, err)
	})

	t.Run("accepts matching user and epoch once, then rejects replay", func(t *testing.T) {
		require.NoError(t, h.VerifyPasskeyLoginToken(ctx, tok, userID, epoch))

		err := h.VerifyPasskeyLoginToken(ctx, tok, userID, epoch)
		assert.Error(t, err)
	})
}

func TestPasskeyLoginBeginRequiresWebAuthn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := &Handler{
		redis: rdb,
		log:   logger.New("error"),
	}

	r := gin.New()
	r.POST("/api/v1/auth/passkey/begin", h.PasskeyLoginBegin)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}

func TestPasskeyLoginBeginIssuesChallengeWhenConfigured(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	wa, err := NewWebAuthnService("localhost", "ConcordVoice", []string{"http://localhost:3000"})
	require.NoError(t, err)

	h := &Handler{
		db:       db,
		redis:    rdb,
		log:      logger.New("error"),
		webauthn: wa,
	}

	r := gin.New()
	r.POST("/api/v1/auth/passkey/begin", h.PasskeyLoginBegin)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/begin", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.NotEmpty(t, body["challenge_id"])
	assert.NotNil(t, body["publicKey"])
}
