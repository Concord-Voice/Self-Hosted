package mfa

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMinimalMFAHandler(rdb *redis.Client) *Handler {
	log := logger.New("error")
	return NewHandler(nil, rdb, log, nil, "test-secret", nil, "test")
}

func newTestGinCtx(method, path, body, userID string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	if userID != "" {
		c.Set("user_id", userID)
	}
	return c, w
}

func TestPrimaryEmailHardened_PhoneSecondaryMFAWiring(t *testing.T) {
	assert.Equal(t, PhoneOperationPurpose("secondary_mfa"), PhonePurposeSecondaryMFA)

	h := newMinimalMFAHandler(nil)
	assert.False(t, h.HasAccountRecovery())
	svc := accountrecovery.NewService(nil, nil, nil, "https://example.test/recovery", nil, nil)
	h.SetAccountRecovery(svc)
	assert.True(t, h.HasAccountRecovery())

	h.SetInstanceType("self-hosted")
	assert.Equal(t, "self-hosted", h.instanceType)

	// Without phone ops, CheckPhoneSecondaryMFA fails closed and PhoneSecondaryOffer returns nil, nil.
	ok, err := h.CheckPhoneSecondaryMFA(context.Background(), uuid.NewString(), uuid.NewString(), "", "123456")
	assert.False(t, ok)
	assert.ErrorIs(t, err, ErrPhoneMFAUnavailable)

	offer, err := h.PhoneSecondaryOffer(context.Background(), uuid.NewString())
	assert.NoError(t, err)
	assert.Nil(t, offer)
}

func TestPrimaryEmailHardened_VerifyCodeWithMethodTxValidation(t *testing.T) {
	h := newMinimalMFAHandler(nil)

	ok, method, err := h.VerifyCodeWithMethodTx(context.Background(), nil, uuid.NewString(), stepup.PurposePrimaryEmailChange, "123456")
	assert.False(t, ok)
	assert.Empty(t, method)
	require.Error(t, err)

	ok, method, err = h.VerifyCodeWithMethodTx(context.Background(), nil, uuid.NewString(), stepup.Purpose("invalid"), "123456")
	assert.False(t, ok)
	assert.Empty(t, method)
	require.Error(t, err)
}

func TestPrimaryEmailHardened_HandleRecoveryStateErr(t *testing.T) {
	h := newMinimalMFAHandler(nil)

	t.Run("nil error returns false", func(t *testing.T) {
		c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
		assert.False(t, h.handleRecoveryStateErr(c, nil))
		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("post_recovery cooldown returns 403 with code and cooldown_until", func(t *testing.T) {
		until := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
		c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
		handled := h.handleRecoveryStateErr(c, &accountrecovery.PostRecoveryCooldownError{Until: until})
		assert.True(t, handled)
		assert.Equal(t, http.StatusForbidden, w.Code)

		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "post_recovery_cooldown", body["code"])
		assert.Equal(t, until.Format(time.RFC3339), body["cooldown_until"])
	})

	t.Run("in_recovery returns 409 with account_recovery_in_progress", func(t *testing.T) {
		c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
		handled := h.handleRecoveryStateErr(c, accountrecovery.ErrRecoveryInProgress)
		assert.True(t, handled)
		assert.Equal(t, http.StatusConflict, w.Code)

		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "account_recovery_in_progress", body["code"])
	})
}

func TestPrimaryEmailHardened_IssueBudgetFailClosedAndLimit(t *testing.T) {
	ctx := context.Background()

	// Nil Redis fails closed with 503.
	hNil := newMinimalMFAHandler(nil)
	_, ok, status, _ := hNil.chargeEmailChangeIssueBudget(ctx, "user@example.test")
	assert.False(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, status)

	// MiniRedis enforces max 5 / 15m per normalized target address.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := newMinimalMFAHandler(rdb)
	var lastKey string
	for i := 0; i < emailChangeIssueLimit; i++ {
		key, ok, status, _ := h.chargeEmailChangeIssueBudget(ctx, "target@example.test")
		assert.True(t, ok, "attempt %d should succeed", i+1)
		assert.Zero(t, status)
		lastKey = key
	}

	_, ok, status, _ = h.chargeEmailChangeIssueBudget(ctx, "target@example.test")
	assert.False(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, status)

	// Refund brings count back down by 1.
	h.refundEmailChangeIssueBudget(ctx, lastKey)
	_, ok, status, _ = h.chargeEmailChangeIssueBudget(ctx, "target@example.test")
	assert.True(t, ok)
	assert.Zero(t, status)
}

func TestPrimaryEmailHardened_Helpers(t *testing.T) {
	assert.Equal(t, "a***@example.test", maskEmailAddress("alice@example.test"))
	assert.Equal(t, "*@example.test", maskEmailAddress("a@example.test"))
	assert.Equal(t, "***", maskEmailAddress("invalid"))

	assert.Equal(t, "totp", canonicalFactorFamily("totp"))
	assert.Equal(t, "totp", canonicalFactorFamily("backup_code"))
	assert.Equal(t, "webauthn", canonicalFactorFamily("WEBAUTHN"))
}

func TestPrimaryEmailHardened_SendSecondaryMFAValidation(t *testing.T) {
	h := newMinimalMFAHandler(nil)
	userID := uuid.NewString()

	t.Run("rejects invalid challenge_id", func(t *testing.T) {
		c, w := newTestGinCtx(http.MethodPost, "/api/v1/users/me/account-change/secondary-mfa/send", `{"challenge_id":"not-a-uuid","method":"backup_email"}`, userID)
		h.SendAccountChangeSecondaryMFA(c)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("rejects unsupported method", func(t *testing.T) {
		c, w := newTestGinCtx(http.MethodPost, "/api/v1/users/me/account-change/secondary-mfa/send", `{"challenge_id":"`+uuid.NewString()+`","method":"totp"}`, userID)
		h.SendAccountChangeSecondaryMFA(c)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}
