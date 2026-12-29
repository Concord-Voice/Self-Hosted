package dm

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/backuphash"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

func dmEditCiphertext() string {
	return base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
}

func (hs *softLockHarness) patchAs(t *testing.T, userID, messageID, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PATCH(softLockDeleteRoute, func(c *gin.Context) {
		c.Set("user_id", userID)
		claims := jwt.MapClaims{"cred_epoch": hs.epoch}
		if hs.sid != "" {
			claims["sid"] = hs.sid
		}
		c.Set(middleware.JWTClaimsContextKey, claims)
		hs.withIdentity(c, userID)
		hs.handler.UpdateMessage(c)
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch,
		"/dm/conversations/"+hs.convID+"/messages/"+messageID, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	return w
}

func (hs *softLockHarness) ageMessagePastGrace(t *testing.T, messageID string) {
	t.Helper()
	_, err := hs.db.Exec(`UPDATE dm_messages SET created_at = NOW() - make_interval(secs => $2) WHERE id = $1`,
		messageID, int((stepup.EditSoftLockGraceWindow+time.Minute)/time.Second))
	require.NoError(t, err)
}

func dmEditBody(t *testing.T, extra map[string]any) string {
	t.Helper()
	payload := map[string]any{"content": dmEditCiphertext(), "key_version": 1}
	for k, v := range extra {
		payload[k] = v
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	return string(raw)
}

func TestDMMessageEditSoftLock_FreshNotCounted(t *testing.T) {
	hs := newSoftLockHarness(t)
	msgID := hs.message(t)

	for i := 0; i < stepup.DeleteSoftLockThreshold+1; i++ {
		w := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, nil))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	assert.Empty(t, hs.mr.Keys())
}

func TestDMMessageEditSoftLock_PastGracePasswordTokenAndPurposeIsolation(t *testing.T) {
	hs := newSoftLockHarness(t)
	msgID := hs.message(t)
	hs.ageMessagePastGrace(t, msgID)

	badPwd := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, map[string]any{"current_password": "secret"})) // pragma: allowlist secret
	require.Equal(t, http.StatusBadRequest, badPwd.Code, badPwd.Body.String())

	hs.overThreshold(t)
	refused := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, nil))
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(refused.Body.Bytes(), &body))
	assert.Equal(t, true, body["delete_rate_limited"])
	assert.Equal(t, true, body["password_required"])
	assert.NotEmpty(t, refused.Header().Get("Retry-After"))

	wrongTok := hs.mintToken(t, stepup.PurposeDMMessageDelete)
	wrong := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, map[string]any{"step_up_token": wrongTok}))
	require.Equal(t, http.StatusForbidden, wrong.Code, wrong.Body.String())
	require.NoError(t, json.Unmarshal(wrong.Body.Bytes(), &body))
	assert.Equal(t, true, body["step_up_token_invalid"])

	okTok := hs.mintToken(t, stepup.PurposeDMMessageEdit)
	ok := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, map[string]any{"step_up_token": okTok}))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.False(t, hs.mr.Exists(hs.burstKey(hs.actor)))
}

func TestDMMessageEditSoftLock_MFAAndBusyRefund(t *testing.T) {
	hs := newSoftLockHarness(t)
	hs.sid = uuid.NewString()
	hs.enrollMFA(t)
	msgID := hs.message(t)
	hs.ageMessagePastGrace(t, msgID)
	hs.overThreshold(t)

	hs.verifier.err = backuphash.ErrBusy
	busy := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, map[string]any{"mfa_code": softLockGoodCode}))
	hs.verifier.err = nil
	require.Equal(t, http.StatusServiceUnavailable, busy.Code, busy.Body.String())
	if hs.mr.Exists(hs.budgetKey()) {
		val, err := hs.mr.Get(hs.budgetKey())
		require.NoError(t, err)
		assert.Equal(t, "0", val)
	}

	ok := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, map[string]any{"mfa_code": softLockGoodCode}))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.Equal(t, []stepup.Purpose{stepup.PurposeDMMessageEdit, stepup.PurposeDMMessageEdit}, hs.verifier.purposes)

	// Re-prime burst counter; the granted grace covers the next edit with no code.
	hs.overThreshold(t)
	covered := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, nil))
	require.Equal(t, http.StatusOK, covered.Code, covered.Body.String())
	assert.Len(t, hs.verifier.purposes, 2, "grace-covered edit must not invoke the MFA verifier")
}

func TestDMMessageEditSoftLock_NonAuthorNotCounted(t *testing.T) {
	hs := newSoftLockHarness(t)
	msgID := hs.message(t)
	hs.ageMessagePastGrace(t, msgID)

	w := hs.patchAs(t, hs.peer, msgID, dmEditBody(t, nil))
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Empty(t, hs.mr.Keys(), "non-author 403 must not touch the soft-lock")
}

func TestDMMessageEditSoftLock_OptOutAndDeadRedis(t *testing.T) {
	t.Run("opt-out skips counting", func(t *testing.T) {
		hs := newSoftLockHarness(t)
		hs.setOwnRule(t, false)
		msgID := hs.message(t)
		hs.ageMessagePastGrace(t, msgID)

		w := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, nil))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Empty(t, hs.mr.Keys())
	})

	t.Run("dead redis returns 503", func(t *testing.T) {
		hs := newSoftLockHarness(t)
		msgID := hs.message(t)
		hs.ageMessagePastGrace(t, msgID)
		hs.mr.Close()

		w := hs.patchAs(t, hs.actor, msgID, dmEditBody(t, nil))
		require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
		assert.NotEmpty(t, w.Header().Get("Retry-After"))
	})
}
