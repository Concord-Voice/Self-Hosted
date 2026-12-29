package dm

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/backuphash"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

func (hs *softLockHarness) deleteGroupAs(t *testing.T, userID, convID, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.DELETE("/dm/conversations/:id", func(c *gin.Context) {
		c.Set("user_id", userID)
		claims := jwt.MapClaims{"cred_epoch": hs.epoch}
		c.Set(middleware.JWTClaimsContextKey, claims)
		hs.withIdentity(c, userID)
		hs.handler.DeleteGroup(c)
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/dm/conversations/"+convID, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	return w
}

func TestDMGroupDelete_StepUpPasswordAndPurposeIsolation(t *testing.T) {
	hs := newSoftLockHarness(t)
	convID, adminID, memberID := hs.seedGroupConv(t)

	// Non-admin refused before step-up (I7).
	nonAdmin := hs.deleteGroupAs(t, memberID, convID, ``)
	require.Equal(t, http.StatusForbidden, nonAdmin.Code, nonAdmin.Body.String())
	assert.Contains(t, nonAdmin.Body.String(), "Only admins")

	// Reject current_password with 400.
	badPwd := hs.deleteGroupAs(t, adminID, convID, `{"current_password":"secret"}`) // pragma: allowlist secret
	require.Equal(t, http.StatusBadRequest, badPwd.Code, badPwd.Body.String())

	// Missing step-up refused with password_required.
	refused := hs.deleteGroupAs(t, adminID, convID, ``)
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(refused.Body.Bytes(), &body))
	assert.Equal(t, true, body["password_required"])

	// Foreign token (dm.clear) refused.
	wrongTok := hs.mintToken(t, stepup.PurposeDMClear)
	wrong := hs.deleteGroupAs(t, adminID, convID, `{"step_up_token":"`+wrongTok+`"}`)
	require.Equal(t, http.StatusForbidden, wrong.Code, wrong.Body.String())
	require.NoError(t, json.Unmarshal(wrong.Body.Bytes(), &body))
	assert.Equal(t, true, body["step_up_token_invalid"])

	// Valid dm.group_delete token deletes the group.
	okTok := hs.mintToken(t, stepup.PurposeDMGroupDelete)
	ok := hs.deleteGroupAs(t, adminID, convID, `{"step_up_token":"`+okTok+`"}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
}

func TestDMGroupDelete_MFAAndBusyRefundAndOptOut(t *testing.T) {
	t.Run("mfa and busy refund", func(t *testing.T) {
		hs := newSoftLockHarness(t)
		hs.enrollMFA(t)
		convID, adminID, _ := hs.seedGroupConv(t)

		hs.verifier.err = backuphash.ErrBusy
		busy := hs.deleteGroupAs(t, adminID, convID, `{"mfa_code":"`+softLockGoodCode+`"}`)
		hs.verifier.err = nil
		require.Equal(t, http.StatusServiceUnavailable, busy.Code, busy.Body.String())

		ok := hs.deleteGroupAs(t, adminID, convID, `{"mfa_code":"`+softLockGoodCode+`"}`)
		require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
		assert.Equal(t, []stepup.Purpose{stepup.PurposeDMGroupDelete, stepup.PurposeDMGroupDelete}, hs.verifier.purposes)
	})

	t.Run("opt-out skips step-up", func(t *testing.T) {
		hs := newSoftLockHarness(t)
		hs.setOwnRule(t, false)
		convID, adminID, _ := hs.seedGroupConv(t)

		ok := hs.deleteGroupAs(t, adminID, convID, ``)
		require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	})

	t.Run("mfa budget exhausted returns 429", func(t *testing.T) {
		hs := newSoftLockHarness(t)
		hs.enrollMFA(t)
		convID, adminID, _ := hs.seedGroupConv(t)

		var last *httptest.ResponseRecorder
		for range 12 {
			last = hs.deleteGroupAs(t, adminID, convID, `{"mfa_code":"000000"}`)
			if last.Code == http.StatusTooManyRequests {
				break
			}
		}
		require.NotNil(t, last)
		require.Equal(t, http.StatusTooManyRequests, last.Code, last.Body.String())
		assert.NotEmpty(t, last.Header().Get("Retry-After"))
	})
}
