package users

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingSecurityEmitter struct {
	events []securityevent.Event
}

func (r *recordingSecurityEmitter) Emit(_ context.Context, ev securityevent.Event) {
	r.events = append(r.events, ev)
}

func TestValidateChangePasswordRequestModes(t *testing.T) {
	tests := []struct {
		name       string
		req        ChangePasswordRequest
		wantStatus int
		wantSubstr string
	}{
		{
			name: "mode1 valid standard change",
			req: ChangePasswordRequest{
				CurrentPassword:   "OldPassword123!",
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
			},
			wantStatus: 0,
		},
		{
			name: "mode1 missing current_password rejected",
			req: ChangePasswordRequest{
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
			},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "Current password",
		},
		{
			name: "mode1 e2ee_reset rejected",
			req: ChangePasswordRequest{
				CurrentPassword:   "OldPassword123!",
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
				E2EEReset:         true,
			},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "e2ee_reset",
		},
		{
			name: "mode2 forgot_password rejects current_password",
			req: ChangePasswordRequest{
				CurrentPassword:   "OldPassword123!",
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
				ForgotPassword:    true,
				SupplementalMFA:   &SupplementalMFACredential{Method: "totp", Code: "123456"},
			},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "current_password must not be provided",
		},
		{
			name: "mode2 forgot_password requires supplemental_mfa",
			req: ChangePasswordRequest{
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
				ForgotPassword:    true,
			},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "supplemental_mfa is required",
		},
		{
			name: "mode2 forgot_password valid email_code",
			req: ChangePasswordRequest{
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
				ForgotPassword:    true,
				SupplementalMFA: &SupplementalMFACredential{
					Method:      "email_code",
					ChallengeID: uuid.NewString(),
					Code:        "654321",
				},
			},
			wantStatus: 0,
		},
		{
			name: "mode2 forgot_password valid sso_reauth",
			req: ChangePasswordRequest{
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
				ForgotPassword:    true,
				SupplementalMFA: &SupplementalMFACredential{
					Method:         "sso_reauth",
					SSOReauthToken: "proof-token",
				},
			},
			wantStatus: 0,
		},
		{
			name: "mode3 e2ee_reset requires acknowledge_data_loss",
			req: ChangePasswordRequest{
				NewPassword:       "NewPassword123!",
				WrappedPrivateKey: "dGVzdA==",
				KeyDerivationSalt: "c2FsdA==",
				ForgotPassword:    true,
				E2EEReset:         true,
				PublicKey:         "cHVia2V5",
				SupplementalMFA:   &SupplementalMFACredential{Method: "sso_reauth", SSOReauthToken: "tok"},
			},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "acknowledge_data_loss",
		},
		{
			name: "mode3 e2ee_reset requires public_key",
			req: ChangePasswordRequest{
				NewPassword:         "NewPassword123!",
				WrappedPrivateKey:   "dGVzdA==",
				KeyDerivationSalt:   "c2FsdA==",
				ForgotPassword:      true,
				E2EEReset:           true,
				AcknowledgeDataLoss: true,
				SupplementalMFA:     &SupplementalMFACredential{Method: "sso_reauth", SSOReauthToken: "tok"},
			},
			wantStatus: http.StatusBadRequest,
			wantSubstr: "public_key",
		},
		{
			name: "mode3 valid e2ee_reset",
			req: ChangePasswordRequest{
				NewPassword:         "NewPassword123!",
				WrappedPrivateKey:   "dGVzdA==",
				KeyDerivationSalt:   "c2FsdA==",
				ForgotPassword:      true,
				E2EEReset:           true,
				AcknowledgeDataLoss: true,
				PublicKey:           "cHVia2V5",
				SupplementalMFA:     &SupplementalMFACredential{Method: "totp", Code: "123456"},
			},
			wantStatus: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, msg := validateChangePasswordRequest(&tc.req)
			assert.Equal(t, tc.wantStatus, status)
			if tc.wantSubstr != "" {
				assert.Contains(t, msg, tc.wantSubstr)
			}
		})
	}
}

func TestPasswordChangeHardenedSupplementalAndSecondaryValidation(t *testing.T) {
	req := ChangePasswordRequest{
		CurrentPassword:   "OldPassword123!",
		NewPassword:       "NewPassword123!",
		WrappedPrivateKey: "dGVzdA==",
		KeyDerivationSalt: "c2FsdA==",
		SecondaryMFA:      &SecondaryMFACredential{Method: "backup_email", Code: "123456"},
	}
	status, msg := validateChangePasswordRequest(&req)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, msg, "secondary_challenge_id")

	req.SecondaryChallengeID = uuid.NewString()
	status, _ = validateChangePasswordRequest(&req)
	assert.Equal(t, 0, status)

	req.SecondaryMFA.Method = "sms_magic"
	status, msg = validateChangePasswordRequest(&req)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, msg, "secondary_mfa.method")

	suppStatus, suppMsg := validateSupplementalMFACredential(&SupplementalMFACredential{Method: "unknown"})
	assert.Equal(t, http.StatusBadRequest, suppStatus)
	assert.Contains(t, suppMsg, "supplemental_mfa.method")

	suppStatus, suppMsg = validateSupplementalMFACredential(&SupplementalMFACredential{Method: "email_code", Code: "123456"})
	assert.Equal(t, http.StatusBadRequest, suppStatus)
	assert.Contains(t, suppMsg, "challenge_id")
}

func TestPasswordChangeHardenedMaskEmailAddress(t *testing.T) {
	assert.Equal(t, "a***@example.com", maskEmailAddress("alice@example.com"))
	assert.Equal(t, "***@example.com", maskEmailAddress("a@example.com"))
	assert.Equal(t, "***", maskEmailAddress("not-an-email"))
	assert.Equal(t, "***", maskEmailAddress(""))
	assert.Equal(t, "b***@concord.test", maskEmailAddress("  bob@concord.test  "))
}

func TestPasswordChangeHardenedCanonicalFactorFamily(t *testing.T) {
	assert.Equal(t, "totp", canonicalFactorFamily("totp"))
	assert.Equal(t, "totp", canonicalFactorFamily("TOTP"))
	assert.Equal(t, "totp", canonicalFactorFamily("backup_code"))
	assert.Equal(t, "webauthn", canonicalFactorFamily("webauthn"))
	assert.Equal(t, "phone", canonicalFactorFamily("phone"))
}

func TestPasswordChangeHardenedRecoveryStateErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	emitter := &recordingSecurityEmitter{}
	h := &Handler{log: logger.New("error")}
	h.SetSecurityEvents(emitter)

	t.Run("post_recovery cooldown returns 403 and emits event", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/users/me/password", nil)
		until := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

		handled := h.respondRecoveryStateError(c, &accountrecovery.PostRecoveryCooldownError{Until: until}, securityevent.RouteUserPasswordChange)
		require.True(t, handled)
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Contains(t, w.Body.String(), errCodePostRecoveryCooldown)
		assert.Contains(t, w.Body.String(), "2026-12-31T12:00:00Z")
		require.Len(t, emitter.events, 1)
		assert.Equal(t, securityevent.ReasonPostRecoveryCooldownEnforced, emitter.events[0].ReasonCode)
	})

	t.Run("in_recovery returns 409", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/users/me/password", nil)

		handled := h.respondRecoveryStateError(c, accountrecovery.ErrRecoveryInProgress, securityevent.RouteUserPasswordChange)
		require.True(t, handled)
		assert.Equal(t, http.StatusConflict, w.Code)
		assert.Contains(t, w.Body.String(), errCodeAccountRecoveryInProg)
	})
}

func TestPasswordChangeHardenedSettersAndFailClosedBudget(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{log: logger.New("error")}
	assert.False(t, h.HasAccountRecovery())

	h.SetAccountRecovery(&accountrecovery.Service{})
	assert.True(t, h.HasAccountRecovery())

	// Missing Redis fails closed with 503.
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/users/me/password/forgot/send-code", nil)
	c.Set("user_id", uuid.NewString())
	h.SendForgotPasswordEmailCode(c)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)

	// Missing user_id returns 401.
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodPost, "/api/v1/users/me/password/forgot/send-code", nil)
	h.SendForgotPasswordEmailCode(c2)
	assert.Equal(t, http.StatusUnauthorized, w2.Code)
}
