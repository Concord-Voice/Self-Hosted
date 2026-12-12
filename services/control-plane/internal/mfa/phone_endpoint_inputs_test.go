package mfa

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func phoneEndpointRequest(t *testing.T, body string, handler func(*gin.Context)) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/mfa/phone", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	handler(c)
	return w
}

func TestPhoneEndpointInputContractWithoutProvider(t *testing.T) {
	h := NewHandler(nil, nil, logger.New("test"), nil, "test", nil, "test")

	for _, tc := range []struct {
		name    string
		body    string
		handler func(*gin.Context)
		want    int
	}{
		{"start rejects absent fields", `{}`, h.PhoneEnrollmentStart, http.StatusBadRequest},
		{"start rejects unknown field", `{"phone":"+12025550160","route":"text","consent_version":"v1","consented":true,"extra":true}`, h.PhoneEnrollmentStart, http.StatusBadRequest},
		{"start unavailable provider does not deliver", `{"phone":"+12025550160","route":"text","consent_version":"v1","consented":true}`, h.PhoneEnrollmentStart, http.StatusServiceUnavailable},
		{"retry requires paired consent", `{"enrollment_id":"id","route":"text","consented":true}`, h.PhoneEnrollmentRetry, http.StatusBadRequest},
		{"retry rejects unmatched consent version", `{"enrollment_id":"id","route":"text","consent_version":"v1"}`, h.PhoneEnrollmentRetry, http.StatusBadRequest},
		{"retry unavailable provider does not deliver", `{"enrollment_id":"id","route":"text"}`, h.PhoneEnrollmentRetry, http.StatusServiceUnavailable},
		{"verify requires identifier and code", `{}`, h.PhoneEnrollmentVerify, http.StatusBadRequest},
		{"verify unavailable provider does not check", `{"enrollment_id":"id","code":"123456"}`, h.PhoneEnrollmentVerify, http.StatusServiceUnavailable},
		{"disable empty request reaches unavailable settings gate", ``, h.PhoneDisable, http.StatusServiceUnavailable},
		{"status unavailable settings gate", ``, h.PhoneStatus, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := phoneEndpointRequest(t, tc.body, tc.handler)
			assert.Equal(t, tc.want, w.Code, w.Body.String())
			assert.NotContains(t, w.Body.String(), "+12025550160")
		})
	}
}

func TestBindPhoneJSONContract(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		allowEmpty bool
		want       int
	}{
		{"empty is allowed only when requested", ``, true, http.StatusOK},
		{"empty required object is rejected", ``, false, http.StatusBadRequest},
		{"array is rejected", `[]`, false, http.StatusBadRequest},
		{"malformed object is rejected", `{`, false, http.StatusBadRequest},
		{"oversized body is rejected", `{"x":"` + strings.Repeat("a", 17<<10) + `"}`, false, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			var target struct{}
			ok := bindPhoneJSON(c, &target, tc.allowEmpty)
			if tc.want == http.StatusOK {
				assert.True(t, ok)
				return
			}
			assert.False(t, ok)
			assert.Equal(t, tc.want, w.Code)
		})
	}
}
