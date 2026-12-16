package servercapabilities_test

import (
	"encoding/json"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servercapabilities"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetCapabilities_PhoneMFAIsAdvertisedOnlyWhenAvailable(t *testing.T) {
	t.Run("disabled configuration omits the feature", func(t *testing.T) {
		w, c := newTestContext()
		servercapabilities.NewHandler(&config.Config{}).GetCapabilities(c)

		var raw struct {
			Auth map[string]json.RawMessage `json:"auth"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &raw))
		_, present := raw.Auth["phoneMfa"]
		assert.False(t, present, "a dormant phone provider must not be exposed")
	})

	t.Run("available configuration exposes only public contract", func(t *testing.T) {
		cfg := &config.Config{PhoneMFA: config.PhoneMFAConfig{
			Enabled:              true,
			APIKeySID:            "SKkey",
			APIKeySecret:         "provider-secret",
			ServiceSID:           "VAservice",
			DestinationHMACKey:   "destination-hmac-secret",
			ConsentVersion:       "2026-12-12",
			ConsentRetentionDays: 730,
			TermsURL:             "https://example.test/terms",
			PrivacyURL:           "https://example.test/privacy",
			Routes: []config.PhoneMFARoute{
				config.PhoneMFARouteText,
				config.PhoneMFARouteWhatsApp,
			},
		}}
		w, c := newTestContext()
		servercapabilities.NewHandler(cfg).GetCapabilities(c)

		var resp servercapabilities.Response
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.NotNil(t, resp.Auth.PhoneMFA)
		assert.Equal(t, &servercapabilities.PhoneMFAInfo{
			Enabled:                 true,
			EnrollmentPolicyVersion: 1,
			Routes:                  []string{"text", "whatsapp"},
			ConsentVersion:          "2026-12-12",
			ConsentRetentionDays:    730,
			TermsURL:                "https://example.test/terms",
			PrivacyURL:              "https://example.test/privacy",
			RecoverySupported:       true,
		}, resp.Auth.PhoneMFA)

		assert.NotContains(t, w.Body.String(), "provider-secret")
		assert.NotContains(t, w.Body.String(), "destination-hmac-secret")
		assert.NotContains(t, w.Body.String(), "SKkey")
		assert.NotContains(t, w.Body.String(), "VAservice")
	})
}
