package servercapabilities_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servercapabilities"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetCapabilities_SignupMFAAndPasskeysAndPolicies(t *testing.T) {
	cfg := &config.Config{
		InstanceType:       "saas",
		WebAuthnRPID:       "concordvoice.chat",
		RequireMFAAtSignup: true,
		TermsURL:           "https://concordvoice.com/terms",
		PrivacyPolicyURL:   "https://concordvoice.com/privacy-policy",
		PhoneMFA: config.PhoneMFAConfig{
			Enabled:              true,
			ConsentVersion:       "1",
			ConsentRetentionDays: 30,
			TermsURL:             "https://concordvoice.com/terms",
			PrivacyURL:           "https://concordvoice.com/privacy-policy",
			MobilePolicyURL:      "https://concordvoice.com/mobile-terms",
			Routes:               []config.PhoneMFARoute{config.PhoneMFARouteText},
		},
	}

	w, c := newTestContext()
	servercapabilities.NewHandler(cfg).GetCapabilities(c)
	require.Equal(t, http.StatusOK, w.Code)

	var resp servercapabilities.Response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.True(t, resp.Auth.MFARequiredAtSignup)
	assert.True(t, resp.Auth.PasskeysSupported)
	assert.Equal(t, "https://concordvoice.com/terms", resp.Auth.TermsURL)
	assert.Equal(t, "https://concordvoice.com/privacy-policy", resp.Auth.PrivacyPolicyURL)
	require.NotNil(t, resp.Auth.PhoneMFA)
	assert.Equal(t, "https://concordvoice.com/mobile-terms", resp.Auth.PhoneMFA.MobilePolicyURL)
}
