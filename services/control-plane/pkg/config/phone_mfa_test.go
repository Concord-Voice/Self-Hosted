package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func phoneMFAEnvironment() map[string]string {
	return map[string]string{ // #nosec G101 -- synthetic credentials for an offline parser test.
		"PHONE_MFA_ENABLED":                "true",
		"TWILIO_VERIFY_API_KEY_SID":        "SK" + strings.Repeat("0", 32),
		"TWILIO_VERIFY_API_KEY_SECRET":     "test-api-key-secret",
		"TWILIO_VERIFY_SERVICE_SID":        "VA0123456789abcdef0123456789abcdef",
		"PHONE_MFA_DESTINATION_HMAC_KEY":   strings.Repeat("fixture-", 4),
		"PHONE_MFA_CONSENT_VERSION":        "2026-12-12",
		"PHONE_MFA_TERMS_URL":              "https://operator.example.test/terms",
		"PHONE_MFA_PRIVACY_URL":            "https://operator.example.test/privacy",
		"PHONE_MFA_ROUTES":                 "text,whatsapp",
		"PHONE_MFA_CONSENT_RETENTION_DAYS": "30",
	}
}

func phoneMFALookup(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, found := values[key]
		return value, found
	}
}

func TestLoadPhoneMFAConfig_DisabledNeedsNoSecrets(t *testing.T) {
	for _, enabled := range []string{"", "false"} {
		t.Run(enabled, func(t *testing.T) {
			cfg, err := LoadPhoneMFAConfig(phoneMFALookup(map[string]string{"PHONE_MFA_ENABLED": enabled}))
			require.NoError(t, err)
			assert.False(t, cfg.Available())
			assert.Empty(t, cfg.PublicRoutes())
		})
	}
}

func TestLoadPhoneMFAConfig_EnabledReadsValidatedPublicContract(t *testing.T) {
	cfg, err := LoadPhoneMFAConfig(phoneMFALookup(phoneMFAEnvironment()))
	require.NoError(t, err)
	require.True(t, cfg.Available())
	assert.Equal(t, []PhoneMFARoute{PhoneMFARouteText, PhoneMFARouteWhatsApp}, cfg.PublicRoutes())
	assert.Equal(t, 30, cfg.ConsentRetentionDays)
	routes := cfg.PublicRoutes()
	routes[0] = PhoneMFARouteWhatsApp
	assert.Equal(t, PhoneMFARouteText, cfg.PublicRoutes()[0])
}

func TestLoadPhoneMFAConfig_USNumbersOnlyIsOffUnlessTrue(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "true": true} {
		values := phoneMFAEnvironment()
		values["PHONE_MFA_US_NUMBERS_ONLY"] = value
		cfg, err := LoadPhoneMFAConfig(phoneMFALookup(values))
		require.NoError(t, err)
		assert.Equal(t, want, cfg.USNumbersOnly, "value %q", value)
	}
}

func TestLoadPhoneMFAConfig_EnabledRejectsMissingRequiredValues(t *testing.T) {
	for _, key := range []string{
		"TWILIO_VERIFY_API_KEY_SID", "TWILIO_VERIFY_API_KEY_SECRET",
		"TWILIO_VERIFY_SERVICE_SID", "PHONE_MFA_DESTINATION_HMAC_KEY",
		"PHONE_MFA_CONSENT_VERSION", "PHONE_MFA_TERMS_URL",
		"PHONE_MFA_PRIVACY_URL", "PHONE_MFA_ROUTES",
	} {
		t.Run(key, func(t *testing.T) {
			values := phoneMFAEnvironment()
			delete(values, key)
			_, err := LoadPhoneMFAConfig(phoneMFALookup(values))
			require.Error(t, err)
			assert.Contains(t, err.Error(), key)
		})
	}
}

func TestLoadPhoneMFAConfig_RejectsInvalidBoundaryValues(t *testing.T) {
	tests := []struct {
		name, key, value, want string
	}{
		{"non boolean enabled", "PHONE_MFA_ENABLED", "TRUE", "PHONE_MFA_ENABLED"},
		{"bad API key SID", "TWILIO_VERIFY_API_KEY_SID", "SK-short", "TWILIO_VERIFY_API_KEY_SID"},
		{"bad service SID", "TWILIO_VERIFY_SERVICE_SID", "VA-short", "TWILIO_VERIFY_SERVICE_SID"},
		{"short destination key", "PHONE_MFA_DESTINATION_HMAC_KEY", "too-short", "PHONE_MFA_DESTINATION_HMAC_KEY"},
		{"HTTP terms URL", "PHONE_MFA_TERMS_URL", "http://operator.example.test/terms", "PHONE_MFA_TERMS_URL"},
		{"terms fragment", "PHONE_MFA_TERMS_URL", "https://operator.example.test/terms#part", "PHONE_MFA_TERMS_URL"},
		{"duplicate route", "PHONE_MFA_ROUTES", "text,text", "PHONE_MFA_ROUTES"},
		{"unknown route", "PHONE_MFA_ROUTES", "voice", "PHONE_MFA_ROUTES"},
		{"invalid US-only switch", "PHONE_MFA_US_NUMBERS_ONLY", "yes", "PHONE_MFA_US_NUMBERS_ONLY"},
		{"invalid retention", "PHONE_MFA_CONSENT_RETENTION_DAYS", "0", "PHONE_MFA_CONSENT_RETENTION_DAYS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := phoneMFAEnvironment()
			values[tt.key] = tt.value
			_, err := LoadPhoneMFAConfig(phoneMFALookup(values))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestPhoneMFAConfigStringRedactsAllSecrets(t *testing.T) {
	cfg, err := LoadPhoneMFAConfig(phoneMFALookup(phoneMFAEnvironment()))
	require.NoError(t, err)
	printed := cfg.String()
	for _, value := range []string{cfg.APIKeySID, cfg.APIKeySecret, cfg.ServiceSID, cfg.DestinationHMACKey} {
		assert.NotContains(t, printed, value)
	}
	assert.True(t, strings.Contains(printed, "[REDACTED"))
}

func TestConfigValidatePhoneMFADestinationKeyIndependence(t *testing.T) {
	active := strings.Repeat("ab", 32)
	retired := strings.Repeat("cd", 32)
	decodedActive := strings.Repeat("\xab", 32)
	for _, tc := range []struct {
		name, destination, retiredKeys string
		disabled                       bool
		wantErr                        bool
	}{
		{name: "active hexadecimal case differs", destination: strings.ToUpper(active), wantErr: true},
		{name: "active raw bytes", destination: decodedActive, wantErr: true},
		{name: "retired hexadecimal", destination: strings.ToUpper(retired), retiredKeys: "1:" + retired, wantErr: true},
		{name: "retired entry whitespace", destination: retired, retiredKeys: " 1:" + retired + "  ", wantErr: true},
		{name: "independent", destination: strings.Repeat("fixture-", 4), retiredKeys: "1:" + retired},
		{name: "disabled", destination: active, disabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Environment:              "development",
				MFAEncryptionKey:         active,
				MFAEncryptionKeysRetired: tc.retiredKeys,
				PhoneMFA:                 PhoneMFAConfig{Enabled: !tc.disabled, DestinationHMACKey: tc.destination},
			}
			err := cfg.validate()
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "PHONE_MFA_DESTINATION_HMAC_KEY")
				assert.NotContains(t, err.Error(), active)
				assert.NotContains(t, err.Error(), retired)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestLoadPhoneMFAValidationConfig(t *testing.T) {
	active := strings.Repeat("ab", 32)
	t.Run("disabled remains inert unless required", func(t *testing.T) {
		phone, err := LoadPhoneMFAValidationConfig(phoneMFALookup(map[string]string{"PHONE_MFA_ENABLED": "false"}), false)
		require.NoError(t, err)
		assert.False(t, phone.Enabled)

		_, err = LoadPhoneMFAValidationConfig(phoneMFALookup(map[string]string{"PHONE_MFA_ENABLED": "false"}), true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "PHONE_MFA_ENABLED")
	})
	t.Run("rejects the active encryption key", func(t *testing.T) {
		values := phoneMFAEnvironment()
		values["MFA_ENCRYPTION_KEY"] = active
		values["PHONE_MFA_DESTINATION_HMAC_KEY"] = strings.ToUpper(active)
		_, err := LoadPhoneMFAValidationConfig(phoneMFALookup(values), true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "PHONE_MFA_DESTINATION_HMAC_KEY")
		assert.NotContains(t, err.Error(), active)
	})
	t.Run("validates without unrelated configuration", func(t *testing.T) {
		values := phoneMFAEnvironment()
		values["MFA_ENCRYPTION_KEY"] = active
		phone, err := LoadPhoneMFAValidationConfig(phoneMFALookup(values), true)
		require.NoError(t, err)
		assert.True(t, phone.Enabled)
	})
}
