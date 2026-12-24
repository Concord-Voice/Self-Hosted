package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadRequireMFAAtSignup(t *testing.T) {
	emptyLookup := func(string) (string, bool) { return "", false }

	saasDefault, err := loadRequireMFAAtSignup(emptyLookup, InstanceTypeSaaS)
	require.NoError(t, err)
	assert.True(t, saasDefault)

	selfHostedDefault, err := loadRequireMFAAtSignup(emptyLookup, InstanceTypeSelfHosted)
	require.NoError(t, err)
	assert.False(t, selfHostedDefault)

	selfHostedOptIn, err := loadRequireMFAAtSignup(func(k string) (string, bool) {
		if k == "REQUIRE_MFA_AT_SIGNUP" {
			return "true", true
		}
		return "", false
	}, InstanceTypeSelfHosted)
	require.NoError(t, err)
	assert.True(t, selfHostedOptIn)

	_, err = loadRequireMFAAtSignup(func(k string) (string, bool) {
		if k == "REQUIRE_MFA_AT_SIGNUP" {
			return "maybe", true
		}
		return "", false
	}, InstanceTypeSelfHosted)
	require.ErrorContains(t, err, "REQUIRE_MFA_AT_SIGNUP must be true or false")
}

func TestValidateProductionRequiresMFAAtSignupOnSaaS(t *testing.T) {
	cfg := validProductionConfig()
	cfg.RequireMFAAtSignup = false
	err := cfg.validate()
	require.ErrorContains(t, err, "REQUIRE_MFA_AT_SIGNUP must be true")

	cfg.InstanceType = InstanceTypeSelfHosted
	cfg.CloudflareR2 = CloudflareR2Config{}
	cfg.FeedbackScreenshotR2 = CloudflareR2Config{}
	require.NoError(t, cfg.validate())
}

func TestLoadLegalPolicyURLs(t *testing.T) {
	terms, privacy, err := loadLegalPolicyURLs(func(string) (string, bool) { return "", false }, InstanceTypeSaaS)
	require.NoError(t, err)
	assert.Equal(t, defaultSaaSTermsURL, terms)
	assert.Equal(t, defaultSaaSPrivacyPolicyURL, privacy)

	terms, privacy, err = loadLegalPolicyURLs(func(string) (string, bool) { return "", false }, InstanceTypeSelfHosted)
	require.NoError(t, err)
	assert.Empty(t, terms)
	assert.Empty(t, privacy)

	_, _, err = loadLegalPolicyURLs(func(k string) (string, bool) {
		if k == "TERMS_URL" {
			return "http://insecure.example.com/terms", true
		}
		return "", false
	}, InstanceTypeSelfHosted)
	require.ErrorContains(t, err, "TERMS_URL must be an absolute HTTPS URL")
}
