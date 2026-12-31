package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadEmailPolicy(t *testing.T) {
	emptyLookup := func(string) (string, bool) { return "", false }

	got, err := loadEmailPolicy(emptyLookup, InstanceTypeSaaS)
	require.NoError(t, err)
	assert.Equal(t, EmailPolicyRequired, got)

	got, err = loadEmailPolicy(emptyLookup, InstanceTypeSelfHosted)
	require.NoError(t, err)
	assert.Equal(t, EmailPolicyOptional, got)

	for _, mode := range []string{EmailPolicyRequired, EmailPolicyOptional, EmailPolicyDisabled} {
		got, err = loadEmailPolicy(func(k string) (string, bool) {
			if k == "EMAIL_POLICY" {
				return " " + mode + " ", true
			}
			return "", false
		}, InstanceTypeSelfHosted)
		require.NoError(t, err)
		assert.Equal(t, mode, got)
	}

	for _, forbidden := range []string{EmailPolicyOptional, EmailPolicyDisabled} {
		_, err = loadEmailPolicy(func(k string) (string, bool) {
			if k == "EMAIL_POLICY" {
				return forbidden, true
			}
			return "", false
		}, InstanceTypeSaaS)
		require.ErrorContains(t, err, "EMAIL_POLICY must be required on SaaS")
	}

	_, err = loadEmailPolicy(func(k string) (string, bool) {
		if k == "EMAIL_POLICY" {
			return "bogus", true
		}
		return "", false
	}, InstanceTypeSelfHosted)
	require.ErrorContains(t, err, "EMAIL_POLICY must be one of")
}

func TestLoadAgePolicy(t *testing.T) {
	emptyLookup := func(string) (string, bool) { return "", false }

	got, err := loadAgePolicy(emptyLookup, InstanceTypeSaaS)
	require.NoError(t, err)
	assert.Equal(t, AgePolicyEnabled, got)

	got, err = loadAgePolicy(emptyLookup, InstanceTypeSelfHosted)
	require.NoError(t, err)
	assert.Equal(t, AgePolicyDisabled, got)

	for _, mode := range []string{AgePolicyEnabled, AgePolicyDisabled} {
		got, err = loadAgePolicy(func(k string) (string, bool) {
			if k == "AGE_POLICY" {
				return mode, true
			}
			return "", false
		}, InstanceTypeSelfHosted)
		require.NoError(t, err)
		assert.Equal(t, mode, got)
	}

	_, err = loadAgePolicy(func(k string) (string, bool) {
		if k == "AGE_POLICY" {
			return AgePolicyDisabled, true
		}
		return "", false
	}, InstanceTypeSaaS)
	require.ErrorContains(t, err, "AGE_POLICY must be enabled on SaaS")

	_, err = loadAgePolicy(func(k string) (string, bool) {
		if k == "AGE_POLICY" {
			return "invalid", true
		}
		return "", false
	}, InstanceTypeSelfHosted)
	require.ErrorContains(t, err, "AGE_POLICY must be enabled or disabled")
}

func TestEffectivePolicies(t *testing.T) {
	assert.Equal(t, EmailPolicyRequired, EffectiveEmailPolicy(InstanceTypeSaaS, ""))
	assert.Equal(t, EmailPolicyRequired, EffectiveEmailPolicy(InstanceTypeSaaS, EmailPolicyDisabled))
	assert.Equal(t, EmailPolicyOptional, EffectiveEmailPolicy(InstanceTypeSelfHosted, ""))
	assert.Equal(t, EmailPolicyDisabled, EffectiveEmailPolicy(InstanceTypeSelfHosted, EmailPolicyDisabled))

	assert.Equal(t, AgePolicyEnabled, EffectiveAgePolicy(InstanceTypeSaaS, ""))
	assert.Equal(t, AgePolicyEnabled, EffectiveAgePolicy(InstanceTypeSaaS, AgePolicyDisabled))
	assert.Equal(t, AgePolicyDisabled, EffectiveAgePolicy(InstanceTypeSelfHosted, ""))
	assert.Equal(t, AgePolicyEnabled, EffectiveAgePolicy(InstanceTypeSelfHosted, AgePolicyEnabled))
}

func TestValidateProductionEmailAndAgePolicies(t *testing.T) {
	// SaaS rejects optional/disabled email and disabled age.
	cfg := validProductionConfig()
	cfg.EmailPolicy = EmailPolicyOptional
	require.ErrorContains(t, cfg.validate(), "EMAIL_POLICY must be required on SaaS")

	cfg = validProductionConfig()
	cfg.AgePolicy = AgePolicyDisabled
	require.ErrorContains(t, cfg.validate(), "AGE_POLICY must be enabled on SaaS")

	// Self-hosted allows empty SMTP_HOST only when EMAIL_POLICY=disabled.
	cfg = validProductionConfig()
	cfg.InstanceType = InstanceTypeSelfHosted
	cfg.CloudflareR2 = CloudflareR2Config{}
	cfg.FeedbackScreenshotR2 = CloudflareR2Config{}
	cfg.RequireMFAAtSignup = false
	cfg.SMTPHost = ""
	cfg.EmailPolicy = EmailPolicyOptional
	require.ErrorContains(t, cfg.validate(), "SMTP_HOST must be set in production")

	cfg.EmailPolicy = EmailPolicyDisabled
	cfg.AgePolicy = AgePolicyDisabled
	require.NoError(t, cfg.validate())

	// Invalid policy values rejected in production.
	cfg = validProductionConfig()
	cfg.InstanceType = InstanceTypeSelfHosted
	cfg.CloudflareR2 = CloudflareR2Config{}
	cfg.FeedbackScreenshotR2 = CloudflareR2Config{}
	cfg.RequireMFAAtSignup = false
	cfg.EmailPolicy = "bogus"
	require.ErrorContains(t, cfg.validate(), "EMAIL_POLICY must be one of required, optional, or disabled.")

	cfg.EmailPolicy = EmailPolicyDisabled
	cfg.AgePolicy = "bogus"
	require.ErrorContains(t, cfg.validate(), "AGE_POLICY must be enabled or disabled.")
}

func TestLocalRecoveryModes(t *testing.T) {
	assert.Equal(t, []string{"recovery_key", "trusted_device", "admin_token"}, LocalRecoveryModes(true, EmailPolicyDisabled))
	assert.Equal(t, []string{"recovery_key", "trusted_device"}, LocalRecoveryModes(false, EmailPolicyDisabled))
	assert.Equal(t, []string{"email", "recovery_key", "trusted_device", "admin_token"}, LocalRecoveryModes(true, EmailPolicyOptional))
	assert.Equal(t, []string{"email", "recovery_key", "trusted_device"}, LocalRecoveryModes(false, EmailPolicyOptional))
	assert.Equal(t, []string{"email", "recovery_key", "trusted_device"}, LocalRecoveryModes(true, EmailPolicyRequired))
	assert.Equal(t, []string{"email", "recovery_key", "trusted_device"}, LocalRecoveryModes(false, EmailPolicyRequired))
}
