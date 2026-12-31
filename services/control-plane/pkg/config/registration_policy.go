package config

import (
	"fmt"
	"strings"
)

const (
	// EmailPolicyRequired mandates a verified email address for registration, login, and recovery.
	EmailPolicyRequired = "required"
	// EmailPolicyOptional allows accounts with or without an email address on self-hosted deployments.
	EmailPolicyOptional = "optional"
	// EmailPolicyDisabled disables all email address collection and outbound SMTP on self-hosted deployments.
	EmailPolicyDisabled = "disabled"

	// AgePolicyEnabled enforces the platform age-verification policy and claim routes.
	AgePolicyEnabled = "enabled"
	// AgePolicyDisabled disables age-verification gating on self-hosted deployments.
	AgePolicyDisabled = "disabled"
)

func loadEmailPolicy(lookup func(string) (string, bool), instanceType string) (string, error) {
	raw, present := lookup("EMAIL_POLICY")
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if !present || trimmed == "" {
		if IsSelfHostedInstance(instanceType) {
			return EmailPolicyOptional, nil
		}
		return EmailPolicyRequired, nil
	}
	switch trimmed {
	case EmailPolicyRequired:
		return EmailPolicyRequired, nil
	case EmailPolicyOptional, EmailPolicyDisabled:
		if !IsSelfHostedInstance(instanceType) {
			return "", fmt.Errorf("EMAIL_POLICY must be %s on SaaS deployments", EmailPolicyRequired)
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("EMAIL_POLICY must be one of %s, %s, or %s", EmailPolicyRequired, EmailPolicyOptional, EmailPolicyDisabled)
	}
}

func loadAgePolicy(lookup func(string) (string, bool), instanceType string) (string, error) {
	raw, present := lookup("AGE_POLICY")
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if !present || trimmed == "" {
		if IsSelfHostedInstance(instanceType) {
			return AgePolicyDisabled, nil
		}
		return AgePolicyEnabled, nil
	}
	switch trimmed {
	case AgePolicyEnabled:
		return AgePolicyEnabled, nil
	case AgePolicyDisabled:
		if !IsSelfHostedInstance(instanceType) {
			return "", fmt.Errorf("AGE_POLICY must be %s on SaaS deployments", AgePolicyEnabled)
		}
		return AgePolicyDisabled, nil
	default:
		return "", fmt.Errorf("AGE_POLICY must be %s or %s", AgePolicyEnabled, AgePolicyDisabled)
	}
}

// EffectiveEmailPolicy returns the active email policy for instanceType,
// defaulting cleanly when a zero-value Config is constructed in tests.
func EffectiveEmailPolicy(instanceType, policy string) string {
	trimmed := strings.ToLower(strings.TrimSpace(policy))
	if !IsSelfHostedInstance(instanceType) {
		return EmailPolicyRequired
	}
	switch trimmed {
	case EmailPolicyRequired, EmailPolicyOptional, EmailPolicyDisabled:
		return trimmed
	default:
		return EmailPolicyOptional
	}
}

// EffectiveAgePolicy returns the active age policy for instanceType,
// defaulting cleanly when a zero-value Config is constructed in tests.
func EffectiveAgePolicy(instanceType, policy string) string {
	trimmed := strings.ToLower(strings.TrimSpace(policy))
	if !IsSelfHostedInstance(instanceType) {
		return AgePolicyEnabled
	}
	switch trimmed {
	case AgePolicyEnabled, AgePolicyDisabled:
		return trimmed
	default:
		return AgePolicyDisabled
	}
}

// LocalRecoveryModes returns the advertised recovery modes for the deployment's
// instance type and effective email policy.
func LocalRecoveryModes(selfHosted bool, emailPolicy string) []string {
	switch emailPolicy {
	case EmailPolicyDisabled:
		modes := []string{"recovery_key", "trusted_device"}
		if selfHosted {
			modes = append(modes, "admin_token")
		}
		return modes
	case EmailPolicyOptional:
		modes := []string{"email", "recovery_key", "trusted_device"}
		if selfHosted {
			modes = append(modes, "admin_token")
		}
		return modes
	default:
		return []string{"email", "recovery_key", "trusted_device"}
	}
}
