package config

import (
	"fmt"
	"strings"
)

const (
	defaultSaaSTermsURL         = "https://concordvoice.com/terms"
	defaultSaaSPrivacyPolicyURL = "https://concordvoice.com/privacy-policy"
)

func loadRequireMFAAtSignup(lookup func(string) (string, bool), instanceType string) (bool, error) {
	raw, present := lookup("REQUIRE_MFA_AT_SIGNUP")
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if !present || trimmed == "" {
		return !IsSelfHostedInstance(instanceType), nil
	}
	switch trimmed {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("REQUIRE_MFA_AT_SIGNUP must be true or false")
	}
}

func loadLegalPolicyURLs(lookup func(string) (string, bool), instanceType string) (termsURL, privacyURL string, err error) {
	rawTerms, _ := lookup("TERMS_URL")
	rawPrivacy, _ := lookup("PRIVACY_POLICY_URL")
	termsURL = strings.TrimSpace(rawTerms)
	privacyURL = strings.TrimSpace(rawPrivacy)

	if !IsSelfHostedInstance(instanceType) {
		if termsURL == "" {
			termsURL = defaultSaaSTermsURL
		}
		if privacyURL == "" {
			privacyURL = defaultSaaSPrivacyPolicyURL
		}
	}
	if termsURL != "" {
		if err := validatePublicHTTPSURL("TERMS_URL", termsURL); err != nil {
			return "", "", err
		}
	}
	if privacyURL != "" {
		if err := validatePublicHTTPSURL("PRIVACY_POLICY_URL", privacyURL); err != nil {
			return "", "", err
		}
	}
	return termsURL, privacyURL, nil
}
