package config

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// ValidateAgeLevel2VerifierURL validates the optional AGE_LEVEL2_VERIFIER_URL
// setting. An empty value is valid and selects fail-closed Level-2 blocking.
// Non-empty values must be printable ASCII public HTTPS URLs with no userinfo,
// no fragment, an ASCII FQDN (not localhost, .local, .internal, or an IP literal).
func ValidateAgeLevel2VerifierURL(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if !isPrintableASCII(cleaned) || strings.ContainsRune(cleaned, '\\') {
		return "", errors.New("AGE_LEVEL2_VERIFIER_URL must contain only printable ASCII characters with no whitespace or backslashes")
	}
	parsed, err := url.Parse(cleaned)
	if err != nil {
		return "", errors.New("AGE_LEVEL2_VERIFIER_URL is not a valid URL")
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", errors.New("AGE_LEVEL2_VERIFIER_URL must use the https scheme")
	}
	if parsed.User != nil {
		return "", errors.New("AGE_LEVEL2_VERIFIER_URL must not contain userinfo")
	}
	if parsed.Fragment != "" {
		return "", errors.New("AGE_LEVEL2_VERIFIER_URL must not contain a fragment")
	}
	host := strings.ToLower(parsed.Hostname())
	if !isPublicFQDN(host) {
		return "", errors.New("AGE_LEVEL2_VERIFIER_URL must use a public fully qualified domain name")
	}
	return cleaned, nil
}

func isPrintableASCII(s string) bool {
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func isPublicFQDN(host string) bool {
	if host == "" || !strings.Contains(host, ".") {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if lastLabel := host[strings.LastIndexByte(host, '.')+1:]; isNumericLabel(lastLabel) {
		return false
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") {
		return false
	}
	return true
}

func isNumericLabel(label string) bool {
	if label == "" {
		return true
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	for i := range len(label) {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}
