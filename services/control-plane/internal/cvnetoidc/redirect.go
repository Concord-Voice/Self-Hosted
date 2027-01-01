package cvnetoidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	// RedirectPolicyLoopbackOnly restricts redirects to RFC 8252 loopback URLs.
	RedirectPolicyLoopbackOnly = "loopback_only"
	// RedirectPolicyExplicit restricts redirects to exact registered URIs.
	RedirectPolicyExplicit = "explicit"
)

var (
	pkceS256ChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	pkceVerifierRe      = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	noncePatternRe      = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)
)

// ValidateLoopbackRedirectStrict enforces RFC 8252 §7.3 loopback redirects
// with an explicit unprivileged port (1024..65535) and exact /oauth/callback
// path. Rejects localhost, IPv6/IPv4-mapped literals, userinfo, query, and
// fragments.
func ValidateLoopbackRedirectStrict(raw string) error {
	if raw == "" {
		return fmt.Errorf("redirect_uri is required")
	}
	if hasControlOrBidi(raw) {
		return fmt.Errorf("redirect_uri contains forbidden characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid redirect_uri")
	}
	if u.Scheme != "http" {
		return fmt.Errorf("loopback redirect_uri must use http scheme")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("loopback redirect_uri must not contain userinfo, query, or fragment")
	}
	if u.Hostname() != "127.0.0.1" {
		return fmt.Errorf("loopback redirect_uri host must be 127.0.0.1")
	}
	portStr := u.Port()
	port, convErr := strconv.Atoi(portStr)
	if convErr != nil || port < 1024 || port > 65535 {
		return fmt.Errorf("loopback redirect_uri port must be between 1024 and 65535")
	}
	if u.Path != "/oauth/callback" || u.RawPath != "" {
		return fmt.Errorf("loopback redirect_uri path must be /oauth/callback")
	}
	return nil
}

// ValidateExplicitRedirectURI validates a registered exact redirect URI.
func ValidateExplicitRedirectURI(raw string) error {
	if raw == "" || hasControlOrBidi(raw) || strings.Contains(raw, "*") {
		return fmt.Errorf("explicit redirect_uri is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("explicit redirect_uri must be an absolute URL")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("explicit redirect_uri must use https scheme")
	}
	if u.User != nil || u.Fragment != "" || u.RawPath != "" ||
		strings.Contains(u.Path, "..") || strings.Contains(strings.ToLower(raw), "%2e") {
		return fmt.Errorf("explicit redirect_uri must not contain userinfo, fragment, or dot segments")
	}
	return nil
}

// ValidateClientRedirect verifies redirectURI against the client's policy.
func ValidateClientRedirect(client *Client, redirectURI string) error {
	if client == nil {
		return fmt.Errorf("client is required")
	}
	switch client.RedirectPolicy {
	case RedirectPolicyLoopbackOnly:
		return ValidateLoopbackRedirectStrict(redirectURI)
	case RedirectPolicyExplicit:
		for _, allowed := range client.AllowedRedirectURIs {
			if subtle.ConstantTimeCompare([]byte(allowed), []byte(redirectURI)) == 1 {
				return nil
			}
		}
		return fmt.Errorf("redirect_uri is not registered for client")
	default:
		return fmt.Errorf("unsupported redirect policy")
	}
}

// ValidateServiceOriginMetadata validates a relying service's origin string as
// consent/audit metadata only. CVNet NEVER dials service_origin, so private,
// LAN, Tailscale, and IP literals are permitted.
func ValidateServiceOriginMetadata(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 255 || hasControlOrBidi(trimmed) {
		return fmt.Errorf("service_origin must be 1..255 printable characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fmt.Errorf("service_origin must be an absolute URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("service_origin must use http or https scheme")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("service_origin must not contain userinfo, query, or fragment")
	}
	return nil
}

// ValidateDisplayName rejects empty, oversized, control, or bidi-override text.
func ValidateDisplayName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 80 || hasControlOrBidi(trimmed) {
		return fmt.Errorf("display_name must be 1..80 printable characters")
	}
	return nil
}

// ValidatePKCEChallenge verifies an RFC 7636 S256 code_challenge (43 base64url chars).
func ValidatePKCEChallenge(challenge string) bool {
	return pkceS256ChallengeRe.MatchString(challenge)
}

// ValidateNonce verifies a caller-supplied OIDC nonce (43..128 base64url chars).
func ValidateNonce(nonce string) bool {
	return noncePatternRe.MatchString(nonce)
}

// VerifyPKCEVerifier checks a raw code_verifier against an S256 code_challenge
// using constant-time comparison.
func VerifyPKCEVerifier(verifier, expectedChallenge string) bool {
	if !pkceVerifierRe.MatchString(verifier) || !ValidatePKCEChallenge(expectedChallenge) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(expectedChallenge)) == 1
}

func hasControlOrBidi(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u202A' || r == '\u202B' || r == '\u202C' ||
			r == '\u202D' || r == '\u202E' || r == '\u2066' || r == '\u2067' ||
			r == '\u2068' || r == '\u2069' {
			return true
		}
	}
	return false
}
