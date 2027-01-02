// Package vanityinvite validates, normalizes, and filters custom server vanity
// invite slugs against grammar, anti-squatting, and profanity/slur policies.
package vanityinvite

import "strings"

// Slug length bounds enforced across SQL, control plane, edge Worker, and clients.
const (
	MinSlugLen = 3
	MaxSlugLen = 32
)

// Machine-readable error codes returned inside ValidationError.
const (
	CodeInvalidSlug    = "invalid_vanity_slug"
	CodeReservedSlug   = "vanity_slug_reserved"
	CodeDisallowedSlug = "vanity_slug_disallowed"
)

// ValidationError describes a vanity slug validation failure with a stable
// machine-readable API error code.
type ValidationError struct {
	Code    string
	Message string
}

// Error implements the error interface.
func (e *ValidationError) Error() string {
	return e.Message
}

// NormalizeLookup canonicalizes a resolution-time vanity identifier to lowercase.
func NormalizeLookup(raw string) string {
	return strings.ToLower(raw)
}

// IsValidLookupSlug reports whether raw matches the resolution-time vanity
// slug grammar (case-insensitive ASCII alphanumeric and single internal hyphens,
// 3..32 chars, no leading/trailing hyphen, no consecutive "--").
func IsValidLookupSlug(raw string) bool {
	if len(raw) < MinSlugLen || len(raw) > MaxSlugLen || !isASCIIAlphaNumHyphen(raw) {
		return false
	}
	return hasValidSlugChars(strings.ToLower(raw))
}

// ValidateOptions configures optional bypasses for vanity slug validation.
// Grammar, structural/route-colliding slugs, and profanity/slurs are always enforced.
type ValidateOptions struct {
	// SkipBrandReserved skips brand/authority reserved-word and proximity checks
	// for servers explicitly listed in server_reserved_term_allowlist.
	SkipBrandReserved bool
}

// ValidateSlug normalizes a management-API vanity slug (lowercasing ASCII
// uppercase without silent whitespace trimming) and enforces grammar,
// anti-squatting, and profanity/slur policies.
func ValidateSlug(raw string) (string, error) {
	return ValidateSlugWithOptions(raw, ValidateOptions{})
}

// ValidateSlugWithOptions normalizes and validates a vanity slug with optional
// brand/authority bypass while always enforcing grammar, structural slugs,
// and profanity/slur checks.
func ValidateSlugWithOptions(raw string, opts ValidateOptions) (string, error) {
	if len(raw) < MinSlugLen || len(raw) > MaxSlugLen || !isASCIIAlphaNumHyphen(raw) {
		return "", &ValidationError{
			Code:    CodeInvalidSlug,
			Message: "Custom invite link must be 3-32 characters using letters, numbers, and single hyphens",
		}
	}
	slug := strings.ToLower(raw)
	if !hasValidSlugChars(slug) {
		return "", &ValidationError{
			Code:    CodeInvalidSlug,
			Message: "Custom invite link must be 3-32 characters using letters, numbers, and single hyphens",
		}
	}
	if isStructuralReserved(slug) || (!opts.SkipBrandReserved && isBrandOrAuthorityReserved(slug)) {
		return "", &ValidationError{
			Code:    CodeReservedSlug,
			Message: "This custom invite link is reserved",
		}
	}
	if isDisallowedContent(slug) {
		return "", &ValidationError{
			Code:    CodeDisallowedSlug,
			Message: "This custom invite link is not allowed",
		}
	}
	return slug, nil
}

func isASCIIAlphaNumHyphen(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func hasValidSlugChars(slug string) bool {
	prevHyphen := false
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlnum {
			prevHyphen = false
			continue
		}
		if c != '-' || i == 0 || i == len(slug)-1 || prevHyphen {
			return false
		}
		prevHyphen = true
	}
	return true
}
