// Package servicecodes implements versioned, typed, service-bound envelopes for
// community invites (cvci1) and friend codes (cvfc1), while keeping service
// admission invites (cvsi1) disjoint and supporting legacy bare codes during
// migration (Self-Hosted#114).
//
// Format:
//   - Service admission invite (#115): cvsi1.<m|o>.<serviceUUID>.<b64url(24B)>
//   - Community invite (#114):         cvci1.<serviceUUID>.<8-char-or-vanity>
//   - Friend code (#114):              cvfc1.<serviceUUID>.<8-char>
//   - Legacy bare code:                <8-char-or-vanity> (community) | <8-char> (friend)
package servicecodes

import (
	"errors"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/vanityinvite"
	"github.com/google/uuid"
)

const (
	// KindServiceInvite identifies a service admission invite (#115).
	KindServiceInvite = "service_invite"
	// KindCommunityInvite identifies a community/server invite (#114).
	KindCommunityInvite = "community_invite"
	// KindFriendCode identifies a friend code (#114).
	KindFriendCode = "friend_code"

	// PrefixServiceInvite is the versioned envelope prefix for service admission invites.
	PrefixServiceInvite = "cvsi1"
	// PrefixCommunityInvite is the versioned envelope prefix for community invites.
	PrefixCommunityInvite = "cvci1"
	// PrefixFriendCode is the versioned envelope prefix for friend codes.
	PrefixFriendCode = "cvfc1"

	// maxCodeLength bounds parsing cost on untrusted input.
	maxCodeLength = 128

	// eightCharAlphabet excludes ambiguous characters (I, l, O, 0, 1).
	eightCharAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
	eightCharLength   = 8
)

var (
	// ErrKindMismatch is returned when a structured code carries a different code kind.
	ErrKindMismatch = errors.New("servicecodes: code kind mismatch")
	// ErrIssuerMismatch is returned when a structured code names a different service UUID.
	ErrIssuerMismatch = errors.New("servicecodes: code issuer mismatch")
	// ErrMalformedCode is returned when a code is empty, oversized, or syntactically invalid.
	ErrMalformedCode = errors.New("servicecodes: malformed code")
)

// IsValidEightCharCode reports whether code matches the 8-character ambiguity-stripped shape.
func IsValidEightCharCode(code string) bool {
	if len(code) != eightCharLength {
		return false
	}
	for i := 0; i < len(code); i++ {
		if !strings.ContainsRune(eightCharAlphabet, rune(code[i])) {
			return false
		}
	}
	return true
}

// IsValidCommunitySecret reports whether secret is a valid 8-char invite code or vanity slug.
func IsValidCommunitySecret(secret string) bool {
	return IsValidEightCharCode(secret) || vanityinvite.IsValidLookupSlug(secret)
}

// InspectKind returns the recognized code kind and whether raw uses a structured envelope.
func InspectKind(raw string) (kind string, structured bool) {
	trimmed := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(trimmed, PrefixServiceInvite+"."):
		return KindServiceInvite, true
	case strings.HasPrefix(trimmed, PrefixCommunityInvite+"."):
		return KindCommunityInvite, true
	case strings.HasPrefix(trimmed, PrefixFriendCode+"."):
		return KindFriendCode, true
	default:
		return "", false
	}
}

// FormatCommunityInvite wraps secret in a cvci1 envelope bound to serviceID.
func FormatCommunityInvite(serviceID uuid.UUID, secret string) (string, error) {
	if serviceID == uuid.Nil || !IsValidCommunitySecret(secret) {
		return "", ErrMalformedCode
	}
	return PrefixCommunityInvite + "." + serviceID.String() + "." + secret, nil
}

// FormatFriendCode wraps secret in a cvfc1 envelope bound to serviceID.
func FormatFriendCode(serviceID uuid.UUID, secret string) (string, error) {
	if serviceID == uuid.Nil || !IsValidEightCharCode(secret) {
		return "", ErrMalformedCode
	}
	return PrefixFriendCode + "." + serviceID.String() + "." + secret, nil
}

func hasUnknownStructuredPrefix(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "cv") {
		return false
	}
	dot := strings.IndexByte(trimmed, '.')
	return dot > 2 && dot <= 8
}

func parseStructured(
	raw string,
	expectedKind string,
	expectedPrefix string,
	expectedServiceID uuid.UUID,
	validateSecret func(string) bool,
) (secret string, structured bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxCodeLength {
		return "", false, ErrMalformedCode
	}

	kind, isStructured := InspectKind(trimmed)
	if isStructured {
		if kind != expectedKind {
			return "", true, ErrKindMismatch
		}
		parts := strings.Split(trimmed, ".")
		if len(parts) != 3 || parts[0] != expectedPrefix {
			return "", true, ErrMalformedCode
		}
		issuerID, parseErr := uuid.Parse(parts[1])
		if parseErr != nil || issuerID == uuid.Nil || issuerID.String() != parts[1] {
			return "", true, ErrMalformedCode
		}
		if !validateSecret(parts[2]) {
			return "", true, ErrMalformedCode
		}
		if expectedServiceID == uuid.Nil || issuerID != expectedServiceID {
			return "", true, ErrIssuerMismatch
		}
		return parts[2], true, nil
	}

	if hasUnknownStructuredPrefix(trimmed) {
		return "", false, ErrMalformedCode
	}
	if !validateSecret(trimmed) {
		return "", false, ErrMalformedCode
	}
	return trimmed, false, nil
}

// ParseCommunityInvite validates either a structured cvci1 envelope bound to
// expectedServiceID or a legacy bare community invite code / vanity slug.
func ParseCommunityInvite(raw string, expectedServiceID uuid.UUID) (secret string, structured bool, err error) {
	return parseStructured(raw, KindCommunityInvite, PrefixCommunityInvite, expectedServiceID, IsValidCommunitySecret)
}

// ParseFriendCode validates either a structured cvfc1 envelope bound to
// expectedServiceID or a legacy bare 8-character friend code.
func ParseFriendCode(raw string, expectedServiceID uuid.UUID) (secret string, structured bool, err error) {
	return parseStructured(raw, KindFriendCode, PrefixFriendCode, expectedServiceID, IsValidEightCharCode)
}
