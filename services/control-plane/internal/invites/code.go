// Package invites provides handlers for managing server invite codes.
package invites

import (
	"crypto/rand"
	"math/big"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/vanityinvite"
)

// charset excludes ambiguous characters (I, l, O, 0, 1) for readability
const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"

// GenerateCode creates a cryptographically random 8-character invite code.
func GenerateCode() (string, error) {
	code := make([]byte, 8)
	for i := range code {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", err
		}
		code[i] = charset[n.Int64()]
	}
	return string(code), nil
}

// IsValidCode reports whether code matches the public invite-code shape.
func IsValidCode(code string) bool {
	if len(code) != 8 {
		return false
	}
	for _, ch := range code {
		found := false
		for _, allowed := range charset {
			if ch == allowed {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// IsValidServerInviteIdentifier reports whether code is either a random 8-char
// invite code or a syntactically valid vanity invite slug.
func IsValidServerInviteIdentifier(code string) bool {
	return IsValidCode(code) || vanityinvite.IsValidLookupSlug(code)
}
