package serviceinvites

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"github.com/google/uuid"
)

const (
	// CodePrefix is the versioned envelope prefix, disjoint from community/friend/redemption codes.
	CodePrefix = "cvsi1"
	// SecretBytes provides 192 bits of CSPRNG entropy (strictly above the 128-bit floor).
	SecretBytes = 24

	kindTagMember         = "m"
	kindTagOwnerBootstrap = "o"
	digestDomain          = "concord-service-invite-v1"
	hintAlphabet          = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	hintLength            = 8
)

// ParsedCode holds the validated components of a structured service invite code.
type ParsedCode struct {
	Kind      InviteKind
	ServiceID uuid.UUID
	RawSecret []byte
	Digest    []byte
}

// GenerateCode mints a new CSPRNG-backed invite code bound to serviceID and kind.
// It returns the full plaintext code (display once, never log) and its SHA-256 digest.
func GenerateCode(serviceID uuid.UUID, kind InviteKind) (code string, digest []byte, err error) {
	if serviceID == uuid.Nil {
		return "", nil, ErrInvalidRequest
	}
	tag, ok := kindToTag(kind)
	if !ok {
		return "", nil, ErrInvalidRequest
	}
	secret := make([]byte, SecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(secret)
	code = CodePrefix + "." + tag + "." + serviceID.String() + "." + encoded
	digest = ComputeDigest(serviceID, kind, secret)
	return code, digest, nil
}

// ParseCode strictly validates the versioned envelope, canonical UUID, and
// canonical base64url secret encoding, rejecting any cross-service or malformed input.
func ParseCode(raw string, expectedServiceID uuid.UUID) (*ParsedCode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInviteRequired
	}
	if expectedServiceID == uuid.Nil {
		return nil, ErrInvalidInvite
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 4 || parts[0] != CodePrefix {
		return nil, ErrInvalidInvite
	}
	kind, ok := tagToKind(parts[1])
	if !ok {
		return nil, ErrInvalidInvite
	}
	svcID, err := uuid.Parse(parts[2])
	if err != nil || svcID.String() != parts[2] || svcID != expectedServiceID {
		return nil, ErrInvalidInvite
	}
	secret, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(secret) != SecretBytes {
		return nil, ErrInvalidInvite
	}
	// Canonical round-trip prevents non-zero trailing padding bits from aliasing one secret.
	if base64.RawURLEncoding.EncodeToString(secret) != parts[3] {
		return nil, ErrInvalidInvite
	}
	return &ParsedCode{
		Kind:      kind,
		ServiceID: svcID,
		RawSecret: secret,
		Digest:    ComputeDigest(svcID, kind, secret),
	}, nil
}

// ComputeDigest computes the domain-separated SHA-256 digest binding service ID, kind, and secret.
func ComputeDigest(serviceID uuid.UUID, kind InviteKind, rawSecret []byte) []byte {
	h := sha256.New()
	h.Write([]byte(digestDomain))
	h.Write([]byte{0})
	h.Write([]byte(serviceID.String()))
	h.Write([]byte{0})
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write(rawSecret)
	return h.Sum(nil)
}

// VerifyDigest compares two digests in constant time.
func VerifyDigest(stored, computed []byte) bool {
	if len(stored) != sha256.Size || len(computed) != sha256.Size {
		return false
	}
	return subtle.ConstantTimeCompare(stored, computed) == 1
}

// OwnerDigest hashes a domain-separated reservation owner identifier (e.g. pending ID or SSO state).
func OwnerDigest(namespace string, parts ...string) []byte {
	h := sha256.New()
	h.Write([]byte(namespace))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return h.Sum(nil)
}

// GenerateCodeHint generates an independent non-secret display handle for operator UIs.
// It is never derived from the invite secret or digest.
func GenerateCodeHint() (string, error) {
	buf := make([]byte, hintLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, hintLength)
	for i, b := range buf {
		out[i] = hintAlphabet[int(b)%len(hintAlphabet)]
	}
	return string(out), nil
}

func kindToTag(kind InviteKind) (string, bool) {
	switch kind {
	case KindMember:
		return kindTagMember, true
	case KindOwnerBootstrap:
		return kindTagOwnerBootstrap, true
	default:
		return "", false
	}
}

func tagToKind(tag string) (InviteKind, bool) {
	switch tag {
	case kindTagMember:
		return KindMember, true
	case kindTagOwnerBootstrap:
		return KindOwnerBootstrap, true
	default:
		return "", false
	}
}
