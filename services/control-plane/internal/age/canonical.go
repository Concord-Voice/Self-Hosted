// Package age implements the identity-blind age-verification server foundation
// (#1623, child A of epic #272) and the precedence / manual-resync layer (#61).
// It accepts a client-signed claim carrying only booleans (valid_age, nsfw_auth),
// a jurisdiction-obligation integer, and (in v2) provenance metadata, verifies the
// RSA-PSS signature against the user's registered key, enforces replay/freshness
// and Model A precedence, persists one record per user, and terminally disables
// the account on valid_age=false. No DOB, age value, jurisdiction name, or
// location is ever accepted or stored.
package age

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// CanonicalVersion is the v1 canonical signing-form version (child A).
	// It is authenticated inside the signed bytes ("age-claim/v1" + canonical_version),
	// so a v1<->v2 downgrade cannot be forced by an unsigned field.
	CanonicalVersion = 1
	// CanonicalVersionV2 is the v2 canonical signing-form version (#61), binding
	// claim_kind, obligation_sources, confidence, conflict_flag, and provenance.
	CanonicalVersionV2 = 2
	// SubHashDomain pins domain separation for SSO subject binding (shared with Desktop#50).
	SubHashDomain = "concord-age-assurance-sub/v1"
	// utcTimestampLayout enforces strict UTC RFC3339 seconds with no fractional seconds.
	utcTimestampLayout = "2006-01-02T15:04:05Z"
)

// ClaimKind distinguishes self-reported attestation from SSO-backed assurance.
type ClaimKind string

const (
	// ClaimKindAttestation is a user-provided claim (lowest precedence; includes all v1 claims).
	ClaimKindAttestation ClaimKind = "attestation"
	// ClaimKindAssurance is a provider-backed SSO age-API signal (authoritative tier).
	ClaimKindAssurance ClaimKind = "assurance"
)

// Allowed confidence levels (shared with Self-Hosted#60).
const (
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

// Allowed SSO age-assurance providers.
const (
	AssuranceProviderApple  = "apple"
	AssuranceProviderGoogle = "google"
)

// Claim-validation sentinel errors. They are intentionally coarse: the handler
// maps every one of them to a single HTTP 400 "malformed" code, so the wire
// response never reveals which field failed (no field-level validation oracle).
var (
	ErrBadUserID            = errors.New("invalid user_id")
	ErrBadObligation        = errors.New("jurisdiction_obligation out of range")
	ErrBadNonce             = errors.New("invalid nonce")
	ErrBadTimestamp         = errors.New("invalid timestamp")
	ErrBadKeyVersion        = errors.New("invalid key_version")
	ErrBadClientVersion     = errors.New("invalid client_version")
	ErrBadCanonicalVer      = errors.New("unsupported canonical_version")
	ErrInconsistentFlags    = errors.New("nsfw_auth cannot be true when valid_age is false")
	ErrBadClaimKind         = errors.New("invalid claim_kind")
	ErrBadConfidence        = errors.New("invalid confidence")
	ErrBadObligationSources = errors.New("invalid obligation_sources")
	ErrBadAssuranceFields   = errors.New("invalid assurance fields")
	ErrBadAttestationFields = errors.New("invalid attestation fields")
)

var (
	// nonce and assurance_sub_hash: exactly 64 lowercase-hex chars (= 32 bytes).
	reNonce64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// client_version: 1..32 ASCII chars from [0-9A-Za-z.+-]. Excludes '\n' and '='.
	reClientV = regexp.MustCompile(`^[0-9A-Za-z.+\-]{1,32}$`)
	// Strict UTC second-precision timestamp (matches 2026-01-02T03:04:05Z).
	reUTCTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	// Exact epic #44 obligation_sources enum allowlist.
	allowedObligationSources = map[string]struct{}{
		"app_store_signal":               {},
		"client":                         {},
		"conflict_declared_non_resident": {},
		"ip_geo":                         {},
		"payment":                        {},
		"sso":                            {},
		"user_declared":                  {},
	}
)

// Claim is the signed core of an age-verification claim (v1 or v2).
// v2 fields are ignored when CanonicalVersion == 1.
type Claim struct {
	CanonicalVersion       int
	UserID                 string
	ValidAge               bool
	NSFWAuth               bool
	JurisdictionObligation int
	ObligationSources      []string
	Confidence             string
	ConflictFlag           bool
	ClaimKind              ClaimKind
	AssuranceProvider      string
	AssuredDate            string
	AssuranceSubHash       string
	AttestationDate        string
	Nonce                  string
	Timestamp              int64
	KeyVersion             int
	ClientVersion          string
}

// ComputeAssuranceSubHash computes the domain-separated lowercase-hex SHA-256
// subject binding hash matching Desktop#50's subjectHash.ts:
// SHA-256("concord-age-assurance-sub/v1:" + provider + ":" + providerUserID).
func ComputeAssuranceSubHash(provider, providerUserID string) string {
	sum := sha256.Sum256([]byte(SubHashDomain + ":" + provider + ":" + providerUserID))
	return hex.EncodeToString(sum[:])
}

// SortedUniqueSources returns a non-nil ASCII-sorted copy of sources.
// Assumes sources has already passed validateObligationSources.
func SortedUniqueSources(sources []string) []string {
	if len(sources) == 0 {
		return []string{}
	}
	out := make([]string, len(sources))
	copy(out, sources)
	slices.Sort(out)
	return slices.Compact(out)
}

// Validate enforces the v1/v2 charset, range, and mutual-exclusion contract.
func (c Claim) Validate() error {
	if c.CanonicalVersion != CanonicalVersion && c.CanonicalVersion != CanonicalVersionV2 {
		return ErrBadCanonicalVer
	}
	if err := c.validateCore(); err != nil {
		return err
	}
	if c.CanonicalVersion == CanonicalVersionV2 {
		return c.validateV2()
	}
	return nil
}

func (c Claim) validateCore() error {
	parsed, err := uuid.Parse(c.UserID)
	if err != nil || parsed.String() != c.UserID {
		return ErrBadUserID
	}
	if !c.ValidAge && c.NSFWAuth {
		return ErrInconsistentFlags
	}
	if c.JurisdictionObligation < 0 || c.JurisdictionObligation > 2 {
		return ErrBadObligation
	}
	if !reNonce64.MatchString(c.Nonce) {
		return ErrBadNonce
	}
	if c.Timestamp <= 0 {
		return ErrBadTimestamp
	}
	if c.KeyVersion <= 0 {
		return ErrBadKeyVersion
	}
	if !reClientV.MatchString(c.ClientVersion) {
		return ErrBadClientVersion
	}
	return nil
}

func (c Claim) validateV2() error {
	if err := validateObligationSources(c.ObligationSources); err != nil {
		return err
	}
	if !isValidConfidence(c.Confidence) {
		return ErrBadConfidence
	}
	switch c.ClaimKind {
	case ClaimKindAssurance:
		return c.validateAssuranceFields()
	case ClaimKindAttestation:
		return c.validateAttestationFields()
	default:
		return ErrBadClaimKind
	}
}

func (c Claim) validateAssuranceFields() error {
	if c.AssuranceProvider != AssuranceProviderApple && c.AssuranceProvider != AssuranceProviderGoogle {
		return ErrBadAssuranceFields
	}
	if !isValidUTCTimestamp(c.AssuredDate) || !reNonce64.MatchString(c.AssuranceSubHash) || c.AttestationDate != "" {
		return ErrBadAssuranceFields
	}
	return nil
}

func (c Claim) validateAttestationFields() error {
	if !isValidUTCTimestamp(c.AttestationDate) {
		return ErrBadAttestationFields
	}
	if c.AssuranceProvider != "" || c.AssuredDate != "" || c.AssuranceSubHash != "" {
		return ErrBadAttestationFields
	}
	return nil
}

func validateObligationSources(sources []string) error {
	if len(sources) > len(allowedObligationSources) {
		return ErrBadObligationSources
	}
	seen := make(map[string]struct{}, len(sources))
	for _, s := range sources {
		if _, ok := allowedObligationSources[s]; !ok {
			return ErrBadObligationSources
		}
		if _, dup := seen[s]; dup {
			return ErrBadObligationSources
		}
		seen[s] = struct{}{}
	}
	return nil
}

func isValidConfidence(conf string) bool {
	return conf == ConfidenceLow || conf == ConfidenceMedium || conf == ConfidenceHigh
}

func isValidUTCTimestamp(raw string) bool {
	if !reUTCTimestamp.MatchString(raw) {
		return false
	}
	_, err := time.Parse(utcTimestampLayout, raw)
	return err == nil
}

// ParseClaimUTCDate parses a validated strict UTC timestamp string.
func ParseClaimUTCDate(raw string) (time.Time, error) {
	return time.Parse(utcTimestampLayout, raw)
}

// CanonicalBytes builds the fixed-field ASCII-only signing string, joined by '\n'
// with no trailing newline. v1 output is byte-identical to child A.
func (c Claim) CanonicalBytes() ([]byte, error) {
	switch c.CanonicalVersion {
	case CanonicalVersion:
		return c.canonicalBytesV1(), nil
	case CanonicalVersionV2:
		return c.canonicalBytesV2(), nil
	default:
		return nil, ErrBadCanonicalVer
	}
}

func (c Claim) canonicalBytesV1() []byte {
	var b strings.Builder
	b.WriteString("age-claim/v1\n")
	fmt.Fprintf(&b, "canonical_version=%d\n", c.CanonicalVersion)
	fmt.Fprintf(&b, "user_id=%s\n", c.UserID)
	fmt.Fprintf(&b, "valid_age=%t\n", c.ValidAge)
	fmt.Fprintf(&b, "nsfw_auth=%t\n", c.NSFWAuth)
	fmt.Fprintf(&b, "jurisdiction_obligation=%d\n", c.JurisdictionObligation)
	fmt.Fprintf(&b, "nonce=%s\n", c.Nonce)
	fmt.Fprintf(&b, "timestamp=%d\n", c.Timestamp)
	fmt.Fprintf(&b, "key_version=%d\n", c.KeyVersion)
	fmt.Fprintf(&b, "client_version=%s", c.ClientVersion)
	return []byte(b.String())
}

func (c Claim) canonicalBytesV2() []byte {
	sources := strings.Join(SortedUniqueSources(c.ObligationSources), ",")
	var b strings.Builder
	b.WriteString("age-claim/v2\n")
	fmt.Fprintf(&b, "canonical_version=%d\n", c.CanonicalVersion)
	fmt.Fprintf(&b, "user_id=%s\n", c.UserID)
	fmt.Fprintf(&b, "valid_age=%t\n", c.ValidAge)
	fmt.Fprintf(&b, "nsfw_auth=%t\n", c.NSFWAuth)
	fmt.Fprintf(&b, "jurisdiction_obligation=%d\n", c.JurisdictionObligation)
	fmt.Fprintf(&b, "obligation_sources=%s\n", sources)
	fmt.Fprintf(&b, "confidence=%s\n", c.Confidence)
	fmt.Fprintf(&b, "conflict_flag=%t\n", c.ConflictFlag)
	fmt.Fprintf(&b, "claim_kind=%s\n", c.ClaimKind)
	fmt.Fprintf(&b, "assurance_provider=%s\n", c.AssuranceProvider)
	fmt.Fprintf(&b, "assured_date=%s\n", c.AssuredDate)
	fmt.Fprintf(&b, "assurance_sub_hash=%s\n", c.AssuranceSubHash)
	fmt.Fprintf(&b, "attestation_date=%s\n", c.AttestationDate)
	fmt.Fprintf(&b, "nonce=%s\n", c.Nonce)
	fmt.Fprintf(&b, "timestamp=%d\n", c.Timestamp)
	fmt.Fprintf(&b, "key_version=%d\n", c.KeyVersion)
	fmt.Fprintf(&b, "client_version=%s", c.ClientVersion)
	return []byte(b.String())
}
