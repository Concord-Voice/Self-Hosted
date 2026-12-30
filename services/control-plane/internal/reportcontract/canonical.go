// Package reportcontract defines the shared wire enums, canonical signing forms
// (report/v1 and msg-digest/v1), RSA-PSS verification, timestamp freshness
// checks, and fail-closed self-hosted disabled handler for content reporting.
//
// Standalone self-hosted deployments ship zero Trust & Safety secrets, tables,
// or remote-enable flags: they always mount NewDisabledHandler and advertise
// features.contentReportingSupported as false.
package reportcontract

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	// CanonicalVersion is the only canonical signing-form version defined by
	// this contract. It is authenticated inside the signed bytes.
	CanonicalVersion = 1
	// MaxMessageDigests bounds the number of initiation-time message digests
	// carried inside a single report/v1 envelope.
	MaxMessageDigests = 50
	// MaxScreenshotDigests bounds the number of screenshot digests bound to a
	// single report/v1 envelope.
	MaxScreenshotDigests = 4
	// CreatedAtLayout is the strict RFC3339 UTC format required for msg-digest/v1.
	CreatedAtLayout = "2006-01-02T15:04:05Z"
)

// Validation sentinel errors. Handlers collapse these to a single coarse HTTP
// 400 response so wire responses never act as field-level validation oracles.
var (
	ErrBadCanonicalVer  = errors.New("unsupported canonical_version")
	ErrBadReporterID    = errors.New("invalid reporter_id")
	ErrBadContextType   = errors.New("invalid context_type")
	ErrBadContextID     = errors.New("invalid context_id")
	ErrBadTargetUserID  = errors.New("invalid target_user_id")
	ErrBadCategory      = errors.New("invalid category")
	ErrBadNonce         = errors.New("invalid nonce")
	ErrBadTimestamp     = errors.New("invalid timestamp")
	ErrBadKeyVersion    = errors.New("invalid key_version")
	ErrBadClientVersion = errors.New("invalid client_version")
	ErrBadDigestList    = errors.New("invalid digest list")
	ErrBadMessageID     = errors.New("invalid message_id")
	ErrBadAuthorID      = errors.New("invalid author_id")
	ErrBadCreatedAt     = errors.New("invalid created_at")
	ErrBadPlaintext     = errors.New("invalid plaintext")
)

// ContextType identifies the reported surface.
type ContextType string

// ContextType values enumerating the supported reporting surfaces.
const (
	ContextChannel ContextType = "channel"
	ContextDM      ContextType = "dm"
	ContextUser    ContextType = "user"
	ContextServer  ContextType = "server"
)

// Valid reports whether c is a member of the closed ContextType enum.
func (c ContextType) Valid() bool {
	switch c {
	case ContextChannel, ContextDM, ContextUser, ContextServer:
		return true
	default:
		return false
	}
}

// Category identifies the closed policy-violation category enum.
type Category string

// Category values enumerating the supported policy-violation categories.
const (
	CategoryNSFWLabelingFailure         Category = "nsfw_labeling_failure"
	CategoryCSAM                        Category = "csam"
	CategoryChildExploitationGrooming   Category = "child_exploitation_grooming"
	CategoryNonConsensualIntimate       Category = "non_consensual_intimate_imagery"
	CategoryHumanTrafficking            Category = "human_trafficking"
	CategoryTerrorismViolentExtremism   Category = "terrorism_violent_extremism"
	CategoryCredibleThreatViolence      Category = "credible_threat_violence"
	CategoryIllegalServicesMarkets      Category = "illegal_services_markets"
	CategoryHarassment                  Category = "harassment"
	CategoryHateSpeech                  Category = "hate_speech"
	CategoryDoxxing                     Category = "doxxing"
	CategoryImpersonation               Category = "impersonation"
	CategorySpamAutomation              Category = "spam_automation"
)

// Valid reports whether c is a member of the closed Category enum.
func (c Category) Valid() bool {
	switch c {
	case CategoryNSFWLabelingFailure,
		CategoryCSAM,
		CategoryChildExploitationGrooming,
		CategoryNonConsensualIntimate,
		CategoryHumanTrafficking,
		CategoryTerrorismViolentExtremism,
		CategoryCredibleThreatViolence,
		CategoryIllegalServicesMarkets,
		CategoryHarassment,
		CategoryHateSpeech,
		CategoryDoxxing,
		CategoryImpersonation,
		CategorySpamAutomation:
		return true
	default:
		return false
	}
}

var (
	// reHex64 matches exactly 64 lowercase hexadecimal chars (32 bytes).
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// reClientV enforces the strict 1..32 char allowlist [0-9A-Za-z.+\-].
	reClientV = regexp.MustCompile(`^[0-9A-Za-z.+\-]{1,32}$`)
)

func isLowerUUID(s string) bool {
	if s == "" || s != strings.ToLower(s) {
		return false
	}
	parsed, err := uuid.Parse(s)
	return err == nil && parsed.String() == s
}

// MessageEvidence represents the initiation-time snapshot of a single decrypted
// message. A SHA-256 digest over its canonical representation detects changes to
// the bytes after hashing and binds to server-verified message metadata. It does
// not establish authorship or rule out changes made before hashing under shared
// E2EE channel keys.
type MessageEvidence struct {
	MessageID  string `json:"message_id"`
	AuthorID   string `json:"author_id"`
	CreatedAt  string `json:"created_at"`
	KeyVersion int    `json:"key_version"`
	Plaintext  string `json:"plaintext"`
}

// Validate checks MessageEvidence fields against the msg-digest/v1 contract.
func (m MessageEvidence) Validate() error {
	if !isLowerUUID(m.MessageID) {
		return ErrBadMessageID
	}
	if !isLowerUUID(m.AuthorID) {
		return ErrBadAuthorID
	}
	parsed, err := time.Parse(CreatedAtLayout, m.CreatedAt)
	if err != nil || parsed.UTC().Format(CreatedAtLayout) != m.CreatedAt {
		return ErrBadCreatedAt
	}
	if m.KeyVersion <= 0 {
		return ErrBadKeyVersion
	}
	if !utf8.ValidString(m.Plaintext) {
		return ErrBadPlaintext
	}
	return nil
}

// CanonicalMessageDigestBytes builds the ASCII '\n'-joined msg-digest/v1 byte
// string (no trailing newline):
//
//	msg-digest/v1\n<message_id>\n<author_id>\n<created_at_rfc3339utc>\n<key_version>\n<sha256_hex(utf8_plaintext)>
func (m MessageEvidence) CanonicalMessageDigestBytes() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	textSum := sha256.Sum256([]byte(m.Plaintext))
	var b strings.Builder
	b.WriteString("msg-digest/v1\n")
	b.WriteString(m.MessageID)
	b.WriteByte('\n')
	b.WriteString(m.AuthorID)
	b.WriteByte('\n')
	b.WriteString(m.CreatedAt)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "%d\n", m.KeyVersion)
	b.WriteString(hex.EncodeToString(textSum[:]))
	return []byte(b.String()), nil
}

// ComputeMessageDigest returns the lowercase hex SHA-256 digest of
// CanonicalMessageDigestBytes.
func (m MessageEvidence) ComputeMessageDigest() (string, error) {
	canonical, err := m.CanonicalMessageDigestBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// DigestRef pairs a canonical lowercase UUID (message_id or screenshot object_id)
// with its lowercase 64-hex SHA-256 digest.
type DigestRef struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// Envelope is the signed core of a report/v1 submission. ReporterID is always
// populated from the authenticated request context, never from the request body.
type Envelope struct {
	CanonicalVersion  int         `json:"canonical_version"`
	ReporterID        string      `json:"reporter_id"`
	ContextType       ContextType `json:"context_type"`
	ContextID         string      `json:"context_id"`
	TargetUserID      string      `json:"target_user_id,omitempty"`
	Category          Category    `json:"category"`
	Nonce             string      `json:"nonce"`
	Timestamp         int64       `json:"timestamp"`
	KeyVersion        int         `json:"key_version"`
	ClientVersion     string      `json:"client_version"`
	MessageDigests    []DigestRef `json:"message_digests,omitempty"`
	ScreenshotDigests []DigestRef `json:"screenshot_digests,omitempty"`
}

func validateDigestList(refs []DigestRef, maxCount int) error {
	if len(refs) > maxCount {
		return ErrBadDigestList
	}
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if !isLowerUUID(ref.ID) || !reHex64.MatchString(ref.SHA256) {
			return ErrBadDigestList
		}
		if _, dup := seen[ref.ID]; dup {
			return ErrBadDigestList
		}
		seen[ref.ID] = struct{}{}
	}
	return nil
}

// Validate enforces the report/v1 charset, enum, UUID, and cardinality contract.
func (e Envelope) Validate() error {
	if e.CanonicalVersion != CanonicalVersion {
		return ErrBadCanonicalVer
	}
	if !isLowerUUID(e.ReporterID) {
		return ErrBadReporterID
	}
	if !e.ContextType.Valid() {
		return ErrBadContextType
	}
	if !isLowerUUID(e.ContextID) {
		return ErrBadContextID
	}
	if e.TargetUserID != "" && !isLowerUUID(e.TargetUserID) {
		return ErrBadTargetUserID
	}
	if !e.Category.Valid() {
		return ErrBadCategory
	}
	if !reHex64.MatchString(e.Nonce) {
		return ErrBadNonce
	}
	if e.Timestamp <= 0 {
		return ErrBadTimestamp
	}
	if e.KeyVersion <= 0 {
		return ErrBadKeyVersion
	}
	if !reClientV.MatchString(e.ClientVersion) {
		return ErrBadClientVersion
	}
	if err := validateDigestList(e.MessageDigests, MaxMessageDigests); err != nil {
		return err
	}
	return validateDigestList(e.ScreenshotDigests, MaxScreenshotDigests)
}

func formatSortedDigests(refs []DigestRef) string {
	if len(refs) == 0 {
		return "none"
	}
	cp := make([]DigestRef, len(refs))
	copy(cp, refs)
	slices.SortFunc(cp, func(a, b DigestRef) int {
		return strings.Compare(a.ID, b.ID)
	})
	var b strings.Builder
	for i, ref := range cp {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(ref.ID)
		b.WriteByte(':')
		b.WriteString(ref.SHA256)
	}
	return b.String()
}

// CanonicalBytes validates e and builds the fixed-field ASCII '\n'-joined
// report/v1 signing bytes with no trailing newline. Caller slices are never
// mutated.
func (e Envelope) CanonicalBytes() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	target := e.TargetUserID
	if target == "" {
		target = "none"
	}
	var b strings.Builder
	b.WriteString("report/v1\n")
	fmt.Fprintf(&b, "canonical_version=%d\n", e.CanonicalVersion)
	fmt.Fprintf(&b, "reporter_id=%s\n", e.ReporterID)
	fmt.Fprintf(&b, "context_type=%s\n", e.ContextType)
	fmt.Fprintf(&b, "context_id=%s\n", e.ContextID)
	fmt.Fprintf(&b, "target_user_id=%s\n", target)
	fmt.Fprintf(&b, "category=%s\n", e.Category)
	fmt.Fprintf(&b, "nonce=%s\n", e.Nonce)
	fmt.Fprintf(&b, "timestamp=%d\n", e.Timestamp)
	fmt.Fprintf(&b, "key_version=%d\n", e.KeyVersion)
	fmt.Fprintf(&b, "client_version=%s\n", e.ClientVersion)
	fmt.Fprintf(&b, "message_digests=%s\n", formatSortedDigests(e.MessageDigests))
	fmt.Fprintf(&b, "screenshot_digests=%s", formatSortedDigests(e.ScreenshotDigests))
	return []byte(b.String()), nil
}
