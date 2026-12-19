package entitlements

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/mediaproof"
	"github.com/google/uuid"
)

const (
	// NATSSubjectTierChanged is the core NATS broadcast subject for cross-replica
	// user tier-change fan-out and media-plane entitlement re-resolution.
	NATSSubjectTierChanged = "entitlements.tier_changed"

	// TierChangeEnvelopeSchema identifies the wire schema for tier-change fan-out.
	TierChangeEnvelopeSchema = "concord.entitlement-tier-change"

	// TierChangeEnvelopeVersion is the current wire schema version.
	TierChangeEnvelopeVersion = 1

	// TierChangeHMACPurpose domain-separates the tier-change NATS HMAC key from
	// all other internal proof keys derived from JWT_SECRET.
	TierChangeHMACPurpose = "concord/entitlement-tier-change/v1"

	// TierChangeProofVersion is the mediaproof signature prefix for tier-change events.
	TierChangeProofVersion = "v1"

	// TierChangeEnvelopeMaxBytes caps raw NATS payload bytes checked before JSON decoding.
	TierChangeEnvelopeMaxBytes = 1024

	tierChangeNonceBytes = 32
	tierChangeNonceHex   = tierChangeNonceBytes * 2
)

var (
	// ErrTierChangeEnvelopeTooLarge indicates a payload exceeding TierChangeEnvelopeMaxBytes.
	ErrTierChangeEnvelopeTooLarge = errors.New("tier change envelope too large")
	// ErrTierChangeEnvelopeInvalid indicates malformed JSON, bad schema, version, userId, changeVersion, or nonce, or invalid proof.
	ErrTierChangeEnvelopeInvalid = errors.New("tier change envelope invalid")
)

// TierChangeEnvelope is the HMAC-authenticated NATS wire message emitted on
// user tier mutations. It intentionally carries identity and monotonic change
// version only — never tier or capability grants.
type TierChangeEnvelope struct {
	Schema        string `json:"schema"`
	Version       int    `json:"version"`
	UserID        string `json:"userId"`
	ChangeVersion string `json:"changeVersion"`
	IsDowngrade   bool   `json:"isDowngrade"`
	Timestamp     string `json:"timestamp"`
	Nonce         string `json:"nonce"`
	Proof         string `json:"proof"`
}

// ParsedTierChangeEvent is the validated payload produced by VerifyTierChangeEnvelope.
type ParsedTierChangeEvent struct {
	UserID        uuid.UUID
	ChangeVersion int64
	IsDowngrade   bool
}

// DeriveTierChangeHMACKey derives the domain-separated HMAC key for signing
// and verifying entitlements.tier_changed envelopes.
func DeriveTierChangeHMACKey(jwtSecret string) []byte {
	return mediaproof.DeriveKey(jwtSecret, TierChangeHMACPurpose)
}

// SignTierChangeEnvelope builds and signs a TierChangeEnvelope for NATS publication.
func SignTierChangeEnvelope(key []byte, userID uuid.UUID, changeVersion int64, isDowngrade bool, now time.Time) ([]byte, error) {
	if len(key) == 0 {
		return nil, errors.New("sign tier change envelope: empty HMAC key")
	}
	if userID == uuid.Nil || changeVersion <= 0 {
		return nil, fmt.Errorf("sign tier change envelope: %w", ErrTierChangeEnvelopeInvalid)
	}
	var nonceBuf [tierChangeNonceBytes]byte
	if _, err := rand.Read(nonceBuf[:]); err != nil {
		return nil, fmt.Errorf("sign tier change envelope nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBuf[:])
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	versionStr := strconv.FormatInt(changeVersion, 10)
	downgradeStr := strconv.FormatBool(isDowngrade)
	proof := mediaproof.Sign(
		key,
		TierChangeProofVersion,
		ts,
		TierChangeEnvelopeSchema,
		strconv.Itoa(TierChangeEnvelopeVersion),
		userID.String(),
		versionStr,
		downgradeStr,
		nonce,
	)
	if proof == "" {
		return nil, errors.New("sign tier change envelope: failed to compute HMAC proof")
	}
	env := TierChangeEnvelope{
		Schema:        TierChangeEnvelopeSchema,
		Version:       TierChangeEnvelopeVersion,
		UserID:        userID.String(),
		ChangeVersion: versionStr,
		IsDowngrade:   isDowngrade,
		Timestamp:     ts,
		Nonce:         nonce,
		Proof:         proof,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshal tier change envelope: %w", err)
	}
	if len(raw) > TierChangeEnvelopeMaxBytes {
		return nil, ErrTierChangeEnvelopeTooLarge
	}
	return raw, nil
}

// VerifyTierChangeEnvelope enforces the pre-parse byte cap, strict JSON decoding,
// field validation, ±MaxClockSkew freshness, and constant-time HMAC proof verification.
func VerifyTierChangeEnvelope(key, raw []byte) (ParsedTierChangeEvent, error) {
	if len(raw) > TierChangeEnvelopeMaxBytes {
		return ParsedTierChangeEvent{}, ErrTierChangeEnvelopeTooLarge
	}
	var env TierChangeEnvelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: decode", ErrTierChangeEnvelopeInvalid)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: trailing", ErrTierChangeEnvelopeInvalid)
	}
	if env.Schema != TierChangeEnvelopeSchema || env.Version != TierChangeEnvelopeVersion {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: schema/version", ErrTierChangeEnvelopeInvalid)
	}
	userID, err := uuid.Parse(env.UserID)
	if err != nil || userID == uuid.Nil || userID.String() != env.UserID {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: userId", ErrTierChangeEnvelopeInvalid)
	}
	changeVersion, err := strconv.ParseInt(env.ChangeVersion, 10, 64)
	if err != nil || changeVersion <= 0 || strconv.FormatInt(changeVersion, 10) != env.ChangeVersion {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: changeVersion", ErrTierChangeEnvelopeInvalid)
	}
	if !isLowerHexOfLen(env.Nonce, tierChangeNonceHex) {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: nonce", ErrTierChangeEnvelopeInvalid)
	}
	if !mediaproof.Verify(
		key,
		env.Proof,
		TierChangeProofVersion,
		env.Timestamp,
		env.Schema,
		strconv.Itoa(env.Version),
		env.UserID,
		env.ChangeVersion,
		strconv.FormatBool(env.IsDowngrade),
		env.Nonce,
	) {
		return ParsedTierChangeEvent{}, fmt.Errorf("%w: proof", ErrTierChangeEnvelopeInvalid)
	}
	return ParsedTierChangeEvent{
		UserID:        userID,
		ChangeVersion: changeVersion,
		IsDowngrade:   env.IsDowngrade,
	}, nil
}

func isLowerHexOfLen(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
