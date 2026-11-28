package authoritycredential

import (
	"bytes"
	"crypto/elliptic"
	"fmt"
	"math/big"

	"github.com/google/uuid"
)

func canonicalUUID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed != uuid.Nil && parsed.String() == value
}

// canonicalText reports whether value survives the decoder's string rules: it
// is nonempty, fits the wire bound and uses only bytes that encode unescaped.
func canonicalText(value string) bool {
	if value == "" || len(value) > maxWireBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !allowedByte(value[i]) || value[i] == '"' {
			return false
		}
	}
	return true
}

func safe(value uint64) bool { return value <= maxSafeInt }

func positive(value uint64) bool { return value > 0 && value <= maxSafeInt }

func validatePublication(v CredentialPublication) error {
	if !canonicalUUID(v.RealmID) || !canonicalUUID(v.AccountID) || !safe(v.CredentialGeneration) || !positive(v.PublicationSequence) || !safe(v.AuthorityChainSequence) || !safe(v.IssuedAtMs) {
		return malformed("publication fields")
	}
	switch v.Protocol {
	case ProtocolLegacy:
		if v.DescriptorDigest.Present {
			return malformed("legacy descriptor")
		}
	case ProtocolSplitPending, ProtocolSplitAuthWrap:
		if !v.DescriptorDigest.Present {
			return malformed("split descriptor")
		}
	default:
		return malformed("protocol")
	}
	if v.PublicationSequence == 1 && v.PreviousPublicationDigest.Present {
		return malformed("first predecessor")
	}
	if v.PublicationSequence > 1 && !v.PreviousPublicationDigest.Present {
		return malformed("predecessor")
	}
	return nil
}

func validateStatus(v LegacyCredentialStatus) error {
	if !canonicalUUID(v.RealmID) || !canonicalUUID(v.AccountID) || v.Protocol != ProtocolLegacy || !safe(v.CredentialGeneration) || !positive(v.PublicationSequence) || !safe(v.IssuedAtMs) || !safe(v.DelegationGeneration) || !positive(v.DelegationSerial) {
		return malformed("status fields")
	}
	if v.IssuedAtMs > maxSafeInt-statusLifetimeMs || v.ValidUntilMs != v.IssuedAtMs+statusLifetimeMs {
		return malformed("status lifetime")
	}
	return nil
}

func validateEvidence(v CredentialPublicationEvidence) error {
	if !canonicalText(v.DirectoryAdapterID) {
		return malformed("evidence adapter")
	}
	if !canonicalUUID(v.RealmID) || !canonicalUUID(v.AccountID) || !safe(v.CheckpointSize) || !safe(v.CheckpointIssuedAtMs) || !safe(v.ObservedAtMs) || !safe(v.ValidUntilMs) {
		return malformed("evidence fields")
	}
	return nil
}

func validateEnvelope(v SignedCredential) error {
	if v.Type != SignedTypePublication && v.Type != SignedTypeLegacyStatus {
		return malformed("signed type")
	}
	if len(v.Inner) == 0 || len(v.Inner) > maxWireBytes {
		return malformed("inner")
	}
	switch v.Type {
	case SignedTypePublication:
		if _, err := DecodePublication(v.Inner); err != nil {
			return fmt.Errorf("%w: publication inner: %w", ErrMalformed, err)
		}
	case SignedTypeLegacyStatus:
		if _, err := DecodeLegacyStatus(v.Inner); err != nil {
			return fmt.Errorf("%w: status inner: %w", ErrMalformed, err)
		}
	}
	if !lowSSignature(v.Signature) {
		return malformed("signature")
	}
	return nil
}

var (
	p384Order     = elliptic.P384().Params().N
	p384HalfOrder = new(big.Int).Rsh(p384Order, 1)
)

// lowSSignature admits exactly one P1363 form per ECDSA signature: 0 < r < n
// and 0 < s <= n/2. Without it, (r, n-s) would be a second valid envelope for
// the same inner bytes. Mathematical verification remains a separate step.
func lowSSignature(signature [96]byte) bool {
	r := new(big.Int).SetBytes(signature[:48])
	s := new(big.Int).SetBytes(signature[48:])
	return r.Sign() > 0 && r.Cmp(p384Order) < 0 && s.Sign() > 0 && s.Cmp(p384HalfOrder) <= 0
}

func equalDigest(left, right [48]byte) bool { return bytes.Equal(left[:], right[:]) }
