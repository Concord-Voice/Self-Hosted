package age

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fixtureV2Path = "testdata/age-claim-canonical-v2.json"

type fixtureV2Claim struct {
	CanonicalVersion       int      `json:"canonical_version"`
	UserID                 string   `json:"user_id"`
	ValidAge               bool     `json:"valid_age"`
	NSFWAuth               bool     `json:"nsfw_auth"`
	JurisdictionObligation int      `json:"jurisdiction_obligation"`
	ObligationSources      []string `json:"obligation_sources"`
	Confidence             string   `json:"confidence"`
	ConflictFlag           bool     `json:"conflict_flag"`
	ClaimKind              string   `json:"claim_kind"`
	AssuranceProvider      string   `json:"assurance_provider"`
	AssuredDate            string   `json:"assured_date"`
	AssuranceSubHash       string   `json:"assurance_sub_hash"`
	AttestationDate        string   `json:"attestation_date"`
	Nonce                  string   `json:"nonce"`
	Timestamp              int64    `json:"timestamp"`
	KeyVersion             int      `json:"key_version"`
	ClientVersion          string   `json:"client_version"`
}

func (fc fixtureV2Claim) toClaim() Claim {
	return Claim{
		CanonicalVersion:       fc.CanonicalVersion,
		UserID:                 fc.UserID,
		ValidAge:               fc.ValidAge,
		NSFWAuth:               fc.NSFWAuth,
		JurisdictionObligation: fc.JurisdictionObligation,
		ObligationSources:      fc.ObligationSources,
		Confidence:             fc.Confidence,
		ConflictFlag:           fc.ConflictFlag,
		ClaimKind:              ClaimKind(fc.ClaimKind),
		AssuranceProvider:      fc.AssuranceProvider,
		AssuredDate:            fc.AssuredDate,
		AssuranceSubHash:       fc.AssuranceSubHash,
		AttestationDate:        fc.AttestationDate,
		Nonce:                  fc.Nonce,
		Timestamp:              fc.Timestamp,
		KeyVersion:             fc.KeyVersion,
		ClientVersion:          fc.ClientVersion,
	}
}

type fixtureV2Vector struct {
	Name             string         `json:"name"`
	Claim            fixtureV2Claim `json:"claim"`
	CanonicalUTF8    string         `json:"canonical_utf8"`
	SignatureB64     string         `json:"signature_b64"`
	PublicKeySPKIB64 string         `json:"public_key_spki_b64"`
}

type fixtureV2 struct {
	Comment          string            `json:"_comment"`
	CanonicalVersion int               `json:"canonical_version"`
	SaltLength       int               `json:"salt_length"`
	Vectors          []fixtureV2Vector `json:"vectors"`
}

func buildFixtureV2Vector(t *testing.T, name string, claim Claim, key *rsa.PrivateKey, spkiB64 string) fixtureV2Vector {
	t.Helper()
	require.NoError(t, claim.Validate())
	raw, err := claim.CanonicalBytes()
	require.NoError(t, err)
	h := sha256.Sum256(raw)
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)
	return fixtureV2Vector{
		Name: name,
		Claim: fixtureV2Claim{
			CanonicalVersion:       claim.CanonicalVersion,
			UserID:                 claim.UserID,
			ValidAge:               claim.ValidAge,
			NSFWAuth:               claim.NSFWAuth,
			JurisdictionObligation: claim.JurisdictionObligation,
			ObligationSources:      claim.ObligationSources,
			Confidence:             claim.Confidence,
			ConflictFlag:           claim.ConflictFlag,
			ClaimKind:              string(claim.ClaimKind),
			AssuranceProvider:      claim.AssuranceProvider,
			AssuredDate:            claim.AssuredDate,
			AssuranceSubHash:       claim.AssuranceSubHash,
			AttestationDate:        claim.AttestationDate,
			Nonce:                  claim.Nonce,
			Timestamp:              claim.Timestamp,
			KeyVersion:             claim.KeyVersion,
			ClientVersion:          claim.ClientVersion,
		},
		CanonicalUTF8:    string(raw),
		SignatureB64:     base64.StdEncoding.EncodeToString(sig),
		PublicKeySPKIB64: spkiB64,
	}
}

func TestGenerateFixtureV2(t *testing.T) {
	if os.Getenv("UPDATE_AGE_FIXTURE_V2") != "1" {
		t.Skip("set UPDATE_AGE_FIXTURE_V2=1 to regenerate age-claim-canonical-v2.json")
	}
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	spkiB64 := base64.StdEncoding.EncodeToString(spki)

	f := fixtureV2{
		Comment:          "Cross-language parity vectors for age-claim/v2 (#61). Generated with an ephemeral RSA-4096 test keypair; private key discarded.",
		CanonicalVersion: CanonicalVersionV2,
		SaltLength:       32,
		Vectors: []fixtureV2Vector{
			buildFixtureV2Vector(t, "assurance-apple", validV2AssuranceClaim(), key, spkiB64),
			buildFixtureV2Vector(t, "attestation-self", validV2AttestationClaim(), key, spkiB64),
		},
	}
	out, err := json.MarshalIndent(f, "", "  ")
	require.NoError(t, err)
	out = append(out, '\n')
	require.NoError(t, os.WriteFile(filepath.Clean(fixtureV2Path), out, 0o600))
}

func TestFixtureV2_ParityAndDowngradeRejection(t *testing.T) {
	raw, err := os.ReadFile(fixtureV2Path)
	require.NoError(t, err)
	var f fixtureV2
	require.NoError(t, json.Unmarshal(raw, &f))
	require.Equal(t, CanonicalVersionV2, f.CanonicalVersion)
	require.Equal(t, 32, f.SaltLength)
	require.Len(t, f.Vectors, 2)

	for _, vec := range f.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			claim := vec.Claim.toClaim()
			require.NoError(t, claim.Validate())
			got, err := claim.CanonicalBytes()
			require.NoError(t, err)
			assert.Equal(t, vec.CanonicalUTF8, string(got))

			pub := parseFixtureKey(t, vec.PublicKeySPKIB64)
			assert.NoError(t, VerifySignature(pub, claim, vec.SignatureB64))

			// v2 -> v1 downgrade MUST fail signature verification.
			downgraded := claim
			downgraded.CanonicalVersion = CanonicalVersion
			assert.ErrorIs(t, VerifySignature(pub, downgraded, vec.SignatureB64), ErrInvalidSignature)
		})
	}
}
