package reportcontract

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

const fixturePath = "testdata/report-canonical-v1.json"

type reportFixture struct {
	Comment              string          `json:"_comment"`
	CanonicalVersion     int             `json:"canonical_version"`
	MessageEvidence      MessageEvidence `json:"message_evidence"`
	MessageCanonicalUTF8 string          `json:"message_canonical_utf8"`
	MessageDigestSHA256  string          `json:"message_digest_sha256"`
	Envelope             Envelope        `json:"envelope"`
	CanonicalUTF8        string          `json:"canonical_utf8"`
	SaltLength           string          `json:"salt_length"`
	SignatureB64         *string         `json:"signature_b64"`
	PublicKeySPKIB64     *string         `json:"public_key_spki_b64"`
}

func loadFixture(t *testing.T) reportFixture {
	t.Helper()
	raw, err := os.ReadFile(fixturePath)
	require.NoError(t, err)
	var f reportFixture
	require.NoError(t, json.Unmarshal(raw, &f))
	return f
}

func TestBackfillFixture(t *testing.T) {
	if os.Getenv("UPDATE_REPORT_FIXTURE") != "1" {
		t.Skip("set UPDATE_REPORT_FIXTURE=1 to regenerate the fixture signature")
	}
	f := loadFixture(t)
	msgCanonical, err := f.MessageEvidence.CanonicalMessageDigestBytes()
	require.NoError(t, err)
	f.MessageCanonicalUTF8 = string(msgCanonical)
	msgDigest, err := f.MessageEvidence.ComputeMessageDigest()
	require.NoError(t, err)
	f.MessageDigestSHA256 = msgDigest
	if len(f.Envelope.MessageDigests) > 0 {
		f.Envelope.MessageDigests[0].SHA256 = msgDigest
	}

	got, err := f.Envelope.CanonicalBytes()
	require.NoError(t, err)
	f.CanonicalUTF8 = string(got)

	key, err := rsa.GenerateKey(rand.Reader, 4096)
	require.NoError(t, err)
	sum := sha256.Sum256(got)
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	sigB64 := base64.StdEncoding.EncodeToString(sig)
	spkiB64 := base64.StdEncoding.EncodeToString(spki)
	f.SignatureB64 = &sigB64
	f.PublicKeySPKIB64 = &spkiB64

	out, err := json.MarshalIndent(f, "", "  ")
	require.NoError(t, err)
	out = append(out, '\n')
	require.NoError(t, os.WriteFile(filepath.Clean(fixturePath), out, 0o600))
	t.Logf("fixture backfilled: %s", fixturePath)
}

func TestFixtureByteParity(t *testing.T) {
	fx := loadFixture(t)

	msgCanonical, err := fx.MessageEvidence.CanonicalMessageDigestBytes()
	require.NoError(t, err)
	assert.Equal(t, fx.MessageCanonicalUTF8, string(msgCanonical))

	msgDigest, err := fx.MessageEvidence.ComputeMessageDigest()
	require.NoError(t, err)
	assert.Equal(t, fx.MessageDigestSHA256, msgDigest)

	got, err := fx.Envelope.CanonicalBytes()
	require.NoError(t, err)
	assert.Equal(t, fx.CanonicalUTF8, string(got))

	require.NotNil(t, fx.SignatureB64, "fixture signature must be committed")
	require.NotNil(t, fx.PublicKeySPKIB64, "fixture public key must be committed")

	spki, err := base64.StdEncoding.DecodeString(*fx.PublicKeySPKIB64)
	require.NoError(t, err)
	pub, err := ParsePublicKey(spki)
	require.NoError(t, err)
	assert.NoError(t, VerifySignature(pub, fx.Envelope, *fx.SignatureB64))
}
