package reportcontract

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
)

// Signature and key-lookup sentinel errors. ErrInvalidSignature collapses
// decode, canonical-build, key-size, and PSS-verify failures so responses do
// not leak an oracle distinguishing failure causes.
var (
	ErrNoSigningKey     = errors.New("no signing key")
	ErrStaleKeyVersion  = errors.New("stale key_version")
	ErrInvalidSignature = errors.New("invalid signature")
)

// minRSABits enforces the project-minimum RSA modulus bit length (4096 bits).
const minRSABits = 4096

// ParsePublicKey decodes an SPKI-encoded RSA public key and enforces the
// 4096-bit minimum modulus length via BitLen() (not Size()).
func ParsePublicKey(spki []byte) (*rsa.PublicKey, error) {
	pubAny, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ErrInvalidSignature
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok || pub.N == nil || pub.N.BitLen() < minRSABits {
		return nil, ErrInvalidSignature
	}
	return pub, nil
}

// VerifySignature checks the base64-encoded RSA-PSS signature (SHA-256,
// PSSSaltLengthEqualsHash = 32) over env.CanonicalBytes().
func VerifySignature(pub *rsa.PublicKey, env Envelope, sigB64 string) error {
	if pub == nil || pub.N == nil || pub.N.BitLen() < minRSABits {
		return ErrInvalidSignature
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(sigB64)
	if err != nil {
		return ErrInvalidSignature
	}
	msg, err := env.CanonicalBytes()
	if err != nil {
		return ErrInvalidSignature
	}
	sum := sha256.Sum256(msg)
	if err := rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
		return ErrInvalidSignature
	}
	return nil
}

// LoadCurrentKey loads the user's latest public key (ORDER BY key_version DESC
// LIMIT 1) and checks that its version matches wantVersion.
func LoadCurrentKey(ctx context.Context, db *sql.DB, userID string, wantVersion int) (*rsa.PublicKey, error) {
	var spki []byte
	var storedVer int
	err := db.QueryRowContext(ctx,
		`SELECT public_key, key_version FROM public_keys WHERE user_id = $1 ORDER BY key_version DESC LIMIT 1`,
		userID).Scan(&spki, &storedVer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSigningKey
	}
	if err != nil {
		return nil, err
	}
	if storedVer != wantVersion {
		return nil, ErrStaleKeyVersion
	}
	return ParsePublicKey(spki)
}
