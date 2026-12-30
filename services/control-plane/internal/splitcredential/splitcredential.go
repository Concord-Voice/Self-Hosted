// Package splitcredential holds the server's half of the split-auth-wrap-v1
// credential protocol (ADR-0051): the descriptor, the legacy login proof and
// the credential upgrade, and the one writer of a password hash that exists
// already.
package splitcredential

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

const (
	// Protocol names the split credential in descriptors, users.credential_protocol
	// and user_keys.key_derivation_alg.
	Protocol = "split-auth-wrap-v1"
	// MaxGeneration is the largest integer that every client represents exactly.
	MaxGeneration = 9007199254740991

	// The only Argon2id settings the protocol admits, for the split root and for
	// the legacy verifier.
	memoryKiB, iterations, parallelism = 65536, 3, 4

	maxDescriptorBytes = 256
	submissionFields   = 14
)

// ErrInvalid is the one error for every malformed or wrong credential value, so
// a caller cannot tell a client which check failed.
var ErrInvalid = errors.New("invalid credential value")

// Descriptor is what a client needs, besides the password, to derive its
// credential.
type Descriptor struct {
	Realm      string
	Subject    [32]byte
	Generation int64
	Salt       [16]byte
}

// String returns the canonical encoding.
func (d Descriptor) String() string {
	return fmt.Sprintf(`["%s","%s","%s",%d,"%s",%d,%d,%d]`, Protocol, d.Realm,
		base64.StdEncoding.EncodeToString(d.Subject[:]), d.Generation,
		base64.StdEncoding.EncodeToString(d.Salt[:]), memoryKiB, iterations, parallelism)
}

// ParseDescriptor accepts only the canonical encoding of a descriptor for realm.
// The caller checks the generation.
func ParseDescriptor(raw, realm string) (Descriptor, error) {
	if len(raw) > maxDescriptorBytes {
		return Descriptor{}, ErrInvalid
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber() // a float64 would round a generation
	var fields []any
	if dec.Decode(&fields) != nil || len(fields) != 8 {
		return Descriptor{}, ErrInvalid
	}
	number, _ := fields[3].(json.Number)
	generation, err := ParseVersion(number.String())
	if err != nil || generation == 0 {
		return Descriptor{}, ErrInvalid
	}
	d := Descriptor{Realm: realm, Generation: generation}
	if id, err := uuid.Parse(realm); err != nil || id.String() != realm {
		return Descriptor{}, ErrInvalid
	}
	if !decodeExact(d.Subject[:], fields[2]) || !decodeExact(d.Salt[:], fields[4]) {
		return Descriptor{}, ErrInvalid
	}
	// The encoding is canonical, so equality checks every other field too.
	if d.String() != raw {
		return Descriptor{}, ErrInvalid
	}
	return d, nil
}

func decodeExact(dst []byte, field any) bool {
	s, _ := field.(string)
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == len(dst) && copy(dst, b) == len(dst)
}

// ValidAuth reports whether auth is the canonical unpadded base64url text of 32
// bytes. The server stores its password verifier over this text.
func ValidAuth(auth string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(auth)
	return err == nil && len(b) == 32 && len(auth) == 43
}

// VerifyLegacyProof checks a legacy account's login proof. verifier is the
// 32-byte Argon2id output the server stores, and email the exact bytes that the
// client sent.
func VerifyLegacyProof(proof, verifier []byte, d Descriptor, email string, nonce []byte) bool {
	if len(verifier) != 32 || len(nonce) != 32 || email == "" {
		return false
	}
	digest := sha256.Sum256([]byte(email))
	return hmac.Equal(proof, mac(verifier, "concord-legacy-login-v1", []byte(d.Realm), d.Subject[:], digest[:], nonce))
}

// Keys are the server's credential keys. The two ticket keys are never in the
// database. The synthetic key is, beside the accounts that it hides from
// everyone who cannot read them.
type Keys struct {
	synthetic, upgrade, replay []byte
}

// NewKeys takes the 32-byte synthetic key from the server identity and derives
// the ticket keys from the server secret, each under its own label.
func NewKeys(serverSecret string, syntheticKey []byte) (Keys, error) {
	if len(syntheticKey) != 32 || serverSecret == "" {
		return Keys{}, ErrInvalid
	}
	upgrade, err1 := hkdf.Key(sha256.New, []byte(serverSecret), nil, "concord/credential-upgrade-secret/v1", 32)
	replay, err2 := hkdf.Key(sha256.New, []byte(serverSecret), nil, "concord/credential-upgrade-replay/v1", 32)
	if err := errors.Join(err1, err2); err != nil {
		return Keys{}, err
	}
	return Keys{synthetic: syntheticKey, upgrade: upgrade, replay: replay}, nil
}

// SyntheticDescriptor is the stable made-up descriptor for an email address
// that has no split credential. email is the exact text the client sent, the
// same text the account lookup uses: a normalized one would give two spellings
// of one address the same answer only when no account exists.
func (k Keys) SyntheticDescriptor(realm, email string) Descriptor {
	d := Descriptor{Realm: realm, Generation: 1}
	copy(d.Subject[:], mac(k.synthetic, "subject", []byte(email)))
	copy(d.Salt[:], mac(k.synthetic, "salt", []byte(email)))
	return d
}

// SyntheticLegacySalt is the stable made-up legacy salt for an identifier that
// has no legacy verifier.
func (k Keys) SyntheticLegacySalt(identifier string) []byte {
	return mac(k.synthetic, "legacy-salt", []byte(identifier))[:16]
}

// TicketDigest is the only form of an upgrade ticket that the server stores.
func TicketDigest(ticket []byte) [32]byte { return sha256.Sum256(ticket) }

// Challenge encrypts the ticket's upgrade secret to the account's public key,
// which must be RSA-4096.
func (k Keys) Challenge(pub *rsa.PublicKey, ticketDigest [32]byte) ([]byte, error) {
	if pub == nil || pub.N == nil || pub.N.BitLen() != 4096 {
		return nil, ErrInvalid
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, challengePlaintext(ticketDigest, k.upgradeSecret(ticketDigest)), nil)
}

func challengePlaintext(ticketDigest [32]byte, secret []byte) []byte {
	return slices.Concat([]byte("concord-upgrade-challenge-v1\x00"), ticketDigest[:], secret)
}

func (k Keys) upgradeSecret(ticketDigest [32]byte) []byte {
	return mac(k.upgrade, "concord-upgrade-secret-v1", ticketDigest[:])
}

// VerifyUpgradeProof checks that whoever opened the ticket's challenge made
// exactly this submission.
func (k Keys) VerifyUpgradeProof(proof []byte, ticketDigest, submissionDigest [32]byte) bool {
	return hmac.Equal(proof, upgradeProof(k.upgradeSecret(ticketDigest), ticketDigest, submissionDigest))
}

func upgradeProof(secret []byte, ticketDigest, submissionDigest [32]byte) []byte {
	return mac(secret, "concord-upgrade-proof-v1", ticketDigest[:], submissionDigest[:])
}

// ReplayMarker is what a consumed ticket stores of its submission. The digest
// itself covers auth, so it must be neither stored nor logged.
func (k Keys) ReplayMarker(submissionDigest [32]byte) []byte {
	return mac(k.replay, "concord-upgrade-replay-v1", submissionDigest[:])
}

// Submission is one credential upgrade, each value in the exact text the client
// sent.
type Submission struct {
	AccountID         string
	Descriptor        string
	Auth              string
	WrappedPrivateKey string
	// Blobs are preferences, saved_gifs, friend_organization,
	// link_preview_policy and presence_overrides, in this order.
	Blobs [5]Blob
}

// Blob is one preference ciphertext with the version it expects to replace.
// Version 0 without data asserts that no row exists, and a version above 0
// without data keeps the row.
type Blob struct {
	Version string
	Data    string
}

// Digest refuses a blob form the protocol does not have, and returns the digest
// that the upgrade proof covers.
func (s Submission) Digest() ([32]byte, error) {
	fields := make([]string, 0, submissionFields)
	fields = append(fields, s.AccountID, s.Descriptor, s.Auth, s.WrappedPrivateKey)
	for _, b := range s.Blobs {
		version, err := ParseVersion(b.Version)
		if err != nil || (version == 0 && b.Data != "") {
			return [32]byte{}, ErrInvalid
		}
		fields = append(fields, b.Version, b.Data)
	}
	h := sha256.New()
	h.Write([]byte("concord-upgrade-submission-v1\x00"))
	for _, f := range fields {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(f))) // #nosec G115 -- request bodies are capped far below 4 GiB.
		h.Write(size[:])
		h.Write([]byte(f))
	}
	return [32]byte(h.Sum(nil)), nil
}

// ParseVersion reads a canonical decimal version in 0..MaxGeneration.
func ParseVersion(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > MaxGeneration || strconv.FormatInt(n, 10) != s {
		return 0, ErrInvalid
	}
	return n, nil
}

// mac panics without a key: only Keys that NewKeys did not make have none, and
// anyone could make the values of an empty key.
func mac(key []byte, label string, parts ...[]byte) []byte {
	if len(key) == 0 {
		panic("splitcredential: no key")
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte(label + "\x00"))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
