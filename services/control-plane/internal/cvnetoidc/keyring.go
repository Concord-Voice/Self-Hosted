// Package cvnetoidc implements Concord Voice's standards-based OIDC identity
// provider (authorization code + PKCE S256, ES384 signing, pairwise subjects)
// for independently operated self-hosted services (Self-Hosted#117).
package cvnetoidc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	aesKeyBytes  = 32
	gcmNonceSize = 12
)

// Keyring holds versioned AES-256-GCM keys dedicated to wrapping CVNet OIDC
// ES384 signing keys at rest. Error strings never include key material.
type Keyring struct {
	activeVersion int
	keys          map[int][]byte
}

// ParseKeyring builds a fail-closed Keyring from primary and optional retired
// versioned hex keys ("<ver>:<hex64>,<ver>:<hex64>").
func ParseKeyring(activeHex string, activeVersion int, retired string) (*Keyring, error) {
	if !validKeyVersion(activeVersion) {
		return nil, fmt.Errorf("cvnet oidc kek version must be in 1..%d", math.MaxInt16)
	}
	active, err := parseAESKeyHex(activeHex)
	if err != nil {
		return nil, fmt.Errorf("cvnet oidc kek: %w", err)
	}
	keys := map[int][]byte{activeVersion: active}
	if strings.TrimSpace(retired) != "" {
		for i, entry := range strings.Split(retired, ",") {
			if err := addRetiredKEK(keys, i+1, entry); err != nil {
				return nil, err
			}
		}
	}
	return &Keyring{activeVersion: activeVersion, keys: keys}, nil
}

func addRetiredKEK(keys map[int][]byte, idx int, entry string) error {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return fmt.Errorf("cvnet oidc retired kek entry %d is empty", idx)
	}
	verStr, hexKey, ok := strings.Cut(entry, ":")
	if !ok {
		return fmt.Errorf("cvnet oidc retired kek entry %d must be version:hex64", idx)
	}
	ver, err := strconv.Atoi(strings.TrimSpace(verStr))
	if err != nil || !validKeyVersion(ver) {
		return fmt.Errorf("cvnet oidc retired kek entry %d has invalid version", idx)
	}
	if _, dup := keys[ver]; dup {
		return fmt.Errorf("cvnet oidc retired kek version %d is duplicated", ver)
	}
	key, err := parseAESKeyHex(strings.TrimSpace(hexKey))
	if err != nil {
		return fmt.Errorf("cvnet oidc retired kek version %d: %w", ver, err)
	}
	keys[ver] = key
	return nil
}

func parseAESKeyHex(raw string) ([]byte, error) {
	if len(raw) != aesKeyBytes*2 {
		return nil, fmt.Errorf("expected 64 hex characters")
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != aesKeyBytes {
		return nil, fmt.Errorf("invalid hex encoding")
	}
	return b, nil
}

func validKeyVersion(version int) bool {
	return version >= 1 && version <= math.MaxInt16
}

func keyAAD(kid, alg string) []byte {
	return []byte("cvnet-oidc-key-v1\x00" + kid + "\x00" + alg)
}

// ActiveVersion returns the key version used for new wraps.
func (k *Keyring) ActiveVersion() int { return k.activeVersion }

// Seal encrypts a PKCS#8 private key DER payload with AES-256-GCM, binding
// (kid, alg) as authenticated associated data so ciphertext cannot move rows.
func (k *Keyring) Seal(kid, alg string, plaintext []byte) (ciphertext, nonce []byte, version int, err error) {
	if k == nil || len(k.keys[k.activeVersion]) != aesKeyBytes {
		return nil, nil, 0, fmt.Errorf("cvnet oidc keyring is not initialized")
	}
	block, err := aes.NewCipher(k.keys[k.activeVersion])
	if err != nil {
		return nil, nil, 0, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("init gcm: %w", err)
	}
	nonce = make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, 0, fmt.Errorf("generate gcm nonce: %w", err)
	}
	ciphertext = aead.Seal(nil, nonce, plaintext, keyAAD(kid, alg))
	return ciphertext, nonce, k.activeVersion, nil
}

// Open decrypts a wrapped PKCS#8 signing key using its stamped kek_version.
func (k *Keyring) Open(kid, alg string, version int, ciphertext, nonce []byte) ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("cvnet oidc keyring is not initialized")
	}
	key, ok := k.keys[version]
	if !ok || len(key) != aesKeyBytes {
		return nil, fmt.Errorf("missing cvnet oidc kek version %d", version)
	}
	if len(nonce) != gcmNonceSize {
		return nil, fmt.Errorf("invalid gcm nonce length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, keyAAD(kid, alg))
	if err != nil {
		return nil, fmt.Errorf("decrypt signing key failed: %w", err)
	}
	return plaintext, nil
}
