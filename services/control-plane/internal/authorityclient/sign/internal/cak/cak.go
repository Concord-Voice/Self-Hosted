// Package cak holds the control plane's authorization key (CAK) and signs
// with it. Only the signing tree can import it, so the private key is held
// nowhere else in the control plane: the configuration checks the key at
// startup and drops it, and this package reads it again from the same
// credentials directory under the same rules.
//
// A Key never formats: String, GoString and Format print a fixed redaction,
// so a key that reaches a log or an error message shows no key material.
package cak

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/credfile"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/signer"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
)

// credName is the CAK's file in the credentials directory, the name the
// configuration's startup check reads.
const credName = "cak"

const redacted = "cak.Key{redacted}"

var (
	// ErrNoConfig is a signing call with no loaded configuration.
	ErrNoConfig = errors.New("cak: the authority client is not configured")
	// ErrNotListed is a CAK the current delegation does not list.
	ErrNotListed = errors.New("cak: the key is not a CAK the current delegation lists")
	// ErrNoKey is a Sign on a Key that holds none.
	ErrNoKey = errors.New("cak: no key")
)

// Key is the CAK. Its fields are unexported and it never formats.
type Key struct {
	s *signer.P384
}

// New wraps a P-384 private key.
func New(priv *ecdsa.PrivateKey) (*Key, error) {
	s, err := signer.NewP384(priv)
	if err != nil {
		return nil, fmt.Errorf("cak: %w", err)
	}
	return &Key{s: s}, nil
}

// loaded holds one Key per configuration, so the credential is read once.
var loaded sync.Map // *authorityclient.Config → *Key

// ForConfig returns the CAK of cfg, reading it from cfg.CredentialsDir on
// first use. The key must be one cfg's current delegation lists, as the
// startup check required, so a key swapped on disk since then is refused.
func ForConfig(cfg *authorityclient.Config) (*Key, error) {
	if cfg == nil {
		return nil, ErrNoConfig
	}
	if k, ok := loaded.Load(cfg); ok {
		return k.(*Key), nil
	}
	priv, err := credfile.ReadKey(cfg.CredentialsDir, credName)
	if err != nil {
		return nil, fmt.Errorf("cak: %w", err)
	}
	k, err := New(priv)
	if err != nil {
		return nil, err
	}
	pub := k.PublicKey()
	if !slices.ContainsFunc(cfg.Delegation.CAKPublicKeys, func(p []byte) bool { return bytes.Equal(p, pub) }) {
		return nil, ErrNotListed
	}
	got, _ := loaded.LoadOrStore(cfg, k)
	return got.(*Key), nil
}

// PublicKey is the 97-byte uncompressed point.
func (k *Key) PublicKey() []byte { return k.s.PublicKey() }

// Sign returns the 96-byte r‖s signature over SHA-384(msg), verified under
// the key's own public key before it is returned.
func (k *Key) Sign(msg []byte) ([]byte, error) {
	if k == nil || k.s == nil {
		return nil, ErrNoKey
	}
	sig, err := signer.SignAndVerify(k.s, msg)
	if err != nil {
		return nil, fmt.Errorf("cak: sign: %w", err)
	}
	return sig, nil
}

// String prints no key material.
func (Key) String() string { return redacted }

// GoString prints no key material for %#v.
func (Key) GoString() string { return redacted }

// Format prints no key material under any verb.
func (Key) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }
