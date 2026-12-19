// Package cak holds the control plane's authorization key (CAK) and signs
// with it. Only the signing tree can import it, so the private key is held
// nowhere else in the control plane: the configuration checks the key at
// startup, records its public point and clears it, and this package reads it
// again from the same credentials directory under the same rules, accepting
// only the key the startup check verified.
//
// A Key never formats: String, GoString and Format print a fixed redaction,
// so a key that reaches a log or an error message shows no key material.
package cak

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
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
	// ErrNotLoaded is a configuration that authorityclient.LoadConfig did
	// not return, such as one built field by field: it carries no CAK the
	// startup check verified.
	ErrNotLoaded = errors.New("cak: the configuration was not loaded by authorityclient.LoadConfig")
	// ErrKeyChanged is a CAK on disk other than the one the startup check
	// verified against the delegation.
	ErrKeyChanged = errors.New("cak: the key is not the CAK the startup check verified")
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
// first use. cfg must be one LoadConfig returned, and the key read must be
// the one its startup check verified: the comparison is with the public
// point LoadConfig recorded, never with cfg.Delegation, which any holder of
// the Config can change. A key swapped on disk since loading is refused.
func ForConfig(cfg *authorityclient.Config) (*Key, error) {
	if cfg == nil {
		return nil, ErrNoConfig
	}
	want, ok := cfg.CAKPublicKey()
	if !ok {
		return nil, ErrNotLoaded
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
	if !bytes.Equal(k.PublicKey(), want) {
		return nil, ErrKeyChanged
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
