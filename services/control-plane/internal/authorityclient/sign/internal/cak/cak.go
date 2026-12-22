// Package cak holds the control plane's authorization key (CAK) and signs
// with it. Only the signing tree can import it, so the private key is held
// nowhere else in the control plane: the configuration checks the key at
// startup and on each poll, records its public point and clears it, and
// this package reads it again from the same credentials directory under the
// same rules, accepting only the key a Config that Live.Signing issued
// names.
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
	// ErrNotIssued is a configuration that authorityclient.Live.Signing did
	// not return, such as a LoadConfig result or one built field by field,
	// or one whose delegation's not_after_ms has passed. One whose Live no
	// longer signs under its delegation is refused with an error that wraps
	// authorityclient.ErrSigningFenced instead.
	ErrNotIssued = errors.New("cak: the configuration was not issued by Live.Signing, or its window has passed")
	// ErrKeyChanged is a CAK on disk other than the one whose point
	// Live.Signing issued the configuration with.
	ErrKeyChanged = errors.New("cak: the key on disk is not the CAK Live.Signing issued")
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

// cacheSize is how many keys the cache holds: the one signed under and the
// next one, across a renewal.
const cacheSize = 2

// cache holds the keys read, by public point, so each credential is read
// once. order is the points, oldest first.
var cache = struct {
	mu    sync.Mutex
	keys  map[string]*Key
	order []string
}{keys: map[string]*Key{}}

// ForConfig returns the CAK of cfg, reading it from cfg.CredentialsDir on
// first use. cfg must be one Live.Signing issued, inside its delegation's
// window, while that Live still signs under its delegation, and the key read
// must be the one it names: the comparison is with
// the public point Signing issued, never with cfg.Delegation, which any
// holder of the Config can change. A key swapped on disk before it was
// first read is refused. A fence that closed, or moved to another
// delegation, since Signing issued cfg is an error that wraps
// authorityclient.ErrSigningFenced.
func ForConfig(cfg *authorityclient.Config) (*Key, error) {
	if cfg == nil {
		return nil, ErrNoConfig
	}
	want, err := cfg.SigningCAK()
	if errors.Is(err, authorityclient.ErrSigningFenced) {
		return nil, fmt.Errorf("cak: %w", err)
	}
	if err != nil {
		return nil, ErrNotIssued
	}
	if k := cached(want); k != nil {
		return k, nil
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
	return keep(want, k), nil
}

// cached is the key whose point is p, or nil.
func cached(p []byte) *Key {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.keys[string(p)]
}

// keep stores k under its point p, dropping the oldest key past cacheSize.
// A key another call stored first is returned in place of k.
func keep(p []byte, k *Key) *Key {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if got, ok := cache.keys[string(p)]; ok {
		return got
	}
	cache.keys[string(p)] = k
	cache.order = append(cache.order, string(p))
	for len(cache.order) > cacheSize {
		delete(cache.keys, cache.order[0])
		cache.order = cache.order[1:]
	}
	return k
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
