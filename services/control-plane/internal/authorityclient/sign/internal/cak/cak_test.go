package cak

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

func newKey(t *testing.T) (*Key, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	k, err := New(priv)
	require.NoError(t, err)
	return k, priv
}

func TestSignVerifiesUnderThePublicKey(t *testing.T) {
	k, _ := newKey(t)
	msg := []byte("cp-authz bytes")
	sig, err := k.Sign(msg)
	require.NoError(t, err)
	require.Len(t, sig, 96)
	assert.True(t, ac.VerifyP384(k.PublicKey(), msg, sig))
	assert.False(t, ac.VerifyP384(k.PublicKey(), []byte("other bytes"), sig))
}

func TestNewRefusesAKeyThatIsNotP384(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = New(priv)
	require.Error(t, err)
	_, err = New(nil)
	require.Error(t, err)
}

func TestAnEmptyKeyRefusesToSign(t *testing.T) {
	var k *Key
	_, err := k.Sign([]byte("x"))
	require.ErrorIs(t, err, ErrNoKey)
	_, err = (&Key{}).Sign([]byte("x"))
	require.ErrorIs(t, err, ErrNoKey)
}

// TestAKeyNeverFormats prints the key under every verb, through a pointer
// and a value, alone and nested, and finds no part of the private scalar or
// the public point.
func TestAKeyNeverFormats(t *testing.T) {
	k, priv := newKey(t)
	scalar, err := priv.Bytes()
	require.NoError(t, err)
	secret := hex.EncodeToString(scalar)
	secretDec := new(big.Int).SetBytes(scalar).String()
	point := hex.EncodeToString(k.PublicKey())
	holder := struct{ K *Key }{k}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		for _, arg := range []any{k, *k, holder, []*Key{k}} {
			out := fmt.Sprintf(verb, arg)
			assert.NotContains(t, strings.ToLower(out), secret, "verb %s", verb)
			assert.NotContains(t, out, secretDec, "verb %s", verb)
			assert.NotContains(t, strings.ToLower(out), point, "verb %s", verb)
		}
	}
	assert.Equal(t, redacted, k.String())
	assert.Equal(t, redacted, k.GoString())
	assert.Equal(t, redacted, fmt.Sprint(k))
}

func TestForConfigRefusesNoConfig(t *testing.T) {
	_, err := ForConfig(nil)
	require.ErrorIs(t, err, ErrNoConfig)
}

// writeKey stores k as dir/name, a 0400 PKCS#8 credential, replacing any
// file already there.
func writeKey(t *testing.T, dir, name string, k *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	p := filepath.Join(dir, name)
	if err := os.Remove(p); err != nil {
		require.ErrorIs(t, err, fs.ErrNotExist)
	}
	require.NoError(t, os.WriteFile(p, der, 0o600))
	require.NoError(t, os.Chmod(p, 0o400))
}

func credentialsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700)) // #nosec G302 -- a credentials directory is 0700
	return dir
}

// A Config that LoadConfig did not return is refused before any read, even
// when its delegation lists the key on disk: field by field, anyone can
// build one.
func TestForConfigRefusesAConfigLoadConfigDidNotReturn(t *testing.T) {
	k, priv := newKey(t)
	dir := credentialsDir(t)
	writeKey(t, dir, credName, priv)
	forged := &authorityclient.Config{RealmID: "realm", CredentialsDir: dir,
		Delegation: ac.Delegation{CAKPublicKeys: [][]byte{k.PublicKey()}}}
	_, err := ForConfig(forged)
	require.ErrorIs(t, err, ErrNotLoaded)
	_, err = ForConfig(&authorityclient.Config{})
	require.ErrorIs(t, err, ErrNotLoaded)
}

// loadedConfig loads r through LoadConfig from files, as the server will,
// and returns the Config with its credentials directory. Credentials are
// read only on Linux.
func loadedConfig(t *testing.T, r *authoritytest.Realm) (*authorityclient.Config, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	pub, creds := t.TempDir(), credentialsDir(t)
	writeKey(t, creds, credName, r.CAK)
	writeKey(t, creds, "cp-tls-key", r.CPTLS)
	trust := ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()
	require.NotNil(t, trust)
	public := func(name string, b []byte) string {
		p := filepath.Join(pub, name)
		require.NoError(t, os.WriteFile(p, b, 0o644)) // #nosec G306 -- a trust file is public
		return p
	}
	env := map[string]string{
		authorityclient.EnvURLs:           "https://authority.test:8443",
		authorityclient.EnvAnchorsPath:    public("anchors", r.AnchorBytes),
		authorityclient.EnvTrustPath:      public("trust", trust),
		authorityclient.EnvCredentialsDir: creds,
	}
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	return cfg, creds
}

func TestForConfigOnALoadedConfig(t *testing.T) {
	// The client refuses a delegation that still grants enroll_existing.
	r := authoritytest.NewRealm(t, func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	})
	t.Run("the verified key signs", func(t *testing.T) {
		cfg, _ := loadedConfig(t, r)
		k, err := ForConfig(cfg)
		require.NoError(t, err)
		assert.Equal(t, authoritytest.Point(r.CAK), k.PublicKey())
		again, err := ForConfig(cfg)
		require.NoError(t, err)
		assert.Same(t, k, again, "the credential is read once per configuration")
	})
	t.Run("a delegation mutated after load lists another key", func(t *testing.T) {
		cfg, creds := loadedConfig(t, r)
		_, other := newKey(t)
		writeKey(t, creds, credName, other)
		cfg.Delegation.CAKPublicKeys = [][]byte{authoritytest.Point(other)}
		_, err := ForConfig(cfg)
		require.ErrorIs(t, err, ErrKeyChanged, "the key is compared with the point recorded at load")
	})
	t.Run("a delegation mutated after load lists no key", func(t *testing.T) {
		cfg, _ := loadedConfig(t, r)
		cfg.Delegation.CAKPublicKeys = nil
		k, err := ForConfig(cfg)
		require.NoError(t, err, "the verified key still loads: the delegation is not consulted")
		assert.Equal(t, authoritytest.Point(r.CAK), k.PublicKey())
	})
	t.Run("a key swapped on disk after load", func(t *testing.T) {
		cfg, creds := loadedConfig(t, r)
		_, other := newKey(t)
		writeKey(t, creds, credName, other)
		_, err := ForConfig(cfg)
		require.ErrorIs(t, err, ErrKeyChanged)
	})
	t.Run("a missing directory is named by its credential, never its path", func(t *testing.T) {
		cfg, _ := loadedConfig(t, r)
		cfg.CredentialsDir = filepath.Join(t.TempDir(), "missing")
		_, err := ForConfig(cfg)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "missing", "a refusal names the credential, never the directory")
	})
}
