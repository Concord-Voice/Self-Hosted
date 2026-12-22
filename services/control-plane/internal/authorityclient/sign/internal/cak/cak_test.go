package cak

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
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

// A Config that Live.Signing did not issue is refused before any read, even
// when its delegation lists the key on disk: field by field, anyone can
// build one.
func TestForConfigRefusesAConfigSigningDidNotIssue(t *testing.T) {
	k, priv := newKey(t)
	dir := credentialsDir(t)
	writeKey(t, dir, credName, priv)
	forged := &authorityclient.Config{RealmID: "realm", CredentialsDir: dir,
		Delegation: ac.Delegation{CAKPublicKeys: [][]byte{k.PublicKey()}}}
	_, err := ForConfig(forged)
	require.ErrorIs(t, err, ErrNotIssued)
	_, err = ForConfig(&authorityclient.Config{})
	require.ErrorIs(t, err, ErrNotIssued)
}

// clientRealm is a realm the client accepts: its delegation does not grant
// enroll_existing.
func clientRealm(t *testing.T, opts ...authoritytest.RealmOption) *authoritytest.Realm {
	t.Helper()
	return authoritytest.NewRealm(t, append([]authoritytest.RealmOption{func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	}}, opts...)...)
}

// fakeAuthority answers GET /v1/signer as an authority that runs r's
// current delegation, over r's authority TLS key, and returns its URL.
func fakeAuthority(t *testing.T, r *authoritytest.Realm) string {
	t.Helper()
	cert, err := tlspin.Mint(r.TLSKey, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	body := ac.Signer{RealmID: r.ID, ProductRootGen: r.Current.D.ProductRootGen, DelegationSerial: r.Current.D.Serial,
		Reconciled: 1, PopulationDigest: make([]byte, 48), Role: "leader", RSKDigest: ac.KeyDigest(r.RSK.PublicKey()),
		DiskReady: 1, ArchiveOK: 1, ClockSynced: 1, SubmitLayouts: []string{"layout"},
		Trust: ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()}.Encode()
	require.NotNil(t, body, "the fake signer encodes")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	srv.TLS = tlspin.ServerConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

// issued loads r against a fake authority that runs its current delegation,
// polls it until signing opens, and returns a Config that Live.Signing
// issued, with its credentials directory. Credentials are read only on
// Linux.
func issued(t *testing.T, r *authoritytest.Realm) (*authorityclient.Config, string) {
	t.Helper()
	cfg, creds := loadedConfig(t, r, fakeAuthority(t, r))
	live, err := authorityclient.NewLive(cfg)
	require.NoError(t, err)
	client, err := cfg.NewClient()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); live.Poll(ctx, client, quietHooks(t)) }()
	t.Cleanup(func() { cancel(); <-done })
	var out *authorityclient.Config
	require.Eventually(t, func() bool { out, err = live.Signing(time.Now()); return err == nil }, 10*time.Second, 10*time.Millisecond)
	return out, creds
}

// quietHooks logs each poll failure by class and asserts nothing.
func quietHooks(t *testing.T) authorityclient.PollHooks {
	return authorityclient.PollHooks{
		Refused:    func(why authorityclient.RefusalReason, _, _ uint64) { t.Log("refused", why) },
		Halted:     func() { t.Log("halted") },
		Failure:    func(class string, _ error) { t.Log("poll failure", class) },
		Adopted:    func(gen, serial uint64) { t.Log("adopted", gen, serial) },
		Fenced:     func(f authorityclient.FenceReason) { t.Log("fenced", f) },
		Repinned:   func(n int) { t.Log("repinned", n) },
		Expired:    func(gen, serial uint64) { t.Log("expired", gen, serial) },
		Unreadable: func() { t.Log("trust unreadable") },
	}
}

// Mutation: let SigningCAK accept a Config that was not issued.
func TestForConfigRefusesALoadedConfig(t *testing.T) {
	r := clientRealm(t)
	cfg, _ := loadedConfig(t, r, "https://authority.test:8443")
	_, err := ForConfig(cfg)
	require.ErrorIs(t, err, ErrNotIssued, "a LoadConfig result does not sign")
}

func TestForConfigRefusesAnExpiredIssue(t *testing.T) {
	// The window ends a few seconds from now: Live's clock is the real one.
	now := uint64(time.Now().UnixMilli()) // #nosec G115 -- the time now is after 1970
	r := clientRealm(t, authoritytest.WithWindow(now-3_600_000, now+4_000))
	cfg, _ := issued(t, r)
	k, err := ForConfig(cfg)
	require.NoError(t, err, "control: inside its window the issued Config signs")
	assert.Equal(t, authoritytest.Point(r.CAK), k.PublicKey())

	time.Sleep(time.Until(time.UnixMilli(int64(r.Current.D.NotAfterMs)))) // #nosec G115 -- a fixture's millisecond time
	_, err = ForConfig(cfg)
	require.ErrorIs(t, err, ErrNotIssued, "a kept Config does not sign after its window")
}

// Three issued Configs with distinct CAKs leave the first evicted: a key
// swapped on its disk since is seen, so it was read again. The newest is
// still cached, so a swap on its disk is not.
func TestCacheHoldsTwoKeys(t *testing.T) {
	ra, rb, rc := clientRealm(t), clientRealm(t), clientRealm(t)
	a, credsA := issued(t, ra)
	b, _ := issued(t, rb)
	c, credsC := issued(t, rc)
	_, err := ForConfig(a)
	require.NoError(t, err)
	_, err = ForConfig(b)
	require.NoError(t, err)
	kc, err := ForConfig(c)
	require.NoError(t, err)

	_, other := newKey(t)
	writeKey(t, credsA, credName, other)
	writeKey(t, credsC, credName, other)
	// Mutation: drop the eviction.
	_, err = ForConfig(a)
	require.ErrorIs(t, err, ErrKeyChanged, "the oldest key was dropped and read again")
	again, err := ForConfig(c)
	require.NoError(t, err)
	assert.Same(t, kc, again, "the newest key is still cached")
}

// loadedConfig loads r through LoadConfig from files, as the server will,
// with url as the authority, and returns the Config with its credentials
// directory. Credentials are read only on Linux.
func loadedConfig(t *testing.T, r *authoritytest.Realm, url string) (*authorityclient.Config, string) {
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
		authorityclient.EnvURLs:           url,
		authorityclient.EnvAnchorsPath:    public("anchors", r.AnchorBytes),
		authorityclient.EnvTrustPath:      public("trust", trust),
		authorityclient.EnvCredentialsDir: creds,
	}
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	return cfg, creds
}

// Each case has its own realm, so its CAK is not already cached.
func TestForConfigOnAnIssuedConfig(t *testing.T) {
	t.Run("the verified key signs", func(t *testing.T) {
		r := clientRealm(t)
		cfg, _ := issued(t, r)
		k, err := ForConfig(cfg)
		require.NoError(t, err)
		assert.Equal(t, authoritytest.Point(r.CAK), k.PublicKey())
		again, err := ForConfig(cfg)
		require.NoError(t, err)
		assert.Same(t, k, again, "the credential is read once per CAK")
	})
	t.Run("a delegation mutated after issue lists another key", func(t *testing.T) {
		cfg, creds := issued(t, clientRealm(t))
		_, other := newKey(t)
		writeKey(t, creds, credName, other)
		cfg.Delegation.CAKPublicKeys = [][]byte{authoritytest.Point(other)}
		_, err := ForConfig(cfg)
		require.ErrorIs(t, err, ErrKeyChanged, "the key is compared with the point Signing issued")
	})
	t.Run("a delegation mutated after issue lists no key", func(t *testing.T) {
		r := clientRealm(t)
		cfg, _ := issued(t, r)
		cfg.Delegation.CAKPublicKeys = nil
		k, err := ForConfig(cfg)
		require.NoError(t, err, "the verified key still loads: the delegation is not consulted")
		assert.Equal(t, authoritytest.Point(r.CAK), k.PublicKey())
	})
	t.Run("a key swapped on disk after issue", func(t *testing.T) {
		cfg, creds := issued(t, clientRealm(t))
		_, other := newKey(t)
		writeKey(t, creds, credName, other)
		_, err := ForConfig(cfg)
		require.ErrorIs(t, err, ErrKeyChanged)
		// Mutation: name the startup check again.
		assert.Contains(t, err.Error(), "the CAK Live.Signing issued", "the key is compared with the issued point")
	})
	t.Run("a missing directory is named by its credential, never its path", func(t *testing.T) {
		cfg, _ := issued(t, clientRealm(t))
		cfg.CredentialsDir = filepath.Join(t.TempDir(), "missing")
		_, err := ForConfig(cfg)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "missing", "a refusal names the credential, never the directory")
	})
}
