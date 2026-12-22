package authorityclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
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
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

const (
	testURL    = "https://authority.test:8443"
	testTrust  = "/etc/concord/authority/trust"
	testAnchor = "/etc/concord/authority/anchors"
	testCreds  = "/run/credentials/concord"
)

// newRealm is a test realm that no longer grants enroll_existing, as a
// realm's delegation must before the client starts (§ build).
func newRealm(t *testing.T, opts ...authoritytest.RealmOption) *authoritytest.Realm {
	t.Helper()
	without := func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	}
	return authoritytest.NewRealm(t, append([]authoritytest.RealmOption{without}, opts...)...)
}

func lookupOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

// fullEnv is every variable set to a well-formed value.
func fullEnv() map[string]string {
	return map[string]string{EnvURLs: testURL, EnvTrustPath: testTrust, EnvAnchorsPath: testAnchor, EnvCredentialsDir: testCreds}
}

// requireNoValue checks that err names name and quotes none of env's values.
func requireNoValue(t *testing.T, err error, name string, env map[string]string) {
	t.Helper()
	require.Error(t, err)
	assert.Contains(t, err.Error(), name)
	for _, v := range env {
		if v != "" {
			assert.NotContains(t, err.Error(), v, "the refusal quotes a value")
		}
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return k
}

// trustFile is the realm's trust file: the `trust` envelope of ds.
func trustFile(t *testing.T, ds ...authoritytest.SignedDelegation) []byte {
	t.Helper()
	items := make([][]byte, 0, len(ds))
	for _, d := range ds {
		items = append(items, d.Signed)
	}
	b := ac.TrustEnvelope{Items: items}.Encode()
	require.NotNil(t, b, "the trust file does not encode")
	return b
}

func TestLoadConfigDisabledWhenNothingIsSet(t *testing.T) {
	cfg, err := LoadConfig(lookupOf(map[string]string{"UNRELATED": "x"}))
	require.NoError(t, err)
	assert.Nil(t, cfg)
}

// A variable set without the URL list is a misspelt switch, not a client
// that is off: each one alone refuses, even set to the empty string.
func TestLoadConfigRefusesAnotherVariableWithoutTheURLs(t *testing.T) {
	for _, name := range []string{EnvTrustPath, EnvAnchorsPath, EnvCredentialsDir} {
		for _, value := range []string{testTrust, ""} {
			t.Run(fmt.Sprintf("%s=%q", name, value), func(t *testing.T) {
				// Mutation: drop the check, and this loads nothing without an error.
				cfg, err := LoadConfig(lookupOf(map[string]string{name: value}))
				assert.Nil(t, cfg)
				require.EqualError(t, err, name+" is set but "+EnvURLs+" is not")
			})
		}
	}
}

func TestLoadConfigRequiresEveryVariable(t *testing.T) {
	for _, name := range []string{EnvTrustPath, EnvAnchorsPath, EnvCredentialsDir} {
		t.Run(name+" unset", func(t *testing.T) {
			env := fullEnv()
			delete(env, name)
			cfg, err := LoadConfig(lookupOf(env))
			assert.Nil(t, cfg)
			requireNoValue(t, err, name, env)
			assert.Contains(t, err.Error(), "is required")
		})
		t.Run(name+" empty", func(t *testing.T) {
			env := fullEnv()
			env[name] = ""
			cfg, err := LoadConfig(lookupOf(env))
			assert.Nil(t, cfg)
			requireNoValue(t, err, name, env)
			assert.Contains(t, err.Error(), "is required")
		})
	}
}

func TestLoadConfigRefusesAPathThatIsNotCleanAndAbsolute(t *testing.T) {
	for _, name := range []string{EnvTrustPath, EnvAnchorsPath, EnvCredentialsDir} {
		for _, v := range []string{"relative/path", "/etc/concord/../concord/x", "/etc/concord/"} {
			t.Run(name+" "+v, func(t *testing.T) {
				env := fullEnv()
				env[name] = v
				_, err := LoadConfig(lookupOf(env))
				requireNoValue(t, err, name, env)
				assert.Contains(t, err.Error(), "clean absolute path")
			})
		}
	}
}

func TestParseURLsAcceptsOneToThreeHTTPSURLs(t *testing.T) {
	for raw, want := range map[string][]string{
		"https://a.test":                                   {"https://a.test"},
		"https://a.test/":                                  {"https://a.test"},
		"https://a.test:8443,https://b.test":               {"https://a.test:8443", "https://b.test"},
		"https://a.test,https://b.test,https://10.0.0.3:1": {"https://a.test", "https://b.test", "https://10.0.0.3:1"},
		"https://[2001:db8::1]:8443":                       {"https://[2001:db8::1]:8443"},
	} {
		got, err := parseURLs(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}
}

func TestLoadConfigRefusesBadURLs(t *testing.T) {
	for name, c := range map[string]struct{ raw, why string }{
		"empty (zero URLs)":   {"", "1 to 3 URLs"},
		"four URLs":           {"https://a.test,https://b.test,https://c.test,https://d.test", "1 to 3 URLs"},
		"empty first element": {",https://a.test", "URL 1 must start with https://"},
		"empty last element":  {"https://a.test,", "URL 2 must start with https://"},
		"http":                {"http://a.test", "URL 1 must start with https://"},
		"upper-case scheme":   {"HTTPS://a.test", "URL 1 must start with https://"},
		"leading space":       {"https://a.test, https://b.test", "URL 2 must start with https://"},
		"userinfo":            {"https://user:secret@a.test", "URL 1 must carry no user information"},
		"user without secret": {"https://user@a.test", "URL 1 must carry no user information"},
		"query":               {"https://a.test/?x=1", "URL 1 must carry no query"},
		"empty query":         {"https://a.test?", "URL 1 must carry no query"},
		"fragment":            {"https://a.test#frag", "URL 1 must carry no fragment"},
		"empty fragment":      {"https://a.test#", "URL 1 must carry no fragment"},
		"path":                {"https://a.test/authority", "URL 1 must carry no path"},
		"no host":             {"https://", "URL 1 must name a host"},
		"port only":           {"https://:8443", "URL 1 must name a host"},
		"port zero":           {"https://a.test:0", "URL 1 must name a port from 1 to 65535"},
		"port too large":      {"https://a.test:65536", "URL 1 must name a port from 1 to 65535"},
		"repeated":            {"https://a.test,https://a.test/", "URL 2 repeats an earlier one"},
		"does not parse":      {"https://a.test:x", "URL 1 does not parse"},
	} {
		t.Run(name, func(t *testing.T) {
			env := fullEnv()
			env[EnvURLs] = c.raw
			cfg, err := LoadConfig(lookupOf(env))
			assert.Nil(t, cfg)
			requireNoValue(t, err, EnvURLs, env)
			assert.Contains(t, err.Error(), c.why)
		})
	}
}

func TestBuildAcceptsTheRealmsKeysAndPassesTheDelegationThroughUnchanged(t *testing.T) {
	// Capabilities this build has never heard of must reach the caller as
	// signed, never filtered.
	caps := []string{"future.cap-1", "zz_unknown"}
	r := newRealm(t, func(d *ac.Delegation) { d.RequiredCaps = caps })
	urls := []string{"https://a.test", "https://b.test"}
	cfg, err := build(urls, r.AnchorBytes, trustFile(t, r.Current), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)

	assert.Equal(t, urls, cfg.URLs)
	assert.Equal(t, r.ID, cfg.RealmID)
	assert.Nil(t, cfg.Trust.Halted())
	assert.Equal(t, caps, cfg.Delegation.RequiredCaps)
	assert.Equal(t, r.Current.Msg, cfg.Delegation.Encode(), "the delegation is the signed one, field for field")
	assert.Equal(t, [][]byte{authoritytest.Point(r.TLSKey)}, cfg.Delegation.AuthorityTLSKeys)

	// The Config's delegation is a copy: changing it leaves the trust alone.
	cfg.Delegation.AuthorityTLSKeys[0][1] ^= 0xff
	cfg.Delegation.RequiredCaps[0] = "changed"
	cur, ok := cfg.Trust.Current()
	require.True(t, ok)
	assert.Equal(t, r.Current.Msg, cur.Encode())

	// The caller's URL slice is copied too.
	urls[0] = "https://changed.test"
	assert.Equal(t, "https://a.test", cfg.URLs[0])
}

func TestBuildRefusesKeysTheTrustDoesNotList(t *testing.T) {
	r := newRealm(t)
	trust := trustFile(t, r.Current)
	t.Run("CAK not in the trust", func(t *testing.T) {
		_, err := build([]string{testURL}, r.AnchorBytes, trust, newKey(t), r.CPTLS, time.Now())
		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvCredentialsDir+": credential cak is not a CAK the current delegation lists")
	})
	t.Run("TLS key not pinned", func(t *testing.T) {
		_, err := build([]string{testURL}, r.AnchorBytes, trust, r.CAK, newKey(t), time.Now())
		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvCredentialsDir+": credential cp-tls-key is not pinned by the current delegation")
	})
	t.Run("keys swapped", func(t *testing.T) {
		// The CP's TLS key is no CAK: the trust keeps the two sets apart. The
		// TLS pin is judged before the CAK, so that is the refusal named.
		_, err := build([]string{testURL}, r.AnchorBytes, trust, r.CPTLS, r.CAK, time.Now())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential cp-tls-key is not pinned")
	})
	t.Run("the authority's own TLS key is not the CP's", func(t *testing.T) {
		_, err := build([]string{testURL}, r.AnchorBytes, trust, r.CAK, r.TLSKey, time.Now())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential cp-tls-key is not pinned")
	})
}

func TestBuildRefusesTrustInputsThatDoNotHold(t *testing.T) {
	r := newRealm(t)
	other := newRealm(t)
	for name, c := range map[string]struct {
		anchors, trust []byte
		want           string
	}{
		"anchors do not decode":    {[]byte("not anchors"), trustFile(t, r.Current), EnvAnchorsPath + ":"},
		"trust does not decode":    {r.AnchorBytes, []byte("not a trust"), EnvTrustPath + ":"},
		"trust of another realm":   {r.AnchorBytes, trustFile(t, other.Current), EnvTrustPath + ": the trust holds no current delegation"},
		"anchors of another realm": {other.AnchorBytes, trustFile(t, r.Current), EnvTrustPath + ": the trust holds no current delegation"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := build([]string{testURL}, c.anchors, c.trust, r.CAK, r.CPTLS, time.Now())
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
}

func TestBuildRefusesAHaltedTrust(t *testing.T) {
	// A higher serial that lowers an earlier non-zero cutover halts the
	// trust (T4); each delegation alone is valid.
	r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
	first := r.Current
	lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
	_, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, first, lower), r.CAK, r.CPTLS, time.Now())
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), EnvTrustPath+": "), err.Error())
	var halt *ac.HaltError
	require.ErrorAs(t, err, &halt)
	assert.Equal(t, "T4: a higher serial lowers the cutover", halt.Rule)
}

// The current delegation must hold the load time, by the authority's own
// window rule: not_before_ms <= now < not_after_ms.
// A realm whose live delegation still grants enroll_existing (one created
// before the authority withheld it, not yet renewed) starts no client. The
// control proves the same realm without it loads.
func TestBuildRefusesADelegationThatGrantsEnrollExisting(t *testing.T) {
	granted := authoritytest.NewRealm(t) // the fixture's full scope includes it
	require.Contains(t, granted.Current.D.Scope, ac.OpEnrollExisting)
	// Mutation: drop the check, and this builds.
	_, err := build([]string{testURL}, granted.AnchorBytes, trustFile(t, granted.Current), granted.CAK, granted.CPTLS, time.Now())
	require.EqualError(t, err, EnvTrustPath+": the current delegation grants enroll_existing: run the authority's renew first")

	only := authoritytest.NewRealm(t, authoritytest.WithScope(ac.OpEnrollExisting))
	_, err = build([]string{testURL}, only.AnchorBytes, trustFile(t, only.Current), only.CAK, only.CPTLS, time.Now())
	require.ErrorContains(t, err, "grants enroll_existing")

	r := newRealm(t)
	require.NotContains(t, r.Current.D.Scope, ac.OpEnrollExisting)
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, r.Current), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)
	assert.Equal(t, r.Current.D.Scope, cfg.Delegation.Scope)
}

func TestBuildRefusesADelegationOutsideItsWindow(t *testing.T) {
	const nb, na = 1_800_000_000_000, 1_800_000_000_000 + 86_400_000
	r := newRealm(t, authoritytest.WithWindow(nb, na))
	trust := trustFile(t, r.Current)
	for _, c := range []struct {
		name string
		now  time.Time
		ok   bool
	}{
		{"before the window", time.UnixMilli(nb - 1), false},
		{"at not_before", time.UnixMilli(nb), true},
		{"inside the window", time.UnixMilli(nb + 3_600_000), true},
		{"the window's last millisecond", time.UnixMilli(na - 1), true},
		{"at not_after", time.UnixMilli(na), false},
		{"after the window", time.UnixMilli(na + 3_600_000), false},
		{"before 1970", time.UnixMilli(-1), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := build([]string{testURL}, r.AnchorBytes, trust, r.CAK, r.CPTLS, c.now)
			if c.ok {
				require.NoError(t, err)
				require.NotNil(t, cfg)
				return
			}
			assert.Nil(t, cfg)
			require.Error(t, err)
			assert.Equal(t, EnvTrustPath+": the current delegation is not valid at load time", err.Error())
		})
	}
}

// No format verb prints a key: the String and GoString methods cover a
// Config and a *Config alike.
func TestConfigFormatsWithoutKeys(t *testing.T) {
	r := newRealm(t)
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, r.Current), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)
	out := fmt.Sprintf("%v|%+v|%#v|%s|%v|%+v|%#v", cfg, cfg, cfg, cfg, *cfg, *cfg, *cfg)
	for _, k := range []*ecdsa.PrivateKey{r.CAK, r.CPTLS} {
		b, err := k.Bytes()
		require.NoError(t, err)
		for _, secret := range []string{k.D.String(), k.D.Text(16), fmt.Sprintf("%x", b), fmt.Sprint(b)} { //nolint:staticcheck // D is read only to prove it is not printed
			assert.NotContains(t, out, secret)
		}
	}
	assert.Contains(t, out, r.ID)
}

// Only LoadConfig marks a Config as loaded: build records the point it
// verified, but a Config from build or from a literal hands out none.
func TestCAKPublicKeyIsHandedOutOnlyForALoadedConfig(t *testing.T) {
	r := newRealm(t)
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, r.Current), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)
	assert.Equal(t, authoritytest.Point(r.CAK), cfg.cakPoint, "build records the verified point")
	for name, c := range map[string]*Config{
		"built":     cfg,
		"a literal": {RealmID: r.ID, Delegation: cfg.Delegation, CredentialsDir: testCreds},
		"nil":       nil,
	} {
		pt, ok := c.CAKPublicKey()
		assert.False(t, ok, name)
		assert.Nil(t, pt, name)
	}
}

// dropKey zeroes the scalar's words in place, and survives a key without one.
func TestDropKeyClearsTheScalar(t *testing.T) {
	k := newKey(t)
	words := k.D.Bits() //nolint:staticcheck // D is read only to prove it is cleared
	require.NotEmpty(t, words)
	dropKey(k)
	for i, w := range words {
		assert.Zero(t, w, "word %d of the scalar", i)
	}
	assert.Zero(t, k.D.Sign()) //nolint:staticcheck // D is read only to prove it is cleared
	assert.NotPanics(t, func() { dropKey(nil); dropKey(&ecdsa.PrivateKey{}) })
}

func TestNewClientUsesTheConfigsKeysAndPoints(t *testing.T) {
	r := newRealm(t)
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, r.Current), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)
	c, err := cfg.NewClient()
	require.NoError(t, err)
	require.NotNil(t, c)
}

// The pins are the ones recorded at load: a later change to the exported
// Delegation does not reach the client.
func TestNewClientPinsThePointsRecordedAtLoad(t *testing.T) {
	r := newRealm(t)
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, r.Current), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)
	require.NotEmpty(t, cfg.Delegation.AuthorityTLSKeys)
	recorded := cfg.authorityPoints[0][1]
	cfg.Delegation.AuthorityTLSKeys[0][1] ^= 0xff
	assert.Equal(t, recorded, cfg.authorityPoints[0][1], "the recorded points share no bytes with Delegation")
	cfg.Delegation.AuthorityTLSKeys = [][]byte{[]byte("not a point")}
	c, err := cfg.NewClient()
	require.NoError(t, err, "NewClient read the changed Delegation")
	require.NotNil(t, c)
}

// writeFile writes b at dir/name with mode.
func writeFile(t *testing.T, dir, name string, b []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, b, 0o600))
	require.NoError(t, os.Chmod(p, mode))
	return p
}

// realmFiles writes r's anchors and trust file and a 0700 credentials
// directory holding cak and cp-tls-key, and returns the environment naming them.
func realmFiles(t *testing.T, r *authoritytest.Realm, cak, tlsKey *ecdsa.PrivateKey) map[string]string {
	t.Helper()
	pub := t.TempDir()
	creds := t.TempDir()
	require.NoError(t, os.Chmod(creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	for name, k := range map[string]*ecdsa.PrivateKey{credCAK: cak, credTLS: tlsKey} {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		writeFile(t, creds, name, der, 0o400)
	}
	return map[string]string{
		EnvURLs:           testURL,
		EnvAnchorsPath:    writeFile(t, pub, "anchors", r.AnchorBytes, 0o644),
		EnvTrustPath:      writeFile(t, pub, "trust", trustFile(t, r.Current), 0o644),
		EnvCredentialsDir: creds,
	}
}

func TestLoadConfigNamesAnUnreadableTrustInputByItsVariable(t *testing.T) {
	r := newRealm(t)
	for _, name := range []string{EnvAnchorsPath, EnvTrustPath} {
		t.Run(name, func(t *testing.T) {
			env := realmFiles(t, r, r.CAK, r.CPTLS)
			env[name] = filepath.Join(t.TempDir(), "missing")
			_, err := LoadConfig(lookupOf(env))
			requireNoValue(t, err, name, env)
		})
	}
	t.Run("a group-writable trust file", func(t *testing.T) {
		env := realmFiles(t, r, r.CAK, r.CPTLS)
		require.NoError(t, os.Chmod(env[EnvTrustPath], 0o664)) // #nosec G302 -- the refused mode under test
		_, err := LoadConfig(lookupOf(env))
		requireNoValue(t, err, EnvTrustPath, env)
		assert.Contains(t, err.Error(), "writable by group or other")
	})
}

// Off Linux the credential read refuses, after the trust inputs were read and
// before any check of the keys.
func TestLoadConfigRefusesCredentialsOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("credentials are readable on Linux; TestLoadConfigFromFilesOnLinux covers it")
	}
	r := newRealm(t)
	env := realmFiles(t, r, r.CAK, r.CPTLS)
	cfg, err := LoadConfig(lookupOf(env))
	assert.Nil(t, cfg)
	requireNoValue(t, err, EnvCredentialsDir+": credential cak", env)
}

func TestLoadConfigFromFilesOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	r := newRealm(t)
	t.Run("happy path", func(t *testing.T) {
		env := realmFiles(t, r, r.CAK, r.CPTLS)
		cfg, err := LoadConfig(lookupOf(env))
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Equal(t, r.ID, cfg.RealmID)
		assert.Equal(t, []string{testURL}, cfg.URLs)
		assert.Equal(t, r.Current.Msg, cfg.Delegation.Encode())
		assert.True(t, cfg.tlsKey.Equal(r.CPTLS), "the TLS key read is the one written")
		assert.Equal(t, env[EnvCredentialsDir], cfg.CredentialsDir, "the signing tree reads the CAK from here")

		// The verified CAK point is recorded at load, handed out as a copy,
		// and unaffected by a later change to the delegation.
		pt, ok := cfg.CAKPublicKey()
		require.True(t, ok, "a loaded Config carries its verified CAK")
		assert.Equal(t, authoritytest.Point(r.CAK), pt)
		pt[1] ^= 0xff
		cfg.Delegation.CAKPublicKeys = [][]byte{authoritytest.Point(newKey(t))}
		again, ok := cfg.CAKPublicKey()
		require.True(t, ok)
		assert.Equal(t, authoritytest.Point(r.CAK), again)
	})
	t.Run("CAK not in the trust", func(t *testing.T) {
		env := realmFiles(t, r, newKey(t), r.CPTLS)
		_, err := LoadConfig(lookupOf(env))
		requireNoValue(t, err, EnvCredentialsDir+": credential cak is not a CAK", env)
	})
	t.Run("TLS key not pinned", func(t *testing.T) {
		env := realmFiles(t, r, r.CAK, newKey(t))
		_, err := LoadConfig(lookupOf(env))
		requireNoValue(t, err, EnvCredentialsDir+": credential cp-tls-key is not pinned", env)
	})
	t.Run("a clock past the delegation's window", func(t *testing.T) {
		// The realm's window ends 180 days less an hour from now.
		env := realmFiles(t, r, r.CAK, r.CPTLS)
		late := func() time.Time { return time.Now().Add(180 * 24 * time.Hour) }
		cfg, err := loadConfig(lookupOf(env), late)
		assert.Nil(t, cfg)
		requireNoValue(t, err, EnvTrustPath+": the current delegation is not valid at load time", env)
	})
	t.Run("a credential open to group", func(t *testing.T) {
		env := realmFiles(t, r, r.CAK, r.CPTLS)
		require.NoError(t, os.Chmod(filepath.Join(env[EnvCredentialsDir], credTLS), 0o440)) // #nosec G302 -- the refused mode under test
		_, err := LoadConfig(lookupOf(env))
		requireNoValue(t, err, EnvCredentialsDir+": credential cp-tls-key", env)
	})
}
