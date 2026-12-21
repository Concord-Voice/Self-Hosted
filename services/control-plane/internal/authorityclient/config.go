// Package authorityclient is the control plane's side of the account
// authority: the configuration that names the realm, the control plane's
// keys and the authority's addresses, and the checks that run when it loads.
//
// The client is off unless ACCOUNT_AUTHORITY_URLS is set. When it is set,
// every other variable is required, and loading reads the realm's anchors and
// trust file and the control plane's two keys, then refuses to start unless
// the trust's current delegation is valid at load time, lists the control
// plane's authorization key (CAK) and pins its TLS key. A refusal names the
// variable, never its value.
//
// cmd/server loads it at start-up and runs it through package startup.
package authorityclient

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/credfile"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The variables LoadConfig reads.
const (
	EnvURLs           = "ACCOUNT_AUTHORITY_URLS"
	EnvTrustPath      = "ACCOUNT_AUTHORITY_TRUST_PATH"
	EnvAnchorsPath    = "ACCOUNT_AUTHORITY_ANCHORS_PATH"
	EnvCredentialsDir = "ACCOUNT_AUTHORITY_CREDENTIALS_DIR"
)

// The credentials read from EnvCredentialsDir, each a P-384 PKCS#8 key. The
// names are the ones selfhost-authority.sh writes into the realm's cp/
// directory; its tls-key is the authority's own key and lives elsewhere.
const (
	credCAK = "cak"
	credTLS = "cp-tls-key" // #nosec G101 -- a file name, not a credential.
)

// Config is the loaded configuration. It holds the TLS key unexported and
// never formats it: String and GoString print no key.
type Config struct {
	// URLs are the authority nodes, each "https://host[:port]", in the
	// order the client tries them.
	URLs []string
	// RealmID is the anchors' realm.
	RealmID string
	// Trust is the realm's trust: the anchors plus every delegation and
	// succession the trust file holds. It is not safe for concurrent
	// mutation.
	Trust *ac.Trust
	// Delegation is a copy of the trust's current delegation, passed
	// through unchanged: its AuthorityTLSKeys are the points the client
	// pins, and its RequiredCaps, Scope and AcceptedVersions are exactly as
	// signed, never filtered to what this build understands.
	Delegation ac.Delegation

	// CredentialsDir is the directory that holds the control plane's keys.
	// The CAK is not kept here: loading checks it against the current
	// delegation, records its public point and clears it, and only the
	// signing tree reads it again, under the same credential rules and only
	// if it is still that key, so the private key is held nowhere outside
	// that tree.
	CredentialsDir string

	// tlsKey is the control plane's TLS client key; only NewClient reads it.
	tlsKey *ecdsa.PrivateKey
	// cakPoint is the public point of the CAK the startup check found listed
	// by the current delegation. loaded is set by LoadConfig alone, so a
	// Config built field by field carries no verified CAK.
	cakPoint []byte
	// authorityPoints are the current delegation's authority TLS points,
	// copied at load; NewClient pins these, so a later change to Delegation
	// does not change which authority the client accepts.
	authorityPoints [][]byte
	loaded          bool
}

// String keeps the keys out of a formatted Config or *Config.
func (c Config) String() string {
	return fmt.Sprintf("authorityclient.Config{realm %s, %d URLs}", c.RealmID, len(c.URLs))
}

// GoString is String for %#v, which would otherwise print every field.
func (c Config) GoString() string { return c.String() }

// CAKPublicKey returns a copy of the 97-byte public point of the CAK that the
// startup check verified against the then-current delegation, and true, for
// a Config that LoadConfig returned. Any other Config returns nil and false.
// The point is recorded at load, so a later change to Delegation does not
// change which key the signing tree accepts.
func (c *Config) CAKPublicKey() ([]byte, bool) {
	if c == nil || !c.loaded || len(c.cakPoint) == 0 {
		return nil, false
	}
	return slices.Clone(c.cakPoint), true
}

// NewClient builds the transport to the authority over the control plane's
// TLS key and the authority TLS points the current delegation listed at
// load. It opens no connection.
func (c *Config) NewClient() (*send.Client, error) {
	return send.New(c.URLs, c.tlsKey, c.authorityPoints)
}

// env is the variables LoadConfig read, checked for shape only.
type env struct {
	urls                          []string
	trustPath, anchorsPath, creds string
}

// LoadConfig reads the configuration through lookup, which has
// os.LookupEnv's shape. With ACCOUNT_AUTHORITY_URLS unset it returns nil and
// no error: the client is disabled. Otherwise every variable is required, the
// anchors and trust file are read under credfile's trust-file rule at the
// codec's own caps, the keys under its credential rule, and the result must
// pass the startup checks. Credentials are read only on Linux.
func LoadConfig(lookup func(string) (string, bool)) (*Config, error) {
	return loadConfig(lookup, time.Now)
}

// loadConfig is LoadConfig with its clock injected; the delegation's window
// is checked against now's reading when the inputs have been read.
func loadConfig(lookup func(string) (string, bool), now func() time.Time) (*Config, error) {
	e, enabled, err := readEnv(lookup)
	if err != nil || !enabled {
		return nil, err
	}
	anchors, err := credfile.ReadTrustFile(EnvAnchorsPath, e.anchorsPath, ac.CapAnchors)
	if err != nil {
		return nil, err
	}
	trust, err := credfile.ReadTrustFile(EnvTrustPath, e.trustPath, ac.CapTrust)
	if err != nil {
		return nil, err
	}
	cak, err := credfile.ReadKey(e.creds, credCAK)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvCredentialsDir, err)
	}
	// Loading needs the CAK only for its public point; on every way out its
	// scalar is cleared and the key dropped.
	defer dropKey(cak)
	tlsKey, err := credfile.ReadKey(e.creds, credTLS)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvCredentialsDir, err)
	}
	cfg, err := build(e.urls, anchors, trust, cak, tlsKey, now())
	if err != nil {
		return nil, err
	}
	cfg.CredentialsDir = e.creds
	cfg.loaded = true
	return cfg, nil
}

// dropKey clears the private scalar of k, a key that loading needed only for
// its public point. That is as far as Go allows: the words of k.D are zeroed
// in place, but a copy the crypto packages made (a cached FIPS key, the
// parse's intermediate buffers) stays until the collector reclaims it once
// k is unreachable, and nothing here holds k after loading returns.
func dropKey(k *ecdsa.PrivateKey) {
	if k == nil || k.D == nil { //nolint:staticcheck // D is cleared, never read for its value
		return
	}
	clear(k.D.Bits()) //nolint:staticcheck // D is cleared, never read for its value
	k.D.SetInt64(0)   //nolint:staticcheck // D is cleared, never read for its value
}

// readEnv is LoadConfig's pure half: enabled is false when the URL list is
// unset. Set, even to the empty string, the list must parse and every other
// variable must be a clean absolute path. Unset while another of the
// variables is set is refused, so a misspelt switch is never a client that is
// silently off.
func readEnv(lookup func(string) (string, bool)) (e env, enabled bool, err error) {
	raw, set := lookup(EnvURLs)
	if !set {
		for _, name := range []string{EnvTrustPath, EnvAnchorsPath, EnvCredentialsDir} {
			if _, ok := lookup(name); ok {
				return env{}, false, fmt.Errorf("%s is set but %s is not", name, EnvURLs)
			}
		}
		return env{}, false, nil
	}
	if e.urls, err = parseURLs(raw); err != nil {
		return env{}, false, fmt.Errorf("%s: %w", EnvURLs, err)
	}
	for _, v := range []struct {
		name string
		dst  *string
	}{{EnvTrustPath, &e.trustPath}, {EnvAnchorsPath, &e.anchorsPath}, {EnvCredentialsDir, &e.creds}} {
		s, ok := lookup(v.name)
		switch {
		case !ok || s == "":
			return env{}, false, fmt.Errorf("%s is required when %s is set", v.name, EnvURLs)
		case !filepath.IsAbs(s) || filepath.Clean(s) != s:
			return env{}, false, fmt.Errorf("%s must be a clean absolute path", v.name)
		}
		*v.dst = s
	}
	return e, true, nil
}

// parseURLs reads 1 to send.MaxNodes comma-separated URLs. Each must be exactly
// "https://host" or "https://host:port" with an optional "/", and no two may
// be the same. A refusal names the element's position, never its text.
func parseURLs(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	if raw == "" || len(parts) > send.MaxNodes {
		return nil, fmt.Errorf("must list 1 to %d URLs", send.MaxNodes)
	}
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		base, err := parseURL(p)
		if err != nil {
			return nil, fmt.Errorf("URL %d %w", i+1, err)
		}
		if slices.Contains(out, base) {
			return nil, fmt.Errorf("URL %d repeats an earlier one", i+1)
		}
		out = append(out, base)
	}
	return out, nil
}

// parseURL is one element's rule. It returns the URL as scheme and host, the
// base every request path is appended to.
func parseURL(s string) (string, error) {
	if !strings.HasPrefix(s, "https://") {
		return "", errors.New("must start with https://")
	}
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return "", errors.New("does not parse")
	case u.User != nil:
		return "", errors.New("must carry no user information")
	case u.RawQuery != "" || u.ForceQuery:
		return "", errors.New("must carry no query")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return "", errors.New("must carry no fragment")
	case u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "":
		return "", errors.New("must carry no path")
	case u.Hostname() == "":
		return "", errors.New("must name a host")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return "", errors.New("must name a port from 1 to 65535")
		}
	}
	return "https://" + u.Host, nil
}

// build is the startup checks over what LoadConfig read: the anchors start
// the trust, the trust file must leave it unhalted with a current
// delegation, that delegation's window must hold now, and it must list the
// CAK's public key and pin the TLS key's SPKI (SHA-384, the form tlspin.Pin
// computes from a minted certificate).
func build(urls []string, anchors, trust []byte, cak, tlsKey *ecdsa.PrivateKey, now time.Time) (*Config, error) {
	a, err := ac.DecodeAnchors(anchors)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvAnchorsPath, err)
	}
	tr, err := ac.NewTrust(a)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvAnchorsPath, err)
	}
	if err := tr.AddTrust(trust); err != nil {
		return nil, fmt.Errorf("%s: %w", EnvTrustPath, err)
	}
	d, ok := tr.Current()
	if !ok {
		return nil, fmt.Errorf("%s: the trust holds no current delegation for the realm", EnvTrustPath)
	}
	if !validAt(d, now) {
		return nil, fmt.Errorf("%s: the current delegation is not valid at load time", EnvTrustPath)
	}
	// A realm created before the authority stopped granting enroll_existing
	// keeps it until its operator runs renew. The client does not start under
	// such a delegation, so no release depends on that renew having happened.
	if slices.Contains(d.Scope, ac.OpEnrollExisting) {
		return nil, fmt.Errorf("%s: the current delegation grants %s: run the authority's renew first", EnvTrustPath, ac.OpEnrollExisting)
	}
	cakPoint, err := point(cak)
	if err != nil {
		return nil, fmt.Errorf("%s: credential %s: %w", EnvCredentialsDir, credCAK, err)
	}
	if !slices.ContainsFunc(d.CAKPublicKeys, func(k []byte) bool { return bytes.Equal(k, cakPoint) }) {
		return nil, fmt.Errorf("%s: credential %s is not a CAK the current delegation lists", EnvCredentialsDir, credCAK)
	}
	tlsPoint, err := point(tlsKey)
	if err != nil {
		return nil, fmt.Errorf("%s: credential %s: %w", EnvCredentialsDir, credTLS, err)
	}
	pin, err := ac.TLSPin(tlsPoint)
	if err != nil {
		return nil, fmt.Errorf("%s: credential %s: %w", EnvCredentialsDir, credTLS, err)
	}
	if !slices.ContainsFunc(d.CPTLSPins, func(p []byte) bool { return bytes.Equal(p, pin) }) {
		return nil, fmt.Errorf("%s: credential %s is not pinned by the current delegation", EnvCredentialsDir, credTLS)
	}
	dc, err := cloneDelegation(d)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvTrustPath, err)
	}
	points := make([][]byte, len(d.AuthorityTLSKeys))
	for i, p := range d.AuthorityTLSKeys {
		points[i] = slices.Clone(p)
	}
	return &Config{URLs: slices.Clone(urls), RealmID: a.RealmID, Trust: tr, Delegation: dc,
		tlsKey: tlsKey, cakPoint: cakPoint, authorityPoints: points}, nil
}

// validAt is the authority's own window rule: not_before_ms <= now <
// not_after_ms, in Unix milliseconds. A time before 1970 is outside every
// window.
func validAt(d ac.Delegation, now time.Time) bool {
	ms := now.UnixMilli()
	if ms < 0 {
		return false
	}
	n := uint64(ms)
	return d.NotBeforeMs <= n && n < d.NotAfterMs
}

// point is k's 97-byte uncompressed public point.
func point(k *ecdsa.PrivateKey) ([]byte, error) {
	if k == nil {
		return nil, errors.New("no key")
	}
	e, err := k.PublicKey.ECDH()
	if err != nil {
		return nil, errors.New("not a P-384 key")
	}
	return e.Bytes(), nil
}

// cloneDelegation is a deep copy made by decoding the delegation's own
// encoding: Trust.Current shares its slices with the retained record, which
// no holder of a Config may change, and a round trip copies every field the
// contract defines without a field list here to keep in step.
func cloneDelegation(d ac.Delegation) (ac.Delegation, error) {
	b := d.Encode()
	if b == nil {
		return ac.Delegation{}, errors.New("the current delegation does not encode")
	}
	return ac.DecodeDelegation(b)
}
