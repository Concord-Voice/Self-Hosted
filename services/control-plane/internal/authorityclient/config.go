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
	"context"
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

	// anchors are the realm's anchors read at load. Every later read of the
	// trust file starts a fresh Trust from them; they are not read again.
	anchors ac.Anchors
	// trustPath is the trust file the poll reads again.
	trustPath string
	// tlsPin is the cp_tls_pins form of the control plane's TLS key, computed
	// at load. The key is not read again.
	tlsPin []byte
	// readCAK and sleep are readTrust's seams; nil outside tests.
	readCAK func() ([]byte, error)
	sleep   func(time.Duration)

	// issued is set only on a Config that Live.Signing returned. under and
	// notAfterMs are its delegation's (gen, serial) and not_after_ms, and
	// live the Live that issued it, so a caller that keeps it cannot sign
	// after its window or once that Live stops signing under it. They are
	// unexported because any holder can change Delegation.
	issued     bool
	under      ref
	notAfterMs uint64
	live       *Live
}

// RefusalReason is why the client refuses a delegation for signing.
type RefusalReason string

// The refusal reasons. LoadConfig refuses to start on each one. The poll
// reports each one, and signs on under the delegation the authority still
// runs.
const (
	RefusalEnrollExisting RefusalReason = "enroll_existing"
	RefusalCAKUnlisted    RefusalReason = "cak_unlisted"
	RefusalCPTLSUnpinned  RefusalReason = "cp_tls_unpinned"
	RefusalWindow         RefusalReason = "window"
)

// confirmDelay is how long readTrust waits before it reads an unlisted CAK
// again. Renew swaps the trust file before the CAK, so a read can land
// between the two moves.
const confirmDelay = 2 * time.Second

// String keeps the keys out of a formatted Config or *Config.
func (c Config) String() string {
	return fmt.Sprintf("authorityclient.Config{realm %s, %d URLs}", c.RealmID, len(c.URLs))
}

// GoString is String for %#v, which would otherwise print every field.
func (c Config) GoString() string { return c.String() }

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
	cfg.trustPath = e.trustPath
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
// delegation, and that delegation must pass accept for the CAK's public key
// and the TLS key's SPKI pin (SHA-384, the form tlspin.Pin computes from a
// minted certificate). Each refusal keeps its own text.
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
	cakPoint, err := point(cak)
	if err != nil {
		return nil, fmt.Errorf("%s: credential %s: %w", EnvCredentialsDir, credCAK, err)
	}
	tlsPoint, err := point(tlsKey)
	if err != nil {
		return nil, fmt.Errorf("%s: credential %s: %w", EnvCredentialsDir, credTLS, err)
	}
	pin, err := ac.TLSPin(tlsPoint)
	if err != nil {
		return nil, fmt.Errorf("%s: credential %s: %w", EnvCredentialsDir, credTLS, err)
	}
	if why := accept(d, cakPoint, pin, now); why != "" {
		return nil, loadRefusal(why)
	}
	dc, err := cloneDelegation(d)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvTrustPath, err)
	}
	return &Config{URLs: slices.Clone(urls), RealmID: a.RealmID, Trust: tr, Delegation: dc,
		tlsKey: tlsKey, cakPoint: cakPoint, authorityPoints: clonePoints(d.AuthorityTLSKeys),
		anchors: a, tlsPin: pin}, nil
}

// accept is the rule a delegation must pass before the client signs under
// it: its window holds now, it grants no enroll_existing, it pins the TLS key
// whose pin is tlsPin, and it lists the CAK whose point is cakPoint. It
// returns "" when it accepts. The startup check and the poll share it.
func accept(d ac.Delegation, cakPoint, tlsPin []byte, now time.Time) RefusalReason {
	if why := refuseWithoutCAK(d, tlsPin, now); why != "" {
		return why
	}
	if !slices.ContainsFunc(d.CAKPublicKeys, func(k []byte) bool { return bytes.Equal(k, cakPoint) }) {
		return RefusalCAKUnlisted
	}
	return ""
}

// refuseWithoutCAK is the part of accept that needs no CAK. The poll runs it
// before it reads the CAK, so a CAK that cannot be read hides none of these
// refusals.
func refuseWithoutCAK(d ac.Delegation, tlsPin []byte, now time.Time) RefusalReason {
	switch {
	case !validAt(d, now):
		return RefusalWindow
	case slices.Contains(d.Scope, ac.OpEnrollExisting):
		return RefusalEnrollExisting
	case !slices.ContainsFunc(d.CPTLSPins, func(p []byte) bool { return bytes.Equal(p, tlsPin) }):
		return RefusalCPTLSUnpinned
	}
	return ""
}

// loadRefusal is the startup check's text for each refusal.
func loadRefusal(why RefusalReason) error {
	switch why {
	case RefusalWindow:
		return fmt.Errorf("%s: the current delegation is not valid at load time", EnvTrustPath)
	case RefusalEnrollExisting:
		// A realm created before the authority stopped granting
		// enroll_existing keeps it until its operator runs renew. The client
		// does not start under such a delegation, so no release depends on
		// that renew having happened.
		return fmt.Errorf("%s: the current delegation grants %s: run the authority's renew first", EnvTrustPath, ac.OpEnrollExisting)
	case RefusalCAKUnlisted:
		return fmt.Errorf("%s: credential %s is not a CAK the current delegation lists", EnvCredentialsDir, credCAK)
	case RefusalCPTLSUnpinned:
		return fmt.Errorf("%s: credential %s is not pinned by the current delegation", EnvCredentialsDir, credTLS)
	}
	return fmt.Errorf("%s: the current delegation is refused", EnvTrustPath)
}

// trustRead is one read of the trust file. A halted read carries nothing
// else. Otherwise it names the current delegation and the authority TLS
// points it lists, as a pointSet, whether or not the client accepts it for
// signing. When
// the client accepts it, candidate is a Config for it. digest names the
// current delegation, so the next read can tell whether it changed. cakErr is
// a CAK that could not be read for its point: such a read has neither a
// candidate nor a refusal. trust is the read's own Trust, set on every read
// that is not halted; nothing mutates it once the read returns, so Live
// publishes it for VerifyPublished.
type trustRead struct {
	digest    []byte
	halted    bool
	current   ac.Delegation
	points    [][]byte
	candidate *Config
	refusal   RefusalReason
	cakErr    error
	trust     *ac.Trust
}

// pinning is r with points in place of the file's, after a re-pin failed:
// the rest of the read still applies.
func (r *trustRead) pinning(points [][]byte) *trustRead {
	out := *r
	out.points = clonePoints(points)
	return &out
}

// The kinds of TrustError.
const (
	// TrustRead: the trust file could not be read under the trust-file rule
	// (missing, unreadable, wrong mode, too large).
	TrustRead = "read"
	// TrustDecode: the file was read but does not decode, or does not hold
	// against the anchors.
	TrustDecode = "decode"
	// TrustRollback: the file's current delegation is older than one the
	// poll already read.
	TrustRollback = "rollback"
)

// TrustError is a trust read that failed, and how. Kind is TrustRead,
// TrustDecode or TrustRollback. It wraps the cause, whose text is not for a
// log line.
type TrustError struct {
	Kind string
	Err  error
}

func (e *TrustError) Error() string {
	return "authorityclient: trust file " + e.Kind + ": " + e.Err.Error()
}
func (e *TrustError) Unwrap() error { return e.Err }

var errTrustRollback = errors.New("the current delegation is older than one already read")

// trustHistory is what the poll keeps of the trust file for the life of the
// process: the digest of each current delegation it read, by (gen, serial),
// and the highest (gen, serial) read. It starts from the loaded delegation.
type trustHistory struct {
	high    ref
	digests map[ref][]byte
}

func newTrustHistory(d ac.Delegation) *trustHistory {
	k := refOf(d)
	return &trustHistory{high: k, digests: map[ref][]byte{k: ac.Digest(d.Encode())}}
}

// judge checks the current delegation d of a read, whose digest is digest.
// Another delegation already read at its (gen, serial) is a fork (T4), and
// forked is true. A delegation below the highest one read is a rollback, a
// *TrustError. Otherwise judge records d. A nil h accepts every d.
func (h *trustHistory) judge(d ac.Delegation, digest []byte) (forked bool, err error) {
	if h == nil {
		return false, nil
	}
	k := refOf(d)
	if known, ok := h.digests[k]; ok && !bytes.Equal(known, digest) {
		return true, nil
	}
	if k.less(h.high) {
		return false, &TrustError{Kind: TrustRollback, Err: errTrustRollback}
	}
	h.digests[k] = slices.Clone(digest)
	h.high = k
	return false, nil
}

// readTrust reads the trust file again under credfile's trust-file rule.
// Each read starts a fresh Trust from the anchors loaded at start, because a
// Trust is not safe for concurrent mutation. With hist, a fork across reads
// is a halted read and a rollback is an error. It reads the CAK for its point
// only when the current delegation changed since prev or prev did not accept
// it, and only once the refusals that need no CAK have passed, and drops the
// scalar as load does. A CAK the delegation does not list is read once more
// after confirmDelay before it is refused. A file that cannot be read or
// decoded is a *TrustError, and a ctx that ends during the wait is its error.
func (c *Config) readTrust(ctx context.Context, prev *trustRead, hist *trustHistory, now time.Time) (*trustRead, error) {
	tr, err := c.loadTrust()
	if err != nil {
		return nil, err
	}
	// Current reports false for a halted trust, which includes one with no
	// delegation for the current generation.
	d, ok := tr.Current()
	if !ok {
		return &trustRead{halted: true}, nil
	}
	dc, err := cloneDelegation(d)
	if err != nil {
		return nil, &TrustError{Kind: TrustDecode, Err: fmt.Errorf("%s: %w", EnvTrustPath, err)}
	}
	r := &trustRead{digest: ac.Digest(dc.Encode()), current: dc, points: pointSet(dc.AuthorityTLSKeys), trust: tr}
	forked, err := hist.judge(dc, r.digest)
	if err != nil {
		return nil, err
	}
	if forked {
		return &trustRead{halted: true}, nil
	}
	if prev != nil && prev.candidate != nil && bytes.Equal(prev.digest, r.digest) {
		if r.refusal = accept(dc, prev.candidate.cakPoint, c.tlsPin, now); r.refusal == "" {
			r.candidate = prev.candidate
		}
		return r, nil
	}
	var cakPoint []byte
	cakPoint, r.refusal, r.cakErr = c.checkCAK(ctx, dc, now)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.refusal == "" && r.cakErr == nil {
		if r.candidate, err = c.forDelegation(tr, dc, cakPoint); err != nil {
			return nil, &TrustError{Kind: TrustDecode, Err: err}
		}
	}
	return r, nil
}

// loadTrust reads the trust file into a fresh Trust. A halted trust is
// returned like any other, and every error is a *TrustError.
func (c *Config) loadTrust() (*ac.Trust, error) {
	b, err := credfile.ReadTrustFile(EnvTrustPath, c.trustPath, ac.CapTrust)
	if err != nil {
		return nil, &TrustError{Kind: TrustRead, Err: err}
	}
	tr, err := ac.NewTrust(c.anchors)
	if err != nil {
		return nil, &TrustError{Kind: TrustDecode, Err: fmt.Errorf("%s: %w", EnvAnchorsPath, err)}
	}
	var halt *ac.HaltError
	if err := tr.AddTrust(b); err != nil && !errors.As(err, &halt) {
		return nil, &TrustError{Kind: TrustDecode, Err: fmt.Errorf("%s: %w", EnvTrustPath, err)}
	}
	return tr, nil
}

// checkCAK runs accept on d. The refusals that need no CAK come first, and
// then it reads the CAK for its point. An unlisted CAK is read once more
// after confirmDelay before it is refused. A CAK that cannot be read is
// returned as the error, and is not a refusal. A ctx that ends during the
// wait ends it, and is returned as the error.
func (c *Config) checkCAK(ctx context.Context, d ac.Delegation, now time.Time) ([]byte, RefusalReason, error) {
	if why := refuseWithoutCAK(d, c.tlsPin, now); why != "" {
		return nil, why, nil
	}
	cakPoint, err := c.readCAKPoint()
	if err != nil {
		return nil, "", err
	}
	why := accept(d, cakPoint, c.tlsPin, now)
	if why != RefusalCAKUnlisted {
		return cakPoint, why, nil
	}
	if err := c.pause(ctx, confirmDelay); err != nil {
		return nil, "", err
	}
	if cakPoint, err = c.readCAKPoint(); err != nil {
		return nil, "", err
	}
	return cakPoint, accept(d, cakPoint, c.tlsPin, now), nil
}

// readCAKPoint reads the CAK for its public point and clears its scalar.
func (c *Config) readCAKPoint() ([]byte, error) {
	if c.readCAK != nil {
		return c.readCAK()
	}
	k, err := credfile.ReadKey(c.CredentialsDir, credCAK)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvCredentialsDir, err)
	}
	defer dropKey(k)
	return point(k)
}

// pause waits d, or until ctx ends, which it returns as ctx.Err().
func (c *Config) pause(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		c.sleep(d)
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// forDelegation is a Config like c for the accepted delegation d, signed
// with the CAK whose point is cakPoint, and the trust tr it was read from. It
// holds its own copy of d and no TLS key: only the loaded Config builds a
// client.
func (c *Config) forDelegation(tr *ac.Trust, d ac.Delegation, cakPoint []byte) (*Config, error) {
	dc, err := cloneDelegation(d)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvTrustPath, err)
	}
	out := c.derive(dc, cakPoint)
	out.Trust, out.anchors, out.trustPath, out.tlsPin = tr, c.anchors, c.trustPath, c.tlsPin
	return out, nil
}

// derive is the base that forDelegation and Live's issue share: a Config like
// c for d, which the caller has already copied, signed with the CAK whose
// point is cakPoint. It holds no TLS key and no Trust and is not loaded, so
// NewLive refuses it and only the loaded Config builds a client.
func (c *Config) derive(d ac.Delegation, cakPoint []byte) *Config {
	return &Config{URLs: slices.Clone(c.URLs), RealmID: c.RealmID, Delegation: d,
		CredentialsDir: c.CredentialsDir, cakPoint: slices.Clone(cakPoint),
		authorityPoints: clonePoints(d.AuthorityTLSKeys)}
}

// clonePoints is a deep copy of points.
func clonePoints(points [][]byte) [][]byte {
	out := make([][]byte, len(points))
	for i, p := range points {
		out[i] = slices.Clone(p)
	}
	return out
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
