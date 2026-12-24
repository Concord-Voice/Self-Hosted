package authorityclient

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// Observation is one read of the authority's GET /v1/signer: its realm, the
// (product_root_gen, delegation_serial) it has installed, and the digest of
// the RSK it signs with.
type Observation struct {
	RealmID     string
	Gen, Serial uint64
	RSKDigest   []byte
}

// FenceReason is why signing is closed.
type FenceReason string

// The fence reasons.
const (
	// FenceBoot: no observation since this process started.
	FenceBoot FenceReason = "boot"
	// FenceRefused: the authority runs a delegation the client refused.
	FenceRefused FenceReason = "refused"
	// FenceAhead: the authority runs a delegation the client does not hold.
	FenceAhead FenceReason = "ahead"
	// FenceBehind: the authority runs a delegation older than every one the
	// client accepted, after a restore or a rollback.
	FenceBehind FenceReason = "behind"
	// FenceExpired: now, or a request's asserted time, is outside the window
	// of the delegation the authority runs.
	FenceExpired FenceReason = "expired"
	// FenceHalted: the trust file halted. Only a restart clears it.
	FenceHalted FenceReason = "halted"
	// FenceMismatch: the authority named another realm, or an RSK its
	// delegation does not list.
	FenceMismatch FenceReason = "mismatch"
	// FenceTrustUnreadable: the last trustFailLimit reads of the trust file
	// failed. The first good read ends it.
	FenceTrustUnreadable FenceReason = "trust_unreadable"
)

// ErrSigningFenced is every refusal of Live.Signing.
var ErrSigningFenced = errors.New("authorityclient: signing is fenced")

// FencedError is a refusal of Live.Signing and why. It wraps
// ErrSigningFenced.
type FencedError struct{ Reason FenceReason }

func (e *FencedError) Error() string { return ErrSigningFenced.Error() + ": " + string(e.Reason) }
func (e *FencedError) Unwrap() error { return ErrSigningFenced }

// Live is the client's view of the authority while it runs: the TLS points
// it pins and whether, and under which CAK, it may sign. The poll is its only
// writer. Every reader loads one immutable snapshot per call.
type Live struct {
	cfg   *Config
	snap  atomic.Pointer[snapshot]
	nudge chan struct{}
	now   func() time.Time
	// suspect is set by Nudge: the next trust read reads the CAK again even
	// when the trust file is unchanged.
	suspect atomic.Bool
	// polled is set by the first Poll; a second one panics.
	polled atomic.Bool
	// verifyMu serializes VerifyPublished and VerifyCovered on the published
	// Trust, which is not safe for concurrent mutation (spec § 7).
	verifyMu sync.Mutex
}

// ref names a delegation by (product_root_gen, serial).
type ref struct{ gen, serial uint64 }

func refOf(d ac.Delegation) ref { return ref{d.ProductRootGen, d.Serial} }

func (a ref) less(b ref) bool { return a.gen < b.gen || (a.gen == b.gen && a.serial < b.serial) }

// snapshot is one published view. It is never changed once stored.
type snapshot struct {
	points   [][]byte  // a pointSet, so a reorder is no change
	accepted []*Config // at most two: the one signed under, and the newest read
	refused  *ref      // the newest delegation the trust file held and the client refused
	obs      *Observation
	halted   bool
	// unreadable is an outage of the trust file: its last trustFailLimit
	// reads failed.
	unreadable bool
	// trust is the newest read's Trust, for the verify methods: every read that
	// is not halted publishes its own, a signing refusal included; a halt or an
	// outage publishes nil, and a failed or rolled-back read changes nothing.
	// It is never part of an issued Config.
	trust *ac.Trust

	// The signing view, derived from the fields above by view.
	match    *Config // the accepted delegation the observation names
	fence    FenceReason
	mismatch string // "realm" or "rsk", with FenceMismatch
}

// transition is what one apply changed, for the poll to report.
type transition struct {
	adopted   *ref        // signing opened on this delegation
	fenced    FenceReason // signing closed, or closed for another reason
	expired   *ref        // the delegation signed under left its window
	repinned  bool        // the TLS points changed
	points    int         // how many points, when they changed
	refused   RefusalReason
	refusedAt ref
	halted    bool // the trust halted, reported once
	mismatch  string
	// unreadable is the start of a trust file outage, reported once per
	// outage.
	unreadable bool
}

// NewLive starts the view from cfg, which LoadConfig must have returned: a
// Config that Live.Signing issued, or one a trust read built, is not loaded
// and is refused. Its delegation is the first accepted one, but signing stays
// closed (boot) until the poll applies the first observation. The Live keeps
// its own copy of cfg, so a later change to cfg, such as to its exported
// Delegation, does not reach the poll; a delegation that cannot be copied is
// refused.
func NewLive(cfg *Config) (*Live, error) {
	if cfg == nil || !cfg.loaded {
		return nil, errors.New("authorityclient: NewLive takes only a Config that LoadConfig returned")
	}
	own, err := cfg.private()
	if err != nil {
		return nil, err
	}
	l := &Live{cfg: own, nudge: make(chan struct{}, 1), now: time.Now}
	s := &snapshot{points: pointSet(own.authorityPoints), accepted: []*Config{own}}
	s.view(own.RealmID, l.now())
	l.snap.Store(s)
	return l, nil
}

// private is a deep copy of the loaded c for a Live to keep: its delegation
// and every slice are its own. It keeps c's TLS key, Trust and seams, and is
// loaded as c is.
func (c *Config) private() (*Config, error) {
	dc, err := cloneDelegation(c.Delegation)
	if err != nil {
		return nil, fmt.Errorf("authorityclient: NewLive could not copy the Config's delegation: %w", err)
	}
	own := *c
	own.URLs, own.Delegation, own.cakPoint = slices.Clone(c.URLs), dc, slices.Clone(c.cakPoint)
	own.authorityPoints, own.tlsPin = clonePoints(c.authorityPoints), slices.Clone(c.tlsPin)
	own.anchors.PrimaryA, own.anchors.PrimaryB = slices.Clone(c.anchors.PrimaryA), slices.Clone(c.anchors.PrimaryB)
	own.anchors.RecoveryA, own.anchors.RecoveryB = slices.Clone(c.anchors.RecoveryA), slices.Clone(c.anchors.RecoveryB)
	return &own, nil
}

// errIssue is a Signing whose delegation could not be copied for the Config
// it issues. It is not a fence: nothing the authority or the trust file did
// causes it.
var errIssue = errors.New("authorityclient: the delegation signed under could not be copied")

// Signing returns the Config to sign one request under, or a *FencedError.
// It checks the delegation's window at now and at assertedAt, the time the
// request asserts. Ask it for each request and never keep the answer. A
// delegation that cannot be copied is an internal error, not a fence.
func (l *Live) Signing(assertedAt time.Time) (*Config, error) {
	s := l.snap.Load()
	if s.fence != "" {
		return nil, &FencedError{Reason: s.fence}
	}
	d := s.match.Delegation
	if !validAt(d, l.now()) || !validAt(d, assertedAt) {
		return nil, &FencedError{Reason: FenceExpired}
	}
	return s.match.issue(l)
}

// Nudge asks the poll to run as soon as its gap allows, and to read the CAK
// again on that poll even when the trust file is unchanged. It never blocks,
// and nudges before a poll count as one.
func (l *Live) Nudge() {
	l.suspect.Store(true)
	select {
	case l.nudge <- struct{}{}:
	default:
	}
}

// errNotIssued is a SigningCAK on a Config that Live.Signing did not return,
// or one whose delegation's not_after_ms has passed.
var errNotIssued = errors.New("authorityclient: the Config was not issued by Live.Signing, or its window has passed")

// errMoved is a SigningCAK whose Live now signs under another delegation
// than the one its Config was issued under. It wraps ErrSigningFenced: the
// delegation the Config names is fenced.
var errMoved = fmt.Errorf("%w: the Live signs under another delegation", ErrSigningFenced)

// SigningCAK returns a copy of the public point of the CAK to sign with only
// for a Config that Live.Signing returned, whose delegation's not_after_ms is
// still ahead, and while that Live still signs under the same (gen, serial):
// it loads the Live's snapshot again, so a fence that closed after Signing,
// such as while TxSign ran its database steps, stops the signature here. A
// fence that closed, or moved to another delegation, since the issue is an
// error that wraps ErrSigningFenced. Any other Config is an error that does
// not.
func (c *Config) SigningCAK() ([]byte, error) {
	if c == nil || !c.issued || len(c.cakPoint) == 0 || c.live == nil {
		return nil, errNotIssued
	}
	// Past not_after the delegation no longer signs, the same refusal
	// Signing gives for it.
	if ms := c.live.now().UnixMilli(); ms < 0 || uint64(ms) >= c.notAfterMs {
		return nil, &FencedError{Reason: FenceExpired}
	}
	// An open fence always has a match.
	s := c.live.snap.Load()
	if s.fence != "" {
		return nil, &FencedError{Reason: s.fence}
	}
	if refOf(s.match.Delegation) != c.under {
		return nil, errMoved
	}
	return slices.Clone(c.cakPoint), nil
}

// issue is a copy of c that signs under l: its own delegation and points, no
// TLS key and no Trust, not loaded, and the (gen, serial) and not_after_ms
// it was issued under.
func (c *Config) issue(l *Live) (*Config, error) {
	dc, err := cloneDelegation(c.Delegation)
	if err != nil {
		return nil, errIssue
	}
	out := c.derive(dc, c.cakPoint)
	out.issued, out.under, out.notAfterMs, out.live = true, refOf(dc), dc.NotAfterMs, l
	return out, nil
}

// apply is the only writer of the snapshot. r is this tick's trust read and
// o its observation; either is nil when it could not be read, and then the
// last one stands. unreadable is a trust file outage, which the poll counts.
// A halt is sticky: after it, the trust is not followed.
func (l *Live) apply(r *trustRead, o *Observation, unreadable bool) transition {
	old := l.snap.Load()
	s := *old
	var tr transition
	if o != nil {
		oc := *o
		oc.RSKDigest = slices.Clone(o.RSKDigest)
		s.obs = &oc
	}
	s.unreadable = unreadable
	if r != nil && !s.halted {
		s.take(r, l.cfg.RealmID, l.now(), &tr)
	}
	if unreadable {
		s.trust = nil
	}
	s.view(l.cfg.RealmID, l.now())
	if s.same(old) {
		return tr
	}
	l.snap.Store(&s)
	diff(old, &s, &tr)
	return tr
}

// take applies a trust read to s, which is not halted: a halt, or the read's
// points, candidate and refusal.
func (s *snapshot) take(r *trustRead, realm string, now time.Time, tr *transition) {
	if r.halted {
		s.halted, tr.halted, s.trust = true, true, nil
		return
	}
	s.points = pointSet(r.points)
	// A refusal is about signing under the read's delegation, not about the
	// authority's chain: the read's Trust is authenticated under the anchors
	// either way, and keeping an older one would verify against a stale
	// high-water mark.
	s.trust = r.trust
	if r.candidate != nil {
		s.view(realm, now)
		s.accepted = admit(s.accepted, s.match, r.candidate)
	}
	if r.refusal == "" {
		return
	}
	k := refOf(r.current)
	s.refused = &k
	tr.refused, tr.refusedAt = r.refusal, k
	// A delegation refused now is refused even when it was accepted before,
	// such as one whose CAK changed on disk. A window refusal is an expiry,
	// which view fences itself.
	if r.refusal != RefusalWindow {
		s.accepted = drop(s.accepted, k)
	}
}

// admit adds cand to accepted, which keeps at most two delegations: the one
// the observation names, or with none the newest already accepted, and cand.
// A candidate for a delegation already held replaces it, so the CAK follows
// the disk.
func admit(accepted []*Config, match, cand *Config) []*Config {
	k := refOf(cand.Delegation)
	for i, c := range accepted {
		if refOf(c.Delegation) != k {
			continue
		}
		if c == cand {
			return accepted
		}
		out := slices.Clone(accepted)
		out[i] = cand
		return out
	}
	keep := match
	if keep == nil && len(accepted) > 0 {
		keep = accepted[len(accepted)-1]
	}
	if keep == nil {
		return []*Config{cand}
	}
	return []*Config{keep, cand}
}

// pointSet is a sorted deep copy of points without duplicates, the form the
// snapshot and a trust read keep the TLS points in, so the same points in
// another order are no change.
func pointSet(points [][]byte) [][]byte {
	out := clonePoints(points)
	slices.SortFunc(out, bytes.Compare)
	return slices.CompactFunc(out, bytes.Equal)
}

// drop is accepted less the delegation k.
func drop(accepted []*Config, k ref) []*Config {
	return slices.DeleteFunc(slices.Clone(accepted), func(c *Config) bool { return refOf(c.Delegation) == k })
}

// view derives the signing view: rule 2 less the per-request window check,
// which Signing makes. It compares encodings by bytes and does no curve
// arithmetic.
func (s *snapshot) view(realm string, now time.Time) {
	s.match, s.fence, s.mismatch = nil, "", ""
	switch {
	case s.halted:
		s.fence = FenceHalted
		return
	case s.unreadable:
		s.fence = FenceTrustUnreadable
		return
	case s.obs == nil:
		s.fence = FenceBoot
		return
	case s.obs.RealmID != realm:
		s.fence, s.mismatch = FenceMismatch, "realm"
		return
	}
	o := ref{s.obs.Gen, s.obs.Serial}
	// With nothing accepted (the only one was refused) no observation is
	// behind.
	behind := len(s.accepted) > 0
	for _, c := range s.accepted {
		k := refOf(c.Delegation)
		if k == o {
			s.match = c
		}
		if !o.less(k) {
			behind = false
		}
	}
	switch {
	case s.match == nil && s.refused != nil && *s.refused == o:
		s.fence = FenceRefused
	case s.match == nil && behind:
		s.fence = FenceBehind
	case s.match == nil:
		s.fence = FenceAhead
	case !listsRSK(s.match.Delegation, s.obs.RSKDigest):
		s.fence, s.mismatch = FenceMismatch, "rsk"
	case !validAt(s.match.Delegation, now):
		s.fence = FenceExpired
	}
}

// listsRSK reports whether d lists an RSK whose ac.KeyDigest is digest. The
// authority computes rsk_digest the same way, over the encoding its RSK
// shares with the delegation (signer.P384.PublicKey, which checkNodeKeys
// requires the delegation to list).
func listsRSK(d ac.Delegation, digest []byte) bool {
	return slices.ContainsFunc(d.RSKPublicKeys, func(k []byte) bool { return bytes.Equal(ac.KeyDigest(k), digest) })
}

// same reports whether s and o publish the same view. A new Trust is a
// change, so a good read is stored even when nothing else moved; diff
// reports no transition for it.
func (s *snapshot) same(o *snapshot) bool {
	return slices.EqualFunc(s.points, o.points, bytes.Equal) && slices.Equal(s.accepted, o.accepted) &&
		sameRef(s.refused, o.refused) && sameObs(s.obs, o.obs) && s.halted == o.halted &&
		s.unreadable == o.unreadable && s.match == o.match && s.fence == o.fence && s.mismatch == o.mismatch &&
		s.trust == o.trust
}

func sameRef(a, b *ref) bool { return a == b || (a != nil && b != nil && *a == *b) }

func sameObs(a, b *Observation) bool {
	return a == b || (a != nil && b != nil && a.RealmID == b.RealmID && a.Gen == b.Gen && a.Serial == b.Serial &&
		bytes.Equal(a.RSKDigest, b.RSKDigest))
}

// diff records in tr how the view moved from old to s.
func diff(old, s *snapshot, tr *transition) {
	open, wasOpen := s.fence == "", old.fence == ""
	if open && (!wasOpen || refOf(old.match.Delegation) != refOf(s.match.Delegation)) {
		k := refOf(s.match.Delegation)
		tr.adopted = &k
	}
	if !open && s.fence != old.fence {
		tr.fenced = s.fence
	}
	if s.fence == FenceExpired && old.fence != FenceExpired {
		k := refOf(s.match.Delegation)
		tr.expired = &k
	}
	if s.fence == FenceMismatch && (old.fence != FenceMismatch || old.mismatch != s.mismatch) {
		tr.mismatch = s.mismatch
	}
	if !slices.EqualFunc(s.points, old.points, bytes.Equal) {
		tr.repinned, tr.points = true, len(s.points)
	}
	// A halted trust is not read, so an outage counted after the halt is not
	// one to report.
	tr.unreadable = s.unreadable && !old.unreadable && !s.halted
}
