package authorityclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// fixture is a realm at N, its renewal N+1 with a new CAK, and a loaded
// Config for each.
type fixture struct {
	r          *authoritytest.Realm
	n, n1      authoritytest.SignedDelegation
	cak1       *ecdsa.PrivateKey
	cfgN       *Config
	cfgN1      *Config
	rskDigest  []byte
	clockStart time.Time
}

func loadedFrom(t *testing.T, r *authoritytest.Realm, cak *ecdsa.PrivateKey, ds ...authoritytest.SignedDelegation) *Config {
	t.Helper()
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, ds...), cak, r.CPTLS, time.Now())
	require.NoError(t, err)
	cfg.CredentialsDir, cfg.loaded = testCreds, true
	return cfg
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	r := newRealm(t)
	f := &fixture{r: r, n: r.Current, cak1: newKey(t), rskDigest: ac.KeyDigest(r.RSK.PublicKey()), clockStart: time.Now()}
	f.n1 = r.NextDelegation(t, func(d *ac.Delegation) { d.CAKPublicKeys = [][]byte{authoritytest.Point(f.cak1)} })
	f.cfgN = loadedFrom(t, r, r.CAK, f.n)
	f.cfgN1 = loadedFrom(t, r, f.cak1, f.n, f.n1)
	return f
}

// acceptedRead is a trust read whose current delegation sd the client
// accepts, signed with the CAK whose point is cak.
func (f *fixture) acceptedRead(t *testing.T, sd authoritytest.SignedDelegation, cak []byte) *trustRead {
	t.Helper()
	cand, err := f.cfgN.forDelegation(nil, sd.D, cak)
	require.NoError(t, err)
	return &trustRead{digest: ac.Digest(sd.Msg), current: sd.D, points: clonePoints(sd.D.AuthorityTLSKeys), candidate: cand}
}

func (f *fixture) refusedRead(sd authoritytest.SignedDelegation, why RefusalReason) *trustRead {
	return &trustRead{digest: ac.Digest(sd.Msg), current: sd.D, points: clonePoints(sd.D.AuthorityTLSKeys), refusal: why}
}

func (f *fixture) seen(sd authoritytest.SignedDelegation) *Observation {
	return &Observation{RealmID: f.r.ID, Gen: sd.D.ProductRootGen, Serial: sd.D.Serial, RSKDigest: f.rskDigest}
}

// harness drives one Live on a fake clock.
type harness struct {
	t          *testing.T
	l          *Live
	now        time.Time
	assertedAt time.Time // the zero value asserts now
}

func (f *fixture) harness(t *testing.T, cfg *Config) *harness {
	t.Helper()
	l, err := NewLive(cfg)
	require.NoError(t, err)
	h := &harness{t: t, l: l, now: f.clockStart}
	l.now = func() time.Time { return h.now }
	return h
}

func (h *harness) apply(r *trustRead, o *Observation) transition { return h.l.apply(r, o, false) }

func (h *harness) asserted() time.Time {
	if h.assertedAt.IsZero() {
		return h.now
	}
	return h.assertedAt
}

func (h *harness) open(want []byte) {
	h.t.Helper()
	cfg, err := h.l.Signing(h.asserted())
	require.NoError(h.t, err, "signing is open")
	got, err := cfg.SigningCAK()
	require.NoError(h.t, err)
	assert.Equal(h.t, want, got, "the CAK signed with")
}

func (h *harness) fenced(want FenceReason) {
	h.t.Helper()
	cfg, err := h.l.Signing(h.asserted())
	assert.Nil(h.t, cfg)
	require.ErrorIs(h.t, err, ErrSigningFenced)
	var fe *FencedError
	require.ErrorAs(h.t, err, &fe)
	assert.Equal(h.t, want, fe.Reason)
}

// TestSigningRule drives rule 2 through apply. Each row reaches its stop
// point from, or next to, an open control on the same fixture.
func TestSigningRule(t *testing.T) {
	f := newFixture(t)
	capN, capN1 := authoritytest.Point(f.r.CAK), authoritytest.Point(f.cak1)
	cak2 := newKey(t)
	capN2 := authoritytest.Point(cak2)
	n2 := f.r.NextDelegation(t, func(d *ac.Delegation) { d.CAKPublicKeys = [][]byte{capN2} })
	adopted := func(t *testing.T, tr transition, sd authoritytest.SignedDelegation) {
		t.Helper()
		require.NotNil(t, tr.adopted, "the switch is reported as an adoption")
		assert.Equal(t, refOf(sd.D), *tr.adopted)
	}
	for name, row := range map[string]func(t *testing.T, h *harness){
		"boot": func(_ *testing.T, h *harness) {
			h.apply(nil, nil)
			h.fenced(FenceBoot)
			h.apply(nil, f.seen(f.n))
			h.open(capN)
		},
		"open": func(_ *testing.T, h *harness) {
			h.apply(nil, f.seen(f.n))
			h.open(capN)
		},
		"drain handover": func(_ *testing.T, h *harness) {
			// A renew lands between two polls: the file holds N+1 while the
			// authority still runs N.
			h.apply(nil, f.seen(f.n))
			h.apply(f.acceptedRead(h.t, f.n1, capN1), f.seen(f.n))
			h.open(capN)
		},
		"switched": func(t *testing.T, h *harness) {
			h.apply(f.acceptedRead(h.t, f.n1, capN1), f.seen(f.n))
			h.open(capN)
			// Mutation: report adopted only when signing opens from a fence.
			adopted(t, h.apply(nil, f.seen(f.n1)), f.n1)
			h.open(capN1)
		},
		"on N+1, N+2 read": func(t *testing.T, h *harness) {
			// The delegation signed under is kept, not the older one.
			h.apply(f.acceptedRead(h.t, f.n1, capN1), f.seen(f.n1))
			h.open(capN1)
			// Mutation: admit keeps accepted[0].
			h.apply(f.acceptedRead(h.t, n2, capN2), f.seen(f.n1))
			h.open(capN1)
			adopted(t, h.apply(nil, f.seen(n2)), n2)
			h.open(capN2)
		},
		"on N, N+1 then N+2 read": func(_ *testing.T, h *harness) {
			// Mutation: admit keeps the newest accepted, not the match.
			h.apply(nil, f.seen(f.n))
			h.apply(f.acceptedRead(h.t, f.n1, capN1), f.seen(f.n))
			h.apply(f.acceptedRead(h.t, n2, capN2), f.seen(f.n))
			h.open(capN)
		},
		"N+2 read as the authority moves to N+1": func(t *testing.T, h *harness) {
			// One apply both moves the observation and admits N+2: admit
			// keeps the delegation the new observation names.
			h.apply(f.acceptedRead(h.t, f.n1, capN1), f.seen(f.n))
			h.open(capN)
			// Mutation: skip the view before admit.
			adopted(t, h.apply(f.acceptedRead(h.t, n2, capN2), f.seen(f.n1)), f.n1)
			h.open(capN1)
		},
		"refused": func(_ *testing.T, h *harness) {
			// Mutation: match the observation with <= in place of ==.
			h.apply(f.refusedRead(f.n1, RefusalEnrollExisting), f.seen(f.n))
			h.open(capN)
			h.apply(nil, f.seen(f.n1))
			h.fenced(FenceRefused)
		},
		"refused in use": func(_ *testing.T, h *harness) {
			// The CAK on disk changed under the delegation signed under.
			// Mutation: keep a refused delegation accepted.
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.apply(f.refusedRead(f.n, RefusalCAKUnlisted), f.seen(f.n))
			h.fenced(FenceRefused)
			h.apply(f.acceptedRead(h.t, f.n, capN), f.seen(f.n))
			h.open(capN)
		},
		"refused in use, then ahead": func(_ *testing.T, h *harness) {
			// Nothing is accepted any more: a newer observation is ahead, and
			// the next accepted read is the only one held.
			h.apply(f.refusedRead(f.n, RefusalCAKUnlisted), f.seen(f.n))
			h.fenced(FenceRefused)
			h.apply(nil, f.seen(f.n1))
			h.fenced(FenceAhead)
			h.apply(f.acceptedRead(h.t, f.n1, capN1), f.seen(f.n1))
			h.open(capN1)
		},
		"expiry keeps the delegation accepted": func(_ *testing.T, h *harness) {
			// D7: a window refusal of the delegation in use is an expiry.
			h.apply(nil, f.seen(f.n))
			h.now = time.UnixMilli(int64(f.n.D.NotAfterMs)) // #nosec G115 -- a fixture's millisecond time
			h.apply(f.refusedRead(f.n, RefusalWindow), f.seen(f.n))
			h.fenced(FenceExpired)
		},
		"ahead": func(_ *testing.T, h *harness) {
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.apply(nil, f.seen(f.n1))
			h.fenced(FenceAhead)
		},
		"other generation": func(_ *testing.T, h *harness) {
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.apply(nil, &Observation{RealmID: f.r.ID, Gen: 1, Serial: 1, RSKDigest: f.rskDigest})
			h.fenced(FenceAhead)
		},
		"expired now": func(_ *testing.T, h *harness) {
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.now = time.UnixMilli(int64(f.n.D.NotAfterMs)) // #nosec G115 -- a fixture's millisecond time
			h.fenced(FenceExpired)
			h.apply(nil, nil)
			h.fenced(FenceExpired)
		},
		"asserted outside": func(_ *testing.T, h *harness) {
			// Mutation: drop the assertedAt check.
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.assertedAt = time.UnixMilli(int64(f.n.D.NotAfterMs)) // #nosec G115 -- a fixture's millisecond time
			h.fenced(FenceExpired)
			h.assertedAt = time.UnixMilli(int64(f.n.D.NotBeforeMs) - 1) // #nosec G115 -- a fixture's millisecond time
			h.fenced(FenceExpired)
		},
		"halted": func(_ *testing.T, h *harness) {
			// Mutation: clear the halt on an unhalted read.
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.apply(&trustRead{halted: true}, nil)
			h.fenced(FenceHalted)
			h.apply(f.acceptedRead(h.t, f.n, capN), f.seen(f.n))
			h.fenced(FenceHalted)
		},
		"realm mismatch": func(_ *testing.T, h *harness) {
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			o := f.seen(f.n)
			o.RealmID = uuid.NewString()
			h.apply(nil, o)
			h.fenced(FenceMismatch)
		},
		"rsk mismatch": func(_ *testing.T, h *harness) {
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			o := f.seen(f.n)
			o.RSKDigest = ac.KeyDigest(authoritytest.Point(newKey(h.t)))
			h.apply(nil, o)
			h.fenced(FenceMismatch)
		},
		"outage": func(_ *testing.T, h *harness) {
			// Mutation: let an observation error clear the observation.
			h.apply(nil, f.seen(f.n))
			h.open(capN)
			h.apply(f.acceptedRead(h.t, f.n, capN), nil)
			h.open(capN)
		},
	} {
		t.Run(name, func(t *testing.T) { row(t, f.harness(t, f.cfgN)) })
	}
	t.Run("boot then behind", func(t *testing.T) {
		// A CP restarted mid-renew loaded N+1 while the authority runs N.
		h := f.harness(t, f.cfgN1)
		h.apply(nil, f.seen(f.n))
		h.fenced(FenceBehind)
		h.apply(nil, f.seen(f.n1))
		h.open(capN1)
	})
}

func TestSigningIssuesOnlyFromLive(t *testing.T) {
	f := newFixture(t)
	_, err := f.cfgN.SigningCAK()
	assert.ErrorIs(t, err, errNotIssued, "a LoadConfig result does not sign")
	_, err = f.acceptedRead(t, f.n1, authoritytest.Point(f.cak1)).candidate.SigningCAK()
	assert.ErrorIs(t, err, errNotIssued, "a trust read's candidate does not sign")
	_, err = (*Config)(nil).SigningCAK()
	assert.ErrorIs(t, err, errNotIssued)
	assert.NotErrorIs(t, err, ErrSigningFenced, "a Config Signing did not issue is not fenced")

	h := f.harness(t, f.cfgN)
	h.apply(nil, f.seen(f.n))
	cfg, err := h.l.Signing(h.now)
	require.NoError(t, err)
	got, err := cfg.SigningCAK()
	require.NoError(t, err, "Signing's result signs")
	assert.Equal(t, authoritytest.Point(f.r.CAK), got)
	assert.Nil(t, cfg.tlsKey, "an issued Config holds no TLS key")
	got[1] ^= 0xff
	again, _ := cfg.SigningCAK()
	assert.Equal(t, authoritytest.Point(f.r.CAK), again, "SigningCAK hands out a copy")

	// A kept Config stops signing once its window passes.
	h.now = time.UnixMilli(int64(f.n.D.NotAfterMs)) // #nosec G115 -- a fixture's millisecond time
	_, err = cfg.SigningCAK()
	assert.ErrorIs(t, err, ErrSigningFenced, "an issued Config past not_after does not sign")
	var fe *FencedError
	require.ErrorAs(t, err, &fe)
	assert.Equal(t, FenceExpired, fe.Reason, "the same refusal Signing gives past not_after")
	assert.NotErrorIs(t, err, errNotIssued)
}

// An issued Config and a trust read's candidate are not loaded, so NewLive
// refuses both, and an issued Config carries no Trust.
func TestNewLiveRefusesAnUnloadedConfig(t *testing.T) {
	f := newFixture(t)
	built := *f.cfgN
	built.loaded = false
	h := f.harness(t, f.cfgN)
	h.apply(nil, f.seen(f.n))
	issued, err := h.l.Signing(h.now)
	require.NoError(t, err)
	assert.Nil(t, issued.Trust, "an issued Config carries no Trust")
	cand := f.acceptedRead(t, f.n1, authoritytest.Point(f.cak1)).candidate
	// Mutation: let issue and forDelegation keep loaded.
	for name, cfg := range map[string]*Config{"nil": nil, "not loaded": &built, "issued": issued, "a candidate": cand} {
		l, err := NewLive(cfg)
		assert.Nil(t, l, name)
		require.Error(t, err, name)
	}
}

// An issued Config signs only while the Live still signs under its
// delegation. A fence that closes after Signing, such as while TxSign runs
// its database steps, or a switch to another delegation, stops it at the key
// step.
func TestSigningCAKFollowsTheLive(t *testing.T) {
	f := newFixture(t)
	capN, capN1 := authoritytest.Point(f.r.CAK), authoritytest.Point(f.cak1)
	t.Run("the fence closes", func(t *testing.T) {
		h := f.harness(t, f.cfgN)
		h.apply(nil, f.seen(f.n))
		cfg, err := h.l.Signing(h.now)
		require.NoError(t, err)
		got, err := cfg.SigningCAK()
		require.NoError(t, err, "control: the key step signs while the fence is open")
		assert.Equal(t, capN, got)
		// Mutation: skip the reload.
		h.apply(nil, f.seen(f.n1))
		h.fenced(FenceAhead)
		got, err = cfg.SigningCAK()
		require.ErrorIs(t, err, ErrSigningFenced, "the fence closed between Signing and the key step")
		var fe *FencedError
		require.ErrorAs(t, err, &fe)
		assert.Equal(t, FenceAhead, fe.Reason)
		assert.Nil(t, got)
	})
	t.Run("signing moves to another delegation", func(t *testing.T) {
		h := f.harness(t, f.cfgN)
		h.apply(f.acceptedRead(t, f.n1, capN1), f.seen(f.n))
		cfg, err := h.l.Signing(h.now)
		require.NoError(t, err)
		h.apply(nil, f.seen(f.n1))
		h.open(capN1)
		_, err = cfg.SigningCAK()
		require.ErrorIs(t, err, ErrSigningFenced, "the Config was issued under N, and signing is open under N+1")
		assert.ErrorIs(t, err, errMoved)
	})
}

// NewLive keeps its own copy of the loaded Config. A caller that still holds
// the Config and changes it, its exported Delegation above all, changes
// neither the delegation the Live signs under nor the points and CAK it
// issues, so it cannot race the poll. A delegation that cannot be copied is
// refused.
func TestNewLiveKeepsItsOwnCopyOfTheConfig(t *testing.T) {
	f := newFixture(t)
	t.Run("the delegation", func(t *testing.T) {
		cfg := loadedFrom(t, f.r, f.r.CAK, f.n)
		want, err := cloneDelegation(cfg.Delegation)
		require.NoError(t, err)
		h := f.harness(t, cfg)
		// Mutation: keep the caller's Config.
		cfg.Delegation.Serial++
		cfg.Delegation.Scope[0] = ac.OpEnrollExisting
		h.apply(nil, f.seen(f.n))
		issued, err := h.l.Signing(h.now)
		require.NoError(t, err, "the Live signs under the delegation it was given")
		assert.Equal(t, want, issued.Delegation)
	})
	t.Run("the points", func(t *testing.T) {
		cfg := loadedFrom(t, f.r, f.r.CAK, f.n)
		points, urls := clonePoints(cfg.authorityPoints), slices.Clone(cfg.URLs)
		h := f.harness(t, cfg)
		other := authoritytest.Point(newKey(t))
		cfg.Delegation.AuthorityTLSKeys[0] = other
		cfg.authorityPoints[0] = other
		cfg.cakPoint[1] ^= 0xff
		cfg.URLs[0] = "https://elsewhere.invalid"
		h.apply(nil, f.seen(f.n))
		issued, err := h.l.Signing(h.now)
		require.NoError(t, err)
		got, err := issued.SigningCAK()
		require.NoError(t, err)
		assert.Equal(t, authoritytest.Point(f.r.CAK), got, "the CAK signed with is the one loaded")
		assert.Equal(t, points, issued.authorityPoints, "the issued Config pins the loaded points")
		assert.Equal(t, urls, issued.URLs)
		assert.Equal(t, pointSet(points), pinned(h.l), "the Live pins the loaded points")
	})
	t.Run("a delegation that does not copy", func(t *testing.T) {
		cfg := loadedFrom(t, f.r, f.r.CAK, f.n)
		cfg.Delegation.CAKPublicKeys = nil // a delegation lists at least one CAK, so it does not encode
		// Mutation: keep a delegation that does not copy.
		l, err := NewLive(cfg)
		assert.Nil(t, l)
		require.Error(t, err)
	})
}

// A delegation that does not copy is an internal error, not a fence. NewLive
// refuses one, so the Live's own copy is changed here.
func TestSigningRefusesADelegationThatDoesNotCopy(t *testing.T) {
	f := newFixture(t)
	h := f.harness(t, f.cfgN)
	h.l.cfg.Delegation.CAKPublicKeys = nil // a delegation lists at least one CAK, so it does not encode
	h.apply(nil, f.seen(f.n))
	// Mutation: return FenceMismatch.
	got, err := h.l.Signing(h.now)
	assert.Nil(t, got)
	require.ErrorIs(t, err, errIssue)
	assert.NotErrorIs(t, err, ErrSigningFenced)
}

// A second Poll on the same Live panics: two polls would each keep their own
// trust history and refusals.
func TestPollRunsOnce(t *testing.T) {
	f := newFixture(t)
	l, err := NewLive(f.cfgN)
	require.NoError(t, err)
	c, err := f.cfgN.NewClient()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	hooks := (&recorder{}).hooks()
	assert.NotPanics(t, func() { l.Poll(ctx, c, hooks) }, "control: the first Poll runs and ends with ctx")
	// Mutation: drop the once guard.
	assert.Panics(t, func() { l.Poll(ctx, c, hooks) })
}

func TestApplyReportsEachTransitionOnce(t *testing.T) {
	f := newFixture(t)
	capN1 := authoritytest.Point(f.cak1)
	h := f.harness(t, f.cfgN)
	first := h.l.snap.Load()
	assert.Equal(t, transition{}, h.apply(nil, nil), "nothing changed")
	assert.Same(t, first, h.l.snap.Load(), "an unchanged view is not published")

	tr := h.apply(nil, f.seen(f.n))
	assert.Equal(t, &ref{f.n.D.ProductRootGen, f.n.D.Serial}, tr.adopted)
	assert.Equal(t, transition{}, h.apply(nil, f.seen(f.n)), "the same observation again changes nothing")

	// N+1 names a new TLS point set: the points follow the file at once.
	f2 := newFixture(t)
	succ := authoritytest.Point(newKey(t))
	next := f2.r.NextDelegation(t, func(d *ac.Delegation) { d.AuthorityTLSKeys = append(d.AuthorityTLSKeys, succ) })
	h2 := f2.harness(t, f2.cfgN)
	tr = h2.apply(f2.acceptedRead(t, next, authoritytest.Point(f2.cak1)), nil)
	assert.True(t, tr.repinned)
	assert.Equal(t, 2, tr.points)
	assert.ElementsMatch(t, next.D.AuthorityTLSKeys, pinned(h2.l))

	tr = h.apply(f.refusedRead(f.n1, RefusalCPTLSUnpinned), f.seen(f.n))
	assert.Equal(t, RefusalCPTLSUnpinned, tr.refused)
	assert.Equal(t, ref{f.n1.D.ProductRootGen, f.n1.D.Serial}, tr.refusedAt)
	assert.Nil(t, tr.adopted)
	assert.Empty(t, tr.fenced, "a refusal alone leaves signing open")

	tr = h.apply(nil, f.seen(f.n1))
	assert.Equal(t, FenceRefused, tr.fenced)

	tr = h.apply(f.acceptedRead(t, f.n1, capN1), nil)
	assert.Equal(t, &ref{f.n1.D.ProductRootGen, f.n1.D.Serial}, tr.adopted, "the CAK swap landed")

	h.now = time.UnixMilli(int64(f.n1.D.NotAfterMs)) // #nosec G115 -- a fixture's millisecond time
	tr = h.apply(nil, nil)
	assert.Equal(t, FenceExpired, tr.fenced)
	assert.Equal(t, &ref{f.n1.D.ProductRootGen, f.n1.D.Serial}, tr.expired)
	h.now = f.clockStart

	o := f.seen(f.n1)
	o.RealmID = uuid.NewString()
	tr = h.apply(nil, o)
	assert.Equal(t, FenceMismatch, tr.fenced)
	assert.Equal(t, "realm", tr.mismatch)

	tr = h.apply(&trustRead{halted: true}, nil)
	assert.True(t, tr.halted)
	assert.Equal(t, FenceHalted, tr.fenced)
	assert.False(t, h.apply(&trustRead{halted: true}, nil).halted, "the halt is reported once")
}

// pinned is a copy of the TLS points the Live's snapshot pins.
func pinned(l *Live) [][]byte { return clonePoints(l.snap.Load().points) }

// The snapshot keeps the TLS points as a sorted set: the same points in
// another order, or listed twice, are no change and no re-pin.
func TestTheSnapshotKeepsAPointSet(t *testing.T) {
	f := newFixture(t)
	succ := authoritytest.Point(newKey(t))
	next := f.r.NextDelegation(t, func(d *ac.Delegation) { d.AuthorityTLSKeys = append(d.AuthorityTLSKeys, succ) })
	h := f.harness(t, f.cfgN)
	r := f.acceptedRead(t, next, authoritytest.Point(f.cak1))
	tr := h.apply(r, f.seen(f.n))
	require.True(t, tr.repinned)
	assert.Equal(t, 2, tr.points)
	want := pinned(h.l)
	assert.ElementsMatch(t, next.D.AuthorityTLSKeys, want)
	assert.True(t, slices.IsSortedFunc(want, bytes.Compare), "the points are sorted")

	reordered := *r
	reordered.points = [][]byte{r.points[1], r.points[0], r.points[1]}
	before := h.l.snap.Load()
	// Mutation: store the read's points as listed.
	tr = h.apply(&reordered, f.seen(f.n))
	assert.False(t, tr.repinned, "a reorder is no change")
	assert.Same(t, before, h.l.snap.Load(), "an unchanged view is not published")
	assert.Equal(t, want, pinned(h.l))
}

func TestNudgeNeverBlocks(t *testing.T) {
	f := newFixture(t)
	h := f.harness(t, f.cfgN)
	h.l.Nudge()
	h.l.Nudge()
	select {
	case <-h.l.nudge:
	default:
		t.Fatal("a nudge was not kept")
	}
	select {
	case <-h.l.nudge:
		t.Fatal("two nudges before a poll are one")
	default:
	}
}

func TestFencedErrorWrapsTheSentinel(t *testing.T) {
	err := error(&FencedError{Reason: FenceBehind})
	require.ErrorIs(t, err, ErrSigningFenced)
	assert.Contains(t, err.Error(), "behind")
	assert.False(t, errors.Is(errors.New("other"), ErrSigningFenced))
}
