package authorityclient

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/store"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// signerAnswer is one answer of the fake authority's GET /v1/signer.
type signerAnswer struct {
	s   ac.Signer
	err error
}

// fakeSource is the poll's authority. Signer answers from a queue whose last
// answer repeats. Every call is logged, in order, with the CAK reads the
// trust read makes.
type fakeSource struct {
	rig      *pollRig
	answers  []signerAnswer
	repins   [][][]byte
	repinErr error
	at       []time.Time // the clock at each Signer call
	timeouts []time.Duration
}

func (f *fakeSource) Signer(ctx context.Context) (ac.Signer, error) {
	f.rig.logCall("signer")
	now := f.rig.clock()
	f.rig.mu.Lock()
	f.at = append(f.at, now)
	if dl, ok := ctx.Deadline(); ok {
		f.timeouts = append(f.timeouts, time.Until(dl))
	}
	a := f.answers[0]
	if len(f.answers) > 1 {
		f.answers = f.answers[1:]
	}
	f.rig.mu.Unlock()
	return a.s, a.err
}

func (f *fakeSource) Repin(points [][]byte) error {
	f.rig.logCall("repin")
	f.rig.mu.Lock()
	defer f.rig.mu.Unlock()
	f.repins = append(f.repins, clonePoints(points))
	return f.repinErr
}

func (f *fakeSource) CloseRetired() { f.rig.logCall("close") }

// recorder is a PollHooks that writes each signal as one line.
type recorder struct {
	mu   sync.Mutex
	got  []string
	errs []error
}

func (r *recorder) add(line string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, line)
	if err != nil {
		r.errs = append(r.errs, err)
	}
}

func (r *recorder) lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.got...)
}

func (r *recorder) hooks() PollHooks {
	return PollHooks{
		Refused: func(why RefusalReason, gen, serial uint64) {
			r.add(fmt.Sprintf("refused %s %d/%d", why, gen, serial), nil)
		},
		Halted:   func() { r.add("halted", nil) },
		Failure:  func(class string, err error) { r.add("failure "+class, err) },
		Adopted:  func(gen, serial uint64) { r.add(fmt.Sprintf("adopted %d/%d", gen, serial), nil) },
		Fenced:   func(f FenceReason) { r.add("fenced "+string(f), nil) },
		Repinned: func(points int) { r.add(fmt.Sprintf("repinned %d", points), nil) },
		Expired:  func(gen, serial uint64) { r.add(fmt.Sprintf("expired %d/%d", gen, serial), nil) },
	}
}

// pollRig is one Live loaded from r's current delegation, on a fake clock, a
// fake authority and a real trust file whose CAK reads go through the fake
// disk.
type pollRig struct {
	t     *testing.T
	r     *authoritytest.Realm
	cfg   *Config
	disk  *disk
	path  string
	l     *Live
	src   *fakeSource
	hooks *recorder
	p     *poller

	mu    sync.Mutex
	now   time.Time
	calls []string
}

func newPollRig(t *testing.T, r *authoritytest.Realm) *pollRig {
	t.Helper()
	cfg, d, path := reloadable(t, r)
	cfg.CredentialsDir, cfg.loaded = testCreds, true
	rig := &pollRig{t: t, r: r, cfg: cfg, disk: d, path: path, hooks: &recorder{}, now: time.Now()}
	read := cfg.readCAK
	cfg.readCAK = func() ([]byte, error) { rig.logCall("cak"); return read() }
	l, err := NewLive(cfg)
	require.NoError(t, err)
	l.now = rig.clock
	rig.l = l
	rig.src = &fakeSource{rig: rig, answers: []signerAnswer{{s: rig.signer(r.Current)}}}
	rig.p = l.newPoller(rig.src, rig.hooks.hooks())
	return rig
}

func (rig *pollRig) clock() time.Time {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	return rig.now
}

func (rig *pollRig) set(at time.Time) {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	rig.now = at
}

func (rig *pollRig) logCall(c string) {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	rig.calls = append(rig.calls, c)
}

func (rig *pollRig) takeCalls() []string {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	c := rig.calls
	rig.calls = nil
	return c
}

// signer is the authority's answer while it runs sd.
func (rig *pollRig) signer(sd authoritytest.SignedDelegation) ac.Signer {
	return ac.Signer{RealmID: rig.r.ID, ProductRootGen: sd.D.ProductRootGen, DelegationSerial: sd.D.Serial,
		RSKDigest: ac.KeyDigest(rig.r.RSK.PublicKey()), Role: "leader"}
}

func (rig *pollRig) answer(a ...signerAnswer) { rig.src.answers = a }

func (rig *pollRig) tick() { rig.p.tick(rig.t.Context()) }

// signsUnder asserts that signing is open under sd.
func (rig *pollRig) signsUnder(sd authoritytest.SignedDelegation) {
	rig.t.Helper()
	cfg, err := rig.l.Signing(rig.clock())
	require.NoError(rig.t, err)
	assert.Equal(rig.t, refOf(sd.D), refOf(cfg.Delegation))
}

func gs(sd authoritytest.SignedDelegation) string {
	return fmt.Sprintf("%d/%d", sd.D.ProductRootGen, sd.D.Serial)
}

// certFailure is a signer read whose every node failed its certificate
// check, as send.Client.Signer reports it.
func certFailure() error {
	return fmt.Errorf("%w: authority URL 1: %w", send.ErrNoAuthority, send.ErrCertificate)
}

func TestPollReadsSignerBeforeFile(t *testing.T) {
	r := newRealm(t)
	rig := newPollRig(t, r)
	// Mutation: read the file before the signer.
	rig.tick()
	assert.Equal(t, []string{"signer", "cak", "close"}, rig.takeCalls(),
		"the signer is read first, then the trust file and its CAK")
	assert.Equal(t, []string{"adopted " + gs(r.Current)}, rig.hooks.lines())
	rig.signsUnder(r.Current)
	require.NotEmpty(t, rig.src.timeouts)
	assert.InDelta(t, float64(signerTimeout), float64(rig.src.timeouts[0]), float64(time.Second),
		"one signer read is bounded by signerTimeout")
}

func TestPollRepinsAndRetriesOnCertificateFailure(t *testing.T) {
	// renew --rotate-tls: the authority presents the successor key that N+1
	// lists, and the client pins only N's key.
	rotated := func(t *testing.T) (*pollRig, authoritytest.SignedDelegation) {
		t.Helper()
		r := newRealm(t)
		rig := newPollRig(t, r)
		n := r.Current
		succ := authoritytest.Point(newKey(t))
		next := r.NextDelegation(t, func(d *ac.Delegation) { d.AuthorityTLSKeys = append(d.AuthorityTLSKeys, succ) })
		rewrite(t, rig.path, n, next)
		return rig, next
	}
	t.Run("re-pins from the file and reads the signer again", func(t *testing.T) {
		rig, next := rotated(t)
		rig.answer(signerAnswer{err: certFailure()}, signerAnswer{s: rig.signer(next)})
		// Mutation: remove the retry after Repin.
		rig.tick()
		assert.Equal(t, []string{"signer", "cak", "repin", "signer", "close"}, rig.takeCalls())
		require.Len(t, rig.src.repins, 1)
		assert.ElementsMatch(t, next.D.AuthorityTLSKeys, rig.src.repins[0])
		assert.Equal(t, []string{"repinned 2", "adopted " + gs(next)}, rig.hooks.lines(),
			"the retry answered, so no signer failure is reported")
		assert.ElementsMatch(t, next.D.AuthorityTLSKeys, rig.l.AuthorityPoints())
		rig.signsUnder(next)
	})
	t.Run("control: another failure re-pins but does not read again", func(t *testing.T) {
		rig, next := rotated(t)
		rig.answer(signerAnswer{err: fmt.Errorf("%w: authority URL 1: dial: refused", send.ErrNoAuthority)})
		rig.tick()
		assert.Equal(t, []string{"signer", "cak", "repin", "close"}, rig.takeCalls())
		assert.Equal(t, []string{"failure " + classPollSigner, "repinned 2"}, rig.hooks.lines())
		assert.ElementsMatch(t, next.D.AuthorityTLSKeys, rig.l.AuthorityPoints(), "the points follow the file")
	})
	t.Run("control: unchanged points are not re-pinned", func(t *testing.T) {
		r := newRealm(t)
		rig := newPollRig(t, r)
		rig.answer(signerAnswer{err: certFailure()})
		rig.tick()
		assert.Equal(t, []string{"signer", "cak", "close"}, rig.takeCalls())
		assert.Equal(t, []string{"failure " + classPollSigner}, rig.hooks.lines())
		require.Len(t, rig.hooks.errs, 1)
		require.ErrorIs(t, rig.hooks.errs[0], send.ErrCertificate)
	})
	t.Run("a refused repin drops the trust read", func(t *testing.T) {
		rig, _ := rotated(t)
		rig.src.repinErr = errors.New("bad points")
		rig.answer(signerAnswer{err: certFailure()})
		before := rig.l.AuthorityPoints()
		rig.tick()
		assert.Equal(t, []string{"signer", "cak", "repin", "close"}, rig.takeCalls())
		assert.Equal(t, []string{"failure " + classPollTrust, "failure " + classPollSigner}, rig.hooks.lines())
		assert.Equal(t, before, rig.l.AuthorityPoints(), "the view keeps the points the client still pins")
	})
}

func TestPollIntervalIsJittered(t *testing.T) {
	lo, hi := pollMax, pollMin
	for range 1000 {
		d := pollInterval()
		require.GreaterOrEqual(t, d, pollMin)
		require.LessOrEqual(t, d, pollMax)
		lo, hi = min(lo, d), max(hi, d)
	}
	assert.Less(t, lo, pollMin+2*time.Second, "the draws reach the low end")
	assert.Greater(t, hi, pollMax-2*time.Second, "the draws reach the high end")
}

// fakeTimer is one timer the loop asked for.
type fakeTimer struct {
	d  time.Duration
	ch chan time.Time
}

// runLoop runs the poll loop on rig with timers the test fires. It returns
// the timers channel and a stop that ends the loop and waits for it.
func (rig *pollRig) runLoop(t *testing.T) (<-chan fakeTimer, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	timers := make(chan fakeTimer)
	after := func(d time.Duration) (<-chan time.Time, func()) {
		ch := make(chan time.Time, 1)
		select {
		case timers <- fakeTimer{d: d, ch: ch}:
		case <-ctx.Done():
		}
		return ch, func() {
			// A fake timer has nothing to release.
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		rig.l.poll(ctx, rig.src, rig.hooks.hooks(), after)
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the poll loop did not stop with its context")
		}
	}
	t.Cleanup(stop)
	return timers, stop
}

func nextTimer(t *testing.T, timers <-chan fakeTimer) fakeTimer {
	t.Helper()
	select {
	case ft := <-timers:
		return ft
	case <-time.After(10 * time.Second):
		t.Fatal("the poll loop set no timer")
		return fakeTimer{}
	}
}

func TestNudgeWaitsForTheGap(t *testing.T) {
	rig := newPollRig(t, newRealm(t))
	start := rig.clock()
	timers, stop := rig.runLoop(t)

	regular := nextTimer(t, timers)
	assert.GreaterOrEqual(t, regular.d, pollMin, "the wait after the start poll is the jittered interval")
	assert.LessOrEqual(t, regular.d, pollMax)

	// Mutation: run a nudged poll at once.
	rig.set(start.Add(time.Second))
	rig.l.Nudge()
	gap := nextTimer(t, timers)
	assert.Equal(t, nudgeGap-time.Second, gap.d, "a nudge 1 s after a poll waits out the gap")
	rig.set(start.Add(nudgeGap))
	gap.ch <- rig.clock()

	after := nextTimer(t, timers)
	assert.GreaterOrEqual(t, after.d, pollMin, "the nudged poll ran and the interval starts again")
	stop()
	assert.Equal(t, []time.Time{start, start.Add(nudgeGap)}, rig.src.at, "one poll at start, the nudged one at 5 s")

	t.Run("a nudge past the gap runs at once", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		start := rig.clock()
		timers, stop := rig.runLoop(t)
		nextTimer(t, timers)
		rig.set(start.Add(nudgeGap))
		rig.l.Nudge()
		next := nextTimer(t, timers)
		assert.GreaterOrEqual(t, next.d, pollMin, "no gap timer: the poll ran")
		stop()
		assert.Equal(t, []time.Time{start, start.Add(nudgeGap)}, rig.src.at)
	})
	t.Run("the interval runs the next poll", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		start := rig.clock()
		timers, stop := rig.runLoop(t)
		regular := nextTimer(t, timers)
		rig.set(start.Add(regular.d))
		regular.ch <- rig.clock()
		nextTimer(t, timers)
		stop()
		assert.Equal(t, []time.Time{start, start.Add(regular.d)}, rig.src.at)
	})
}

func TestRefusedReportedOncePerCause(t *testing.T) {
	r := newRealm(t)
	rig := newPollRig(t, r)
	n := r.Current
	refused := r.NextDelegation(t, authoritytest.WithScope(ac.OpEnrollExisting))
	rewrite(t, rig.path, n, refused)

	// Mutation: report Refused on every tick.
	for range 3 {
		rig.tick()
	}
	assert.Equal(t, []string{"refused enroll_existing " + gs(refused), "adopted " + gs(n)}, rig.hooks.lines(),
		"three reads of one refused delegation report it once")
	rig.signsUnder(n)

	// Another cause is reported again.
	again := r.NextDelegation(t, authoritytest.WithScope(ac.OpEnrollExisting))
	rewrite(t, rig.path, n, refused, again)
	rig.tick()
	rig.tick()
	assert.Equal(t, []string{"refused enroll_existing " + gs(refused), "adopted " + gs(n),
		"refused enroll_existing " + gs(again)}, rig.hooks.lines())
}

func TestPollSeesAnInstallWellInsideTheDrain(t *testing.T) {
	assert.Equal(t, uint64(660_000), store.DrainGraceMs, "the authority's drain")
	const worst = pollMax + signerTimeout
	assert.LessOrEqual(t, worst, time.Duration(store.DrainGraceMs/5)*time.Millisecond,
		"a renew's install is seen within a fifth of the drain")
}

func TestPollReportsEachSignal(t *testing.T) {
	t.Run("a signer read that fails", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		rig.answer(signerAnswer{err: errors.New("unreachable")})
		rig.tick()
		assert.Equal(t, []string{"failure " + classPollSigner}, rig.hooks.lines())
		_, err := rig.l.Signing(rig.clock())
		require.ErrorIs(t, err, ErrSigningFenced, "still at boot")
	})
	t.Run("a trust file that does not decode", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		writeFile(t, filepath.Dir(rig.path), filepath.Base(rig.path), []byte("not a trust"), 0o644)
		rig.tick()
		assert.Equal(t, []string{"failure " + classPollTrust, "adopted " + gs(rig.r.Current)}, rig.hooks.lines(),
			"the observation still applies")
	})
	t.Run("a CAK that cannot be read", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		rig.disk.err = errors.New("unreadable")
		rig.tick()
		assert.Equal(t, []string{"failure " + classPollCAK, "adopted " + gs(rig.r.Current)}, rig.hooks.lines())
	})
	t.Run("a signer of another realm", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		s := rig.signer(rig.r.Current)
		s.RealmID = newRealm(t).ID
		rig.answer(signerAnswer{s: s})
		rig.tick()
		assert.Equal(t, []string{"failure " + classSignerMismatch, "fenced mismatch"}, rig.hooks.lines())
		require.Len(t, rig.hooks.errs, 1)
		var me *MismatchError
		require.ErrorAs(t, rig.hooks.errs[0], &me)
		assert.Equal(t, "realm", me.Field)
		assert.Contains(t, me.Error(), "realm")
		require.ErrorIs(t, me, ErrSignerMismatch)
	})
	t.Run("a halted trust", func(t *testing.T) {
		r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
		rig := newPollRig(t, r)
		n := r.Current
		lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
		rig.answer(signerAnswer{s: rig.signer(n)})
		rig.tick()
		rewrite(t, rig.path, n, lower)
		rig.tick()
		rig.tick()
		assert.Equal(t, []string{"adopted " + gs(n), "halted", "fenced halted"}, rig.hooks.lines(),
			"the halt is reported once")
	})
	t.Run("the delegation signed under expires", func(t *testing.T) {
		r := newRealm(t)
		rig := newPollRig(t, r)
		rig.tick()
		rig.set(time.UnixMilli(int64(r.Current.D.NotAfterMs))) // #nosec G115 -- a fixture's millisecond time
		rig.tick()
		assert.Equal(t, []string{"adopted " + gs(r.Current), "refused window " + gs(r.Current),
			"expired " + gs(r.Current), "fenced expired"}, rig.hooks.lines())
	})
}

// A poll whose context ends mid-tick stops at once and reports nothing.
func TestPollStopsWithTheContext(t *testing.T) {
	t.Run("in the confirm wait", func(t *testing.T) {
		r := newRealm(t)
		rig := newPollRig(t, r)
		n := r.Current
		next := r.NextDelegation(t, func(d *ac.Delegation) { d.CAKPublicKeys = [][]byte{authoritytest.Point(newKey(t))} })
		rewrite(t, rig.path, n, next)
		rig.cfg.sleep = nil // the real wait
		ctx, cancel := context.WithCancel(t.Context())
		read := rig.cfg.readCAK
		rig.cfg.readCAK = func() ([]byte, error) { cancel(); return read() }
		started := time.Now()
		rig.p.tick(ctx)
		assert.Less(t, time.Since(started), confirmDelay, "the wait ends with the context")
		assert.Equal(t, []string{"signer", "cak"}, rig.takeCalls(), "no second CAK read, nothing applied")
		assert.Empty(t, rig.hooks.lines(), "a stopped poll reports nothing")
	})
	t.Run("the loop", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		timers, stop := rig.runLoop(t)
		nextTimer(t, timers)
		stop()
	})
}

func TestPollNeedsEveryHookAndAClient(t *testing.T) {
	rig := newPollRig(t, newRealm(t))
	c, err := rig.cfg.NewClient()
	require.NoError(t, err)
	full := rig.hooks.hooks()
	for name, h := range map[string]PollHooks{
		"no Refused":  func() PollHooks { h := full; h.Refused = nil; return h }(),
		"no Halted":   func() PollHooks { h := full; h.Halted = nil; return h }(),
		"no Failure":  func() PollHooks { h := full; h.Failure = nil; return h }(),
		"no Adopted":  func() PollHooks { h := full; h.Adopted = nil; return h }(),
		"no Fenced":   func() PollHooks { h := full; h.Fenced = nil; return h }(),
		"no Repinned": func() PollHooks { h := full; h.Repinned = nil; return h }(),
		"no Expired":  func() PollHooks { h := full; h.Expired = nil; return h }(),
	} {
		assert.Panics(t, func() { rig.l.Poll(t.Context(), c, h) }, name)
	}
	assert.Panics(t, func() { rig.l.Poll(t.Context(), nil, full) }, "no client")

	// Control: a full set runs, and returns once its context ends.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan struct{})
	go func() { defer close(done); rig.l.Poll(ctx, c, full) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Poll did not return after its context ended")
	}
}
