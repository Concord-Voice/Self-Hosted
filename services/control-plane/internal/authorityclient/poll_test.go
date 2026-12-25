package authorityclient

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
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
	// ticks counts Ticked, which the loop calls once per poll.
	ticks atomic.Int64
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
		Halted:     func() { r.add("halted", nil) },
		Failure:    func(class string, err error) { r.add("failure "+class, err) },
		Adopted:    func(gen, serial uint64) { r.add(fmt.Sprintf("adopted %d/%d", gen, serial), nil) },
		Fenced:     func(f FenceReason) { r.add("fenced "+string(f), nil) },
		Repinned:   func(points int) { r.add(fmt.Sprintf("repinned %d", points), nil) },
		Expired:    func(gen, serial uint64) { r.add(fmt.Sprintf("expired %d/%d", gen, serial), nil) },
		Unreadable: func() { r.add("unreadable", nil) },
		Ticked:     func() { r.ticks.Add(1) },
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

// newPollRig loads the rig from the trust file ds, r's current delegation
// alone when ds is empty. The authority runs r's current delegation.
func newPollRig(t *testing.T, r *authoritytest.Realm, ds ...authoritytest.SignedDelegation) *pollRig {
	t.Helper()
	cfg, d, path := reloadable(t, r, ds...)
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

// fencedBy asserts that signing is closed for want.
func (rig *pollRig) fencedBy(want FenceReason) {
	rig.t.Helper()
	_, err := rig.l.Signing(rig.clock())
	var fe *FencedError
	require.ErrorAs(rig.t, err, &fe)
	assert.Equal(rig.t, want, fe.Reason)
}

// spoil makes the rig's trust file one that does not decode.
func (rig *pollRig) spoil() {
	writeFile(rig.t, filepath.Dir(rig.path), filepath.Base(rig.path), []byte("not a trust"), 0o644)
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
		assert.ElementsMatch(t, next.D.AuthorityTLSKeys, pinned(rig.l))
		rig.signsUnder(next)
	})
	t.Run("control: another failure re-pins but does not read again", func(t *testing.T) {
		rig, next := rotated(t)
		rig.answer(signerAnswer{err: fmt.Errorf("%w: authority URL 1: dial: refused", send.ErrNoAuthority)})
		rig.tick()
		assert.Equal(t, []string{"signer", "cak", "repin", "close"}, rig.takeCalls())
		assert.Equal(t, []string{"failure " + classPollSigner, "repinned 2"}, rig.hooks.lines())
		assert.ElementsMatch(t, next.D.AuthorityTLSKeys, pinned(rig.l), "the points follow the file")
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
	t.Run("a refused repin keeps the rest of the trust read", func(t *testing.T) {
		rig, next := rotated(t)
		rig.src.repinErr = errors.New("bad points")
		rig.answer(signerAnswer{err: certFailure()})
		before := pinned(rig.l)
		rig.tick()
		assert.Equal(t, []string{"signer", "cak", "repin", "close"}, rig.takeCalls())
		assert.Equal(t, []string{"failure " + classPollRepin, "failure " + classPollSigner}, rig.hooks.lines())
		assert.Equal(t, before, pinned(rig.l), "the view keeps the points the client still pins")

		// The authority now answers on the old points and runs N+1. Mutation:
		// drop the trust read when Repin fails.
		rig.answer(signerAnswer{s: rig.signer(next)})
		rig.tick()
		assert.Equal(t, []string{"signer", "repin", "close"}, rig.takeCalls(), "the read is unchanged and re-pins again")
		assert.Equal(t, []string{"failure " + classPollRepin, "failure " + classPollSigner,
			"failure " + classPollRepin, "adopted " + gs(next)}, rig.hooks.lines(), "N+1 was accepted although Repin failed")
		rig.signsUnder(next)
		assert.Equal(t, before, pinned(rig.l))
	})
	t.Run("a refused repin still reports a refusal", func(t *testing.T) {
		r := newRealm(t)
		rig := newPollRig(t, r)
		n := r.Current
		succ := authoritytest.Point(newKey(t))
		bad := r.NextDelegation(t, func(d *ac.Delegation) {
			d.AuthorityTLSKeys = append(d.AuthorityTLSKeys, succ)
			d.Scope = append(d.Scope, ac.OpEnrollExisting)
		})
		rewrite(t, rig.path, n, bad)
		rig.src.repinErr = errors.New("bad points")
		rig.tick()
		assert.Equal(t, []string{"failure " + classPollRepin, "refused enroll_existing " + gs(bad), "adopted " + gs(n)},
			rig.hooks.lines())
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

// The loop calls Ticked once at the end of every poll, and only then: the
// enrollment sweep runs once per poll.
func TestPollTickedOncePerPoll(t *testing.T) {
	rig := newPollRig(t, newRealm(t))
	start := rig.clock()
	timers, stop := rig.runLoop(t)
	regular := nextTimer(t, timers)
	assert.EqualValues(t, 1, rig.hooks.ticks.Load(), "the start poll ticked once")
	rig.set(start.Add(regular.d))
	regular.ch <- rig.clock()
	nextTimer(t, timers)
	stop()
	assert.EqualValues(t, 2, rig.hooks.ticks.Load(), "each poll ticks once")
	assert.Len(t, rig.src.at, 2)

	rig.tick()
	assert.EqualValues(t, 2, rig.hooks.ticks.Load(), "a tick outside the loop is not the end of a poll")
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

// A Refused hook that panics has not reported the refusal, so the next tick
// that reads it calls the hook again. Once a call returns, the refusal is
// reported and is not called again.
func TestRefusedIsRetriedAfterItsHookPanics(t *testing.T) {
	r := newRealm(t)
	rig := newPollRig(t, r)
	n := r.Current
	refused := r.NextDelegation(t, authoritytest.WithScope(ac.OpEnrollExisting))
	rewrite(t, rig.path, n, refused)
	var calls, done []string
	h := rig.hooks.hooks()
	h.Refused = func(why RefusalReason, gen, serial uint64) {
		call := fmt.Sprintf("%s %d/%d", why, gen, serial)
		calls = append(calls, call)
		if len(calls) == 1 {
			panic("a refusal hook panicked")
		}
		done = append(done, call)
	}
	p := rig.l.newPoller(rig.src, h)
	assert.NotPanics(t, func() { p.tick(t.Context()) })
	// Mutation: mark the refusal reported before its hook returns.
	p.tick(t.Context())
	want := "enroll_existing " + gs(refused)
	assert.Equal(t, []string{want, want}, calls, "the tick after the panic calls Refused again")
	assert.Equal(t, []string{want}, done, "the second call completed")
	p.tick(t.Context())
	assert.Len(t, calls, 2, "a refusal whose hook returned is not reported again")
}

func TestPollSeesAnInstallWellInsideTheDrain(t *testing.T) {
	assert.Equal(t, uint64(660_000), store.DrainGraceMs, "the authority's drain")
	// A poll waits at most pollMax, reads the signer twice when a re-pin
	// follows a certificate failure, and waits confirmDelay once before it
	// refuses an unlisted CAK. Mutation: count one signer read.
	const worst = pollMax + 2*signerTimeout + confirmDelay
	assert.Equal(t, 101*time.Second, worst, "the poll's worst case")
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
		rig.l.cfg.sleep = nil // the real wait
		ctx, cancel := context.WithCancel(t.Context())
		read := rig.l.cfg.readCAK
		rig.l.cfg.readCAK = func() ([]byte, error) { cancel(); return read() }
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
		"no Refused":    func() PollHooks { h := full; h.Refused = nil; return h }(),
		"no Halted":     func() PollHooks { h := full; h.Halted = nil; return h }(),
		"no Failure":    func() PollHooks { h := full; h.Failure = nil; return h }(),
		"no Adopted":    func() PollHooks { h := full; h.Adopted = nil; return h }(),
		"no Fenced":     func() PollHooks { h := full; h.Fenced = nil; return h }(),
		"no Repinned":   func() PollHooks { h := full; h.Repinned = nil; return h }(),
		"no Expired":    func() PollHooks { h := full; h.Expired = nil; return h }(),
		"no Unreadable": func() PollHooks { h := full; h.Unreadable = nil; return h }(),
		"no Ticked":     func() PollHooks { h := full; h.Ticked = nil; return h }(),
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

// A trust file that cannot be read trustFailLimit times in a row closes
// signing, reported once per outage. The first good read reopens it.
func TestPollFencesATrustThatCannotBeRead(t *testing.T) {
	r := newRealm(t)
	rig := newPollRig(t, r)
	n := r.Current
	fail := "failure " + classPollTrust
	rig.tick()
	rig.spoil()
	rig.tick()
	rig.tick()
	rig.signsUnder(n)
	// Mutation: never fence a trust that cannot be read.
	rig.tick()
	rig.fencedBy(FenceTrustUnreadable)
	rig.tick()
	assert.Equal(t, []string{"adopted " + gs(n), fail, fail, fail, "unreadable", "fenced trust_unreadable", fail},
		rig.hooks.lines(), "one report per outage")
	require.Len(t, rig.hooks.errs, 4)
	for _, err := range rig.hooks.errs {
		var te *TrustError
		require.ErrorAs(t, err, &te)
		assert.Equal(t, TrustDecode, te.Kind)
	}

	rewrite(t, rig.path, n)
	rig.tick()
	rig.signsUnder(n)
	// Mutation: keep counting across a good read.
	rig.spoil()
	rig.tick()
	rig.tick()
	rig.signsUnder(n)
	rig.tick()
	rig.fencedBy(FenceTrustUnreadable)
	assert.Equal(t, []string{"adopted " + gs(n), fail, fail, fail, "unreadable", "fenced trust_unreadable"},
		rig.hooks.lines()[7:], "a good read ends the outage, and the next one is reported again")
}

// forkedRealm is a realm with two dual-signed delegations, a and b, at one
// (gen, serial) after n. r.Current is left at n.
func forkedRealm(t *testing.T) (r *authoritytest.Realm, n, a, b authoritytest.SignedDelegation) {
	t.Helper()
	r = newRealm(t)
	n = r.Current
	a = r.NextDelegation(t)
	r.Current = n
	b = r.NextDelegation(t, func(d *ac.Delegation) { d.NotAfterMs-- })
	require.Equal(t, refOf(a.D), refOf(b.D))
	require.NotEqual(t, a.Msg, b.Msg)
	r.Current = n
	return r, n, a, b
}

// After a halt the poll reads the signer and nothing else: an unhalted file
// with a new TLS point is not read, so nothing is re-pinned and the halt
// stands.
func TestPollReadsNoTrustAfterAHalt(t *testing.T) {
	r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
	rig := newPollRig(t, r)
	n := r.Current
	lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
	rewrite(t, rig.path, n, lower)
	rig.tick()
	rig.fencedBy(FenceHalted)
	before := pinned(rig.l)
	succ := authoritytest.Point(newKey(t))
	next := r.NextDelegation(t, func(d *ac.Delegation) {
		d.CutoverAtMs = 3_000
		d.AuthorityTLSKeys = append(d.AuthorityTLSKeys, succ)
	})
	rewrite(t, rig.path, n, next)
	rig.takeCalls()

	// Mutation: read the trust after a halt.
	rig.tick()
	assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "no trust read, no CAK read, no re-pin")
	assert.Empty(t, rig.src.repins)
	assert.Equal(t, before, pinned(rig.l), "the points are unchanged")
	rig.fencedBy(FenceHalted)
}

// A halted trust is not an outage. After a halt the poll reads no trust, so
// its failed count never resets, and trustFailLimit ticks that panic close
// the fence as an outage would; that closing reports no Unreadable, and the
// fence stays halted.
func TestPollReportsNoOutageOfAHaltedTrust(t *testing.T) {
	r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
	rig := newPollRig(t, r)
	n := r.Current
	lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
	rewrite(t, rig.path, n, lower)
	rig.tick()
	rig.fencedBy(FenceHalted)
	p := rig.l.newPoller(panicSource{rig.src}, rig.hooks.hooks())
	// Mutation: report an outage while the trust is halted.
	for range trustFailLimit {
		p.tick(t.Context())
	}
	panicked := "failure " + classPollPanic
	assert.Equal(t, []string{"halted", "fenced halted", panicked, panicked, panicked}, rig.hooks.lines(),
		"no outage is reported for a halted trust")
	rig.fencedBy(FenceHalted)
}

// Two reads that each hold a valid delegation at one (gen, serial), with
// different contents, are a T4 fork: the trust halts.
func TestPollHaltsOnAForkAcrossReads(t *testing.T) {
	t.Run("of a delegation read earlier", func(t *testing.T) {
		r, n, a, b := forkedRealm(t)
		rig := newPollRig(t, r)
		rewrite(t, rig.path, n, a)
		rig.tick()
		rewrite(t, rig.path, n, b)
		// Mutation: drop the fork check.
		rig.tick()
		assert.Equal(t, []string{"adopted " + gs(n), "halted", "fenced halted"}, rig.hooks.lines())
		rig.fencedBy(FenceHalted)
	})
	t.Run("of the loaded delegation", func(t *testing.T) {
		r, n, a, b := forkedRealm(t)
		r.Current = a
		rig := newPollRig(t, r, n, a)
		rewrite(t, rig.path, n, b)
		// Mutation: start the history empty.
		rig.tick()
		assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "a fork reads no CAK")
		assert.Equal(t, []string{"halted", "fenced halted"}, rig.hooks.lines())
	})
	t.Run("control: the same delegation read again", func(t *testing.T) {
		r, n, a, _ := forkedRealm(t)
		rig := newPollRig(t, r)
		rewrite(t, rig.path, n, a)
		rig.tick()
		rig.l.Nudge() // the full read path, not the same-digest one
		rig.tick()
		assert.Equal(t, []string{"adopted " + gs(n)}, rig.hooks.lines())
	})
}

// A trust file older than one the poll already read is a failed read: it is
// not followed, and it counts toward the outage.
func TestPollRefusesARollback(t *testing.T) {
	rolled := func(t *testing.T) (rig *pollRig, n, n2 authoritytest.SignedDelegation, k2 []byte, all []authoritytest.SignedDelegation) {
		t.Helper()
		r := newRealm(t)
		n = r.Current
		k2 = authoritytest.Point(newKey(t))
		n1 := r.NextDelegation(t)
		n2 = r.NextDelegation(t, func(d *ac.Delegation) { d.AuthorityTLSKeys = [][]byte{k2} })
		all = []authoritytest.SignedDelegation{n, n1, n2}
		return newPollRig(t, r, all...), n, n2, k2, all
	}
	t.Run("below the loaded delegation", func(t *testing.T) {
		rig, n, n2, k2, _ := rolled(t)
		rewrite(t, rig.path, n)
		// Mutation: follow a rollback.
		rig.tick()
		assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "a rollback reads no CAK and re-pins nothing")
		assert.Equal(t, []string{"failure " + classPollTrust, "adopted " + gs(n2)}, rig.hooks.lines())
		require.Len(t, rig.hooks.errs, 1)
		var te *TrustError
		require.ErrorAs(t, rig.hooks.errs[0], &te)
		assert.Equal(t, TrustRollback, te.Kind)
		assert.Equal(t, [][]byte{k2}, pinned(rig.l))
		rig.signsUnder(n2)

		rig.tick()
		rig.tick()
		rig.fencedBy(FenceTrustUnreadable)
	})
	t.Run("leaves the last good read in place", func(t *testing.T) {
		rig, n, n2, k2, all := rolled(t)
		rig.tick()
		rewrite(t, rig.path, n)
		rig.tick()
		rewrite(t, rig.path, all...)
		rig.takeCalls()
		rig.tick()
		assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "the read after the rollback compares with N+2's")
		assert.Equal(t, [][]byte{k2}, pinned(rig.l))
		rig.signsUnder(n2)
	})
}

// A nudge marks the CAK suspect: the next read reads it again even when the
// trust file is unchanged. A CAK the delegation in use does not list then
// refuses that delegation, which closes signing. A refusal is reported again
// once the delegation was accepted in between.
func TestNudgeRereadsTheCAK(t *testing.T) {
	r := newRealm(t)
	rig := newPollRig(t, r)
	n := r.Current
	good := rig.disk.point
	rig.tick()
	rig.disk.point = authoritytest.Point(newKey(t))
	rig.takeCalls()
	rig.tick()
	assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "control: an unchanged file reads no CAK")
	rig.signsUnder(n)

	// Mutation: let Nudge leave the CAK trusted.
	rig.l.Nudge()
	rig.tick()
	assert.Equal(t, []string{"signer", "cak", "cak", "close"}, rig.takeCalls(), "the CAK is read and confirmed")
	rig.fencedBy(FenceRefused)

	rig.disk.point = good
	rig.tick()
	rig.signsUnder(n)

	// Mutation: keep the reported cause after the delegation is accepted again.
	rig.disk.point = authoritytest.Point(newKey(t))
	rig.l.Nudge()
	rig.tick()
	refused := "refused cak_unlisted " + gs(n)
	assert.Equal(t, []string{"adopted " + gs(n), refused, "fenced refused", "adopted " + gs(n), refused, "fenced refused"},
		rig.hooks.lines())
}

// A nudge whose trust read fails is not used up: the next good read reads
// the CAK again, and the one after it does not.
func TestNudgeOutlivesAFailedRead(t *testing.T) {
	r := newRealm(t)
	rig := newPollRig(t, r)
	n := r.Current
	rig.tick()
	rig.takeCalls()
	rig.tick()
	assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "control: an unchanged file reads no CAK")

	rig.l.Nudge()
	rig.spoil()
	rig.tick()
	assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "a read that fails reads no CAK")
	rewrite(t, rig.path, n)
	// Mutation: let a failed read use up the nudge.
	rig.tick()
	assert.Equal(t, []string{"signer", "cak", "close"}, rig.takeCalls(), "the next good read reads the CAK")
	rig.signsUnder(n)
	rig.tick()
	assert.Equal(t, []string{"signer", "close"}, rig.takeCalls(), "the read that used the nudge spent it")
}

// A Nudge whose read panics before it finishes still has the next read
// re-read the CAK.
func TestNudgeOutlivesAPanickingRead(t *testing.T) {
	rig := newPollRig(t, newRealm(t))
	n := rig.r.Current
	rig.tick()
	rig.takeCalls()
	read := rig.l.cfg.readCAK
	rig.l.cfg.readCAK = func() ([]byte, error) { panic("a CAK read panicked") }
	rig.l.Nudge()
	rig.tick()
	rig.takeCalls()
	rig.l.cfg.readCAK = read
	// Mutation: drop the suspect store in recovered.
	rig.tick()
	assert.Equal(t, []string{"signer", "cak", "close"}, rig.takeCalls(), "the next read reads the CAK")
	rig.signsUnder(n)
}

// panicSource is a signer source whose signer read panics.
type panicSource struct{ signerSource }

func (panicSource) Signer(context.Context) (ac.Signer, error) { panic("a signer read panicked") }

// closePanicSource is a signer source that panics at the end of each tick,
// after the tick applied its reads.
type closePanicSource struct{ signerSource }

func (closePanicSource) CloseRetired() { panic("a close panicked") }

// A tick that panics logs one fixed class, keeps whatever the tick already
// published, and counts as a failed trust read.
func TestPollRecoversAPanickingTick(t *testing.T) {
	t.Run("after the tick published a halt", func(t *testing.T) {
		r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
		rig := newPollRig(t, r)
		n := r.Current
		rig.tick()
		rig.signsUnder(n)
		p := rig.l.newPoller(closePanicSource{rig.src}, rig.hooks.hooks())
		lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
		rewrite(t, rig.path, n, lower)
		// Mutation: put back the snapshot the tick started from.
		assert.NotPanics(t, func() { p.tick(t.Context()) })
		rig.fencedBy(FenceHalted)
		assert.True(t, rig.l.snap.Load().halted, "the halt the tick published stands")
		assert.Equal(t, []string{"adopted " + gs(n), "halted", "fenced halted", "failure " + classPollPanic},
			rig.hooks.lines())
	})
	t.Run("a hook that panics stops no later hook", func(t *testing.T) {
		r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
		rig := newPollRig(t, r)
		n := r.Current
		h := rig.hooks.hooks()
		h.Halted = func() { panic("a halt hook panicked") }
		p := rig.l.newPoller(rig.src, h)
		p.tick(t.Context())
		rig.signsUnder(n)
		lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
		rewrite(t, rig.path, n, lower)
		// Mutation: let a hook's panic end report.
		assert.NotPanics(t, func() { p.tick(t.Context()) })
		rig.fencedBy(FenceHalted)
		assert.Equal(t, []string{"adopted " + gs(n), "failure " + classPollPanic, "fenced halted"}, rig.hooks.lines(),
			"the fence is still reported after the halt hook panicked")
		require.Len(t, rig.hooks.errs, 1)
		assert.NotContains(t, rig.hooks.errs[0].Error(), "hook", "the panic's value is not passed on")
		assert.Zero(t, p.failed, "a hook's panic is not a failed trust read")
	})
	t.Run("three in a row fence the trust", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		n := rig.r.Current
		rig.tick()
		p := rig.l.newPoller(panicSource{rig.src}, rig.hooks.hooks())
		// Mutation: do not count a panic as a failed read.
		p.tick(t.Context())
		p.tick(t.Context())
		rig.signsUnder(n)
		p.tick(t.Context())
		rig.fencedBy(FenceTrustUnreadable)
		panicked := "failure " + classPollPanic
		assert.Equal(t, []string{"adopted " + gs(n), panicked, panicked, panicked, "unreadable", "fenced trust_unreadable"},
			rig.hooks.lines())
		rig.tick()
		rig.signsUnder(n)
	})
	t.Run("a panic after a good read still counts", func(t *testing.T) {
		rig := newPollRig(t, newRealm(t))
		p := rig.l.newPoller(closePanicSource{rig.src}, rig.hooks.hooks())
		// Mutation: reset the count as soon as the read is good.
		for range trustFailLimit {
			assert.NotPanics(t, func() { p.tick(t.Context()) })
		}
		rig.fencedBy(FenceTrustUnreadable)
	})
}

// A read outside the poll has no history: a rollback of the delegation that a
// history refuses is accepted, because there is nothing to compare it with.
func TestTrustHistoryNilAcceptsEveryDelegation(t *testing.T) {
	r := newRealm(t)
	n := r.Current.D
	hist := newTrustHistory(r.NextDelegation(t).D)
	digest := ac.Digest(n.Encode())

	_, err := hist.judge(n, digest)
	require.Error(t, err, "control: a history refuses the rollback")

	forked, err := (*trustHistory)(nil).judge(n, digest)
	require.NoError(t, err)
	assert.False(t, forked)
}
