package monitor

import (
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// take returns the requests and the signals since the last take.
func (f *fixture) take() (seen, signals []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen, signals, f.seen, f.signals = f.seen, f.signals, nil, nil
	return seen, signals
}

// freeze stops the monitor's clock at now, and returns a func that moves it.
func (f *fixture) freeze() (advance func(time.Duration)) {
	at := time.Now()
	f.m.now = func() time.Time { return at.Add(time.Duration(f.offset.Load())) }
	return func(d time.Duration) { f.offset.Add(int64(d)) }
}

// A live read extends a member's chain, starts from genesis for an account the
// monitor does not hold, and never changes what Lookup answers.
func TestReadVerifiesNowAndLeavesTheSet(t *testing.T) {
	f := newFixture(t)
	advance := f.freeze()
	member, stranger := f.pending(t), f.pending(t)
	f.list(member.ID)
	f.pass(t)
	before, snap := f.member(t, member.ID), f.m.snap.Load()
	f.take()

	member.Publish(t, member.ReplaceRoot(t)) // disputed
	h, got := f.m.Read(t.Context(), member.ID)
	require.Equal(t, Member, got)
	assert.Equal(t, uint64(3), h.Result.Seq)
	assert.Equal(t, member.Head.Entry, h.Status.HeadEntryDigest)
	seen, signals := f.take()
	assert.Equal(t, []string{headPath(member.ID)}, seen, "one entry ahead of the retained chain: no history")
	assert.Empty(t, signals)

	h, got = f.m.Read(t.Context(), stranger.ID)
	require.Equal(t, Member, got)
	assert.Equal(t, stranger.Head.Entry, h.Status.HeadEntryDigest)
	seen, _ = f.take()
	assert.Equal(t, []string{headPath(stranger.ID), "/v1/accounts/" + stranger.ID + "/history?after_seq=0"}, seen)

	stranger.Publish(t, stranger.CancelByRoot(t))
	advance(liveReuse)
	_, got = f.m.Read(t.Context(), stranger.ID)
	assert.Equal(t, Outside, got)

	assert.Same(t, snap, f.m.snap.Load(), "nothing was published")
	assert.Equal(t, before, f.member(t, member.ID))
	assert.Equal(t, Outside, f.answers(stranger.ID))
	f.pass(t)
	assert.NotContains(t, f.m.set, stranger.ID)
}

// What a read cannot show is Unknown, and it raises the pass's signals.
func TestReadIsUnknownWithoutAVerifiedHead(t *testing.T) {
	f := newFixture(t)
	advance := f.freeze()
	a := f.pending(t)
	read := func() (Answer, []string) {
		advance(liveReuse)
		h, got := f.m.Read(t.Context(), a.ID)
		if got != Member {
			assert.Zero(t, h)
		}
		_, signals := f.take()
		return got, signals
	}
	got, signals := read()
	assert.Equal(t, Member, got, "control")
	assert.Empty(t, signals)

	f.answer[headPath(a.ID)] = code(http.StatusInternalServerError)
	got, signals = read()
	assert.Equal(t, Unknown, got)
	assert.Equal(t, []string{ClassRead}, signals)
	delete(f.answer, headPath(a.ID))

	now := f.r.Clock.Ms
	for name, tc := range map[string]struct {
		change func(*ac.Status)
		want   string
	}{
		"a contradicted field": {func(st *ac.Status) { st.RootRevoked = 1 }, "refused field_mismatch"},
		"a replay": {func(st *ac.Status) { st.AsOfMs, st.ValidUntilMs = now-ac.EpsilonMs-60_000, now+60_000 },
			ClassRetry + " authority monitor: status_stale_tau"},
	} {
		f.status[a.ID] = tc.change
		got, signals = read()
		assert.Equal(t, Unknown, got, name)
		assert.Equal(t, []string{tc.want}, signals, name)
	}

	// The authority's word on the activation, and this server's clock.
	f.status[a.ID] = nil
	f.r.Clock.Ms = now - 16*60*1000
	b := f.pending(t) // it activates 1 minute from now
	at := b.Status().ActivationNotBeforeMs
	f.r.Clock.Ms = at
	_, got = f.m.Read(t.Context(), b.ID)
	assert.Equal(t, Outside, got, "a verified activation, though this clock is behind the authority's")
	f.r.Clock.Ms = at - 1
	f.m.now = func() time.Time { return time.UnixMilli(int64(at)) } // #nosec G115 -- a fixture's millisecond time
	h, got := f.m.Read(t.Context(), b.ID)
	assert.Equal(t, Unknown, got, "the activation time has passed, and the status is older")
	assert.Zero(t, h)

	f.writeTrust(t, authoritytest.NewRealm(t).Current)
	f.follows(t, func() bool { return !f.m.trusted() })
	f.take()
	_, got = f.m.Read(t.Context(), a.ID)
	assert.Equal(t, Unknown, got)
	seen, signals := f.take()
	assert.Empty(t, seen, "no trust, no read")
	assert.Empty(t, signals)
}

// Callers for one account share one read, and its result for a second.
func TestReadIsSharedByAnAccountsCallers(t *testing.T) {
	f := newFixture(t)
	advance := f.freeze()
	a := f.pending(t)
	reached, release := make(chan struct{}), make(chan struct{})
	f.answer[headPath(a.ID)] = func(w http.ResponseWriter, _ *http.Request) {
		reached <- struct{}{}
		<-release
		f.mu.Lock()
		defer f.mu.Unlock()
		f.serveHead(t, w, headRequest(a.ID))
	}
	answers := make(chan Answer, 100)
	var wg sync.WaitGroup
	for range cap(answers) {
		wg.Go(func() { _, got := f.m.Read(t.Context(), a.ID); answers <- got })
	}
	<-reached
	close(release)
	wg.Wait()
	close(answers)
	for got := range answers {
		assert.Equal(t, Member, got)
	}
	heads := func() int {
		seen, _ := f.take()
		return len(slices.DeleteFunc(seen, func(p string) bool { return p != headPath(a.ID) }))
	}
	assert.Equal(t, 1, heads(), "one read for 100 callers")
	delete(f.answer, headPath(a.ID))

	advance(liveReuse - time.Nanosecond)
	f.m.Read(t.Context(), a.ID)
	assert.Zero(t, heads())
	advance(time.Nanosecond)
	f.m.Read(t.Context(), a.ID)
	assert.Equal(t, 1, heads())

	// A result is forgotten at the next read of any account.
	advance(liveReuse)
	f.m.Read(t.Context(), absent)
	assert.NotContains(t, f.m.reads, a.ID)
}

// headRequest is a request for id's head, as the mux gives it to a handler.
func headRequest(id string) *http.Request {
	r := &http.Request{}
	r.SetPathValue("id", id)
	return r
}

// All accounts together get 5 reads at once and 5 a second after them.
func TestReadHasABudget(t *testing.T) {
	f := newFixture(t)
	advance := f.freeze()
	all := ids(12)
	read := func(ids []string) (n int) {
		for _, id := range ids {
			f.m.Read(t.Context(), id)
		}
		seen, _ := f.take()
		return len(seen)
	}
	assert.Equal(t, 5, read(all[:6]), "the 6th account in one instant gets no read")
	advance(200*time.Millisecond - time.Microsecond)
	assert.Zero(t, read(all[6:7]))
	advance(time.Microsecond)
	assert.Equal(t, 1, read(all[6:8]), "one token every 200 ms")
	advance(time.Hour)
	assert.Equal(t, 5, read(all[6:12]), "an idle hour saves no more than the burst")
}

// Live reads share one connection of their own: while one hangs, another waits
// for it and a pass does not. Both end within the limit.
func TestAReadIsBoundedAndHasItsOwnConnection(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.list(a.ID)
	hung := ids(2)
	reached, done := make(chan struct{}, len(hung)), make(chan Answer)
	for _, id := range hung {
		f.answer[headPath(id)] = func(_ http.ResponseWriter, r *http.Request) {
			reached <- struct{}{}
			<-r.Context().Done()
		}
	}
	start := time.Now()
	for _, id := range hung {
		go func() { _, got := f.m.Read(t.Context(), id); done <- got }()
	}
	<-reached
	require.Eventually(t, func() bool {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		return len(f.m.reads) == len(hung)
	}, 5*time.Second, time.Millisecond)
	assert.Never(t, func() bool { return len(reached) > 0 }, 200*time.Millisecond, 10*time.Millisecond, "a second connection")
	f.m.Pass(t.Context())
	f.member(t, a.ID)
	assert.Less(t, time.Since(start), liveTimeout, "the pass did not wait for the reads")
	for range hung {
		assert.Equal(t, Unknown, <-done)
	}
	assert.InDelta(t, liveTimeout.Seconds(), time.Since(start).Seconds(), 3)
	_, signals := f.take()
	assert.Equal(t, []string{ClassRead, ClassRead}, signals)
}

func TestReadLookupAndPassTogether(t *testing.T) {
	f := newFixture(t)
	a, b := f.pending(t), f.pending(t)
	f.list(a.ID)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 20 {
				for _, id := range []string{a.ID, b.ID} {
					if h, got := f.m.Read(t.Context(), id); got == Member {
						assert.Len(t, h.Status.HeadEntryDigest, 48)
					}
					f.m.Lookup(id)
				}
			}
		})
	}
	for range 5 {
		f.m.Pass(t.Context())
	}
	wg.Wait()
	f.member(t, a.ID)
	assert.Equal(t, Outside, f.answers(b.ID))
}
