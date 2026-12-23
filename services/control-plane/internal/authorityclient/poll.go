package authorityclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The poll's cadence. One poll at start, then one every pollMin to pollMax,
// drawn uniformly. A nudged poll starts no sooner than nudgeGap after the
// previous one began. One signer read takes at most signerTimeout. A poll
// reads the signer twice when a re-pin follows a certificate failure, and
// waits confirmDelay once before it refuses an unlisted CAK, so a renew's
// install is seen within pollMax + 2*signerTimeout + confirmDelay, about
// 101 s.
const (
	pollMin       = 25 * time.Second //nolint:revive // the least interval, not minutes; the plan's name
	pollMax       = 35 * time.Second
	nudgeGap      = 5 * time.Second
	signerTimeout = send.WalkTimeout + 2*time.Second
)

// The failure classes Poll passes to PollHooks.Failure.
const (
	classPollSigner     = "authority_poll_signer"
	classPollTrust      = "authority_poll_trust"
	classPollCAK        = "authority_poll_cak"
	classPollRepin      = "authority_poll_repin"
	classPollPanic      = "authority_poll_panic"
	classSignerMismatch = "authority_signer_mismatch"
)

// trustFailLimit is how many trust reads in a row must fail before signing
// closes (FenceTrustUnreadable).
const trustFailLimit = 3

// errPollPanic is the error Poll passes with authority_poll_panic. It
// carries nothing of the panic.
var errPollPanic = errors.New("authorityclient: a poll panicked")

// MismatchError is the error Poll passes with authority_signer_mismatch: a
// signer answer that names another realm, or an RSK the delegation it names
// does not list. Field is "realm" or "rsk".
type MismatchError struct{ Field string }

func (e *MismatchError) Error() string {
	return "authorityclient: the authority's signer does not match its delegation: " + e.Field
}

// PollHooks are the signals Poll reports, each once per transition. Every
// field is required. Poll calls them from its own goroutine, one at a time.
type PollHooks struct {
	// Refused is a delegation the trust file holds and the client refuses,
	// once per (gen, serial, reason) in the process.
	Refused func(why RefusalReason, gen, serial uint64)
	// Halted is the trust halting, once.
	Halted func()
	// Failure is a read that failed, by class, or a signer mismatch (a
	// *MismatchError). A failed trust read is a *TrustError. The error's
	// text is not for a log line.
	Failure func(class string, err error)
	// Adopted is signing opening on a delegation.
	Adopted func(gen, serial uint64)
	// Fenced is signing closing, or closing for another reason.
	Fenced func(FenceReason)
	// Repinned is the authority TLS points changing, with their count.
	Repinned func(points int)
	// Expired is the delegation signed under leaving its window.
	Expired func(gen, serial uint64)
	// Unreadable is the trust file failing trustFailLimit reads in a row,
	// once per outage.
	Unreadable func()
	// Ticked is the end of a poll, once per poll however it ended. It runs on
	// the poll's goroutine, so it must return at once: startup hands the
	// enrollment sweep a signal and runs the sweep elsewhere.
	Ticked func()
}

func (h PollHooks) complete() bool {
	return h.Refused != nil && h.Halted != nil && h.Failure != nil && h.Adopted != nil && h.Fenced != nil &&
		h.Repinned != nil && h.Expired != nil && h.Unreadable != nil && h.Ticked != nil
}

// signerSource is what the poll needs of send.Client.
type signerSource interface {
	Signer(context.Context) (ac.Signer, error)
	Repin([][]byte) error
	CloseRetired()
}

// timerFunc starts a timer for d and returns its channel and a stop.
type timerFunc func(d time.Duration) (<-chan time.Time, func())

func newTimer(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTimer(d)
	return t.C, func() { t.Stop() }
}

// Poll follows the authority until ctx ends. Each poll reads GET /v1/signer
// through c, then the trust file and, when its current delegation changed,
// the CAK's point. When the points changed it re-pins c, and when the signer
// read failed its certificate check it reads the signer once more. Then it
// applies both reads and reports what changed through h. c must be the
// client the Live's Config built. Poll panics if c or any hook is nil, and
// on a second call on the same Live: two polls would each keep their own
// trust history and refusals.
func (l *Live) Poll(ctx context.Context, c *send.Client, h PollHooks) {
	if c == nil || !h.complete() {
		panic("authorityclient: Poll needs a client and every hook")
	}
	if !l.polled.CompareAndSwap(false, true) {
		panic("authorityclient: Poll runs once per Live")
	}
	l.poll(ctx, c, h, newTimer)
}

// poll is Poll's loop, with its timers injected.
func (l *Live) poll(ctx context.Context, src signerSource, h PollHooks, after timerFunc) {
	p := l.newPoller(src, h)
	for {
		last := l.now()
		p.tick(ctx)
		h.Ticked()
		if !l.wait(ctx, after, last) {
			return
		}
	}
}

// wait waits for the next poll: the interval, or a nudge once nudgeGap has
// passed since last, the start of the previous poll. It returns false once
// ctx ends.
func (l *Live) wait(ctx context.Context, after timerFunc, last time.Time) bool {
	ch, stop := after(pollInterval())
	defer stop()
	select {
	case <-ctx.Done():
		return false
	case <-ch:
		return ctx.Err() == nil
	case <-l.nudge:
	}
	gap := nudgeGap - l.now().Sub(last)
	if gap <= 0 {
		return ctx.Err() == nil
	}
	gch, gstop := after(gap)
	defer gstop()
	select {
	case <-ctx.Done():
		return false
	case <-gch:
		return ctx.Err() == nil
	}
}

// pollInterval is a uniform draw from [pollMin, pollMax], from crypto/rand.
func pollInterval() time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(pollMax-pollMin)+1))
	if err != nil {
		return pollMax
	}
	return pollMin + time.Duration(n.Int64())
}

// refusalKey is one cause of a refusal.
type refusalKey struct {
	at  ref
	why RefusalReason
}

// poller is one Poll's state: the last trust read, what every read showed
// (hist), how many trust reads in a row failed, and the refusals already
// reported.
type poller struct {
	l        *Live
	src      signerSource
	h        PollHooks
	prev     *trustRead
	hist     *trustHistory
	failed   int
	reported map[refusalKey]bool
}

func (l *Live) newPoller(src signerSource, h PollHooks) *poller {
	return &poller{l: l, src: src, h: h, hist: newTrustHistory(l.cfg.Delegation), reported: map[refusalKey]bool{}}
}

// tick is one poll, in the order spec § 4 gives. The signer is read before
// the file: renew swaps the files before it restarts the authority, so a
// newer observation implies the file is already new. A tick whose ctx ends
// stops where it is and reports nothing. A tick that panics goes to
// recovered, and the loop goes on.
func (p *poller) tick(ctx context.Context) {
	defer func() {
		if recover() != nil {
			p.recovered()
		}
	}()
	o, serr := p.observe(ctx)
	if ctx.Err() != nil {
		return
	}
	cur := p.l.snap.Load()
	r, failed, ok := p.read(ctx, cur)
	if !ok {
		return
	}
	count := p.failed
	switch {
	case failed:
		count++
	case r != nil:
		count = 0
	}
	if r != nil && !r.halted && !slices.EqualFunc(r.points, cur.points, bytes.Equal) {
		if err := p.src.Repin(r.points); err != nil {
			// The view keeps the points the client still pins, and the rest
			// of the read still applies.
			p.h.Failure(classPollRepin, err)
			r = r.pinning(cur.points)
		} else if errors.Is(serr, send.ErrCertificate) {
			if o, serr = p.observe(ctx); ctx.Err() != nil {
				return
			}
		}
	}
	if serr != nil {
		p.h.Failure(classPollSigner, serr)
	}
	p.report(p.l.apply(r, o, count >= trustFailLimit))
	if r != nil && r.candidate != nil {
		p.forget(refOf(r.current))
	}
	p.src.CloseRetired()
	// The count changes only at the end of a tick that did not panic, so a
	// tick that read the trust and then panicked still counts as failed.
	p.failed = count
}

// recovered ends a tick that panicked. It keeps whatever the tick already
// published: apply stores a whole snapshot, so a fence the tick closed stays
// closed and a halt stays sticky. It reports authority_poll_panic without
// the panic's value. The panic counts as a failed trust read, and at
// trustFailLimit recovered closes the fence itself, since a tick that panics
// may never reach apply. A hook that panics here as well is dropped.
func (p *poller) recovered() {
	p.failed++
	// The tick may have spent a Nudge before it panicked, so the next read
	// re-reads the CAK.
	p.l.suspect.Store(true)
	dropPanic(func() { p.h.Failure(classPollPanic, errPollPanic) })
	if p.failed >= trustFailLimit {
		dropPanic(func() { p.report(p.l.apply(nil, nil, true)) })
	}
}

// dropPanic runs f and drops a panic in it.
func dropPanic(f func()) {
	defer func() { _ = recover() }()
	f()
}

// read is this tick's trust read: nil when the trust is halted or the read
// failed. failed is a failed read, a rollback included, which counts toward
// an outage and leaves prev in place. ok is false when ctx ended during the
// read. After a Nudge the read ignores prev, so it reads the CAK again; a
// failed read keeps the nudge for the next one.
func (p *poller) read(ctx context.Context, cur *snapshot) (r *trustRead, failed, ok bool) {
	if cur.halted {
		return nil, false, true
	}
	prev := p.prev
	nudged := p.l.suspect.Swap(false)
	if nudged {
		prev = nil
	}
	r, err := p.l.cfg.readTrust(ctx, prev, p.hist, p.l.now())
	if ctx.Err() != nil {
		return nil, false, false
	}
	if err != nil {
		if nudged {
			p.l.suspect.Store(true)
		}
		p.h.Failure(classPollTrust, err)
		return nil, true, true
	}
	p.prev = r
	if r.cakErr != nil {
		p.h.Failure(classPollCAK, r.cakErr)
	}
	return r, false, true
}

// forget drops the refusals reported for k, a delegation the client accepts
// again, so a later refusal of it is reported again.
func (p *poller) forget(k ref) {
	for rk := range p.reported {
		if rk.at == k {
			delete(p.reported, rk)
		}
	}
}

// observe is one signer read, bounded by signerTimeout.
func (p *poller) observe(ctx context.Context) (*Observation, error) {
	sctx, cancel := context.WithTimeout(ctx, signerTimeout)
	defer cancel()
	s, err := p.src.Signer(sctx)
	if err != nil {
		return nil, err
	}
	return &Observation{RealmID: s.RealmID, Gen: s.ProductRootGen, Serial: s.DelegationSerial, RSKDigest: s.RSKDigest}, nil
}

// report passes tr to the hooks. A refusal is reported once per cause until
// its delegation is accepted again. It counts as reported only once Refused
// returns: a tick reads the refusal again while it holds, so a Refused that
// panicked is called again on the next tick.
func (p *poller) report(tr transition) {
	if tr.halted {
		p.hook(p.h.Halted)
	}
	if tr.unreadable {
		p.hook(p.h.Unreadable)
	}
	if k := (refusalKey{tr.refusedAt, tr.refused}); tr.refused != "" && !p.reported[k] {
		if p.hook(func() { p.h.Refused(k.why, k.at.gen, k.at.serial) }) {
			p.reported[k] = true
		}
	}
	if tr.repinned {
		p.hook(func() { p.h.Repinned(tr.points) })
	}
	if tr.mismatch != "" {
		p.hook(func() { p.h.Failure(classSignerMismatch, &MismatchError{Field: tr.mismatch}) })
	}
	if tr.expired != nil {
		p.hook(func() { p.h.Expired(tr.expired.gen, tr.expired.serial) })
	}
	if tr.fenced != "" {
		p.hook(func() { p.h.Fenced(tr.fenced) })
	}
	if tr.adopted != nil {
		p.hook(func() { p.h.Adopted(tr.adopted.gen, tr.adopted.serial) })
	}
}

// hook runs one hook of a transition and reports whether it returned. A hook
// that panics is reported as authority_poll_panic and does not stop the hooks
// after it: the snapshot is already stored, so a transition skipped now is
// never reported again.
func (p *poller) hook(f func()) (done bool) {
	defer func() {
		if !done && recover() != nil {
			dropPanic(func() { p.h.Failure(classPollPanic, errPollPanic) })
		}
	}()
	f()
	return true
}
