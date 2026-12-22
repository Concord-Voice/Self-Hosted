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
// previous one began. One signer read takes at most signerTimeout, so a
// renew's install is seen within pollMax + signerTimeout.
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
	classSignerMismatch = "authority_signer_mismatch"
)

// ErrSignerMismatch is a signer answer that names another realm, or an RSK
// the delegation it names does not list.
var ErrSignerMismatch = errors.New("authorityclient: the authority's signer does not match its delegation")

// MismatchError is the error Poll passes with authority_signer_mismatch.
// Field is "realm" or "rsk". It wraps ErrSignerMismatch.
type MismatchError struct{ Field string }

func (e *MismatchError) Error() string { return ErrSignerMismatch.Error() + ": " + e.Field }
func (e *MismatchError) Unwrap() error { return ErrSignerMismatch }

// PollHooks are the signals Poll reports, each once per transition. Every
// field is required. Poll calls them from its own goroutine, one at a time.
type PollHooks struct {
	// Refused is a delegation the trust file holds and the client refuses,
	// once per (gen, serial, reason) in the process.
	Refused func(why RefusalReason, gen, serial uint64)
	// Halted is the trust halting, once.
	Halted func()
	// Failure is a read that failed, by class, or a signer mismatch (a
	// *MismatchError). The error's text is not for a log line.
	Failure func(class string, err error)
	// Adopted is signing opening on a delegation.
	Adopted func(gen, serial uint64)
	// Fenced is signing closing, or closing for another reason.
	Fenced func(FenceReason)
	// Repinned is the authority TLS points changing, with their count.
	Repinned func(points int)
	// Expired is the delegation signed under leaving its window.
	Expired func(gen, serial uint64)
}

func (h PollHooks) complete() bool {
	return h.Refused != nil && h.Halted != nil && h.Failure != nil && h.Adopted != nil && h.Fenced != nil &&
		h.Repinned != nil && h.Expired != nil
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
// client the Live's Config built. Poll panics if c or any hook is nil.
func (l *Live) Poll(ctx context.Context, c *send.Client, h PollHooks) {
	if c == nil || !h.complete() {
		panic("authorityclient: Poll needs a client and every hook")
	}
	l.poll(ctx, c, h, newTimer)
}

// poll is Poll's loop, with its timers injected.
func (l *Live) poll(ctx context.Context, src signerSource, h PollHooks, after timerFunc) {
	p := l.newPoller(src, h)
	for {
		last := l.now()
		p.tick(ctx)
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

// poller is one Poll's state: the last trust read and the refusals already
// reported.
type poller struct {
	l        *Live
	src      signerSource
	h        PollHooks
	prev     *trustRead
	reported map[refusalKey]bool
}

func (l *Live) newPoller(src signerSource, h PollHooks) *poller {
	return &poller{l: l, src: src, h: h, reported: map[refusalKey]bool{}}
}

// tick is one poll, in the order spec § 4 gives. The signer is read before
// the file: renew swaps the files before it restarts the authority, so a
// newer observation implies the file is already new. A tick whose ctx ends
// stops where it is and reports nothing.
func (p *poller) tick(ctx context.Context) {
	o, serr := p.observe(ctx)
	if ctx.Err() != nil {
		return
	}
	cur := p.l.snap.Load()
	var r *trustRead
	if !cur.halted {
		var err error
		r, err = p.l.cfg.readTrust(ctx, p.prev, p.l.now())
		if ctx.Err() != nil {
			return
		}
		switch {
		case err != nil:
			p.h.Failure(classPollTrust, err)
		case r.cakErr != nil:
			p.h.Failure(classPollCAK, r.cakErr)
		}
		if err == nil {
			p.prev = r
		}
	}
	if r != nil && !r.halted && !slices.EqualFunc(r.points, cur.points, bytes.Equal) {
		if err := p.src.Repin(r.points); err != nil {
			// The view keeps the points the client still pins.
			p.h.Failure(classPollTrust, err)
			r = nil
		} else if errors.Is(serr, send.ErrCertificate) {
			if o, serr = p.observe(ctx); ctx.Err() != nil {
				return
			}
		}
	}
	if serr != nil {
		p.h.Failure(classPollSigner, serr)
	}
	p.report(p.l.apply(r, o))
	p.src.CloseRetired()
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

// report passes tr to the hooks. A refusal is reported once per cause.
func (p *poller) report(tr transition) {
	if tr.halted {
		p.h.Halted()
	}
	if k := (refusalKey{tr.refusedAt, tr.refused}); tr.refused != "" && !p.reported[k] {
		p.reported[k] = true
		p.h.Refused(k.why, k.at.gen, k.at.serial)
	}
	if tr.repinned {
		p.h.Repinned(tr.points)
	}
	if tr.mismatch != "" {
		p.h.Failure(classSignerMismatch, &MismatchError{Field: tr.mismatch})
	}
	if tr.expired != nil {
		p.h.Expired(tr.expired.gen, tr.expired.serial)
	}
	if tr.fenced != "" {
		p.h.Fenced(tr.fenced)
	}
	if tr.adopted != nil {
		p.h.Adopted(tr.adopted.gen, tr.adopted.serial)
	}
}
