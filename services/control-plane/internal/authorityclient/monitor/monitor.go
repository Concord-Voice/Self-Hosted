// Package monitor keeps, in memory, the accounts whose head at the account
// authority is pending or disputed, each head verified by this server.
//
// The authority's list of such accounts is unsigned. Naming an account only adds
// work: it is unverified until its head verifies, and it leaves only when a
// verified status shows a head that is neither. Not naming one is not proof: an
// old list makes an account Outside (spec § 11). No head is kept before
// authorityclient.Live.VerifyHead accepts it, and no read runs under a lock.
package monitor

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The bounds (spec § 6).
const (
	maxAccounts   = 4096
	maxChainBytes = 64 << 20 // of encoded chain heads, all accounts together
	maxPages      = 32       // list pages a pass
	maxReads      = 64       // head reads a pass, each with at most one history page
	// maxEntries is the most new entries one read verifies: half a history page.
	// 200 held the client's verification mutex for 0.5 to 0.8 s, over the 0.5 s
	// that the spec allows, and 100 for 0.3 to 0.4 s.
	maxEntries = 100

	passTimeout = 60 * time.Second
	staleMs     = 30 * 60 * 1000  // the age of a status that is read again
	listFresh   = 2 * time.Minute // how long a complete list says who is outside
)

// The bounds of Read (cancel relay spec § 5).
const (
	liveTimeout = 10 * time.Second
	liveReuse   = time.Second // how long one account's result is given again
	liveRate    = 5           // reads a second, all accounts together
	liveBurst   = 5
)

// Answer is what Lookup knows about an account.
type Answer uint8

// The answers. Unknown is the zero value, so an Answer that was never assigned
// is the careful one.
const (
	Unknown    Answer = iota // no complete, recent list: take one live read
	Outside                  // not pending or disputed: do no I/O
	Unverified               // listed, or past its activation time: take one live read
	Member                   // Head is verified
)

// Head is one verified head. Its slices are shared: read only.
type Head struct {
	Result ac.Result // op, sequence, active root, pin
	// Status is the effective state, activation time, held and as_of. A
	// cancel's expected_head_digest must equal its HeadEntryDigest.
	Status ac.Status
}

// pending reports whether h is disputed, or pending and not yet activated at
// nowMs. The activation time of a held head is ac.ANBNever. The zero Head is
// not pending.
func (h Head) pending(nowMs uint64) bool {
	return h.Status.State == ac.StateDisputed || nowMs < h.Status.ActivationNotBeforeMs
}

// The classes given to Signals.Failure.
const (
	ClassRead       = "authority_monitor_read"       // a failed read
	ClassRetry      = "authority_monitor_retry"      // a Cause: the contract's reason
	ClassIncomplete = "authority_monitor_incomplete" // a Cause: the bound reached
)

// Cause is the error of ClassRetry and ClassIncomplete: a fixed word that is
// safe to log.
type Cause string

func (c Cause) Error() string { return "authority monitor: " + string(c) }

// Signals are what Pass and Read report. Read has many callers, so the fields
// may be called at once. Every field is required, and none is given an account
// id.
type Signals struct {
	// Rollback is an authority that no longer holds a verified head, with the
	// request id of that head's result.
	Rollback func(requestID string)
	// Refused is a head that did not verify.
	Refused func(reason ac.Reason)
	// Failure is anything a later pass may clear. The text of a ClassRead
	// error is not for a log line.
	Failure func(class string, err error)
}

// member is one account of the set.
type member struct {
	head  Head          // zero while unverified
	chain *ac.ChainHead // the high-water mark of the account; nil before its first verified head
	size  int           // of chain, encoded
	tried uint64        // Monitor.tries at the last read; 0 for never
}

// snapshot is what Lookup reads. It is never changed once published.
type snapshot struct {
	set    map[string]member
	listed time.Time // when the last complete list was asked for
}

// liveRead is one read that Read made.
type liveRead struct {
	done chan struct{} // closed once head is set
	head Head          // zero when the read failed
	at   time.Time     // when it ended, under Monitor.mu; zero while it runs
}

// Monitor is the verified set. Pass is its only writer.
type Monitor struct {
	live *authorityclient.Live
	c    *send.Client
	s    Signals
	now  func() time.Time
	snap atomic.Pointer[snapshot]

	// Pass's own state.
	set    map[string]member
	listed time.Time
	tries  uint64

	// Read's own state, under mu.
	mu     sync.Mutex
	reads  map[string]*liveRead
	tokens float64
	filled time.Time // when tokens was last counted
}

// New builds a Monitor that reads the authority through c and verifies with
// live. Until its first Pass every account is Unknown.
func New(live *authorityclient.Live, c *send.Client, s Signals) *Monitor {
	m := &Monitor{live: live, c: c, s: s, now: time.Now, set: map[string]member{}, reads: map[string]*liveRead{}}
	m.publish()
	return m
}

// Lookup returns what the last Pass knew about accountID. Head is set only for
// a Member. It does no I/O and takes no lock.
func (m *Monitor) Lookup(accountID string) (Head, Answer) {
	s, now := m.snap.Load(), m.now()
	if e, in := s.set[accountID]; in {
		if e.head.pending(ms(now)) {
			return e.head, Member
		}
		return Head{}, Unverified
	}
	id, err := uuid.Parse(accountID)
	if err != nil || id.String() != accountID || now.Sub(s.listed) > listFresh ||
		now.Round(0).Sub(s.listed) > listFresh { // the monotonic clock stops while the host is suspended
		return Head{}, Unknown
	}
	return Head{}, Outside
}

// Read reads accountID's head now and verifies it. The answer is Member, Outside
// (verified, neither pending nor disputed) or Unknown (no budget, a failed read,
// or a head that did not verify). It never changes the set. One read an account
// runs at a time, under its first caller's ctx: later callers wait for it, and
// callers in the second after it are given the same result.
func (m *Monitor) Read(ctx context.Context, accountID string) (Head, Answer) {
	ctx, cancel := context.WithTimeout(ctx, liveTimeout)
	defer cancel()
	r, own := m.join(accountID)
	switch {
	case r == nil:
		return Head{}, Unknown
	case own:
		m.run(ctx, accountID, r)
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		return Head{}, Unknown
	}
	switch r.head.Status.State {
	case ac.StatePending, ac.StateDisputed:
		if r.head.pending(ms(m.now())) {
			return r.head, Member
		}
		return Head{}, Unknown // its activation time has just passed
	case "": // the read failed
		return Head{}, Unknown
	}
	return Head{}, Outside
}

// join returns accountID's read, and whether the caller must run it. Without
// one, and with no token left to start it, it returns nil.
func (m *Monitor) join(accountID string) (r *liveRead, own bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	maps.DeleteFunc(m.reads, func(_ string, r *liveRead) bool { return !r.at.IsZero() && now.Sub(r.at) >= liveReuse })
	if r = m.reads[accountID]; r != nil {
		return r, false
	}
	m.tokens = min(liveBurst, m.tokens+liveRate*now.Sub(m.filled).Seconds())
	m.filled = now
	if m.tokens < 1 {
		return nil, false
	}
	m.tokens--
	r = &liveRead{done: make(chan struct{})}
	m.reads[accountID] = r
	return r, true
}

// run makes r's read, on the chain the last Pass published for accountID.
func (m *Monitor) run(ctx context.Context, accountID string, r *liveRead) {
	defer func() {
		m.mu.Lock()
		r.at = m.now()
		m.mu.Unlock()
		close(r.done)
	}()
	if m.trusted() {
		r.head, _, _ = m.read(ctx, send.LaneLiveRead, accountID, m.snap.Load().set[accountID].chain)
	}
}

// Pass reads the authority's list and then the heads that are due, the least
// recently tried first, and publishes the set after each step. It does nothing
// while the authority's trust is not published. It ends early when the
// authority is down, and after passTimeout. Only one caller may run it at a
// time.
func (m *Monitor) Pass(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, passTimeout)
	defer cancel()
	if !m.trusted() {
		return
	}
	named, err := m.list(ctx)
	m.publish()
	if stops(ctx, err) {
		return
	}
	for _, id := range m.due(named) {
		if !m.trusted() || stops(ctx, m.refresh(ctx, id)) {
			break
		}
	}
	m.publish()
}

// stops reports whether err, a read's, ends the pass.
func stops(ctx context.Context, err error) bool { return ctx.Err() != nil || send.Down(err) }

// trusted reports whether a Trust is published. Without one VerifyHead answers
// trust_halt before it looks at its input.
func (m *Monitor) trusted() bool {
	_, _, r := m.live.VerifyHead("", nil, ac.ChainInput{})
	return r != ac.ReasonTrustHalt
}

func (m *Monitor) publish() {
	m.snap.Store(&snapshot{set: maps.Clone(m.set), listed: m.listed})
}

// list adds the accounts the authority lists to the set, unverified. It returns
// their ids only when it read the whole list, and nil otherwise.
func (m *Monitor) list(ctx context.Context) (map[string]bool, error) {
	start, named := m.now(), map[string]bool{}
	for after, page := "", 0; page < maxPages; page++ {
		p, err := m.c.PendingHeads(ctx, after)
		if err != nil {
			m.failed(err)
			return nil, err
		}
		for _, id := range p.AccountIDs {
			if !m.add(id) {
				// Accounts the authority just named are not in the set, so no
				// earlier list may call them outside.
				m.listed = time.Time{}
				m.s.Failure(ClassIncomplete, Cause("accounts"))
				return nil, nil
			}
			named[id] = true
		}
		if after = p.Next; after == "" {
			m.listed = start
			return named, nil
		}
	}
	m.s.Failure(ClassIncomplete, Cause("pages"))
	return nil, nil
}

// add puts id in the set, and reports whether it is in it.
func (m *Monitor) add(id string) bool {
	if _, in := m.set[id]; in {
		return true
	}
	if len(m.set) >= maxAccounts {
		return false
	}
	m.set[id] = member{}
	return true
}

// due is the accounts to read now: every one that is not a Member, that named,
// a complete list, does not hold, or whose status is old.
func (m *Monitor) due(named map[string]bool) []string {
	now := ms(m.now())
	var ids []string
	for id, e := range m.set {
		if !e.head.pending(now) || (named != nil && !named[id]) || e.head.Status.AsOfMs+staleMs < now {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Compare(m.set[a].tried, m.set[b].tried) })
	return ids[:min(len(ids), maxReads)]
}

// refresh reads id's head and keeps it, or drops id when its verified head is
// neither pending nor disputed. A head that was not taken changes nothing.
func (m *Monitor) refresh(ctx context.Context, id string) error {
	e := m.set[id]
	m.tries++
	e.tried = m.tries
	m.set[id] = e
	head, chain, err := m.read(ctx, send.LaneMain, id, e.chain)
	if chain == nil {
		return err
	}
	if s := head.Status.State; s != ac.StatePending && s != ac.StateDisputed {
		delete(m.set, id)
		return nil
	}
	size := len(chain.Bytes())
	total := size - e.size
	for _, o := range m.set {
		total += o.size
	}
	if total > maxChainBytes {
		// The account is unverified, but its old chain stays its high-water mark.
		e.head = Head{}
		m.s.Failure(ClassIncomplete, Cause("bytes"))
	} else {
		e.head, e.chain, e.size = head, chain, size
	}
	m.set[id] = e
	return nil
}

// read reads accountID's head now, on ln's lane, and verifies it on from, the
// chain retained for the account, or from genesis when from is nil. It returns
// the head and its chain, or a nil chain when the read failed or the head did
// not verify, which it has then reported. It reads and changes nothing of the
// set.
func (m *Monitor) read(ctx context.Context, ln send.Lane, accountID string, from *ac.ChainHead) (Head, *ac.ChainHead, error) {
	in, err := m.fetch(ctx, ln, accountID, from)
	switch {
	case errors.Is(err, ac.ErrMalformed), errors.Is(err, send.ErrResponseTooLarge):
		m.s.Refused(ac.ReasonMalformed)
		return Head{}, nil, nil
	case err != nil:
		m.failed(err)
		return Head{}, nil, err
	}
	chain, status, reason := m.live.VerifyHead(accountID, from, in)
	// The authority signs a status for each read, so an older one is a replay:
	// the head may have moved since, so it shows neither a head nor a rollback.
	if (status.Verified() || reason == ac.ReasonFork) && ms(m.now()) > claimed(in.Status).AsOfMs+ac.EpsilonMs {
		status, reason = ac.VerifiedStatus{}, ac.ReasonStatusStaleTau
	}
	if !status.Verified() {
		m.refused(from, reason)
		return Head{}, nil, nil
	}
	// The status names the chain's last entry, or nothing at genesis, where
	// there is no result to decode either.
	res, _ := ac.DecodeResult(chain.HeadResult)
	return Head{Result: res, Status: status.Status}, &chain, nil
}

// fetch reads accountID's head and the entries that lead to it from from. The
// sequence in the status is not verified yet: it only chooses what to read. A
// head more than maxEntries ahead is given no entries, and so does not verify.
func (m *Monitor) fetch(ctx context.Context, ln send.Lane, accountID string, from *ac.ChainHead) (ac.ChainInput, error) {
	h, err := m.c.Head(ctx, ln, accountID)
	if err != nil {
		return ac.ChainInput{}, err
	}
	var have uint64
	if from != nil {
		have = uint64(len(from.SeqIndex)) // one record per entry
	}
	in, seq := ac.ChainInput{Status: h.Status}, claimed(h.Status).Seq
	switch {
	case seq == have+1:
		in.Bundles = [][]byte{h.LatestBundle}
	case seq > have && seq-have <= maxEntries:
		page, err := m.c.History(ctx, ln, accountID, have)
		if err != nil {
			return ac.ChainInput{}, err
		}
		in.Bundles = page.Bundles[:min(seq-have, uint64(len(page.Bundles)))]
	}
	return in, nil
}

// claimed is what a signed status says, not verified, or the zero Status when
// it does not decode.
func claimed(signed []byte) ac.Status {
	sg, err := ac.DecodeSigned(signed)
	if err != nil {
		return ac.Status{}
	}
	st, err := ac.DecodeStatus(sg.Msg)
	if err != nil {
		return ac.Status{}
	}
	return st
}

// passing are the reasons that a renewal, a clock or a head that moved between
// two reads gives an honest answer. A later pass tries again. A head more than
// maxEntries ahead is also chain_behind, and no later pass clears that.
var passing = []ac.Reason{ac.ReasonDelegationUnknown, ac.ReasonStatusSuperseded, ac.ReasonStatusFuture,
	ac.ReasonStatusExpired, ac.ReasonStatusStaleTau, ac.ReasonChainBehind, ac.ReasonTrustHalt}

// refused reports a head that did not verify on from. A fork on a
// retained chain is an authentic status that contradicts that chain's head, or
// the entries just read after it.
func (m *Monitor) refused(from *ac.ChainHead, reason ac.Reason) {
	switch {
	case reason == ac.ReasonFork && from != nil:
		res, _ := ac.DecodeResult(from.HeadResult) // verified when from was
		m.s.Rollback(res.RequestID)
	case slices.Contains(passing, reason):
		m.s.Failure(ClassRetry, Cause(reason))
	default:
		m.s.Refused(reason)
	}
}

// failed reports a failed read, except one that the server's stop ended.
func (m *Monitor) failed(err error) {
	if !errors.Is(err, context.Canceled) {
		m.s.Failure(ClassRead, err)
	}
}

func ms(t time.Time) uint64 { return uint64(max(t.UnixMilli(), 0)) }
