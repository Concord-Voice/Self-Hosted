// Package startup starts the control plane's account-authority client. From a
// loaded configuration it builds the client, its live view of the authority
// and one outbox worker, connects the worker's hooks and the poll's to the
// security-event emitter and the log, and runs the worker and the poll until
// the server's cleanup context ends.
//
// It imports nothing under authorityclient/sign: the worker only sends bytes
// already stored and the poll only reads, so the server needs no signing code
// to run them.
package startup

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// errorLogWindow is how often each failure class may be logged. The worker
// retries every second while the database is down, so without it one outage
// would write a line a second.
const errorLogWindow = time.Minute

// The failure classes the error hook logs. They name the operation, never the
// error: a database error can echo row values.
const (
	classClaim           = "authority_outbox_claim"
	classRecord          = "authority_outbox_record"
	classSend            = "authority_outbox_send"
	classUnknownOp       = "authority_outbox_unknown_op"
	classUnexpectedState = "authority_outbox_unexpected_state"
)

// The poll's classes that startup names itself. Poll names the classes of its
// failures (authority_poll_signer, authority_poll_trust, authority_poll_cak,
// authority_poll_repin, authority_poll_panic, authority_signer_mismatch).
const (
	classDelegationRefused = "authority_delegation_refused"
	classDelegationExpired = "authority_delegation_expired"
	classTrustHalted       = "authority_trust_halted"
	classTrustUnreadable   = "authority_trust_unreadable"
)

// The kinds a failure that carries no SQLSTATE is sorted into, so an operator
// can tell a deadline from a dead database, or a peer certificate that did
// not verify, without the error text.
const (
	kindTimeout     = "timeout"
	kindCertificate = "certificate"
	kindNetwork     = "network"
	kindConnection  = "connection"
	kindOther       = "other"
)

// Start runs the client described by cfg. A nil cfg (ACCOUNT_AUTHORITY_URLS
// unset) starts nothing and returns a wait that returns at once. Otherwise it
// starts one worker and the poll on ctx and returns a wait that returns once
// both have stopped; wait may be called more than once. An error means
// nothing was started.
func Start(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger) (wait func(), err error) {
	if cfg == nil {
		return func() {
			// Nothing was started, so there is nothing to wait for.
		}, nil
	}
	if db == nil || events == nil || log == nil {
		return nil, errors.New("startup: Start needs a database, an emitter and a logger")
	}
	_, wait, err = launch(ctx, cfg, db, events, log)
	return wait, err
}

// launch is Start once its inputs are checked. It also returns the Live the
// poll writes, which the integration test reads, so the test runs the wiring
// Start uses.
func launch(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger) (*authorityclient.Live, func(), error) {
	client, err := cfg.NewClient()
	if err != nil {
		return nil, nil, fmt.Errorf("build client: %w", err)
	}
	live, err := authorityclient.NewLive(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("build live view: %w", err)
	}
	h := newHooks(events, log, time.Now)
	w, err := newWorker(db, nudgingPoster{p: client, nudge: live.Nudge}, h)
	if err != nil {
		return nil, nil, fmt.Errorf("build outbox worker: %w", err)
	}
	ph := h.pollHooks()
	log.Info("account authority client enabled", "realm_id", cfg.RealmID, "authority_urls", len(cfg.URLs))
	return live, run(ctx, w.Run, func(ctx context.Context) { live.Poll(ctx, client, ph) }), nil
}

// newWorker is the worker with its hooks connected to h. Start and the
// integration test both build it here, so the test exercises the wiring
// Start uses.
func newWorker(db *sql.DB, p outbox.Poster, h *hooks) (*outbox.Worker, error) {
	// No op has a receipt yet: the enroll package wires its own here.
	return outbox.NewWorker(db, p, h.securityEvent, h.failure, outbox.Receipts{})
}

// nudgingPoster is the worker's poster: the client, and a nudge to the poll
// when a send fails its certificate check. After a renew --rotate-tls that is
// how the client first meets the authority's new key, and the poll then
// re-pins from the trust file.
type nudgingPoster struct {
	p     outbox.Poster
	nudge func()
}

func (n nudgingPoster) Post(ctx context.Context, ln send.Lane, ep send.Endpoint, body []byte) (int, []byte, error) {
	status, resp, err := n.p.Post(ctx, ln, ep, body)
	if errors.Is(err, send.ErrCertificate) {
		n.nudge()
	}
	return status, resp, err
}

// run starts each f on ctx in its own goroutine and returns a wait that
// returns once every f has returned.
func run(ctx context.Context, fs ...func(context.Context)) (wait func()) {
	var wg sync.WaitGroup
	for _, f := range fs {
		wg.Go(func() { f(ctx) })
	}
	return wg.Wait
}

// hooks are the worker's two callbacks. The worker's Run loop and every
// Deliver caller may call them at once.
type hooks struct {
	events securityevent.Emitter
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	windows map[string]*logWindow
	// refSecond and refs count the refusals reported with their request id
	// in the current second.
	refSecond time.Time
	refs      int
}

// refusalRefsPerSecond is how many refusals a second carry their request id.
// The security-event writer keeps at most 100 distinct events a second for the
// whole control plane and keys an event on its EvidenceRef, so a request id
// makes every refusal distinct: unbounded, a burst of refusals would fill that
// budget and the writer would drop every other event in the second. Past this
// many, a refusal is emitted without a request id, and the writer coalesces
// the rest of the second into one counted event per reason. The row keeps the
// refusal either way.
const refusalRefsPerSecond = 8

// logWindow is one failure class's current window: when it opened and how
// many failures it has suppressed since.
type logWindow struct {
	opened     time.Time
	suppressed int
}

func newHooks(events securityevent.Emitter, log *slog.Logger, now func() time.Time) *hooks {
	return &hooks{events: events, log: log, now: now, windows: map[string]*logWindow{}}
}

// refusalReason maps a refused state to its reason code.
func refusalReason(s outbox.State) (securityevent.ReasonCode, bool) {
	switch s {
	case outbox.StateRejected:
		return securityevent.ReasonAuthorityRequestRejected, true
	case outbox.StateConflict:
		return securityevent.ReasonAuthorityRequestConflict, true
	default:
		return "", false
	}
}

// securityEvent reports a row the authority refused. The request id is the
// evidence reference; the account id never leaves the outbox. The worker may
// report the same row twice when a commit's result was unknown, and reports
// nothing when the process stops between the commit and this call; the row
// keeps the refusal either way.
func (h *hooks) securityEvent(k outbox.Key, s outbox.State) {
	reason, ok := refusalReason(s)
	if !ok {
		h.log.Error("account authority outbox reported a state that is not a refusal",
			"failure_class", classUnexpectedState, "state", string(s))
		return
	}
	ref := k.RequestID.String()
	second := h.now().Truncate(time.Second)
	h.mu.Lock()
	if !second.Equal(h.refSecond) {
		h.refSecond, h.refs = second, 0
	}
	h.refs++
	if h.refs > refusalRefsPerSecond {
		ref = ""
	}
	h.mu.Unlock()
	h.events.Emit(context.Background(), securityevent.Event{
		EventType:   securityevent.EventSecurityControl,
		Outcome:     securityevent.OutcomeDenied,
		Severity:    securityevent.SeverityHigh,
		ReasonCode:  reason,
		EvidenceRef: ref,
	})
}

// failure logs a failed claim, record or send by class, at most once per
// window per class. A line carries the failures it suppressed since the last
// one and when that count began, and then either the retry class (a send),
// the SQLSTATE, or the kind of failure; never the error text.
func (h *hooks) failure(op string, err error) {
	class := classUnknownOp
	switch op {
	case outbox.OpClaim:
		class = classClaim
	case outbox.OpRecord:
		class = classRecord
	case outbox.OpSend:
		class = classSend
	}
	args, ok := h.window(class)
	if !ok {
		return
	}
	if class == classUnknownOp {
		args = append(args, "op", op) // a programming error; the worker's ops are fixed constants
	}
	var retry *outbox.RetryError
	var pqErr *pq.Error
	switch {
	case errors.As(err, &retry):
		args = append(args, "retry_class", retry.Class)
	case errors.As(err, &pqErr):
		args = append(args, "sqlstate", string(pqErr.Code))
	default:
		args = append(args, "kind", failureKind(err))
	}
	h.log.Error("account authority outbox failure", args...)
}

// window reports whether class may log now. When it may, it opens the
// class's next window and returns the line's first fields: the class, and the
// failures suppressed since the last line and when that count began.
func (h *hooks) window(class string) ([]any, bool) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.windows[class]
	if w != nil && now.Sub(w.opened) < errorLogWindow {
		w.suppressed++
		return nil, false
	}
	args := []any{"failure_class", class}
	if w != nil {
		args = append(args, "suppressed", w.suppressed, "suppressed_since", w.opened.UTC().Format(time.RFC3339))
	} else {
		args = append(args, "suppressed", 0)
	}
	h.windows[class] = &logWindow{opened: now}
	return args, true
}

// pollHooks are the poll's signals. Its failures and an expiry log through
// the same windows as the worker's failures. A refusal, a halt and a trust
// outage log one ERROR line each, outside the windows: the poll reports each
// once per cause already. An adoption, a fence and a repin are one INFO line
// per transition. A refusal, a halt and an outage are also events, with no
// evidence reference: EvidenceRef takes only a request id, and they have
// none.
func (h *hooks) pollHooks() authorityclient.PollHooks {
	return authorityclient.PollHooks{
		Refused:    h.refused,
		Halted:     h.halted,
		Unreadable: h.unreadable,
		Failure:    h.pollFailure,
		Expired:    h.expired,
		Adopted: func(gen, serial uint64) {
			h.log.Info("account authority delegation adopted", "gen", gen, "serial", serial)
		},
		Fenced: func(f authorityclient.FenceReason) {
			h.log.Info("account authority signing fenced", "fence", string(f))
		},
		Repinned: func(points int) {
			h.log.Info("account authority TLS points changed", "points", points)
		},
	}
}

// refused reports a delegation the client refuses for signing. The poll
// calls it once per (gen, serial, reason), and again after that delegation
// was accepted in between.
func (h *hooks) refused(why authorityclient.RefusalReason, gen, serial uint64) {
	h.log.Error("account authority delegation refused",
		"failure_class", classDelegationRefused, "reason", string(why), "gen", gen, "serial", serial)
	h.emit(securityevent.SeverityHigh, securityevent.ReasonAuthorityDelegationRefused)
}

// halted reports the trust halting. The poll calls it once.
func (h *hooks) halted() {
	h.log.Error("account authority trust halted", "failure_class", classTrustHalted)
	h.emit(securityevent.SeverityCritical, securityevent.ReasonAuthorityTrustHalted)
}

// unreadable reports a trust file outage. The poll calls it once per outage.
func (h *hooks) unreadable() {
	h.log.Error("account authority trust unreadable", "failure_class", classTrustUnreadable)
	h.emit(securityevent.SeverityHigh, securityevent.ReasonAuthorityTrustUnreadable)
}

// expired logs the delegation signed under leaving its window.
func (h *hooks) expired(gen, serial uint64) {
	if args, ok := h.window(classDelegationExpired); ok {
		h.log.Error("account authority delegation expired", append(args, "gen", gen, "serial", serial)...)
	}
}

// pollFailure logs a failed poll read by its class and kind, a failed trust
// read by its own kind (read, decode or rollback), or a signer mismatch by
// the field that did not match; never the error text.
func (h *hooks) pollFailure(class string, err error) {
	args, ok := h.window(class)
	if !ok {
		return
	}
	var mismatch *authorityclient.MismatchError
	var trust *authorityclient.TrustError
	switch {
	case errors.As(err, &mismatch):
		args = append(args, "field", mismatch.Field)
	case errors.As(err, &trust):
		args = append(args, "kind", trust.Kind)
	default:
		args = append(args, "kind", failureKind(err))
	}
	h.log.Error("account authority poll failure", args...)
}

// emit reports one of the poll's three events. It carries no account id. Each
// hook logs its line first, so an emitter that panics still leaves the line
// of a signal the poll does not report again.
func (h *hooks) emit(sev securityevent.Severity, reason securityevent.ReasonCode) {
	h.events.Emit(context.Background(), securityevent.Event{
		EventType:  securityevent.EventSecurityControl,
		Outcome:    securityevent.OutcomeDenied,
		Severity:   sev,
		ReasonCode: reason,
	})
}

// failureKind sorts an error that carries no SQLSTATE into a fixed kind. A
// certificate failure is sorted before a network one, because it keeps its
// cause, which can be a network error.
func failureKind(err error) string {
	var netErr *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return kindTimeout
	case errors.Is(err, send.ErrCertificate):
		return kindCertificate
	case errors.As(err, &netErr):
		return kindNetwork
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, sql.ErrConnDone):
		return kindConnection
	default:
		return kindOther
	}
}
