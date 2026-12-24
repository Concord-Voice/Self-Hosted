// Package startup starts the control plane's account-authority client. From a
// loaded configuration it builds the client, its live view of the authority
// and one outbox worker, connects the worker's hooks and the poll's to the
// security-event emitter and the log, and runs the worker and the poll until
// the server's cleanup context ends. Given an enrollment, it registers its
// enroll_new receipt with the worker before the worker starts, runs its
// re-verify sweep after each poll, and clears receipts a renewal overtook. It
// also runs a pass of the head monitor after each poll, and gives the cancel
// relay what it needs: the monitor, a connection of its own, the outbox write
// and the log (Running).
//
// It imports nothing under authorityclient/sign: the worker only sends bytes
// already stored, the poll only reads, and the enrollment and the relay are
// built by the caller, so the server needs no signing code to run them.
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

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/monitor"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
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
	classSweep           = "enroll_sweep"
	classReceiptSignal   = "enroll_receipt_signal"
	classSweepSignal     = "enroll_sweep_signal"
	classCover           = "enroll_cover"
	classHeadRollback    = "authority_head_rollback"
	classHeadRefused     = "authority_monitor_refused"
	// classUnknownSignal logs a receipt or sweep signal outside the closed
	// set; it emits no event.
	classUnknownSignal = "authority_enroll_unknown_signal"
)

// The failure hook's ops for a sweep whose batch read failed, and for a
// failed read of an account's head.
const (
	opSweep = "sweep"
	opCover = "cover"
)

// supersededEvery is the least time between two superseded sweeps: each
// scans the binding table, which has no index for them.
const supersededEvery = 5 * time.Minute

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

// ReadFinal is the enrollment sweeps' read of one stored row: its request
// bytes, its state ("pending" while it is pending) and the authority's
// answer, read in tx with no lock. It is an alias so that a type outside
// this package satisfies Enrollment without importing it.
type ReadFinal = func(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error)

// Enrollment is the enroll_new receipt, its re-verify sweep and the sweep
// that clears a receipt a renewal overtook. cover reads an account's signed
// status from the authority.
type Enrollment interface {
	outbox.Receipt
	Sweep(ctx context.Context, read ReadFinal, onSignal func(requestID, signal string)) error
	SweepSuperseded(ctx context.Context, cover func(ctx context.Context, accountID string) (status []byte, err error),
		read ReadFinal, onSignal func(requestID, signal string)) error
}

// Running is the started client as the server's routes use it. The enrollment
// takes the Live the poll writes, the server's logger and a synchronous
// delivery. The cancel relay takes the Live and the methods after Deliver.
type Running struct {
	live  *authorityclient.Live
	log   *slog.Logger
	w     *outbox.Worker // set before Start returns
	db    *sql.DB
	hooks *hooks
	heads *monitor.Monitor
	post  outbox.Poster
	fs    []func(context.Context) // what Go was given
}

// Live is the client's live view of the authority.
func (r *Running) Live() *authorityclient.Live { return r.live }

// Logger is the server's logger.
func (r *Running) Logger() *slog.Logger { return r.log }

// Deliver sends the row (accountID, requestID) now unless it is resolved,
// and returns its state: "pending" when it is still pending.
func (r *Running) Deliver(ctx context.Context, accountID, requestID string) (string, error) {
	if r.w == nil {
		return "", errors.New("startup: the worker is not running")
	}
	key, err := parseKey(accountID, requestID)
	if err != nil {
		return "", err
	}
	o, err := r.w.Deliver(ctx, key)
	switch {
	case errors.Is(err, outbox.ErrPending):
		return string(outbox.StatePending), nil
	case err != nil:
		return "", err
	}
	return string(o.State), nil
}

// Cached is the pending or disputed head the monitor holds for accountID, or
// nil. ask is true when only a live read can tell whether there is one.
func (r *Running) Cached(accountID string) (head *ac.Result, ask bool) {
	h, answer := r.heads.Lookup(accountID)
	if answer == monitor.Member {
		return &h.Result, false
	}
	return nil, answer != monitor.Outside
}

// Read is the monitor's bounded live read: the account's pending or disputed
// head as it is now, or nil.
func (r *Running) Read(ctx context.Context, accountID string) *ac.Result {
	if h, answer := r.heads.Read(ctx, accountID); answer == monitor.Member {
		return &h.Result
	}
	return nil
}

// PostCancel sends a signed cancel on the connection that nothing else uses,
// and returns the answer's status.
func (r *Running) PostCancel(ctx context.Context, body []byte) (int, error) {
	status, _, err := r.post.Post(ctx, send.LaneCancel, send.EndpointTransactions, body)
	return status, err
}

// RecordCancel stores a signed cancel that was already sent as a pending row.
// The worker sends it once more, and the authority's answer to that repeat
// resolves the row. A request already stored is left as it is.
func (r *Running) RecordCancel(ctx context.Context, body []byte) (err error) {
	sub, err := ac.DecodeSubmit(body)
	if err != nil {
		return err
	}
	in, err := ac.DecodeIntent(sub.Intent)
	if err != nil {
		return err
	}
	key, err := parseKey(in.AccountID, in.RequestID)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("startup: begin the cancel's row: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("startup: roll back the cancel's row: %w", rbErr))
		}
	}()
	err = outbox.InsertTx(ctx, tx, outbox.Row{Key: key, Endpoint: send.EndpointTransactions, Lane: send.LaneMain,
		Op: in.Op, Body: body, IntentDigest: ac.Digest(sub.Intent)})
	switch {
	case errors.Is(err, outbox.ErrExists):
		return nil
	case err != nil:
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("startup: commit the cancel's row: %w", err)
	}
	return nil
}

// Failed logs a fault of the relay by class, at most once a minute per class,
// and never with err's text.
func (r *Running) Failed(class string, err error) { r.hooks.logFailure(class, err) }

// Go adds f to what Start runs and its wait joins. Only the function that Start
// is given may call it: Start reads the list once, after that function returns.
func (r *Running) Go(f func(context.Context)) { r.fs = append(r.fs, f) }

// parseKey is the outbox key of (accountID, requestID).
func parseKey(accountID, requestID string) (outbox.Key, error) {
	account, err := uuid.Parse(accountID)
	if err != nil {
		return outbox.Key{}, errors.New("startup: the account id is not a uuid")
	}
	request, err := uuid.Parse(requestID)
	if err != nil {
		return outbox.Key{}, errors.New("startup: the request id is not a uuid")
	}
	return outbox.Key{AccountID: account, RequestID: request}, nil
}

// readFinal is the sweep's ReadFinal: outbox.ReadFinalTx, with a pending row
// as the state "pending" and a row of another op refused.
func readFinal(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error) {
	key, err := parseKey(accountID, requestID)
	if err != nil {
		return nil, "", nil, err
	}
	op, body, o, err := outbox.ReadFinalTx(ctx, tx, key)
	switch {
	case errors.Is(err, outbox.ErrPending):
		return nil, string(outbox.StatePending), nil, nil
	case err != nil:
		return nil, "", nil, err
	case op != ac.OpEnrollNew:
		return nil, "", nil, errors.New("startup: the row is not an enroll_new")
	}
	return body, string(o.State), o.Body, nil
}

// Start runs the client described by cfg. A nil cfg (ACCOUNT_AUTHORITY_URLS
// unset) starts nothing, never calls enrollment, and returns a wait that
// returns at once. Otherwise it builds the Live and the Running, then calls
// enrollment (when not nil) with the Running and registers its receipt for
// enroll_new, and only then starts one worker, the poll, the head monitor,
// what enrollment gave to Running.Go and, with an enrollment, the sweep on ctx.
// The wait returns once all have stopped; it may be called more than once. An
// error means nothing was started.
func Start(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger,
	enrollment func(*Running) (Enrollment, error)) (func(), error) {
	if cfg == nil {
		return func() {
			// Nothing was started, so there is nothing to wait for.
		}, nil
	}
	if db == nil || events == nil || log == nil {
		return nil, errors.New("startup: Start needs a database, an emitter and a logger")
	}
	_, wait, err := launch(ctx, cfg, db, events, log, enrollment)
	return wait, err
}

// launch is Start once its inputs are checked, and also returns the Running.
// The integration tests call it too, so they run the wiring Start uses.
func launch(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger,
	enrollment func(*Running) (Enrollment, error)) (*Running, func(), error) {
	client, err := cfg.NewClient()
	if err != nil {
		return nil, nil, fmt.Errorf("build client: %w", err)
	}
	live, err := authorityclient.NewLive(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("build live view: %w", err)
	}
	h := newHooks(events, log, time.Now)
	post := nudgingPoster{p: client, nudge: live.Nudge}
	running := &Running{live: live, log: log, db: db, hooks: h, post: post,
		heads: monitor.New(live, client, monitor.Signals{Rollback: h.headRollback, Refused: h.headRefused, Failure: h.monitorFailure})}
	var e Enrollment
	if enrollment != nil {
		if e, err = enrollment(running); err != nil {
			return nil, nil, fmt.Errorf("build enrollment: %w", err)
		}
	}
	receipts, ticked, sweep := wire(e, h, func(ctx context.Context, accountID string) (ac.Head, error) {
		return client.Head(ctx, send.LaneMain, accountID)
	})
	if running.w, err = newWorker(db, post, h, receipts); err != nil {
		return nil, nil, fmt.Errorf("build outbox worker: %w", err)
	}
	due, ticks := newTicks()
	ph := h.pollHooks()
	ph.Ticked = func() { ticked(); due() }
	fs := append(running.fs, running.w.Run, func(ctx context.Context) { live.Poll(ctx, client, ph) },
		func(ctx context.Context) { onTicks(ctx, ticks, running.heads.Pass) })
	if sweep != nil {
		fs = append(fs, sweep)
	}
	log.Info("account authority client enabled", "realm_id", cfg.RealmID, "authority_urls", len(cfg.URLs))
	return running, run(ctx, fs...), nil
}

// newTicks is a signal on a buffer of one: tick returns at once, and ticks
// during a run leave one more due.
func newTicks() (tick func(), ticks <-chan struct{}) {
	ch := make(chan struct{}, 1)
	return func() {
		select {
		case ch <- struct{}{}:
		default: // a run is already due
		}
	}, ch
}

// onTicks runs f on each of ticks until ctx ends.
func onTicks(ctx context.Context, ticks <-chan struct{}, f func(context.Context)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			f(ctx)
		}
	}
}

// wire is the worker's receipts, the poll's Ticked and the sweep loop for
// e. A nil e has no receipt, a Ticked that does nothing and no sweep.
// Otherwise Ticked hands the sweep a signal and returns at once, so a slow
// sweep never stalls the poll and ticks during a sweep run it once more. The
// superseded sweep follows the first tick's sweep, and then the first one at
// least supersededEvery after its last run began; it reads each account's head
// through head.
func wire(e Enrollment, h *hooks,
	head func(ctx context.Context, accountID string) (ac.Head, error)) (outbox.Receipts, func(), func(context.Context)) {
	if e == nil {
		return outbox.Receipts{}, func() {
			// No enrollment, so nothing to sweep.
		}, nil
	}
	ticked, ticks := newTicks()
	cover := func(ctx context.Context, accountID string) ([]byte, error) {
		hd, err := head(ctx, accountID)
		if err != nil && ctx.Err() == nil {
			h.failure(opCover, err)
		}
		return hd.Status, err
	}
	sweep := func(ctx context.Context) { sweepLoop(ctx, e, h, ticks, cover) }
	return outbox.Receipts{ByOp: map[string]outbox.Receipt{ac.OpEnrollNew: e}, OnSignal: h.receiptSignal}, ticked, sweep
}

// sweepLoop runs e's sweeps on ticks until ctx ends, as wire describes.
func sweepLoop(ctx context.Context, e Enrollment, h *hooks, ticks <-chan struct{},
	cover func(ctx context.Context, accountID string) ([]byte, error)) {
	report := func(err error) {
		if err != nil && ctx.Err() == nil {
			h.failure(opSweep, err)
		}
	}
	var last time.Time
	onTicks(ctx, ticks, func(ctx context.Context) {
		report(e.Sweep(ctx, readFinal, h.sweepSignal))
		if now := h.now(); now.Sub(last) >= supersededEvery {
			last = now
			report(e.SweepSuperseded(ctx, cover, readFinal, h.sweepSignal))
		}
	})
}

// newWorker is the worker with its hooks connected to h and receipts.
// Start and the integration tests both build it here, so the tests exercise
// the wiring Start uses.
func newWorker(db *sql.DB, p outbox.Poster, h *hooks, receipts outbox.Receipts) (*outbox.Worker, error) {
	return outbox.NewWorker(db, p, h.securityEvent, h.failure, receipts)
}

// nudgingPoster is the poster of the worker and the cancel relay: the client,
// and a nudge to the poll when a send fails its certificate check. After a
// renew --rotate-tls that is how the client first meets the authority's new
// key, and the poll then re-pins from the trust file.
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

// hooks are the callbacks of the worker, the poll, the sweeps, the head monitor
// and the cancel relay. They may be called at once.
type hooks struct {
	events securityevent.Emitter
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	windows map[string]*logWindow
	// refSecond and refs count the events reported with their request id in
	// the current second: refusals, enrollment signals and head rollbacks
	// alike.
	refSecond time.Time
	refs      int
	// rollbacks is when each request id's rollback event was last raised.
	rollbacks map[string]time.Time
}

// maxRollbacks bounds hooks.rollbacks, which is cleared when full.
const maxRollbacks = 1024

// rollbackRepeat is how long a raised rollback event is not raised again. The
// security-event writer may drop an event in a busy second and does not say
// so, thus one event per process could be lost for good.
const rollbackRepeat = time.Hour

// refusalRefsPerSecond is how many events a second carry their request id,
// refusals, enrollment signals and head rollbacks together. The security-event writer keeps
// at most 100 distinct events a second for the whole control plane and keys
// an event on its EvidenceRef, so a request id makes every event distinct:
// unbounded, a burst would fill that budget and the writer would drop every
// other event in the second. Past this many, an event is emitted without a
// request id, and the writer coalesces the rest of the second into one
// counted event per reason. The row keeps the refusal, and the binding its
// state, either way.
const refusalRefsPerSecond = 8

// logWindow is one failure class's current window: when it opened and how
// many failures it has suppressed since.
type logWindow struct {
	opened     time.Time
	suppressed int
}

func newHooks(events securityevent.Emitter, log *slog.Logger, now func() time.Time) *hooks {
	return &hooks{events: events, log: log, now: now, windows: map[string]*logWindow{}, rollbacks: map[string]time.Time{}}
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
	h.emitWithRef(securityevent.SeverityHigh, securityevent.OutcomeDenied, reason, k.RequestID.String())
}

// emitWithRef reports an event whose evidence is requestID. The first
// refusalRefsPerSecond such events of a second carry it; later ones carry no
// evidence, and it reports whether this one did. It carries no account id.
func (h *hooks) emitWithRef(sev securityevent.Severity, outcome securityevent.Outcome, reason securityevent.ReasonCode, requestID string) bool {
	second := h.now().Truncate(time.Second)
	h.mu.Lock()
	if !second.Equal(h.refSecond) {
		h.refSecond, h.refs = second, 0
	}
	h.refs++
	if h.refs > refusalRefsPerSecond {
		requestID = ""
	}
	h.mu.Unlock()
	h.events.Emit(context.Background(), securityevent.Event{
		EventType:   securityevent.EventSecurityControl,
		Outcome:     outcome,
		Severity:    sev,
		ReasonCode:  reason,
		EvidenceRef: requestID,
	})
	return requestID != ""
}

// failure logs a failed claim, record, send, sweep batch read or authority read
// by its class.
func (h *hooks) failure(op string, err error) {
	var class string
	switch op {
	case outbox.OpClaim:
		class = classClaim
	case outbox.OpRecord:
		class = classRecord
	case outbox.OpSend:
		class = classSend
	case opSweep:
		class = classSweep
	case opCover:
		class = classCover
	case monitor.ClassRead:
		class = monitor.ClassRead
	default: // a programming error; the worker's ops are fixed constants
		h.logFailure(classUnknownOp, err, "op", op)
		return
	}
	h.logFailure(class, err)
}

// logFailure logs a failure by class, at most once per window per class. A line
// carries the failures it suppressed since the last one and when that count
// began, then more, and then either the retry class (a send), the SQLSTATE, the
// status and code (an authority answer), or the kind of failure; never the
// error text.
func (h *hooks) logFailure(class string, err error, more ...any) {
	args, ok := h.window(class)
	if !ok {
		return
	}
	args = append(args, more...)
	var retry *outbox.RetryError
	var pqErr *pq.Error
	var answered *send.StatusError
	switch {
	case errors.As(err, &retry):
		args = append(args, "retry_class", retry.Class)
	case errors.As(err, &pqErr):
		args = append(args, "sqlstate", string(pqErr.Code))
	case errors.As(err, &answered):
		args = append(args, "status", answered.Status, "code", answered.Code)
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
		Ticked: func() {
			// launch replaces it.
		},
	}
}

// receiptSignal reports a signal the enroll_new receipt raised while the
// worker recorded an answer: one line and one event. The worker may report
// it when the commit result is unknown.
func (h *hooks) receiptSignal(k outbox.Key, signal string) {
	h.enrollSignal("account authority enrollment receipt signal", classReceiptSignal, k.RequestID.String(), signal)
}

// sweepSignal reports a signal the sweep raised, as receiptSignal does: one
// line and one event, also when the commit result is unknown. headRollback
// raises its event once an hour per request id.
func (h *hooks) sweepSignal(requestID, signal string) {
	h.enrollSignal("account authority enrollment sweep signal", classSweepSignal, requestID, signal)
}

// enrollSignal logs a receipt or sweep signal by class, then emits its event
// with the request id as evidence, sharing the refusals' budget of request
// ids. A signal outside the closed set logs its own class and emits nothing.
// The line comes first, so an emitter that panics still leaves it.
func (h *hooks) enrollSignal(msg, class, requestID, signal string) {
	var sev securityevent.Severity
	var reason securityevent.ReasonCode
	switch signal {
	case authorityclient.SignalReceiptRefused:
		sev, reason = securityevent.SeverityCritical, securityevent.ReasonAuthorityEnrollReceiptRefused
	case authorityclient.SignalBindingBlocked:
		sev, reason = securityevent.SeverityMedium, securityevent.ReasonAuthorityKeyBindingBlocked
	case authorityclient.SignalHeadRollback:
		h.headRollback(requestID)
		return
	default:
		// A programming error: the receipt and the sweep raise fixed constants.
		h.log.Error("account authority enrollment raised an unknown signal",
			"failure_class", classUnknownSignal, "signal", signal, "request_id", requestID)
		return
	}
	h.log.Warn(msg, "failure_class", class, "signal", signal, "request_id", requestID)
	h.emitWithRef(sev, securityevent.OutcomeDenied, reason, requestID)
}

// headRollback reports that the authority no longer holds the entry requestID
// names: one line each time it is seen, and one event an hour per request id
// until maxRollbacks ids are held. An event past the second's budget of request ids
// does not count, so the next sweep, monitor pass or live read raises it again.
func (h *hooks) headRollback(requestID string) {
	h.log.Error("account authority head rolled back", "failure_class", classHeadRollback, "request_id", requestID)
	now := h.now()
	h.mu.Lock()
	at, raised := h.rollbacks[requestID]
	raised = raised && now.Sub(at) < rollbackRepeat
	if !raised {
		if len(h.rollbacks) >= maxRollbacks {
			clear(h.rollbacks)
		}
		h.rollbacks[requestID] = now
	}
	h.mu.Unlock()
	if !raised && !h.emitWithRef(securityevent.SeverityCritical, securityevent.OutcomeDenied, securityevent.ReasonAuthorityHeadRollback, requestID) {
		h.mu.Lock()
		delete(h.rollbacks, requestID)
		h.mu.Unlock()
	}
}

// headRefused reports a head that the monitor read and that did not verify:
// one line and one event a window, with no evidence.
func (h *hooks) headRefused(reason ac.Reason) {
	if args, ok := h.window(classHeadRefused); ok {
		h.log.Error("account authority head refused", append(args, "reason", string(reason))...)
		h.emit(securityevent.SeverityHigh, securityevent.ReasonAuthorityHeadRefused)
	}
}

// monitorFailure logs what the monitor's next passes may clear: a failed read
// as failure does, or the reason or the bound that a monitor.Cause names.
func (h *hooks) monitorFailure(class string, err error) {
	var cause monitor.Cause
	if !errors.As(err, &cause) {
		h.failure(class, err)
		return
	}
	if args, ok := h.window(class); ok {
		h.log.Warn("account authority head monitor is not up to date", append(args, "reason", string(cause))...)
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

// emit reports an event that has no evidence: one of the poll's three, or a
// refused head. It carries no account id. Each hook logs its line first, so an
// emitter that panics still leaves the line of a signal the poll does not
// report again.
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
