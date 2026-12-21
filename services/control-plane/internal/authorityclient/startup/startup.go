// Package startup starts the control plane's account-authority client. From a
// loaded configuration it builds the client and one outbox worker, connects
// the worker's two hooks to the security-event emitter and the log, and runs
// the worker until the server's cleanup context ends.
//
// It imports nothing under authorityclient/sign: the worker only sends bytes
// already stored, so the server needs no signing code to run it.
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

// The kinds a failure that carries no SQLSTATE is sorted into, so an operator
// can tell a deadline from a dead database without the error text.
const (
	kindTimeout    = "timeout"
	kindNetwork    = "network"
	kindConnection = "connection"
	kindOther      = "other"
)

// Start runs the client described by cfg. A nil cfg (ACCOUNT_AUTHORITY_URLS
// unset) starts nothing and returns a wait that returns at once. Otherwise it
// starts one worker on ctx and returns a wait that returns once the worker
// has stopped; wait may be called more than once. An error means nothing was
// started.
func Start(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger) (wait func(), err error) {
	if cfg == nil {
		return func() {
			// Nothing was started, so there is nothing to wait for.
		}, nil
	}
	if db == nil || events == nil || log == nil {
		return nil, errors.New("startup: Start needs a database, an emitter and a logger")
	}
	client, err := cfg.NewClient()
	if err != nil {
		return nil, fmt.Errorf("build client: %w", err)
	}
	w, err := newWorker(db, client, events, log, time.Now)
	if err != nil {
		return nil, fmt.Errorf("build outbox worker: %w", err)
	}
	log.Info("account authority client enabled", "realm_id", cfg.RealmID, "authority_urls", len(cfg.URLs))
	return run(ctx, w.Run), nil
}

// newWorker is the worker with its hooks connected to events and log. Start
// and the integration test both build it here, so the test exercises the
// wiring Start uses.
func newWorker(db *sql.DB, p outbox.Poster, events securityevent.Emitter, log *slog.Logger, now func() time.Time) (*outbox.Worker, error) {
	h := newHooks(events, log, now)
	return outbox.NewWorker(db, p, h.securityEvent, h.failure)
}

// run starts f on ctx in its own goroutine and returns a wait that returns
// once f has returned.
func run(ctx context.Context, f func(context.Context)) (wait func()) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f(ctx)
	}()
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
	now := h.now()
	h.mu.Lock()
	w := h.windows[class]
	if w != nil && now.Sub(w.opened) < errorLogWindow {
		w.suppressed++
		h.mu.Unlock()
		return
	}
	args := []any{"failure_class", class}
	if class == classUnknownOp {
		args = append(args, "op", op) // a programming error; the worker's ops are fixed constants
	}
	if w != nil {
		args = append(args, "suppressed", w.suppressed, "suppressed_since", w.opened.UTC().Format(time.RFC3339))
	} else {
		args = append(args, "suppressed", 0)
	}
	h.windows[class] = &logWindow{opened: now}
	h.mu.Unlock()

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

// failureKind sorts an error that carries no SQLSTATE into a fixed kind.
func failureKind(err error) string {
	var netErr *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return kindTimeout
	case errors.As(err, &netErr):
		return kindNetwork
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, sql.ErrConnDone):
		return kindConnection
	default:
		return kindOther
	}
}
