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
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// errorLogWindow is how often each database failure class may be logged. The
// worker retries every second while the database is down, so without it one
// outage would write a line a second.
const errorLogWindow = time.Minute

// The failure classes the error hook logs. They name the operation, never the
// error: a database error can echo row values.
const (
	classClaim           = "authority_outbox_claim"
	classRecord          = "authority_outbox_record"
	classUnknownOp       = "authority_outbox_unknown_op"
	classUnexpectedState = "authority_outbox_unexpected_state"
)

// Start runs the client described by cfg. A nil cfg (ACCOUNT_AUTHORITY_URLS
// unset) starts nothing and returns a wait that returns at once. Otherwise it
// starts one worker on ctx and returns a wait that returns once the worker
// has stopped; wait may be called more than once. An error means nothing was
// started.
func Start(ctx context.Context, cfg *authorityclient.Config, db *sql.DB, events securityevent.Emitter, log *slog.Logger) (wait func(), err error) {
	if cfg == nil {
		return func() {}, nil
	}
	if db == nil || events == nil || log == nil {
		return nil, errors.New("startup: Start needs a database, an emitter and a logger")
	}
	client, err := cfg.NewClient()
	if err != nil {
		return nil, fmt.Errorf("build client: %w", err)
	}
	h := newHooks(events, log, time.Now)
	w, err := outbox.NewWorker(db, client, h.securityEvent, h.databaseError)
	if err != nil {
		return nil, fmt.Errorf("build outbox worker: %w", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w.Run(ctx)
	}()
	log.Info("account authority client enabled", "realm_id", cfg.RealmID, "authority_urls", len(cfg.URLs))
	return wg.Wait, nil
}

// hooks are the worker's two callbacks.
type hooks struct {
	events securityevent.Emitter
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	windows map[string]*logWindow
}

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
// report the same row twice when a commit's result was ambiguous, so this is
// at least once.
func (h *hooks) securityEvent(k outbox.Key, s outbox.State) {
	reason, ok := refusalReason(s)
	if !ok {
		h.log.Error("account authority outbox reported a state that is not a refusal",
			"failure_class", classUnexpectedState, "state", string(s))
		return
	}
	h.events.Emit(context.Background(), securityevent.Event{
		EventType:   securityevent.EventSecurityControl,
		Outcome:     securityevent.OutcomeDenied,
		Severity:    securityevent.SeverityHigh,
		ReasonCode:  reason,
		EvidenceRef: k.RequestID.String(),
	})
}

// databaseError logs a database failure by class, at most once per window per
// class, with the SQLSTATE when there is one and the count it suppressed.
func (h *hooks) databaseError(op string, err error) {
	class := classUnknownOp
	switch op {
	case outbox.OpClaim:
		class = classClaim
	case outbox.OpRecord:
		class = classRecord
	}
	now := h.now()
	h.mu.Lock()
	w := h.windows[class]
	if w != nil && now.Sub(w.opened) < errorLogWindow {
		w.suppressed++
		h.mu.Unlock()
		return
	}
	suppressed := 0
	if w != nil {
		suppressed = w.suppressed
	}
	h.windows[class] = &logWindow{opened: now}
	h.mu.Unlock()

	args := []any{"failure_class", class, "suppressed", suppressed}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		args = append(args, "sqlstate", string(pqErr.Code))
	}
	h.log.Error("account authority outbox database failure", args...)
}
