package startup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// recorder is an Emitter that keeps every event.
type recorder struct {
	mu     sync.Mutex
	events []securityevent.Event
}

func (r *recorder) Emit(_ context.Context, e securityevent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) all() []securityevent.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]securityevent.Event(nil), r.events...)
}

// logSink is a JSON log the tests read back, safe for the worker goroutine.
type logSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *logSink) lines(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	raw := s.buf.String()
	s.mu.Unlock()
	var out []map[string]any
	for line := range strings.Lines(raw) {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m))
		out = append(out, m)
	}
	return out
}

func (s *logSink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func newLog() (*slog.Logger, *logSink) {
	s := &logSink{}
	return slog.New(slog.NewJSONHandler(s, nil)), s
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestStartWithoutConfigStartsNothing(t *testing.T) {
	// A nil configuration needs none of the other inputs: nothing is built.
	wait, err := Start(t.Context(), nil, nil, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, wait)
	wait()
	wait()
}

func TestStartUnsetNeverCallsEnrollment(t *testing.T) {
	called := false
	wait, err := Start(t.Context(), nil, nil, nil, nil, func(*Running) (Enrollment, error) {
		called = true
		return nil, errors.New("not called")
	})
	require.NoError(t, err)
	wait()
	assert.False(t, called, "an unset client builds no enrollment")
}

func TestStartRefusesMissingDependencies(t *testing.T) {
	cfg := &authorityclient.Config{}
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	log, _ := newLog()
	start := func(db *sql.DB, events securityevent.Emitter, log *slog.Logger) func() (func(), error) {
		return func() (func(), error) { return Start(t.Context(), cfg, db, events, log, nil) }
	}
	for name, call := range map[string]func() (func(), error){
		"database": start(nil, securityevent.Discard, log),
		"emitter":  start(db, nil, log),
		"logger":   start(db, securityevent.Discard, nil),
	} {
		t.Run(name, func(t *testing.T) {
			// Mutation: drop the dependency check.
			wait, err := call()
			require.EqualError(t, err, "startup: Start needs a database, an emitter and a logger")
			assert.Nil(t, wait)
		})
	}
	t.Run("a configuration that was not loaded builds no client", func(t *testing.T) {
		// The zero Config holds no URLs or TLS key, so NewClient refuses it.
		wait, err := start(db, securityevent.Discard, log)()
		require.ErrorContains(t, err, "build client: ")
		assert.Nil(t, wait)
	})
}

// coverFunc is the read SweepSuperseded is given.
type coverFunc = func(context.Context, string) ([]byte, error)

// fakeEnrollment is an Enrollment whose Sweep counts its calls, reports each
// start on started and returns when release receives or ctx ends. Its
// SweepSuperseded runs superseded, if set.
type fakeEnrollment struct {
	calls   atomic.Int64
	started chan int64
	release chan struct{}
	// returned is set as Sweep returns, after a short pause, so a wait that
	// does not join the sweep reads it unset.
	returned   atomic.Bool
	superseded func(context.Context, coverFunc, func(requestID, signal string)) error
}

func newFakeEnrollment() *fakeEnrollment {
	return &fakeEnrollment{started: make(chan int64, 16), release: make(chan struct{})}
}

func (f *fakeEnrollment) Prepare(context.Context, *sql.Tx, []byte) (bool, error) { return false, nil }
func (f *fakeEnrollment) Apply(context.Context, *sql.Tx, []byte, string, []byte) (string, error) {
	return "", nil
}

func (f *fakeEnrollment) Sweep(ctx context.Context, _ ReadFinal, _ func(string, string)) error {
	f.started <- f.calls.Add(1)
	select {
	case <-f.release:
	case <-ctx.Done():
		time.Sleep(50 * time.Millisecond)
		f.returned.Store(true)
	}
	return nil
}

func (f *fakeEnrollment) SweepSuperseded(ctx context.Context, cover func(context.Context, string) ([]byte, error),
	_ ReadFinal, onSignal func(string, string)) error {
	if f.superseded == nil {
		return nil
	}
	return f.superseded(ctx, cover, onSignal)
}

// noHead is the head read of a test that expects none.
func noHead(context.Context, string) (ac.Head, error) {
	return ac.Head{}, errors.New("no head read expected")
}

func TestStartNilEnrollmentRegistersNoReceipt(t *testing.T) {
	log, _ := newLog()
	h := newHooks(securityevent.Discard, log, time.Now)
	receipts, ticked, sweep := wire(nil, h, noHead)
	assert.Empty(t, receipts.ByOp, "no receipt")
	assert.Nil(t, receipts.OnSignal)
	assert.Nil(t, sweep, "no sweep goroutine")
	require.NotNil(t, ticked)
	ticked()

	// Control: an enrollment is registered for enroll_new alone.
	e := newFakeEnrollment()
	receipts, ticked, sweep = wire(e, h, noHead)
	assert.Equal(t, map[string]outbox.Receipt{ac.OpEnrollNew: e}, receipts.ByOp)
	assert.NotNil(t, receipts.OnSignal)
	assert.NotNil(t, ticked)
	assert.NotNil(t, sweep)
}

// A tick runs one sweep on the sweep's own goroutine. Ticks while it runs
// return at once and leave one more sweep due, not ten.
func TestTickedRunsTheSweep(t *testing.T) {
	log, _ := newLog()
	e := newFakeEnrollment()
	_, ticked, sweep := wire(e, newHooks(securityevent.Discard, log, time.Now), noHead)
	ctx, cancel := context.WithCancel(t.Context())
	wait := run(ctx, sweep)
	t.Cleanup(func() { cancel(); wait() })

	// Mutation: run the sweep inside Ticked, and the poll stalls here.
	tick := func() {
		t.Helper()
		done := make(chan struct{})
		go func() { ticked(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Ticked blocked the poll")
		}
	}
	tick()
	require.Equal(t, int64(1), <-e.started)
	for range 10 {
		tick()
	}
	e.release <- struct{}{}
	require.Equal(t, int64(2), <-e.started, "the ticks during the sweep left one more due")
	cancel()
	wait()
	assert.Equal(t, int64(2), e.calls.Load(), "ten ticks ran at most one more sweep")
}

// sweeps runs wire's sweep loop over e with the clock and the head read, and
// returns a tick that waits for its sweeps to end.
func sweeps(t *testing.T, e *fakeEnrollment, h *hooks, head func(context.Context, string) (ac.Head, error)) (tick, stop func()) {
	t.Helper()
	_, ticked, sweep := wire(e, h, head)
	ctx, cancel := context.WithCancel(t.Context())
	wait := run(ctx, sweep)
	stop = func() { cancel(); wait() }
	t.Cleanup(stop)
	held := false
	return func() {
		t.Helper()
		// The second sweep starts only after the first tick's two sweeps ended,
		// and is held until the next tick, so no sweep reads the clock between.
		if held {
			e.release <- struct{}{}
			held = false
		}
		ticked()
		<-e.started
		e.release <- struct{}{}
		ticked()
		<-e.started
		held = true
	}, stop
}

// The superseded sweep runs at the first tick, then at the first one 5
// minutes after its last run began.
func TestSupersededSweepRunsEveryFiveMinutes(t *testing.T) {
	var clock atomic.Int64
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	at := func(d time.Duration) { clock.Store(int64(d)) }
	log, _ := newLog()
	var ran atomic.Int64
	e := newFakeEnrollment()
	e.superseded = func(context.Context, coverFunc, func(string, string)) error {
		ran.Add(1)
		return errors.New("a failed run also starts the wait")
	}
	tick, _ := sweeps(t, e, newHooks(securityevent.Discard, log, func() time.Time { return t0.Add(time.Duration(clock.Load())) }), noHead)

	for _, step := range []struct {
		at   time.Duration
		want int64
	}{
		{0, 1}, // the first tick
		{supersededEvery - time.Second, 1},
		{supersededEvery + time.Minute, 2}, // a late tick
		{2 * supersededEvery, 2},           // the gate counts from that run
		{2*supersededEvery + time.Minute, 3},
	} {
		at(step.at)
		tick()
		assert.Equal(t, step.want, ran.Load(), "at %s", step.at)
	}
}

// A signal of the superseded sweep reaches the event emitter.
func TestSupersededSweepSignalIsAnEvent(t *testing.T) {
	log, _ := newLog()
	events := &recorder{}
	id := uuid.NewString()
	e := newFakeEnrollment()
	e.superseded = func(_ context.Context, _ coverFunc, onSignal func(string, string)) error {
		onSignal(id, authorityclient.SignalHeadRollback)
		return nil
	}
	tick, _ := sweeps(t, e, newHooks(events, log, time.Now), noHead)
	tick()
	got := events.all()
	require.Len(t, got, 1)
	assert.Equal(t, securityevent.ReasonAuthorityHeadRollback, got[0].ReasonCode)
	assert.Equal(t, id, got[0].EvidenceRef)
}

// The cover is the head's status. A failed read is returned to the sweep and
// logged by status and code or by kind, once a window; an ended context logs
// nothing.
func TestSupersededSweepReadsAndLogsTheCover(t *testing.T) {
	const account = "4bd90b9a-3a6c-4d0e-8a86-2f6a7c1e5d10"
	answered := fmt.Errorf("send: authority URL 1: %w", &send.StatusError{Status: 400, Code: "malformed"})
	unreachable := fmt.Errorf("%w: %w", send.ErrNoAuthority, &net.OpError{Op: "dial", Err: errors.New("do-not-log")})
	for _, tc := range []struct {
		name string
		err  error
		want map[string]any
	}{
		{"answered", answered, map[string]any{"status": float64(400), "code": "malformed"}},
		{"unreachable", unreachable, map[string]any{"kind": kindNetwork}},
		{"read", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, sink := newLog()
			e := newFakeEnrollment()
			e.superseded = func(ctx context.Context, cover coverFunc, _ func(string, string)) error {
				for range 2 { // the second failure is inside the first one's window
					status, err := cover(ctx, account)
					assert.Equal(t, tc.err, err)
					if tc.err == nil {
						assert.Equal(t, []byte("status"), status)
					}
				}
				return nil
			}
			tick, _ := sweeps(t, e, newHooks(securityevent.Discard, log, time.Now), func(_ context.Context, id string) (ac.Head, error) {
				assert.Equal(t, account, id)
				if tc.err != nil {
					return ac.Head{}, tc.err
				}
				return ac.Head{Status: []byte("status")}, nil
			})
			tick()
			lines := sink.lines(t)
			if tc.want == nil {
				assert.Empty(t, lines)
				return
			}
			require.Len(t, lines, 1)
			assert.Equal(t, "enroll_cover", lines[0]["failure_class"])
			for k, v := range tc.want {
				assert.Equal(t, v, lines[0][k], k)
			}
			assert.NotContains(t, sink.text(), account, "no account id is logged")
			assert.NotContains(t, sink.text(), "do-not-log", "the error text is never logged")
		})
	}
}

func TestSupersededSweepFailureIsLoggedUntilTheServerStops(t *testing.T) {
	log, sink := newLog()
	e := newFakeEnrollment()
	e.superseded = func(context.Context, coverFunc, func(string, string)) error {
		return errors.New("the due query failed")
	}
	tick, _ := sweeps(t, e, newHooks(securityevent.Discard, log, time.Now), noHead)
	tick()
	lines := sink.lines(t)
	require.Len(t, lines, 1)
	assert.Equal(t, classSweep, lines[0]["failure_class"])

	// A read and a sweep that failed because the server stops log nothing.
	log, sink = newLog()
	e = newFakeEnrollment()
	reading := make(chan struct{})
	e.superseded = func(ctx context.Context, cover coverFunc, _ func(string, string)) error {
		_, err := cover(ctx, uuid.NewString())
		return err
	}
	_, ticked, sweep := wire(e, newHooks(securityevent.Discard, log, time.Now), func(ctx context.Context, _ string) (ac.Head, error) {
		close(reading)
		<-ctx.Done()
		return ac.Head{}, ctx.Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	wait := run(ctx, sweep)
	ticked()
	<-e.started
	e.release <- struct{}{}
	<-reading
	cancel()
	wait()
	assert.Empty(t, sink.lines(t))
}

// A rolled-back head logs its line each time it is seen, and raises one
// event per request id, with that id as its evidence.
func TestHeadRollbackEmitsOnceAnHourPerRequest(t *testing.T) {
	events := &recorder{}
	log, sink := newLog()
	clock := &fakeClock{t: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	h := newHooks(events, log, clock.now)
	first, second := uuid.NewString(), uuid.NewString()
	for _, id := range []string{first, first, second, first} {
		h.sweepSignal(id, authorityclient.SignalHeadRollback)
	}
	event := func(id string) securityevent.Event {
		return securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied,
			Severity: securityevent.SeverityCritical, ReasonCode: securityevent.ReasonAuthorityHeadRollback, EvidenceRef: id}
	}
	assert.Equal(t, []securityevent.Event{event(first), event(second)}, events.all())
	lines := sink.lines(t)
	require.Len(t, lines, 4)
	assert.Equal(t, map[string]any{"level": "ERROR", "msg": "account authority head rolled back",
		"failure_class": "authority_head_rollback", "request_id": first}, lineFields(lines[0]))

	// The ids share the refusals' budget of request ids a second.
	var last string
	for range refusalRefsPerSecond {
		last = uuid.NewString()
		h.sweepSignal(last, authorityclient.SignalHeadRollback)
	}
	got := events.all()
	require.Len(t, got, refusalRefsPerSecond+2)
	assert.NotEmpty(t, got[refusalRefsPerSecond-1].EvidenceRef)
	assert.Empty(t, got[refusalRefsPerSecond].EvidenceRef, "past the budget of its second")
	clock.advance(time.Second)
	h.sweepSignal(last, authorityclient.SignalHeadRollback)
	h.sweepSignal(last, authorityclient.SignalHeadRollback)
	assert.Equal(t, event(last), events.all()[refusalRefsPerSecond+2], "raised again with its request id, once")
	require.Len(t, events.all(), refusalRefsPerSecond+3)

	// The set holds at most maxRollbacks ids. One more clears it, so an id
	// raised before may raise a second event.
	for len(h.rollbacks) < maxRollbacks {
		clock.advance(time.Second)
		h.sweepSignal(uuid.NewString(), authorityclient.SignalHeadRollback)
	}
	before := len(events.all())
	clock.advance(time.Second)
	h.sweepSignal(first, authorityclient.SignalHeadRollback)
	assert.Len(t, events.all(), before, "a full set still holds the first id")
	h.sweepSignal(uuid.NewString(), authorityclient.SignalHeadRollback)
	assert.Len(t, h.rollbacks, 1)
	h.sweepSignal(first, authorityclient.SignalHeadRollback)
	assert.Len(t, events.all(), before+2)

	clock.advance(rollbackRepeat - time.Second)
	h.sweepSignal(first, authorityclient.SignalHeadRollback)
	assert.Len(t, events.all(), before+2)
	clock.advance(time.Second)
	h.sweepSignal(first, authorityclient.SignalHeadRollback)
	assert.Len(t, events.all(), before+3, "a dropped event is not lost for good")
}

// startUnreachable starts the real client against a database that cannot be
// reached and an authority that does not resolve, logging to log, with
// enrollment.
func startUnreachable(t *testing.T, log *slog.Logger, enrollment func(*Running) (Enrollment, error)) (*Running, func(), context.CancelFunc) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	env := realmEnv(t, newRealm(t), "https://authority.invalid")
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	running, wait, err := launch(ctx, cfg, db, securityevent.Discard, log, enrollment)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })
	return running, wait, cancel
}

// The enrollment is built, and its receipt registered, before the worker
// claims a row: a worker that ran first would claim, fail and log its claim
// failure while the factory waits.
func TestStartWiresTheReceiptBeforeTheWorker(t *testing.T) {
	log, sink := newLog()
	e := newFakeEnrollment()
	claimedDuring := true
	var withRunning *Running
	running, _, _ := startUnreachable(t, log, func(r *Running) (Enrollment, error) {
		withRunning = r
		assert.Nil(t, r.w, "the worker is not built yet")
		// Mutation: start the worker before calling the factory.
		claimedDuring = assert.Never(t, func() bool { return strings.Contains(sink.text(), classClaim) },
			time.Second, 10*time.Millisecond, "the worker claimed before the factory returned") == false
		return e, nil
	})
	assert.Same(t, running, withRunning, "the factory gets the Running Start returns")
	assert.False(t, claimedDuring)
	require.Eventually(t, func() bool { return strings.Contains(sink.text(), classClaim) }, 10*time.Second, 10*time.Millisecond,
		"control: the worker runs once the factory returned")
}

func TestStartWaitJoinsTheSweep(t *testing.T) {
	log, _ := newLog()
	e := newFakeEnrollment()
	_, wait, cancel := startUnreachable(t, log, func(*Running) (Enrollment, error) { return e, nil })
	select {
	case <-e.started: // the poll's first tick ran the sweep
	case <-time.After(20 * time.Second):
		t.Fatal("the first poll ran no sweep")
	}
	cancel()
	wait()
	// Mutation: leave the sweep out of the functions launch runs.
	assert.True(t, e.returned.Load(), "wait returned only after the sweep did")
}

func TestSecurityEventDropsTheRequestIDPastTheBudgetOfASecond(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	now := t0
	events := &recorder{}
	log, _ := newLog()
	h := newHooks(events, log, func() time.Time { return now })
	keys := make([]outbox.Key, refusalRefsPerSecond+2)
	for i := range keys {
		keys[i] = outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
		now = t0.Add(time.Duration(i) * time.Millisecond)
		h.securityEvent(keys[i], outbox.StateRejected)
	}
	now = t0.Add(time.Second) // a new second restores the request id
	next := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
	h.securityEvent(next, outbox.StateConflict)

	got := events.all()
	require.Len(t, got, len(keys)+1, "every refusal is still reported")
	for i, e := range got[:len(keys)] {
		want := ""
		if i < refusalRefsPerSecond {
			want = keys[i].RequestID.String()
		}
		// Mutation: never clear the id, or never reset the count.
		assert.Equal(t, want, e.EvidenceRef, "refusal %d of its second", i+1)
		assert.Equal(t, securityevent.ReasonAuthorityRequestRejected, e.ReasonCode)
	}
	assert.Equal(t, next.RequestID.String(), got[len(keys)].EvidenceRef)
	assert.Equal(t, securityevent.ReasonAuthorityRequestConflict, got[len(keys)].ReasonCode)
}

// TestReceiptSignalsMapToCodes calls each enrollment signal once, from the
// receipt and from the sweep, and checks the whole line and the one event.
// The request id is the evidence; the account id is in neither.
func TestReceiptSignalsMapToCodes(t *testing.T) {
	key := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
	requestID := key.RequestID.String()
	for _, tc := range []struct {
		name   string
		call   func(*hooks)
		msg    string
		class  string
		signal string
		sev    securityevent.Severity
		reason securityevent.ReasonCode
	}{
		{"receipt refused", func(h *hooks) { h.receiptSignal(key, authorityclient.SignalReceiptRefused) },
			"account authority enrollment receipt signal", classReceiptSignal, "receipt_refused",
			securityevent.SeverityCritical, securityevent.ReasonAuthorityEnrollReceiptRefused},
		{"receipt blocked", func(h *hooks) { h.receiptSignal(key, authorityclient.SignalBindingBlocked) },
			"account authority enrollment receipt signal", classReceiptSignal, "binding_blocked",
			securityevent.SeverityMedium, securityevent.ReasonAuthorityKeyBindingBlocked},
		{"sweep refused", func(h *hooks) { h.sweepSignal(requestID, authorityclient.SignalReceiptRefused) },
			"account authority enrollment sweep signal", classSweepSignal, "receipt_refused",
			securityevent.SeverityCritical, securityevent.ReasonAuthorityEnrollReceiptRefused},
		{"sweep blocked", func(h *hooks) { h.sweepSignal(requestID, authorityclient.SignalBindingBlocked) },
			"account authority enrollment sweep signal", classSweepSignal, "binding_blocked",
			securityevent.SeverityMedium, securityevent.ReasonAuthorityKeyBindingBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &recorder{}
			log, sink := newLog()
			// Mutation: emit the refused code at SeverityHigh, or without the
			// request id.
			tc.call(newHooks(events, log, time.Now))
			assert.Equal(t, []securityevent.Event{{
				EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied,
				Severity: tc.sev, ReasonCode: tc.reason, EvidenceRef: requestID,
			}}, events.all())
			lines := sink.lines(t)
			require.Len(t, lines, 1)
			assert.Equal(t, map[string]any{"level": "WARN", "msg": tc.msg, "failure_class": tc.class,
				"signal": tc.signal, "request_id": requestID}, lineFields(lines[0]))
			assert.NotContains(t, sink.text(), key.AccountID.String())
		})
	}
}

// TestReceiptSignalsShareTheRefLimit reports 8 refusals and then 4 enrollment
// signals in one second. The signals share the refusals' budget of request
// ids, so the ninth event and every later one carry none; a new second
// restores it.
func TestReceiptSignalsShareTheRefLimit(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	now := t0
	events := &recorder{}
	log, _ := newLog()
	h := newHooks(events, log, func() time.Time { return now })
	for i := range refusalRefsPerSecond {
		now = t0.Add(time.Duration(i) * time.Millisecond)
		h.securityEvent(outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}, outbox.StateRejected)
	}
	h.receiptSignal(outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}, authorityclient.SignalReceiptRefused)
	h.receiptSignal(outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}, authorityclient.SignalBindingBlocked)
	h.sweepSignal(uuid.NewString(), authorityclient.SignalReceiptRefused)
	h.sweepSignal(uuid.NewString(), authorityclient.SignalBindingBlocked)
	now = t0.Add(time.Second)
	next := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
	h.receiptSignal(next, authorityclient.SignalBindingBlocked)

	got := events.all()
	require.Len(t, got, refusalRefsPerSecond+5, "every refusal and signal is still reported")
	for i, e := range got[:refusalRefsPerSecond] {
		assert.NotEmpty(t, e.EvidenceRef, "refusal %d of its second", i+1)
	}
	for i, e := range got[refusalRefsPerSecond : refusalRefsPerSecond+4] {
		// Mutation: count the signals apart from the refusals.
		assert.Empty(t, e.EvidenceRef, "event %d of its second", refusalRefsPerSecond+i+1)
		assert.NotEmpty(t, e.ReasonCode)
	}
	assert.Equal(t, next.RequestID.String(), got[len(got)-1].EvidenceRef, "a new second restores the request id")
}

// TestUnknownSignalEmitsNothing: a signal outside the closed set logs its
// class and emits no event, from the receipt or the sweep.
func TestUnknownSignalEmitsNothing(t *testing.T) {
	key := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
	for _, tc := range []struct {
		name string
		call func(h *hooks, signal string)
	}{
		{"receipt", func(h *hooks, signal string) { h.receiptSignal(key, signal) }},
		{"sweep", func(h *hooks, signal string) { h.sweepSignal(key.RequestID.String(), signal) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &recorder{}
			log, sink := newLog()
			h := newHooks(events, log, time.Now)
			// Mutation: map an unknown signal to the blocked code.
			tc.call(h, "binding_unknown")
			assert.Empty(t, events.all())
			lines := sink.lines(t)
			require.Len(t, lines, 1)
			assert.Equal(t, "ERROR", lines[0]["level"])
			assert.Equal(t, "authority_enroll_unknown_signal", lines[0]["failure_class"])
			assert.Equal(t, key.RequestID.String(), lines[0]["request_id"])
			assert.NotContains(t, sink.text(), key.AccountID.String())

			tc.call(h, authorityclient.SignalBindingBlocked)
			assert.Len(t, events.all(), 1, "control: a known signal emits")
		})
	}
}

// TestARefusalBurstLeavesTheWritersBudgetToOtherEvents drives the hook into
// the real writer, whose budget of distinct events is per wall-clock second,
// so it retries until the burst fits in one second.
func TestARefusalBurstLeavesTheWritersBudgetToOtherEvents(t *testing.T) {
	login := securityevent.Event{
		EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeDenied,
		Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonInvalidCredentials,
		AuthMethod: securityevent.AuthPassword, RouteTemplate: securityevent.RouteAuthLogin,
	}
	const burst = 100 // the writer's distinct events a second
	for range 20 {
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 5*time.Millisecond)))
		path := filepath.Join(t.TempDir(), "events.jsonl")
		w, err := securityevent.Open(path, securityevent.ServiceControlPlane, logger.NewWithWriter(io.Discard))
		require.NoError(t, err)
		log, _ := newLog()
		h := newHooks(w, log, time.Now)
		second := time.Now().Truncate(time.Second)
		for range burst {
			h.securityEvent(outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}, outbox.StateRejected)
		}
		w.Emit(context.Background(), login)
		fits := time.Now().Truncate(time.Second).Equal(second)
		require.NoError(t, w.Close())
		if !fits {
			continue
		}
		raw, err := os.ReadFile(path) // #nosec G304 -- this test's temporary directory.
		require.NoError(t, err)
		// Mutation: keep the request id on every refusal, and the login is dropped.
		assert.Equal(t, 1, strings.Count(string(raw), `"reason_code":"invalid_credentials"`),
			"an event in the same second still reaches the stream")
		assert.Equal(t, refusalRefsPerSecond+1, strings.Count(string(raw), `"reason_code":"authority_request_rejected"`),
			"the first refusals by id, then one counted line for the rest")
		return
	}
	t.Fatal("the burst never fit in one second")
}

func TestSecurityEventReportsEachRefusalByRequestID(t *testing.T) {
	key := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
	for _, tc := range []struct {
		state  outbox.State
		reason securityevent.ReasonCode
	}{
		{outbox.StateRejected, securityevent.ReasonAuthorityRequestRejected},
		{outbox.StateConflict, securityevent.ReasonAuthorityRequestConflict},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			events := &recorder{}
			log, sink := newLog()
			newHooks(events, log, time.Now).securityEvent(key, tc.state)
			// Mutation: swap the two codes, or put the account id in the event.
			require.Equal(t, []securityevent.Event{{
				EventType:   securityevent.EventSecurityControl,
				Outcome:     securityevent.OutcomeDenied,
				Severity:    securityevent.SeverityHigh,
				ReasonCode:  tc.reason,
				EvidenceRef: key.RequestID.String(),
			}}, events.all())
			assert.Empty(t, sink.text(), "a refusal is an event, not a log line")
		})
	}
	t.Run("a state that is not a refusal emits nothing and logs its class", func(t *testing.T) {
		events := &recorder{}
		log, sink := newLog()
		newHooks(events, log, time.Now).securityEvent(key, outbox.StateCommitted)
		assert.Empty(t, events.all())
		lines := sink.lines(t)
		require.Len(t, lines, 1)
		assert.Equal(t, classUnexpectedState, lines[0]["failure_class"])
		assert.Equal(t, "committed", lines[0]["state"])
		assert.NotContains(t, sink.text(), key.AccountID.String())
		assert.NotContains(t, sink.text(), key.RequestID.String())
	})
}

func TestFailureLogsEachClassOncePerWindow(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: t0}
	log, sink := newLog()
	h := newHooks(securityevent.Discard, log, clock.now)
	secret := errors.New("pq: duplicate key value (account_id)=(do-not-log)")
	// The worker wraps every database error, so the SQLSTATE must be found
	// through the wrapping.
	wrapped := fmt.Errorf("outbox: claim row: %w", &pq.Error{Code: "57P01", Message: "terminating connection (do-not-log)"})

	h.failure(outbox.OpClaim, secret)
	h.failure(outbox.OpRecord, secret) // another class has its own window
	for range 3 {
		clock.advance(10 * time.Second)
		h.failure(outbox.OpClaim, secret)
	}
	require.Len(t, sink.lines(t), 2)

	// Exactly one window after it opened, the window has passed.
	// Mutation: compare with <=, and this is suppressed.
	clock.t = t0.Add(errorLogWindow)
	h.failure(outbox.OpClaim, wrapped)
	require.Len(t, sink.lines(t), 3)

	// That line opened a new window. Mutation: keep the first window, and
	// this logs too.
	clock.advance(10 * time.Second)
	h.failure(outbox.OpClaim, secret)
	require.Len(t, sink.lines(t), 3)

	// Mutation: carry the count into the new window, and this reports 4.
	clock.t = t0.Add(2*errorLogWindow + time.Second)
	h.failure(outbox.OpClaim, secret)
	h.failure("something else", secret)
	h.failure(outbox.OpSend, &outbox.RetryError{Class: "unreachable"})

	lines := sink.lines(t)
	require.Len(t, lines, 6)
	assert.Equal(t, classClaim, lines[0]["failure_class"])
	assert.Equal(t, float64(0), lines[0]["suppressed"])
	assert.NotContains(t, lines[0], "suppressed_since", "a first line has suppressed nothing")
	assert.NotContains(t, lines[0], "sqlstate", "an error that is not a pq error has no SQLSTATE")
	assert.Equal(t, kindOther, lines[0]["kind"])
	assert.Equal(t, classRecord, lines[1]["failure_class"])

	assert.Equal(t, classClaim, lines[2]["failure_class"])
	assert.Equal(t, float64(3), lines[2]["suppressed"], "the next line counts the suppressed failures")
	assert.Equal(t, t0.Format(time.RFC3339), lines[2]["suppressed_since"], "and says when they began")
	assert.Equal(t, "57P01", lines[2]["sqlstate"])
	assert.NotContains(t, lines[2], "kind", "a SQLSTATE needs no kind")

	assert.Equal(t, float64(1), lines[3]["suppressed"])
	assert.Equal(t, t0.Add(errorLogWindow).Format(time.RFC3339), lines[3]["suppressed_since"])
	assert.NotContains(t, lines[3], "op", "only an unknown op is named")

	assert.Equal(t, classUnknownOp, lines[4]["failure_class"])
	assert.Equal(t, "something else", lines[4]["op"])

	assert.Equal(t, classSend, lines[5]["failure_class"])
	assert.Equal(t, "unreachable", lines[5]["retry_class"])
	assert.NotContains(t, lines[5], "kind")
	assert.NotContains(t, sink.text(), "do-not-log", "the error text is never logged")
}

func TestFailureSortsAnErrorWithoutSQLSTATEByKind(t *testing.T) {
	for _, tc := range []struct {
		err  error
		kind string
	}{
		{fmt.Errorf("outbox: claim row: %w", context.DeadlineExceeded), kindTimeout},
		{fmt.Errorf("outbox: claim row: %w", &net.OpError{Op: "dial", Err: errors.New("refused")}), kindNetwork},
		{fmt.Errorf("outbox: begin record: %w", driver.ErrBadConn), kindConnection},
		{fmt.Errorf("outbox: commit record: %w", sql.ErrConnDone), kindConnection},
		{fmt.Errorf("%w: authority URL 1: %w", send.ErrNoAuthority, send.ErrCertificate), kindCertificate},
		// A certificate failure keeps its cause, which can be a network error.
		{fmt.Errorf("%w: %w", send.ErrCertificate, &net.OpError{Op: "remote error", Err: errors.New("bad certificate")}), kindCertificate},
		{errors.New("sql: database is closed"), kindOther},
	} {
		t.Run(tc.kind+" "+tc.err.Error(), func(t *testing.T) {
			log, sink := newLog()
			newHooks(securityevent.Discard, log, time.Now).failure(outbox.OpRecord, tc.err)
			lines := sink.lines(t)
			require.Len(t, lines, 1)
			assert.Equal(t, tc.kind, lines[0]["kind"])
		})
	}
}

func TestFailureIsSafeForConcurrentCalls(t *testing.T) {
	log, sink := newLog()
	h := newHooks(securityevent.Discard, log, time.Now)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { h.failure(outbox.OpClaim, errors.New("x")) })
	}
	wg.Wait()
	assert.Len(t, sink.lines(t), 1)
}

// TestRunWaitsForItsFunctionToReturn checks the wait Start returns: run hands
// the function the caller's context, and wait returns only once the function
// has. Under -race a wait that does not wait is also a race on returned.
func TestRunWaitsForItsFunctionToReturn(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	release := make(chan struct{})
	returned := false
	wait := run(ctx, func(ctx context.Context) {
		<-ctx.Done()
		<-release
		returned = true
	})
	cancel()
	close(release)
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("wait did not return: the function did not get the caller's context")
	}
	require.True(t, returned)
	wait() // a second wait returns too
}

// newRealm is a test realm that no longer grants enroll_existing, as a
// realm's delegation must before its client starts.
func newRealm(t *testing.T) *authoritytest.Realm {
	t.Helper()
	return authoritytest.NewRealm(t, func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	})
}

// realmEnv writes r's anchors, trust file and credentials and returns the
// environment that names them, with url as the one authority.
func realmEnv(t *testing.T, r *authoritytest.Realm, url string) map[string]string {
	t.Helper()
	pub, creds := t.TempDir(), t.TempDir()
	require.NoError(t, os.Chmod(creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	write := func(dir, name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		require.NoError(t, os.Chmod(p, mode))
		return p
	}
	for name, k := range map[string]*ecdsa.PrivateKey{"cak": r.CAK, "cp-tls-key": r.CPTLS} {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		write(creds, name, der, 0o400)
	}
	trust := ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()
	require.NotNil(t, trust)
	return map[string]string{
		authorityclient.EnvURLs:           url,
		authorityclient.EnvAnchorsPath:    write(pub, "anchors", r.AnchorBytes, 0o644),
		authorityclient.EnvTrustPath:      write(pub, "trust", trust, 0o644),
		authorityclient.EnvCredentialsDir: creds,
	}
}

// TestStartRunsTheWorkerUntilTheContextEnds starts the real client and worker
// on a database that cannot be reached: the worker's first claim fails and
// is logged by class, which proves it runs, and cancelling the context stops
// it.
func TestStartRunsTheWorkerUntilTheContextEnds(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	env := realmEnv(t, newRealm(t), "https://authority.invalid")
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })

	log, sink := newLog()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wait, err := Start(ctx, cfg, db, securityevent.Discard, log, nil)
	require.NoError(t, err)

	// Mutation: never start Run, and no claim failure is logged.
	require.Eventually(t, func() bool { return strings.Contains(sink.text(), classClaim) }, 10*time.Second, 10*time.Millisecond)
	// The poll runs too: its first signer read cannot reach the authority.
	// Mutation: never start Poll.
	require.Eventually(t, func() bool { return strings.Contains(sink.text(), `"authority_poll_signer"`) },
		20*time.Second, 10*time.Millisecond)
	// Found by message: the worker's first line may be written before it.
	var enabled map[string]any
	for _, l := range sink.lines(t) {
		if l["msg"] == "account authority client enabled" {
			enabled = l
		}
	}
	require.NotNil(t, enabled)
	assert.Equal(t, cfg.RealmID, enabled["realm_id"])
	assert.Equal(t, float64(1), enabled["authority_urls"])

	cancel()
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("wait did not return after the context ended")
	}
	wait() // a second wait returns too
	assert.NotContains(t, sink.text(), env[authorityclient.EnvCredentialsDir], "no path is logged")
}

// lineFields is a log line less its time, for comparing whole lines.
func lineFields(l map[string]any) map[string]any {
	out := maps.Clone(l)
	delete(out, "time")
	return out
}

// TestPollSignalsMapToClassesAndCodes calls each poll hook once on its own
// hooks and checks the whole line it logs and the event it emits, so a field
// added or dropped shows here. Only a refusal and a halt are events.
func TestPollSignalsMapToClassesAndCodes(t *testing.T) {
	certErr := fmt.Errorf("%w: authority URL 1: %w", send.ErrNoAuthority, send.ErrCertificate)
	event := func(sev securityevent.Severity, reason securityevent.ReasonCode) []securityevent.Event {
		return []securityevent.Event{{
			EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied,
			Severity: sev, ReasonCode: reason,
		}}
	}
	poll := func(class, key, value string) map[string]any {
		return map[string]any{"level": "ERROR", "msg": "account authority poll failure",
			"failure_class": class, "suppressed": float64(0), key: value}
	}
	for _, tc := range []struct {
		name   string
		call   func(authorityclient.PollHooks)
		line   map[string]any
		events []securityevent.Event
	}{
		{"refused", func(h authorityclient.PollHooks) { h.Refused(authorityclient.RefusalEnrollExisting, 1, 7) },
			map[string]any{"level": "ERROR", "msg": "account authority delegation refused",
				"failure_class": "authority_delegation_refused",
				"reason":        "enroll_existing", "gen": float64(1), "serial": float64(7)},
			event(securityevent.SeverityHigh, securityevent.ReasonAuthorityDelegationRefused)},
		{"halted", func(h authorityclient.PollHooks) { h.Halted() },
			map[string]any{"level": "ERROR", "msg": "account authority trust halted",
				"failure_class": "authority_trust_halted"},
			event(securityevent.SeverityCritical, securityevent.ReasonAuthorityTrustHalted)},
		{"unreadable", func(h authorityclient.PollHooks) { h.Unreadable() },
			map[string]any{"level": "ERROR", "msg": "account authority trust unreadable",
				"failure_class": "authority_trust_unreadable"},
			event(securityevent.SeverityHigh, securityevent.ReasonAuthorityTrustUnreadable)},
		{"fenced unreadable", func(h authorityclient.PollHooks) { h.Fenced(authorityclient.FenceTrustUnreadable) },
			map[string]any{"level": "INFO", "msg": "account authority signing fenced", "fence": "trust_unreadable"},
			nil},
		{"signer read", func(h authorityclient.PollHooks) { h.Failure("authority_poll_signer", certErr) },
			poll("authority_poll_signer", "kind", kindCertificate), nil},
		{"trust read", func(h authorityclient.PollHooks) {
			h.Failure("authority_poll_trust", &authorityclient.TrustError{Kind: authorityclient.TrustRead, Err: errors.New("x")})
		}, poll("authority_poll_trust", "kind", "read"), nil},
		{"trust decode", func(h authorityclient.PollHooks) {
			h.Failure("authority_poll_trust", &authorityclient.TrustError{Kind: authorityclient.TrustDecode, Err: errors.New("x")})
		}, poll("authority_poll_trust", "kind", "decode"), nil},
		{"trust rollback", func(h authorityclient.PollHooks) {
			h.Failure("authority_poll_trust", &authorityclient.TrustError{Kind: authorityclient.TrustRollback, Err: errors.New("x")})
		}, poll("authority_poll_trust", "kind", "rollback"), nil},
		{"repin", func(h authorityclient.PollHooks) { h.Failure("authority_poll_repin", errors.New("x")) },
			poll("authority_poll_repin", "kind", kindOther), nil},
		{"panic", func(h authorityclient.PollHooks) { h.Failure("authority_poll_panic", errors.New("x")) },
			poll("authority_poll_panic", "kind", kindOther), nil},
		{"CAK read", func(h authorityclient.PollHooks) {
			h.Failure("authority_poll_cak", fmt.Errorf("read: %w", context.DeadlineExceeded))
		}, poll("authority_poll_cak", "kind", kindTimeout), nil},
		{"signer mismatch", func(h authorityclient.PollHooks) {
			h.Failure("authority_signer_mismatch", &authorityclient.MismatchError{Field: "rsk"})
		}, poll("authority_signer_mismatch", "field", "rsk"), nil},
		{"expired", func(h authorityclient.PollHooks) { h.Expired(1, 6) },
			map[string]any{"level": "ERROR", "msg": "account authority delegation expired",
				"failure_class": "authority_delegation_expired", "suppressed": float64(0),
				"gen": float64(1), "serial": float64(6)},
			nil},
		{"adopted", func(h authorityclient.PollHooks) { h.Adopted(1, 7) },
			map[string]any{"level": "INFO", "msg": "account authority delegation adopted",
				"gen": float64(1), "serial": float64(7)},
			nil},
		{"fenced", func(h authorityclient.PollHooks) { h.Fenced(authorityclient.FenceAhead) },
			map[string]any{"level": "INFO", "msg": "account authority signing fenced", "fence": "ahead"},
			nil},
		{"repinned", func(h authorityclient.PollHooks) { h.Repinned(2) },
			map[string]any{"level": "INFO", "msg": "account authority TLS points changed", "points": float64(2)},
			nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &recorder{}
			log, sink := newLog()
			// Mutation: emit the halt at SeverityHigh, or a refusal with an
			// evidence reference.
			tc.call(newHooks(events, log, time.Now).pollHooks())
			lines := sink.lines(t)
			require.Len(t, lines, 1)
			assert.Equal(t, tc.line, lineFields(lines[0]))
			assert.Equal(t, tc.events, events.all())
		})
	}
}

// panicEmitter is an Emitter whose every Emit panics.
type panicEmitter struct{}

func (panicEmitter) Emit(context.Context, securityevent.Event) { panic("an emitter panicked") }

// TestOncePollSignalsLogBeforeTheyEmit calls each signal the poll reports
// once per cause on hooks whose emitter panics. The poll does not report it
// again, so its ERROR line must be written before the event or a panicking
// emitter loses it.
func TestOncePollSignalsLogBeforeTheyEmit(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(authorityclient.PollHooks)
		msg  string
	}{
		{"refused", func(h authorityclient.PollHooks) { h.Refused(authorityclient.RefusalEnrollExisting, 1, 7) },
			"account authority delegation refused"},
		{"halted", func(h authorityclient.PollHooks) { h.Halted() }, "account authority trust halted"},
		{"unreadable", func(h authorityclient.PollHooks) { h.Unreadable() }, "account authority trust unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, sink := newLog()
			h := newHooks(panicEmitter{}, log, time.Now).pollHooks()
			// Mutation: emit the event before the line is written.
			assert.Panics(t, func() { tc.call(h) }, "control: the emitter's panic reaches the poll")
			lines := sink.lines(t)
			require.Len(t, lines, 1, "the line was written before the emitter panicked")
			assert.Equal(t, "ERROR", lines[0]["level"])
			assert.Equal(t, tc.msg, lines[0]["msg"])
		})
	}
}

// TestPollFailuresShareTheWorkersWindow checks that a poll failure class logs
// once a window, as the worker's classes do, and that the window drops no
// event, no refusal, halt or outage line, and no transition line. The poll
// already reports each refusal, halt and outage once per cause.
func TestPollFailuresShareTheWorkersWindow(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	events := &recorder{}
	log, sink := newLog()
	h := newHooks(events, log, clock.now)
	p := h.pollHooks()
	p.Failure("authority_poll_signer", errors.New("x"))
	p.Refused(authorityclient.RefusalWindow, 1, 7)
	p.Unreadable()
	p.Adopted(1, 6)
	clock.advance(10 * time.Second)
	// Mutation: log a poll failure outside the window, or a refusal or an
	// outage through it.
	p.Failure("authority_poll_signer", errors.New("x"))
	p.Refused(authorityclient.RefusalCAKUnlisted, 1, 8)
	p.Unreadable()
	p.Halted()
	p.Adopted(1, 7)
	h.failure(outbox.OpClaim, errors.New("x")) // the worker's class has its own window
	clock.advance(errorLogWindow)
	p.Failure("authority_poll_signer", errors.New("x"))

	lines := sink.lines(t)
	classes := make([]string, 0, len(lines))
	for _, l := range lines {
		c, _ := l["failure_class"].(string)
		classes = append(classes, c)
	}
	assert.Equal(t, []string{"authority_poll_signer", "authority_delegation_refused", "authority_trust_unreadable", "",
		"authority_delegation_refused", "authority_trust_unreadable", "authority_trust_halted", "", classClaim,
		"authority_poll_signer"}, classes, "only the failure class is suppressed")
	assert.Equal(t, float64(1), lines[9]["suppressed"], "the next line counts the suppressed failure")
	assert.Len(t, events.all(), 5, "every refusal, outage and halt emits its event")
}

// TestNoPollLineCarriesErrorText passes every failure class an error whose
// text must not be logged: a peer's text, a path or a key could be in it.
func TestNoPollLineCarriesErrorText(t *testing.T) {
	const sentinel = "do-not-log /run/credentials/cak"
	inner := errors.New(sentinel)
	log, sink := newLog()
	h := newHooks(securityevent.Discard, log, time.Now)
	p := h.pollHooks()
	classes := []string{"authority_poll_signer", "authority_poll_trust", "authority_poll_cak", "authority_poll_repin",
		"authority_poll_panic", "authority_signer_mismatch"}
	errs := []error{
		inner,
		fmt.Errorf("%w: %w", send.ErrCertificate, inner),
		&net.OpError{Op: "dial", Err: inner},
		fmt.Errorf("%w: %w", context.DeadlineExceeded, inner),
		fmt.Errorf("%s: %w", sentinel, &authorityclient.MismatchError{Field: "realm"}),
		&authorityclient.TrustError{Kind: authorityclient.TrustDecode, Err: inner},
	}
	for _, err := range errs {
		for _, class := range classes {
			p.Failure(class, err)
		}
		h.windows = map[string]*logWindow{} // every error gets its own line
	}
	require.Len(t, sink.lines(t), len(errs)*len(classes), "a positive control: every failure was logged")
	// Mutation: log err.Error().
	assert.NotContains(t, sink.text(), "do-not-log")
	assert.NotContains(t, sink.text(), "/run/credentials")
}

// poster is an outbox.Poster that returns one fixed result.
type poster struct {
	status int
	err    error
}

func (p poster) Post(context.Context, send.Lane, send.Endpoint, []byte) (int, []byte, error) {
	return p.status, []byte("body"), p.err
}

// TestCertificateFailureNudges checks the worker's poster: a send that fails
// its certificate check asks the poll to run, so a renew that rotated the
// authority's TLS key is followed at once. Any other result does not.
func TestCertificateFailureNudges(t *testing.T) {
	certErr := fmt.Errorf("%w: authority URL 1: %w", send.ErrNoAuthority, send.ErrCertificate)
	for _, tc := range []struct {
		name   string
		inner  poster
		nudges int
	}{
		{"a certificate failure", poster{err: certErr}, 1},
		{"control: another failure", poster{err: fmt.Errorf("%w: x", send.ErrNoAuthority)}, 0},
		{"control: an answer", poster{status: 503}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nudges := 0
			p := nudgingPoster{p: tc.inner, nudge: func() { nudges++ }}
			status, body, err := p.Post(t.Context(), send.LaneMain, send.EndpointTransactions, nil)
			// Mutation: drop the nudge, or nudge on every error.
			assert.Equal(t, tc.nudges, nudges)
			assert.Equal(t, tc.inner.status, status, "the result passes through unchanged")
			assert.Equal(t, []byte("body"), body)
			assert.Equal(t, tc.inner.err, err)
		})
	}
}

// TestStartWaitJoinsThePoll checks the wait Start builds from the worker and
// the poll: after the context ends, it returns only once both have returned.
// Under -race a wait that does not join one of them is also a race on its
// flag.
func TestStartWaitJoinsThePoll(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	release := make(chan struct{})
	var workerDone, pollDone bool
	wait := run(ctx,
		func(ctx context.Context) { <-ctx.Done(); workerDone = true },
		func(ctx context.Context) { <-ctx.Done(); <-release; pollDone = true },
	)
	cancel()
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("wait returned while the poll was still running")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("wait did not return after the context ended")
	}
	// Mutation: join only the first function.
	assert.True(t, workerDone)
	assert.True(t, pollDone)
}
