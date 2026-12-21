package startup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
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
	wait, err := Start(t.Context(), nil, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, wait)
	wait()
	wait()
}

func TestStartRefusesMissingDependencies(t *testing.T) {
	cfg := &authorityclient.Config{}
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	log, _ := newLog()
	for name, call := range map[string]func() (func(), error){
		"database": func() (func(), error) { return Start(t.Context(), cfg, nil, securityevent.Discard, log) },
		"emitter":  func() (func(), error) { return Start(t.Context(), cfg, db, nil, log) },
		"logger":   func() (func(), error) { return Start(t.Context(), cfg, db, securityevent.Discard, nil) },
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
		wait, err := Start(t.Context(), cfg, db, securityevent.Discard, log)
		require.ErrorContains(t, err, "build client: ")
		assert.Nil(t, wait)
	})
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

func TestDatabaseErrorLogsEachClassOncePerWindow(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	log, sink := newLog()
	h := newHooks(securityevent.Discard, log, clock.now)
	secret := errors.New("pq: duplicate key value (account_id)=(do-not-log)")

	h.databaseError(outbox.OpClaim, secret)
	h.databaseError(outbox.OpRecord, secret) // another class has its own window
	for range 3 {
		clock.advance(10 * time.Second)
		h.databaseError(outbox.OpClaim, secret)
	}
	// Mutation: compare with <= or drop the window, and these log too.
	require.Len(t, sink.lines(t), 2)

	clock.advance(errorLogWindow) // the claim window opened 30 s ago; this passes it
	h.databaseError(outbox.OpClaim, &pq.Error{Code: "57P01", Message: "terminating connection (do-not-log)"})
	h.databaseError("something else", secret)

	lines := sink.lines(t)
	require.Len(t, lines, 4)
	assert.Equal(t, classClaim, lines[0]["failure_class"])
	assert.Equal(t, float64(0), lines[0]["suppressed"])
	assert.NotContains(t, lines[0], "sqlstate", "an error that is not a pq error has no SQLSTATE")
	assert.Equal(t, classRecord, lines[1]["failure_class"])
	assert.Equal(t, classClaim, lines[2]["failure_class"])
	assert.Equal(t, float64(3), lines[2]["suppressed"], "the next line counts the suppressed failures")
	assert.Equal(t, "57P01", lines[2]["sqlstate"])
	assert.Equal(t, classUnknownOp, lines[3]["failure_class"])
	assert.NotContains(t, sink.text(), "do-not-log", "the error text is never logged")
}

func TestDatabaseErrorIsSafeForConcurrentCalls(t *testing.T) {
	log, sink := newLog()
	h := newHooks(securityevent.Discard, log, time.Now)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { h.databaseError(outbox.OpClaim, errors.New("x")) })
	}
	wg.Wait()
	assert.Len(t, sink.lines(t), 1)
}

// realmEnv writes r's anchors, trust file and credentials and returns the
// environment that names them.
func realmEnv(t *testing.T, r *authoritytest.Realm) map[string]string {
	t.Helper()
	pub, creds := t.TempDir(), t.TempDir()
	require.NoError(t, os.Chmod(creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	write := func(dir, name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		require.NoError(t, os.Chmod(p, mode))
		return p
	}
	for name, k := range map[string]*ecdsa.PrivateKey{"cak": r.CAK, "tls-key": r.CPTLS} {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		write(creds, name, der, 0o400)
	}
	trust := ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()
	require.NotNil(t, trust)
	return map[string]string{
		authorityclient.EnvURLs:           "https://authority.invalid",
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
	env := realmEnv(t, authoritytest.NewRealm(t))
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })

	log, sink := newLog()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wait, err := Start(ctx, cfg, db, securityevent.Discard, log)
	require.NoError(t, err)

	// Mutation: never start Run, and no claim failure is logged.
	require.Eventually(t, func() bool { return strings.Contains(sink.text(), classClaim) }, 10*time.Second, 10*time.Millisecond)
	lines := sink.lines(t)
	assert.Equal(t, "account authority client enabled", lines[0]["msg"])
	assert.Equal(t, cfg.RealmID, lines[0]["realm_id"])
	assert.Equal(t, float64(1), lines[0]["authority_urls"])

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
