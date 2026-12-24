package startup

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/monitor"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// headRefusedEvent is a refused head's whole event: it has no evidence.
var headRefusedEvent = securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied,
	Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonAuthorityHeadRefused}

// The authority chooses what it answers, so refused heads share one line and
// one event a minute.
func TestARefusedHeadIsOneLineAndOneEventAMinute(t *testing.T) {
	events, clock := &recorder{}, &fakeClock{t: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	log, sink := newLog()
	h := newHooks(events, log, clock.now)
	h.headRefused(ac.ReasonBadSignature)
	clock.advance(errorLogWindow - time.Second)
	h.headRefused(ac.ReasonMalformed)
	assert.Equal(t, []securityevent.Event{headRefusedEvent}, events.all())
	clock.advance(time.Second)
	h.headRefused(ac.ReasonFork)
	assert.Equal(t, []securityevent.Event{headRefusedEvent, headRefusedEvent}, events.all())
	lines := sink.lines(t)
	require.Len(t, lines, 2)
	line := map[string]any{"level": "ERROR", "msg": "account authority head refused",
		"failure_class": "authority_monitor_refused", "suppressed": float64(0), "reason": "bad_signature"}
	assert.Equal(t, line, lineFields(lines[0]))
	assert.Equal(t, float64(1), lines[1]["suppressed"])
	assert.Equal(t, "fork", lines[1]["reason"])
}

// What a later pass may clear is a line of its own class and never an event. A
// failed read is logged without its text.
func TestMonitorFailuresAreLoggedByClass(t *testing.T) {
	warn := func(class, reason string) map[string]any {
		return map[string]any{"level": "WARN", "msg": "account authority head monitor is not up to date",
			"failure_class": class, "suppressed": float64(0), "reason": reason}
	}
	read := func(more map[string]any) map[string]any {
		line := map[string]any{"level": "ERROR", "msg": "account authority outbox failure",
			"failure_class": "authority_monitor_read", "suppressed": float64(0)}
		maps.Copy(line, more)
		return line
	}
	for _, tc := range []struct {
		name, class string
		err         error
		want        map[string]any
	}{
		{"retry", monitor.ClassRetry, monitor.Cause("chain_behind"), warn("authority_monitor_retry", "chain_behind")},
		{"a bound", monitor.ClassIncomplete, monitor.Cause("pages"), warn("authority_monitor_incomplete", "pages")},
		{"answered", monitor.ClassRead, fmt.Errorf("do-not-log: %w", &send.StatusError{Status: 503, Code: "busy"}),
			read(map[string]any{"status": float64(503), "code": "busy"})},
		{"unreachable", monitor.ClassRead, fmt.Errorf("do-not-log: %w", context.DeadlineExceeded),
			read(map[string]any{"kind": kindTimeout})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &recorder{}
			log, sink := newLog()
			h := newHooks(events, log, time.Now)
			h.monitorFailure(tc.class, tc.err)
			h.monitorFailure(tc.class, tc.err) // in the same window
			lines := sink.lines(t)
			require.Len(t, lines, 1)
			assert.Equal(t, tc.want, lineFields(lines[0]))
			assert.Empty(t, events.all())
		})
	}
}

// startMonitored runs launch, as Start does, against a node of r with routes.
// The database cannot be reached, which the monitor does not need.
func startMonitored(t *testing.T, r *authoritytest.Realm, routes map[string]http.HandlerFunc,
	e Enrollment) (*Running, *authoritytest.SignerServer, *recorder, *logSink) {
	t.Helper()
	skipOffLinux(t)
	node := authoritytest.NewSignerServer(t, r, routes)
	env := realmEnv(t, r, node.URL)
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	events := &recorder{}
	log, sink := newLog()
	ctx, cancel := context.WithCancel(t.Context())
	running, wait, err := launch(ctx, cfg, unreachableDB(t), events, log, func(*Running) (Enrollment, error) { return e, nil })
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })
	return running, node, events, sink
}

// classCount is how many lines have the failure class.
func classCount(t *testing.T, sink *logSink, class string) (n int) {
	t.Helper()
	for _, l := range sink.lines(t) {
		if l["failure_class"] == class {
			n++
		}
	}
	return n
}

// Each poll runs a pass over the real client. A head that rolled back is one
// line a pass and one event, a head that does not verify is one event, and
// nothing that the run writes holds an account id, a key or a digest.
func TestThePollRunsTheHeadMonitor(t *testing.T) {
	r := newRealm(t)
	account := func() *authoritytest.Account {
		a := r.NewAccount(t)
		a.Publish(t, a.EnrollNew(t))
		a.Publish(t, a.ReplaceRoot(t))
		return a
	}
	kept, refused, retried, fresh := account(), account(), account(), r.NewAccount(t)
	accounts := map[string]*authoritytest.Account{kept.ID: kept, refused.ID: refused, retried.ID: retried}
	ids := []string{kept.ID, refused.ID, retried.ID, uuid.NewString()} // the node does not know the last
	slices.Sort(ids)
	var served, rolledBack atomic.Bool // served: kept's own head was answered
	running, _, events, sink := startMonitored(t, r, map[string]http.HandlerFunc{
		"GET /v1/pending-heads": func(w http.ResponseWriter, _ *http.Request) {
			list := ac.PendingHeads{AccountIDs: ids}
			if rolledBack.Load() {
				list.AccountIDs = nil
			}
			_, _ = w.Write(list.Encode())
		},
		"GET /v1/accounts/{id}/head": func(w http.ResponseWriter, req *http.Request) {
			a := accounts[req.PathValue("id")]
			if a == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			st := a.Status()
			switch {
			case a == refused:
				st.RootRevoked = 1
			case a == retried:
				st.DelegationSerial++
			case rolledBack.Load():
				st = fresh.Status()
				st.AccountID = a.ID
			default:
				served.Store(true)
			}
			_, _ = w.Write(ac.Head{Status: r.SignStatus(t, st), DeviceStatus: []byte("unread"),
				LatestBundle: a.Bundles[len(a.Bundles)-1]}.Encode())
		},
		"GET /v1/accounts/{id}/history": func(w http.ResponseWriter, req *http.Request) {
			a := accounts[req.PathValue("id")]
			_, _ = w.Write(ac.History{AccountID: a.ID, Bundles: a.Bundles}.Encode())
		},
	}, nil)

	require.Eventually(t, func() bool {
		return served.Load() && classCount(t, sink, "authority_monitor_read") == 1 && classCount(t, sink, "authority_monitor_refused") == 1 &&
			classCount(t, sink, "authority_monitor_retry") == 1
	}, 20*time.Second, 10*time.Millisecond, "the first poll ran no pass")

	// A head that left the list is read by every pass until it verifies.
	rolledBack.Store(true)
	for want := 1; want <= 2; want++ {
		running.Live().Nudge()
		require.Eventually(t, func() bool { return classCount(t, sink, "authority_head_rollback") == want },
			20*time.Second, 10*time.Millisecond, "pass %d did not see the rollback", want)
	}
	last, err := ac.DecodeBundle(kept.Bundles[1])
	require.NoError(t, err)
	res, err := ac.DecodeResult(last.Result)
	require.NoError(t, err)
	assert.Equal(t, []securityevent.Event{headRefusedEvent, {EventType: securityevent.EventSecurityControl,
		Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityCritical,
		ReasonCode: securityevent.ReasonAuthorityHeadRollback, EvidenceRef: res.RequestID}}, events.all())

	written := sink.text() + fmt.Sprintf("%+v", events.all())
	assert.Contains(t, written, res.RequestID, "control: the text holds what the run wrote")
	for _, id := range ids {
		assert.NotContains(t, written, id, "an account id")
	}
	for name, b := range map[string][]byte{"the entry digest": kept.Status().HeadEntryDigest, "the active root": res.ActiveRoot,
		"the pending root": res.PendingRoot, "the root digest": ac.KeyDigest(res.ActiveRoot)} {
		require.NotEmpty(t, b, name)
		assert.NotContains(t, written, hex.EncodeToString(b), name)
		assert.NotContains(t, written, base64.RawStdEncoding.EncodeToString(b), name)
		assert.NotContains(t, written, base64.RawURLEncoding.EncodeToString(b), name)
		assert.NotContains(t, written, fmt.Sprintf("%d", b), name)
	}
}

// A pass that waits for the authority holds up neither the next poll nor the
// sweep.
func TestASlowPassDelaysNeitherThePollNorTheSweep(t *testing.T) {
	reading := make(chan struct{}, 2)
	e := newFakeEnrollment()
	close(e.release)
	running, node, _, _ := startMonitored(t, newRealm(t), map[string]http.HandlerFunc{
		"GET /v1/pending-heads": func(_ http.ResponseWriter, req *http.Request) {
			reading <- struct{}{}
			<-req.Context().Done()
		},
	}, e)
	require.Eventually(t, func() bool { return len(reading) == 1 && len(e.started) == 1 }, 20*time.Second, 10*time.Millisecond,
		"the first poll ran no pass or no sweep")
	reads := node.Reads()
	running.Live().Nudge()
	// The client gives the list 10 s, and a nudged poll comes after 5 s.
	require.Eventually(t, func() bool { return len(e.started) == 2 && node.Reads() > reads }, 9*time.Second, 10*time.Millisecond)
	assert.Len(t, reading, 1, "control: the first pass was still reading")
}
