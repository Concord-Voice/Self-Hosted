package startup

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// Running answers the relay from the monitor: memory first, and a live read for
// what memory cannot answer.
func TestRunningShowsTheRelayTheMonitor(t *testing.T) {
	r := newRealm(t)
	account := func(pending bool) *authoritytest.Account {
		a := r.NewAccount(t)
		a.Publish(t, a.EnrollNew(t))
		if pending {
			a.Publish(t, a.ReplaceRoot(t))
		}
		return a
	}
	listed, unlisted, active := account(true), account(true), account(false)
	accounts := map[string]*authoritytest.Account{listed.ID: listed, unlisted.ID: unlisted, active.ID: active}
	broken := r.NewAccount(t) // on the list, and its head cannot be read
	ids := []string{listed.ID, broken.ID}
	slices.Sort(ids)
	list := make(chan struct{})
	running, _, _, _ := startMonitored(t, r, map[string]http.HandlerFunc{
		"GET /v1/pending-heads": func(w http.ResponseWriter, _ *http.Request) {
			<-list
			_, _ = w.Write(ac.PendingHeads{AccountIDs: ids}.Encode())
		},
		"GET /v1/accounts/{id}/head": func(w http.ResponseWriter, req *http.Request) {
			a := accounts[req.PathValue("id")]
			if a == nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(ac.Head{Status: r.SignStatus(t, a.Status()), DeviceStatus: []byte("unread"),
				LatestBundle: a.Bundles[len(a.Bundles)-1]}.Encode())
		},
		"GET /v1/accounts/{id}/history": func(w http.ResponseWriter, req *http.Request) {
			a := accounts[req.PathValue("id")]
			_, _ = w.Write(ac.History{AccountID: a.ID, Bundles: a.Bundles}.Encode())
		},
	}, nil)

	head, ask := running.Cached(listed.ID)
	assert.Nil(t, head)
	assert.True(t, ask, "memory cannot answer before the first list")
	close(list)
	require.Eventually(t, func() bool { head, ask = running.Cached(listed.ID); return head != nil }, 20*time.Second, 10*time.Millisecond)
	assert.False(t, ask)
	assert.Equal(t, listed.Head.Entry, ac.EntryDigest(head.Encode()))
	head, ask = running.Cached(broken.ID)
	assert.Nil(t, head)
	assert.True(t, ask, "its head did not verify, so only a live read can tell")
	head, ask = running.Cached(unlisted.ID)
	assert.Nil(t, head)
	assert.False(t, ask, "a complete list does not hold it")

	head = running.Read(t.Context(), unlisted.ID)
	require.NotNil(t, head)
	assert.Equal(t, unlisted.Head.Entry, ac.EntryDigest(head.Encode()))
	assert.Nil(t, running.Read(t.Context(), active.ID))
	assert.IsType(t, nudgingPoster{}, running.post, "a cancel that meets a new certificate asks the poll to run")
}

// lanePoster records where a Post goes.
type lanePoster struct {
	ln   send.Lane
	ep   send.Endpoint
	body []byte
}

func (p *lanePoster) Post(_ context.Context, ln send.Lane, ep send.Endpoint, body []byte) (int, []byte, error) {
	p.ln, p.ep, p.body = ln, ep, body
	return http.StatusConflict, []byte("unread"), errors.New("passed on")
}

func TestPostCancelUsesItsOwnLane(t *testing.T) {
	p := &lanePoster{}
	status, err := (&Running{post: p}).PostCancel(t.Context(), []byte("cancel"))
	assert.Equal(t, http.StatusConflict, status)
	require.EqualError(t, err, "passed on")
	assert.Equal(t, &lanePoster{send.LaneCancel, send.EndpointTransactions, []byte("cancel")}, p)
}

// The relay's faults share the window of the client's other failures, and their
// text is not logged.
func TestFailedLogsAClassOnceAMinute(t *testing.T) {
	log, sink := newLog()
	clock := &fakeClock{t: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	running := &Running{hooks: newHooks(securityevent.Discard, log, clock.now)}
	for range 2 {
		running.Failed("authority_relay_send", errors.New("do-not-log "+uuid.NewString()))
	}
	lines := sink.lines(t)
	require.Len(t, lines, 1)
	assert.Equal(t, map[string]any{"level": "ERROR", "msg": "account authority outbox failure",
		"failure_class": "authority_relay_send", "suppressed": float64(0), "kind": kindOther}, lineFields(lines[0]))
}

// What the factory gives to Go runs on Start's context, and the wait joins it.
func TestStartWaitJoinsWhatGoWasGiven(t *testing.T) {
	log, _ := newLog()
	started, release := make(chan struct{}), make(chan struct{})
	var returned atomic.Bool
	_, wait, cancel := startUnreachable(t, log, func(r *Running) (Enrollment, error) {
		r.Go(func(ctx context.Context) {
			close(started)
			<-ctx.Done()
			<-release
			returned.Store(true)
		})
		return nil, nil
	})
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("Start did not run it")
	}
	cancel()
	done := make(chan bool)
	go func() { wait(); done <- returned.Load() }()
	close(release)
	assert.True(t, <-done, "wait returned only after it did")
}
