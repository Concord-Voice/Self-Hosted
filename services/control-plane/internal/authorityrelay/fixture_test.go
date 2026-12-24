package authorityrelay

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// seen is what a relay did: the bodies the authority got, the heads it was
// asked for, and the classes that were reported.
type seen struct {
	sent          [][]byte
	reads, failed []string
}

// fixture is a Relay over the client that startup runs, built as cmd/server
// builds it, and a fake authority that serves the chains authoritytest
// publishes. The database cannot be reached.
type fixture struct {
	r     *authoritytest.Realm
	redis *miniredis.Miniredis
	relay *Relay

	mu       sync.Mutex
	accounts map[string]*authoritytest.Account
	listed   []string                    // the authority's list; nil makes it fail
	answer   map[string]http.HandlerFunc // replaces a path's answer
	seen     seen
	log      bytes.Buffer
	events   int
}

func newFixture() *fixture {
	return &fixture{accounts: map[string]*authoritytest.Account{}, listed: []string{}, answer: map[string]http.HandlerFunc{}}
}

func (f *fixture) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.log.Write(p)
}

func (f *fixture) Emit(context.Context, securityevent.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events++
}

// take returns what was seen since the last take.
func (f *fixture) take() seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.seen
	f.seen = seen{}
	return s
}

// logged is the whole log so far.
func (f *fixture) logged() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.log.String()
}

// active is an account at sequence 1.
func (f *fixture) active(t *testing.T) *authoritytest.Account {
	t.Helper()
	if f.r == nil {
		f.r = authoritytest.ClientRealm(t)
	}
	a := f.r.NewAccount(t)
	a.Publish(t, a.EnrollNew(t))
	f.accounts[a.ID] = a
	return a
}

// pending is an account whose root is being replaced, on the authority's list.
func (f *fixture) pending(t *testing.T) *authoritytest.Account {
	t.Helper()
	a := f.active(t)
	a.Publish(t, a.ReplaceRoot(t))
	f.listed = append(f.listed, a.ID)
	return a
}

// start runs the client until the test ends, and waits until it signs and,
// unless the list fails, holds the listed heads.
func (f *fixture) start(t *testing.T) *fixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	slices.Sort(f.listed)
	node := authoritytest.NewSignerServer(t, f.r, map[string]http.HandlerFunc{
		"GET /v1/pending-heads":         f.serveList,
		"GET /v1/accounts/{id}/head":    f.account(f.serveHead(t)),
		"GET /v1/accounts/{id}/history": f.account(f.serveHistory),
		"POST /v1/transactions": func(w http.ResponseWriter, req *http.Request) {
			body, err := io.ReadAll(req.Body)
			assert.NoError(t, err)
			f.mu.Lock()
			f.seen.sent = append(f.seen.sent, body)
			f.mu.Unlock()
			f.respond(w, req, func(http.ResponseWriter, *http.Request) {
				// An empty 200.
			})
		},
	})
	env := f.r.ClientEnv(t, node.URL)
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	f.redis = miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: f.redis.Addr(), ContextTimeoutEnabled: true, MaxRetries: -1})
	t.Cleanup(func() { assert.NoError(t, rdb.Close()) })

	ctx, cancel := context.WithCancel(context.Background())
	wait, err := startup.Start(ctx, cfg, db, f, slog.New(slog.NewJSONHandler(f, nil)),
		func(r *startup.Running) (startup.Enrollment, error) {
			var err error
			f.relay, err = New(Config{Live: r.Live(), Heads: r, Post: r.PostCancel, Record: r.RecordCancel, Redis: rdb,
				Failed: func(class string, err error) {
					f.mu.Lock()
					f.seen.failed = append(f.seen.failed, class)
					f.mu.Unlock()
					r.Failed(class, err)
				}})
			if err == nil {
				r.Go(f.relay.Run)
			}
			return nil, err
		})
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })
	require.Eventually(t, func() bool {
		if _, err := f.relay.cfg.Live.Signing(time.Now()); err != nil {
			return false
		}
		_, ask := f.relay.cfg.Heads.Cached(uuid.NewString())
		return ask == (f.listed == nil)
	}, 20*time.Second, 10*time.Millisecond, "the client is not ready")
	for _, id := range f.listed {
		require.Eventually(t, func() bool { _, ask := f.relay.cfg.Heads.Cached(id); return !ask }, 20*time.Second, 10*time.Millisecond)
	}
	f.take()
	return f
}

// respond gives the path's own answer, or h's.
func (f *fixture) respond(w http.ResponseWriter, req *http.Request, h http.HandlerFunc) {
	f.mu.Lock()
	if own := f.answer[req.URL.Path]; own != nil {
		h = own
	}
	f.mu.Unlock()
	h(w, req)
}

func (f *fixture) answers(path string, h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer[path] = h
}

func (f *fixture) serveList(w http.ResponseWriter, _ *http.Request) {
	if f.listed == nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(ac.PendingHeads{AccountIDs: f.listed}.Encode())
}

// account serves one account's route, and records the read of its head.
func (f *fixture) account(serve func(http.ResponseWriter, *http.Request, *authoritytest.Account)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		f.mu.Lock()
		if req.URL.Path == headPath(req.PathValue("id")) {
			f.seen.reads = append(f.seen.reads, req.PathValue("id"))
		}
		f.mu.Unlock()
		f.respond(w, req, func(w http.ResponseWriter, req *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if a := f.accounts[req.PathValue("id")]; a != nil {
				serve(w, req, a)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})
	}
}

func (f *fixture) serveHead(t *testing.T) func(http.ResponseWriter, *http.Request, *authoritytest.Account) {
	return func(w http.ResponseWriter, _ *http.Request, a *authoritytest.Account) {
		_, _ = w.Write(ac.Head{Status: f.r.SignStatus(t, a.Status()), DeviceStatus: []byte("unread"),
			LatestBundle: a.Bundles[len(a.Bundles)-1]}.Encode())
	}
}

func (f *fixture) serveHistory(w http.ResponseWriter, req *http.Request, a *authoritytest.Account) {
	after, _ := strconv.Atoi(req.URL.Query().Get("after_seq"))
	_, _ = w.Write(ac.History{AccountID: a.ID, Bundles: a.Bundles[after:]}.Encode())
}

func headPath(id string) string { return "/v1/accounts/" + id + "/head" }

// with is f's relay with a changed configuration.
func (f *fixture) with(t *testing.T, change func(*Config)) *Relay {
	t.Helper()
	c := f.relay.cfg
	change(&c)
	r, err := New(c)
	require.NoError(t, err)
	return r
}

// cancel is the owner's cancel of a's head, with the changes made to its
// intent before it is signed.
func cancel(t *testing.T, a *authoritytest.Account, changes ...func(*ac.Intent)) ac.Relay {
	t.Helper()
	b := a.Build(t, authoritytest.Spec{Op: ac.OpCancelPending, RootSigns: true, Mutate: func(p *authoritytest.Parts) {
		for _, change := range changes {
			change(&p.Intent)
		}
	}})
	return ac.Relay{Intent: b.Parts.Submit.Intent, SigCurrentRoot: b.Parts.Submit.SigCurrentRoot}
}

// received is rel's job, received now.
func received(rel ac.Relay) job { return job{body: rel.Encode(), at: time.Now()} }

// marked is how many accounts r is sending for.
func marked(r *Relay) (n int) {
	r.marks.Range(func(any, any) bool { n++; return true })
	return n
}
