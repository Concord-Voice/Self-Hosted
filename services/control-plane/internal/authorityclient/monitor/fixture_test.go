package monitor

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// absent is an account the fake authority does not know. Its head answers 404
// here; a real authority signs an `absent` status.
const absent = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"

// fixture is a Monitor over the real client and a fake authority that serves
// the chains authoritytest publishes.
type fixture struct {
	r      *authoritytest.Realm
	node   *authoritytest.SignerServer
	live   *authorityclient.Live
	m      *Monitor
	trust  string
	offset atomic.Int64 // of the monitor's clock from now

	mu       sync.Mutex
	accounts map[string]*authoritytest.Account
	pages    []ac.PendingHeads           // the list; one empty page when nil
	status   map[string]func(*ac.Status) // changes an account's status before it is signed
	answer   map[string]http.HandlerFunc // replaces the answer of a path
	seen     []string                    // each request's path and query
	signals  []string
}

// newFixture starts the client and waits for its first trust read. Credentials
// are read only on Linux.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	f := &fixture{accounts: map[string]*authoritytest.Account{}, status: map[string]func(*ac.Status){},
		answer: map[string]http.HandlerFunc{}}
	f.r = authoritytest.NewRealm(t, func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	})
	f.start(t, map[string]http.HandlerFunc{
		"GET /v1/pending-heads":         f.route(f.serveList),
		"GET /v1/accounts/{id}/head":    f.route(func(w http.ResponseWriter, r *http.Request) { f.serveHead(t, w, r) }),
		"GET /v1/accounts/{id}/history": f.route(f.serveHistory),
	})
	return f
}

// start builds the client of f's realm over a node with routes, and polls until
// a Trust is published.
func (f *fixture) start(t *testing.T, routes map[string]http.HandlerFunc) {
	t.Helper()
	f.node = authoritytest.NewSignerServer(t, f.r, routes)
	creds, pub := t.TempDir(), t.TempDir()
	require.NoError(t, os.Chmod(creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	authoritytest.WriteKey(t, creds, "cak", f.r.CAK)
	authoritytest.WriteKey(t, creds, "cp-tls-key", f.r.CPTLS)
	anchors := filepath.Join(pub, "anchors")
	require.NoError(t, os.WriteFile(anchors, f.r.AnchorBytes, 0o644)) // #nosec G306 -- the anchors are public
	f.trust = filepath.Join(pub, "trust")
	f.writeTrust(t, f.r.Current)
	env := map[string]string{authorityclient.EnvURLs: f.node.URL, authorityclient.EnvAnchorsPath: anchors,
		authorityclient.EnvTrustPath: f.trust, authorityclient.EnvCredentialsDir: creds}
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	c, err := cfg.NewClient()
	require.NoError(t, err)
	f.live, err = authorityclient.NewLive(cfg)
	require.NoError(t, err)
	f.m = New(f.live, c, Signals{
		Rollback: func(id string) { f.signal("rollback " + id) },
		Refused:  func(r ac.Reason) { f.signal("refused " + string(r)) },
		Failure: func(class string, err error) {
			if class == ClassRead {
				f.signal(class) // its text is not fixed
				return
			}
			f.signal(class + " " + err.Error())
		},
	})
	f.m.now = func() time.Time { return time.Now().Add(time.Duration(f.offset.Load())) }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	nothing := func(string, error) {
		// The tests read the Live, not the poll's signals.
	}
	go func() {
		defer close(done)
		f.live.Poll(ctx, c, authorityclient.PollHooks{Failure: nothing, Refused: func(authorityclient.RefusalReason, uint64, uint64) {
			nothing("", nil)
		}, Halted: func() { nothing("", nil) }, Unreadable: func() { nothing("", nil) }, Ticked: func() { nothing("", nil) },
			Adopted: func(uint64, uint64) { nothing("", nil) }, Expired: func(uint64, uint64) { nothing("", nil) },
			Fenced: func(authorityclient.FenceReason) { nothing("", nil) }, Repinned: func(int) { nothing("", nil) }})
	}()
	t.Cleanup(func() { cancel(); <-done })
	f.follows(t, f.m.trusted)
}

// follows waits until the poll's next reads made ok true.
func (f *fixture) follows(t *testing.T, ok func() bool) {
	t.Helper()
	require.Eventually(t, func() bool { f.live.Nudge(); return ok() }, 15*time.Second, 10*time.Millisecond,
		"the poll never read the trust file")
}

func (f *fixture) writeTrust(t *testing.T, ds ...authoritytest.SignedDelegation) {
	t.Helper()
	var e ac.TrustEnvelope
	for _, d := range ds {
		e.Items = append(e.Items, d.Signed)
	}
	require.NoError(t, os.WriteFile(f.trust, e.Encode(), 0o644)) // #nosec G306 -- a trust file is public
}

func (f *fixture) signal(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signals = append(f.signals, s)
}

// route records the request and gives the path's own answer, or h's.
func (f *fixture) route(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.seen = append(f.seen, r.RequestURI)
		if own := f.answer[r.URL.Path]; own != nil {
			f.mu.Unlock()
			own(w, r)
			return
		}
		defer f.mu.Unlock()
		h(w, r)
	}
}

// serveList serves page n of f.pages after the last id of page n-1.
func (f *fixture) serveList(w http.ResponseWriter, r *http.Request) {
	page := ac.PendingHeads{}
	after := r.URL.Query().Get("after")
	for _, p := range f.pages {
		if after == "" {
			page = p
			break
		}
		if p.Next == after {
			after = ""
		}
	}
	if page.AccountIDs == nil {
		page.AccountIDs = []string{}
	}
	_, _ = w.Write(page.Encode())
}

func (f *fixture) serveHead(t *testing.T, w http.ResponseWriter, r *http.Request) {
	a := f.accounts[r.PathValue("id")]
	if a == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	st := a.Status()
	if change := f.status[a.ID]; change != nil {
		change(&st)
	}
	h := ac.Head{Status: f.r.SignStatus(t, st), DeviceStatus: []byte("unread")}
	if n := len(a.Bundles); n > 0 {
		h.LatestBundle = a.Bundles[n-1]
	}
	_, _ = w.Write(h.Encode())
}

func (f *fixture) serveHistory(w http.ResponseWriter, r *http.Request) {
	a := f.accounts[r.PathValue("id")]
	after, _ := strconv.Atoi(r.URL.Query().Get("after_seq"))
	rest := a.Bundles[after:]
	_, _ = w.Write(ac.History{AccountID: a.ID, Bundles: rest[:min(len(rest), ac.HistoryPage)]}.Encode())
}

// code answers status and nothing readable.
func code(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
}

func headPath(id string) string { return "/v1/accounts/" + id + "/head" }

// active is an account at sequence 1.
func (f *fixture) active(t *testing.T) *authoritytest.Account {
	t.Helper()
	a := f.r.NewAccount(t)
	a.Publish(t, a.EnrollNew(t))
	f.accounts[a.ID] = a
	return a
}

// pending is an account whose root is being replaced, at sequence 2.
func (f *fixture) pending(t *testing.T) *authoritytest.Account {
	t.Helper()
	a := f.active(t)
	a.Publish(t, a.ReplaceRoot(t))
	return a
}

// list makes ids the whole list, in the authority's order.
func (f *fixture) list(ids ...string) {
	slices.Sort(ids)
	f.pages = nil
	for page := range slices.Chunk(ids, ac.StatusBatch) {
		f.pages = append(f.pages, ac.PendingHeads{AccountIDs: page, Next: page[len(page)-1]})
	}
	if n := len(f.pages); n > 0 {
		f.pages[n-1].Next = ""
	}
}

// pass runs one Pass and returns the requests and the signals it made.
func (f *fixture) pass(t *testing.T) (seen, signals []string) {
	t.Helper()
	f.mu.Lock()
	f.seen, f.signals = nil, nil
	f.mu.Unlock()
	f.m.Pass(t.Context())
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen, f.signals
}

// answers is Lookup's answer for id.
func (f *fixture) answers(id string) Answer {
	_, a := f.m.Lookup(id)
	return a
}

// member asserts that id is a Member and returns its head.
func (f *fixture) member(t *testing.T, id string) Head {
	t.Helper()
	h, a := f.m.Lookup(id)
	require.Equal(t, Member, a)
	return h
}
