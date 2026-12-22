package startup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// renewalAuthority is a fake account authority on tlspin.ServerConfig. Its
// certificate and its GET /v1/signer answer can be switched while it runs.
// It signals each signer read it answers, and answers each POST
// /v1/transactions 503 and counts it, so a row it is sent stays pending. No
// operation signs in this slice, so the rows it is sent carry no cp_authz to
// read.
type renewalAuthority struct {
	srv   *httptest.Server
	reads chan struct{}

	mu     sync.Mutex
	cert   tls.Certificate
	signer []byte
	posts  int
}

func newRenewalAuthority(t *testing.T, key *ecdsa.PrivateKey) *renewalAuthority {
	t.Helper()
	a := &renewalAuthority{reads: make(chan struct{}, 64)}
	a.cert = mintServerCert(t, key)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/signer", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		body := a.signer
		a.mu.Unlock()
		select {
		case a.reads <- struct{}{}:
		default:
		}
		_, _ = w.Write(body)
	})
	mux.HandleFunc("POST /v1/transactions", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		a.posts++
		a.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	a.srv = httptest.NewUnstartedServer(mux)
	a.srv.TLS = tlspin.ServerConfig(a.cert)
	// The client names the server, so GetCertificate picks the key.
	a.srv.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		c := a.cert
		return &c, nil
	}
	a.srv.StartTLS()
	t.Cleanup(a.srv.Close)
	return a
}

func mintServerCert(t *testing.T, key *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	cert, err := tlspin.Mint(key, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	return cert
}

// runs makes the authority report sd as the delegation it has installed.
func (a *renewalAuthority) runs(t *testing.T, r *authoritytest.Realm, sd authoritytest.SignedDelegation) {
	t.Helper()
	body := ac.Signer{RealmID: r.ID, ProductRootGen: sd.D.ProductRootGen, DelegationSerial: sd.D.Serial,
		Reconciled: 1, PopulationDigest: make([]byte, 48), Role: "leader", RSKDigest: ac.KeyDigest(r.RSK.PublicKey()),
		DiskReady: 1, ArchiveOK: 1, ClockSynced: 1, SubmitLayouts: []string{"layout"},
		Trust: ac.TrustEnvelope{Items: [][]byte{sd.Signed}}.Encode()}.Encode()
	require.NotNil(t, body, "the fake signer encodes")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.signer = body
}

// presents restarts the authority on key: it presents that certificate from
// now on and drops every open connection, as a restart does.
func (a *renewalAuthority) presents(t *testing.T, key *ecdsa.PrivateKey) {
	t.Helper()
	cert := mintServerCert(t, key)
	a.mu.Lock()
	a.cert = cert
	a.mu.Unlock()
	a.srv.CloseClientConnections()
}

func (a *renewalAuthority) postCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.posts
}

// realmDir is a realm's files as renew lays them out: the anchors and the
// trust under public/, the control plane's keys under cp/.
type realmDir struct{ public, cp string }

func newRealmDir(t *testing.T, r *authoritytest.Realm) realmDir {
	t.Helper()
	root := t.TempDir()
	d := realmDir{public: filepath.Join(root, "public"), cp: filepath.Join(root, "cp")}
	require.NoError(t, os.Mkdir(d.public, 0o755)) // #nosec G301 -- the public files are public
	require.NoError(t, os.Mkdir(d.cp, 0o700))
	swapFile(t, d.public, "anchors", r.AnchorBytes, 0o644)
	d.swapTrust(t, r.Current)
	d.swapKey(t, "cak", r.CAK)
	d.swapKey(t, "cp-tls-key", r.CPTLS)
	return d
}

// swapFile moves b in as dir/name the way renew does: a new file beside the
// old one, then a rename over it, so a reader sees one file or the other.
func swapFile(t *testing.T, dir, name string, b []byte, mode os.FileMode) {
	t.Helper()
	tmp := filepath.Join(dir, "."+name+".new")
	require.NoError(t, os.WriteFile(tmp, b, 0o600))
	require.NoError(t, os.Chmod(tmp, mode))
	require.NoError(t, os.Rename(tmp, filepath.Join(dir, name)))
}

// swapTrust replaces the trust file with ds, in rising order.
func (d realmDir) swapTrust(t *testing.T, ds ...authoritytest.SignedDelegation) {
	t.Helper()
	items := make([][]byte, len(ds))
	for i, sd := range ds {
		items[i] = sd.Signed
	}
	b := ac.TrustEnvelope{Items: items}.Encode()
	require.NotNil(t, b)
	swapFile(t, d.public, "trust", b, 0o644)
}

// swapKey replaces the credential name with k.
func (d realmDir) swapKey(t *testing.T, name string, k *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	swapFile(t, d.cp, name, der, 0o400)
}

// renewal is a client launched as Start launches it, against a fake
// authority that runs the realm's first delegation, N.
type renewal struct {
	t      *testing.T
	r      *authoritytest.Realm
	n      authoritytest.SignedDelegation
	dir    realmDir
	auth   *renewalAuthority
	live   *authorityclient.Live
	events *recorder
	sink   *logSink
}

// newRenewal launches the client on db and waits for its first poll to
// adopt N. Credentials are read only on Linux.
func newRenewal(t *testing.T, db *sql.DB) *renewal {
	t.Helper()
	r := newRealm(t)
	rw := &renewal{t: t, r: r, n: r.Current, dir: newRealmDir(t, r), auth: newRenewalAuthority(t, r.TLSKey),
		events: &recorder{}}
	rw.auth.runs(t, r, r.Current)
	env := map[string]string{
		authorityclient.EnvURLs:           rw.auth.srv.URL,
		authorityclient.EnvAnchorsPath:    filepath.Join(rw.dir.public, "anchors"),
		authorityclient.EnvTrustPath:      filepath.Join(rw.dir.public, "trust"),
		authorityclient.EnvCredentialsDir: rw.dir.cp,
	}
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	log, sink := newLog()
	rw.sink = sink
	ctx, cancel := context.WithCancel(context.Background())
	live, wait, err := launch(ctx, cfg, db, rw.events, log)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })
	rw.live = live
	rw.logged("account authority delegation adopted", map[string]any{"gen": float64(0), "serial": float64(1)})
	rw.signsWith(r.CAK)
	return rw
}

// renew signs N+1 as renew does: a new CAK, and the authority's TLS key
// with its successor. opts adjust it further.
func (rw *renewal) renew(opts ...authoritytest.RealmOption) (next authoritytest.SignedDelegation, cak, tlsNext *ecdsa.PrivateKey) {
	rw.t.Helper()
	cak, tlsNext = newP384(rw.t), newP384(rw.t)
	base := func(d *ac.Delegation) {
		d.CAKPublicKeys = [][]byte{authoritytest.Point(cak)}
		d.AuthorityTLSKeys = [][]byte{authoritytest.Point(rw.r.TLSKey), authoritytest.Point(tlsNext)}
	}
	return rw.r.NextDelegation(rw.t, append([]authoritytest.RealmOption{base}, opts...)...), cak, tlsNext
}

func newP384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return k
}

// poll nudges the poll and waits until it has read the signer. A nudged
// poll starts no sooner than 5 s after the previous one, and the next
// unnudged one 25 s after, so a line found within logged's 15 s comes from
// this poll.
func (rw *renewal) poll() {
	rw.t.Helper()
	for len(rw.auth.reads) > 0 {
		<-rw.auth.reads
	}
	rw.live.Nudge()
	select {
	case <-rw.auth.reads:
	case <-time.After(20 * time.Second):
		rw.t.Fatal("the nudged poll never read the signer")
	}
}

// count is how many log lines have msg and every field in want.
func (rw *renewal) count(msg string, want map[string]any) int {
	n := 0
	for line := range strings.Lines(rw.sink.text()) {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil || m["msg"] != msg {
			continue
		}
		match := true
		for k, v := range want {
			match = match && m[k] == v
		}
		if match {
			n++
		}
	}
	return n
}

// logged waits for a line with msg and every field in want.
func (rw *renewal) logged(msg string, want map[string]any) {
	rw.t.Helper()
	require.Eventually(rw.t, func() bool { return rw.count(msg, want) > 0 }, 15*time.Second, 20*time.Millisecond,
		"no %q line with %v", msg, want)
}

// signsWith asserts that signing is open now, under k as its CAK.
func (rw *renewal) signsWith(k *ecdsa.PrivateKey) {
	rw.t.Helper()
	cfg, err := rw.live.Signing(time.Now())
	require.NoError(rw.t, err)
	got, ok := cfg.SigningCAK()
	require.True(rw.t, ok)
	assert.Equal(rw.t, authoritytest.Point(k), got)
}

// unreachableDB is a database the worker cannot reach: it logs its claim
// failures and sends nothing, which these tests do not need.
func unreachableDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	return db
}

func skipOffLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
}

// TestRenewalSwitchesTheCAKWhenTheAuthorityReportsIt renews the realm in
// renew's order while the authority still runs N, then restarts the
// authority on N+1. Signing follows the authority, not the files.
func TestRenewalSwitchesTheCAKWhenTheAuthorityReportsIt(t *testing.T) {
	skipOffLinux(t)
	rw := newRenewal(t, unreachableDB(t))
	next, cak, _ := rw.renew()
	rw.dir.swapTrust(t, rw.n, next)
	rw.dir.swapKey(t, "cak", cak)

	// 1. The authority still runs N. The poll reads N+1 from the file and
	// pins its TLS points, and signing stays on N's CAK.
	rw.poll()
	rw.logged("account authority TLS points changed", map[string]any{"points": float64(2)})
	// Mutation: in apply, open the fence on the file's candidate without an
	// observation, and this signs under N+1's CAK.
	rw.signsWith(rw.r.CAK)

	// 2. The authority restarts on N+1, and the next poll switches.
	rw.auth.runs(t, rw.r, next)
	rw.poll()
	rw.logged("account authority delegation adopted", map[string]any{"gen": float64(0), "serial": float64(2)})
	rw.signsWith(cak)
	assert.Empty(t, rw.events.all(), "a renewal raises no event")
}

// TestRotateTLSRepins renews with --rotate-tls: the authority restarts on
// N+1 and presents the successor key N+1 lists, which the client does not
// pin yet. One poll re-pins from the file and reads the signer again.
func TestRotateTLSRepins(t *testing.T) {
	skipOffLinux(t)
	rw := newRenewal(t, unreachableDB(t))
	next, cak, tlsNext := rw.renew()
	rw.dir.swapTrust(t, rw.n, next)
	rw.dir.swapKey(t, "cak", cak)
	rw.auth.presents(t, tlsNext)
	rw.auth.runs(t, rw.r, next)

	// The poll's first signer read fails its certificate check and never
	// reaches the handler, so the read poll waits for is the second one.
	// Mutation: drop the second read, and no read reaches the handler until
	// a later poll.
	rw.poll()
	rw.logged("account authority delegation adopted", map[string]any{"gen": float64(0), "serial": float64(2)})
	rw.signsWith(cak)
	assert.Equal(t, 1, rw.count("account authority TLS points changed", map[string]any{"points": float64(2)}))
	assert.Zero(t, rw.count("account authority poll failure", map[string]any{"failure_class": "authority_poll_signer"}),
		"the same poll reached the signer after it re-pinned")
}

// TestMidSwapRaisesNoEvent polls after renew has moved the trust file and
// before it has moved the CAK. The poll reads the CAK again after
// confirmDelay (2 s); the swap finishes inside that wait, so nothing is
// refused.
func TestMidSwapRaisesNoEvent(t *testing.T) {
	skipOffLinux(t)
	rw := newRenewal(t, unreachableDB(t))
	next, cak, _ := rw.renew()
	rw.dir.swapTrust(t, rw.n, next)

	rw.poll()
	// The poll reads the old CAK a few milliseconds after its signer read,
	// and again 2 s after that. Swapping 1 s after the signer read lands
	// between the two with a second's margin on each side. A machine slow
	// enough to miss the first read would only make the poll read the new
	// CAK at once, which raises no event either.
	time.Sleep(time.Second)
	rw.dir.swapKey(t, "cak", cak)
	rw.logged("account authority TLS points changed", map[string]any{"points": float64(2)})
	// Mutation: refuse cak_unlisted without reading the CAK again, and the
	// refusal is logged and emitted.
	assert.Zero(t, rw.count("account authority delegation refused", nil))
	assert.Empty(t, rw.events.all())
	rw.signsWith(rw.r.CAK)

	// Control: the CAK read again is the one N+1 signs with once the
	// authority runs it.
	rw.auth.runs(t, rw.r, next)
	rw.poll()
	rw.logged("account authority delegation adopted", map[string]any{"gen": float64(0), "serial": float64(2)})
	rw.signsWith(cak)
}

// TestRefusedDelegationStopsSigningWhenReported renews to an N+1 that grants
// enroll_existing. The refusal is reported once, signing stays open while
// the authority runs N and closes once it runs N+1, and the worker still
// sends a stored row.
func TestRefusedDelegationStopsSigningWhenReported(t *testing.T) {
	skipOffLinux(t)
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	truncate := func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		require.NoError(t, err)
	}
	truncate()
	t.Cleanup(truncate)

	rw := newRenewal(t, db)
	next, cak, _ := rw.renew(func(d *ac.Delegation) { d.Scope = append(slices.Clone(d.Scope), ac.OpEnrollExisting) })
	rw.dir.swapTrust(t, rw.n, next)
	rw.dir.swapKey(t, "cak", cak)

	rw.poll()
	rw.logged("account authority delegation refused",
		map[string]any{"reason": "enroll_existing", "gen": float64(0), "serial": float64(2)})
	rw.signsWith(rw.r.CAK) // the authority still runs N, which it still accepts
	rw.poll()              // the same file again: reported once per cause

	rw.auth.runs(t, rw.r, next)
	rw.poll()
	rw.logged("account authority signing fenced", map[string]any{"fence": "refused"})
	_, err := rw.live.Signing(time.Now())
	var fenced *authorityclient.FencedError
	require.ErrorAs(t, err, &fenced)
	assert.Equal(t, authorityclient.FenceRefused, fenced.Reason)
	assert.Equal(t, []securityevent.Event{{
		EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonAuthorityDelegationRefused,
	}}, rw.events.all(), "one event for the refusal, with no evidence reference")

	// The worker is not stopped: it still sends a stored row, which stays
	// pending on the authority's 503.
	key := storeRow(t, db)
	require.Eventually(t, func() bool { return rw.auth.postCount() > 0 }, 20*time.Second, 20*time.Millisecond)
	var state string
	require.NoError(t, db.QueryRowContext(t.Context(),
		`SELECT state FROM authority_outbox WHERE account_id = $1 AND request_id = $2`,
		key.AccountID, key.RequestID).Scan(&state))
	assert.Equal(t, string(outbox.StatePending), state)
}
