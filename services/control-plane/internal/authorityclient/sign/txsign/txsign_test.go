package txsign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/authz"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/cak"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The ops an `intent` and a `device-intent` may carry, as the contract
// lists them.
var (
	publishedOps = []string{ac.OpCancelPending, ac.OpEnrollExisting, ac.OpEnrollNew, ac.OpErase, ac.OpRecover,
		ac.OpReplaceRoot, ac.OpRevokeRoot, ac.OpRotateEK, ac.OpRotateRoot, ac.OpSuspend, ac.OpUnsuspend}
	deviceOps = []string{ac.OpAddDevice, ac.OpBindRecovery, ac.OpCancelRecoveryBind, ac.OpEnrollExisting,
		ac.OpEnrollNew, ac.OpRecover, ac.OpReplaceRoot, ac.OpRotateDKX, ac.OpRotateEK, ac.OpRotateRoot, ac.OpUnsuspend}
)

// countingKey is the CAK with a count of its signatures.
type countingKey struct {
	k *cak.Key
	n int
}

func (c *countingKey) Sign(msg []byte) ([]byte, error) { c.n++; return c.k.Sign(msg) }

// useKey makes keyFor return a fresh CAK for the test, and returns it.
func useKey(t *testing.T) *countingKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	k, err := cak.New(priv)
	require.NoError(t, err)
	c := &countingKey{k: k}
	prev := keyFor
	keyFor = func(*authorityclient.Config) (authz.Signer, error) { return c, nil }
	t.Cleanup(func() { keyFor = prev })
	return c
}

// enableForTest is the test seam: it enables op with pre for the test, and
// counts pre's runs.
func enableForTest(t *testing.T, op string, pre precondition) *int {
	t.Helper()
	runs := new(int)
	_, had := preconditions[op]
	require.False(t, had, "op %s is already enabled", op)
	preconditions[op] = func(ctx context.Context, tx *sql.Tx, req *Request) error {
		*runs++
		if pre == nil {
			return nil
		}
		return pre(ctx, tx, req)
	}
	t.Cleanup(func() { delete(preconditions, op) })
	return runs
}

// authority is a fake account authority. It answers GET /v1/signer as the
// node that runs the delegation it was last told to, over the realm's
// authority TLS key, and counts the reads.
type authority struct {
	url   string
	reads atomic.Int64
	mu    sync.Mutex
	body  []byte
}

func newAuthority(t *testing.T, r *authoritytest.Realm) *authority {
	t.Helper()
	cert, err := tlspin.Mint(r.TLSKey, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	a := &authority{}
	a.run(t, r, r.Current)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a.reads.Add(1)
		a.mu.Lock()
		body := a.body
		a.mu.Unlock()
		_, _ = w.Write(body)
	}))
	srv.TLS = tlspin.ServerConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	a.url = srv.URL
	return a
}

// run makes the authority report sd as the delegation it runs.
func (a *authority) run(t *testing.T, r *authoritytest.Realm, sd authoritytest.SignedDelegation) {
	t.Helper()
	body := ac.Signer{RealmID: r.ID, ProductRootGen: sd.D.ProductRootGen, DelegationSerial: sd.D.Serial,
		Reconciled: 1, PopulationDigest: make([]byte, 48), Role: "leader", RSKDigest: ac.KeyDigest(r.RSK.PublicKey()),
		DiskReady: 1, ArchiveOK: 1, ClockSynced: 1, SubmitLayouts: []string{"layout"},
		Trust: ac.TrustEnvelope{Items: [][]byte{sd.Signed}}.Encode()}.Encode()
	require.NotNil(t, body, "the fake signer encodes")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.body = body
}

// client is the authority client as the server loads it: a realm the client
// accepts, its files and credentials on disk, a fake authority, and the
// Live. The Live is at boot until poll runs.
type client struct {
	r     *authoritytest.Realm
	auth  *authority
	live  *authorityclient.Live
	creds string
	trust string
	// startPoll runs the Live's poll until the test ends.
	startPoll func()
}

// newClient loads a realm through LoadConfig. Credentials are read only on
// Linux.
func newClient(t *testing.T) *client {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	r := authoritytest.NewRealm(t, func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	})
	c := &client{r: r, auth: newAuthority(t, r), creds: t.TempDir()}
	require.NoError(t, os.Chmod(c.creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	writeKey(t, c.creds, "cak", r.CAK)
	writeKey(t, c.creds, "cp-tls-key", r.CPTLS)
	pub := t.TempDir()
	anchors := filepath.Join(pub, "anchors")
	require.NoError(t, os.WriteFile(anchors, r.AnchorBytes, 0o644)) // #nosec G306 -- the anchors are public
	c.trust = filepath.Join(pub, "trust")
	c.writeTrust(t, r.Current)
	env := map[string]string{
		authorityclient.EnvURLs:           c.auth.url,
		authorityclient.EnvAnchorsPath:    anchors,
		authorityclient.EnvTrustPath:      c.trust,
		authorityclient.EnvCredentialsDir: c.creds,
	}
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	c.live, err = authorityclient.NewLive(cfg)
	require.NoError(t, err)
	poster, err := cfg.NewClient()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.startPoll = func() {
		go func() { defer close(done); c.live.Poll(ctx, poster, quietHooks(t)) }()
		t.Cleanup(func() { cancel(); <-done })
	}
	return c
}

// writeTrust replaces the trust file with ds, as renew does.
func (c *client) writeTrust(t *testing.T, ds ...authoritytest.SignedDelegation) {
	t.Helper()
	items := make([][]byte, 0, len(ds))
	for _, d := range ds {
		items = append(items, d.Signed)
	}
	b := ac.TrustEnvelope{Items: items}.Encode()
	require.NotNil(t, b)
	require.NoError(t, os.WriteFile(c.trust, b, 0o644)) // #nosec G306 -- a trust file is public
}

// open starts the poll and waits until signing opens.
func (c *client) open(t *testing.T) *client {
	t.Helper()
	c.startPoll()
	c.fencedUntil(t, "")
	return c
}

// fencedUntil waits until Signing gives the fence reason want, or opens
// when want is "".
func (c *client) fencedUntil(t *testing.T, want authorityclient.FenceReason) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, err := c.live.Signing(time.Now())
		var fe *authorityclient.FencedError
		if want == "" {
			return err == nil
		}
		return errors.As(err, &fe) && fe.Reason == want
	}, 15*time.Second, 10*time.Millisecond, "signing never reached %q", want)
}

// quietHooks logs each poll signal and asserts nothing.
func quietHooks(t *testing.T) authorityclient.PollHooks {
	return authorityclient.PollHooks{
		Refused:    func(why authorityclient.RefusalReason, _, _ uint64) { t.Log("refused", why) },
		Halted:     func() { t.Log("halted") },
		Failure:    func(class string, err error) { t.Log("poll failure", class, err) },
		Adopted:    func(gen, serial uint64) { t.Log("adopted", gen, serial) },
		Fenced:     func(f authorityclient.FenceReason) { t.Log("fenced", f) },
		Repinned:   func(n int) { t.Log("repinned", n) },
		Expired:    func(gen, serial uint64) { t.Log("expired", gen, serial) },
		Unreadable: func() { t.Log("trust unreadable") },
	}
}

// writeKey stores k as dir/name, a 0400 PKCS#8 credential, replacing any
// file already there.
func writeKey(t *testing.T, dir, name string, k *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	p := filepath.Join(dir, name)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		require.NoError(t, err)
	}
	require.NoError(t, os.WriteFile(p, der, 0o600))
	require.NoError(t, os.Chmod(p, 0o400))
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

func intentOf(t *testing.T, realm, account, requestID, op string, expiresAtMs uint64) []byte {
	t.Helper()
	b := ac.Intent{RealmID: realm, AccountID: account, RequestID: requestID, Op: op, ExpiresAtMs: expiresAtMs}.Encode()
	require.NotNil(t, b, "the test intent must encode")
	return b
}

// submitReq is a request for op in c's realm by a fresh account.
func submitReq(t *testing.T, c *client, op string) Request {
	t.Helper()
	account := uuid.NewString()
	return Request{Live: c.live, UserID: account, Actor: ac.ActorUser, Lane: send.LaneMain, AssertedAt: time.Now(),
		Submit: &ac.Submit{Intent: intentOf(t, c.r.ID, account, uuid.NewString(), op, 1)}}
}

func deviceReq(t *testing.T, c *client, account, op string) Request {
	t.Helper()
	di := ac.DeviceIntent{RealmID: c.r.ID, AccountID: account, RequestID: uuid.NewString(), Op: op,
		Salt: randBytes(t, 32)}.Encode()
	require.NotNil(t, di, "the test device intent must encode")
	return Request{Live: c.live, UserID: account, Actor: ac.ActorUser, Lane: send.LaneMain, AssertedAt: time.Now(),
		DeviceSubmit: &ac.DeviceSubmit{DeviceIntent: di}}
}

func TestEveryRealOpIsNotEnabled(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	for _, op := range publishedOps {
		if op == ac.OpRecover {
			continue
		}
		t.Run("intent "+op, func(t *testing.T) {
			_, err := TxSign(t.Context(), nil, submitReq(t, c, op))
			require.ErrorIs(t, err, ErrOpNotEnabled)
		})
	}
	for _, op := range deviceOps {
		if op == ac.OpRecover {
			continue
		}
		t.Run("device-intent "+op, func(t *testing.T) {
			_, err := TxSign(t.Context(), nil, deviceReq(t, c, uuid.NewString(), op))
			require.ErrorIs(t, err, ErrOpNotEnabled)
		})
	}
	assert.Zero(t, key.n)
}

// TestTxSignRefusesWhileFenced asks the real Live on every call: a Live at
// boot refuses, an open one passes the fence, and one the authority moved to
// a refused delegation refuses again.
func TestTxSignRefusesWhileFenced(t *testing.T) {
	c := newClient(t)
	key := useKey(t)
	_, err := TxSign(t.Context(), nil, submitReq(t, c, ac.OpSuspend))
	require.ErrorIs(t, err, authorityclient.ErrSigningFenced, "nothing signs before the first observation")
	var fe *authorityclient.FencedError
	require.ErrorAs(t, err, &fe)
	assert.Equal(t, authorityclient.FenceBoot, fe.Reason)

	c.open(t)
	_, err = TxSign(t.Context(), nil, submitReq(t, c, ac.OpSuspend))
	require.ErrorIs(t, err, ErrOpNotEnabled, "control: an open fence lets the request reach the table")

	// Renew wrote N+1, which grants enroll_existing, and the authority runs
	// it. Mutation: take the Config from Live once, not per call.
	n := c.r.Current
	refused := c.r.NextDelegation(t, authoritytest.WithScope(ac.OpEnrollExisting))
	c.writeTrust(t, n, refused)
	c.auth.run(t, c.r, refused)
	c.live.Nudge()
	c.fencedUntil(t, authorityclient.FenceRefused)
	_, err = TxSign(t.Context(), nil, submitReq(t, c, ac.OpSuspend))
	require.ErrorIs(t, err, authorityclient.ErrSigningFenced)
	require.ErrorAs(t, err, &fe)
	assert.Equal(t, authorityclient.FenceRefused, fe.Reason)
	assert.Zero(t, key.n)
}

// A signing call that cannot read the CAK asks the poll to run at once too,
// so the poll reads the CAK again.
func TestTxSignNudgesOnACAKThatCannotBeRead(t *testing.T) {
	c := newClient(t).open(t)
	req := submitReq(t, c, ac.OpSuspend)
	cfg, err := c.live.Signing(req.AssertedAt)
	require.NoError(t, err)
	p, err := parse(&req)
	require.NoError(t, err)
	// #nosec G302 -- widened on purpose, so the credential rule refuses the key
	require.NoError(t, os.Chmod(filepath.Join(c.creds, "cak"), 0o644))
	before := c.auth.reads.Load()

	// Mutation: nudge only on ErrKeyChanged.
	_, err = signBody(&req, cfg, p)
	require.Error(t, err)
	require.NotErrorIs(t, err, cak.ErrKeyChanged, "the key was not read")
	require.Eventually(t, func() bool { return c.auth.reads.Load() > before }, 15*time.Second, 50*time.Millisecond,
		"the nudge ran a poll before the interval")
}

// A signing call that finds the CAK on disk changed asks the poll to run at
// once: the authority sees a read well before the 25 s interval.
func TestTxSignNudgesOnKeyChange(t *testing.T) {
	c := newClient(t).open(t)
	req := submitReq(t, c, ac.OpSuspend)
	cfg, err := c.live.Signing(req.AssertedAt)
	require.NoError(t, err)
	p, err := parse(&req)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	writeKey(t, c.creds, "cak", other)
	before := c.auth.reads.Load()

	// Mutation: drop the nudge.
	_, err = signBody(&req, cfg, p)
	require.ErrorIs(t, err, cak.ErrKeyChanged)
	require.Eventually(t, func() bool { return c.auth.reads.Load() > before }, 15*time.Second, 50*time.Millisecond,
		"the nudge ran a poll before the interval")
}

// TestGenericRefusalsComeFirst enables every op, so each refusal below is
// the generic rule and not the empty table.
func TestAnotherAccountIsRefusedBeforeSigning(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	enableForTest(t, ac.OpSuspend, nil)
	enableForTest(t, ac.OpCancelRecoveryBind, nil)
	for name, userID := range map[string]string{
		"another user": uuid.NewString(),
		"no user":      "",
		"not a uuid":   "user-1",
	} {
		req := submitReq(t, c, ac.OpSuspend)
		req.UserID = userID
		_, err := TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrAccount, name)
		dreq := deviceReq(t, c, uuid.NewString(), ac.OpCancelRecoveryBind)
		dreq.UserID = userID
		_, err = TxSign(t.Context(), nil, dreq)
		require.ErrorIs(t, err, ErrAccount, name)
	}
	assert.Zero(t, key.n)
}

func TestAPreconditionCannotMakeEvidenceOperatorAssisted(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	req := submitReq(t, c, ac.OpSuspend)
	cfg, err := c.live.Signing(req.AssertedAt)
	require.NoError(t, err)
	p, err := parse(&req)
	require.NoError(t, err)
	req.Evidence.OperatorAssisted = 1 // as a faulty precondition would leave it
	_, err = signBody(&req, cfg, p)
	require.ErrorIs(t, err, ErrOperatorAssisted)
	assert.Zero(t, key.n, "nothing was signed")
}

func TestGenericRefusalsComeFirst(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	for _, op := range []string{ac.OpCancelPending, ac.OpCancelRecoveryBind, ac.OpRecover, ac.OpSuspend} {
		enableForTest(t, op, nil)
	}

	t.Run("actor", func(t *testing.T) {
		for _, actor := range []string{ac.ActorOperator, ac.ActorRestore, ""} {
			req := submitReq(t, c, ac.OpSuspend)
			req.Actor = actor
			_, err := TxSign(t.Context(), nil, req)
			require.ErrorIs(t, err, ErrActor, "actor %q", actor)
		}
	})
	t.Run("operator_assisted evidence", func(t *testing.T) {
		for _, bit := range []uint64{1, 2} {
			req := submitReq(t, c, ac.OpSuspend)
			req.Evidence.OperatorAssisted = bit
			_, err := TxSign(t.Context(), nil, req)
			require.ErrorIs(t, err, ErrOperatorAssisted, "operator_assisted %d", bit)

			req = deviceReq(t, c, uuid.NewString(), ac.OpCancelRecoveryBind)
			req.Evidence.OperatorAssisted = bit
			_, err = TxSign(t.Context(), nil, req)
			require.ErrorIs(t, err, ErrOperatorAssisted, "operator_assisted %d on a device request", bit)
		}
	})
	t.Run("recover", func(t *testing.T) {
		_, err := TxSign(t.Context(), nil, submitReq(t, c, ac.OpRecover))
		require.ErrorIs(t, err, ErrRecover)
		_, err = TxSign(t.Context(), nil, deviceReq(t, c, uuid.NewString(), ac.OpRecover))
		require.ErrorIs(t, err, ErrRecover)
	})
	t.Run("cancel_pending with sig_recovery", func(t *testing.T) {
		req := submitReq(t, c, ac.OpCancelPending)
		req.Submit.SigRecovery = randBytes(t, 96)
		_, err := TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrRecoveryCancel)
	})
	t.Run("cancel_recovery_bind with sig_recovery", func(t *testing.T) {
		req := deviceReq(t, c, uuid.NewString(), ac.OpCancelRecoveryBind)
		req.DeviceSubmit.SigRecovery = randBytes(t, 96)
		_, err := TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrRecoveryCancel)

		req = deviceReq(t, c, uuid.NewString(), ac.OpCancelRecoveryBind)
		req.DeviceSubmit.SigRecoveryPrior = randBytes(t, 96)
		_, err = TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrRecoveryCancel)
	})
	assert.Zero(t, key.n)
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	enableForTest(t, ac.OpSuspend, nil)

	req := submitReq(t, c, ac.OpSuspend)
	req.Live = nil
	_, err := TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, cak.ErrNoConfig)

	_, err = TxSign(t.Context(), nil, Request{Live: c.live, Actor: ac.ActorUser, AssertedAt: time.Now()})
	require.ErrorIs(t, err, ErrBody, "no body")

	req = submitReq(t, c, ac.OpSuspend)
	req.DeviceSubmit = deviceReq(t, c, uuid.NewString(), ac.OpAddDevice).DeviceSubmit
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrBody, "two bodies")

	req = submitReq(t, c, ac.OpSuspend)
	req.Submit.CPAuthz = []byte("pre-signed")
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrBody, "a body that already carries an authorization")

	req = submitReq(t, c, ac.OpSuspend)
	req.Submit.Intent = []byte("not an intent")
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrBody)

	req = submitReq(t, c, ac.OpSuspend)
	req.Submit.Intent = intentOf(t, uuid.NewString(), req.UserID, uuid.NewString(), ac.OpSuspend, 1)
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrRealm)

	assert.Zero(t, key.n)
}
