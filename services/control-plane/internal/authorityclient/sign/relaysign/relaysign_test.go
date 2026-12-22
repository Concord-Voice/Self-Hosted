package relaysign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/authz"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/cak"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The ops an `intent` may carry, as the contract lists them.
var publishedOps = []string{ac.OpCancelPending, ac.OpEnrollExisting, ac.OpEnrollNew, ac.OpErase, ac.OpRecover,
	ac.OpReplaceRoot, ac.OpRevokeRoot, ac.OpRotateEK, ac.OpRotateRoot, ac.OpSuspend, ac.OpUnsuspend}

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

// client is the authority client as the server loads it, against a fake
// authority that answers GET /v1/signer for the realm's current delegation
// and counts the reads. Its Live is at boot until open runs.
type client struct {
	r     *authoritytest.Realm
	live  *authorityclient.Live
	creds string
	reads *atomic.Int64
	poll  func()
}

// newClient loads a realm the client accepts through LoadConfig.
// Credentials are read only on Linux.
func newClient(t *testing.T) *client {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	r := authoritytest.NewRealm(t, func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	})
	c := &client{r: r, creds: t.TempDir(), reads: new(atomic.Int64)}
	require.NoError(t, os.Chmod(c.creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	writeKey(t, c.creds, "cak", r.CAK)
	writeKey(t, c.creds, "cp-tls-key", r.CPTLS)
	pub := t.TempDir()
	public := func(name string, b []byte) string {
		p := filepath.Join(pub, name)
		require.NoError(t, os.WriteFile(p, b, 0o644)) // #nosec G306 -- a trust file is public
		return p
	}
	trust := ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()
	require.NotNil(t, trust)
	env := map[string]string{
		authorityclient.EnvURLs:           fakeAuthority(t, r, c.reads),
		authorityclient.EnvAnchorsPath:    public("anchors", r.AnchorBytes),
		authorityclient.EnvTrustPath:      public("trust", trust),
		authorityclient.EnvCredentialsDir: c.creds,
	}
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	c.live, err = authorityclient.NewLive(cfg)
	require.NoError(t, err)
	poster, err := cfg.NewClient()
	require.NoError(t, err)
	c.poll = func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); c.live.Poll(ctx, poster, quietHooks(t)) }()
		t.Cleanup(func() { cancel(); <-done })
	}
	return c
}

// open starts the poll and waits until signing opens.
func (c *client) open(t *testing.T) *client {
	t.Helper()
	c.poll()
	require.Eventually(t, func() bool { _, err := c.live.Signing(time.Now()); return err == nil },
		15*time.Second, 10*time.Millisecond, "signing never opened")
	return c
}

// fakeAuthority answers GET /v1/signer as an authority that runs r's
// current delegation, over r's authority TLS key, and returns its URL.
func fakeAuthority(t *testing.T, r *authoritytest.Realm, reads *atomic.Int64) string {
	t.Helper()
	cert, err := tlspin.Mint(r.TLSKey, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	body := ac.Signer{RealmID: r.ID, ProductRootGen: r.Current.D.ProductRootGen, DelegationSerial: r.Current.D.Serial,
		Reconciled: 1, PopulationDigest: make([]byte, 48), Role: "leader", RSKDigest: ac.KeyDigest(r.RSK.PublicKey()),
		DiskReady: 1, ArchiveOK: 1, ClockSynced: 1, SubmitLayouts: []string{"layout"},
		Trust: ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()}.Encode()
	require.NotNil(t, body, "the fake signer encodes")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		_, _ = w.Write(body)
	}))
	srv.TLS = tlspin.ServerConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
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

func intentFor(t *testing.T, realm, op string) []byte {
	t.Helper()
	b := ac.Intent{RealmID: realm, AccountID: uuid.NewString(), RequestID: uuid.NewString(),
		Op: op, ExpiresAtMs: 1}.Encode()
	require.NotNil(t, b, "the test intent must encode")
	return b
}

func relayFor(t *testing.T, intent []byte) []byte {
	t.Helper()
	sig := make([]byte, 96)
	_, err := rand.Read(sig)
	require.NoError(t, err)
	b := ac.Relay{Intent: intent, SigCurrentRoot: sig}.Encode()
	require.NotNil(t, b)
	return b
}

func TestRelayCancelSignAcceptsCancelPending(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	intent := intentFor(t, c.r.ID, ac.OpCancelPending)
	relayed := relayFor(t, intent)
	received := time.Now()

	body, err := RelayCancelSign(c.live, relayed, received)
	require.NoError(t, err)
	require.Equal(t, 1, key.n)

	sub, err := ac.DecodeSubmit(body)
	require.NoError(t, err)
	r, err := ac.DecodeRelay(relayed)
	require.NoError(t, err)
	assert.Equal(t, intent, sub.Intent)
	assert.Equal(t, r.SigCurrentRoot, sub.SigCurrentRoot)
	assert.Empty(t, sub.SigRecovery)

	// The signature verifies under the CAK over exactly the cp-authz bytes.
	assert.True(t, ac.VerifyP384(key.k.PublicKey(), sub.CPAuthz, sub.CPAuthzSig))

	in, err := ac.DecodeIntent(intent)
	require.NoError(t, err)
	a, err := ac.DecodeCPAuthz(sub.CPAuthz)
	require.NoError(t, err)
	assert.Equal(t, ac.CPAuthz{RealmID: c.r.ID, AccountID: in.AccountID, RequestID: in.RequestID,
		IntentDigest: ac.Digest(intent), Actor: ac.ActorUser, AssertedAtMs: uint64(received.UnixMilli()), // #nosec G115 -- the time now is after 1970
		EvidenceDigest: ac.Digest(sub.CPEvidence)}, a)

	// The constant evidence: no factors, every bit 0, no epoch, a salt.
	ev, err := ac.DecodeCPEvidence(sub.CPEvidence)
	require.NoError(t, err)
	assert.Equal(t, in.RequestID, ev.RequestID)
	assert.Empty(t, ev.Factors)
	assert.Zero(t, ev.MFAEnrolled+ev.PasswordLogin+ev.RecoveryWindowClear+ev.OperatorAssisted)
	assert.Empty(t, ev.CredentialEpochDigest)
	assert.Len(t, ev.EvidenceSalt, 32)

	// A second signing of the same relay draws a fresh salt.
	again, err := RelayCancelSign(c.live, relayed, received)
	require.NoError(t, err)
	sub2, err := ac.DecodeSubmit(again)
	require.NoError(t, err)
	ev2, err := ac.DecodeCPEvidence(sub2.CPEvidence)
	require.NoError(t, err)
	assert.NotEqual(t, ev.EvidenceSalt, ev2.EvidenceSalt)
}

// The relay signs with the real CAK the open Live names.
func TestRelayCancelSignSignsWithTheIssuedCAK(t *testing.T) {
	c := newClient(t).open(t)
	body, err := RelayCancelSign(c.live, relayFor(t, intentFor(t, c.r.ID, ac.OpCancelPending)), time.Now())
	require.NoError(t, err)
	sub, err := ac.DecodeSubmit(body)
	require.NoError(t, err)
	assert.True(t, ac.VerifyP384(authoritytest.Point(c.r.CAK), sub.CPAuthz, sub.CPAuthzSig))
}

func TestRelayCancelSignRefusesWhileFenced(t *testing.T) {
	c := newClient(t)
	key := useKey(t)
	relayed := relayFor(t, intentFor(t, c.r.ID, ac.OpCancelPending))
	_, err := RelayCancelSign(c.live, relayed, time.Now())
	require.ErrorIs(t, err, authorityclient.ErrSigningFenced, "nothing signs before the first observation")
	var fe *authorityclient.FencedError
	require.ErrorAs(t, err, &fe)
	assert.Equal(t, authorityclient.FenceBoot, fe.Reason)
	assert.Zero(t, key.n)

	c.open(t)
	_, err = RelayCancelSign(c.live, relayed, time.Now())
	require.NoError(t, err, "control: the same relay signs once the fence is open")
	assert.Equal(t, 1, key.n)
}

// A relay that cannot read the CAK asks the poll to run at once too, so the
// poll reads the CAK again.
func TestRelayCancelSignNudgesOnACAKThatCannotBeRead(t *testing.T) {
	c := newClient(t).open(t)
	// #nosec G302 -- widened on purpose, so the credential rule refuses the key
	require.NoError(t, os.Chmod(filepath.Join(c.creds, "cak"), 0o644))
	before := c.reads.Load()

	// Mutation: nudge only on ErrKeyChanged.
	_, err := RelayCancelSign(c.live, relayFor(t, intentFor(t, c.r.ID, ac.OpCancelPending)), time.Now())
	require.Error(t, err)
	require.NotErrorIs(t, err, cak.ErrKeyChanged, "the key was not read")
	require.Eventually(t, func() bool { return c.reads.Load() > before }, 15*time.Second, 50*time.Millisecond,
		"the nudge ran a poll before the interval")
}

// A relay that finds the CAK on disk changed asks the poll to run at once:
// the authority sees a read well before the 25 s interval.
func TestRelayCancelSignNudgesOnKeyChange(t *testing.T) {
	c := newClient(t).open(t)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	writeKey(t, c.creds, "cak", other)
	before := c.reads.Load()

	// Mutation: drop the nudge.
	_, err = RelayCancelSign(c.live, relayFor(t, intentFor(t, c.r.ID, ac.OpCancelPending)), time.Now())
	require.ErrorIs(t, err, cak.ErrKeyChanged)
	require.Eventually(t, func() bool { return c.reads.Load() > before }, 15*time.Second, 50*time.Millisecond,
		"the nudge ran a poll before the interval")
}

func TestRelayCancelSignRefusesEveryOtherOp(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	for _, op := range publishedOps {
		if op == ac.OpCancelPending {
			continue
		}
		t.Run(op, func(t *testing.T) {
			_, err := RelayCancelSign(c.live, relayFor(t, intentFor(t, c.r.ID, op)), time.Now())
			require.ErrorIs(t, err, ErrNotCancel)
		})
	}
	assert.Zero(t, key.n, "nothing is signed for a refused op")
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

// A relay must carry exactly one canceller form: sig_current_root alone, or
// the legacy PoP signature with its SPKI. No form, half the legacy pair, or
// both forms is malformed, and nothing is signed.
func TestRelayCancelSignRequiresExactlyOneCancellerForm(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)
	intent := intentFor(t, c.r.ID, ac.OpCancelPending)
	root, pop, spki := randBytes(t, 96), randBytes(t, 512), authoritytest.FakeEKSPKI(t)
	for name, r := range map[string]ac.Relay{
		"no signature":             {Intent: intent},
		"legacy signature alone":   {Intent: intent, LegacyPopSig: pop},
		"legacy SPKI alone":        {Intent: intent, LegacySPKI: spki},
		"root and the legacy pair": {Intent: intent, SigCurrentRoot: root, LegacyPopSig: pop, LegacySPKI: spki},
		"root and a legacy half":   {Intent: intent, SigCurrentRoot: root, LegacySPKI: spki},
	} {
		t.Run(name, func(t *testing.T) {
			b := r.Encode()
			require.NotNil(t, b, "the relay encodes; only the form rule refuses it")
			_, err := RelayCancelSign(c.live, b, time.Now())
			require.ErrorIs(t, err, ErrMalformed)
		})
	}
	assert.Zero(t, key.n, "nothing is signed for a refused form")

	for name, r := range map[string]ac.Relay{
		"sig_current_root":    {Intent: intent, SigCurrentRoot: root},
		"the legacy PoP pair": {Intent: intent, LegacyPopSig: pop, LegacySPKI: spki},
	} {
		t.Run(name, func(t *testing.T) {
			b := r.Encode()
			require.NotNil(t, b)
			body, err := RelayCancelSign(c.live, b, time.Now())
			require.NoError(t, err)
			sub, err := ac.DecodeSubmit(body)
			require.NoError(t, err)
			assert.Equal(t, r.SigCurrentRoot, sub.SigCurrentRoot)
			assert.Equal(t, r.LegacyPopSig, sub.LegacyPopSig)
			assert.Equal(t, r.LegacySPKI, sub.LegacySPKI)
			assert.True(t, ac.VerifyP384(key.k.PublicKey(), sub.CPAuthz, sub.CPAuthzSig))
		})
	}
	assert.Equal(t, 2, key.n, "each valid form is signed once")
}

func TestRelayCancelSignRefusesBadInput(t *testing.T) {
	c := newClient(t).open(t)
	key := useKey(t)

	_, err := RelayCancelSign(nil, relayFor(t, intentFor(t, c.r.ID, ac.OpCancelPending)), time.Now())
	require.ErrorIs(t, err, cak.ErrNoConfig)

	_, err = RelayCancelSign(c.live, []byte(`not a relay`), time.Now())
	require.ErrorIs(t, err, ErrMalformed)

	notIntent := ac.Relay{Intent: []byte(`["x"]`)}.Encode()
	require.NotNil(t, notIntent)
	_, err = RelayCancelSign(c.live, notIntent, time.Now())
	require.ErrorIs(t, err, ErrMalformed)

	_, err = RelayCancelSign(c.live, relayFor(t, intentFor(t, uuid.NewString(), ac.OpCancelPending)), time.Now())
	require.ErrorIs(t, err, ErrRealm)

	_, err = RelayCancelSign(c.live, relayFor(t, intentFor(t, c.r.ID, ac.OpCancelPending)), time.UnixMilli(0))
	require.ErrorIs(t, err, authorityclient.ErrSigningFenced, "an asserted time outside the window is refused")

	assert.Zero(t, key.n)
}
