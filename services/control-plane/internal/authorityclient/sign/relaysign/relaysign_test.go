package relaysign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

func testConfig() *authorityclient.Config {
	return &authorityclient.Config{RealmID: uuid.NewString()}
}

func intentFor(t *testing.T, cfg *authorityclient.Config, op string) []byte {
	t.Helper()
	b := ac.Intent{RealmID: cfg.RealmID, AccountID: uuid.NewString(), RequestID: uuid.NewString(),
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
	cfg := testConfig()
	key := useKey(t)
	intent := intentFor(t, cfg, ac.OpCancelPending)
	relayed := relayFor(t, intent)
	received := time.UnixMilli(1_800_000_000_123)

	body, err := RelayCancelSign(cfg, relayed, received)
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
	assert.Equal(t, ac.CPAuthz{RealmID: cfg.RealmID, AccountID: in.AccountID, RequestID: in.RequestID,
		IntentDigest: ac.Digest(intent), Actor: ac.ActorUser, AssertedAtMs: 1_800_000_000_123,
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
	again, err := RelayCancelSign(cfg, relayed, received)
	require.NoError(t, err)
	sub2, err := ac.DecodeSubmit(again)
	require.NoError(t, err)
	ev2, err := ac.DecodeCPEvidence(sub2.CPEvidence)
	require.NoError(t, err)
	assert.NotEqual(t, ev.EvidenceSalt, ev2.EvidenceSalt)
}

func TestRelayCancelSignRefusesEveryOtherOp(t *testing.T) {
	cfg := testConfig()
	key := useKey(t)
	for _, op := range publishedOps {
		if op == ac.OpCancelPending {
			continue
		}
		t.Run(op, func(t *testing.T) {
			_, err := RelayCancelSign(cfg, relayFor(t, intentFor(t, cfg, op)), time.Now())
			require.ErrorIs(t, err, ErrNotCancel)
		})
	}
	assert.Zero(t, key.n, "nothing is signed for a refused op")
}

func TestRelayCancelSignRefusesBadInput(t *testing.T) {
	cfg := testConfig()
	key := useKey(t)

	_, err := RelayCancelSign(nil, relayFor(t, intentFor(t, cfg, ac.OpCancelPending)), time.Now())
	require.ErrorIs(t, err, cak.ErrNoConfig)

	_, err = RelayCancelSign(cfg, []byte(`not a relay`), time.Now())
	require.ErrorIs(t, err, ErrMalformed)

	notIntent := ac.Relay{Intent: []byte(`["x"]`)}.Encode()
	require.NotNil(t, notIntent)
	_, err = RelayCancelSign(cfg, notIntent, time.Now())
	require.ErrorIs(t, err, ErrMalformed)

	other := testConfig()
	_, err = RelayCancelSign(cfg, relayFor(t, intentFor(t, other, ac.OpCancelPending)), time.Now())
	require.ErrorIs(t, err, ErrRealm)

	_, err = RelayCancelSign(cfg, relayFor(t, intentFor(t, cfg, ac.OpCancelPending)), time.UnixMilli(0))
	require.Error(t, err, "an asserted time at or before 1970 is refused")

	assert.Zero(t, key.n)
}
