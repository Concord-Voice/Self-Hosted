package txsign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

func testConfig() *authorityclient.Config {
	return &authorityclient.Config{RealmID: uuid.NewString()}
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

func submitReq(t *testing.T, cfg *authorityclient.Config, op string) Request {
	t.Helper()
	account := uuid.NewString()
	return Request{Config: cfg, UserID: account, Actor: ac.ActorUser, Lane: send.LaneMain, AssertedAt: time.Now(),
		Submit: &ac.Submit{Intent: intentOf(t, cfg.RealmID, account, uuid.NewString(), op, 1)}}
}

func deviceReq(t *testing.T, cfg *authorityclient.Config, account, op string) Request {
	t.Helper()
	di := ac.DeviceIntent{RealmID: cfg.RealmID, AccountID: account, RequestID: uuid.NewString(), Op: op,
		Salt: randBytes(t, 32)}.Encode()
	require.NotNil(t, di, "the test device intent must encode")
	return Request{Config: cfg, UserID: account, Actor: ac.ActorUser, Lane: send.LaneMain, AssertedAt: time.Now(),
		DeviceSubmit: &ac.DeviceSubmit{DeviceIntent: di}}
}

func TestEveryRealOpIsNotEnabled(t *testing.T) {
	cfg := testConfig()
	key := useKey(t)
	for _, op := range publishedOps {
		if op == ac.OpRecover {
			continue
		}
		t.Run("intent "+op, func(t *testing.T) {
			_, err := TxSign(t.Context(), nil, submitReq(t, cfg, op))
			require.ErrorIs(t, err, ErrOpNotEnabled)
		})
	}
	for _, op := range deviceOps {
		if op == ac.OpRecover {
			continue
		}
		t.Run("device-intent "+op, func(t *testing.T) {
			_, err := TxSign(t.Context(), nil, deviceReq(t, cfg, uuid.NewString(), op))
			require.ErrorIs(t, err, ErrOpNotEnabled)
		})
	}
	assert.Zero(t, key.n)
}

// TestGenericRefusalsComeFirst enables every op, so each refusal below is
// the generic rule and not the empty table.
func TestAnotherAccountIsRefusedBeforeSigning(t *testing.T) {
	cfg := testConfig()
	key := useKey(t)
	enableForTest(t, ac.OpSuspend, nil)
	enableForTest(t, ac.OpCancelRecoveryBind, nil)
	for name, userID := range map[string]string{
		"another user": uuid.NewString(),
		"no user":      "",
		"not a uuid":   "user-1",
	} {
		req := submitReq(t, cfg, ac.OpSuspend)
		req.UserID = userID
		_, err := TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrAccount, name)
		dreq := deviceReq(t, cfg, uuid.NewString(), ac.OpCancelRecoveryBind)
		dreq.UserID = userID
		_, err = TxSign(t.Context(), nil, dreq)
		require.ErrorIs(t, err, ErrAccount, name)
	}
	assert.Zero(t, key.n)
}

func TestAPreconditionCannotMakeEvidenceOperatorAssisted(t *testing.T) {
	key := useKey(t)
	req := submitReq(t, testConfig(), ac.OpSuspend)
	p, err := parse(&req)
	require.NoError(t, err)
	req.Evidence.OperatorAssisted = 1 // as a faulty precondition would leave it
	_, err = signBody(&req, p)
	require.ErrorIs(t, err, ErrOperatorAssisted)
	assert.Zero(t, key.n, "nothing was signed")
}

func TestGenericRefusalsComeFirst(t *testing.T) {
	cfg := testConfig()
	key := useKey(t)
	for _, op := range []string{ac.OpCancelPending, ac.OpCancelRecoveryBind, ac.OpRecover, ac.OpSuspend} {
		enableForTest(t, op, nil)
	}

	t.Run("actor", func(t *testing.T) {
		for _, actor := range []string{ac.ActorOperator, ac.ActorRestore, ""} {
			req := submitReq(t, cfg, ac.OpSuspend)
			req.Actor = actor
			_, err := TxSign(t.Context(), nil, req)
			require.ErrorIs(t, err, ErrActor, "actor %q", actor)
		}
	})
	t.Run("operator_assisted evidence", func(t *testing.T) {
		for _, bit := range []uint64{1, 2} {
			req := submitReq(t, cfg, ac.OpSuspend)
			req.Evidence.OperatorAssisted = bit
			_, err := TxSign(t.Context(), nil, req)
			require.ErrorIs(t, err, ErrOperatorAssisted, "operator_assisted %d", bit)

			req = deviceReq(t, cfg, uuid.NewString(), ac.OpCancelRecoveryBind)
			req.Evidence.OperatorAssisted = bit
			_, err = TxSign(t.Context(), nil, req)
			require.ErrorIs(t, err, ErrOperatorAssisted, "operator_assisted %d on a device request", bit)
		}
	})
	t.Run("recover", func(t *testing.T) {
		_, err := TxSign(t.Context(), nil, submitReq(t, cfg, ac.OpRecover))
		require.ErrorIs(t, err, ErrRecover)
		_, err = TxSign(t.Context(), nil, deviceReq(t, cfg, uuid.NewString(), ac.OpRecover))
		require.ErrorIs(t, err, ErrRecover)
	})
	t.Run("cancel_pending with sig_recovery", func(t *testing.T) {
		req := submitReq(t, cfg, ac.OpCancelPending)
		req.Submit.SigRecovery = randBytes(t, 96)
		_, err := TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrRecoveryCancel)
	})
	t.Run("cancel_recovery_bind with sig_recovery", func(t *testing.T) {
		req := deviceReq(t, cfg, uuid.NewString(), ac.OpCancelRecoveryBind)
		req.DeviceSubmit.SigRecovery = randBytes(t, 96)
		_, err := TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrRecoveryCancel)

		req = deviceReq(t, cfg, uuid.NewString(), ac.OpCancelRecoveryBind)
		req.DeviceSubmit.SigRecoveryPrior = randBytes(t, 96)
		_, err = TxSign(t.Context(), nil, req)
		require.ErrorIs(t, err, ErrRecoveryCancel)
	})
	assert.Zero(t, key.n)
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	cfg := testConfig()
	key := useKey(t)
	enableForTest(t, ac.OpSuspend, nil)

	req := submitReq(t, cfg, ac.OpSuspend)
	req.Config = nil
	_, err := TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, cak.ErrNoConfig)

	_, err = TxSign(t.Context(), nil, Request{Config: cfg, Actor: ac.ActorUser})
	require.ErrorIs(t, err, ErrBody, "no body")

	req = submitReq(t, cfg, ac.OpSuspend)
	req.DeviceSubmit = deviceReq(t, cfg, uuid.NewString(), ac.OpAddDevice).DeviceSubmit
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrBody, "two bodies")

	req = submitReq(t, cfg, ac.OpSuspend)
	req.Submit.CPAuthz = []byte("pre-signed")
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrBody, "a body that already carries an authorization")

	req = submitReq(t, cfg, ac.OpSuspend)
	req.Submit.Intent = []byte("not an intent")
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrBody)

	req = submitReq(t, testConfig(), ac.OpSuspend)
	req.Config = cfg
	_, err = TxSign(t.Context(), nil, req)
	require.ErrorIs(t, err, ErrRealm)

	assert.Zero(t, key.n)
}
