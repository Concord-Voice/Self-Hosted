package txsign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/cak"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// signDB is the runtime-role pool on the migrated test database, as the
// outbox's own integration tests use it. The outbox table is emptied before
// and after the test through the owner pool: the runtime role cannot delete.
func signDB(t *testing.T) (db, admin *sql.DB) {
	t.Helper()
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ = testdb.SetupTestDB(t)
	admin = testdb.AdminDB(t)
	_, err := admin.Exec(`TRUNCATE authority_outbox`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		assert.NoError(t, err)
	})
	return db, admin
}

// inTx runs TxSign in its own transaction and commits only on success.
func inTx(t *testing.T, db *sql.DB, req Request) (outbox.Row, error) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	row, err := TxSign(t.Context(), tx, req)
	if err != nil {
		return row, err
	}
	require.NoError(t, tx.Commit())
	return row, nil
}

func countRows(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM authority_outbox`).Scan(&n))
	return n
}

func storedBody(t *testing.T, db *sql.DB, key outbox.Key) []byte {
	t.Helper()
	var b []byte
	require.NoError(t, db.QueryRowContext(t.Context(),
		`SELECT body FROM authority_outbox WHERE account_id = $1 AND request_id = $2`,
		key.AccountID, key.RequestID).Scan(&b))
	return b
}

// userReq is a request for op by a fresh user whose account id is its user
// id, under the user's current credential epoch, on a client whose signing
// is open.
func userReq(t *testing.T, db *sql.DB, op string) Request {
	t.Helper()
	return userReqOn(t, db, newClient(t).open(t), op)
}

// userReqOn is userReq on c.
func userReqOn(t *testing.T, db *sql.DB, c *client, op string) Request {
	t.Helper()
	user := testdb.CreateUser(t, db).String()
	req := submitReq(t, c, op)
	req.UserID = user
	req.Submit.Intent = intentOf(t, c.r.ID, user, uuid.NewString(), op, 1)
	return req
}

// TestTxSignSignsOnceOpen signs with the real CAK: the Config that the open
// Live issues names it, and the stored body verifies under it.
func TestTxSignSignsOnceOpen(t *testing.T) {
	db, _ := signDB(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	c := newClient(t).open(t)
	req := userReqOn(t, db, c, ac.OpSuspend)

	row, err := inTx(t, db, req)
	require.NoError(t, err)
	assert.Equal(t, 1, *runs)
	sub, err := ac.DecodeSubmit(row.Body)
	require.NoError(t, err)
	assert.True(t, ac.VerifyP384(authoritytest.Point(c.r.CAK), sub.CPAuthz, sub.CPAuthzSig),
		"the signature verifies under the delegation's CAK")
	a, err := ac.DecodeCPAuthz(sub.CPAuthz)
	require.NoError(t, err)
	assert.Equal(t, c.r.ID, a.RealmID)
}

// While the fence is closed nothing runs: no precondition, no signature and
// no outbox row.
func TestTxSignWritesNothingWhileFenced(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	c := newClient(t)
	req := userReqOn(t, db, c, ac.OpSuspend)

	_, err := inTx(t, db, req)
	require.ErrorIs(t, err, authorityclient.ErrSigningFenced)
	assert.Zero(t, key.n)
	assert.Zero(t, *runs)
	assert.Zero(t, countRows(t, db))
}

// TestTxSignNudgesOnKeyChangeInTheTransaction drives the whole call: a CAK
// swapped on disk is refused after the outbox claim, nothing is stored, and
// the poll runs well before its interval.
func TestTxSignNudgesOnKeyChangeInTheTransaction(t *testing.T) {
	db, _ := signDB(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	c := newClient(t).open(t)
	req := userReqOn(t, db, c, ac.OpSuspend)
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	authoritytest.WriteKey(t, c.creds, "cak", other)
	before := c.auth.Reads()

	_, err = inTx(t, db, req)
	require.ErrorIs(t, err, cak.ErrKeyChanged)
	assert.Equal(t, 1, *runs)
	assert.Zero(t, countRows(t, db))
	require.Eventually(t, func() bool { return c.auth.Reads() > before }, 15*time.Second, 50*time.Millisecond,
		"the nudge ran a poll before the interval")
}

func TestTxSignStoresOnePendingRowAndReturnsIt(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	req := userReq(t, db, ac.OpSuspend)

	row, err := inTx(t, db, req)
	require.NoError(t, err)
	assert.Equal(t, 1, key.n)
	assert.Equal(t, 1, *runs)
	assert.Equal(t, outbox.StatePending, row.State)
	assert.Equal(t, send.EndpointTransactions, row.Endpoint)
	assert.Equal(t, send.LaneMain, row.Lane)
	assert.Equal(t, ac.OpSuspend, row.Op)
	assert.Equal(t, ac.Digest(req.Submit.Intent), row.IntentDigest)
	assert.Equal(t, 1, countRows(t, db))
	assert.Equal(t, row.Body, storedBody(t, db, row.Key), "the stored body is the returned body, byte for byte")

	sub, err := ac.DecodeSubmit(row.Body)
	require.NoError(t, err)
	assert.Equal(t, req.Submit.Intent, sub.Intent)
	assert.True(t, ac.VerifyP384(key.k.PublicKey(), sub.CPAuthz, sub.CPAuthzSig),
		"the signature verifies under the CAK over exactly the stored cp-authz")
	a, err := ac.DecodeCPAuthz(sub.CPAuthz)
	require.NoError(t, err)
	assert.Equal(t, ac.ActorUser, a.Actor)
	assert.Equal(t, row.IntentDigest, a.IntentDigest)
	assert.Equal(t, ac.Digest(sub.CPEvidence), a.EvidenceDigest)
	assert.Equal(t, req.UserID, a.AccountID)
}

func TestTxSignStoresADeviceRequest(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	enableForTest(t, ac.OpAddDevice, nil)
	user := testdb.CreateUser(t, db).String()
	req := deviceReq(t, newClient(t).open(t), user, ac.OpAddDevice)
	req.UserID = user

	row, err := inTx(t, db, req)
	require.NoError(t, err)
	assert.Equal(t, 1, key.n)
	assert.Equal(t, send.EndpointDeviceTransactions, row.Endpoint)
	assert.LessOrEqual(t, len(row.Body), send.RequestCapFor(send.EndpointDeviceTransactions))
	assert.Equal(t, row.Body, storedBody(t, db, row.Key))
	d, err := ac.DecodeDeviceSubmit(row.Body)
	require.NoError(t, err)
	assert.True(t, ac.VerifyP384(key.k.PublicKey(), d.CPAuthz, d.CPAuthzSig))
}

func TestTxSignReturnsTheStoredRowForTheSameIntent(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	req := userReq(t, db, ac.OpSuspend)

	first, err := inTx(t, db, req)
	require.NoError(t, err)
	second, err := inTx(t, db, req)
	require.NoError(t, err)

	assert.Equal(t, 1, key.n, "the second call signs nothing")
	assert.Equal(t, 1, *runs, "the second call runs no precondition")
	assert.Equal(t, first.Body, second.Body)
	assert.Equal(t, first.Key, second.Key)
	assert.Equal(t, 1, countRows(t, db))
}

func TestTxSignRefusesAnotherIntentUnderAStoredRequestID(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	enableForTest(t, ac.OpSuspend, nil)
	req := userReq(t, db, ac.OpSuspend)
	first, err := inTx(t, db, req)
	require.NoError(t, err)

	in, err := ac.DecodeIntent(req.Submit.Intent)
	require.NoError(t, err)
	other := req
	other.Submit = &ac.Submit{Intent: intentOf(t, in.RealmID, in.AccountID, in.RequestID, ac.OpSuspend, 2)}
	_, err = inTx(t, db, other)
	require.ErrorIs(t, err, outbox.ErrDigestMismatch)

	assert.Equal(t, 1, key.n, "the refused call signs nothing")
	assert.Equal(t, 1, countRows(t, db))
	assert.Equal(t, first.Body, storedBody(t, db, first.Key), "the stored row is unchanged")
}

func TestAGuardRefusalAbortsBeforeSigning(t *testing.T) {
	db, admin := signDB(t)
	key := useKey(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	req := userReq(t, db, ac.OpSuspend)
	_, err := admin.Exec(`UPDATE users SET credential_epoch = 'epoch-now' WHERE id = $1`, req.UserID)
	require.NoError(t, err)
	req.TokenEpoch = "epoch-before"

	_, err = inTx(t, db, req)
	require.ErrorIs(t, err, credepoch.ErrEpochMismatch)
	assert.Zero(t, key.n)
	assert.Zero(t, *runs)
	assert.Zero(t, countRows(t, db))

	req.TokenEpoch = "epoch-now"
	_, err = inTx(t, db, req)
	require.NoError(t, err, "the current epoch passes the guard")
}

func TestAPreconditionRefusalWritesNothing(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	refusal := errors.New("precondition refused")
	enableForTest(t, ac.OpSuspend, func(context.Context, *sql.Tx, *Request) error { return refusal })
	req := userReq(t, db, ac.OpSuspend)

	_, err := inTx(t, db, req)
	require.ErrorIs(t, err, refusal)
	assert.Zero(t, key.n)
	assert.Zero(t, countRows(t, db))
}

// TxSign under REPEATABLE READ or SERIALIZABLE is refused before it signs:
// the transaction's snapshot could predate the outbox lock's wait and hide a
// first writer's row.
func TestTxSignRefusesAnyIsolationButReadCommitted(t *testing.T) {
	db, _ := signDB(t)
	key := useKey(t)
	runs := enableForTest(t, ac.OpSuspend, nil)
	for _, level := range []sql.IsolationLevel{sql.LevelRepeatableRead, sql.LevelSerializable} {
		t.Run(level.String(), func(t *testing.T) {
			req := userReq(t, db, ac.OpSuspend)
			tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: level})
			require.NoError(t, err)
			defer func() { assert.NoError(t, tx.Rollback()) }()
			_, err = TxSign(t.Context(), tx, req)
			require.ErrorIs(t, err, outbox.ErrIsolation)
		})
	}
	assert.Zero(t, key.n, "nothing is signed")
	assert.Zero(t, *runs, "no precondition runs")
	assert.Zero(t, countRows(t, db))

	_, err := inTx(t, db, userReq(t, db, ac.OpSuspend))
	require.NoError(t, err, "the default READ COMMITTED transaction is signed")
	assert.Equal(t, 1, key.n)
}
