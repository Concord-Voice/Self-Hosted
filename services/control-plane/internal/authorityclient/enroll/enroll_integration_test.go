package enroll

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/txsign"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/authorityinproc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// newSubmitFixture has no authority behind the node: the route backend's
// tests deliver through the fake runtime.
func newSubmitFixture(t *testing.T) *fixture {
	t.Helper()
	linuxOnly(t)
	db, admin := enrollDB(t)
	return finish(t, db, admin, authoritytest.NewRealm(t, withoutEnrollExisting), nil, nil)
}

// body is the route's JSON body for sub, answering a's challenge.
func (a *account) body(t *testing.T, sub *ac.Submit) []byte {
	t.Helper()
	return bodyWith(t, sub, a.response)
}

// bodyWith is the route's JSON body for sub with challenge response r.
func bodyWith(t *testing.T, sub *ac.Submit, r []byte) []byte {
	t.Helper()
	b, err := json.Marshal(request{Intent: sub.Intent, SigCandidate: sub.SigCandidate, EKBinding: sub.EKBinding,
		EKBindingSig: sub.EKBindingSig, DeviceIntent: sub.DeviceIntent, SigNewDevice: sub.SigNewDevice,
		ChallengeResponse: r})
	require.NoError(t, err)
	return b
}

func outboxRows(t *testing.T, db *sql.DB, user string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM authority_outbox WHERE account_id = $1`,
		user).Scan(&n))
	return n
}

// requireNothingStored asserts no outbox row and an unenrolled binding with
// its marker.
func requireNothingStored(t *testing.T, db *sql.DB, user string) {
	t.Helper()
	assert.Zero(t, outboxRows(t, db, user), "no outbox row")
	b := bindingOf(t, db, user)
	assert.Equal(t, string(keystatus.Unenrolled), b.status)
	assert.False(t, b.requestID.Valid)
	assert.True(t, b.registered)
}

// deliveries records each Deliver call and answers with answer.
type deliveries struct {
	mu     sync.Mutex
	calls  [][2]string
	answer func(accountID, requestID string) (string, error)
}

func (d *deliveries) deliver(_ context.Context, accountID, requestID string) (string, error) {
	d.mu.Lock()
	d.calls = append(d.calls, [2]string{accountID, requestID})
	d.mu.Unlock()
	if d.answer != nil {
		return d.answer(accountID, requestID)
	}
	return statePending, nil
}

func TestEnrollAnswers202WhilePending(t *testing.T) {
	f := newSubmitFixture(t)
	d := &deliveries{}
	f.rt.deliver = d.deliver
	a := f.newAccount(t, "")
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	require.Equal(t, http.StatusAccepted, status, body)
	assert.Equal(t, map[string]string{"request_id": a.requestID(), "key_status": "pending"}, body)
	assert.Equal(t, [][2]string{{a.user, a.requestID()}}, d.calls, "the route delivers its own row")
	assert.Equal(t, 1, outboxRows(t, f.db, a.user))
	assert.Equal(t, string(keystatus.Pending), bindingOf(t, f.db, a.user).status)
	assert.Contains(t, f.logs.String(), `"class":"enroll_submitted"`)
}

// A final state answers 200 with the status the binding holds once Deliver
// returns, and a failed wait answers 202.
func TestEnrollAnswersTheStatusOnceFinal(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	f.rt.deliver = (&deliveries{answer: func(accountID, _ string) (string, error) {
		_, err := f.admin.Exec(`UPDATE account_key_bindings SET status = 'active', receipt = 'verified',
			activated_at = NOW() WHERE user_id = $1`, accountID)
		return "committed", err
	}}).deliver
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, map[string]string{"request_id": a.requestID(), "key_status": "active"}, body)

	b := f.newAccount(t, "")
	f.rt.deliver = (&deliveries{answer: func(string, string) (string, error) { return "", context.DeadlineExceeded }}).deliver
	status, body = f.e.Enroll(f.as(t, b.user), b.user, "", b.body(t, clientHalf(b.built)))
	assert.Equal(t, http.StatusAccepted, status)
	assert.Equal(t, "pending", body["key_status"])
}

// A Deliver that fails for another reason than its bound is logged by class
// and request id alone, and the route still answers 202; a Deliver cut off by
// its bound is not logged.
func TestEnrollLogsAFailedDeliver(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	f.rt.deliver = (&deliveries{answer: func(string, string) (string, error) {
		return "", errors.New("the worker failed")
	}}).deliver
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusAccepted, status, body)
	assert.Equal(t, map[string]string{"request_id": a.requestID(), "key_status": "pending"}, body)
	logs := f.logs.String()
	assert.Equal(t, 1, strings.Count(logs, `"class":"`+classDeliverFailed+`"`))
	assert.Contains(t, logs, `"request_id":"`+a.requestID()+`"`)
	assert.NotContains(t, logs, "the worker failed", "no error text is logged")
	assert.NotContains(t, logs, a.user, "no account id is logged")

	b := f.newAccount(t, "")
	f.rt.deliver = (&deliveries{answer: func(string, string) (string, error) { return "", context.DeadlineExceeded }}).deliver
	status, _ = f.e.Enroll(f.as(t, b.user), b.user, "", b.body(t, clientHalf(b.built)))
	assert.Equal(t, http.StatusAccepted, status)
	assert.Equal(t, 1, strings.Count(f.logs.String(), `"class":"`+classDeliverFailed+`"`), "a bounded wait is not logged")
}

// The submit committed before the status read, so a read that fails answers
// the 202 a pending row gets, logged by class and request id, never a 500.
func TestEnrollStatusReadFailureAnswers202(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	ctx, cancel := context.WithCancel(f.as(t, a.user))
	defer cancel()
	f.rt.deliver = (&deliveries{answer: func(string, string) (string, error) {
		cancel() // the status read runs on ctx, which is now done
		return "committed", nil
	}}).deliver
	status, body := f.e.Enroll(ctx, a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusAccepted, status, body)
	assert.Equal(t, map[string]string{"request_id": a.requestID(), "key_status": "pending"}, body)
	assert.Equal(t, 1, outboxRows(t, f.db, a.user), "the submit committed")
	logs := f.logs.String()
	assert.Equal(t, 1, strings.Count(logs, `"class":"`+classStatusReadFailed+`"`))
	assert.Contains(t, logs, `"request_id":"`+a.requestID()+`"`)
	assert.NotContains(t, logs, classSubmitFailed)
	assert.NotContains(t, logs, a.user, "no account id is logged")
}

func TestEnrollSameIntentTwiceStoresOneRow(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	body := a.body(t, clientHalf(a.built))
	for range 2 {
		status, answer := f.e.Enroll(f.as(t, a.user), a.user, "", body)
		require.Equal(t, http.StatusAccepted, status, answer)
		assert.Equal(t, a.requestID(), answer["request_id"])
	}
	assert.Equal(t, 1, outboxRows(t, f.db, a.user))
}

func TestEnrollAnotherIntentSameIDIs409(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	status, _ := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	require.Equal(t, http.StatusAccepted, status)
	other := a.acct.Build(t, enrollSpec(a.requestID()))
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(other)))
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, codeRequestConflict, body["code"])
	assert.Equal(t, 1, outboxRows(t, f.db, a.user))
}

// No CAK preload (decision 10): a CAK that cannot be read when the route
// signs answers 503 and leaves the account unenrolled, free to retry.
func TestEnrollCAKUnreadableStoresNothing(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	require.NoError(t, os.Remove(filepath.Join(f.c.creds, "cak")))
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, codeUnavailable, body["code"])
	requireNothingStored(t, f.db, a.user)
}

// Another transaction holds the binding FOR UPDATE past the submit's 3 s
// bound.
func TestEnrollLockTimeoutIs503Busy(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	holder, err := f.admin.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback() }()
	_, err = holder.ExecContext(t.Context(), `SELECT 1 FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`, a.user)
	require.NoError(t, err)
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	require.NoError(t, holder.Rollback())
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, codeBusy, body["code"])
	requireNothingStored(t, f.db, a.user)
}

// Review Focus 2: a token minted under an older credential epoch is refused
// by the guard before any binding read.
func TestEnrollStaleEpochIs401(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	f.setEpoch(t, a.user, epoch1)
	stale := f.as(t, a.user) // minted under epoch1
	f.setEpoch(t, a.user, epoch2)
	body := a.body(t, clientHalf(a.built))
	status, answer := f.e.Enroll(stale, a.user, epoch1, body)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, answer)
	requireNothingStored(t, f.db, a.user)

	status, _ = f.e.Enroll(f.as(t, a.user), a.user, epoch2, body)
	assert.Equal(t, http.StatusAccepted, status, "control: the current epoch signs")
}

// Two credential epochs in the form a login family records.
const (
	epoch1 = "0123456789abcdef0123456789abcdef" // pragma: allowlist secret
	epoch2 = "fedcba9876543210fedcba9876543210" // pragma: allowlist secret
)

// setEpoch moves user's credential epoch as the owner, as a reset does.
func (f *fixture) setEpoch(t *testing.T, user, epoch string) {
	t.Helper()
	_, err := f.admin.ExecContext(t.Context(), `UPDATE users SET credential_epoch = $2 WHERE id = $1`, user, epoch)
	require.NoError(t, err)
}

// as is a request context carrying a live signed identity for user under its
// current credential epoch, as middleware.AuthRequired sets it: both routes'
// login-family fence reads it.
func (f *fixture) as(t *testing.T, user string) context.Context {
	t.Helper()
	return testdb.ActorContext(t.Context(), t, f.db, user)
}

// revoke terminalizes the login family of ctx's identity as a logout or a
// revoke-one does, which leaves the credential epoch as it was.
func (f *fixture) revoke(ctx context.Context, t *testing.T) {
	t.Helper()
	identity, ok := loginfamily.AccessIdentityFromContext(ctx)
	require.True(t, ok)
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	barrier, err := loginfamily.AcquireWriterBarrierTx(t.Context(), tx)
	require.NoError(t, err)
	users, err := loginfamily.LockUsersTx(t.Context(), tx, barrier, []uuid.UUID{identity.UserID}, loginfamily.UserNoKeyUpdate)
	require.NoError(t, err)
	owner, err := users.ForUser(identity.UserID)
	require.NoError(t, err)
	targets, err := loginfamily.ResolveTargetSIDTx(t.Context(), tx, owner, identity.SID)
	require.NoError(t, err)
	result, err := loginfamily.RevokeFamiliesTx(t.Context(), tx, targets,
		loginfamily.AuthCause{Scope: loginfamily.ScopeSession, Reason: loginfamily.ReasonLogout})
	require.NoError(t, err)
	require.EqualValues(t, 1, result.NewlyTerminalFamilies)
	require.NoError(t, tx.Commit())
}

// challengeDigestOf is user's stored EK challenge digest.
func challengeDigestOf(t *testing.T, db *sql.DB, user string) []byte {
	t.Helper()
	var d []byte
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT challenge_digest FROM account_key_bindings
		WHERE user_id = $1`, user).Scan(&d))
	return d
}

// Both routes take the login-family fence: a session whose family was
// revoked (a logout or a revoke-one, which leave the credential epoch as it
// was) is refused 401 before anything is written, so neither the epoch guard
// nor TxSign's GuardTx is what refuses it.
func TestRevokedSessionIs401OnBothRoutes(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	revoked := f.as(t, a.user)
	f.revoke(revoked, t)
	before := challengeDigestOf(t, f.db, a.user)
	require.NotNil(t, before)

	status, answer := f.e.Enroll(revoked, a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusUnauthorized, status, answer)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, answer)
	requireNothingStored(t, f.db, a.user)

	status, answer = f.e.Challenge(revoked, a.user, "")
	assert.Equal(t, http.StatusUnauthorized, status, answer)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, answer)
	assert.Equal(t, before, challengeDigestOf(t, f.db, a.user), "no challenge was stored")

	var epoch sql.NullString
	require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT credential_epoch FROM users WHERE id = $1`,
		a.user).Scan(&epoch))
	assert.False(t, epoch.Valid, "the revocation left the epoch as it was")

	// Control: a live session of the same account enrolls.
	status, answer = f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusAccepted, status, answer)
}

// The account is the session's: an intent for another account is a 400 and
// stores nothing for either.
func TestEnrollNeverReadsTheAccountFromTheBody(t *testing.T) {
	f := newSubmitFixture(t)
	a, victim := f.newAccount(t, ""), f.newAccount(t, "")
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(victim.built)))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, map[string]string{"error": msgInvalid}, body)
	requireNothingStored(t, f.db, a.user)
	requireNothingStored(t, f.db, victim.user)
}

// The request id is a v4 UUID the client chooses, and it becomes the outbox
// key, the events' evidence reference and a log value. One that names an
// account, the caller's or another's, would put an account id in each (spec
// § 8), so the precondition answers it as an invalid request and stores
// nothing.
func TestEnrollRefusesARequestIDThatNamesAnAccount(t *testing.T) {
	f := newSubmitFixture(t)
	other := f.newAccount(t, "")
	for name, id := range map[string]func(a *account) string{
		"its own id":           func(a *account) string { return a.user },
		"another account's id": func(*account) string { return other.user },
	} {
		t.Run(name, func(t *testing.T) {
			a := f.newAccount(t, "")
			s := sameKeySpec(a.built.EKSPKI)
			s.RequestID = id(a)
			built := a.acct.Build(t, s)
			require.Equal(t, s.RequestID, built.Parts.Intent.RequestID)
			status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(built)))
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, map[string]string{"error": msgInvalid}, body)
			requireNothingStored(t, f.db, a.user)
			requireNothingStored(t, f.db, other.user)

			// Control: the same account, key and challenge under a fresh id.
			status, body = f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.acct.Build(t, sameKeySpec(a.built.EKSPKI)))))
			assert.Equal(t, http.StatusAccepted, status, body)
		})
	}
}

// requireChallengeFailed asserts the challenge refusal's answer.
func requireChallengeFailed(t *testing.T, status int, body map[string]string) {
	t.Helper()
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, codeChallengeFailed, body["code"])
}

// realKeySpec is an enroll_new whose EK is the real RSA key k, so a test can
// decrypt the challenge.
func realKeySpec(k authoritytest.LegacyKey) authoritytest.Spec {
	s := enrollSpec("")
	s.Mutate = func(p *authoritytest.Parts) {
		if p.EKBinding != nil && p.Submit.Intent == nil { // before signing only
			p.EKBinding.EKPublicKey = k.SPKI
		}
	}
	return s
}

// Decision 25: the submit must answer the binding's EK challenge. Each
// refusal is a 403 that stores nothing; the right response under a fresh
// challenge is a 202 (TestEnrollAnswers202WhilePending and the controls).
func TestEnrollNeedsTheChallenge(t *testing.T) {
	f := newSubmitFixture(t)
	t.Run("no challenge", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.db.ExecContext(t.Context(), `UPDATE account_key_bindings SET challenge_digest = NULL,
			challenge_expires_at = NULL WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
		requireChallengeFailed(t, status, body)
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("a wrong response", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, body := f.e.Enroll(f.as(t, a.user), a.user, "", bodyWith(t, clientHalf(a.built), make([]byte, txsign.ChallengeLen)))
		requireChallengeFailed(t, status, body)
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("an expired challenge", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.admin.ExecContext(t.Context(), `UPDATE account_key_bindings
			SET challenge_expires_at = NOW() - interval '1 second' WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
		requireChallengeFailed(t, status, body)
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("a response that is not 32 bytes", func(t *testing.T) {
		a := f.newAccount(t, "")
		for _, r := range [][]byte{nil, a.response[:txsign.ChallengeLen-1], append(append([]byte{}, a.response...), 0)} {
			status, body := f.e.Enroll(f.as(t, a.user), a.user, "", bodyWith(t, clientHalf(a.built), r))
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, map[string]string{"error": msgInvalid}, body)
		}
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("a reused challenge", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, _ := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
		require.Equal(t, http.StatusAccepted, status)
		var stored []byte
		require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT body FROM authority_outbox WHERE account_id = $1`,
			a.user).Scan(&stored))
		_, _ = f.receipt(t, f.e, a, stored, "refused", []byte{0x02})
		requireUnenrolled(t, f.db, a.user)

		// A new request for the same key, sent with the response already used.
		again := a.acct.Build(t, sameKeySpec(a.built.EKSPKI))
		status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(again)))
		requireChallengeFailed(t, status, body)
		assert.Equal(t, 1, outboxRows(t, f.db, a.user), "no new outbox row")
		requireUnenrolled(t, f.db, a.user)

		status, _ = f.e.Enroll(f.as(t, a.user), a.user, "", bodyWith(t, clientHalf(again), f.setChallenge(t, a.user)))
		assert.Equal(t, http.StatusAccepted, status, "control: the same request under a fresh challenge")
	})
}

// sameKeySpec is a fresh enroll_new whose EK binding carries spki.
func sameKeySpec(spki []byte) authoritytest.Spec {
	s := enrollSpec("")
	s.Mutate = func(p *authoritytest.Parts) {
		if p.EKBinding != nil && p.Submit.Intent == nil {
			p.EKBinding.EKPublicKey = spki
		}
	}
	return s
}

// The holder of the EK private key decrypts the challenge with the account's
// label and its nonce answers the submit; a label for another account does
// not decrypt it, and a new challenge replaces the old one.
func TestChallengeDecryptsWithTheEK(t *testing.T) {
	f := newSubmitFixture(t)
	k := authoritytest.NewLegacyKey(t)
	a := f.newAccountWith(t, realKeySpec(k))

	status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "rsa-oaep-4096-sha256", body["alg"])
	assert.Len(t, body, 2)
	ct, err := base64.StdEncoding.DecodeString(body["ciphertext"])
	require.NoError(t, err)
	nonce, err := rsa.DecryptOAEP(sha256.New(), nil, k.Priv, ct, []byte("concord-enroll-challenge-v1:"+a.user))
	require.NoError(t, err)
	assert.Len(t, nonce, txsign.ChallengeLen)
	_, err = rsa.DecryptOAEP(sha256.New(), nil, k.Priv, ct, []byte("concord-enroll-challenge-v1:"+uuid.NewString()))
	require.Error(t, err, "the label binds the ciphertext to the account")

	status, answer := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	requireChallengeFailed(t, status, answer) // the fixture's earlier challenge was replaced
	status, answer = f.e.Enroll(f.as(t, a.user), a.user, "", bodyWith(t, clientHalf(a.built), nonce))
	assert.Equal(t, http.StatusAccepted, status, answer)
}

func TestChallengeRefusesIneligible(t *testing.T) {
	f := newSubmitFixture(t)
	requireNoChallenge := func(t *testing.T, user string) {
		t.Helper()
		var has bool
		require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT challenge_digest IS NOT NULL
			FROM account_key_bindings WHERE user_id = $1`, user).Scan(&has))
		assert.False(t, has)
	}
	t.Run("no marker", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.admin.ExecContext(t.Context(), `DELETE FROM account_key_bindings WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), `INSERT INTO account_key_bindings (user_id, status) VALUES ($1, 'unenrolled')`, a.user)
		require.NoError(t, err)
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, codeNotEligible, body["code"])
		requireNoChallenge(t, a.user)
	})
	t.Run("no binding", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.admin.ExecContext(t.Context(), `DELETE FROM account_key_bindings WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, codeNotEligible, body["code"])
	})
	t.Run("pending", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, _ := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
		require.Equal(t, http.StatusAccepted, status)
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, codePending, body["code"])
		requireNoChallenge(t, a.user)

		_, err := f.admin.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'active',
			receipt = 'verified', activated_at = NOW() WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body = f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, codeAlreadyEnrolled, body["code"])
		requireNoChallenge(t, a.user)
	})
	t.Run("no users row", func(t *testing.T) {
		// A signed identity for an erased account: the fence's users read
		// finds no row.
		id := uuid.New()
		ctx := loginfamily.WithAccessIdentity(t.Context(), loginfamily.AccessIdentity{UserID: id, SID: uuid.New()})
		status, body := f.e.Challenge(ctx, id.String(), "")
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, codeNotEligible, body["code"])
	})
	t.Run("no public key", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.admin.ExecContext(t.Context(), `DELETE FROM public_keys WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), `UPDATE account_key_bindings SET challenge_digest = NULL,
			challenge_expires_at = NULL WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusUnprocessableEntity, status)
		assert.Equal(t, codeKeyMismatch, body["code"])
		requireNoChallenge(t, a.user)
	})
	t.Run("a key that is not an EK", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.db.ExecContext(t.Context(), `UPDATE public_keys SET public_key = $2 WHERE user_id = $1`,
			a.user, []byte("not an rsa spki"))
		require.NoError(t, err)
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusUnprocessableEntity, status)
		assert.Equal(t, codeKeyMismatch, body["code"])
	})
	t.Run("control: an eligible account", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, _ := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusOK, status)
	})
}

// Decision 27: the registration factor is a fresh sign-up. An account
// registered 8 days ago is refused the not-eligible answer on both routes and
// nothing is stored; one registered 6 days ago still draws a challenge and
// enrolls. The runtime cannot write registered_at, so the owner moves it.
func TestStaleSignUpIsNotEligible(t *testing.T) {
	f := newSubmitFixture(t)
	registered := func(t *testing.T, a *account, ago string) {
		t.Helper()
		_, err := f.admin.ExecContext(t.Context(), `UPDATE account_key_bindings
			SET registered_at = NOW() - $2::interval WHERE user_id = $1`, a.user, ago)
		require.NoError(t, err)
	}
	t.Run("8 days", func(t *testing.T) {
		a := f.newAccount(t, "")
		registered(t, a, "8 days")
		before := challengeDigestOf(t, f.db, a.user)
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Equal(t, codeNotEligible, body["code"])
		assert.Equal(t, before, challengeDigestOf(t, f.db, a.user), "no challenge was stored")

		status, body = f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Equal(t, codeNotEligible, body["code"])
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("6 days", func(t *testing.T) {
		a := f.newAccount(t, "")
		registered(t, a, "6 days")
		status, body := f.e.Challenge(f.as(t, a.user), a.user, "")
		assert.Equal(t, http.StatusOK, status, body)

		// The challenge replaced the fixture's; store one whose nonce the test holds.
		status, body = f.e.Enroll(f.as(t, a.user), a.user, "", bodyWith(t, clientHalf(a.built), f.setChallenge(t, a.user)))
		assert.Equal(t, http.StatusAccepted, status, body)
	})
}

// The challenge writes the binding, so it takes the credential-epoch guard
// the submit takes: a token minted under an older epoch is refused 401 and
// the stored challenge is left as it was.
func TestChallengeStaleEpochIs401(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	f.setEpoch(t, a.user, epoch1)
	stale := f.as(t, a.user) // minted under epoch1
	f.setEpoch(t, a.user, epoch2)
	digest := func() []byte { return challengeDigestOf(t, f.db, a.user) }
	before := digest()
	require.NotNil(t, before)

	status, body := f.e.Challenge(stale, a.user, epoch1)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, body)
	assert.Equal(t, before, digest(), "no challenge was stored")

	status, _ = f.e.Challenge(f.as(t, a.user), a.user, epoch2)
	assert.Equal(t, http.StatusOK, status, "control: the current epoch draws a challenge")
	assert.NotEqual(t, before, digest())
}

// The gap decision 25 closes: a stolen session alone, with its own root and
// device keys and the victim's public EK but no EK private key, cannot
// answer the challenge, so nothing is stored and the account stays
// unenrolled.
func TestSessionOnlyAttackerCannotEnroll(t *testing.T) {
	f := newSubmitFixture(t)
	k := authoritytest.NewLegacyKey(t)
	victim := f.newAccountWith(t, realKeySpec(k))
	attacker := f.r.NewAccount(t)
	attacker.ID = victim.user
	forged := clientHalf(attacker.Build(t, sameKeySpec(k.SPKI)))

	status, body := f.e.Challenge(f.as(t, victim.user), victim.user, "")
	require.Equal(t, http.StatusOK, status)
	ct, err := base64.StdEncoding.DecodeString(body["ciphertext"])
	require.NoError(t, err)
	for _, guess := range [][]byte{make([]byte, txsign.ChallengeLen), ct[:txsign.ChallengeLen], victim.response} {
		status, answer := f.e.Enroll(f.as(t, victim.user), victim.user, "", bodyWith(t, forged, guess))
		requireChallengeFailed(t, status, answer)
	}
	requireNothingStored(t, f.db, victim.user)

	// Control: the forged submit lacked only the nonce, which needs the EK.
	nonce, err := rsa.DecryptOAEP(sha256.New(), nil, k.Priv, ct, challengeLabel(victim.user))
	require.NoError(t, err)
	status, _ = f.e.Enroll(f.as(t, victim.user), victim.user, "", bodyWith(t, forged, nonce))
	assert.Equal(t, http.StatusAccepted, status)
}

// The Enroller satisfies the startup wiring without startup importing it.
var _ startup.Enrollment = (*Enroller)(nil)

// startEnroller starts the authority client through startup.Start with the
// Enroller bound as cmd/server binds it, and returns that Enroller once the
// started client's poll adopted the delegation. The client stops at cleanup.
func (f *fixture) startEnroller(t *testing.T) *Enroller {
	t.Helper()
	return f.startEnrollerEmitting(t, securityevent.Discard)
}

// startEnrollerEmitting is startEnroller with the started client's security
// events sent to events.
func (f *fixture) startEnrollerEmitting(t *testing.T, events securityevent.Emitter) *Enroller {
	t.Helper()
	e, _ := f.startClient(t, events)
	return e
}

// startClient is startEnrollerEmitting, and also returns the started client
// the enrollment factory was given.
func (f *fixture) startClient(t *testing.T, events securityevent.Emitter) (*Enroller, *startup.Running) {
	t.Helper()
	var (
		e       *Enroller
		running *startup.Running
	)
	ctx, cancel := context.WithCancel(t.Context())
	wait, err := startup.Start(ctx, f.c.cfg, f.db, events, f.rt.log,
		func(r *startup.Running) (startup.Enrollment, error) {
			var err error
			running = r
			e, err = New(r, f.db)
			return e, err
		})
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })
	require.Eventually(t, func() bool { _, err := running.Live().Signing(time.Now()); return err == nil },
		20*time.Second, 20*time.Millisecond, "the started client's poll adopts the delegation")
	return e, running
}

// The started client's sweep reads each row through startup's readFinal. An
// unverified binding whose row is committed is verified and activated; one
// whose row is still pending (due after the test, so the started worker does
// not send it) is passed over with no error and no write. The pending one is
// older, so the sweep reaches it first in the batch that activates the other.
func TestStartedSweepReadsThroughReadFinal(t *testing.T) {
	f := newFixture(t)
	p := f.newAccount(t, "")
	f.sign(t, p)
	_, err := f.admin.ExecContext(t.Context(), `UPDATE authority_outbox SET next_attempt_at = NOW() + interval '1 hour'
		WHERE account_id = $1`, p.user)
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), receiptMarkSQL, p.user, p.requestID(), receiptUnverified)
	require.NoError(t, err)
	before := bindingOf(t, f.db, p.user)
	a := f.newAccount(t, "")
	f.unverified(t, f.unreadEnroller(t), a)

	_, running := f.startClient(t, securityevent.Discard)
	require.Eventually(t, func() bool {
		running.Live().Nudge()
		return bindingOf(t, f.db, a.user).status == string(keystatus.Active)
	}, 20*time.Second, 50*time.Millisecond, "the started sweep activates the committed row's binding")
	assert.Equal(t, before, bindingOf(t, f.db, p.user), "the pending row's binding and its updated_at are unchanged")
	var state string
	require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT state FROM authority_outbox WHERE account_id = $1`,
		p.user).Scan(&state))
	assert.Equal(t, statePending, state)
	assert.NotContains(t, f.logs.String(), `"class":"`+classSweep+`"`, "no sweep row failed")
}

// The receipt bounds its lock waits at 3 s: with the binding held FOR UPDATE
// past that, it fails with 55P03 well inside 5 s, and the record rolls back
// with it, so the outbox row and the binding stay pending.
func TestReceiptLockWaitIsBounded(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body, outcome := f.signed(t, a)
	holder, err := f.admin.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback() }()
	_, err = holder.ExecContext(t.Context(), `SELECT 1 FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`, a.user)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	start := time.Now()
	r := f.runReceipt(ctx, a, body, "committed", outcome)
	elapsed := time.Since(start)
	require.NoError(t, holder.Rollback())
	var pqErr *pq.Error
	require.ErrorAs(t, r.err, &pqErr)
	assert.Equal(t, sqlstateLockTimeout, string(pqErr.Code))
	assert.Less(t, elapsed, 5*time.Second)
	var state string
	require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT state FROM authority_outbox WHERE account_id = $1`,
		a.user).Scan(&state))
	assert.Equal(t, statePending, state, "the record rolled back")
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Pending), b.status)
	assert.Equal(t, receiptNone, b.receipt)
}

// Wired through startup.Start against the in-process authority, the
// route's synchronous Deliver sends the row, the registered receipt verifies
// the committed answer, and the route answers 200 active.
func TestEnrollAnswers200Active(t *testing.T) {
	f := newFixture(t)
	e := f.startEnroller(t)
	a := f.newAccount(t, "")
	status, body := e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, string(keystatus.Active), body["key_status"])
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Active), b.status)
	assert.Equal(t, "verified", b.receipt)
}

// recorder keeps every security event the started client emits.
type recorder struct {
	mu     sync.Mutex
	events []securityevent.Event
}

func (r *recorder) Emit(_ context.Context, e securityevent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// of is the recorded events with reason.
func (r *recorder) of(reason securityevent.ReasonCode) []securityevent.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var got []securityevent.Event
	for _, e := range r.events {
		if e.ReasonCode == reason {
			got = append(got, e)
		}
	}
	return got
}

// requireOneEvent asserts the started client emitted exactly one event with
// reason: a denied security_control of severity sev whose evidence is
// requestID, naming no account.
func requireOneEvent(t *testing.T, rec *recorder, reason securityevent.ReasonCode, sev securityevent.Severity,
	requestID, user string) {
	t.Helper()
	require.Eventually(t, func() bool { return len(rec.of(reason)) > 0 }, 10*time.Second, 10*time.Millisecond,
		"no %s event", reason)
	got := rec.of(reason)
	require.Len(t, got, 1)
	assert.Equal(t, securityevent.Event{EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeDenied,
		Severity: sev, ReasonCode: reason, EvidenceRef: requestID}, got[0])
	assert.NotContains(t, fmt.Sprintf("%+v", got[0]), user, "the event names no account")
}

// newTappedFixture is newFixture whose node passes each answer of the
// in-process authority through tap and sends what tap returns.
func newTappedFixture(t *testing.T, tap func(answer []byte) []byte) *fixture {
	t.Helper()
	linuxOnly(t)
	db, admin := enrollDB(t)
	a := authorityinproc.Start(t, withoutEnrollExisting)
	submit := a.Routes()["POST /v1/transactions"]
	return finish(t, db, admin, a.Realm, a, map[string]http.HandlerFunc{
		"POST /v1/transactions": func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			submit(rec, r)
			w.WriteHeader(rec.Code)
			_, _ = w.Write(tap(rec.Body.Bytes()))
		},
	})
}

// Wired through startup.Start, a committed answer whose result signature
// changed on the way is refused, and the started client's receipt hook
// raises one critical event naming the request.
func TestEnrollRefusedReceiptEmitsOneEvent(t *testing.T) {
	f := newTappedFixture(t, func(answer []byte) []byte {
		c, err := ac.CheckCommitted(answer)
		if err != nil {
			return answer
		}
		c.ResultSig = slices.Clone(c.ResultSig)
		c.ResultSig[len(c.ResultSig)-1] ^= 0x01
		return c.Encode()
	})
	rec := &recorder{}
	e := f.startEnrollerEmitting(t, rec)
	a := f.newAccount(t, "")
	status, body := e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, string(keystatus.Blocked), body["key_status"])
	requireBlocked(t, f.db, a.user, "receipt_mismatch", "refused")
	requireOneEvent(t, rec, securityevent.ReasonAuthorityEnrollReceiptRefused, securityevent.SeverityCritical,
		a.requestID(), a.user)
	assert.Empty(t, rec.of(securityevent.ReasonAuthorityKeyBindingBlocked))
}

// Wired through startup.Start, the credential epoch moves after the
// authority committed and before the receipt, as a password change would, so
// the receipt blocks the binding credential_moved and the started client's
// receipt hook raises one event naming the request. The move is a direct
// write, not the password route: that route takes about 2 s under -race,
// all of it inside the submit's 5 s delivery bound.
func TestEnrollBlockedReceiptEmitsOneEvent(t *testing.T) {
	var (
		once sync.Once
		move func() // set before the submit
	)
	f := newTappedFixture(t, func(answer []byte) []byte { once.Do(move); return answer })
	rec := &recorder{}
	e := f.startEnrollerEmitting(t, rec)
	a := f.newAccount(t, "")
	// moveEpoch's statement: the node's goroutine runs it, so it may not call
	// require.
	var moveErr error
	move = func() {
		_, moveErr = f.admin.Exec(`UPDATE users SET credential_epoch = $2 WHERE id = $1`, a.user, uuid.NewString())
	}
	status, body := e.Enroll(f.as(t, a.user), a.user, "", a.body(t, clientHalf(a.built)))
	require.NoError(t, moveErr, "the epoch moved between the submit and the receipt")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, string(keystatus.Blocked), body["key_status"])
	requireBlocked(t, f.db, a.user, "credential_moved", "verified")
	requireOneEvent(t, rec, securityevent.ReasonAuthorityKeyBindingBlocked, securityevent.SeverityMedium,
		a.requestID(), a.user)
	assert.Empty(t, rec.of(securityevent.ReasonAuthorityEnrollReceiptRefused))
}

// The route signs enroll_new only: an intent for another op is a 400 before
// TxSign runs.
func TestEnrollSignsOnlyEnrollNew(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	in, err := ac.DecodeIntent(a.built.Parts.Submit.Intent)
	require.NoError(t, err)
	in.Op = ac.OpRotateEK
	sub := clientHalf(a.built)
	sub.Intent = in.Encode()
	require.NotNil(t, sub.Intent)
	status, body := f.e.Enroll(f.as(t, a.user), a.user, "", a.body(t, sub))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, map[string]string{"error": msgInvalid}, body)
	requireNothingStored(t, f.db, a.user)
}

// End to end: the routes of a test server whose router reaches a real
// Enroller.

const (
	challengePath  = "/api/v1/users/me/keys/enrollment/challenge"
	enrollmentPath = "/api/v1/users/me/keys/enrollment"
	e2ePassword    = "TestPassword123!" // pragma: allowlist secret
)

// serve sends body to ts's router as one request from remote ("" for the
// test peer), with token as its bearer when it is not "". The body is sent
// as given, so a test can send bytes that are not JSON.
func serve(ts *testhelpers.TestServer, method, path string, body []byte, token, remote string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if remote != "" {
		req.RemoteAddr = remote
	}
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)
	return w
}

func jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// suffix is a fresh lower-case name suffix, without the 7 that spells "bot" in b07.
func suffix() string { return strings.NewReplacer("-", "", "7", "g").Replace(uuid.NewString())[:10] }

// userByEmail is the id of the account with email.
func userByEmail(t *testing.T, db *sql.DB, email string) string {
	t.Helper()
	var id string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT id FROM users WHERE email = $1`, email).Scan(&id))
	return id
}

// signUp registers and confirms a password account whose public key is spki
// through the HTTP routes, then signs in, and returns the account's id and
// access token.
func signUp(t *testing.T, ts *testhelpers.TestServer, spki []byte) (user, token string) {
	t.Helper()
	s := suffix()
	email := "e2e-" + s + "@test.concord.chat"
	_, wrapped, salt := testhelpers.E2EETestKeys()
	w := serve(ts, http.MethodPost, "/api/v1/auth/register", jsonBody(t, map[string]any{
		"email": email, "username": "e2e" + s, "password": e2ePassword, "age_confirmation": true,
		"terms_accepted": true, "privacy_accepted": true,
		"public_key": base64.StdEncoding.EncodeToString(spki), "wrapped_private_key": wrapped, "key_derivation_salt": salt,
	}), "", "")
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var reg struct {
		PendingID string `json:"pending_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reg))
	w = serve(ts, http.MethodPost, "/api/v1/auth/register/confirm", jsonBody(t, map[string]string{
		"pending_id": reg.PendingID, "code": testhelpers.FetchVerificationCode(t, ts, reg.PendingID)}), "", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = serve(ts, http.MethodPost, "/api/v1/auth/login", jsonBody(t, map[string]string{"email": email, "password": e2ePassword}), "", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return userByEmail(t, ts.DB, email), accessToken(t, w)
}

// ssoSignUp creates an account whose public key is spki through the SSO
// create path, as the oauth integration tests drive it: an sso_token the
// provider callback would have stored, then complete-registration.
func ssoSignUp(t *testing.T, ts *testhelpers.TestServer, spki []byte) (user, token string) {
	t.Helper()
	s := suffix()
	email := "e2e-sso-" + s + "@example.test"
	ssoToken := "sso-token-e2e-" + s
	require.NoError(t, ts.Redis.Set(t.Context(), "sso_token:"+ssoToken, jsonBody(t, map[string]any{
		"provider": "google", "provider_user_id": "e2e-sso-" + s, "provider_email": email, "name": "E2E SSO",
		"branch": "new_user", "created_at": time.Now().UTC().Format(time.RFC3339),
	}), 15*time.Minute).Err())
	_, wrapped, salt := testhelpers.E2EETestKeys()
	w := serve(ts, http.MethodPost, "/api/v1/auth/sso/google/complete-registration", jsonBody(t, map[string]any{
		"sso_token": ssoToken, "username": "e2esso" + s, "password": "TestPassphrase!12345", // pragma: allowlist secret
		"terms_accepted": true, "privacy_accepted": true,
		"wrapped_private_key": wrapped, "key_derivation_salt": salt, "public_key": base64.StdEncoding.EncodeToString(spki),
	}), "", "")
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	return userByEmail(t, ts.DB, email), accessToken(t, w)
}

func accessToken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.NotEmpty(t, body.AccessToken)
	return body.AccessToken
}

// enrollOverRoutes is the client's side of enrollment for a session whose
// account holds the EK k: it asks for the challenge, decrypts it with the EK
// private key under the account's label, and submits a client half built
// for the account and k with the nonce. It returns the request id and the
// submit's answer.
func (f *fixture) enrollOverRoutes(t *testing.T, ts *testhelpers.TestServer, user, token string,
	k authoritytest.LegacyKey) (string, *httptest.ResponseRecorder) {
	t.Helper()
	w := serve(ts, http.MethodPost, challengePath, nil, token, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var ch map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
	require.Equal(t, "rsa-oaep-4096-sha256", ch["alg"])
	ct, err := base64.StdEncoding.DecodeString(ch["ciphertext"])
	require.NoError(t, err)
	nonce, err := rsa.DecryptOAEP(sha256.New(), nil, k.Priv, ct, []byte("concord-enroll-challenge-v1:"+user))
	require.NoError(t, err)
	acct := f.r.NewAccount(t)
	acct.ID = user
	built := acct.Build(t, realKeySpec(k))
	return built.Parts.Intent.RequestID, serve(ts, http.MethodPost, enrollmentPath,
		bodyWith(t, clientHalf(built), nonce), token, "")
}

// requireActiveOverRoutes asserts the submit answered 200 active and the
// key read reports key_status active.
func requireActiveOverRoutes(t *testing.T, ts *testhelpers.TestServer, user, token, requestID string,
	w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"request_id":"`+requestID+`","key_status":"active"}`, w.Body.String())
	r := serve(ts, http.MethodGet, "/api/v1/users/"+user+"/public-key", nil, token, "")
	require.Equal(t, http.StatusOK, r.Code, r.Body.String())
	var key struct {
		KeyStatus string `json:"key_status"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &key))
	assert.Equal(t, string(keystatus.Active), key.KeyStatus)
}

// requireMarked asserts sign-up wrote the registration marker.
func requireMarked(t *testing.T, db *sql.DB, user string) {
	t.Helper()
	b := bindingOf(t, db, user)
	assert.Equal(t, string(keystatus.Unenrolled), b.status)
	assert.True(t, b.registered, "sign-up wrote the registration marker")
}

func TestPasswordSignUpEnrollsToActive(t *testing.T) {
	f := newFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.startEnroller(t), true)
	k := authoritytest.NewLegacyKey(t)
	user, token := signUp(t, ts, k.SPKI)
	requireMarked(t, f.db, user)
	requestID, w := f.enrollOverRoutes(t, ts, user, token, k)
	requireActiveOverRoutes(t, ts, user, token, requestID, w)
}

func TestSSOSignUpEnrollsToActive(t *testing.T) {
	f := newFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.startEnroller(t), true)
	k := authoritytest.NewLegacyKey(t)
	user, token := ssoSignUp(t, ts, k.SPKI)
	requireMarked(t, f.db, user)
	requestID, w := f.enrollOverRoutes(t, ts, user, token, k)
	requireActiveOverRoutes(t, ts, user, token, requestID, w)
}

// An account created while the client was unset has no marker, so neither
// route admits it even once an enroller is wired.
func TestAccountCreatedWhileUnsetIsNotEligible(t *testing.T) {
	f := newSubmitFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, false)
	k := authoritytest.NewLegacyKey(t)
	user, token := signUp(t, ts, k.SPKI)
	var n int
	require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`,
		user).Scan(&n))
	require.Zero(t, n, "sign-up with the client unset writes no marker")
	notEligible := `{"error":"` + msgNotEligible + `","code":"` + codeNotEligible + `"}`

	w := serve(ts, http.MethodPost, challengePath, nil, token, "")
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.JSONEq(t, notEligible, w.Body.String())

	acct := f.r.NewAccount(t)
	acct.ID = user
	built := acct.Build(t, realKeySpec(k))
	w = serve(ts, http.MethodPost, enrollmentPath, bodyWith(t, clientHalf(built), make([]byte, txsign.ChallengeLen)), token, "")
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.JSONEq(t, notEligible, w.Body.String())
	assert.Zero(t, outboxRows(t, f.db, user))
}

// emailOf is the email of the account user.
func emailOf(t *testing.T, db *sql.DB, user string) string {
	t.Helper()
	var email string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT email FROM users WHERE id = $1`, user).Scan(&email))
	return email
}

// login signs email in with password and returns the access token.
func login(t *testing.T, ts *testhelpers.TestServer, email, password string) string {
	t.Helper()
	w := serve(ts, http.MethodPost, "/api/v1/auth/login", jsonBody(t, map[string]string{"email": email, "password": password}), "", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return accessToken(t, w)
}

// Decision 26: the registration factor attests the key written at sign-up.
// A signed-up account whose key a recovery reset or ReplaceMyKeys moved
// before it enrolled holds key_version 2, and both routes refuse it
// not-eligible, even to a caller that holds the new key's EK and answers a
// stored challenge. The reset is the red-team's attack: the victim's email
// alone installs the attacker's key, and the marker survives it.
func TestReplacedOrResetKeyIsNotEligible(t *testing.T) {
	f := newSubmitFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, true)
	_, wrapped, salt, signUpKey := e2eKeyMaterial(t)
	const newPassword = "NewStrongPassword456!" // pragma: allowlist secret
	notEligible := `{"error":"` + msgNotEligible + `","code":"` + codeNotEligible + `"}`
	for _, tc := range []struct {
		name string
		// move installs spki as user's key and returns a fresh access token.
		move func(t *testing.T, user, email, token string, spki []byte) string
	}{
		{"RecoveryResetAccount", func(t *testing.T, user, email, _ string, spki []byte) string {
			// Its own peer, so the per-IP recovery limits never refuse it.
			const remote = "198.51.100.1:40000"
			reset := jsonBody(t, map[string]any{
				"recovery_token": recoveryToken(t, ts, testhelpers.TestUser{ID: user, Email: email}, remote),
				"new_password":   newPassword, "wrapped_private_key": wrapped, "key_derivation_salt": salt,
				"key_derivation_alg": "argon2id", "public_key": base64.StdEncoding.EncodeToString(spki),
				"acknowledge_data_loss": true})
			w := serve(ts, http.MethodPost, "/api/v1/auth/recovery/reset-account", reset, "", remote)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			return login(t, ts, email, newPassword)
		}},
		{"ReplaceMyKeys", func(t *testing.T, _, email, token string, spki []byte) string {
			replace := jsonBody(t, map[string]any{"wrapped_private_key": wrapped, "key_derivation_salt": salt,
				"public_key": base64.StdEncoding.EncodeToString(spki), "acknowledge_data_loss": true,
				"current_password": e2ePassword})
			w := serve(ts, http.MethodPut, "/api/v1/users/me/keys", replace, token, "")
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			return login(t, ts, email, e2ePassword)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, token := signUp(t, ts, signUpKey)
			k := authoritytest.NewLegacyKey(t) // the key the move installs
			token = tc.move(t, user, emailOf(t, f.db, user), token, k.SPKI)
			key, version := publicKeyOf(t, f.db, user)
			require.Equal(t, k.SPKI, key)
			require.Equal(t, 2, version)
			requireMarked(t, f.db, user)

			w := serve(ts, http.MethodPost, challengePath, nil, token, "")
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.JSONEq(t, notEligible, w.Body.String())

			// The submit, under a challenge stored as the route stores one and
			// answered with its nonce.
			acct := f.r.NewAccount(t)
			acct.ID = user
			built := acct.Build(t, realKeySpec(k))
			w = serve(ts, http.MethodPost, enrollmentPath, bodyWith(t, clientHalf(built), f.setChallenge(t, user)), token, "")
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.JSONEq(t, notEligible, w.Body.String())
			assert.Zero(t, outboxRows(t, f.db, user))
			assert.Equal(t, string(keystatus.Unenrolled), bindingOf(t, f.db, user).status)
		})
	}
}

// markUser makes the test server's user an account that may enroll: its
// public_keys row holds the EK of a built enroll_new, its binding is
// unenrolled with the marker, and an EK challenge is stored.
func (f *fixture) markUser(t *testing.T, user string) *account {
	t.Helper()
	acct := f.r.NewAccount(t)
	acct.ID = user
	b := acct.Build(t, enrollSpec(""))
	_, err := f.db.ExecContext(t.Context(), `UPDATE public_keys SET public_key = $2 WHERE user_id = $1`, user, b.EKSPKI)
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), `INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'unenrolled', NOW())`, user)
	require.NoError(t, err)
	a := &account{user: user, acct: acct, built: b}
	a.response = f.setChallenge(t, user)
	return a
}

// Review Focus 4, through the route and the real Enroller: a body that is not
// JSON, or whose base64 does not decode, answers 400 with the fixed message
// alone and stores nothing.
func TestEnrollMyKeyRefusesBadBodies(t *testing.T) {
	f := newSubmitFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, true)
	badField := func(field string) func(t *testing.T, valid []byte) []byte {
		return func(t *testing.T, valid []byte) []byte {
			var m map[string]any
			require.NoError(t, json.Unmarshal(valid, &m))
			m[field] = "zq!!not-base64!!" + field
			return jsonBody(t, m)
		}
	}
	// Each case has its own account: the route admits three calls a minute
	// per user.
	n := 0
	for name, bad := range map[string]func(t *testing.T, valid []byte) []byte{
		"not JSON":                      func(*testing.T, []byte) []byte { return []byte("zq-not-json <intent>") },
		"truncated JSON":                func(_ *testing.T, valid []byte) []byte { return valid[:len(valid)/2] },
		"bad base64 intent":             badField("intent"),
		"bad base64 ek_binding":         badField("ek_binding"),
		"bad base64 challenge_response": badField("challenge_response"),
	} {
		n++
		t.Run(name, func(t *testing.T) {
			user := ts.CreateTestUser(t, fmt.Sprintf("e2ebadbody%d", n))
			a := f.markUser(t, user.ID)
			w := serve(ts, http.MethodPost, enrollmentPath, bad(t, a.body(t, clientHalf(a.built))), user.AccessToken, "")
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, `{"error":"`+msgInvalid+`"}`, w.Body.String(), "the answer echoes no input byte")
			assert.NotContains(t, w.Body.String(), "zq")
			requireNothingStored(t, f.db, user.ID)
		})
	}
	// Control: the same route and fixture with a well-formed body signs.
	user := ts.CreateTestUser(t, "e2ebadbodycontrol")
	a := f.markUser(t, user.ID)
	w := serve(ts, http.MethodPost, enrollmentPath, a.body(t, clientHalf(a.built)), user.AccessToken, "")
	assert.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
}

// Lock pairs (spec § 6): each pair runs lockRuns times, in both orders (see
// raceOrdered), and no run may outlast lockDeadline.

const (
	lockRuns     = 50
	lockDeadline = 10 * time.Second
)

// race runs a and b at once and fails the test when they have not both
// returned within lockDeadline: a deadlock, or a lock wait past the 3 s
// bound that did not end in an answer.
func race(t *testing.T, a, b func(ctx context.Context)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), lockDeadline)
	defer cancel()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, fn := range []func(context.Context){a, b} {
		wg.Go(func() { <-start; fn(ctx) })
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	close(start)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("a lock pair did not finish within %s", lockDeadline)
	}
}

// The probes awaitUsersLock runs on the users row.
const (
	// probeShare conflicts with every lock a writer of the row takes.
	probeShare = `SELECT 1 FROM users WHERE id = $1 FOR SHARE NOWAIT`
	// probeGone takes no lock, so it reports only that the row is gone: the
	// erasure locks the row, FOR UPDATE included, in earlier transactions
	// than its DELETE, so no lock conflict marks the DELETE itself.
	probeGone = `SELECT 1 FROM users WHERE id = $1`
)

// raceOrdered races run i of a pair whose side a is a request that locks
// user's users row. On even runs both start at once. Released at once, one
// side reaches its lock first every time, so on odd runs b waits until a
// holds the row in a mode probe conflicts with (or the row is gone, or a
// returned) and its first lock then queues behind a's: both orders are
// reached.
func (f *fixture) raceOrdered(t *testing.T, i int, user, probe string, a, b func(context.Context)) {
	t.Helper()
	if i%2 == 0 {
		race(t, a, b)
		return
	}
	done := make(chan struct{})
	wait := done
	if probe == probeGone {
		// The erasure answers 204 before its users row is gone, so b waits
		// for the row to go, never for the answer.
		wait = nil
	}
	race(t, func(ctx context.Context) { defer close(done); a(ctx) },
		func(ctx context.Context) { f.awaitUsersLock(ctx, probe, user, wait); b(ctx) })
}

// awaitUsersLock returns once another transaction holds user's users row in
// a mode probe conflicts with, the row is gone, done is closed, or ctx ends.
func (f *fixture) awaitUsersLock(ctx context.Context, probe, user string, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		default:
		}
		var one int
		err := f.db.QueryRowContext(ctx, probe, user).Scan(&one)
		var pqErr *pq.Error
		if errors.Is(err, sql.ErrNoRows) || errors.As(err, &pqErr) && string(pqErr.Code) == sqlstateLockTimeout {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// requireBothOrders asserts a pair reached each order at least once.
func requireBothOrders(t *testing.T, first, second int, names string) {
	t.Helper()
	t.Logf("%s: %d / %d", names, first, second)
	assert.Positive(t, first, "%s: the first order was never reached", names)
	assert.Positive(t, second, "%s: the second order was never reached", names)
}

// receiptResult is one receipt transaction's outcome.
type receiptResult struct {
	proceed bool
	signal  string
	err     error
}

// runReceipt is fixture.receipt for a goroutine that may not fail the test:
// Prepare, the record, then Apply when Prepare returned proceed, in one
// transaction, with every failure returned.
func (f *fixture) runReceipt(ctx context.Context, a *account, body []byte, state string, outcome []byte) (r receiptResult) {
	tx, err := f.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return receiptResult{err: err}
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			r.err = errors.Join(r.err, rbErr)
		}
	}()
	if r.proceed, r.err = f.e.Prepare(ctx, tx, body); r.err != nil {
		return r
	}
	res, err := tx.ExecContext(ctx, recordSQL, a.user, a.requestID(), state, outcome)
	if err != nil {
		r.err = err
		return r
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		r.err = errors.Join(fmt.Errorf("the record applied to %d rows", n), err)
		return r
	}
	if r.proceed {
		if r.signal, r.err = f.e.Apply(ctx, tx, body, state, outcome); r.err != nil {
			return r
		}
	}
	r.err = tx.Commit()
	return r
}

// signed signs a's enroll_new, so its binding is pending, and returns the
// stored body and the authority's committed answer.
func (f *fixture) signed(t *testing.T, a *account) (body, outcome []byte) {
	t.Helper()
	body = f.sign(t, a)
	return body, f.committed(t, body)
}

func publicKeyOf(t *testing.T, db *sql.DB, user string) (key []byte, version int) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT public_key, key_version FROM public_keys WHERE user_id = $1`,
		user).Scan(&key, &version))
	return key, version
}

// e2eKeyMaterial is the test key material the replace and reset bodies
// carry, and its public key decoded.
func e2eKeyMaterial(t *testing.T) (pub, wrapped, salt string, pubBytes []byte) {
	t.Helper()
	pub, wrapped, salt = testhelpers.E2EETestKeys()
	pubBytes, err := base64.StdEncoding.DecodeString(pub)
	require.NoError(t, err)
	return pub, wrapped, salt, pubBytes
}

// The submit and ReplaceMyKeys both lock users first. Either the submit wins
// and ReplaceMyKeys answers 409, or ReplaceMyKeys wins: it moved the
// credential epoch, so the submit's session is refused (401) and nothing is
// stored.
func TestLocksSubmitAndReplaceMyKeys(t *testing.T) {
	f := newSubmitFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, true)
	pub, wrapped, salt, pubBytes := e2eKeyMaterial(t)
	var submitFirst, replaceFirst int
	for i := range lockRuns {
		user := ts.CreateTestUser(t, fmt.Sprintf("lockreplace%02d", i))
		a := f.markUser(t, user.ID)
		submit := a.body(t, clientHalf(a.built))
		replace := jsonBody(t, map[string]any{"wrapped_private_key": wrapped, "key_derivation_salt": salt,
			"public_key": pub, "acknowledge_data_loss": true, "current_password": user.Password})
		var sw, rw *httptest.ResponseRecorder
		f.raceOrdered(t, i, user.ID, probeShare, func(context.Context) {
			rw = serve(ts, http.MethodPut, "/api/v1/users/me/keys", replace, user.AccessToken, "")
		}, func(context.Context) { sw = serve(ts, http.MethodPost, enrollmentPath, submit, user.AccessToken, "") })
		key, _ := publicKeyOf(t, f.db, user.ID)
		switch {
		case sw.Code == http.StatusAccepted:
			submitFirst++
			require.Equal(t, http.StatusConflict, rw.Code, "run %d: %s", i, rw.Body.String())
			assert.Contains(t, rw.Body.String(), `"code":"authority_key_bound"`)
			assert.Equal(t, string(keystatus.Pending), bindingOf(t, f.db, user.ID).status)
			assert.Equal(t, 1, outboxRows(t, f.db, user.ID))
			assert.Equal(t, a.built.EKSPKI, key, "the bound key did not move")
		case rw.Code == http.StatusOK:
			replaceFirst++
			require.Equal(t, http.StatusUnauthorized, sw.Code, "run %d: %s", i, sw.Body.String())
			requireNothingStored(t, f.db, user.ID)
			assert.Equal(t, pubBytes, key)
		default:
			t.Fatalf("run %d: submit %d %s, ReplaceMyKeys %d %s", i, sw.Code, sw.Body.String(), rw.Code, rw.Body.String())
		}
	}
	requireBothOrders(t, submitFirst, replaceFirst, "submit first / ReplaceMyKeys first")
}

// The receipt locks users FOR SHARE and ChangePassword FOR NO KEY UPDATE.
// Either the receipt activates first, or the password moved the credential
// epoch first and the receipt blocks the binding credential_moved.
func TestLocksReceiptAndChangePassword(t *testing.T) {
	f := newFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, true)
	_, wrapped, salt, _ := e2eKeyMaterial(t)
	var receiptFirst, passwordFirst int
	for i := range lockRuns {
		user := ts.CreateTestUser(t, fmt.Sprintf("lockpassword%02d", i))
		a := f.markUser(t, user.ID)
		body, outcome := f.signed(t, a)
		change := jsonBody(t, map[string]any{"current_password": user.Password, "new_password": "NewStrongPassword456!", // pragma: allowlist secret
			"wrapped_private_key": wrapped, "key_derivation_salt": salt})
		var r receiptResult
		var cw *httptest.ResponseRecorder
		f.raceOrdered(t, i, user.ID, probeShare, func(context.Context) {
			cw = serve(ts, http.MethodPost, "/api/v1/users/me/password", change, user.AccessToken, "")
		}, func(ctx context.Context) { r = f.runReceipt(ctx, a, body, "committed", outcome) })
		require.NoError(t, r.err, "run %d", i)
		require.True(t, r.proceed)
		require.Equal(t, http.StatusOK, cw.Code, "run %d: %s", i, cw.Body.String())
		switch b := bindingOf(t, f.db, user.ID); b.status {
		case string(keystatus.Active):
			receiptFirst++
			assert.Equal(t, "verified", b.receipt)
			assert.Empty(t, r.signal)
		case string(keystatus.Blocked):
			passwordFirst++
			requireBlocked(t, f.db, user.ID, "credential_moved", "verified")
			assert.Equal(t, authorityclient.SignalBindingBlocked, r.signal)
		default:
			t.Fatalf("run %d: the binding ended %s", i, b.status)
		}
	}
	requireBothOrders(t, receiptFirst, passwordFirst, "receipt first / ChangePassword first")
}

// recoveryToken verifies a seeded recovery code from remote and returns the
// recovery token.
func recoveryToken(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, remote string) string {
	t.Helper()
	const code = "222333"
	hash := sha256.Sum256([]byte(code))
	require.NoError(t, ts.Redis.Set(t.Context(), "recovery_code:"+strings.ToLower(user.Email), jsonBody(t, map[string]any{
		"code_hash": hex.EncodeToString(hash[:]), "user_id": user.ID, "attempts": 0,
	}), 10*time.Minute).Err())
	w := serve(ts, http.MethodPost, "/api/v1/auth/recovery/verify-code",
		jsonBody(t, map[string]string{"email": user.Email, "code": code}), "", remote)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		RecoveryToken string `json:"recovery_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.NotEmpty(t, body.RecoveryToken)
	return body.RecoveryToken
}

// The reset supersedes the binding before it writes public_keys. Either the
// receipt activates first and the reset supersedes the active binding, or
// the reset supersedes the pending one first and the receipt is a no-op.
// Either way the reset's key write passes the fence.
func TestLocksReceiptAndRecoveryResetAccount(t *testing.T) {
	f := newFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, true)
	pub, wrapped, salt, pubBytes := e2eKeyMaterial(t)
	var receiptFirst, resetFirst int
	for i := range lockRuns {
		user := ts.CreateTestUser(t, fmt.Sprintf("lockreset%02d", i))
		a := f.markUser(t, user.ID)
		body, outcome := f.signed(t, a)
		_, version := publicKeyOf(t, f.db, user.ID)
		// Each run its own peer, so the per-IP recovery limits never refuse it.
		remote := fmt.Sprintf("203.0.113.%d:40000", i+1)
		reset := jsonBody(t, map[string]any{"recovery_token": recoveryToken(t, ts, user, remote),
			"new_password": "NewStrongPassword456!", "wrapped_private_key": wrapped, "key_derivation_salt": salt, // pragma: allowlist secret
			"key_derivation_alg": "argon2id", "public_key": pub, "acknowledge_data_loss": true})
		var r receiptResult
		var rw *httptest.ResponseRecorder
		f.raceOrdered(t, i, user.ID, probeShare, func(context.Context) {
			rw = serve(ts, http.MethodPost, "/api/v1/auth/recovery/reset-account", reset, "", remote)
		}, func(ctx context.Context) { r = f.runReceipt(ctx, a, body, "committed", outcome) })
		require.NoError(t, r.err, "run %d", i)
		require.Equal(t, http.StatusOK, rw.Code, "run %d: %s", i, rw.Body.String())
		assert.Empty(t, r.signal)
		b := bindingOf(t, f.db, user.ID)
		require.Equal(t, string(keystatus.Superseded), b.status, "run %d", i)
		if b.activated {
			receiptFirst++
		} else {
			resetFirst++
		}
		key, after := publicKeyOf(t, f.db, user.ID)
		assert.Equal(t, pubBytes, key)
		assert.Equal(t, version+1, after, "the reset wrote public_keys past the fence")
	}
	requireBothOrders(t, receiptFirst, resetFirst, "receipt first / RecoveryResetAccount first")
}

// logged reports whether a log line of class names requestID.
func logged(logs *logBuffer, class, requestID string) bool {
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, `"class":"`+class+`"`) && strings.Contains(line, requestID) {
			return true
		}
	}
	return false
}

// Erasure deletes the users row the receipt locks FOR SHARE. Either the
// receipt activates first and the erasure removes the active binding, or
// the erasure runs first and the receipt logs the orphan. The binding is
// gone either way.
func TestLocksReceiptAndErasure(t *testing.T) {
	f := newFixture(t)
	ts := testhelpers.SetupTestServerWithAuthority(t, f.e, true)
	var receiptFirst, erasureFirst int
	for i := range lockRuns {
		user := ts.CreateTestUser(t, fmt.Sprintf("lockerase%02d", i))
		a := f.markUser(t, user.ID)
		body, outcome := f.signed(t, a)
		erase := jsonBody(t, map[string]any{"password": user.Password, "confirmed_owned_server_ids": []string{}})
		var r receiptResult
		var ew *httptest.ResponseRecorder
		f.raceOrdered(t, i, user.ID, probeGone, func(context.Context) {
			ew = serve(ts, http.MethodPost, "/api/v1/privacy/erase-account", erase, user.AccessToken, "")
		}, func(ctx context.Context) { r = f.runReceipt(ctx, a, body, "committed", outcome) })
		require.NoError(t, r.err, "run %d", i)
		require.Equal(t, http.StatusNoContent, ew.Code, "run %d: %s", i, ew.Body.String())
		assert.Empty(t, r.signal)
		var n int
		require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`,
			user.ID).Scan(&n))
		require.Zero(t, n, "run %d: the binding went with the account", i)
		orphan := logged(f.logs, classReceiptOrphan, a.requestID())
		if r.proceed {
			receiptFirst++
			assert.False(t, orphan, "run %d: a receipt that applied is no orphan", i)
		} else {
			erasureFirst++
			assert.True(t, orphan, "run %d: the receipt after the erasure logs the orphan", i)
		}
	}
	requireBothOrders(t, receiptFirst, erasureFirst, "receipt first / erasure first")
}

// applyAgain is a second receipt for the stored answer: Prepare and Apply in
// one transaction, with no record, as a receipt for a row already final.
func (f *fixture) applyAgain(ctx context.Context, body, outcome []byte) (r receiptResult) {
	tx, err := f.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return receiptResult{err: err}
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			r.err = errors.Join(r.err, rbErr)
		}
	}()
	if r.proceed, r.err = f.e.Prepare(ctx, tx, body); r.err != nil || !r.proceed {
		return r
	}
	if r.signal, r.err = f.e.Apply(ctx, tx, body, "committed", outcome); r.err != nil {
		return r
	}
	r.err = tx.Commit()
	return r
}

// The sweep and a receipt both verify an inconclusive answer, users FOR
// SHARE then the binding FOR UPDATE. One of the two activates the binding;
// the other finds it active and does nothing.
func TestLocksSweepAndReceipt(t *testing.T) {
	f := newFixture(t)
	unread := f.unreadEnroller(t)
	for i := range lockRuns {
		a := f.newAccount(t, "")
		f.unverified(t, unread, a)
		var body, outcome []byte
		require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT body, outcome FROM authority_outbox
			WHERE account_id = $1 AND request_id = $2`, a.user, a.requestID()).Scan(&body, &outcome))
		var (
			s        signals
			sweepErr error
			r        receiptResult
		)
		race(t, func(ctx context.Context) { sweepErr = f.e.Sweep(ctx, outboxRead, s.on) },
			func(ctx context.Context) { r = f.applyAgain(ctx, body, outcome) })
		require.NoError(t, sweepErr, "run %d", i)
		require.NoError(t, r.err, "run %d", i)
		assert.Empty(t, s.got)
		assert.Empty(t, r.signal)
		b := bindingOf(t, f.db, a.user)
		assert.Equal(t, string(keystatus.Active), b.status, "run %d", i)
		assert.Equal(t, "verified", b.receipt)
		assert.True(t, b.activated)
	}
	assert.NotContains(t, f.logs.String(), classSweep, "no sweep row failed")
}
