package enroll

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/txsign"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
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
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, map[string]string{"request_id": a.requestID(), "key_status": "active"}, body)

	b := f.newAccount(t, "")
	f.rt.deliver = (&deliveries{answer: func(string, string) (string, error) { return "", context.DeadlineExceeded }}).deliver
	status, body = f.e.Enroll(t.Context(), b.user, "", b.body(t, clientHalf(b.built)))
	assert.Equal(t, http.StatusAccepted, status)
	assert.Equal(t, "pending", body["key_status"])
}

func TestEnrollSameIntentTwiceStoresOneRow(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	body := a.body(t, clientHalf(a.built))
	for range 2 {
		status, answer := f.e.Enroll(t.Context(), a.user, "", body)
		require.Equal(t, http.StatusAccepted, status, answer)
		assert.Equal(t, a.requestID(), answer["request_id"])
	}
	assert.Equal(t, 1, outboxRows(t, f.db, a.user))
}

func TestEnrollAnotherIntentSameIDIs409(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	status, _ := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
	require.Equal(t, http.StatusAccepted, status)
	other := a.acct.Build(t, enrollSpec(a.requestID()))
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(other)))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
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
	_, err := f.admin.ExecContext(t.Context(), `UPDATE users SET credential_epoch = 'epoch-2' WHERE id = $1`, a.user)
	require.NoError(t, err)
	body := a.body(t, clientHalf(a.built))
	status, answer := f.e.Enroll(t.Context(), a.user, "epoch-1", body)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, answer)
	requireNothingStored(t, f.db, a.user)

	status, _ = f.e.Enroll(t.Context(), a.user, "epoch-2", body)
	assert.Equal(t, http.StatusAccepted, status, "control: the current epoch signs")
}

// The account is the session's: an intent for another account is a 400 and
// stores nothing for either.
func TestEnrollNeverReadsTheAccountFromTheBody(t *testing.T) {
	f := newSubmitFixture(t)
	a, victim := f.newAccount(t, ""), f.newAccount(t, "")
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(victim.built)))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, map[string]string{"error": msgInvalid}, body)
	requireNothingStored(t, f.db, a.user)
	requireNothingStored(t, f.db, victim.user)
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
		status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
		requireChallengeFailed(t, status, body)
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("a wrong response", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, body := f.e.Enroll(t.Context(), a.user, "", bodyWith(t, clientHalf(a.built), make([]byte, txsign.ChallengeLen)))
		requireChallengeFailed(t, status, body)
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("an expired challenge", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.admin.ExecContext(t.Context(), `UPDATE account_key_bindings
			SET challenge_expires_at = NOW() - interval '1 second' WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
		requireChallengeFailed(t, status, body)
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("a response that is not 32 bytes", func(t *testing.T) {
		a := f.newAccount(t, "")
		for _, r := range [][]byte{nil, a.response[:txsign.ChallengeLen-1], append(append([]byte{}, a.response...), 0)} {
			status, body := f.e.Enroll(t.Context(), a.user, "", bodyWith(t, clientHalf(a.built), r))
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, map[string]string{"error": msgInvalid}, body)
		}
		requireNothingStored(t, f.db, a.user)
	})
	t.Run("a reused challenge", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, _ := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
		require.Equal(t, http.StatusAccepted, status)
		var stored []byte
		require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT body FROM authority_outbox WHERE account_id = $1`,
			a.user).Scan(&stored))
		_, _ = f.receipt(t, f.e, a, stored, "refused", []byte{0x02})
		requireUnenrolled(t, f.db, a.user)

		// A new request for the same key, sent with the response already used.
		again := a.acct.Build(t, sameKeySpec(a.built.EKSPKI))
		status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(again)))
		requireChallengeFailed(t, status, body)
		assert.Equal(t, 1, outboxRows(t, f.db, a.user), "no new outbox row")
		requireUnenrolled(t, f.db, a.user)

		status, _ = f.e.Enroll(t.Context(), a.user, "", bodyWith(t, clientHalf(again), f.setChallenge(t, a.user)))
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

	status, body := f.e.Challenge(t.Context(), a.user)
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

	status, answer := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
	requireChallengeFailed(t, status, answer) // the fixture's earlier challenge was replaced
	status, answer = f.e.Enroll(t.Context(), a.user, "", bodyWith(t, clientHalf(a.built), nonce))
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
		status, body := f.e.Challenge(t.Context(), a.user)
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, codeNotEligible, body["code"])
		requireNoChallenge(t, a.user)
	})
	t.Run("no binding", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.admin.ExecContext(t.Context(), `DELETE FROM account_key_bindings WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body := f.e.Challenge(t.Context(), a.user)
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, codeNotEligible, body["code"])
	})
	t.Run("pending", func(t *testing.T) {
		a := f.newAccount(t, "")
		status, _ := f.e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
		require.Equal(t, http.StatusAccepted, status)
		status, body := f.e.Challenge(t.Context(), a.user)
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, codePending, body["code"])
		requireNoChallenge(t, a.user)

		_, err := f.admin.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'active',
			receipt = 'verified', activated_at = NOW() WHERE user_id = $1`, a.user)
		require.NoError(t, err)
		status, body = f.e.Challenge(t.Context(), a.user)
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, codeAlreadyEnrolled, body["code"])
		requireNoChallenge(t, a.user)
	})
	t.Run("a key that is not an EK", func(t *testing.T) {
		a := f.newAccount(t, "")
		_, err := f.db.ExecContext(t.Context(), `UPDATE public_keys SET public_key = $2 WHERE user_id = $1`,
			a.user, []byte("not an rsa spki"))
		require.NoError(t, err)
		status, body := f.e.Challenge(t.Context(), a.user)
		assert.Equal(t, http.StatusUnprocessableEntity, status)
		assert.Equal(t, codeKeyMismatch, body["code"])
	})
	t.Run("control: an eligible account", func(t *testing.T) {
		status, _ := f.e.Challenge(t.Context(), f.newAccount(t, "").user)
		assert.Equal(t, http.StatusOK, status)
	})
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

	status, body := f.e.Challenge(t.Context(), victim.user)
	require.Equal(t, http.StatusOK, status)
	ct, err := base64.StdEncoding.DecodeString(body["ciphertext"])
	require.NoError(t, err)
	for _, guess := range [][]byte{make([]byte, txsign.ChallengeLen), ct[:txsign.ChallengeLen], victim.response} {
		status, answer := f.e.Enroll(t.Context(), victim.user, "", bodyWith(t, forged, guess))
		requireChallengeFailed(t, status, answer)
	}
	requireNothingStored(t, f.db, victim.user)

	// Control: the forged submit lacked only the nonce, which needs the EK.
	nonce, err := rsa.DecryptOAEP(sha256.New(), nil, k.Priv, ct, challengeLabel(victim.user))
	require.NoError(t, err)
	status, _ = f.e.Enroll(t.Context(), victim.user, "", bodyWith(t, forged, nonce))
	assert.Equal(t, http.StatusAccepted, status)
}

// The Enroller satisfies the startup wiring without startup importing it.
var _ startup.Enrollment = (*Enroller)(nil)

// Wired through startup.Start against the in-process authority, the
// route's synchronous Deliver sends the row, the registered receipt verifies
// the committed answer, and the route answers 200 active.
func TestEnrollAnswers200Active(t *testing.T) {
	f := newFixture(t)
	var e *Enroller
	ctx, cancel := context.WithCancel(t.Context())
	running, wait, err := startup.Start(ctx, f.c.cfg, f.db, securityevent.Discard, f.rt.log,
		func(r *startup.Running) (startup.Enrollment, error) {
			var err error
			e, err = New(r, f.db)
			return e, err
		})
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })
	require.Eventually(t, func() bool { _, err := running.Live().Signing(time.Now()); return err == nil },
		20*time.Second, 20*time.Millisecond, "the started client's poll adopts the delegation")

	a := f.newAccount(t, "")
	status, body := e.Enroll(t.Context(), a.user, "", a.body(t, clientHalf(a.built)))
	assert.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, string(keystatus.Active), body["key_status"])
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Active), b.status)
	assert.Equal(t, "verified", b.receipt)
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
	status, body := f.e.Enroll(t.Context(), a.user, "", a.body(t, sub))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, map[string]string{"error": msgInvalid}, body)
	requireNothingStored(t, f.db, a.user)
}
