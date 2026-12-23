package enroll

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// newSubmitFixture has no authority behind the node: the route backend's
// tests deliver through the fake runtime.
func newSubmitFixture(t *testing.T) *fixture {
	t.Helper()
	linuxOnly(t)
	db, admin := enrollDB(t)
	return finish(t, db, admin, authoritytest.NewRealm(t, withoutEnrollExisting), nil, nil)
}

// bodyOf is the route's JSON body for sub.
func bodyOf(t *testing.T, sub *ac.Submit) []byte {
	t.Helper()
	b, err := json.Marshal(request{Intent: sub.Intent, SigCandidate: sub.SigCandidate, EKBinding: sub.EKBinding,
		EKBindingSig: sub.EKBindingSig, DeviceIntent: sub.DeviceIntent, SigNewDevice: sub.SigNewDevice})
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
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(a.built)))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(a.built)))
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, map[string]string{"request_id": a.requestID(), "key_status": "active"}, body)

	b := f.newAccount(t, "")
	f.rt.deliver = (&deliveries{answer: func(string, string) (string, error) { return "", context.DeadlineExceeded }}).deliver
	status, body = f.e.Enroll(t.Context(), b.user, "", bodyOf(t, clientHalf(b.built)))
	assert.Equal(t, http.StatusAccepted, status)
	assert.Equal(t, "pending", body["key_status"])
}

func TestEnrollSameIntentTwiceStoresOneRow(t *testing.T) {
	f := newSubmitFixture(t)
	a := f.newAccount(t, "")
	body := bodyOf(t, clientHalf(a.built))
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
	status, _ := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(a.built)))
	require.Equal(t, http.StatusAccepted, status)
	other := a.acct.Build(t, enrollSpec(a.requestID()))
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(other)))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(a.built)))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(a.built)))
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
	body := bodyOf(t, clientHalf(a.built))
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
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, clientHalf(victim.built)))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, map[string]string{"error": msgInvalid}, body)
	requireNothingStored(t, f.db, a.user)
	requireNothingStored(t, f.db, victim.user)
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
	status, body := f.e.Enroll(t.Context(), a.user, "", bodyOf(t, sub))
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, map[string]string{"error": msgInvalid}, body)
	requireNothingStored(t, f.db, a.user)
}
