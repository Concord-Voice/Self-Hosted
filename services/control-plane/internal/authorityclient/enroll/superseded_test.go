package enroll

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// superseded enrolls n accounts under the authority's delegation N, renews it
// to N+1 before any answer is verified, and records each answer: the bindings
// are pending with receipt superseded, oldest first.
func (f *fixture) superseded(t *testing.T, n int) []*account {
	t.Helper()
	accounts, bodies, outcomes := make([]*account, n), make([][]byte, n), make([][]byte, n)
	for i := range accounts {
		accounts[i] = f.newAccount(t, "")
		bodies[i], outcomes[i] = f.signed(t, accounts[i])
	}
	old := f.r.Current
	next := f.a.Renew(t)
	f.c.writeTrust(t, old, next)
	f.c.node.Runs(t, next)
	sub, err := ac.DecodeSubmit(bodies[0])
	require.NoError(t, err)
	c, err := ac.CheckCommitted(outcomes[0])
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		f.c.live.Nudge()
		return f.c.live.VerifyPublished(bundleOf(sub, c), f.r.ID, accounts[0].user) == authorityclient.VerdictSuperseded
	}, 15*time.Second, 20*time.Millisecond, "the poll never read N+1")
	for i, a := range accounts {
		_, signal := f.receipt(t, f.e, a, bodies[i], "committed", outcomes[i])
		require.Empty(t, signal)
		requireSuperseded(t, f.db, a.user)
	}
	return accounts
}

// requireSuperseded asserts a binding the superseded sweep left as it was,
// and returns it.
func requireSuperseded(t *testing.T, db *sql.DB, user string) bindingRow {
	t.Helper()
	b := bindingOf(t, db, user)
	require.Equal(t, string(keystatus.Pending), b.status)
	require.Equal(t, receiptSuperseded, b.receipt)
	require.False(t, b.activated)
	return b
}

// genuine is a cover that reads the in-process authority.
func (f *fixture) genuine(t *testing.T) func(context.Context, string) ([]byte, error) {
	return func(_ context.Context, accountID string) ([]byte, error) { return f.a.Status(t, accountID), nil }
}

// restatus is a's status, changed by mutate and signed again by the realm.
func (f *fixture) restatus(t *testing.T, user string, mutate func(*ac.Status)) []byte {
	t.Helper()
	sg, err := ac.DecodeSigned(f.a.Status(t, user))
	require.NoError(t, err)
	st, err := ac.DecodeStatus(sg.Msg)
	require.NoError(t, err)
	mutate(&st)
	return f.r.SignStatus(t, st)
}

func TestSupersededSweepActivates(t *testing.T) {
	f := newFixture(t)
	a := f.superseded(t, 1)[0]
	var s signals
	require.NoError(t, f.e.Sweep(t.Context(), outboxRead, s.on))
	requireSuperseded(t, f.db, a.user) // control: the re-verify sweep does not clear it

	require.NoError(t, f.e.SweepSuperseded(t.Context(), f.genuine(t), outboxRead, s.on))
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Active), b.status)
	assert.Equal(t, receiptVerified, b.receipt)
	assert.True(t, b.activated)
	assert.Empty(t, s.got)
	assert.True(t, logged(f.logs, classReceiptVerified, a.requestID()))
	assert.NotContains(t, f.logs.String(), a.user, "no account id is logged")

	// An active binding is no longer due.
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(context.Context, string) ([]byte, error) {
		t.Error("an active binding was read again")
		return nil, errors.New("not due")
	}, outboxRead, s.on))
}

// A verified cover opens decision 15's checks and skips none of them.
func TestSupersededSweepStillBlocksWhatMoved(t *testing.T) {
	f := newFixture(t)
	accounts := f.superseded(t, 4)
	key, epoch, field, control := accounts[0], accounts[1], accounts[2], accounts[3]
	f.moveKeyVersion(t, key.user)
	f.moveEpoch(t, epoch.user)
	f.rewriteBinding(t, `UPDATE account_key_bindings SET ek_binding_digest = $2 WHERE user_id = $1`, field.user, make([]byte, 48))

	var s signals
	require.NoError(t, f.e.SweepSuperseded(t.Context(), f.genuine(t), outboxRead, s.on))
	requireBlocked(t, f.db, key.user, reasonKeyMoved, receiptVerified)
	requireBlocked(t, f.db, epoch.user, reasonCredentialMoved, receiptVerified)
	requireBlocked(t, f.db, field.user, reasonReceiptMismatch, receiptRefused)
	assert.Equal(t, string(keystatus.Active), bindingOf(t, f.db, control.user).status)
	assert.ElementsMatch(t, []string{key.requestID() + " " + authorityclient.SignalReceiptRefused,
		epoch.requestID() + " " + authorityclient.SignalBindingBlocked,
		field.requestID() + " " + authorityclient.SignalReceiptRefused}, s.got)
}

// A cover that is not verified leaves the binding pending and superseded and
// moves it to the back. Each account's credential epoch also moved, so a
// sweep that went on to the later checks would block it.
func TestSupersededSweepNeverBlocksOnACover(t *testing.T) {
	flip := func(p []byte) []byte { c := slices.Clone(p); c[len(c)-1] ^= 0x01; return c }
	nowMs := uint64(time.Now().UnixMilli())
	cases := []struct {
		name   string
		cover  func(f *fixture, user string) []byte
		forked bool
	}{
		{"sequence 0", func(f *fixture, user string) []byte {
			return f.restatus(t, uuid.NewString(), func(st *ac.Status) { st.AccountID = user })
		}, true},
		{"another entry", func(f *fixture, user string) []byte {
			return f.restatus(t, user, func(st *ac.Status) { st.HeadEntryDigest = flip(st.HeadEntryDigest) })
		}, true},
		{"moved past sequence 1", func(f *fixture, user string) []byte {
			return f.restatus(t, user, func(st *ac.Status) { st.Seq = 2 })
		}, false},
		{"held", func(f *fixture, user string) []byte {
			return f.restatus(t, user, func(st *ac.Status) { st.Held = 1 })
		}, false},
		{"expired", func(f *fixture, user string) []byte {
			return f.restatus(t, user, func(st *ac.Status) { st.AsOfMs, st.ValidUntilMs = nowMs-1_800_000, nowMs-600_000 })
		}, false},
		{"forged", func(f *fixture, user string) []byte {
			sg, err := ac.DecodeSigned(f.a.Status(t, user))
			require.NoError(t, err)
			sg.SigA = flip(sg.SigA)
			return sg.Encode()
		}, false},
		{"another account's", func(f *fixture, _ string) []byte { return f.a.Status(t, uuid.NewString()) }, false},
		{"none", func(*fixture, string) []byte { return nil }, false},
	}
	f := newFixture(t)
	accounts := f.superseded(t, len(cases))
	covers, before := map[string][]byte{}, map[string]time.Time{}
	var forked []string
	for i, tc := range cases {
		a := accounts[i]
		f.moveEpoch(t, a.user)
		covers[a.user], before[a.user] = tc.cover(f, a.user), bindingOf(t, f.db, a.user).updatedAt
		if tc.forked {
			forked = append(forked, a.requestID()+" "+authorityclient.SignalHeadRollback)
		}
	}
	var s signals
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(_ context.Context, user string) ([]byte, error) {
		return covers[user], nil
	}, outboxRead, s.on))
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := accounts[i]
			assert.True(t, requireSuperseded(t, f.db, a.user).updatedAt.After(before[a.user]), "moved to the back")
			assert.Equal(t, !tc.forked, logged(f.logs, classCoverInconclusive, a.requestID()))
			assert.NotContains(t, f.logs.String(), a.user, "no account id is logged")
		})
	}
	assert.Equal(t, forked, s.got, "only a forked cover raises a signal")
	assert.Contains(t, f.logs.String(), `"reason":"`+string(ac.ReasonBadSignature)+`"`, "the forged cover's reason")
	assert.NotContains(t, f.logs.String(), `"class":"`+classSweep+`"`)
}

// marked signs n accounts' enroll_new and marks each receipt superseded: due
// rows for the tests that never verify a cover, oldest first.
func (f *fixture) marked(t *testing.T, n int) []string {
	t.Helper()
	users := make([]string, n)
	for i := range users {
		a := f.newAccount(t, "")
		f.sign(t, a)
		_, err := f.db.ExecContext(t.Context(), receiptMarkSQL, a.user, a.requestID(), receiptSuperseded)
		require.NoError(t, err)
		users[i] = a.user
	}
	return users
}

// A failed cover moves its binding to the back, so 16 that always fail do not
// hold the 17th out. One that failed because the authority is down also ends
// the run, and moves back too: one account that always answers 503 must not
// end every run before the others are read.
func TestSupersededSweepCoverErrors(t *testing.T) {
	f := newSubmitFixture(t)
	users := f.marked(t, sweepBatch+1)
	sweep := func(fail func(i int) error) (read []string) {
		t.Helper()
		var s signals
		require.NoError(t, f.e.SweepSuperseded(t.Context(), func(_ context.Context, user string) ([]byte, error) {
			read = append(read, user)
			return nil, fail(len(read) - 1)
		}, func(context.Context, *sql.Tx, string, string) ([]byte, string, []byte, error) {
			t.Error("a failed cover opened a transaction")
			return nil, "", nil, errors.New("no cover")
		}, s.on))
		assert.Empty(t, s.got)
		return read
	}
	wrap := func(err error) error { return fmt.Errorf("send: authority URL 1: %w", err) }

	for i, down := range []error{wrap(send.ErrNoAuthority),
		wrap(&send.StatusError{Status: http.StatusServiceUnavailable, Code: "not_ready"})} {
		assert.Equal(t, users[i:i+1], sweep(func(int) error { return down }), "%v ends the run and moves back", down)
	}
	order := append(users[2:len(users):len(users)], users[:2]...)
	perAccount := []error{wrap(&send.StatusError{Status: http.StatusBadRequest, Code: "malformed"}),
		wrap(send.ErrResponseTooLarge), wrap(ac.ErrMalformed)}
	assert.Equal(t, order[:sweepBatch], sweep(func(i int) error { return perAccount[i%len(perAccount)] }),
		"another error goes on")
	assert.Equal(t, append([]string{order[sweepBatch]}, order[:sweepBatch-1]...),
		sweep(func(int) error { return perAccount[0] }), "each failed binding moved to the back")
	for _, u := range users {
		requireSuperseded(t, f.db, u)
	}
}

// A context that ends during the read ends the run and moves nothing.
func TestSupersededSweepStopsWithTheContext(t *testing.T) {
	f := newSubmitFixture(t)
	users := f.marked(t, 2)
	before := bindingOf(t, f.db, users[0]).updatedAt
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reads := 0
	var s signals
	require.ErrorIs(t, f.e.SweepSuperseded(ctx, func(context.Context, string) ([]byte, error) {
		reads++
		cancel()
		return nil, &send.StatusError{Status: http.StatusBadRequest, Code: "malformed"}
	}, outboxRead, s.on), context.Canceled)
	assert.Equal(t, 1, reads)
	assert.Equal(t, before, requireSuperseded(t, f.db, users[0]).updatedAt)
	assert.Empty(t, f.logs.String(), "a stopping server logs no failure")
}

// A stored row that does not read as a committed enroll_new fails its own
// transaction: it is logged, moved back and never blocked.
func TestSupersededSweepLeavesAnUnreadableRow(t *testing.T) {
	f := newFixture(t)
	users := f.marked(t, 4)
	a := f.newAccount(t, "")
	committed := f.committed(t, f.sign(t, a))
	before := map[string]time.Time{}
	for _, u := range users {
		before[u] = bindingOf(t, f.db, u).updatedAt
	}
	var s signals
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(context.Context, string) ([]byte, error) { return nil, nil },
		func(ctx context.Context, tx *sql.Tx, user, request string) ([]byte, string, []byte, error) {
			body, _, _, err := outboxRead(ctx, tx, user, request)
			require.NoError(t, err)
			switch user {
			case users[0]:
				return nil, "", nil, errors.New("the outbox read failed")
			case users[1]:
				return []byte("not a submit"), stateCommitted, nil, nil
			case users[2]:
				return body, stateRefused, committed, nil
			}
			return body, stateCommitted, []byte("not a committed answer"), nil
		}, s.on))
	assert.Empty(t, s.got)
	for _, u := range users {
		assert.True(t, requireSuperseded(t, f.db, u).updatedAt.After(before[u]), "moved to the back")
	}
	assert.Equal(t, len(users), strings.Count(f.logs.String(), `"class":"`+classSweep+`"`))
	assert.NotContains(t, f.logs.String(), classSweepTouch)
}

// An account reset that lands between the cover's read and the transaction
// wins: the sweep finds the binding no longer pending and writes nothing.
func TestSupersededSweepYieldsToAnAccountReset(t *testing.T) {
	f := newFixture(t)
	a := f.superseded(t, 1)[0]
	var reset bindingRow
	var s signals
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(_ context.Context, user string) ([]byte, error) {
		_, err := f.db.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'superseded', updated_at = NOW()
			WHERE user_id = $1`, user)
		require.NoError(t, err)
		reset = bindingOf(t, f.db, user)
		return f.a.Status(t, user), nil
	}, outboxRead, s.on))
	assert.Equal(t, string(keystatus.Superseded), reset.status)
	assert.Equal(t, reset, bindingOf(t, f.db, a.user), "the reset binding is unchanged")
	assert.False(t, logged(f.logs, classSweep, a.requestID()), "nothing to do is not a failure")
	assert.True(t, logged(f.logs, classReceiptStale, a.requestID()))
	assert.Empty(t, s.got)
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(context.Context, string) ([]byte, error) {
		t.Error("a reset binding is still due")
		return nil, errors.New("no cover")
	}, outboxRead, s.on))
}

// A reset that lands during a cover that fails is not moved back either.
func TestSupersededSweepTouchesOnlyWhatIsStillSuperseded(t *testing.T) {
	f := newSubmitFixture(t)
	user := f.marked(t, 1)[0]
	var reset bindingRow
	var s signals
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(context.Context, string) ([]byte, error) {
		_, err := f.db.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'superseded', updated_at = NOW()
			WHERE user_id = $1`, user)
		require.NoError(t, err)
		reset = bindingOf(t, f.db, user)
		return nil, &send.StatusError{Status: http.StatusBadRequest, Code: "malformed"}
	}, outboxRead, s.on))
	assert.Equal(t, reset, bindingOf(t, f.db, user))
}

// With one connection in the pool, a cover that needs it would wait forever
// for a transaction the sweep held open.
func TestSupersededSweepReadsTheCoverOutsideItsTransaction(t *testing.T) {
	f := newFixture(t)
	a := f.superseded(t, 1)[0]
	f.db.SetMaxOpenConns(1)
	var s signals
	require.NoError(t, f.e.SweepSuperseded(t.Context(), func(ctx context.Context, user string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var one int
		require.NoError(t, f.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one), "a transaction holds the only connection")
		return f.a.Status(t, user), nil
	}, outboxRead, s.on))
	assert.Equal(t, string(keystatus.Active), bindingOf(t, f.db, a.user).status)
}

// End to end: an account enrolls, the realm renews before the receipt
// verifies, and the first tick of a client started through startup.Start
// reads the account's head over the pinned link and activates the binding.
func TestStartedClientClearsAnOvertakenReceipt(t *testing.T) {
	f := newFixture(t)
	a := f.superseded(t, 1)[0]
	rec := &recorder{}
	f.startClient(t, rec)
	require.Eventually(t, func() bool { return bindingOf(t, f.db, a.user).status == string(keystatus.Active) },
		20*time.Second, 50*time.Millisecond, "the started client never cleared the receipt")
	assert.Equal(t, receiptVerified, bindingOf(t, f.db, a.user).receipt)
	assert.Empty(t, rec.of(securityevent.ReasonAuthorityHeadRollback))
}
