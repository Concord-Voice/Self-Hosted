package txsign

import (
	"crypto/sha512"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/authz"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// enrollment is one account's enroll_new as the route would sign it: a user
// with its public_keys row and, unless the test removes it, a registration
// marker; the client half of the submit, built with authoritytest; and the
// request.
type enrollment struct {
	user  string
	built authoritytest.Built
	req   Request
}

// enrollSpec is authoritytest's enroll_new with mutate applied to its parts.
func enrollSpec(mutate func(*authoritytest.Parts)) authoritytest.Spec {
	return authoritytest.Spec{Op: ac.OpEnrollNew, NewRoot: true, NewEK: true,
		Factors: []string{ac.FactorRegistration}, Mutate: mutate}
}

// newEnrollment builds an enrollment for a fresh, marked user on c, with a
// fresh EK challenge that the request answers.
func newEnrollment(t *testing.T, db *sql.DB, c *client) *enrollment {
	t.Helper()
	e := unmarkedEnrollment(t, db, c, enrollSpec(nil))
	_, err := db.ExecContext(t.Context(), `INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'unenrolled', NOW())`, e.user)
	require.NoError(t, err)
	e.req.ChallengeResponse = setChallenge(t, db, e.user)
	return e
}

// setChallenge stores a fresh EK challenge on user's unenrolled binding, as
// the challenge route does, and returns its nonce: the right response. The
// fixture's EK has no private key, so the test holds the nonce instead of
// decrypting it.
func setChallenge(t *testing.T, db *sql.DB, user string) []byte {
	t.Helper()
	nonce := randBytes(t, ChallengeLen)
	d := sha512.Sum384(nonce)
	res, err := db.ExecContext(t.Context(), `UPDATE account_key_bindings SET challenge_digest = $2,
		challenge_expires_at = NOW() + interval '5 minutes', updated_at = NOW() WHERE user_id = $1`, user, d[:])
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	return nonce
}

// challengeOf reports whether user's binding holds a challenge digest and an
// expiry.
func challengeOf(t *testing.T, db *sql.DB, user string) (digest, expires bool) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT challenge_digest IS NOT NULL,
		challenge_expires_at IS NOT NULL FROM account_key_bindings WHERE user_id = $1`, user).Scan(&digest, &expires))
	return digest, expires
}

// unmarkedEnrollment builds the submit s describes for a fresh user with its
// public_keys row and no binding row.
func unmarkedEnrollment(t *testing.T, db *sql.DB, c *client, s authoritytest.Spec) *enrollment {
	t.Helper()
	user := testdb.CreateUser(t, db).String()
	acct := c.r.NewAccount(t)
	acct.ID = user
	b := acct.Build(t, s)
	_, err := db.ExecContext(t.Context(), `INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`,
		user, b.EKSPKI)
	require.NoError(t, err)
	sub := b.Parts.Submit
	sub.CPAuthz, sub.CPAuthzSig, sub.CPEvidence = nil, nil, nil
	return &enrollment{user: user, built: b, req: Request{Live: c.live, UserID: user, Actor: ac.ActorUser,
		Lane: send.LaneRegistration, AssertedAt: time.Now(), Submit: &sub}}
}

// binding is one account_key_bindings row.
type binding struct {
	status, receipt                    string
	registered                         bool
	realmID, requestID                 sql.NullString
	intentDigest, rootDigest, ekDigest []byte
	keyVersion                         sql.NullInt64
	epochDigest                        []byte
	blockedReason                      sql.NullString
	updatedAt                          time.Time
}

func bindingOf(t *testing.T, db *sql.DB, user string) binding {
	t.Helper()
	var b binding
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT status, receipt, registered_at IS NOT NULL,
		realm_id, request_id, intent_digest, root_digest, ek_binding_digest, key_version,
		credential_epoch_digest, blocked_reason, updated_at
		FROM account_key_bindings WHERE user_id = $1`, user).Scan(&b.status, &b.receipt, &b.registered,
		&b.realmID, &b.requestID, &b.intentDigest, &b.rootDigest, &b.ekDigest, &b.keyVersion,
		&b.epochDigest, &b.blockedReason, &b.updatedAt))
	return b
}

// walk moves user's binding from unenrolled along statuses, as the
// application would, with the request fields of a submit stored for
// another request.
func walk(t *testing.T, admin *sql.DB, user string, statuses ...string) {
	t.Helper()
	for _, s := range statuses {
		var err error
		switch s {
		case "pending":
			_, err = admin.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'pending',
				realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $4, ek_binding_digest = $4,
				key_version = 1, credential_epoch_digest = ''::bytea, challenge_digest = NULL,
				challenge_expires_at = NULL WHERE user_id = $1`,
				user, uuid.New(), uuid.New(), make([]byte, 48))
		case "active":
			_, err = admin.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'active',
				receipt = 'verified', activated_at = NOW() WHERE user_id = $1`, user)
		case "blocked":
			_, err = admin.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'blocked',
				receipt = 'verified', blocked_reason = 'key_moved' WHERE user_id = $1`, user)
		case "superseded":
			_, err = admin.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'superseded',
				blocked_reason = NULL WHERE user_id = $1`, user)
		default:
			t.Fatalf("no walk to %q", s)
		}
		require.NoError(t, err, "walk to %s", s)
	}
}

// requireRefused asserts that err is want and that the refusal stored no
// outbox row and left the binding as it was.
func requireRefused(t *testing.T, db *sql.DB, e *enrollment, before binding, err, want error) {
	t.Helper()
	require.ErrorIs(t, err, want)
	assert.Zero(t, countOf(t, db, e.user), "a refusal stores no outbox row")
	assert.Equal(t, before, bindingOf(t, db, e.user), "a refusal leaves the binding unchanged")
}

// TestEnrollNewSignsAndWritesPending: the precondition moves the binding to
// pending with every request field, receipt none, in the transaction that
// stores the one outbox row, and the signed evidence is decision 19's.
func TestEnrollNewSignsAndWritesPending(t *testing.T) {
	db, admin := signDB(t)
	c := newClient(t).open(t)
	for _, tc := range []struct {
		name                       string
		mfa, passwordLoginDisabled bool
		epoch                      sql.NullString
		wantMFA, wantPassword      uint64
	}{
		{"mfa, password login, an epoch", true, false, sql.NullString{String: "epoch-1", Valid: true}, 1, 1},
		{"no mfa, password login disabled, no epoch", false, true, sql.NullString{}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnrollment(t, db, c)
			_, err := admin.ExecContext(t.Context(), `UPDATE users SET mfa_enabled = $2, password_login_disabled = $3,
				credential_epoch = $4 WHERE id = $1`, e.user, tc.mfa, tc.passwordLoginDisabled, tc.epoch)
			require.NoError(t, err)
			e.req.TokenEpoch = tc.epoch.String

			row, err := inTx(t, db, e.req)
			require.NoError(t, err)
			assert.Equal(t, ac.OpEnrollNew, row.Op)
			assert.Equal(t, send.LaneRegistration, row.Lane)
			assert.Equal(t, send.EndpointTransactions, row.Endpoint)
			assert.Equal(t, 1, countOf(t, db, e.user))

			in := e.built.Parts.Intent
			b := bindingOf(t, db, e.user)
			assert.Equal(t, "pending", b.status)
			assert.Equal(t, "none", b.receipt)
			assert.True(t, b.registered, "the marker is kept")
			assert.Equal(t, c.r.ID, b.realmID.String)
			assert.Equal(t, in.RequestID, b.requestID.String)
			assert.Equal(t, ac.Digest(e.req.Submit.Intent), b.intentDigest)
			assert.Equal(t, ac.KeyDigest(in.CandidateRoot), b.rootDigest)
			assert.Equal(t, in.EKBindingDigest, b.ekDigest)
			assert.Equal(t, ac.Digest(e.req.Submit.EKBinding), b.ekDigest)
			assert.Equal(t, sql.NullInt64{Int64: 1, Valid: true}, b.keyVersion)
			assert.Equal(t, keystatus.EpochDigest(tc.epoch), b.epochDigest)
			assert.False(t, b.blockedReason.Valid)
			digest, expires := challengeOf(t, db, e.user)
			assert.False(t, digest, "the move to pending clears the challenge, so it is used once")
			assert.False(t, expires)

			ev := storedEvidence(t, row.Body)
			assert.Equal(t, []string{ac.FactorRegistration}, ev.Factors)
			assert.Equal(t, tc.wantMFA, ev.MFAEnrolled)
			assert.Equal(t, tc.wantPassword, ev.PasswordLogin)
			assert.Zero(t, ev.RecoveryWindowClear)
			assert.Zero(t, ev.OperatorAssisted)
			// The codec decodes an empty digest as nil; compare the bytes.
			assert.Equal(t, string(keystatus.EpochDigest(tc.epoch)), string(ev.CredentialEpochDigest))
			assert.Equal(t, in.RequestID, ev.RequestID)
		})
	}
}

// countOf counts user's outbox rows.
func countOf(t *testing.T, db *sql.DB, user string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM authority_outbox WHERE account_id = $1`,
		user).Scan(&n))
	return n
}

func storedEvidence(t *testing.T, body []byte) ac.CPEvidence {
	t.Helper()
	sub, err := ac.DecodeSubmit(body)
	require.NoError(t, err)
	ev, err := ac.DecodeCPEvidence(sub.CPEvidence)
	require.NoError(t, err)
	return ev
}

// The signed evidence meets row 1's floor, REG, as the authority checks it.
func TestEnrollNewEvidencePassesFloorREG(t *testing.T) {
	db, _ := signDB(t)
	e := newEnrollment(t, db, newClient(t).open(t))
	row, err := inTx(t, db, e.req)
	require.NoError(t, err)
	ev := storedEvidence(t, row.Body)
	r, ok := ac.RowByN(1)
	require.True(t, ok)
	require.Equal(t, ac.OpEnrollNew, r.Op, "row 1 is enroll_new")

	assert.True(t, ac.Floor(ac.Op(ac.OpEnrollNew), ac.Actor(ac.ActorUser), 1, ac.EvidenceOf(ev)))
	// Control: without the registration factor the floor refuses it.
	ev.Factors = []string{}
	assert.False(t, ac.Floor(ac.Op(ac.OpEnrollNew), ac.Actor(ac.ActorUser), 1, ac.EvidenceOf(ev)))
}

func TestEnrollNewRefusesTheMainLane(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	e := newEnrollment(t, db, c)
	before := bindingOf(t, db, e.user)
	for name, change := range map[string]func(*Request){
		"the main lane":                      func(r *Request) { r.Lane = send.LaneMain },
		"no ek binding":                      func(r *Request) { s := *r.Submit; s.EKBinding, s.EKBindingSig = nil, nil; r.Submit = &s },
		"no device intent":                   func(r *Request) { s := *r.Submit; s.DeviceIntent, s.SigNewDevice = nil, nil; r.Submit = &s },
		"an ek binding that does not decode": func(r *Request) { s := *r.Submit; s.EKBinding = []byte{0x01}; r.Submit = &s },
	} {
		t.Run(name, func(t *testing.T) {
			req := e.req
			change(&req)
			_, err := inTx(t, db, req)
			requireRefused(t, db, e, before, err, ErrEnrollShape)
		})
	}
	t.Run("a device submit", func(t *testing.T) {
		di, err := ac.DecodeDeviceIntent(e.req.Submit.DeviceIntent)
		require.NoError(t, err)
		req := e.req
		req.Submit, req.DeviceSubmit = nil, &ac.DeviceSubmit{DeviceIntent: di.Encode()}
		_, err = inTx(t, db, req)
		requireRefused(t, db, e, before, err, ErrEnrollShape)
	})

	_, err := inTx(t, db, e.req)
	require.NoError(t, err, "control: the registration lane with both parts is signed")
}

func TestEnrollNewRefusesNoMarker(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	e := unmarkedEnrollment(t, db, c, enrollSpec(nil))
	_, err := db.ExecContext(t.Context(), `INSERT INTO account_key_bindings (user_id, status) VALUES ($1, 'unenrolled')`,
		e.user)
	require.NoError(t, err)
	before := bindingOf(t, db, e.user)
	require.False(t, before.registered)

	_, err = inTx(t, db, e.req)
	requireRefused(t, db, e, before, err, ErrEnrollNotEligible)

	_, err = inTx(t, db, newEnrollment(t, db, c).req)
	require.NoError(t, err, "control: a marked account is signed")
}

func TestEnrollNewRefusesNoBinding(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	e := unmarkedEnrollment(t, db, c, enrollSpec(nil))

	_, err := inTx(t, db, e.req)
	require.ErrorIs(t, err, ErrEnrollNotEligible)
	assert.Zero(t, countRows(t, db))
	var n int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`,
		e.user).Scan(&n))
	assert.Zero(t, n, "no binding row is written")

	_, err = inTx(t, db, newEnrollment(t, db, c).req)
	require.NoError(t, err, "control: an account with a binding is signed")
}

func TestEnrollNewRefusesPending(t *testing.T) {
	db, admin := signDB(t)
	c := newClient(t).open(t)
	e := newEnrollment(t, db, c)
	walk(t, admin, e.user, "pending")
	before := bindingOf(t, db, e.user)

	_, err := inTx(t, db, e.req)
	requireRefused(t, db, e, before, err, ErrEnrollPending)
}

func TestEnrollNewRefusesEnrolled(t *testing.T) {
	db, admin := signDB(t)
	c := newClient(t).open(t)
	for status, path := range map[string][]string{
		"active":     {"pending", "active"},
		"blocked":    {"pending", "blocked"},
		"superseded": {"pending", "active", "superseded"},
	} {
		t.Run(status, func(t *testing.T) {
			e := newEnrollment(t, db, c)
			walk(t, admin, e.user, path...)
			before := bindingOf(t, db, e.user)
			require.Equal(t, status, before.status)

			_, err := inTx(t, db, e.req)
			requireRefused(t, db, e, before, err, ErrAlreadyEnrolled)
		})
	}
}

// Each EK binding field is checked on its own: every other field, the key and
// the digest stay right, so only the named check can refuse.
func TestEnrollNewRefusesEKBindingFields(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	for name, mutate := range map[string]func(*ac.EKBinding){
		"another account": func(b *ac.EKBinding) { b.AccountID = uuid.NewString() },
		"another realm":   func(b *ac.EKBinding) { b.RealmID = uuid.NewString() },
		"generation 2":    func(b *ac.EKBinding) { b.EKGeneration = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			e := unmarkedEnrollment(t, db, c, enrollSpec(func(p *authoritytest.Parts) {
				if p.EKBinding != nil && p.Submit.Intent == nil { // before signing only
					mutate(p.EKBinding)
				}
			}))
			markRegistered(t, db, e.user)
			e.req.ChallengeResponse = setChallenge(t, db, e.user)
			before := bindingOf(t, db, e.user)

			_, err := inTx(t, db, e.req)
			requireRefused(t, db, e, before, err, ErrEnrollKeyMismatch)
		})
	}
	t.Run("a binding whose digest is not the intent's", func(t *testing.T) {
		e := newEnrollment(t, db, c)
		ekb, err := ac.DecodeEKBinding(e.req.Submit.EKBinding)
		require.NoError(t, err)
		ekb.RootDigest = make([]byte, 48) // a field the precondition does not read
		s := *e.req.Submit
		s.EKBinding = ekb.Encode()
		require.NotNil(t, s.EKBinding)
		e.req.Submit = &s
		before := bindingOf(t, db, e.user)

		_, err = inTx(t, db, e.req)
		requireRefused(t, db, e, before, err, ErrEnrollKeyMismatch)
	})

	_, err := inTx(t, db, newEnrollment(t, db, c).req)
	require.NoError(t, err, "control: the unchanged binding is signed")
}

func markRegistered(t *testing.T, db *sql.DB, user string) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, keystatus.MarkRegisteredTx(t.Context(), tx, user))
	require.NoError(t, tx.Commit())
}

func TestEnrollNewRefusesAnotherKey(t *testing.T) {
	db, admin := signDB(t)
	c := newClient(t).open(t)
	e := newEnrollment(t, db, c)
	other := append([]byte{}, e.built.EKSPKI...)
	other[len(other)-1] ^= 0x01
	_, err := admin.ExecContext(t.Context(), `UPDATE public_keys SET public_key = $2 WHERE user_id = $1`, e.user, other)
	require.NoError(t, err)
	before := bindingOf(t, db, e.user)

	_, err = inTx(t, db, e.req)
	requireRefused(t, db, e, before, err, ErrEnrollKeyMismatch)

	_, err = admin.ExecContext(t.Context(), `UPDATE public_keys SET public_key = $2 WHERE user_id = $1`,
		e.user, e.built.EKSPKI)
	require.NoError(t, err)
	_, err = inTx(t, db, e.req)
	require.NoError(t, err, "control: the byte-equal key is signed")
}

// A CAK that cannot be read fails the signature after the precondition wrote
// pending; the rollback undoes it, so no enroll_new row can exist beside an
// unenrolled binding (decision 13).
func TestEnrollNewRollsBackPendingWhenSigningFails(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	e := newEnrollment(t, db, c)
	unreadable := errors.New("the CAK file cannot be read")
	prev := keyFor
	keyFor = func(*authorityclient.Config) (authz.Signer, error) { return nil, unreadable }
	t.Cleanup(func() { keyFor = prev })

	_, err := inTx(t, db, e.req)
	require.ErrorIs(t, err, ErrCAK)
	require.ErrorIs(t, err, unreadable)
	assert.Zero(t, countRows(t, db))
	b := bindingOf(t, db, e.user)
	assert.Equal(t, "unenrolled", b.status)
	assert.False(t, b.requestID.Valid)
}

// The same intent again returns the stored row before the precondition runs:
// the binding is already pending and no ErrEnrollPending is returned.
func TestEnrollNewSameIntentTwiceStoresOneRow(t *testing.T) {
	db, _ := signDB(t)
	e := newEnrollment(t, db, newClient(t).open(t))
	first, err := inTx(t, db, e.req)
	require.NoError(t, err)
	require.Equal(t, "pending", bindingOf(t, db, e.user).status)

	second, err := inTx(t, db, e.req)
	require.NoError(t, err)
	assert.Equal(t, first.Body, second.Body)
	assert.Equal(t, 1, countRows(t, db))
}

func TestEnrollNewAnotherIntentSameIDIsAConflict(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	e := newEnrollment(t, db, c)
	_, err := inTx(t, db, e.req)
	require.NoError(t, err)
	before := bindingOf(t, db, e.user)

	acct := c.r.NewAccount(t)
	acct.ID = e.user
	s := enrollSpec(nil)
	s.RequestID = e.built.Parts.Intent.RequestID
	again := acct.Build(t, s) // a new candidate root: another intent under the same id
	sub := again.Parts.Submit
	sub.CPAuthz, sub.CPAuthzSig, sub.CPEvidence = nil, nil, nil
	req := e.req
	req.Submit = &sub

	_, err = inTx(t, db, req)
	require.ErrorIs(t, err, ErrRequestConflict)
	require.ErrorIs(t, err, outbox.ErrDigestMismatch)
	assert.Equal(t, 1, countRows(t, db))
	assert.Equal(t, before, bindingOf(t, db, e.user))
}

// Review focus 1: two submits for one account under different request ids, at
// once. The binding's FOR UPDATE makes the second wait for the first, which
// commits pending, so the second refuses and stores nothing.
func TestEnrollNewSecondRequestWaitsAndRefuses(t *testing.T) {
	db, _ := signDB(t)
	c := newClient(t).open(t)
	e := newEnrollment(t, db, c)
	acct := c.r.NewAccount(t)
	acct.ID = e.user
	// The same key, so without the lock nothing but the binding's status
	// could refuse the second submit.
	other := acct.Build(t, enrollSpec(func(p *authoritytest.Parts) {
		if p.EKBinding != nil && p.Submit.Intent == nil {
			p.EKBinding.EKPublicKey = e.built.EKSPKI
		}
	}))
	sub := other.Parts.Submit
	sub.CPAuthz, sub.CPAuthzSig, sub.CPEvidence = nil, nil, nil
	second := e.req
	second.Submit = &sub
	require.NotEqual(t, e.built.Parts.Intent.RequestID, other.Parts.Intent.RequestID)

	first, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = first.Rollback() }()
	_, err = TxSign(t.Context(), first, e.req)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := TxSign(t.Context(), tx, second); err != nil {
			done <- err
			return
		}
		done <- tx.Commit()
	}()
	select {
	case err := <-done:
		t.Fatalf("the second submit did not wait for the first: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, first.Commit())

	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrEnrollPending)
	case <-time.After(10 * time.Second):
		t.Fatal("the second submit never returned")
	}
	assert.Equal(t, 1, countRows(t, db))
	b := bindingOf(t, db, e.user)
	assert.Equal(t, "pending", b.status)
	assert.Equal(t, e.built.Parts.Intent.RequestID, b.requestID.String)
}

// Decision 25: the request must answer the binding's EK challenge. Each case
// keeps everything else right, so only the challenge check can refuse it.
func TestEnrollNewNeedsTheChallenge(t *testing.T) {
	db, admin := signDB(t)
	c := newClient(t).open(t)
	for name, tc := range map[string]struct {
		setup    func(t *testing.T, e *enrollment)
		response func(e *enrollment) []byte
	}{
		"no challenge stored": {
			setup: func(t *testing.T, e *enrollment) {
				_, err := db.ExecContext(t.Context(), `UPDATE account_key_bindings SET challenge_digest = NULL,
					challenge_expires_at = NULL WHERE user_id = $1`, e.user)
				require.NoError(t, err)
			},
		},
		"a wrong response": {response: func(*enrollment) []byte { return make([]byte, ChallengeLen) }},
		"an expired challenge": {
			setup: func(t *testing.T, e *enrollment) {
				_, err := admin.ExecContext(t.Context(), `UPDATE account_key_bindings
					SET challenge_expires_at = NOW() - interval '1 second' WHERE user_id = $1`, e.user)
				require.NoError(t, err)
			},
		},
		"no response":       {response: func(*enrollment) []byte { return nil }},
		"a short response":  {response: func(e *enrollment) []byte { return e.req.ChallengeResponse[:ChallengeLen-1] }},
		"the digest itself": {response: func(e *enrollment) []byte { d := sha512.Sum384(e.req.ChallengeResponse); return d[:] }},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnrollment(t, db, c)
			if tc.setup != nil {
				tc.setup(t, e)
			}
			if tc.response != nil {
				e.req.ChallengeResponse = tc.response(e)
			}
			before := bindingOf(t, db, e.user)
			_, err := inTx(t, db, e.req)
			requireRefused(t, db, e, before, err, ErrEnrollChallenge)
		})
	}

	_, err := inTx(t, db, newEnrollment(t, db, c).req)
	require.NoError(t, err, "control: the right response under a fresh challenge is signed")
}

// The challenge digest is compared in constant time: no test can see a
// timing difference, so the source pins it.
func TestEnrollNewComparesTheChallengeInConstantTime(t *testing.T) {
	src, err := os.ReadFile("enroll_new.go")
	require.NoError(t, err)
	at := strings.Index(string(src), "func (l enrollLock) answeredBy(")
	require.NotEqual(t, -1, at)
	body := string(src[at:])
	body = body[:strings.Index(body, "\n}\n")]
	assert.Contains(t, body, "subtle.ConstantTimeCompare(d[:], l.challengeDigest) == 1")
	assert.NotContains(t, body, "bytes.Equal")
}
