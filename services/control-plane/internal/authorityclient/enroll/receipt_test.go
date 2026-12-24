package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/txsign"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/authorityinproc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// withoutEnrollExisting is the scope a realm must have before the client
// starts.
func withoutEnrollExisting(d *ac.Delegation) {
	d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
}

// linuxOnly skips a test that loads the client: credentials are read only on
// Linux (credfile).
func linuxOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
}

// enrollDB is the runtime-role pool on the migrated test database and the
// owner pool. The outbox is emptied before and after the test through the
// owner pool: the runtime role cannot delete.
func enrollDB(t *testing.T) (db, admin *sql.DB) {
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

// client is the authority client as the server loads it for a realm: its
// files and credentials on disk, a node that serves the realm's signer read
// and any extra routes, and a Live whose poll runs until the test ends.
type client struct {
	node  *authoritytest.SignerServer
	cfg   *authorityclient.Config
	live  *authorityclient.Live
	creds string
	trust string
}

func newClient(t *testing.T, r *authoritytest.Realm, routes map[string]http.HandlerFunc) *client {
	t.Helper()
	c := &client{node: authoritytest.NewSignerServer(t, r, routes), creds: t.TempDir()}
	require.NoError(t, os.Chmod(c.creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	authoritytest.WriteKey(t, c.creds, "cak", r.CAK)
	authoritytest.WriteKey(t, c.creds, "cp-tls-key", r.CPTLS)
	pub := t.TempDir()
	anchors := filepath.Join(pub, "anchors")
	require.NoError(t, os.WriteFile(anchors, r.AnchorBytes, 0o644)) // #nosec G306 -- the anchors are public
	c.trust = filepath.Join(pub, "trust")
	c.writeTrust(t, r.Current)
	env := map[string]string{
		authorityclient.EnvURLs:           c.node.URL,
		authorityclient.EnvAnchorsPath:    anchors,
		authorityclient.EnvTrustPath:      c.trust,
		authorityclient.EnvCredentialsDir: c.creds,
	}
	var err error
	c.cfg, err = authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, c.cfg)
	c.live, err = authorityclient.NewLive(c.cfg)
	require.NoError(t, err)
	poster, err := c.cfg.NewClient()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.live.Poll(ctx, poster, quietHooks(t)) }()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool {
		_, err := c.live.Signing(time.Now())
		return err == nil
	}, 15*time.Second, 10*time.Millisecond, "signing never opened")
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
		Ticked: func() {
			// The tests sweep by hand.
		},
	}
}

// logBuffer is a log sink that many goroutines may write.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// fakeRuntime is a Runtime over a Live, a logger and a Deliver the test
// chooses; with none, Deliver answers "pending".
type fakeRuntime struct {
	live    *authorityclient.Live
	log     *slog.Logger
	deliver func(ctx context.Context, accountID, requestID string) (string, error)
}

func (r *fakeRuntime) Live() *authorityclient.Live { return r.live }
func (r *fakeRuntime) Logger() *slog.Logger        { return r.log }
func (r *fakeRuntime) Deliver(ctx context.Context, accountID, requestID string) (string, error) {
	if r.deliver != nil {
		return r.deliver(ctx, accountID, requestID)
	}
	return "pending", nil
}

// fixture is one test's control plane: the pools, the realm, the in-process
// authority (nil when the node serves no transactions), the client, the
// captured log and an Enroller on the client's Live.
type fixture struct {
	db, admin *sql.DB
	r         *authoritytest.Realm
	a         *authorityinproc.Authority
	c         *client
	logs      *logBuffer
	rt        *fakeRuntime
	e         *Enroller
}

// newFixture has an in-process authority behind the client's node.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	linuxOnly(t)
	db, admin := enrollDB(t)
	a := authorityinproc.Start(t, withoutEnrollExisting)
	return finish(t, db, admin, a.Realm, a, a.Routes())
}

func finish(t *testing.T, db, admin *sql.DB, r *authoritytest.Realm, a *authorityinproc.Authority,
	routes map[string]http.HandlerFunc) *fixture {
	t.Helper()
	f := &fixture{db: db, admin: admin, r: r, a: a, c: newClient(t, r, routes), logs: &logBuffer{}}
	f.rt = &fakeRuntime{live: f.c.live,
		log: slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	var err error
	f.e, err = New(f.rt, f.db)
	require.NoError(t, err)
	return f
}

// enrollerOn is an Enroller on live, logging to the fixture's log.
func (f *fixture) enrollerOn(t *testing.T, live *authorityclient.Live) *Enroller {
	t.Helper()
	e, err := New(&fakeRuntime{live: live, log: f.rt.log}, f.db)
	require.NoError(t, err)
	return e
}

// enrollSpec is authoritytest's enroll_new under requestID ("" for a fresh
// one).
func enrollSpec(requestID string) authoritytest.Spec {
	return authoritytest.Spec{Op: ac.OpEnrollNew, RequestID: requestID, NewRoot: true, NewEK: true,
		Factors: []string{ac.FactorRegistration}}
}

// account is a fresh, marked user whose public_keys row holds the EK of its
// built enroll_new, with a stored EK challenge whose nonce is response.
type account struct {
	user     string
	acct     *authoritytest.Account
	built    authoritytest.Built
	response []byte
}

func (f *fixture) newAccount(t *testing.T, requestID string) *account {
	t.Helper()
	return f.newAccountWith(t, enrollSpec(requestID))
}

// newAccountWith is newAccount for the enroll_new spec s.
func (f *fixture) newAccountWith(t *testing.T, s authoritytest.Spec) *account {
	t.Helper()
	user := testdb.CreateUser(t, f.db).String()
	acct := f.r.NewAccount(t)
	acct.ID = user
	b := acct.Build(t, s)
	_, err := f.db.ExecContext(t.Context(), `INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`,
		user, b.EKSPKI)
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), `INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'unenrolled', NOW())`, user)
	require.NoError(t, err)
	a := &account{user: user, acct: acct, built: b}
	a.response = f.setChallenge(t, user)
	return a
}

// setChallenge stores a fresh EK challenge on user's unenrolled binding, as
// Challenge does, and returns its nonce. The fixture EK has no private key,
// so the test holds the nonce instead of decrypting it.
func (f *fixture) setChallenge(t *testing.T, user string) []byte {
	t.Helper()
	nonce := make([]byte, txsign.ChallengeLen)
	_, err := rand.Read(nonce)
	require.NoError(t, err)
	d := sha512.Sum384(nonce)
	_, err = f.db.ExecContext(t.Context(), challengeStoreSQL, user, d[:])
	require.NoError(t, err)
	return nonce
}

func (a *account) requestID() string { return a.built.Parts.Intent.RequestID }

// clientHalf is the submit as the client sends it: no cp_authz, no
// signature, no evidence.
func clientHalf(b authoritytest.Built) *ac.Submit {
	sub := b.Parts.Submit
	sub.CPAuthz, sub.CPAuthzSig, sub.CPEvidence = nil, nil, nil
	return &sub
}

// sign runs the real TxSign as the route does, in its own READ COMMITTED
// transaction, and commits: the binding goes pending and the outbox stores
// the signed body, which it returns.
func (f *fixture) sign(t *testing.T, a *account) []byte {
	t.Helper()
	tx, err := f.db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	row, err := txsign.TxSign(t.Context(), tx, txsign.Request{Live: f.c.live, UserID: a.user, Actor: ac.ActorUser,
		Lane: send.LaneRegistration, AssertedAt: time.Now(), Submit: clientHalf(a.built), ChallengeResponse: a.response})
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	return row.Body
}

// committed is the authority's committed answer to body.
func (f *fixture) committed(t *testing.T, body []byte) []byte {
	t.Helper()
	status, resp := f.a.Submit(t, body)
	require.Equal(t, http.StatusOK, status)
	_, err := ac.CheckCommitted(resp)
	require.NoError(t, err, "the authority committed")
	return resp
}

// recordSQL is RecordOutcomeTx's statement; the enroll package may not
// import the outbox, so its tests record through the statement itself.
const recordSQL = `UPDATE authority_outbox
	SET state = $3, outcome = $4, resolved_at = NOW(), claimed_until = NULL
	WHERE account_id = $1 AND request_id = $2 AND state = 'pending'`

// receipt runs e's receipt in one transaction as the worker's recordFinal
// does: Prepare, the record, then Apply when Prepare returned proceed.
func (f *fixture) receipt(t *testing.T, e *Enroller, a *account, body []byte, state string, outcome []byte) (bool, string) {
	t.Helper()
	tx, err := f.db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	proceed, err := e.Prepare(t.Context(), tx, body)
	require.NoError(t, err)
	res, err := tx.ExecContext(t.Context(), recordSQL, a.user, a.requestID(), state, outcome)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n, "the record applied")
	var signal string
	if proceed {
		signal, err = e.Apply(t.Context(), tx, body, state, outcome)
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())
	return proceed, signal
}

// bindingRow is the part of a binding the receipt moves.
type bindingRow struct {
	status, receipt          string
	registered, activated    bool
	requestID, blockedReason sql.NullString
	updatedAt                time.Time
}

func bindingOf(t *testing.T, db *sql.DB, user string) bindingRow {
	t.Helper()
	var b bindingRow
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT status, receipt, registered_at IS NOT NULL,
		activated_at IS NOT NULL, request_id, blocked_reason, updated_at
		FROM account_key_bindings WHERE user_id = $1`, user).Scan(&b.status, &b.receipt, &b.registered,
		&b.activated, &b.requestID, &b.blockedReason, &b.updatedAt))
	return b
}

// requireBlocked asserts a blocked binding with reason and receipt.
func requireBlocked(t *testing.T, db *sql.DB, user, reason, receipt string) {
	t.Helper()
	b := bindingOf(t, db, user)
	assert.Equal(t, string(keystatus.Blocked), b.status)
	assert.Equal(t, reason, b.blockedReason.String)
	assert.Equal(t, receipt, b.receipt)
	assert.False(t, b.activated, "a blocked binding was never activated")
}

// rewriteBinding runs stmt on user's binding as the owner, with the
// transition guard off for that one transaction: the guard keeps a bound
// binding's request fields fixed, and a test changes one to stand for a
// control plane that recorded another request. ENABLE ALWAYS restores it
// before the commit, so no other transaction sees it off.
func (f *fixture) rewriteBinding(t *testing.T, stmt string, args ...any) {
	t.Helper()
	tx, err := f.admin.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(t.Context(), `ALTER TABLE account_key_bindings DISABLE TRIGGER account_key_binding_transition`)
	require.NoError(t, err)
	res, err := tx.ExecContext(t.Context(), stmt, args...)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	_, err = tx.ExecContext(t.Context(), `ALTER TABLE account_key_bindings ENABLE ALWAYS TRIGGER account_key_binding_transition`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

// moveKeyVersion moves user's public_keys.key_version as the owner, with the
// fence off for that one transaction, as a key change the fence missed
// would.
func (f *fixture) moveKeyVersion(t *testing.T, user string) {
	t.Helper()
	tx, err := f.admin.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(t.Context(), `ALTER TABLE public_keys DISABLE TRIGGER account_key_binding_fence`)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), `UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`, user)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), `ALTER TABLE public_keys ENABLE ALWAYS TRIGGER account_key_binding_fence`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

// moveEpoch rotates user's credential epoch, as ChangePassword does.
func (f *fixture) moveEpoch(t *testing.T, user string) {
	t.Helper()
	_, err := f.admin.ExecContext(t.Context(), `UPDATE users SET credential_epoch = $2 WHERE id = $1`, user, uuid.NewString())
	require.NoError(t, err)
}

func TestReceiptActivatesAVerifiedEnrollment(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	proceed, signal := f.receipt(t, f.e, a, body, "committed", f.committed(t, body))
	assert.True(t, proceed)
	assert.Empty(t, signal, "an activation raises no signal")
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Active), b.status)
	assert.Equal(t, "verified", b.receipt)
	assert.True(t, b.activated)
	assert.True(t, b.registered, "the marker stays")
	assert.Equal(t, a.requestID(), b.requestID.String)
	assert.Contains(t, f.logs.String(), `"class":"enroll_receipt_verified"`)
}

// Each binding column the result is checked against, changed on the
// control plane's side: the result still verifies, and only the field check
// can refuse it.
func TestReceiptRefusesABindingThatDiffers(t *testing.T) {
	f := newFixture(t)
	other := bytes.Repeat([]byte{0x5a}, 48)
	for _, tc := range []struct {
		name, stmt string
		value      any
	}{
		{"intent_digest", `UPDATE account_key_bindings SET intent_digest = $2 WHERE user_id = $1`, other},
		{"ek_binding_digest", `UPDATE account_key_bindings SET ek_binding_digest = $2 WHERE user_id = $1`, other},
		{"realm_id", `UPDATE account_key_bindings SET realm_id = $2 WHERE user_id = $1`, uuid.NewString()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.newAccount(t, "")
			body := f.sign(t, a)
			outcome := f.committed(t, body)
			f.rewriteBinding(t, tc.stmt, a.user, tc.value)
			_, signal := f.receipt(t, f.e, a, body, "committed", outcome)
			assert.Equal(t, authorityclient.SignalReceiptRefused, signal)
			requireBlocked(t, f.db, a.user, "receipt_mismatch", "refused")
		})
	}
}

// The device intent is not in the published bundle, so only the device
// result's digest check catches a stored one that differs.
func TestReceiptRefusesABodyWhoseDeviceIntentDiffers(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	outcome := f.committed(t, body)
	sub, err := ac.DecodeSubmit(body)
	require.NoError(t, err)
	sub.DeviceIntent = slices.Clone(sub.DeviceIntent)
	sub.DeviceIntent[len(sub.DeviceIntent)-1] ^= 0x01
	other := sub.Encode()
	require.NotNil(t, other)
	_, signal := f.receipt(t, f.e, a, other, "committed", outcome)
	assert.Equal(t, authorityclient.SignalReceiptRefused, signal)
	requireBlocked(t, f.db, a.user, "receipt_mismatch", "refused")
}

// verifiedParts is a verified answer's decoded parts and the binding that
// recorded it, for the field checks.
type verifiedParts struct {
	b    bound
	sub  ac.Submit
	in   ac.Intent
	res  ac.Result
	dres ac.DeviceResult
}

func (f *fixture) verifiedParts(t *testing.T) verifiedParts {
	t.Helper()
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	c, err := ac.CheckCommitted(f.committed(t, body))
	require.NoError(t, err)
	var p verifiedParts
	p.sub, err = ac.DecodeSubmit(body)
	require.NoError(t, err)
	p.in, err = ac.DecodeIntent(p.sub.Intent)
	require.NoError(t, err)
	p.res, err = ac.DecodeResult(c.Result)
	require.NoError(t, err)
	p.dres, err = ac.DecodeDeviceResult(c.DeviceResult)
	require.NoError(t, err)
	p.b = bound{user: a.user, realmID: f.r.ID, requestID: a.requestID(), intentDigest: ac.Digest(p.sub.Intent),
		ekBindingDigest: p.in.EKBindingDigest}
	return p
}

// Decision 15, one field at a time, through the check itself: the result is
// signed, so a test cannot change one of its fields and still verify.
func TestReceiptFieldChecks(t *testing.T) {
	f := newFixture(t)
	good := f.verifiedParts(t)
	require.True(t, fieldsHold(good.b, good.sub, good.in, good.res, good.dres), "positive control")

	flip := func(b []byte) []byte { c := slices.Clone(b); c[len(c)-1] ^= 0x01; return c }
	ekGen2 := func(p *verifiedParts) {
		ekb, err := ac.DecodeEKBinding(p.sub.EKBinding)
		require.NoError(t, err)
		ekb.EKGeneration = 2
		p.sub.EKBinding = ekb.Encode()
		require.NotNil(t, p.sub.EKBinding)
	}
	other := uuid.NewString()
	for _, tc := range []struct {
		name   string
		mutate func(*verifiedParts)
		holds  bool
	}{
		{"ids compare as UUIDs", func(p *verifiedParts) {
			p.res.AccountID, p.res.RequestID = strings.ToUpper(p.res.AccountID), strings.ToUpper(p.res.RequestID)
			p.dres.RealmID = strings.ToUpper(p.dres.RealmID)
		}, true},
		{"result realm", func(p *verifiedParts) { p.res.RealmID = other }, false},
		{"result account", func(p *verifiedParts) { p.res.AccountID = other }, false},
		{"result request", func(p *verifiedParts) { p.res.RequestID = other }, false},
		{"result request not a UUID", func(p *verifiedParts) { p.res.RequestID = "request" }, false},
		{"op", func(p *verifiedParts) { p.res.Op = ac.OpRotateEK }, false},
		{"seq", func(p *verifiedParts) { p.res.Seq = 2 }, false},
		{"state", func(p *verifiedParts) { p.res.State = ac.StateSuspended }, false},
		{"intent_digest", func(p *verifiedParts) { p.res.IntentDigest = flip(p.res.IntentDigest) }, false},
		{"ek_binding_digest", func(p *verifiedParts) { p.res.EKBindingDigest = flip(p.res.EKBindingDigest) }, false},
		{"EK binding generation 2", ekGen2, false},
		{"EK binding unreadable", func(p *verifiedParts) { p.sub.EKBinding = []byte("x") }, false},
		{"active_root is not the candidate", func(p *verifiedParts) { p.in.CandidateRoot = flip(p.in.CandidateRoot) }, false},
		{"device realm", func(p *verifiedParts) { p.dres.RealmID = other }, false},
		{"device account", func(p *verifiedParts) { p.dres.AccountID = other }, false},
		{"device request", func(p *verifiedParts) { p.dres.RequestID = other }, false},
		{"device op", func(p *verifiedParts) { p.dres.Op = ac.OpAddDevice }, false},
		{"device intent digest", func(p *verifiedParts) { p.sub.DeviceIntent = flip(p.sub.DeviceIntent) }, false},
		{"chain_seq", func(p *verifiedParts) { p.dres.ChainSeq = 2 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := good
			p.sub.EKBinding, p.sub.DeviceIntent = slices.Clone(good.sub.EKBinding), slices.Clone(good.sub.DeviceIntent)
			tc.mutate(&p)
			assert.Equal(t, tc.holds, fieldsHold(p.b, p.sub, p.in, p.res, p.dres))
		})
	}
}

// A result whose signature was changed still decodes and names every right
// field, so only the verdict refuses it. With the epoch and the key version
// moved as well, the refusal still comes first: the receipt column says
// refused, not verified.
func TestReceiptRefusesATamperedResult(t *testing.T) {
	f := newFixture(t)
	for _, moved := range []bool{false, true} {
		a := f.newAccount(t, "")
		body := f.sign(t, a)
		c, err := ac.CheckCommitted(f.committed(t, body))
		require.NoError(t, err)
		c.ResultSig = slices.Clone(c.ResultSig)
		c.ResultSig[len(c.ResultSig)-1] ^= 0x01
		tampered := c.Encode()
		require.NotNil(t, tampered)
		if moved {
			f.moveEpoch(t, a.user)
			f.moveKeyVersion(t, a.user)
		}
		_, signal := f.receipt(t, f.e, a, body, "committed", tampered)
		assert.Equal(t, authorityclient.SignalReceiptRefused, signal, "moved=%v", moved)
		requireBlocked(t, f.db, a.user, "receipt_mismatch", "refused")
	}
}

// A Live that has read no trust cannot verify: the binding stays pending
// with receipt unverified, for the sweep.
func TestReceiptLeavesAnInconclusiveVerdictPending(t *testing.T) {
	f := newFixture(t)
	unread, err := authorityclient.NewLive(f.c.cfg)
	require.NoError(t, err)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	before := bindingOf(t, f.db, a.user)
	_, signal := f.receipt(t, f.enrollerOn(t, unread), a, body, "committed", f.committed(t, body))
	assert.Empty(t, signal)
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Pending), b.status)
	assert.Equal(t, "unverified", b.receipt)
	assert.False(t, b.activated)
	assert.True(t, b.updatedAt.After(before.updatedAt), "the write touches updated_at")
	assert.Contains(t, f.logs.String(), `"class":"enroll_receipt_unverified"`)
}

// A result signed under N, read against a Trust whose newest delegation
// N+1 raised min_valid_serial past N, is superseded: it stays pending with
// receipt superseded.
func TestReceiptLeavesASupersededVerdictPending(t *testing.T) {
	f := newFixture(t)
	n := f.r.Current
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	outcome := f.committed(t, body)
	sub, err := ac.DecodeSubmit(body)
	require.NoError(t, err)
	c, err := ac.CheckCommitted(outcome)
	require.NoError(t, err)

	n1 := f.r.NextDelegation(t)
	f.c.writeTrust(t, n, n1)
	f.c.node.Runs(t, n1)
	require.Eventually(t, func() bool {
		f.c.live.Nudge()
		return f.c.live.VerifyPublished(bundleOf(sub, c), f.r.ID, a.user) == authorityclient.VerdictSuperseded
	}, 15*time.Second, 20*time.Millisecond, "the poll never read N+1")

	_, signal := f.receipt(t, f.e, a, body, "committed", outcome)
	assert.Empty(t, signal)
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Pending), b.status)
	assert.Equal(t, "superseded", b.receipt)
	assert.Contains(t, f.logs.String(), `"class":"enroll_receipt_superseded"`)
}

// lockBinding's receipt guard: once a receipt marked the binding superseded
// it is no longer a receipt's to move. From the state of
// TestReceiptLeavesASupersededVerdictPending, a second receipt whose Live
// verifies the answer leaves the binding as it is, raises no signal and logs
// the stale class.
func TestReceiptLeavesASupersededBindingAsItIs(t *testing.T) {
	f := newFixture(t)
	verifying := f.enrollerOn(t, newClient(t, f.r, nil).live) // its own trust file and node stay on N
	n := f.r.Current
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	outcome := f.committed(t, body)
	sub, err := ac.DecodeSubmit(body)
	require.NoError(t, err)
	c, err := ac.CheckCommitted(outcome)
	require.NoError(t, err)

	n1 := f.r.NextDelegation(t)
	f.c.writeTrust(t, n, n1)
	f.c.node.Runs(t, n1)
	require.Eventually(t, func() bool {
		f.c.live.Nudge()
		return f.c.live.VerifyPublished(bundleOf(sub, c), f.r.ID, a.user) == authorityclient.VerdictSuperseded
	}, 15*time.Second, 20*time.Millisecond, "the poll never read N+1")
	_, signal := f.receipt(t, f.e, a, body, "committed", outcome)
	require.Empty(t, signal)
	before := bindingOf(t, f.db, a.user)
	require.Equal(t, "superseded", before.receipt)
	require.Equal(t, authorityclient.VerdictVerified, verifying.live.VerifyPublished(bundleOf(sub, c), f.r.ID, a.user),
		"control: the second receipt's Live verifies the answer")

	tx, err := f.db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	proceed, err := verifying.Prepare(t.Context(), tx, body)
	require.NoError(t, err)
	require.True(t, proceed)
	signal, err = verifying.Apply(t.Context(), tx, body, "committed", outcome)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	assert.Empty(t, signal)
	assert.Equal(t, before, bindingOf(t, f.db, a.user), "the binding and its updated_at are unchanged")
	logs := f.logs.String()
	assert.Equal(t, 1, strings.Count(logs, `"class":"`+classReceiptStale+`"`))
	assert.Contains(t, logs, `"request_id":"`+a.requestID()+`"`)
}

func TestReceiptBlocksAMovedKeyVersion(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	outcome := f.committed(t, body)
	f.moveKeyVersion(t, a.user)
	_, signal := f.receipt(t, f.e, a, body, "committed", outcome)
	assert.Equal(t, authorityclient.SignalReceiptRefused, signal)
	requireBlocked(t, f.db, a.user, "key_moved", "verified")
}

func TestReceiptBlocksAMovedCredentialEpoch(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	outcome := f.committed(t, body)
	f.moveEpoch(t, a.user)
	_, signal := f.receipt(t, f.e, a, body, "committed", outcome)
	assert.Equal(t, authorityclient.SignalBindingBlocked, signal)
	requireBlocked(t, f.db, a.user, "credential_moved", "verified")
}

// requireUnenrolled asserts a binding returned to unenrolled with its
// request fields cleared and its marker kept.
func requireUnenrolled(t *testing.T, db *sql.DB, user string) {
	t.Helper()
	b := bindingOf(t, db, user)
	assert.Equal(t, string(keystatus.Unenrolled), b.status)
	assert.Equal(t, "none", b.receipt)
	assert.False(t, b.requestID.Valid, "the request fields are cleared")
	assert.False(t, b.blockedReason.Valid)
	assert.True(t, b.registered, "the marker stays")
}

// The authority already holds a committed enroll_new for the account under
// another request, so it refuses the control plane's.
func TestReceiptRefusedReturnsToUnenrolled(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.committed(t, a.acct.Build(t, enrollSpec("")).Bytes)
	body := f.sign(t, a)
	status, resp := f.a.Submit(t, body)
	require.Equal(t, http.StatusOK, status)
	_, err := ac.CheckCommitted(resp)
	require.Error(t, err, "the authority refused, it did not commit")
	_, signal := f.receipt(t, f.e, a, body, "refused", resp)
	assert.Empty(t, signal, "the worker raises the refusal's events")
	requireUnenrolled(t, f.db, a.user)
}

func TestReceiptRejectedReturnsToUnenrolled(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	status, resp := f.a.Submit(t, []byte("not a submit"))
	require.Equal(t, http.StatusBadRequest, status, "the authority's answer to a malformed submit")
	_, signal := f.receipt(t, f.e, a, body, "rejected", resp)
	assert.Empty(t, signal)
	requireUnenrolled(t, f.db, a.user)
}

// The authority holds the request id for another intent.
func TestReceiptConflictBlocks(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.committed(t, a.acct.Build(t, enrollSpec(a.requestID())).Bytes)
	body := f.sign(t, a)
	status, resp := f.a.Submit(t, body)
	require.Equal(t, http.StatusConflict, status)
	_, signal := f.receipt(t, f.e, a, body, "conflict", resp)
	assert.Empty(t, signal, "the worker raises authority_request_conflict")
	requireBlocked(t, f.db, a.user, "request_conflict", "none")
}

// A committed record whose answer is not a committed message is refused
// like an answer that does not verify: blocked, receipt refused.
func TestReceiptRefusesAnUndecodableCommittedAnswer(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	_, signal := f.receipt(t, f.e, a, body, "committed", []byte("not a committed answer"))
	assert.Equal(t, authorityclient.SignalReceiptRefused, signal)
	requireBlocked(t, f.db, a.user, "receipt_mismatch", "refused")
}

// Apply runs only for a final state: a state that is not final fails the
// receipt and leaves the binding pending.
func TestReceiptRefusesAStateThatIsNotFinal(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	tx, err := f.db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	proceed, err := f.e.Prepare(t.Context(), tx, body)
	require.NoError(t, err)
	require.True(t, proceed)
	signal, err := f.e.Apply(t.Context(), tx, body, "pending", nil)
	assert.Error(t, err)
	assert.Empty(t, signal)
	require.NoError(t, tx.Rollback())
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Pending), b.status)
	assert.Equal(t, "none", b.receipt)
}

// Prepare bounds the lock waits, then refuses a stored row that is not a
// readable enroll_new before it locks anything.
func TestPrepareRefusesAnUnreadableStoredRequest(t *testing.T) {
	db, _ := enrollDB(t)
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	proceed, err := (&Enroller{}).Prepare(t.Context(), tx, []byte("not a submit"))
	assert.ErrorIs(t, err, errStored)
	assert.False(t, proceed)
}

// A readable enroll_new for an account with no binding row is not this
// receipt's: Apply writes nothing and raises nothing, whatever the state, and
// logs the stale class.
func TestReceiptIgnoresAnAccountWithNoBinding(t *testing.T) {
	db, _ := enrollDB(t)
	built := builtEnrollNew(t)
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	logs := &logBuffer{}
	e := &Enroller{log: slog.New(slog.NewJSONHandler(logs, nil))}
	signal, err := e.Apply(t.Context(), tx, built.Bytes, "conflict", nil)
	require.NoError(t, err)
	assert.Empty(t, signal)
	assert.Contains(t, logs.String(), `"class":"`+classReceiptStale+`"`)
	var n int
	require.NoError(t, tx.QueryRowContext(t.Context(), `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`,
		built.Parts.Intent.AccountID).Scan(&n))
	assert.Zero(t, n)
}

func TestReceiptOrphanForAnErasedAccount(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	body := f.sign(t, a)
	outcome := f.committed(t, body)
	_, err := f.admin.ExecContext(t.Context(), `DELETE FROM users WHERE id = $1`, a.user)
	require.NoError(t, err)
	proceed, signal := f.receipt(t, f.e, a, body, "committed", outcome)
	assert.False(t, proceed)
	assert.Empty(t, signal)
	var n int
	require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`,
		a.user).Scan(&n))
	assert.Zero(t, n, "the binding went with the user")
	assert.Contains(t, f.logs.String(), `"class":"enroll_receipt_orphan"`)
}

// A binding pending under another request is not this receipt's: even a
// conflict, which needs no verification, leaves it as it was.
func TestReceiptIgnoresAnotherRequest(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.sign(t, a)
	before := bindingOf(t, f.db, a.user)
	other := a.acct.Build(t, enrollSpec("")).Bytes
	for _, state := range []string{"conflict", "refused", "committed"} {
		tx, err := f.db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		require.NoError(t, err)
		proceed, err := f.e.Prepare(t.Context(), tx, other)
		require.NoError(t, err)
		require.True(t, proceed)
		signal, err := f.e.Apply(t.Context(), tx, other, state, []byte("answer"))
		require.NoError(t, err, state)
		assert.Empty(t, signal, state)
		require.NoError(t, tx.Commit())
		assert.Equal(t, before, bindingOf(t, f.db, a.user), state)
	}
}

// No log line holds the account id or a binding digest, in hex or base64.
func TestReceiptLogLinesCarryNoAccountOrDigest(t *testing.T) {
	f := newFixture(t)
	unread, err := authorityclient.NewLive(f.c.cfg)
	require.NoError(t, err)
	var secrets []string
	var requests []string
	run := func(e *Enroller, erase bool) {
		a := f.newAccount(t, "")
		body := f.sign(t, a)
		outcome := f.committed(t, body)
		var d struct{ intent, root, ek, epoch []byte }
		require.NoError(t, f.db.QueryRowContext(t.Context(), `SELECT intent_digest, root_digest, ek_binding_digest,
			credential_epoch_digest FROM account_key_bindings WHERE user_id = $1`, a.user).Scan(&d.intent, &d.root, &d.ek, &d.epoch))
		secrets = append(secrets, a.user, strings.ReplaceAll(a.user, "-", ""))
		for _, v := range [][]byte{d.intent, d.root, d.ek, d.epoch} {
			if len(v) > 0 {
				secrets = append(secrets, hex.EncodeToString(v), base64.StdEncoding.EncodeToString(v),
					base64.RawURLEncoding.EncodeToString(v))
			}
		}
		requests = append(requests, a.requestID())
		if erase {
			_, err := f.admin.ExecContext(t.Context(), `DELETE FROM users WHERE id = $1`, a.user)
			require.NoError(t, err)
		}
		f.receipt(t, e, a, body, "committed", outcome)
	}
	run(f.e, false)
	run(f.enrollerOn(t, unread), false)
	run(f.e, true)

	logs := f.logs.String()
	for _, class := range []string{"enroll_receipt_verified", "enroll_receipt_unverified", "enroll_receipt_orphan"} {
		require.Contains(t, logs, `"class":"`+class+`"`, "positive control: the receipt logged")
	}
	for _, r := range requests {
		assert.Contains(t, logs, r, "every line carries its request id")
	}
	for _, s := range secrets {
		assert.NotContains(t, logs, s)
	}
}
