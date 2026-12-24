package startup

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// answer is a Poster that returns one fixed response.
type answer struct {
	status int
	body   []byte
}

func (a answer) Post(context.Context, send.Lane, send.Endpoint, []byte) (int, []byte, error) {
	return a.status, a.body, nil
}

// TestARefusedRowEmitsItsEventThroughTheHooks stores a row on the migrated
// test database, has a fake authority refuse it, and checks the row is final
// and the hooks emitted exactly one event naming the request. The control
// case proves an accepted answer emits none.
func TestARefusedRowEmitsItsEventThroughTheHooks(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	truncate := func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		require.NoError(t, err)
	}
	truncate()
	t.Cleanup(truncate)

	envelope := func(code ac.ErrorCode) []byte {
		b := ac.ErrorEnvelope{Code: string(code)}.Encode()
		require.NotNil(t, b)
		return b
	}
	for _, tc := range []struct {
		name   string
		answer answer
		state  outbox.State
		reason securityevent.ReasonCode
	}{
		{"400 is rejected", answer{http.StatusBadRequest, envelope(ac.ErrorMalformed)}, outbox.StateRejected, securityevent.ReasonAuthorityRequestRejected},
		{"409 request_conflict is a conflict", answer{http.StatusConflict, envelope(ac.ErrorRequestConflict)}, outbox.StateConflict, securityevent.ReasonAuthorityRequestConflict},
		{"control: 503 stays pending and emits nothing", answer{http.StatusServiceUnavailable, nil}, outbox.StatePending, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := storeRow(t, db)
			events := &recorder{}
			log, sink := newLog()
			w, err := newWorker(db, tc.answer, newHooks(events, log, time.Now), outbox.Receipts{})
			require.NoError(t, err)

			got, err := w.Deliver(t.Context(), key)
			if tc.state == outbox.StatePending {
				require.ErrorIs(t, err, outbox.ErrPending)
				assert.Empty(t, events.all())
				// The retry is logged by its class, so a client that delivers
				// nothing is visible.
				lines := sink.lines(t)
				require.Len(t, lines, 1)
				assert.Equal(t, classSend, lines[0]["failure_class"])
				assert.Equal(t, "unavailable", lines[0]["retry_class"])
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.state, got.State)
			require.Equal(t, []securityevent.Event{{
				EventType:   securityevent.EventSecurityControl,
				Outcome:     securityevent.OutcomeDenied,
				Severity:    securityevent.SeverityHigh,
				ReasonCode:  tc.reason,
				EvidenceRef: key.RequestID.String(),
			}}, events.all())
			assert.Empty(t, sink.text(), "a recorded refusal logs nothing")
		})
	}
}

// TestStartReportsARefusalThroughTheCallersEmitter runs the client Start
// builds, against an authority node pinned by the realm, and checks that the
// worker's own loop sends a stored row and that its refusal reaches the
// emitter the caller passed.
func TestStartReportsARefusalThroughTheCallersEmitter(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	truncate := func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		require.NoError(t, err)
	}
	truncate()
	t.Cleanup(truncate)

	r := newRealm(t)
	cert, err := tlspin.Mint(r.TLSKey, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	refusal := ac.ErrorEnvelope{Code: string(ac.ErrorMalformed)}.Encode()
	require.NotNil(t, refusal)
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(refusal)
	}))
	node.TLS = tlspin.ServerConfig(cert)
	node.StartTLS()
	t.Cleanup(node.Close)

	env := r.ClientEnv(t, node.URL)
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	require.NotNil(t, cfg)
	key := storeRow(t, db)

	events := &recorder{}
	log, _ := newLog()
	ctx, cancel := context.WithCancel(t.Context())
	wait, err := Start(ctx, cfg, db, events, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { cancel(); wait() })

	// Mutation: have Start hand the worker another emitter, and nothing arrives.
	require.Eventually(t, func() bool { return len(events.all()) == 1 }, 20*time.Second, 20*time.Millisecond)
	assert.Equal(t, securityevent.ReasonAuthorityRequestRejected, events.all()[0].ReasonCode)
	assert.Equal(t, key.RequestID.String(), events.all()[0].EvidenceRef)
}

// Running.Deliver answers the row's state, with a row the attempt left
// pending as "pending" and no error.
func TestRunningDeliverMapsPending(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	truncate := func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		require.NoError(t, err)
	}
	truncate()
	t.Cleanup(truncate)
	log, _ := newLog()
	running := func(a answer) *Running {
		w, err := newWorker(db, a, newHooks(securityevent.Discard, log, time.Now), outbox.Receipts{})
		require.NoError(t, err)
		return &Running{log: log, w: w}
	}

	key := storeRow(t, db)
	state, err := running(answer{http.StatusServiceUnavailable, nil}).Deliver(t.Context(), key.AccountID.String(), key.RequestID.String())
	require.NoError(t, err)
	assert.Equal(t, "pending", state)

	// Control: a refusal is final and answers its state.
	refusal := ac.ErrorEnvelope{Code: string(ac.ErrorMalformed)}.Encode()
	state, err = running(answer{http.StatusBadRequest, refusal}).Deliver(t.Context(), key.AccountID.String(), key.RequestID.String())
	require.NoError(t, err)
	assert.Equal(t, string(outbox.StateRejected), state)

	_, err = running(answer{http.StatusBadRequest, refusal}).Deliver(t.Context(), uuid.NewString(), uuid.NewString())
	require.ErrorIs(t, err, outbox.ErrNotFound, "an absent row is an error, not a state")
	_, err = running(answer{}).Deliver(t.Context(), "not a uuid", key.RequestID.String())
	require.Error(t, err)
	_, err = (&Running{log: log}).Deliver(t.Context(), key.AccountID.String(), key.RequestID.String())
	require.Error(t, err, "no worker, no delivery")
}

// A relayed cancel is stored as a pending row, which the worker resolves with
// the authority's answer to its repeat. What is stored already stays as it is.
func TestRecordCancelStoresARowForTheWorker(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	truncate := func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		require.NoError(t, err)
	}
	truncate()
	t.Cleanup(truncate)

	a := newRealm(t).NewAccount(t)
	a.Publish(t, a.EnrollNew(t))
	a.Publish(t, a.ReplaceRoot(t))
	first := a.CancelByRoot(t)
	in := first.Parts.Intent
	refused := ac.Refused{RequestID: in.RequestID, Code: string(ac.RefusalExpired)}.Encode()
	require.NotNil(t, refused)
	log, _ := newLog()
	w, err := newWorker(db, answer{http.StatusOK, refused}, newHooks(securityevent.Discard, log, time.Now), outbox.Receipts{})
	require.NoError(t, err)
	running := &Running{db: db, log: log, w: w}
	stored := func() (body []byte, row []string) {
		// Exactly one row: Scan reads the first and the count proves the rest.
		var n int
		row = make([]string, 5)
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) OVER (), body, state, lane, endpoint, op, encode(intent_digest, 'hex')
			FROM authority_outbox`).Scan(&n, &body, &row[0], &row[1], &row[2], &row[3], &row[4]))
		require.Equal(t, 1, n)
		return body, row
	}

	require.NoError(t, running.RecordCancel(t.Context(), first.Bytes))
	body, row := stored()
	assert.Equal(t, first.Bytes, body)
	assert.Equal(t, []string{"pending", "main", "transactions", ac.OpCancelPending,
		hex.EncodeToString(ac.Digest(first.Parts.Submit.Intent))}, row)

	again := a.Build(t, authoritytest.Spec{Op: ac.OpCancelPending, RootSigns: true, RequestID: in.RequestID})
	require.NotEqual(t, first.Bytes, again.Bytes)
	require.NoError(t, running.RecordCancel(t.Context(), again.Bytes))
	body, _ = stored()
	assert.Equal(t, first.Bytes, body)

	got, err := running.Deliver(t.Context(), in.AccountID, in.RequestID)
	require.NoError(t, err)
	assert.Equal(t, string(outbox.StateRefused), got)
	require.NoError(t, running.RecordCancel(t.Context(), first.Bytes), "a resolved row too")

	require.Error(t, running.RecordCancel(t.Context(), []byte("not a submit")))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Error(t, running.RecordCancel(ctx, a.CancelByRoot(t).Bytes))
	stored()

	// A database that refuses the row, or its commit, is reported.
	t.Cleanup(func() {
		_, err := admin.Exec(`DROP FUNCTION IF EXISTS relay_test_refuse() CASCADE`)
		assert.NoError(t, err)
	})
	_, err = admin.Exec(`CREATE FUNCTION relay_test_refuse() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'relay_test_refuse'; END $$`)
	require.NoError(t, err)
	for _, tc := range []struct{ trigger, want string }{
		{`CREATE CONSTRAINT TRIGGER relay_test_refuse AFTER INSERT ON authority_outbox DEFERRABLE INITIALLY DEFERRED`, "commit the cancel's row"},
		{`CREATE TRIGGER relay_test_refuse BEFORE INSERT ON authority_outbox`, "relay_test_refuse"},
	} {
		_, err = admin.Exec(`DROP TRIGGER IF EXISTS relay_test_refuse ON authority_outbox; ` + tc.trigger +
			` FOR EACH ROW EXECUTE FUNCTION relay_test_refuse()`)
		require.NoError(t, err)
		require.ErrorContains(t, running.RecordCancel(t.Context(), a.CancelByRoot(t).Bytes), tc.want)
		stored()
	}
}

// storeRow inserts one pending row and returns its key.
func storeRow(t *testing.T, db *sql.DB) outbox.Key {
	t.Helper()
	body := make([]byte, 300)
	digest := make([]byte, outbox.IntentDigestLen)
	for _, b := range [][]byte{body, digest} {
		_, err := rand.Read(b)
		require.NoError(t, err)
	}
	key := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, outbox.InsertTx(t.Context(), tx, outbox.Row{
		Key: key, Endpoint: send.EndpointTransactions, Lane: send.LaneMain,
		Op: "rotate_keys", Body: body, IntentDigest: digest,
	}))
	require.NoError(t, tx.Commit())
	return key
}
