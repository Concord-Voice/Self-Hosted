package startup

import (
	"context"
	"crypto/rand"
	"database/sql"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
			h := newHooks(events, log, time.Now)
			w, err := outbox.NewWorker(db, tc.answer, h.securityEvent, h.databaseError)
			require.NoError(t, err)

			got, err := w.Deliver(t.Context(), key)
			if tc.state == outbox.StatePending {
				require.ErrorIs(t, err, outbox.ErrPending)
				assert.Empty(t, events.all())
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
