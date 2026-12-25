package enroll

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/txsign"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
)

// closedDB is a pool that was closed before use, so every statement on it
// fails with sql: database is closed.
func closedDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "host=127.0.0.1 port=1 sslmode=disable")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	return db
}

// builtEnrollNew is an enroll_new built for a fresh account of a fresh
// realm, with no database behind either.
func builtEnrollNew(t *testing.T) authoritytest.Built {
	t.Helper()
	acct := authoritytest.NewRealm(t, withoutEnrollExisting).NewAccount(t)
	acct.ID = uuid.NewString()
	return acct.Build(t, enrollSpec(""))
}

// routeBody is the route's body for b's client half with a challenge
// response of the right length.
func routeBody(t *testing.T, b authoritytest.Built) []byte {
	t.Helper()
	sub := clientHalf(b)
	body, err := json.Marshal(request{Intent: sub.Intent, SigCandidate: sub.SigCandidate, EKBinding: sub.EKBinding,
		EKBindingSig: sub.EKBindingSig, DeviceIntent: sub.DeviceIntent, SigNewDevice: sub.SigNewDevice,
		ChallengeResponse: make([]byte, txsign.ChallengeLen)})
	require.NoError(t, err)
	return body
}

func TestNewRefusesAMissingInput(t *testing.T) {
	db := closedDB(t)
	live := &authorityclient.Live{}
	log := slog.New(slog.DiscardHandler)
	for _, tc := range []struct {
		name string
		rt   Runtime
		db   *sql.DB
	}{
		{"no runtime", nil, db},
		{"no database", &fakeRuntime{live: live, log: log}, nil},
		{"a runtime with no Live", &fakeRuntime{log: log}, db},
		{"a runtime with no logger", &fakeRuntime{live: live}, db},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(tc.rt, tc.db)
			assert.Error(t, err)
			assert.Nil(t, e)
		})
	}
	t.Run("control: every input", func(t *testing.T) {
		e, err := New(&fakeRuntime{live: live, log: log}, db)
		require.NoError(t, err)
		assert.NotNil(t, e)
	})
}

// A request that decodes but cannot reach the database is a 500 on both
// routes, logged by its class alone: the line names no account.
func TestEnrollAndChallengeOnAFailedDatabaseAre500(t *testing.T) {
	logs := &logBuffer{}
	e := &Enroller{db: closedDB(t), log: slog.New(slog.NewJSONHandler(logs, nil))}
	user := uuid.NewString()

	status, body := e.Enroll(t.Context(), user, "", routeBody(t, builtEnrollNew(t)))
	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Equal(t, map[string]string{"error": msgFailed}, body)
	assert.Contains(t, logs.String(), `"class":"enroll_submit_failed"`)

	status, body = e.Challenge(t.Context(), user, "")
	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Equal(t, map[string]string{"error": msgFailed}, body)
	assert.Contains(t, logs.String(), `"class":"enroll_challenge_failed"`)

	assert.NotContains(t, logs.String(), user)
}

// A session user that is not a UUID gets the not-eligible answer before any
// transaction opens.
func TestChallengeRefusesANonUUIDUser(t *testing.T) {
	e := &Enroller{} // the refusal touches nothing
	status, body := e.Challenge(t.Context(), "not-a-uuid", "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, codeNotEligible, body["code"])
}

// A stored row that is not a readable enroll_new fails the receipt with
// errStored, and Apply fails it before it touches the transaction.
func TestReceiptRefusesAnUnreadableStoredRequest(t *testing.T) {
	built := builtEnrollNew(t)
	t.Run("control: the built submit reads", func(t *testing.T) {
		s, err := decodeStored(built.Bytes)
		require.NoError(t, err)
		assert.Equal(t, built.Parts.Intent.RequestID, s.request.String())
	})

	undecodable := built.Parts.Submit
	undecodable.Intent = []byte("not an intent")
	other := built.Parts.Intent
	other.Op = ac.OpReplaceRoot
	otherOp := built.Parts.Submit
	otherOp.Intent = other.Encode()
	require.NotNil(t, otherOp.Intent, "the replace_root intent encodes")
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"not a submit", []byte("not a submit")},
		{"an intent that does not decode", undecodable.Encode()},
		{"another operation", otherOp.Encode()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotNil(t, tc.body, "the fixture encodes")
			_, err := decodeStored(tc.body)
			assert.ErrorIs(t, err, errStored)
		})
	}

	signal, err := (&Enroller{}).Apply(t.Context(), nil, []byte("not a submit"), stateCommitted, nil)
	assert.ErrorIs(t, err, errStored)
	assert.Empty(t, signal)
}

// A verified answer whose result does not decode is a field mismatch.
func TestVerifiedFieldsHoldRefusesAnUndecodableResult(t *testing.T) {
	assert.False(t, verifiedFieldsHold(bound{}, stored{}, ac.Committed{Result: []byte("not a result")}))
}

func TestEnrollErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"signing fenced", authorityclient.ErrSigningFenced, http.StatusServiceUnavailable, codeUnavailable},
		{"CAK unreadable", fmt.Errorf("%w: %w", txsign.ErrCAK, errors.New("not issued")), http.StatusServiceUnavailable, codeUnavailable},
		{"lock timeout", &pq.Error{Code: sqlstateLockTimeout}, http.StatusServiceUnavailable, codeBusy},
		{"another SQLSTATE", &pq.Error{Code: "40P01"}, http.StatusInternalServerError, ""},
		{"stale epoch", credepoch.ErrEpochMismatch, http.StatusUnauthorized, ""},
		{"credential op in flight", credepoch.ErrBlocked, http.StatusUnauthorized, ""},
		{"not eligible", txsign.ErrEnrollNotEligible, http.StatusForbidden, codeNotEligible},
		{"pending", txsign.ErrEnrollPending, http.StatusConflict, codePending},
		{"already enrolled", txsign.ErrAlreadyEnrolled, http.StatusConflict, codeAlreadyEnrolled},
		{"request conflict", txsign.ErrRequestConflict, http.StatusConflict, codeRequestConflict},
		{"key mismatch", txsign.ErrEnrollKeyMismatch, http.StatusUnprocessableEntity, codeKeyMismatch},
		{"challenge not answered", txsign.ErrEnrollChallenge, http.StatusForbidden, codeChallengeFailed},
		{"body", txsign.ErrBody, http.StatusBadRequest, ""},
		{"realm", txsign.ErrRealm, http.StatusBadRequest, ""},
		{"account", txsign.ErrAccount, http.StatusBadRequest, ""},
		{"shape", txsign.ErrEnrollShape, http.StatusBadRequest, ""},
		{"signed body over the route's cap", txsign.ErrTooLarge, http.StatusRequestEntityTooLarge, ""},
		{"anything else", errors.New("boom"), http.StatusInternalServerError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, err := range []error{tc.err, fmt.Errorf("txsign: enroll_new: %w", tc.err)} {
				status, body := answerFor(err)
				assert.Equal(t, tc.status, status, "%v", err)
				assert.NotEmpty(t, body["error"])
				code, has := body["code"]
				assert.Equal(t, tc.code != "", has, "a code only where the table names one")
				assert.Equal(t, tc.code, code)
			}
		})
	}
	_, body := answerFor(credepoch.ErrEpochMismatch)
	assert.Equal(t, map[string]string{"error": "Unauthorized"}, body, "the users package's unauthorized answer")
	_, body = answerFor(fmt.Errorf("txsign: %w", txsign.ErrTooLarge))
	assert.Equal(t, map[string]string{"error": "Request body too large"}, body, "the users package's body-cap answer")
}

// A body that is not exactly one request with an enroll_new intent is a
// 400 before anything runs; the answer never echoes the input.
func TestEnrollRefusesUndecodableBodies(t *testing.T) {
	e := &Enroller{} // a decode failure touches nothing
	for _, tc := range []struct{ name, body string }{
		{"not JSON", `intent=1`},
		{"empty", ``},
		{"null", `null`},
		{"not base64", `{"intent":"%%%not-base64%%%"}`},
		{"unknown field", `{"intent":"AA==","account_id":"x"}`},
		{"trailing data", `{"intent":"AA=="} {}`},
		{"an intent that does not decode", `{"intent":"AA=="}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := e.Enroll(t.Context(), "00000000-0000-4000-8000-000000000001", "", []byte(tc.body))
			assert.Equal(t, http.StatusBadRequest, status)
			assert.Equal(t, map[string]string{"error": msgInvalid}, body)
		})
	}
}
