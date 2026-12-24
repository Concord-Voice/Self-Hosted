package outbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The authority's answer bodies, built with the contract's own encoders.

// committedBody is a `committed` whose result names key.
func committedBody(t *testing.T, key Key) []byte {
	t.Helper()
	return committedWith(t, ac.Result{RealmID: uuid.NewString(), AccountID: key.AccountID.String(),
		RequestID: key.RequestID.String(), IntentDigest: make([]byte, 48), CPAuthzDigest: make([]byte, 48),
		Op: ac.OpSuspend, Seq: 1, State: ac.StateActive, SuspendedBy: []string{}, DelegationSerial: 1}.Encode())
}

func committedWith(t *testing.T, result []byte) []byte {
	t.Helper()
	require.NotNil(t, result, "the result fixture does not encode")
	b := ac.Committed{Result: result, ResultSig: make([]byte, 96)}.Encode()
	require.NotNil(t, b, "the committed fixture does not encode")
	return b
}

// deviceCommittedBody is a `device-committed` whose device result names key.
func deviceCommittedBody(t *testing.T, key Key) []byte {
	t.Helper()
	r := ac.DeviceResult{RealmID: uuid.NewString(), AccountID: key.AccountID.String(),
		RequestID: key.RequestID.String(), DeviceIntentDigest: make([]byte, 48), Op: ac.OpAddDevice, Dseq: 1,
		ChainSeq: 1, ChainEntryDigest: make([]byte, 48), DeviceSetDigest: make([]byte, 48), DelegationSerial: 1}.Encode()
	require.NotNil(t, r, "the device-result fixture does not encode")
	return deviceCommittedWith(t, r)
}

func deviceCommittedWith(t *testing.T, deviceResult []byte) []byte {
	t.Helper()
	bundle := ac.DeviceBundle{DeviceResult: deviceResult, DeviceResultSig: make([]byte, 96)}.Encode()
	require.NotNil(t, bundle, "the device-bundle fixture does not encode")
	return deviceCommittedOf(t, bundle)
}

func deviceCommittedOf(t *testing.T, bundle []byte) []byte {
	t.Helper()
	b := ac.DeviceCommitted{DeviceBundle: bundle}.Encode()
	require.NotNil(t, b, "the device-committed fixture does not encode")
	return b
}

func refusedBody(t *testing.T, requestID uuid.UUID) []byte {
	t.Helper()
	b := ac.Refused{RequestID: requestID.String(), Code: string(ac.RefusalExpired)}.Encode()
	require.NotNil(t, b, "the refused fixture does not encode")
	return b
}

func envelope(t *testing.T, code ac.ErrorCode) []byte {
	t.Helper()
	b := ac.ErrorEnvelope{Code: string(code)}.Encode()
	require.NotNil(t, b, "the error fixture does not encode")
	return b
}

func newKey() Key { return Key{AccountID: uuid.New(), RequestID: uuid.New()} }

func TestClassifyMapsEachAnswerToAnOutcomeOrARetry(t *testing.T) {
	key := newKey()
	committed, deviceCommitted := committedBody(t, key), deviceCommittedBody(t, key)
	otherAccount := Key{AccountID: uuid.New(), RequestID: key.RequestID}
	otherRequest := Key{AccountID: key.AccountID, RequestID: uuid.New()}
	refused, foreignRefused := refusedBody(t, key.RequestID), refusedBody(t, uuid.New())
	txs, dev := send.EndpointTransactions, send.EndpointDeviceTransactions
	for _, c := range []struct {
		name   string
		ep     send.Endpoint
		status int
		body   []byte
		err    error
		state  State
		class  string
	}{
		{"200 committed", txs, http.StatusOK, committed, nil, StateCommitted, ""},
		{"200 committed on the device endpoint", dev, http.StatusOK, committed, nil, StateCommitted, ""},
		{"200 device-committed on the device endpoint", dev, http.StatusOK, deviceCommitted, nil, StateCommitted, ""},
		{"200 device-committed on the transactions endpoint", txs, http.StatusOK, deviceCommitted, nil, StatePending, classMalformed},
		{"200 committed naming another account", txs, http.StatusOK, committedBody(t, otherAccount), nil, StatePending, classMismatched},
		{"200 committed naming another request", txs, http.StatusOK, committedBody(t, otherRequest), nil, StatePending, classMismatched},
		{"200 committed naming another request on the device endpoint", dev, http.StatusOK, committedBody(t, otherRequest), nil, StatePending, classMismatched},
		{"200 device-committed naming another account", dev, http.StatusOK, deviceCommittedBody(t, otherAccount), nil, StatePending, classMismatched},
		{"200 device-committed naming another request", dev, http.StatusOK, deviceCommittedBody(t, otherRequest), nil, StatePending, classMismatched},
		{"200 committed whose result does not decode", txs, http.StatusOK, committedWith(t, []byte{0x01}), nil, StatePending, classMalformed},
		{"200 device-committed whose bundle does not decode", dev, http.StatusOK, deviceCommittedOf(t, []byte{0x02}), nil, StatePending, classMalformed},
		{"200 device-committed whose device result does not decode", dev, http.StatusOK, deviceCommittedWith(t, []byte{0x03}), nil, StatePending, classMalformed},
		{"200 refused naming this request", txs, http.StatusOK, refused, nil, StateRefused, ""},
		{"200 refused on the device endpoint", dev, http.StatusOK, refused, nil, StateRefused, ""},
		{"200 refused naming another request", txs, http.StatusOK, foreignRefused, nil, StatePending, classMismatched},
		{"200 with an error envelope", txs, http.StatusOK, envelope(t, ac.ErrorStore), nil, StatePending, classMalformed},
		{"200 unreadable", txs, http.StatusOK, []byte("{}"), nil, StatePending, classMalformed},
		{"200 empty", txs, http.StatusOK, nil, nil, StatePending, classMalformed},
		{"400 bad_signature", txs, http.StatusBadRequest, envelope(t, ac.ErrorBadSignature), nil, StateRejected, ""},
		{"400 bad_authz", dev, http.StatusBadRequest, envelope(t, ac.ErrorBadAuthz), nil, StateRejected, ""},
		{"400 malformed", txs, http.StatusBadRequest, envelope(t, ac.ErrorMalformed), nil, StateRejected, ""},
		{"400 unreadable", txs, http.StatusBadRequest, []byte("nope"), nil, StatePending, classMalformed},
		{"409 request_conflict", txs, http.StatusConflict, envelope(t, ac.ErrorRequestConflict), nil, StateConflict, ""},
		{"409 another code", txs, http.StatusConflict, envelope(t, ac.ErrorMalformed), nil, StatePending, classMalformed},
		{"409 unreadable", txs, http.StatusConflict, nil, nil, StatePending, classMalformed},
		{"503 busy", txs, http.StatusServiceUnavailable, envelope(t, ac.ErrorBusy), nil, StatePending, classUnavailable},
		{"503 replication", txs, http.StatusServiceUnavailable, envelope(t, ac.ErrorReplication), nil, StatePending, classUnavailable},
		{"503 unreadable", txs, http.StatusServiceUnavailable, nil, nil, StatePending, classUnavailable},
		{"413 too_large", dev, http.StatusRequestEntityTooLarge, envelope(t, ac.ErrorTooLarge), nil, StatePending, classUnexpectedStatus},
		{"500", txs, http.StatusInternalServerError, nil, nil, StatePending, classUnexpectedStatus},
		{"a deadline", txs, 0, nil, context.DeadlineExceeded, StatePending, classTimeout},
		{"every node a standby", txs, 0, nil, fmt.Errorf("%w: %w", send.ErrNoAuthority, send.ErrNotLeader), StatePending, classNotLeader},
		{"no node reached", txs, 0, nil, fmt.Errorf("%w: %w", send.ErrNoAuthority, syscall.ECONNREFUSED), StatePending, classUnreachable},
		{"an oversize answer", txs, 0, nil, fmt.Errorf("authority URL 1: %w", send.ErrResponseTooLarge), StatePending, classResponseTooLarge},
		{"another transport error", txs, 0, nil, errors.New("send: unknown lane"), StatePending, classTransport},
		{"an error wins over a status", txs, http.StatusOK, committed, context.DeadlineExceeded, StatePending, classTimeout},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := classify(key, c.ep, c.status, c.body, c.err)
			assert.Equal(t, c.state, v.state)
			assert.Equal(t, c.class, v.class)
			if c.state.Final() {
				assert.Equal(t, c.body, v.body, "a final outcome keeps the response bytes exactly")
			} else {
				assert.Nil(t, v.body, "a retry records no response")
			}
		})
	}
}

// Every class fits last_error_class (VARCHAR(32)) and is a fixed name.
func TestRetryClassesAreShortFixedNames(t *testing.T) {
	name := regexp.MustCompile(`^[a-z_]{1,32}$`)
	for _, c := range []string{classTimeout, classNotLeader, classUnreachable, classResponseTooLarge, classTransport,
		classUnavailable, classMalformed, classMismatched, classUnexpectedStatus} {
		assert.Regexp(t, name, c)
	}
}

func TestBackoffDoublesFromOneSecondToACapOfSixtySeconds(t *testing.T) {
	var asked []int64
	maxDraw := func(n int64) int64 { asked = append(asked, n); return n - 1 }
	for _, c := range []struct {
		attempts int
		ceiling  time.Duration
	}{
		{0, time.Second}, {1, time.Second}, {2, 2 * time.Second}, {3, 4 * time.Second}, {4, 8 * time.Second},
		{5, 16 * time.Second}, {6, 32 * time.Second}, {7, 60 * time.Second}, {8, 60 * time.Second},
		{1000, 60 * time.Second}, {math.MaxInt32, 60 * time.Second},
	} {
		asked = asked[:0]
		assert.Equal(t, c.ceiling, backoff(c.attempts, maxDraw), "attempts %d", c.attempts)
		// The source is asked for [0, ceiling], so the ceiling is reachable.
		assert.Equal(t, []int64{int64(c.ceiling) + 1}, asked, "attempts %d", c.attempts)
	}
	assert.Equal(t, time.Duration(0), backoff(7, func(int64) int64 { return 0 }), "full jitter reaches zero")
}

func TestBackoffDrawsFromTheInjectedSource(t *testing.T) {
	assert.Equal(t, 1234*time.Millisecond, backoff(3, func(int64) int64 { return int64(1234 * time.Millisecond) }))

	// The production source stays inside the bounds.
	w, err := NewWorker(&sql.DB{}, fakePoster(nil), func(Key, State) {}, func(string, error) {}, Receipts{})
	require.NoError(t, err)
	for range 1000 {
		d := backoff(7, w.randN)
		require.GreaterOrEqual(t, d, time.Duration(0))
		require.LessOrEqual(t, d, backoffCap)
	}
}

func TestCheckExisting(t *testing.T) {
	digest := make([]byte, IntentDigestLen)
	row := &Row{IntentDigest: digest}
	assert.NoError(t, CheckExisting(nil, digest), "no row, no conflict")
	assert.NoError(t, CheckExisting(row, slices.Clone(digest)))
	other := slices.Clone(digest)
	other[IntentDigestLen-1] = 1
	assert.ErrorIs(t, CheckExisting(row, other), ErrDigestMismatch)
	assert.ErrorIs(t, CheckExisting(row, nil), ErrDigestMismatch)
}

func TestStoredNamesRoundTrip(t *testing.T) {
	for _, ep := range []send.Endpoint{send.EndpointTransactions, send.EndpointDeviceTransactions} {
		name, ok := endpointName(ep)
		require.True(t, ok)
		back, err := parseEndpoint(name)
		require.NoError(t, err)
		assert.Equal(t, ep, back)
	}
	for _, ln := range []send.Lane{send.LaneMain, send.LaneRegistration} {
		name, ok := laneName(ln)
		require.True(t, ok)
		back, err := parseLane(name)
		require.NoError(t, err)
		assert.Equal(t, ln, back)
	}
	_, ok := endpointName("/v1/signer")
	assert.False(t, ok)
	for _, ln := range []send.Lane{0, send.LaneCancel, send.LaneLiveRead} {
		_, ok = laneName(ln)
		assert.False(t, ok, "lane %d", ln)
	}
	_, err := parseEndpoint("signer")
	assert.Error(t, err)
	_, err = parseLane("bulk")
	assert.Error(t, err)
}

func TestNewWorkerRefusesAMissingDependency(t *testing.T) {
	db, p := &sql.DB{}, fakePoster(nil)
	sec, onErr := func(Key, State) {}, func(string, error) {}
	for _, c := range []struct {
		name  string
		build func() (*Worker, error)
	}{
		{"database", func() (*Worker, error) { return NewWorker(nil, p, sec, onErr, Receipts{}) }},
		{"poster", func() (*Worker, error) { return NewWorker(db, nil, sec, onErr, Receipts{}) }},
		{"security hook", func() (*Worker, error) { return NewWorker(db, p, nil, onErr, Receipts{}) }},
		{"error hook", func() (*Worker, error) { return NewWorker(db, p, sec, nil, Receipts{}) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, err := c.build()
			assert.Nil(t, w)
			assert.Error(t, err)
		})
	}
	w, err := NewWorker(db, p, sec, onErr, Receipts{})
	require.NoError(t, err)
	assert.Equal(t, requestTimeout, w.timeout)
	assert.Greater(t, requestTimeout, send.WalkTimeout, "a send must outlast a walk past every hung node")
	assert.Less(t, requestTimeout, leaseDuration, "a send must end before its lease does")
}

// A receipt needs the signal hook, and a registered receipt needs a value, so
// no signal an Apply returns can be dropped.
func TestNewWorkerRefusesAReceiptWithoutASignalHook(t *testing.T) {
	db, p := &sql.DB{}, fakePoster(nil)
	sec, onErr, onSignal := func(Key, State) {}, func(string, error) {}, func(Key, string) {}
	rc := &fakeReceipt{}
	for name, r := range map[string]Receipts{
		"no signal hook": {ByOp: map[string]Receipt{"enroll_new": rc}},
		"a nil receipt":  {ByOp: map[string]Receipt{"enroll_new": nil}, OnSignal: onSignal},
	} {
		t.Run(name, func(t *testing.T) {
			w, err := NewWorker(db, p, sec, onErr, r)
			assert.Nil(t, w)
			assert.Error(t, err)
		})
	}
	for name, r := range map[string]Receipts{
		"no receipts":                    {},
		"a signal hook and no receipts":  {OnSignal: onSignal},
		"a receipt with its signal hook": {ByOp: map[string]Receipt{"enroll_new": rc}, OnSignal: onSignal},
	} {
		t.Run("control: "+name, func(t *testing.T) {
			w, err := NewWorker(db, p, sec, onErr, r)
			require.NoError(t, err)
			assert.NotNil(t, w)
		})
	}
}

func TestRecordOutcomeTxRefusesAnInvalidOutcomeBeforeTheDatabase(t *testing.T) {
	// A nil tx proves the refusal comes first: any statement would panic.
	for _, o := range []Outcome{
		{State: StatePending, Body: []byte{1}},
		{State: "unknown", Body: []byte{1}},
		{State: StateCommitted},
		{State: StateCommitted, Body: make([]byte, send.ResponseCap+1)},
	} {
		applied, err := RecordOutcomeTx(context.Background(), nil, newKey(), o)
		assert.False(t, applied)
		assert.ErrorIs(t, err, errInvalidOutcome)
	}
}

func TestInsertTxRefusesAnInvalidRowBeforeTheDatabase(t *testing.T) {
	good := Row{Key: newKey(), Endpoint: send.EndpointTransactions, Lane: send.LaneMain, Op: "rotate",
		Body: []byte{1}, IntentDigest: make([]byte, IntentDigestLen)}
	for name, mutate := range map[string]func(*Row){
		"no account":        func(r *Row) { r.AccountID = uuid.Nil },
		"no request id":     func(r *Row) { r.RequestID = uuid.Nil },
		"unknown endpoint":  func(r *Row) { r.Endpoint = "/v1/signer" },
		"unknown lane":      func(r *Row) { r.Lane = 0 },
		"cancel lane":       func(r *Row) { r.Lane = send.LaneCancel },
		"live read lane":    func(r *Row) { r.Lane = send.LaneLiveRead },
		"empty body":        func(r *Row) { r.Body = nil },
		"body over the cap": func(r *Row) { r.Body = make([]byte, send.RequestCap+1) },
		"device body over the device cap": func(r *Row) {
			r.Endpoint = send.EndpointDeviceTransactions
			r.Body = make([]byte, send.DeviceRequestCap+1)
		},
		"short intent digest": func(r *Row) { r.IntentDigest = r.IntentDigest[:IntentDigestLen-1] },
	} {
		t.Run(name, func(t *testing.T) {
			r := good
			mutate(&r)
			assert.ErrorIs(t, InsertTx(context.Background(), nil, r), errInvalidRow)
		})
	}
}

// The outbox resends stored bytes and must never be able to sign new ones:
// nothing under authorityclient/sign is in its non-test closure.
func TestOutboxCannotSign(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()
	require.NoError(t, err, "go list must run for the import guard to mean anything")
	deps := strings.Fields(string(out))
	require.True(t, slices.Contains(deps, "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"),
		"the closure does not hold send: go list read the wrong package")
	for _, dep := range deps {
		require.NotContains(t, dep, "/authorityclient/sign", "the outbox must not depend on %s", dep)
	}
}

// fakePoster answers every Post with f, or panics when f is nil.
type fakePoster func(ctx context.Context, ln send.Lane, ep send.Endpoint, body []byte) (int, []byte, error)

func (f fakePoster) Post(ctx context.Context, ln send.Lane, ep send.Endpoint, body []byte) (int, []byte, error) {
	return f(ctx, ln, ep, body)
}
