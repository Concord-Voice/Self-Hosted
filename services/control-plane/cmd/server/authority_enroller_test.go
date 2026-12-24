package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

var notConfigured = map[string]string{"error": "Account authority is not configured", "code": "authority_not_configured"}

// recordingEnroller records the call it received and answers with a set reply.
type recordingEnroller struct {
	userID, tokenEpoch string
	body               []byte
	status             int
	answer             map[string]string
}

func (r *recordingEnroller) Enroll(_ context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string) {
	r.userID, r.tokenEpoch, r.body = userID, tokenEpoch, body
	return r.status, r.answer
}

func (r *recordingEnroller) Challenge(_ context.Context, userID, tokenEpoch string) (int, map[string]string) {
	r.userID, r.tokenEpoch = userID, tokenEpoch
	return r.status, r.answer
}

func assertNotConfigured(t *testing.T, d *deferredAuthorityEnroller) {
	t.Helper()
	status, body := d.Enroll(t.Context(), "user", "epoch", []byte(`{}`))
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, notConfigured, body)
	status, body = d.Challenge(t.Context(), "user", "epoch")
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, notConfigured, body)
}

func TestDeferredEnrollerAnswers404UntilBound(t *testing.T) {
	t.Run("unbound", func(t *testing.T) {
		assertNotConfigured(t, &deferredAuthorityEnroller{})
	})
	t.Run("nil", func(t *testing.T) {
		var d *deferredAuthorityEnroller
		assertNotConfigured(t, d)
	})
}

func TestDeferredEnrollerPassesThrough(t *testing.T) {
	bound := &recordingEnroller{status: http.StatusAccepted, answer: map[string]string{"key_status": "pending"}}
	d := &deferredAuthorityEnroller{}
	d.Bind(bound)

	status, body := d.Enroll(t.Context(), "user-1", "epoch-1", []byte(`{"a":1}`))
	assert.Equal(t, http.StatusAccepted, status)
	assert.Equal(t, bound.answer, body)
	assert.Equal(t, "user-1", bound.userID)
	assert.Equal(t, "epoch-1", bound.tokenEpoch)
	assert.Equal(t, []byte(`{"a":1}`), bound.body)

	bound.status, bound.answer = http.StatusOK, map[string]string{"alg": "a", "ciphertext": "c"}
	status, body = d.Challenge(t.Context(), "user-2", "epoch-2")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, bound.answer, body)
	assert.Equal(t, "user-2", bound.userID)
	assert.Equal(t, "epoch-2", bound.tokenEpoch)
}

// relayAnswer is what relay answers an empty request.
func relayAnswer(t *testing.T, relay *deferredAuthorityRelay) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	relay.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody))
	assert.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))
	return w
}

func assertRelayNotConfigured(t *testing.T, relay *deferredAuthorityRelay) {
	t.Helper()
	w := relayAnswer(t, relay)
	assert.Equal(t, http.StatusNotFound, w.Code)
	var body map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, notConfigured, body)
}

// TestBindAuthorityRoutesRefusesAnIncompleteRuntime: a factory that cannot
// build the enroller or the relay returns an error, which stops startup.Start,
// and binds neither, so the routes keep answering 404.
func TestBindAuthorityRoutesRefusesAnIncompleteRuntime(t *testing.T) {
	d, relay := &deferredAuthorityEnroller{}, &deferredAuthorityRelay{}
	enrollment, err := bindAuthorityRoutes(d, relay, new(sql.DB), &redis.Client{})(&startup.Running{})
	require.Error(t, err)
	assert.Nil(t, enrollment)
	assertNotConfigured(t, d)
	assertRelayNotConfigured(t, relay)
}

// TestBindAuthorityRoutesBindsBothOrNeither runs the factory over a started
// client, as main.go does.
func TestBindAuthorityRoutesBindsBothOrNeither(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("credentials are read only on Linux (credfile)")
	}
	env := authoritytest.ClientRealm(t).ClientEnv(t, "https://authority.invalid")
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	db, err := sql.Open("postgres", "host=/nonexistent-concord-test-socket dbname=x sslmode=disable")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	d, relay := &deferredAuthorityEnroller{}, &deferredAuthorityRelay{}
	start := func(ctx context.Context, rdb redis.Cmdable) (func(), error) {
		return startup.Start(ctx, cfg, db, securityevent.Discard, slog.New(slog.DiscardHandler), bindAuthorityRoutes(d, relay, db, rdb))
	}

	_, err = start(t.Context(), nil)
	require.ErrorContains(t, err, "build cancel relay: ")
	assertNotConfigured(t, d)
	assertRelayNotConfigured(t, relay)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wait, err := start(ctx, &redis.Client{})
	require.NoError(t, err)
	status, _ := d.Challenge(t.Context(), "not an account", "epoch")
	assert.NotEqual(t, http.StatusNotFound, status)
	w := relayAnswer(t, relay)
	assert.Equal(t, http.StatusAccepted, w.Code)
	assert.JSONEq(t, `{"status":"accepted"}`, w.Body.String())
	// The answer does not show whether anything handles the queue.
	working := func() bool {
		stacks := make([]byte, 1<<20)
		return bytes.Contains(stacks[:runtime.Stack(stacks, true)], []byte("authorityrelay.(*Relay).Run("))
	}
	assert.Eventually(t, working, 10*time.Second, 10*time.Millisecond)
	cancel()
	wait()
	assert.False(t, working(), "the wait joins the relay's workers")
}
