package main

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/startup"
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

func TestDeferredEnrollerBindsOnce(t *testing.T) {
	d := &deferredAuthorityEnroller{}
	require.Error(t, d.Bind(nil), "a nil enroller is refused")
	assertNotConfigured(t, d)

	first := &recordingEnroller{status: http.StatusOK, answer: map[string]string{"from": "first"}}
	require.NoError(t, d.Bind(first))
	require.Error(t, d.Bind(&recordingEnroller{}), "a second bind is refused")

	_, body := d.Challenge(t.Context(), "user", "epoch")
	assert.Equal(t, first.answer, body, "the first enroller stays bound")

	var unset *deferredAuthorityEnroller
	require.Error(t, unset.Bind(first), "a nil deferred enroller refuses to bind")
}

func TestDeferredEnrollerPassesThrough(t *testing.T) {
	bound := &recordingEnroller{status: http.StatusAccepted, answer: map[string]string{"key_status": "pending"}}
	d := &deferredAuthorityEnroller{}
	require.NoError(t, d.Bind(bound))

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

// TestBindAuthorityEnrollerRefusesAnIncompleteRuntime: a factory that cannot
// build the enroller returns an error, which stops startup.Start, and binds
// nothing, so the routes keep answering 404.
func TestBindAuthorityEnrollerRefusesAnIncompleteRuntime(t *testing.T) {
	db := new(sql.DB)
	for name, r := range map[string]*startup.Running{"nil": nil, "no live": {}} {
		t.Run(name, func(t *testing.T) {
			d := &deferredAuthorityEnroller{}
			enrollment, err := bindAuthorityEnroller(d, db)(r)
			require.Error(t, err)
			assert.Nil(t, enrollment)
			assertNotConfigured(t, d)
		})
	}
}
