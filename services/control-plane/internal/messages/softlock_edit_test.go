package messages_test

import (
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/backuphash"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

func editCiphertext() string {
	return base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
}

func (s *softLockHarness) ageMessagePastGrace(t *testing.T, id string) {
	t.Helper()
	_, err := s.ts.DB.Exec(`UPDATE messages SET created_at = NOW() - make_interval(secs => $2) WHERE id = $1`,
		id, int((stepup.EditSoftLockGraceWindow+time.Minute)/time.Second))
	require.NoError(t, err)
}

func TestMessageEditSoftLock_FreshEditNotCounted(t *testing.T) {
	s := newSoftLockHarness(t)
	w := s.world(t, false)
	ids := s.seed(t, w.channelID, w.author, 1)

	for i := 0; i < stepup.DeleteSoftLockThreshold+1; i++ {
		res := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
			"content": editCiphertext(), "key_version": 1,
		})
		require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	}
	assert.Empty(t, s.mr.Keys(), "fresh message edits within the grace window are not counted")
}

func TestMessageEditSoftLock_PastGraceOwnRuleAndPurposeIsolation(t *testing.T) {
	s := newSoftLockHarness(t)
	w := s.world(t, false)
	ids := s.seed(t, w.channelID, w.author, 1)
	s.ageMessagePastGrace(t, ids[0])

	// Reject current_password on edit body.
	badPwd := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
		"content": editCiphertext(), "key_version": 1, "current_password": "secret", // pragma: allowlist secret
	})
	require.Equal(t, http.StatusBadRequest, badPwd.Code, badPwd.Body.String())

	// Exhaust threshold with past-grace edits.
	for i := 0; i < stepup.DeleteSoftLockThreshold; i++ {
		res := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
			"content": editCiphertext(), "key_version": 1,
		})
		require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	}
	assert.Equal(t, "15", s.counter(burstKey(w.author.ID, w.serverID)))

	// 16th edit refuses with delete_rate_limited + password_required.
	refused := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
		"content": editCiphertext(), "key_version": 1,
	})
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	body := decode(t, refused)
	assert.Equal(t, true, body["delete_rate_limited"])
	assert.Equal(t, true, body["password_required"])
	assert.NotEmpty(t, refused.Header().Get("Retry-After"))

	// Token minted for messages.delete is refused on messages.edit (purpose isolation).
	wrongTok := s.mintToken(t, w.author.ID, stepup.PurposeMessageDelete)
	wrong := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
		"content": editCiphertext(), "key_version": 1, "step_up_token": wrongTok,
	})
	require.Equal(t, http.StatusForbidden, wrong.Code, wrong.Body.String())
	assert.Equal(t, true, decode(t, wrong)["step_up_token_invalid"])

	// Token minted for messages.edit succeeds and resets the soft-lock.
	okTok := s.mintToken(t, w.author.ID, stepup.PurposeMessageEdit)
	ok := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
		"content": editCiphertext(), "key_version": 1, "step_up_token": okTok,
	})
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.Empty(t, s.counter(burstKey(w.author.ID, w.serverID)))
}

func TestMessageEditSoftLock_EnforcingServerMFAAndGrace(t *testing.T) {
	s := newSoftLockHarness(t)
	w := s.world(t, true)
	s.enroll(t, w.author.ID)
	s.setOwnRule(t, w.author.ID, false)
	ids := s.seed(t, w.channelID, w.author, 1)
	s.ageMessagePastGrace(t, ids[0])

	sessionID := uuid.NewString()
	for i := 0; i < stepup.DeleteSoftLockThreshold; i++ {
		res := s.do(t, request{
			method: http.MethodPatch, path: "/messages/" + ids[0], userID: w.author.ID, session: sessionID,
			body: map[string]any{"content": editCiphertext(), "key_version": 1},
		})
		require.Equal(t, http.StatusOK, res.Code, res.Body.String())
	}

	refused := s.do(t, request{
		method: http.MethodPatch, path: "/messages/" + ids[0], userID: w.author.ID, session: sessionID,
		body: map[string]any{"content": editCiphertext(), "key_version": 1},
	})
	require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	assert.Equal(t, true, decode(t, refused)["mfa_required"])
	assert.Equal(t, true, decode(t, refused)["delete_rate_limited"])

	// Busy verifier refunds budget and returns 503.
	s.verifier.setErr(backuphash.ErrBusy)
	busy := s.do(t, request{
		method: http.MethodPatch, path: "/messages/" + ids[0], userID: w.author.ID, session: sessionID,
		body: map[string]any{"content": editCiphertext(), "key_version": 1, "mfa_code": softLockValidCode},
	})
	s.verifier.setErr(nil)
	require.Equal(t, http.StatusServiceUnavailable, busy.Code, busy.Body.String())
	assert.Equal(t, true, decode(t, busy)["verification_busy"])
	assert.Equal(t, "0", s.counter(budgetKey(w.author.ID)))

	// Valid MFA confirms with PurposeMessageEdit and grants grace.
	ok := s.do(t, request{
		method: http.MethodPatch, path: "/messages/" + ids[0], userID: w.author.ID, session: sessionID,
		body: map[string]any{"content": editCiphertext(), "key_version": 1, "mfa_code": softLockValidCode},
	})
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.Equal(t, []stepup.Purpose{stepup.PurposeMessageEdit, stepup.PurposeMessageEdit}, s.verifier.calls())
	assert.NotEmpty(t, s.graceKeys(w.author.ID))

	// Re-prime burst counter to threshold; the granted grace covers the next edit with no code.
	require.NoError(t, s.mr.Set(burstKey(w.author.ID, w.serverID), "15"))
	covered := s.do(t, request{
		method: http.MethodPatch, path: "/messages/" + ids[0], userID: w.author.ID, session: sessionID,
		body: map[string]any{"content": editCiphertext(), "key_version": 1},
	})
	require.Equal(t, http.StatusOK, covered.Code, covered.Body.String())
	assert.Len(t, s.verifier.calls(), 2, "grace-covered edit must not invoke the MFA verifier")
}

func TestMessageEditSoftLock_OptOutAndDeadRedis(t *testing.T) {
	t.Run("non-enforcing opt-out skips counting", func(t *testing.T) {
		s := newSoftLockHarness(t)
		w := s.world(t, false)
		s.setOwnRule(t, w.author.ID, false)
		ids := s.seed(t, w.channelID, w.author, 1)
		s.ageMessagePastGrace(t, ids[0])

		res := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
			"content": editCiphertext(), "key_version": 1,
		})
		require.Equal(t, http.StatusOK, res.Code, res.Body.String())
		assert.Empty(t, s.mr.Keys())
	})

	t.Run("dead redis returns 503", func(t *testing.T) {
		s := newSoftLockHarness(t)
		w := s.world(t, false)
		ids := s.seed(t, w.channelID, w.author, 1)
		s.ageMessagePastGrace(t, ids[0])
		s.mr.Close()

		res := s.updateMessage(t, w.author.ID, ids[0], map[string]any{
			"content": editCiphertext(), "key_version": 1,
		})
		require.Equal(t, http.StatusServiceUnavailable, res.Code, res.Body.String())
		assert.NotEmpty(t, res.Header().Get("Retry-After"))
	})
}
