package users_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

const (
	enrollSessionUser  = "6f0c7a52-3d1e-4b8f-9a21-5c4e2f7d8b90"
	enrollSessionEpoch = "7"
	enrollBodyCap      = 64 << 10
)

// fakeEnroller records what the handler passed and answers with a set reply.
type fakeEnroller struct {
	calls      int
	userID     string
	tokenEpoch string
	body       []byte
	status     int
	answer     map[string]string
}

func (f *fakeEnroller) Enroll(_ context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string) {
	f.calls++
	f.userID, f.tokenEpoch, f.body = userID, tokenEpoch, append([]byte(nil), body...)
	return f.status, f.answer
}

func (f *fakeEnroller) Challenge(_ context.Context, userID, tokenEpoch string) (int, map[string]string) {
	f.calls++
	f.userID, f.tokenEpoch = userID, tokenEpoch
	return f.status, f.answer
}

func newEnrollHandler(e users.AuthorityEnroller) *users.Handler {
	h := users.NewHandler(nil, logger.NewWithWriter(io.Discard), nil, nil, nil, nil, nil)
	if e != nil {
		h.SetAuthorityEnroller(e)
	}
	return h
}

// newEnrollContext is an authenticated request as AuthRequired leaves it: the
// session's user id and its token claims. An empty userID leaves both unset.
func newEnrollContext(t *testing.T, userID string, body []byte) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/users/me/keys/enrollment", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	if userID != "" {
		c.Set("user_id", userID)
		c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"cred_epoch": enrollSessionEpoch})
	}
	return c, w
}

func decodeAnswer(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	var got map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "the answer is a JSON object of strings")
	return got
}

func TestEnrollMyKeyPassesTheSessionUser(t *testing.T) {
	fake := &fakeEnroller{status: http.StatusAccepted, answer: map[string]string{"request_id": "r1", "key_status": "pending"}}
	body := []byte(`{"root_public_key":"AAEC","device_public_key":"AwQF"}` + "\n")
	c, w := newEnrollContext(t, enrollSessionUser, body)

	newEnrollHandler(fake).EnrollMyKey(c)

	require.Equal(t, 1, fake.calls)
	assert.Equal(t, enrollSessionUser, fake.userID)
	assert.Equal(t, enrollSessionEpoch, fake.tokenEpoch)
	assert.Equal(t, body, fake.body, "the body reaches the enroller byte for byte")
	assert.Equal(t, http.StatusAccepted, w.Code)
	assert.Equal(t, fake.answer, decodeAnswer(t, w), "the enroller's answer is written unchanged")
}

func TestEnrollMyKeyIgnoresABodyAccount(t *testing.T) {
	fake := &fakeEnroller{status: http.StatusOK, answer: map[string]string{"key_status": "active"}}
	other := "0d4b8e1f-92a7-4c63-b5e0-7f1a2c3d4e5f"
	c, _ := newEnrollContext(t, enrollSessionUser, []byte(`{"user_id":"`+other+`","account_id":"`+other+`"}`))

	newEnrollHandler(fake).EnrollMyKey(c)

	require.Equal(t, 1, fake.calls)
	assert.Equal(t, enrollSessionUser, fake.userID, "only the session names the account")
}

func TestEnrollMyKeyNotConfigured(t *testing.T) {
	want := map[string]string{"error": "Account authority is not configured", "code": "authority_not_configured"}
	for name, serve := range map[string]func(*users.Handler, *gin.Context){
		"enrollment": (*users.Handler).EnrollMyKey,
		"challenge":  (*users.Handler).EnrollMyKeyChallenge,
	} {
		t.Run(name, func(t *testing.T) {
			c, w := newEnrollContext(t, enrollSessionUser, []byte(`{}`))
			serve(newEnrollHandler(nil), c)
			assert.Equal(t, http.StatusNotFound, w.Code)
			assert.Equal(t, want, decodeAnswer(t, w))
		})
	}
}

func TestEnrollMyKeyNeedsTheSessionUser(t *testing.T) {
	for name, serve := range map[string]func(*users.Handler, *gin.Context){
		"enrollment": (*users.Handler).EnrollMyKey,
		"challenge":  (*users.Handler).EnrollMyKeyChallenge,
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeEnroller{status: http.StatusOK, answer: map[string]string{}}
			c, w := newEnrollContext(t, "", []byte(`{"user_id":"`+enrollSessionUser+`"}`))
			serve(newEnrollHandler(fake), c)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Zero(t, fake.calls, "no session, no call")
		})
	}
}

// TestEnrollMyKeyRefusesBadBodies covers the cap (Review Focus 4). The
// enroller's own 400 for a body that is not JSON or not base64 is tested
// against the real enroll.Enroller in the end-to-end file.
func TestEnrollMyKeyRefusesBadBodies(t *testing.T) {
	t.Run("a body over 64 KiB is refused before the enroller", func(t *testing.T) {
		fake := &fakeEnroller{status: http.StatusOK, answer: map[string]string{}}
		marker := "echo-marker-"
		body := []byte(marker + strings.Repeat("A", enrollBodyCap+1-len(marker)))
		c, w := newEnrollContext(t, enrollSessionUser, body)

		newEnrollHandler(fake).EnrollMyKey(c)

		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
		assert.Zero(t, fake.calls)
		assert.NotContains(t, w.Body.String(), marker, "the answer echoes no input")
	})

	t.Run("a body of exactly 64 KiB reaches the enroller", func(t *testing.T) {
		fake := &fakeEnroller{status: http.StatusBadRequest, answer: map[string]string{"error": "Invalid request body"}}
		body := bytes.Repeat([]byte("A"), enrollBodyCap)
		c, w := newEnrollContext(t, enrollSessionUser, body)

		newEnrollHandler(fake).EnrollMyKey(c)

		require.Equal(t, 1, fake.calls)
		assert.Len(t, fake.body, enrollBodyCap)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}

func TestEnrollMyKeyChallengePassesTheSessionUser(t *testing.T) {
	fake := &fakeEnroller{status: http.StatusOK, answer: map[string]string{"alg": "rsa-oaep-4096-sha256", "ciphertext": "AAEC"}}
	other := "0d4b8e1f-92a7-4c63-b5e0-7f1a2c3d4e5f"
	c, w := newEnrollContext(t, enrollSessionUser, []byte(`{"user_id":"`+other+`"}`))

	newEnrollHandler(fake).EnrollMyKeyChallenge(c)

	require.Equal(t, 1, fake.calls)
	assert.Equal(t, enrollSessionUser, fake.userID, "only the session names the account")
	assert.Equal(t, enrollSessionEpoch, fake.tokenEpoch, "the session's credential epoch reaches the guard")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, fake.answer, decodeAnswer(t, w), "the enroller's answer is written unchanged")
}
