package middleware_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/attestation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// The media plane relays the client's own X-Attestation-Token, X-Session-ID and
// X-Machine-Id on its voice re-validation hop (#4206, ADR-0010 D1 amendment
// 2026-09-02). These tests run that hop through the production gate order and
// pin the two properties the relay depends on: a service-hop proof never
// exempts attestation, and a relayed triple bound to another user is refused.
func relayRouter(rdb *redis.Client, caller, sessionID string) (*gin.Engine, *bool) {
	r := gin.New()
	reached := new(bool)
	authed := r.Group("/")
	authed.Use(func(c *gin.Context) {
		c.Set("user_id", caller)
		c.Set("session_id", sessionID)
		c.Next()
	})
	authed.Use(middleware.MediaPlaneServiceHop(hopSecret, nil))
	authed.Use(middleware.RequireClientVersion(middleware.ClientMinimums{Desktop: pinnedMinimum}))
	authed.Use(middleware.RequireAttestation(true, rdb, logger.NewWithWriter(&bytes.Buffer{})))
	authed.POST(channelJoinTemplate, func(c *gin.Context) { *reached = true; c.Status(http.StatusNoContent) })
	return r, reached
}

func sendRelayedHop(r *gin.Engine, relay map[string]string) *httptest.ResponseRecorder {
	h := freshHop(http.MethodPost, channelJoinPath).signed(hopSecret)
	req := httptest.NewRequest(http.MethodPost, channelJoinPath, nil)
	req.Header.Set("Authorization", "Bearer "+h.bearer)
	req.Header.Set("X-Concord-Service-Timestamp", h.timestamp)
	req.Header.Set("X-Concord-Service-Proof", h.proof)
	for name, value := range relay {
		req.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func attestationCode(t *testing.T, w *httptest.ResponseRecorder) attestation.ErrorCode {
	t.Helper()
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp.Code
}

func TestRelayedHop_WithoutTripleIsRefusedDespiteProof(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()
	r, reached := relayRouter(rdb, "user-a", testAttestSessionID)

	w := sendRelayedHop(r, nil)

	require.Equal(t, http.StatusForbidden, w.Code)
	require.Equal(t, attestation.ErrMissing, attestationCode(t, w))
	require.False(t, *reached)
}

func TestRelayedHop_CallersOwnTriplePasses(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()
	writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
		Token:         "token-a",
		Version:       "0.2.7",
		SpaVersion:    "20260529",
		Platform:      attestation.PlatformMacOS,
		MachineIDHash: attestation.HashMachineID(testAttestMachineID),
		IssuedAt:      time.Now(),
		UserID:        attestation.HashUserID("user-a"),
	})
	r, reached := relayRouter(rdb, "user-a", testAttestSessionID)

	w := sendRelayedHop(r, map[string]string{
		"X-Attestation-Token": "token-a", "X-Session-ID": testAttestSessionID, "X-Machine-Id": testAttestMachineID,
	})

	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	require.True(t, *reached)
}

func TestRelayedHop_AnotherUsersTripleIsRefused(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()
	// user-b's valid attestation, relayed beside user-a's bearer.
	writeTokenRecord(t, rdb, testAttestSessionID2, attestation.TokenRecord{
		Token:         "token-b",
		Version:       "0.2.7",
		SpaVersion:    "20260529",
		Platform:      attestation.PlatformMacOS,
		MachineIDHash: attestation.HashMachineID(testAttestMachineID2),
		IssuedAt:      time.Now(),
		UserID:        attestation.HashUserID("user-b"),
	})
	r, reached := relayRouter(rdb, "user-a", testAttestSessionID)

	w := sendRelayedHop(r, map[string]string{
		"X-Attestation-Token": "token-b", "X-Session-ID": testAttestSessionID2, "X-Machine-Id": testAttestMachineID2,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.Equal(t, attestation.ErrInvalid, attestationCode(t, w))
	require.False(t, *reached)
}
