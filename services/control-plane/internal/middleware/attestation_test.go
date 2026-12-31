package middleware_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/attestation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// testCaller is the authenticated user setupRouter puts in context, and the
// user writeToken binds its record to.
const (
	testCaller           = "u-attestation-test"
	testAttestSessionID  = "00000000-0000-4000-8000-000000000101"
	testAttestSessionID2 = "00000000-0000-4000-8000-000000000102"
	testAttestMachineID  = "11111111-1111-4111-8111-111111111101"
	testAttestMachineID2 = "11111111-1111-4111-8111-111111111102"
)

func setCallerSession(userID, sessionID string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if userID != "" {
			c.Set("user_id", userID)
		}
		if sessionID != "" {
			c.Set("session_id", sessionID)
			c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": sessionID})
		}
		c.Next()
	}
}

func setupRouterWithSession(t *testing.T, enabled bool, rdb *redis.Client, userID, sessionID string, logBuf *bytes.Buffer) (*gin.Engine, *bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	called := new(bool)
	log := logger.New("development")
	if logBuf != nil {
		log = logger.NewWithWriter(logBuf)
	}
	r.GET("/test",
		setCallerSession(userID, sessionID),
		middleware.RequireAttestation(enabled, rdb, log),
		func(c *gin.Context) {
			*called = true
			c.JSON(http.StatusOK, gin.H{"ok": true})
		},
	)
	return r, called
}

func setupRouter(t *testing.T, enabled bool, rdb *redis.Client) (*gin.Engine, *bool) {
	t.Helper()
	return setupRouterWithSession(t, enabled, rdb, testCaller, testAttestSessionID, nil)
}

// setupRouterWithLogBuf is the same as setupRouter but uses a logger backed by
// the supplied bytes.Buffer so tests can assert on emitted log lines.
func setupRouterWithLogBuf(t *testing.T, enabled bool, rdb *redis.Client, buf *bytes.Buffer) (*gin.Engine, *bool) {
	t.Helper()
	return setupRouterWithSession(t, enabled, rdb, testCaller, testAttestSessionID, buf)
}

func writeTokenRecord(t *testing.T, rdb *redis.Client, sessionID string, rec attestation.TokenRecord) {
	t.Helper()
	bs, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NoError(t, rdb.Set(context.Background(), attestation.TokenKey(sessionID), bs, 2*time.Hour).Err())
}

func writeToken(t *testing.T, rdb *redis.Client, sessionID, token, version string) {
	t.Helper()
	writeTokenRecord(t, rdb, sessionID, attestation.TokenRecord{
		Token:         token,
		Version:       version,
		SpaVersion:    "20260529",
		Platform:      attestation.PlatformMacOS,
		MachineIDHash: attestation.HashMachineID(testAttestMachineID),
		IssuedAt:      time.Now(),
		UserID:        attestation.HashUserID(testCaller),
	})
}

func doRequest(t *testing.T, r *gin.Engine, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// === Disabled-mode pass-through ===

func TestRequireAttestation_Disabled_PassesThrough(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	r, called := setupRouter(t, false, rdb)
	w := doRequest(t, r, map[string]string{})

	require.Equal(t, http.StatusOK, w.Code)
	require.True(t, *called)
}

// === MISSING token ===

func TestRequireAttestation_NoToken_403Missing(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Session-ID": testAttestSessionID,
		"X-Machine-Id": testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrMissing, resp.Code)
}

func TestRequireAttestation_MissingSession_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "t-abc",
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrInvalid, resp.Code)
}

func TestRequireAttestation_MissingSessionContext_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID, "good-token", "0.2.7")

	r, called := setupRouterWithSession(t, true, rdb, testCaller, "", nil)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "good-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrInvalid, resp.Code)
}

func TestRequireAttestation_SessionHeaderMismatch_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID2, "good-token", "0.2.7")

	r, called := setupRouterWithSession(t, true, rdb, testCaller, testAttestSessionID, nil)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "good-token",
		"X-Session-ID":        testAttestSessionID2,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrInvalid, resp.Code)
}

func TestRequireAttestation_JWTClaimsSidFallback_NextCalled(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID, "claims-token", "0.2.7")

	gin.SetMode(gin.TestMode)
	r := gin.New()
	called := new(bool)
	r.GET("/test",
		func(c *gin.Context) {
			c.Set("user_id", testCaller)
			c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"sid": testAttestSessionID})
		},
		middleware.RequireAttestation(true, rdb, logger.New("development")),
		func(c *gin.Context) {
			*called = true
			c.JSON(http.StatusOK, gin.H{"ok": true})
		},
	)

	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "claims-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.True(t, *called)
}

// === EXPIRED (no key in Redis) ===

func TestRequireAttestation_NoRedisKey_403Expired(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "t-abc",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrExpired, resp.Code)
}

// === INVALID (token mismatch) ===

func TestRequireAttestation_TokenMismatch_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID, "stored-token", "0.2.7")

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "different-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrInvalid, resp.Code)
}

// === HAPPY PATH ===

func TestRequireAttestation_ValidToken_NextCalled(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID, "good-token", "0.2.7")

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "good-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.True(t, *called)
}

func TestRequireAttestation_MachineIDBinding_RejectsMismatchAndMismatchPlatform(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	t.Run("cross-machine replay rejected", func(t *testing.T) {
		writeToken(t, rdb, testAttestSessionID, "good-token", "0.2.7")
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "good-token",
			"X-Session-ID":        testAttestSessionID,
			"X-Machine-Id":        testAttestMachineID2,
		})
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *called)
		var resp attestation.ErrorResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Equal(t, attestation.ErrInvalid, resp.Code)
	})

	t.Run("desktop token without machine id rejected", func(t *testing.T) {
		writeToken(t, rdb, testAttestSessionID, "good-token", "0.2.7")
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "good-token",
			"X-Session-ID":        testAttestSessionID,
		})
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *called)
		var resp attestation.ErrorResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Equal(t, attestation.ErrInvalid, resp.Code)
	})

	t.Run("desktop token with non-uuid machine id rejected", func(t *testing.T) {
		writeToken(t, rdb, testAttestSessionID, "good-token", "0.2.7")
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "good-token",
			"X-Session-ID":        testAttestSessionID,
			"X-Machine-Id":        "not-a-uuid",
		})
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *called)
	})

	t.Run("desktop token accepts uppercase canonical uuid", func(t *testing.T) {
		const mixedCaseMID = "11111111-1111-4111-8111-AAAAAAAAAAAA"
		writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
			Token:         "good-token",
			Version:       "0.2.7",
			SpaVersion:    "20260529",
			Platform:      attestation.PlatformMacOS,
			MachineIDHash: attestation.HashMachineID("11111111-1111-4111-8111-aaaaaaaaaaaa"),
			IssuedAt:      time.Now(),
			UserID:        attestation.HashUserID(testCaller),
		})
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "good-token",
			"X-Session-ID":        testAttestSessionID,
			"X-Machine-Id":        mixedCaseMID,
		})
		require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
		require.True(t, *called)
	})

	t.Run("web token with X-Machine-Id header rejected", func(t *testing.T) {
		writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
			Token:      "web-token",
			Version:    "0.2.7",
			SpaVersion: "20260529",
			Platform:   attestation.PlatformWeb,
			IssuedAt:   time.Now(),
			UserID:     attestation.HashUserID(testCaller),
		})
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "web-token",
			"X-Session-ID":        testAttestSessionID,
			"X-Machine-Id":        testAttestMachineID,
		})
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *called)
		var resp attestation.ErrorResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Equal(t, attestation.ErrInvalid, resp.Code)
	})

	t.Run("web record with unexpected machine hash rejected", func(t *testing.T) {
		writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
			Token:         "web-token",
			Version:       "0.2.7",
			SpaVersion:    "20260529",
			Platform:      attestation.PlatformWeb,
			MachineIDHash: attestation.HashMachineID(testAttestMachineID),
			IssuedAt:      time.Now(),
			UserID:        attestation.HashUserID(testCaller),
		})
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "web-token",
			"X-Session-ID":        testAttestSessionID,
		})
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *called)
	})

	t.Run("record with invalid platform rejected", func(t *testing.T) {
		writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
			Token:         "bad-plat-token",
			Version:       "0.2.7",
			SpaVersion:    "20260529",
			Platform:      attestation.Platform("haiku"),
			MachineIDHash: attestation.HashMachineID(testAttestMachineID),
			IssuedAt:      time.Now(),
			UserID:        attestation.HashUserID(testCaller),
		})
		r, called := setupRouter(t, true, rdb)
		w := doRequest(t, r, map[string]string{
			"X-Attestation-Token": "bad-plat-token",
			"X-Session-ID":        testAttestSessionID,
			"X-Machine-Id":        testAttestMachineID,
		})
		require.Equal(t, http.StatusForbidden, w.Code)
		require.False(t, *called)
	})
}

// writeTokenWithUser writes a token record bound to a specific user (CV-CAN-013).
// UserID is stored as HashUserID(userID) to mirror the mint path, which never
// persists the raw identifier.
func writeTokenWithUser(t *testing.T, rdb *redis.Client, sessionID, token, version, userID string) {
	t.Helper()
	writeTokenRecord(t, rdb, sessionID, attestation.TokenRecord{
		Token:         token,
		Version:       version,
		SpaVersion:    "20260529",
		Platform:      attestation.PlatformMacOS,
		MachineIDHash: attestation.HashMachineID(testAttestMachineID),
		IssuedAt:      time.Now(),
		UserID:        attestation.HashUserID(userID),
	})
}

// setupRouterWithUserLogBuf is setupRouterWithUser but backed by a logger
// writing to buf, so tests can assert on the emitted rejection log.
func setupRouterWithUserLogBuf(t *testing.T, rdb *redis.Client, userID string, buf *bytes.Buffer) (*gin.Engine, *bool) {
	t.Helper()
	return setupRouterWithSession(t, true, rdb, userID, testAttestSessionID, buf)
}

// setupRouterWithUser wires a route that sets an authenticated user_id before
// RequireAttestation, giving the middleware's ownership check a caller identity.
func setupRouterWithUser(t *testing.T, rdb *redis.Client, userID string) (*gin.Engine, *bool) {
	t.Helper()
	return setupRouterWithSession(t, true, rdb, userID, testAttestSessionID, &bytes.Buffer{})
}

// TestRequireAttestation_TokenBoundToDifferentUser_403Invalid covers CV-CAN-013:
// a token minted for one user must not satisfy enforcement for another.
func TestRequireAttestation_TokenBoundToDifferentUser_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeTokenWithUser(t, rdb, testAttestSessionID, "owner-token", "0.2.7", "user-a")

	r, called := setupRouterWithUser(t, rdb, "user-b") // different caller
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "owner-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrInvalid, resp.Code)
}

// TestRequireAttestation_TokenBoundToSameUser_NextCalled confirms the binding does
// not over-reject: the minting user still passes.
// TestRequireAttestation_UnboundRecord_403Invalid: a record with no bound user
// must not satisfy enforcement for anyone.
func TestRequireAttestation_UnboundRecord_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()
	writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
		Token:         "tok-unbound",
		Version:       "0.2.7",
		SpaVersion:    "20260529",
		Platform:      attestation.PlatformMacOS,
		MachineIDHash: attestation.HashMachineID(testAttestMachineID),
		IssuedAt:      time.Now(),
	})

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "tok-unbound",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})
	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	require.Contains(t, w.Body.String(), string(attestation.ErrInvalid))
}

func TestRequireAttestation_TokenBoundToSameUser_NextCalled(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeTokenWithUser(t, rdb, testAttestSessionID, "owner-token2", "0.2.7", "user-a")

	r, called := setupRouterWithUser(t, rdb, "user-a") // matching caller
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "owner-token2",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.True(t, *called)
}

// TestRequireAttestation_TokenBoundToDifferentUser_LogsVersion asserts the
// cross-user rejection (CV-CAN-013) is a post-load path that attributes the
// bound version in the structured attestation.rejected log, mirroring the
// revoked path (finding #24). Without it, CV-CAN-013 token-transfer rejections
// would land in the hourly counter with no release attribution.
func TestRequireAttestation_TokenBoundToDifferentUser_LogsVersion(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeTokenWithUser(t, rdb, testAttestSessionID, "owner-log-token", "0.2.7", "user-a")

	var buf bytes.Buffer
	r, called := setupRouterWithUserLogBuf(t, rdb, "user-b", &buf) // different caller
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "owner-log-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)

	output := buf.String()
	require.Contains(t, output, "attestation.rejected",
		"cross-user path must emit attestation.rejected log")
	require.Contains(t, output, "version=0.2.7",
		"cross-user rejection log must include the bound version")
	require.Contains(t, output, "reason=ATTESTATION_INVALID")
}

func TestRequireAttestation_WebClient_NoMachineID_NextCalled(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
		Token:      "web-token",
		Version:    "0.2.7",
		SpaVersion: "20260529",
		Platform:   attestation.PlatformWeb,
		IssuedAt:   time.Now(),
		UserID:     attestation.HashUserID(testCaller),
	})

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "web-token",
		"X-Session-ID":        testAttestSessionID,
	})

	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.True(t, *called)
}

// === REVOKED ===

func TestRequireAttestation_RevokedVersion_403Revoked(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID, "rv-token", "0.2.5")
	require.NoError(t, rdb.SAdd(context.Background(), "attestation:revoked_versions", "0.2.5").Err())

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "rv-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrRevoked, resp.Code)
}

// An iOS version revoked only in the persistent set still blocks live tokens.
func TestRequireAttestation_RevokedIOSVersion_403Revoked(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeTokenRecord(t, rdb, testAttestSessionID, attestation.TokenRecord{
		Token:         "ios-token",
		Version:       "ios-1.0.0(5)",
		SpaVersion:    "20260529",
		Platform:      attestation.PlatformIOS,
		MachineIDHash: attestation.HashMachineID(testAttestMachineID),
		IssuedAt:      time.Now(),
		UserID:        attestation.HashUserID(testCaller),
	})
	require.NoError(t, rdb.SAdd(context.Background(), attestation.RevokedIOSVersionsKey, "ios-1.0.0(5)").Err())

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "ios-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrRevoked, resp.Code)
}

// TestRequireAttestation_RevokedVersion_LogsVersion asserts that the structured
// rejection log on the ErrRevoked path includes the bound version (finding #24
// of #1264 review). Without this attribution the hourly counter loses
// per-version detail.
func TestRequireAttestation_RevokedVersion_LogsVersion(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	writeToken(t, rdb, testAttestSessionID, "rv-log", "0.2.5") // #nosec G101 -- test token, not a real credential
	require.NoError(t, rdb.SAdd(context.Background(), "attestation:revoked_versions", "0.2.5").Err())

	var buf bytes.Buffer
	r, called := setupRouterWithLogBuf(t, true, rdb, &buf)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "rv-log", // #nosec G101 -- test token, not a real credential
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)

	output := buf.String()
	require.Contains(t, output, "attestation.rejected",
		"middleware revoked-path must emit attestation.rejected log")
	require.Contains(t, output, "version=0.2.5",
		"revoked-path log must include bound version (finding #24)")
	require.Contains(t, output, "reason=ATTESTATION_REVOKED")
}

// === FAIL-CLOSED ===

func TestRequireAttestation_RedisDown_503FailClosed(t *testing.T) {
	// Construct a redis client pointed at a non-existent server so every op fails.
	rdb := redis.NewClient(&redis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 100 * time.Millisecond,
		ReadTimeout: 100 * time.Millisecond,
	})
	defer func() { _ = rdb.Close() }()

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "any-token",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.False(t, *called)
}

// === CORRUPT JSON ===

func TestRequireAttestation_CorruptStoredRecord_403Invalid(t *testing.T) {
	rdb, cleanup := testhelpers.SetupTestRedis(t)
	defer cleanup()

	require.NoError(t, rdb.Set(context.Background(), attestation.TokenKey(testAttestSessionID), "not-json", time.Hour).Err())

	r, called := setupRouter(t, true, rdb)
	w := doRequest(t, r, map[string]string{
		"X-Attestation-Token": "any",
		"X-Session-ID":        testAttestSessionID,
		"X-Machine-Id":        testAttestMachineID,
	})

	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, *called)
	var resp attestation.ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, attestation.ErrInvalid, resp.Code)
}
