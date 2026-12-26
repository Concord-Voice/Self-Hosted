package admin_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// pendingAdminWithToken creates a pending admin and mints a real enrollment token
// via the EnrollmentStore, returning the admin id, username, and plaintext token.
func pendingAdminWithToken(t *testing.T, db *sql.DB, rdb *redis.Client) (adminID, username, token string) {
	t.Helper()
	ctx := context.Background()
	repo := admin.NewAdminRepo(db)
	enroll := admin.NewEnrollmentStore(rdb)

	hash, err := auth.HashPassword(adminTestPassword)
	require.NoError(t, err)

	username = uniqueAdminUsername("enroll")
	created, err := repo.CreatePending(ctx, username, hash)
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)

	token, err = enroll.MintEnrollmentToken(ctx, created.ID, created.CredentialGeneration)
	require.NoError(t, err)
	return created.ID, username, token
}

// adminEnrollEngine wires the enrollment + admin-create + page routes.
func adminEnrollEngine(t *testing.T, db *sql.DB, rdb *redis.Client) (*gin.Engine, *admin.Handler) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h, err := admin.NewHandler(db, rdb, logger.NewWithWriter(&bytes.Buffer{}), authHandlerCfg())
	require.NoError(t, err)
	r := gin.New()
	r.POST("/admin/api/v1/enroll/begin", h.EnrollBegin)
	r.POST("/admin/api/v1/enroll/finish", h.EnrollFinish)
	return r, h
}

func TestEnroll_HappyPath_RegistersKeyAndActivates(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)
	ctx := context.Background()

	adminID, username, token := pendingAdminWithToken(t, db, rdb)
	sum := sha256.Sum256([]byte(token))
	tokenKey := "admin_enroll:" + hex.EncodeToString(sum[:])
	boundID, err := rdb.Get(context.Background(), tokenKey).Result()
	require.NoError(t, err)
	require.JSONEq(t, `{"admin_id":"`+adminID+`","credential_generation":1}`, boundID, "test setup token must bind to pending admin generation")
	engine, _ := adminEnrollEngine(t, db, rdb)

	// Begin.
	beginRec := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username,
		"password": adminTestPassword,
		"token":    token,
	})
	require.Equal(t, http.StatusOK, beginRec.Code, beginRec.Body.String())
	var beginResp struct {
		Handle    string                       `json:"handle"`
		PublicKey *protocol.CredentialCreation `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))
	require.NotEmpty(t, beginResp.Handle)
	require.NotNil(t, beginResp.PublicKey)

	// Sign the registration challenge with an allow-listed virtual authenticator.
	va := newVirtualAuthenticator(t, uuid.MustParse(testAllowedAAGID))
	attBody := va.attestationResponse(t, testAdminRPID, beginResp.PublicKey.Response.Challenge.String(), testAdminOrigin, flagUP|flagUV)

	finishRec := postJSON(engine, "/admin/api/v1/enroll/finish", map[string]any{ // #nosec G101 -- "credential_name" is a key-name label, not a secret
		"handle":          beginResp.Handle,
		"attestation":     json.RawMessage(attBody),
		"credential_name": "yubikey-primary",
	})
	require.Equal(t, http.StatusOK, finishRec.Code, finishRec.Body.String())

	// The admin is now active with one credential.
	repo := admin.NewAdminRepo(db)
	got, err := repo.GetByUsername(ctx, username)
	require.NoError(t, err)
	assert.Equal(t, admin.StatusActive, got.Status)
	creds, err := repo.ListCredentials(ctx, adminID)
	require.NoError(t, err)
	assert.Len(t, creds, 1)
}

func TestEnroll_ResetInvalidatesUnspentTokenButFreshTokenBeginsCeremony(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)
	ctx := context.Background()

	_, username, preResetToken := pendingAdminWithToken(t, db, rdb)
	engine, _ := adminEnrollEngine(t, db, rdb)
	var stdout bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &stdout, testEnrollBaseURL,
		[]string{"reset-enrollment", "--username", username})
	require.Equal(t, 0, code, "stdout: %s", stdout.String())

	stale := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username, "password": adminTestPassword, "token": preResetToken,
	})
	assert.Equal(t, http.StatusUnauthorized, stale.Code,
		"the still-unexpired token issued before reset must not start a ceremony")

	fresh := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username, "password": adminTestPassword, "token": extractToken(t, stdout.String()),
	})
	require.Equal(t, http.StatusOK, fresh.Code, fresh.Body.String())
	var response struct {
		Handle string `json:"handle"`
	}
	require.NoError(t, json.Unmarshal(fresh.Body.Bytes(), &response))
	assert.NotEmpty(t, response.Handle, "the reset-issued token must begin a new ceremony")
}

func TestEnroll_WrongPassword_Rejected(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	_, username, token := pendingAdminWithToken(t, db, rdb)
	engine, _ := adminEnrollEngine(t, db, rdb)

	rec := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username,
		"password": "wrong-password",
		"token":    token,
	})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestEnroll_BadToken_Rejected(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	_, username, _ := pendingAdminWithToken(t, db, rdb)
	engine, _ := adminEnrollEngine(t, db, rdb)

	rec := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username,
		"password": adminTestPassword,
		"token":    "0000000000000000000000000000000000000000000000000000000000000000",
	})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// TestEnroll_TokenIsSingleUse asserts a token consumed by begin cannot be reused.
func TestEnroll_TokenIsSingleUse(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	adminID, username, token := pendingAdminWithToken(t, db, rdb)
	sum := sha256.Sum256([]byte(token))
	tokenKey := "admin_enroll:" + hex.EncodeToString(sum[:])
	boundID, err := rdb.Get(context.Background(), tokenKey).Result()
	require.NoError(t, err)
	require.JSONEq(t, `{"admin_id":"`+adminID+`","credential_generation":1}`, boundID, "test setup token must bind to pending admin generation")
	got, err := admin.NewAdminRepo(db).GetByUsername(context.Background(), username)
	require.NoError(t, err)
	ok, err := auth.VerifyPassword(adminTestPassword, got.PasswordHash)
	require.NoError(t, err)
	require.True(t, ok, "test setup password must verify")
	engine, _ := adminEnrollEngine(t, db, rdb)

	first := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username,
		"password": adminTestPassword,
		"token":    token,
	})
	require.Equal(t, http.StatusOK, first.Code)

	second := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username,
		"password": adminTestPassword,
		"token":    token,
	})
	assert.Equal(t, http.StatusUnauthorized, second.Code, "a consumed token must not be reusable")
}

// --- admin-create endpoint (behind AdminAuthRequired) ---

// testAdminSessionBinding is the session binding the synthetic engines put in
// the context, standing in for the digest AdminAuthRequired sets.
const testAdminSessionBinding = "test-admin-session-binding"

// asAdminSession simulates AdminAuthRequired: it sets the admin id and the
// session binding.
func asAdminSession(adminID string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set("admin_id", adminID)
		c.Set("admin_session_binding", testAdminSessionBinding)
		c.Next()
	}
}

// adminCreateEngine wires CreateAdmin under a synthetic admin_id and session
// binding (simulating AdminAuthRequired having set them).
func adminCreateEngine(t *testing.T, db *sql.DB, rdb *redis.Client, actingAdminID string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h, err := admin.NewHandler(db, rdb, logger.NewWithWriter(&bytes.Buffer{}), authHandlerCfg())
	require.NoError(t, err)
	r := gin.New()
	r.Use(asAdminSession(actingAdminID))
	r.POST("/admin/api/v1/admins", h.CreateAdmin)
	r.POST("/admin/api/v1/admins/stepup", h.CreateAdminStepUpBegin)
	return r
}

func TestCreateAdmin_ProvisionsPendingAndReturnsTokenOnce(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)
	ctx := context.Background()

	// The acting admin needs an enrolled key for the create_admin step-up.
	repo := admin.NewAdminRepo(db)
	actingID, _, va := enrolledAdmin(t, db, rdb)

	engine := adminCreateEngine(t, db, rdb, actingID)

	newUsername := uniqueAdminUsername("new")
	handle, challenge := stepUpBegin(t, engine, "/admin/api/v1/admins/stepup", nil)
	rec := postJSON(engine, "/admin/api/v1/admins", createBody(newUsername, handle, signStepUp(t, va, challenge, flagUP|flagUV)))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var resp struct {
		Username        string `json:"username"`
		Status          string `json:"status"`
		EnrollmentToken string `json:"enrollment_token"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, newUsername, resp.Username)
	assert.Equal(t, string(admin.StatusPending), resp.Status)
	require.NotEmpty(t, resp.EnrollmentToken, "the one-time enrollment token must be returned once")

	// The created admin exists and is pending; clean it up.
	created, err := repo.GetByUsername(ctx, newUsername)
	require.NoError(t, err)
	registerAdminCleanup(t, db, created.ID)
	assert.Equal(t, admin.StatusPending, created.Status)

	// The returned token actually consumes against the new admin id.
	enroll := admin.NewEnrollmentStore(rdb)
	boundID, _, err := enroll.ConsumeEnrollmentToken(ctx, resp.EnrollmentToken)
	require.NoError(t, err)
	assert.Equal(t, created.ID, boundID)
}

func TestCreateAdmin_RejectsWeakPassword(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	engine := adminCreateEngine(t, db, rdb, "00000000-0000-0000-0000-000000000000")

	rec := postJSON(engine, "/admin/api/v1/admins", map[string]string{
		"username": uniqueAdminUsername("weak"),
		"password": "short",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestCreateAdmin_RejectsDuplicateUsername(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)
	ctx := context.Background()

	repo := admin.NewAdminRepo(db)
	actingID, _, va := enrolledAdmin(t, db, rdb)

	existing, err := repo.CreatePending(ctx, uniqueAdminUsername("taken"), "h")
	require.NoError(t, err)
	registerAdminCleanup(t, db, existing.ID)

	engine := adminCreateEngine(t, db, rdb, actingID)
	handle, challenge := stepUpBegin(t, engine, "/admin/api/v1/admins/stepup", nil)
	rec := postJSON(engine, "/admin/api/v1/admins", createBody(existing.Username, handle, signStepUp(t, va, challenge, flagUP|flagUV)))
	assert.Equal(t, http.StatusConflict, rec.Code)
}

func TestEnroll_RejectsQueryStringsWithoutSpendingStateOrLogging(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	var logs bytes.Buffer
	gin.SetMode(gin.TestMode)
	h, err := admin.NewHandler(db, rdb, logger.NewWithWriter(&logs), authHandlerCfg())
	require.NoError(t, err)
	engine := gin.New()
	engine.POST("/admin/api/v1/enroll/begin", h.EnrollBegin)
	engine.POST("/admin/api/v1/enroll/finish", h.EnrollFinish)

	_, username, token := pendingAdminWithToken(t, db, rdb)
	beginQueryCases := []struct {
		name   string
		target string
		body   any
	}{
		{
			name:   "query only credentials",
			target: "/admin/api/v1/enroll/begin?username=" + url.QueryEscape(username) + "&password=" + url.QueryEscape(adminTestPassword) + "&token=" + url.QueryEscape(token),
			body:   map[string]string{},
		},
		{
			name:   "valid body with query token",
			target: "/admin/api/v1/enroll/begin?token=" + url.QueryEscape(token),
			body: map[string]string{
				"username": username,
				"password": adminTestPassword,
				"token":    token,
			},
		},
		{
			name:   "bare question mark",
			target: "/admin/api/v1/enroll/begin?",
			body: map[string]string{
				"username": username,
				"password": adminTestPassword,
				"token":    token,
			},
		},
	}

	// Fire more than the lockout threshold of query-bearing attempts to prove
	// lockout budget is untouched before clean body-only enrollment.
	for range 2 {
		for _, tc := range beginQueryCases {
			rec := postJSON(engine, tc.target, tc.body)
			require.Equal(t, http.StatusUnauthorized, rec.Code, tc.name)
			assert.Equal(t, "private, no-store", rec.Header().Get("Cache-Control"), tc.name)
			assert.JSONEq(t, `{"error":"authentication failed"}`, rec.Body.String(), tc.name)
			assert.NotContains(t, rec.Body.String(), username, tc.name)
			assert.NotContains(t, rec.Body.String(), adminTestPassword, tc.name)
			assert.NotContains(t, rec.Body.String(), token, tc.name)
		}
	}

	// Clean body-only begin still succeeds (neither lockout nor token was spent).
	beginRec := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": username,
		"password": adminTestPassword,
		"token":    token,
	})
	require.Equal(t, http.StatusOK, beginRec.Code, beginRec.Body.String())
	assert.Equal(t, "private, no-store", beginRec.Header().Get("Cache-Control"))
	var beginResp struct {
		Handle    string                       `json:"handle"`
		PublicKey *protocol.CredentialCreation `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &beginResp))

	va := newVirtualAuthenticator(t, uuid.MustParse(testAllowedAAGID))
	attBody := va.attestationResponse(t, testAdminRPID, beginResp.PublicKey.Response.Challenge.String(), testAdminOrigin, flagUP|flagUV)

	for _, target := range []string{
		"/admin/api/v1/enroll/finish?handle=" + url.QueryEscape(beginResp.Handle),
		"/admin/api/v1/enroll/finish?",
	} {
		rec := postJSON(engine, target, map[string]any{ // #nosec G101 -- "credential_name" is a key-name label, not a secret
			"handle":          beginResp.Handle,
			"attestation":     json.RawMessage(attBody),
			"credential_name": "yubikey-primary",
		})
		require.Equal(t, http.StatusUnauthorized, rec.Code, target)
		assert.Equal(t, "private, no-store", rec.Header().Get("Cache-Control"), target)
		assert.JSONEq(t, `{"error":"authentication failed"}`, rec.Body.String(), target)
		assert.NotContains(t, rec.Body.String(), beginResp.Handle, target)
	}

	// Clean body-only finish still succeeds (handle was not consumed).
	finishRec := postJSON(engine, "/admin/api/v1/enroll/finish", map[string]any{ // #nosec G101 -- "credential_name" is a key-name label, not a secret
		"handle":          beginResp.Handle,
		"attestation":     json.RawMessage(attBody),
		"credential_name": "yubikey-primary",
	})
	require.Equal(t, http.StatusOK, finishRec.Code, finishRec.Body.String())
	assert.Equal(t, "private, no-store", finishRec.Header().Get("Cache-Control"))

	// Malformed JSON still carries private, no-store.
	badJSONReq := httptest.NewRequest(http.MethodPost, "/admin/api/v1/enroll/begin", strings.NewReader(`{`))
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONRec := httptest.NewRecorder()
	engine.ServeHTTP(badJSONRec, badJSONReq)
	assert.Equal(t, http.StatusBadRequest, badJSONRec.Code)
	assert.Equal(t, "private, no-store", badJSONRec.Header().Get("Cache-Control"))

	logOutput := logs.String()
	assert.NotContains(t, logOutput, username)
	assert.NotContains(t, logOutput, adminTestPassword)
	assert.NotContains(t, logOutput, token)
	assert.NotContains(t, logOutput, beginResp.Handle)
	assert.NotContains(t, logOutput, "token=")
	assert.NotContains(t, logOutput, "handle=")
}

func TestEnroll_MismatchedAdminReturnsUniform401AndBurnsToken(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	_, usernameA, tokenA := pendingAdminWithToken(t, db, rdb)
	_, usernameB, _ := pendingAdminWithToken(t, db, rdb)
	engine, _ := adminEnrollEngine(t, db, rdb)

	mismatchRec := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": usernameB,
		"password": adminTestPassword,
		"token":    tokenA,
	})
	require.Equal(t, http.StatusUnauthorized, mismatchRec.Code)
	assert.Equal(t, "private, no-store", mismatchRec.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"error":"authentication failed"}`, mismatchRec.Body.String())
	assert.NotContains(t, mismatchRec.Body.String(), tokenA)
	assert.NotContains(t, mismatchRec.Body.String(), usernameA)
	assert.NotContains(t, mismatchRec.Body.String(), usernameB)

	// Fail-closed: the misrouted token was burned single-use by GETDEL.
	ownerRetry := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
		"username": usernameA,
		"password": adminTestPassword,
		"token":    tokenA,
	})
	require.Equal(t, http.StatusUnauthorized, ownerRetry.Code)
	assert.Equal(t, "private, no-store", ownerRetry.Header().Get("Cache-Control"))
	assert.JSONEq(t, `{"error":"authentication failed"}`, ownerRetry.Body.String())
}

func TestEnroll_ConcurrentBeginAndFinishAllowExactlyOneSuccess(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	_, username, token := pendingAdminWithToken(t, db, rdb)
	engine, _ := adminEnrollEngine(t, db, rdb)

	// N = 5 stays within the per-account/per-IP lockout threshold so all 5
	// goroutines race directly on ConsumeEnrollmentToken (GETDEL).
	const workers = 5
	type beginOutcome struct {
		code   int
		cache  string
		body   string
		handle string
		pubKey *protocol.CredentialCreation
	}
	beginOutcomes := make([]beginOutcome, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rec := postJSON(engine, "/admin/api/v1/enroll/begin", map[string]string{
				"username": username,
				"password": adminTestPassword,
				"token":    token,
			})
			outcome := beginOutcome{
				code:  rec.Code,
				cache: rec.Header().Get("Cache-Control"),
				body:  rec.Body.String(),
			}
			if rec.Code == http.StatusOK {
				var parsed struct {
					Handle    string                       `json:"handle"`
					PublicKey *protocol.CredentialCreation `json:"publicKey"`
				}
				if json.Unmarshal(rec.Body.Bytes(), &parsed) == nil {
					outcome.handle = parsed.Handle
					outcome.pubKey = parsed.PublicKey
				}
			}
			beginOutcomes[idx] = outcome
		}(i)
	}
	close(start)
	wg.Wait()

	var winner beginOutcome
	beginOK := 0
	begin401 := 0
	for _, out := range beginOutcomes {
		assert.Equal(t, "private, no-store", out.cache)
		switch out.code {
		case http.StatusOK:
			beginOK++
			winner = out
		case http.StatusUnauthorized:
			begin401++
			assert.JSONEq(t, `{"error":"authentication failed"}`, out.body)
		default:
			t.Fatalf("unexpected concurrent EnrollBegin status %d: %s", out.code, out.body)
		}
	}
	require.Equal(t, 1, beginOK, "exactly one concurrent EnrollBegin must succeed")
	require.Equal(t, workers-1, begin401)
	require.NotEmpty(t, winner.handle)
	require.NotNil(t, winner.pubKey)

	// Concurrent EnrollFinish on the single handle: strictly one succeeds.
	va := newVirtualAuthenticator(t, uuid.MustParse(testAllowedAAGID))
	attBody := va.attestationResponse(t, testAdminRPID, winner.pubKey.Response.Challenge.String(), testAdminOrigin, flagUP|flagUV)

	finishCodes := make([]int, workers)
	finishCache := make([]string, workers)
	finishStart := make(chan struct{})
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-finishStart
			rec := postJSON(engine, "/admin/api/v1/enroll/finish", map[string]any{ // #nosec G101 -- "credential_name" is a key-name label, not a secret
				"handle":          winner.handle,
				"attestation":     json.RawMessage(attBody),
				"credential_name": "yubikey-primary",
			})
			finishCodes[idx] = rec.Code
			finishCache[idx] = rec.Header().Get("Cache-Control")
		}(i)
	}
	close(finishStart)
	wg.Wait()

	finishOK := 0
	finish401 := 0
	for i, code := range finishCodes {
		assert.Equal(t, "private, no-store", finishCache[i])
		switch code {
		case http.StatusOK:
			finishOK++
		case http.StatusUnauthorized:
			finish401++
		default:
			t.Fatalf("unexpected concurrent EnrollFinish status %d", code)
		}
	}
	assert.Equal(t, 1, finishOK, "exactly one concurrent EnrollFinish must succeed")
	assert.Equal(t, workers-1, finish401)
}
