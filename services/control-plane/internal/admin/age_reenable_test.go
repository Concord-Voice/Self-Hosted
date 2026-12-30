package admin_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/admin"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type captureSecurityEvents struct {
	events []securityevent.Event
}

func (c *captureSecurityEvents) Emit(_ context.Context, ev securityevent.Event) {
	c.events = append(c.events, ev)
}

func (c *captureSecurityEvents) Close() error { return nil }

func insertAgeReenableTestUser(t *testing.T, db *sql.DB, disabled bool, reason sql.NullString) uuid.UUID {
	t.Helper()
	id := uuid.New()
	suffix := strings.ReplaceAll(id.String(), "-", "")[:12]
	var disabledAt sql.NullTime
	if disabled {
		disabledAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
	}
	_, err := db.ExecContext(context.Background(), `
		INSERT INTO users (id, email, username, password_hash, age_verified, email_verified, disabled, disabled_reason, disabled_at)
		VALUES ($1, $2, $3, 'hash', FALSE, TRUE, $4, $5, $6)`,
		id, fmt.Sprintf("age-%s@example.test", suffix), fmt.Sprintf("age_%s", suffix),
		disabled, reason, disabledAt,
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM admin_audit_log WHERE detail->>'target_user_id' = $1`, id.String())
		_, _ = db.ExecContext(context.Background(), `DELETE FROM account_erasure_jobs WHERE user_id = $1`, id)
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id)
	})
	return id
}

func insertUnderageRecord(t *testing.T, db *sql.DB, userID uuid.UUID) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `
		INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version
		) VALUES ($1, FALSE, FALSE, 1, 'sig', '1.0.0', 1, 2)`, userID)
	require.NoError(t, err)
}

func TestAgeReenableValidation(t *testing.T) {
	t.Parallel()
	assert.True(t, admin.IsValidAgeReenableReason(admin.AgeReenableReasonMisflagged))
	assert.True(t, admin.IsValidAgeReenableReason(admin.AgeReenableReasonAgedIn))
	assert.True(t, admin.IsValidAgeReenableReason(admin.AgeReenableReasonClientBug))
	assert.True(t, admin.IsValidAgeReenableReason(admin.AgeReenableReasonAppealApproved))
	assert.False(t, admin.IsValidAgeReenableReason(""))
	assert.False(t, admin.IsValidAgeReenableReason("free form note"))

	assert.True(t, admin.ValidateAgeReenableTicketRef(""))
	assert.True(t, admin.ValidateAgeReenableTicketRef("SUP-1234.ok_1"))
	assert.False(t, admin.ValidateAgeReenableTicketRef("has space"))
	assert.False(t, admin.ValidateAgeReenableTicketRef(strings.Repeat("a", 65)))
	assert.False(t, admin.ValidateAgeReenableTicketRef("user@example.com"))

	userA := uuid.New()
	userB := uuid.New()
	assert.Equal(t, "reenable_age_account:"+userA.String(), admin.AgeReenableStepUpActionForTest(userA))
	assert.NotEqual(t, admin.AgeReenableStepUpActionForTest(userA), admin.AgeReenableStepUpActionForTest(userB))

	// Input validation error branches.
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	audit := admin.NewAuditLog(nil)
	_, err := admin.ReenableAgeAccount(context.Background(), nil, rdb, nil, admin.AgeReenableRequest{UserID: userA, Reason: admin.AgeReenableReasonMisflagged})
	assert.ErrorIs(t, err, admin.ErrAgeReenableInvalidInput)
	_, err = admin.ReenableAgeAccount(context.Background(), audit, nil, nil, admin.AgeReenableRequest{UserID: userA, Reason: admin.AgeReenableReasonMisflagged})
	assert.ErrorIs(t, err, admin.ErrAgeReenableInvalidInput)
	_, err = admin.ReenableAgeAccount(context.Background(), audit, rdb, nil, admin.AgeReenableRequest{UserID: uuid.Nil, Reason: admin.AgeReenableReasonMisflagged})
	assert.ErrorIs(t, err, admin.ErrAgeReenableInvalidInput)
	_, err = admin.ReenableAgeAccount(context.Background(), audit, rdb, nil, admin.AgeReenableRequest{UserID: userA, Reason: "invalid"})
	assert.ErrorIs(t, err, admin.ErrAgeReenableInvalidInput)
	_, err = admin.ReenableAgeAccount(context.Background(), audit, rdb, nil, admin.AgeReenableRequest{UserID: userA, Reason: admin.AgeReenableReasonMisflagged, TicketRef: "bad ref"})
	assert.ErrorIs(t, err, admin.ErrAgeReenableInvalidInput)
}

type afterDelHook struct {
	prefix string
	fn     func()
}

func (afterDelHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h afterDelHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err == nil && strings.EqualFold(cmd.Name(), "del") {
			if args := cmd.Args(); len(args) > 1 {
				if key, ok := args[1].(string); ok && strings.HasPrefix(key, h.prefix) && h.fn != nil {
					h.fn()
				}
			}
		}
		return err
	}
}
func (afterDelHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func ageReenableEngine(t *testing.T, db *sql.DB, rdb *redis.Client, actingAdminID string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h, err := admin.NewHandler(db, rdb, logger.NewWithWriter(&bytes.Buffer{}), authHandlerCfg())
	require.NoError(t, err)
	r := gin.New()
	r.Use(asAdminSession(actingAdminID))
	r.POST("/admin/api/v1/users/:user_id/age-reenable/stepup", h.AgeReenableStepUpBegin)
	r.POST("/admin/api/v1/users/:user_id/age-reenable", h.ReenableAgeAccount)
	return r
}

func TestReenableAgeAccount_HappyPathAndAudit(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userID)
	require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userID.String()), "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userID.String())) })

	events := &captureSecurityEvents{}
	audit := admin.NewAuditLog(db)
	audit.SetSecurityEvents(events)

	res, err := admin.ReenableAgeAccount(ctx, audit, rdb, logger.NewWithWriter(&bytes.Buffer{}), admin.AgeReenableRequest{
		UserID:    userID,
		Reason:    admin.AgeReenableReasonAgedIn,
		TicketRef: "SUP-42",
		Actor:     "ops-admin",
		SourceRef: "adminctl",
	})
	require.NoError(t, err)
	assert.Equal(t, userID, res.UserID)
	assert.True(t, res.Reenabled)
	assert.False(t, res.AlreadyEnabled)
	assert.True(t, res.PreviousRecordCleared)
	assert.True(t, res.DenylistCleared)

	var disabled bool
	var reason sql.NullString
	var disabledAt sql.NullTime
	require.NoError(t, db.QueryRowContext(ctx, `SELECT disabled, disabled_reason, disabled_at FROM users WHERE id = $1`, userID).Scan(&disabled, &reason, &disabledAt))
	assert.False(t, disabled)
	assert.False(t, reason.Valid)
	assert.False(t, disabledAt.Valid)

	var recordCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM age_verification_records WHERE user_id = $1`, userID).Scan(&recordCount))
	assert.Zero(t, recordCount)

	exists, err := rdb.Exists(ctx, middleware.UserDisabledKey(userID.String())).Result()
	require.NoError(t, err)
	assert.Zero(t, exists)

	var eventType, result string
	var detail []byte
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT event_type, result, detail
		FROM admin_audit_log
		WHERE detail->>'target_user_id' = $1
		ORDER BY ts DESC LIMIT 1`, userID.String()).Scan(&eventType, &result, &detail))
	assert.Equal(t, admin.EventAgeAccountReenabled, eventType)
	assert.Equal(t, admin.AuditSuccess, result)
	var detailMap map[string]any
	require.NoError(t, json.Unmarshal(detail, &detailMap))
	assert.Equal(t, "aged_in", detailMap["reason"])
	assert.Equal(t, "SUP-42", detailMap["ticket_ref"])
	assert.Equal(t, userID.String(), detailMap["target_user_id"])
	assert.Equal(t, true, detailMap["previous_record_cleared"])
	assert.NotContains(t, string(detail), "@example.test")

	require.NotEmpty(t, events.events)
	assert.Equal(t, securityevent.EventPrivilegedAction, events.events[len(events.events)-1].EventType)
	assert.Equal(t, securityevent.ReasonAuditCommitted, events.events[len(events.events)-1].ReasonCode)
}

func TestReenableAgeAccount_RefusalsAndGuards(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	audit := admin.NewAuditLog(db)
	log := logger.NewWithWriter(&bytes.Buffer{})

	t.Run("missing user", func(t *testing.T) {
		missingID := uuid.New()
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM admin_audit_log WHERE detail->>'target_user_id' = $1`, missingID.String())
		})
		_, err := admin.ReenableAgeAccount(ctx, audit, rdb, log, admin.AgeReenableRequest{
			UserID: missingID, Reason: admin.AgeReenableReasonMisflagged, Actor: "ops", SourceRef: "adminctl",
		})
		assert.ErrorIs(t, err, admin.ErrAgeReenableUserNotFound)
	})

	t.Run("account_erasure disabled refused", func(t *testing.T) {
		userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "account_erasure", Valid: true})
		require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userID.String()), "1", 0).Err())
		t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userID.String())) })

		_, err := admin.ReenableAgeAccount(ctx, audit, rdb, log, admin.AgeReenableRequest{
			UserID: userID, Reason: admin.AgeReenableReasonAppealApproved, Actor: "ops", SourceRef: "adminctl",
		})
		assert.ErrorIs(t, err, admin.ErrAgeReenableNotAgeDisabled)

		var disabled bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT disabled FROM users WHERE id = $1`, userID).Scan(&disabled))
		assert.True(t, disabled)
		assert.Equal(t, int64(1), rdb.Exists(ctx, middleware.UserDisabledKey(userID.String())).Val())
	})

	t.Run("active erasure job refused even with age_verification reason", func(t *testing.T) {
		userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
		_, err := db.ExecContext(ctx, `INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, userID)
		require.NoError(t, err)

		_, err = admin.ReenableAgeAccount(ctx, audit, rdb, log, admin.AgeReenableRequest{
			UserID: userID, Reason: admin.AgeReenableReasonMisflagged, Actor: "ops", SourceRef: "adminctl",
		})
		assert.ErrorIs(t, err, admin.ErrAgeReenableNotAgeDisabled)
	})

	t.Run("enabled user without stale denylist refused", func(t *testing.T) {
		userID := insertAgeReenableTestUser(t, db, false, sql.NullString{})
		_, err := admin.ReenableAgeAccount(ctx, audit, rdb, log, admin.AgeReenableRequest{
			UserID: userID, Reason: admin.AgeReenableReasonClientBug, Actor: "ops", SourceRef: "adminctl",
		})
		assert.ErrorIs(t, err, admin.ErrAgeReenableNotAgeDisabled)
	})
}

func TestReenableAgeAccount_RedisFailureAndSelfHealingRetry(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userID)
	require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userID.String()), "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userID.String())) })

	failingRedis := hookedRedis(t, rdb, failRedisHook{cmd: "del", prefix: "user_disabled:"})
	audit := admin.NewAuditLog(db)
	log := logger.NewWithWriter(&bytes.Buffer{})

	res1, err := admin.ReenableAgeAccount(ctx, audit, failingRedis, log, admin.AgeReenableRequest{
		UserID: userID, Reason: admin.AgeReenableReasonClientBug, Actor: "ops", SourceRef: "adminctl",
	})
	require.NoError(t, err)
	assert.True(t, res1.Reenabled)
	assert.False(t, res1.DenylistCleared)
	assert.Equal(t, int64(1), rdb.Exists(ctx, middleware.UserDisabledKey(userID.String())).Val())

	// Retry with healthy Redis clears the stale denylist entry.
	res2, err := admin.ReenableAgeAccount(ctx, audit, rdb, log, admin.AgeReenableRequest{
		UserID: userID, Reason: admin.AgeReenableReasonClientBug, Actor: "ops", SourceRef: "adminctl",
	})
	require.NoError(t, err)
	assert.True(t, res2.Reenabled)
	assert.True(t, res2.AlreadyEnabled)
	assert.True(t, res2.DenylistCleared)
	assert.Zero(t, rdb.Exists(ctx, middleware.UserDisabledKey(userID.String())).Val())
}

func TestAdminCtl_ReenableAgeAccount(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userID)
	require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userID.String()), "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userID.String())) })

	var out bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &out, "https://admin.example.test", []string{
		"reenable-age-account",
		"--user-id", userID.String(),
		"--reason", "appeal_approved",
		"--ticket-ref", "APP-99",
		"--actor", "host-op",
	})
	assert.Equal(t, 0, code)
	assert.Contains(t, out.String(), "Re-enabled "+userID.String())
	assert.Zero(t, rdb.Exists(ctx, middleware.UserDisabledKey(userID.String())).Val())
}

func TestAdminHTTP_AgeReenableRoutes(t *testing.T) {
	engine, sessions, activeAdmin := registerAdminEngineAndSessions(t)
	sid, err := sessions.Mint(context.Background(), activeAdmin.ID, activeAdmin.SessionGeneration)
	require.NoError(t, err)
	cookie := &http.Cookie{Name: "__Host-cv_admin_sid", Value: sid, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}

	targetID := uuid.New()
	path := fmt.Sprintf("/admin/api/v1/users/%s/age-reenable", targetID.String())

	t.Run("unauthenticated rejected", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"reason":"misflagged"}`))
		req.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("invalid uuid rejected with 400", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/admin/api/v1/users/not-a-uuid/age-reenable", strings.NewReader(`{"reason":"misflagged"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		engine.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("invalid reason rejected with 400", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"reason":"bad_reason"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		engine.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("missing step-up returns 403 stepup_required", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"reason":"misflagged"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		engine.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		var body map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, "stepup_required", body["error"])
	})
}

func TestReenableAgeAccount_StaleDenylistRedisCheckFailure(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	userID := insertAgeReenableTestUser(t, db, false, sql.NullString{})
	failingRedis := hookedRedis(t, rdb, failRedisHook{cmd: "exists", prefix: "user_disabled:"})

	_, err := admin.ReenableAgeAccount(ctx, admin.NewAuditLog(db), failingRedis, logger.NewWithWriter(&bytes.Buffer{}), admin.AgeReenableRequest{
		UserID: userID, Reason: admin.AgeReenableReasonMisflagged, Actor: "ops", SourceRef: "adminctl",
	})
	assert.ErrorIs(t, err, admin.ErrAgeReenableRedisUnavailable)
}

func TestReenableAgeAccount_PostDelConcurrentRedisableRestoresKey(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userID)
	require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userID.String()), "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userID.String())) })

	hooked := hookedRedis(t, rdb, afterDelHook{
		prefix: "user_disabled:" + userID.String(),
		fn: func() {
			_, _ = db.ExecContext(context.Background(),
				`UPDATE users SET disabled = TRUE, disabled_reason = 'age_verification', disabled_at = NOW() WHERE id = $1`,
				userID)
		},
	})

	res, err := admin.ReenableAgeAccount(ctx, admin.NewAuditLog(db), hooked, logger.NewWithWriter(&bytes.Buffer{}), admin.AgeReenableRequest{
		UserID: userID, Reason: admin.AgeReenableReasonClientBug, Actor: "ops", SourceRef: "adminctl",
	})
	require.NoError(t, err)
	assert.True(t, res.Reenabled)
	assert.False(t, res.DenylistCleared)
	assert.Equal(t, int64(1), rdb.Exists(ctx, middleware.UserDisabledKey(userID.String())).Val(), "denylist must be restored fail-closed after concurrent re-disable")
}

// When the account state cannot be read after the delete, the key goes back: a
// concurrent disable may have written it just before.
func TestReenableAgeAccount_PostDelReadFailureRestoresKey(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userID)
	key := middleware.UserDisabledKey(userID.String())
	require.NoError(t, rdb.Set(ctx, key, "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), key) })

	// The lock makes the read wait until its deadline, so the restore must not
	// reuse that deadline.
	var blocker *sql.Tx
	hooked := hookedRedis(t, rdb, afterDelHook{prefix: key, fn: func() {
		var err error
		blocker, err = db.Begin()
		require.NoError(t, err)
		_, err = blocker.Exec(`LOCK TABLE users IN ACCESS EXCLUSIVE MODE`)
		require.NoError(t, err)
	}})
	t.Cleanup(func() { _ = blocker.Rollback() })

	res, err := admin.ReenableAgeAccount(ctx, admin.NewAuditLog(db), hooked, logger.NewWithWriter(&bytes.Buffer{}), admin.AgeReenableRequest{
		UserID: userID, Reason: admin.AgeReenableReasonClientBug, Actor: "ops", SourceRef: "adminctl",
	})
	require.NoError(t, err)
	assert.True(t, res.Reenabled)
	assert.False(t, res.DenylistCleared)
	assert.Equal(t, int64(1), rdb.Exists(ctx, key).Val())
}

func TestAdminCtl_ReenableAgeAccount_ErrorsAndRetry(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	for name, args := range map[string][]string{
		"missing user-id":     {"reenable-age-account", "--reason", "misflagged"},
		"invalid user-id":     {"reenable-age-account", "--user-id", "bad", "--reason", "misflagged"},
		"invalid reason":      {"reenable-age-account", "--user-id", uuid.New().String(), "--reason", "bad"},
		"positional argument": {"reenable-age-account", "--user-id", uuid.New().String(), "--reason", "misflagged", "extra"},
		"unknown flag":        {"reenable-age-account", "--nope"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			code := admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &out, "https://admin.example.test", args)
			assert.Equal(t, 1, code)
		})
	}

	userID := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userID)
	require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userID.String()), "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userID.String())) })

	failingRedis := hookedRedis(t, rdb, failRedisHook{cmd: "del", prefix: "user_disabled:"})
	var failOut bytes.Buffer
	code := admin.RunAdminCtlForTest(ctx, db, failingRedis, strings.NewReader(""), &failOut, "https://admin.example.test", []string{
		"reenable-age-account", "--user-id", userID.String(), "--reason", "aged_in",
	})
	assert.Equal(t, 1, code)

	var retryOut bytes.Buffer
	code = admin.RunAdminCtlForTest(ctx, db, rdb, strings.NewReader(""), &retryOut, "https://admin.example.test", []string{
		"reenable-age-account", "--user-id", userID.String(), "--reason", "aged_in",
	})
	assert.Equal(t, 0, code)
	assert.Contains(t, retryOut.String(), "Cleared stale denylist entry")
}

func TestAdminHTTP_AgeReenable_StepUpLifecycleAndMappings(t *testing.T) {
	db, dbCleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(dbCleanup)
	rdb, rCleanup := testhelpers.SetupTestRedis(t)
	t.Cleanup(rCleanup)

	ctx := context.Background()
	actingID, _, va := enrolledAdmin(t, db, rdb)
	engine := ageReenableEngine(t, db, rdb, actingID)

	t.Run("stepup begin invalid uuid returns 400", func(t *testing.T) {
		rec := postJSON(engine, "/admin/api/v1/users/not-a-uuid/age-reenable/stepup", map[string]any{})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("malformed json body returns 400", func(t *testing.T) {
		uid := uuid.New()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/admin/api/v1/users/"+uid.String()+"/age-reenable", strings.NewReader(`{`))
		req.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	userA := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
	insertUnderageRecord(t, db, userA)
	require.NoError(t, rdb.Set(ctx, middleware.UserDisabledKey(userA.String()), "1", 0).Err())
	t.Cleanup(func() { _ = rdb.Del(context.Background(), middleware.UserDisabledKey(userA.String())) })

	t.Run("cross-user step-up replay rejected", func(t *testing.T) {
		userB := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
		handle, ch := stepUpBegin(t, engine, "/admin/api/v1/users/"+userA.String()+"/age-reenable/stepup", map[string]any{})
		assertion := signStepUp(t, va, ch, flagUP|flagUV)
		rec := postJSON(engine, "/admin/api/v1/users/"+userB.String()+"/age-reenable", map[string]any{
			"reason": "misflagged",
			"stepup": map[string]any{"handle": handle, "assertion": assertion},
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Contains(t, rec.Body.String(), "stepup_failed")
	})

	t.Run("valid step-up re-enables account", func(t *testing.T) {
		handle, ch := stepUpBegin(t, engine, "/admin/api/v1/users/"+userA.String()+"/age-reenable/stepup", map[string]any{})
		assertion := signStepUp(t, va, ch, flagUP|flagUV)
		rec := postJSON(engine, "/admin/api/v1/users/"+userA.String()+"/age-reenable", map[string]any{
			"reason":     "appeal_approved",
			"ticket_ref": "SUP-100",
			"stepup":     map[string]any{"handle": handle, "assertion": assertion},
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp admin.AgeReenableResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.True(t, resp.Reenabled)
		assert.True(t, resp.PreviousRecordCleared)
		assert.True(t, resp.DenylistCleared)
	})

	t.Run("missing user maps to 404", func(t *testing.T) {
		missing := uuid.New()
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM admin_audit_log WHERE detail->>'target_user_id' = $1`, missing.String())
		})
		handle, ch := stepUpBegin(t, engine, "/admin/api/v1/users/"+missing.String()+"/age-reenable/stepup", map[string]any{})
		assertion := signStepUp(t, va, ch, flagUP|flagUV)
		rec := postJSON(engine, "/admin/api/v1/users/"+missing.String()+"/age-reenable", map[string]any{
			"reason": "misflagged",
			"stepup": map[string]any{"handle": handle, "assertion": assertion},
		})
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("non-age-disabled user maps to 409", func(t *testing.T) {
		erased := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "account_erasure", Valid: true})
		handle, ch := stepUpBegin(t, engine, "/admin/api/v1/users/"+erased.String()+"/age-reenable/stepup", map[string]any{})
		assertion := signStepUp(t, va, ch, flagUP|flagUV)
		rec := postJSON(engine, "/admin/api/v1/users/"+erased.String()+"/age-reenable", map[string]any{
			"reason": "misflagged",
			"stepup": map[string]any{"handle": handle, "assertion": assertion},
		})
		assert.Equal(t, http.StatusConflict, rec.Code)
	})

	t.Run("step-up redis outage maps to 503", func(t *testing.T) {
		uid := insertAgeReenableTestUser(t, db, true, sql.NullString{String: "age_verification", Valid: true})
		handle, ch := stepUpBegin(t, engine, "/admin/api/v1/users/"+uid.String()+"/age-reenable/stepup", map[string]any{})
		assertion := signStepUp(t, va, ch, flagUP|flagUV)
		failEngine := ageReenableEngine(t, db, hookedRedis(t, rdb, failRedisHook{cmd: "getdel", prefix: "admin_create_stepup:"}), actingID)
		rec := postJSON(failEngine, "/admin/api/v1/users/"+uid.String()+"/age-reenable", map[string]any{
			"reason": "misflagged",
			"stepup": map[string]any{"handle": handle, "assertion": assertion},
		})
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("stale-denylist redis outage maps to 503", func(t *testing.T) {
		uid := insertAgeReenableTestUser(t, db, false, sql.NullString{})
		handle, ch := stepUpBegin(t, engine, "/admin/api/v1/users/"+uid.String()+"/age-reenable/stepup", map[string]any{})
		assertion := signStepUp(t, va, ch, flagUP|flagUV)
		failEngine := ageReenableEngine(t, db, hookedRedis(t, rdb, failRedisHook{cmd: "exists", prefix: "user_disabled:"}), actingID)
		rec := postJSON(failEngine, "/admin/api/v1/users/"+uid.String()+"/age-reenable", map[string]any{
			"reason": "misflagged",
			"stepup": map[string]any{"handle": handle, "assertion": assertion},
		})
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}
