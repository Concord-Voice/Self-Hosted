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

	"github.com/google/uuid"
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
