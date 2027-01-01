package mfa

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testInternalPassword = "TestPassword123!" // pragma: allowlist secret

func newBackupEmailInternalRouter(h *Handler, userID, credEpoch string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if userID != "" {
			c.Set("user_id", userID)
		}
		if credEpoch != "" {
			c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"cred_epoch": credEpoch})
		}
		if userID != "" {
			attachFamily(c, userID)
		}
		c.Next()
	})
	r.GET("/backup-emails", h.ListBackupEmails)
	r.POST("/backup-emails", h.AddBackupEmail)
	r.POST("/backup-emails/:id/verify", h.VerifyBackupEmail)
	r.DELETE("/backup-emails/:id", h.DeleteBackupEmail)
	r.POST("/backup-emails/remove/begin", h.SelfRemoveBackupEmailBegin)
	r.POST("/backup-emails/remove/confirm", h.SelfRemoveBackupEmailConfirm)
	r.PUT("/email-target", h.SetEmailMFATarget)
	r.GET("/email-sms-status", h.EmailSmsStatus)
	r.POST("/email/begin", h.ChangePrimaryEmailBegin)
	r.POST("/email/confirm", h.ChangePrimaryEmailConfirm)
	return r
}

func doInternalReq(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestBackupEmailsInternalClosedDBAndHelperErrors(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	userID := dbtest.CreateUser(t, db).String()

	// Direct helper error checks on a rolled-back tx.
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())

	status, _ := checkBackupEmailQuotaAndAvailabilityTx(context.Background(), tx, userID, "a@b.test", "err")
	assert.Equal(t, http.StatusInternalServerError, status)
	status, _ = validateMatureBackupTargetTx(context.Background(), tx, userID, uuid.NewString())
	assert.Equal(t, http.StatusInternalServerError, status)
	_, status, _ = (&Handler{}).applyPrimaryEmailChangeTx(context.Background(), tx, userID, "a@b.test", "", "", nil)
	assert.Equal(t, http.StatusInternalServerError, status)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	// Close a separate handle to trigger BeginTx/QueryContext errors.
	require.NoError(t, db.Close())
	h := &Handler{db: db, redis: rdb, log: logger.New("error"), credFence: credepoch.New(db, rdb, logger.New("error"))}
	r := newBackupEmailInternalRouter(h, userID, "")

	assert.Equal(t, http.StatusInternalServerError, doInternalReq(r, http.MethodGet, "/backup-emails", "").Code)

	bid := uuid.NewString()
	require.NoError(t, rdb.Set(context.Background(), fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid),
		fmt.Sprintf("%s:a@b.test:%s", userID, hashCodeSHA256("123456")), time.Minute).Err())
	assert.Equal(t, http.StatusInternalServerError, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	require.NoError(t, rdb.Set(context.Background(), fmt.Sprintf(redisKeyBackupEmailSelfRemove, "a@b.test"),
		hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusInternalServerError, doInternalReq(r, http.MethodPost, "/backup-emails/remove/confirm", `{"email":"a@b.test","code":"123456"}`).Code)

	cid := uuid.NewString()
	require.NoError(t, rdb.Set(context.Background(), redisKeyPrimaryEmailChangePfx+cid,
		fmt.Sprintf("%s:new@b.test:%s", userID, hashCodeSHA256("123456")), time.Minute).Err())
	// Live miniredis allows credepoch.Begin, so closed DB hits BeginTx -> 500.
	assert.Equal(t, http.StatusInternalServerError, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+cid+`","code":"123456"}`).Code)

	// Nil credFence fails closed in beginEmailChangeFence -> 503.
	hNilFence := &Handler{db: db, redis: rdb, log: logger.New("error")}
	rNilFence := newBackupEmailInternalRouter(hNilFence, userID, "")
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(rNilFence, http.MethodPost, "/email/confirm", `{"change_id":"`+cid+`","code":"123456"}`).Code)
}

func TestBackupEmailsInternalRedisAndValidationEdges(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	userID := dbtest.CreateUser(t, db).String()
	otherID := dbtest.CreateUser(t, db).String()
	hashedPw, err := auth.HashPassword(testInternalPassword)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE users SET password_hash = $1 WHERE id IN ($2, $3)`, hashedPw, userID, otherID)
	require.NoError(t, err)

	u2 := dbtest.CreateUser(t, db).String()
	mintLiveFamily(t, db, userID)
	mintLiveFamily(t, db, u2)

	ctx := context.Background()

	// Nil-Redis handler checks.
	hNoRedis := &Handler{db: db, log: logger.New("error")}
	rNoRedis := newBackupEmailInternalRouter(hNoRedis, userID, "")

	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodPost, "/backup-emails", `{}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodPost, "/backup-emails/"+uuid.NewString()+"/verify", `{}`).Code)
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(rNoRedis, http.MethodPost, "/backup-emails/"+uuid.NewString()+"/verify", `{"code":"123456"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodDelete, "/backup-emails/"+uuid.NewString(), `bad-json`).Code)
	assert.Equal(t, http.StatusAccepted, doInternalReq(rNoRedis, http.MethodPost, "/backup-emails/remove/begin", `bad-json`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodPost, "/backup-emails/remove/confirm", `{}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodPut, "/email-target", `bad-json`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodPost, "/email/begin", `{}`).Code)
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(rNoRedis, http.MethodPost, "/email/begin", `{"new_email":"fresh-noredis@example.test","password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(rNoRedis, http.MethodPost, "/email/confirm", `{}`).Code)

	// Live miniredis for edge cases & 5-attempt lockout, then stopped miniredis for 503s.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := &Handler{db: db, redis: rdb, log: logger.New("error"), credFence: credepoch.New(db, rdb, logger.New("error"))}
	r := newBackupEmailInternalRouter(h, userID, "")

	// VerifyBackupEmail: malformed stored string and wrong userID prefix -> 400.
	bid := uuid.NewString()
	require.NoError(t, rdb.Set(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid), "malformed", time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	require.NoError(t, rdb.Set(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid), otherID+":x@y.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	// Five codes are judged; the sixth is refused unread and ends the code.
	lockKey := fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid)
	require.NoError(t, rdb.Set(ctx, lockKey, userID+":x@y.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	mr.Del(redisKeyOTPAttemptsPfx + lockKey)
	for range maxOTPAttempts {
		assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"000000"}`).Code)
	}
	wLocked := doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`)
	assert.Equal(t, http.StatusBadRequest, wLocked.Code, "the right code must not work once the attempts are spent")
	assert.Contains(t, wLocked.Body.String(), "Too many incorrect codes")
	assert.False(t, mr.Exists(lockKey), "a spent code must be deleted")
	mr.Del(redisKeyOTPAttemptsPfx + lockKey)

	// Valid code for non-existent backupID -> 404.
	require.NoError(t, rdb.Set(ctx, lockKey, userID+":missing@y.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusNotFound, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	// Valid code for address taken by another user -> 409.
	var otherEmail string
	require.NoError(t, db.QueryRow(`SELECT email FROM users WHERE id = $1`, otherID).Scan(&otherEmail))
	require.NoError(t, rdb.Set(ctx, lockKey, userID+":"+otherEmail+":"+hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusConflict, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	// Valid code when user already has 2 verified backup emails -> 409.
	for i := range 2 {
		em := fmt.Sprintf("v%d-%s@example.test", i, uuid.NewString()[:6])
		_, execErr := db.Exec(`INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at) VALUES ($1, $2, $3, $3, NOW())`, userID, em, em)
		require.NoError(t, execErr)
	}
	require.NoError(t, rdb.Set(ctx, lockKey, userID+":third@y.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusConflict, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	// ChangePrimaryEmailConfirm: happy path + address taken race.
	cidTaken := uuid.NewString()
	require.NoError(t, rdb.Set(ctx, redisKeyPrimaryEmailChangePfx+cidTaken, userID+":"+otherEmail+":"+hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusConflict, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+cidTaken+`","code":"123456"}`).Code)

	cidOK := uuid.NewString()
	newPrimary := "ok-" + uuid.NewString()[:8] + "@example.test"
	require.NoError(t, rdb.Set(ctx, redisKeyPrimaryEmailChangePfx+cidOK, userID+":"+newPrimary+":"+hashCodeSHA256("123456"), time.Minute).Err())
	wOK := doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+cidOK+`","code":"123456"}`)
	require.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())

	// AddBackupEmail with unreachable emailSvc -> 503.
	_, err = db.Exec(`UPDATE users SET password_hash = $1, mfa_methods = ARRAY['totp'] WHERE id = $2`, hashedPw, u2)
	require.NoError(t, err)
	unreachable := email.NewService(&config.Config{SMTPHost: "127.0.0.1", SMTPPort: 1}, logger.New("error"))
	hSMTPFail := &Handler{db: db, redis: rdb, emailSvc: unreachable, log: logger.New("error")}
	rSMTPFail := newBackupEmailInternalRouter(hSMTPFail, u2, "")
	wSMTP := doInternalReq(rSMTPFail, http.MethodPost, "/backup-emails", `{"email":"smtpfail@example.test","password":"`+testInternalPassword+`"}`)
	assert.Equal(t, http.StatusServiceUnavailable, wSMTP.Code)

	// Stopped miniredis -> 503 across VerifyBackupEmail, ChangePrimaryEmailBegin, ChangePrimaryEmailConfirm, AddBackupEmail.
	mr.Close()
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+cidOK+`","code":"123456"}`).Code)
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(rSMTPFail, http.MethodPost, "/email/begin", `{"new_email":"redisdown@example.test","password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusInternalServerError, doInternalReq(rSMTPFail, http.MethodPost, "/backup-emails", `{"email":"redisdown2@example.test","password":"`+testInternalPassword+`"}`).Code)

	var bodyMap map[string]any
	_ = json.Unmarshal(wOK.Body.Bytes(), &bodyMap)
	assert.Equal(t, newPrimary, bodyMap["email"])
}

func TestEmailMFATargetResolutionAndStatus(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	userID := dbtest.CreateUser(t, db).String()
	hashedPw, err := auth.HashPassword(testInternalPassword)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE users SET password_hash = $1 WHERE id = $2`, hashedPw, userID)
	require.NoError(t, err)
	mintLiveFamily(t, db, userID)

	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	backupAddr := "mature-" + uuid.NewString()[:6] + "@example.test"
	var backupID string
	err = db.QueryRow(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at, matures_at)
		VALUES ($1, $2, $2, $2, NOW(), NOW() - interval '1 hour')
		RETURNING id::text
	`, userID, backupAddr).Scan(&backupID)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE users SET email_mfa_enabled = TRUE, email_mfa_target_id = $1 WHERE id = $2`, backupID, userID)
	require.NoError(t, err)

	unreachable := email.NewService(&config.Config{SMTPHost: "127.0.0.1", SMTPPort: 1}, logger.New("error"))
	h := &Handler{db: db, redis: rdb, emailSvc: unreachable, log: logger.New("error")}
	r := newBackupEmailInternalRouter(h, userID, "")

	// 1. resolveEmailMFATarget delivers to verified mature email_mfa_target_id backup email.
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	resolved, ok := h.resolveEmailMFATarget(ctx, c, &ChallengeClaims{UserID: userID})
	assert.True(t, ok)
	assert.Equal(t, backupAddr, resolved)

	// 2. EmailSmsStatus returns 200 with email_target_id populated.
	wStatus := doInternalReq(r, http.MethodGet, "/email-sms-status", "")
	require.Equal(t, http.StatusOK, wStatus.Code)
	var statusBody map[string]any
	require.NoError(t, json.Unmarshal(wStatus.Body.Bytes(), &statusBody))
	assert.Equal(t, backupID, statusBody["email_target_id"])

	// 3. Additional validation & error paths in backup_emails.go.
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails", `{"email":"not-an-email","password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/not-a-uuid/verify", `{"code":"123456"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/"+uuid.NewString()+"/verify", `{"code":"abc"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodDelete, "/backup-emails/not-a-uuid", `{"password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/remove/confirm", `{"email":"a@b.test","code":"abc"}`).Code)
	assert.Equal(t, http.StatusUnauthorized, doInternalReq(r, http.MethodPost, "/backup-emails/remove/confirm", `{"email":"a@b.test","code":"123456"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPut, "/email-target", `{"target_id":"not-a-uuid","password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/email/begin", `{"new_email":"not-an-email","password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusServiceUnavailable, doInternalReq(r, http.MethodPost, "/email/begin", `{"new_email":"fresh-smtp@example.test","password":"`+testInternalPassword+`"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"not-a-uuid","code":"123456"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+uuid.NewString()+`","code":"abc"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+uuid.NewString()+`","code":"123456"}`).Code)

	cidWrong := uuid.NewString()
	require.NoError(t, rdb.Set(ctx, redisKeyPrimaryEmailChangePfx+cidWrong, userID+":wrong@example.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	wrongW := doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+cidWrong+`","code":"000000"}`)
	assert.Equal(t, http.StatusBadRequest, wrongW.Code)
	assert.Contains(t, wrongW.Body.String(), "Incorrect verification code")

	// 4. resolveEmailMFATarget when pgEmailEnabled == false and Redis key absent -> 400.
	_, err = db.Exec(`UPDATE users SET email_mfa_enabled = FALSE WHERE id = $1`, userID)
	require.NoError(t, err)
	wNoEmail := httptest.NewRecorder()
	cNoEmail, _ := gin.CreateTestContext(wNoEmail)
	cNoEmail.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	_, ok = h.resolveEmailMFATarget(ctx, cNoEmail, &ChallengeClaims{UserID: userID})
	assert.False(t, ok)
	assert.Equal(t, http.StatusBadRequest, wNoEmail.Code)

	// 5. resolveEmailMFATarget with stopped Redis -> 500.
	mr.Close()
	wRedisErr := httptest.NewRecorder()
	cRedisErr, _ := gin.CreateTestContext(wRedisErr)
	cRedisErr.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	_, ok = h.resolveEmailMFATarget(ctx, cRedisErr, &ChallengeClaims{UserID: userID})
	assert.False(t, ok)
	assert.Equal(t, http.StatusInternalServerError, wRedisErr.Code)

	// 6. resolveEmailMFATarget & EmailSmsStatus with closed DB -> 500.
	require.NoError(t, db.Close())
	wDBErr := httptest.NewRecorder()
	cDBErr, _ := gin.CreateTestContext(wDBErr)
	cDBErr.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	_, ok = h.resolveEmailMFATarget(ctx, cDBErr, &ChallengeClaims{UserID: userID})
	assert.False(t, ok)
	assert.Equal(t, http.StatusInternalServerError, wDBErr.Code)

	assert.Equal(t, http.StatusInternalServerError, doInternalReq(r, http.MethodGet, "/email-sms-status", "").Code)
}

type stubTokenPairIssuer struct{ err error }

func (s stubTokenPairIssuer) IssueTokenPairWithoutNewMFA(*gin.Context, string, string, sql.NullTime) (string, string, string, error) {
	return "access", "refresh", "session", s.err
}

func TestAppendEmailChangeContinuationIsAllOrNothing(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	for name, tc := range map[string]struct {
		issuer TokenPairIssuer
		op     *credepoch.Op
		want   gin.H
	}{
		"no issuer":   {nil, &credepoch.Op{}, gin.H{}},
		"mint failed": {stubTokenPairIssuer{err: auth.ErrContinuationEpochAdvanced}, &credepoch.Op{}, gin.H{}},
		"minted":      {stubTokenPairIssuer{}, &credepoch.Op{}, gin.H{"access_token": "access", "refresh_token": "refresh", "session_id": "session"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := &Handler{log: logger.New("error")}
			h.SetTokenPairIssuer(tc.issuer)
			resp := gin.H{}
			h.appendEmailChangeContinuation(c, resp, "user", tc.op, sql.NullTime{})
			assert.Equal(t, tc.want, resp)
		})
	}
}
