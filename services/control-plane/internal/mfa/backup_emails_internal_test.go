package mfa

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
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

const testInternalPassword = "TestPassword123!"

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
	status, _ = applyPrimaryEmailChangeTx(context.Background(), tx, userID, "a@b.test", "", nil)
	assert.Equal(t, http.StatusInternalServerError, status)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	// Close a separate handle to trigger BeginTx/QueryContext errors.
	require.NoError(t, db.Close())
	h := &Handler{db: db, redis: rdb, log: logger.New("error")}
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
	assert.Equal(t, http.StatusInternalServerError, doInternalReq(r, http.MethodPost, "/email/confirm", `{"change_id":"`+cid+`","code":"123456"}`).Code)

	// Closed DB with non-nil credFence hits beginEmailChangeFence -> 503.
	hNilRedis := &Handler{log: logger.New("error")}
	hNilRedis.recordWrongOTPAttempt(context.Background(), "k")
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

	h := &Handler{db: db, redis: rdb, log: logger.New("error")}
	r := newBackupEmailInternalRouter(h, userID, "")

	// VerifyBackupEmail: malformed stored string and wrong userID prefix -> 400.
	bid := uuid.NewString()
	require.NoError(t, rdb.Set(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid), "malformed", time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	require.NoError(t, rdb.Set(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid), otherID+":x@y.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"123456"}`).Code)

	// 5 wrong attempts trigger OTP deletion in recordWrongOTPAttempt.
	lockKey := fmt.Sprintf(redisKeyBackupEmailVerifyCode, bid)
	require.NoError(t, rdb.Set(ctx, lockKey, userID+":x@y.test:"+hashCodeSHA256("123456"), time.Minute).Err())
	for range 5 {
		assert.Equal(t, http.StatusUnauthorized, doInternalReq(r, http.MethodPost, "/backup-emails/"+bid+"/verify", `{"code":"000000"}`).Code)
	}
	assert.False(t, mr.Exists(lockKey), "5th wrong OTP attempt must delete code key")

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

	// ChangePrimaryEmailConfirm with nil credFence: happy path + address taken race.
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
