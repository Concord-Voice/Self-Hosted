package mfa_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sha256HexTest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func doAuthedJSONReq(t *testing.T, ts *testhelpers.TestServer, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	ts.Router.ServeHTTP(w, req)
	return w
}

func TestBackupEmailsAndMaturity(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "backupemail")

	t.Run("list returns empty slice initially", func(t *testing.T) {
		w := doAuthedJSONReq(t, ts, http.MethodGet, "/api/v1/mfa/backup-emails", user.AccessToken, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			BackupEmails []interface{} `json:"backup_emails"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Empty(t, body.BackupEmails)
	})

	t.Run("immature verified backup email is rejected as MFA target, matures via MatureSetupCredentialsTx, then accepted", func(t *testing.T) {
		email := "backup1-" + uuid.NewString()[:8] + "@example.test"
		var backupID string
		err := ts.DB.QueryRow(`
			INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at)
			VALUES ($1, $2, $3, $3, NOW())
			RETURNING id
		`, user.ID, email, email).Scan(&backupID)
		require.NoError(t, err)

		// Immature target returns 400.
		immaturePayload := `{"target_id":"` + backupID + `","password":"` + testhelpers.TestAuthPlaintext + `"}`
		immatureW := doAuthedJSONReq(t, ts, http.MethodPut, "/api/v1/mfa/email-target", user.AccessToken, immaturePayload)
		assert.Equal(t, http.StatusBadRequest, immatureW.Code, immatureW.Body.String())

		tx, err := ts.DB.BeginTx(context.Background(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()

		require.NoError(t, accountguard.MatureSetupCredentialsTx(context.Background(), tx, user.ID, time.Now()))
		require.NoError(t, tx.Commit())

		var maturesAt time.Time
		err = ts.DB.QueryRow(`SELECT matures_at FROM user_backup_emails WHERE id = $1`, backupID).Scan(&maturesAt)
		require.NoError(t, err)
		assert.False(t, maturesAt.After(time.Now().Add(time.Second)), "matures_at should be <= NOW() after MatureSetupCredentialsTx")

		// Missing password is rejected by step-up gate (403).
		noPassW := doAuthedJSONReq(t, ts, http.MethodPut, "/api/v1/mfa/email-target", user.AccessToken, `{"target_id":"`+backupID+`"}`)
		assert.Equal(t, http.StatusForbidden, noPassW.Code, noPassW.Body.String())

		// Valid password updates users.email_mfa_target_id.
		w := doAuthedJSONReq(t, ts, http.MethodPut, "/api/v1/mfa/email-target", user.AccessToken, immaturePayload)
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())

		var gotTarget *string
		err = ts.DB.QueryRow(`SELECT email_mfa_target_id FROM users WHERE id = $1`, user.ID).Scan(&gotTarget)
		require.NoError(t, err)
		require.NotNil(t, gotTarget)
		assert.Equal(t, backupID, *gotTarget)

		// Passing null target_id clears email_mfa_target_id back to primary.
		clearW := doAuthedJSONReq(t, ts, http.MethodPut, "/api/v1/mfa/email-target", user.AccessToken, `{"target_id":null,"password":"`+testhelpers.TestAuthPlaintext+`"}`)
		assert.Equal(t, http.StatusOK, clearW.Code, clearW.Body.String())
	})
}

func TestBackupEmailsLifecycleAndPrimaryChange(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "backuplife")
	other := ts.CreateTestUser(t, "backupother")
	ctx := context.Background()

	// AddBackupEmail validation errors.
	badW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails", user.AccessToken, `{"email":"not-an-email","password":"`+testhelpers.TestAuthPlaintext+`"}`)
	assert.Equal(t, http.StatusBadRequest, badW.Code)

	takenW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails", user.AccessToken, `{"email":"`+other.Email+`","password":"`+testhelpers.TestAuthPlaintext+`"}`)
	assert.Equal(t, http.StatusConflict, takenW.Code)

	// Add + Verify backup email #1.
	b1 := "b1-" + uuid.NewString()[:8] + "@example.test"
	addW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails", user.AccessToken, `{"email":"`+b1+`","password":"`+testhelpers.TestAuthPlaintext+`"}`)
	require.Equal(t, http.StatusCreated, addW.Code, addW.Body.String())
	var addBody struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(addW.Body.Bytes(), &addBody))
	require.NotEmpty(t, addBody.ID)

	// VerifyBackupEmail error paths.
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails/not-a-uuid/verify", user.AccessToken, `{"code":"123456"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails/"+addBody.ID+"/verify", user.AccessToken, `{"code":"12"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails/"+uuid.NewString()+"/verify", user.AccessToken, `{"code":"123456"}`).Code)

	// Seed deterministic code for b1 and test wrong code + valid verify.
	verifyKey := "backup_email_verify:" + addBody.ID
	require.NoError(t, ts.Redis.Set(ctx, verifyKey, fmt.Sprintf("%s:%s:%s", user.ID, b1, sha256HexTest("654321")), 10*time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails/"+addBody.ID+"/verify", user.AccessToken, `{"code":"000000"}`).Code)
	assert.Equal(t, http.StatusOK, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails/"+addBody.ID+"/verify", user.AccessToken, `{"code":"654321"}`).Code)

	// Verify list returns the verified backup email.
	listW := doAuthedJSONReq(t, ts, http.MethodGet, "/api/v1/mfa/backup-emails", user.AccessToken, "")
	require.Equal(t, http.StatusOK, listW.Code)
	assert.Contains(t, listW.Body.String(), b1)

	// SetEmailMFATarget validation errors.
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPut, "/api/v1/mfa/email-target", user.AccessToken, `{"target_id":"bad-uuid","password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)
	assert.Equal(t, http.StatusNotFound, doAuthedJSONReq(t, ts, http.MethodPut, "/api/v1/mfa/email-target", user.AccessToken, `{"target_id":"`+uuid.NewString()+`","password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)

	// Add + verify backup email #2, then confirm 3rd is rejected by max-2 limit.
	b2 := "b2-" + uuid.NewString()[:8] + "@example.test"
	add2W := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails", user.AccessToken, `{"email":"`+b2+`","password":"`+testhelpers.TestAuthPlaintext+`"}`)
	require.Equal(t, http.StatusCreated, add2W.Code)
	var add2Body struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(add2W.Body.Bytes(), &add2Body))
	require.NoError(t, ts.Redis.Set(ctx, "backup_email_verify:"+add2Body.ID, fmt.Sprintf("%s:%s:%s", user.ID, b2, sha256HexTest("111222")), 10*time.Minute).Err())
	require.Equal(t, http.StatusOK, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails/"+add2Body.ID+"/verify", user.AccessToken, `{"code":"111222"}`).Code)

	b3 := "b3-" + uuid.NewString()[:8] + "@example.test"
	assert.Equal(t, http.StatusConflict, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/mfa/backup-emails", user.AccessToken, `{"email":"`+b3+`","password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)

	// Sessionless self-remove begin & confirm for b2.
	assert.Equal(t, http.StatusAccepted, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/auth/backup-email/remove/begin", "", `{"email":"unknown@example.test"}`).Code)
	assert.Equal(t, http.StatusAccepted, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/auth/backup-email/remove/begin", "", `{"email":"`+b2+`"}`).Code)
	require.NoError(t, ts.Redis.Set(ctx, "backup_email_self_remove:"+b2, sha256HexTest("777888"), 10*time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/auth/backup-email/remove/confirm", "", `{"email":"`+b2+`","code":"abc"}`).Code)
	assert.Equal(t, http.StatusUnauthorized, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/auth/backup-email/remove/confirm", "", `{"email":"`+b2+`","code":"000000"}`).Code)
	require.NoError(t, ts.Redis.Set(ctx, "backup_email_self_remove:"+b2, sha256HexTest("777888"), 10*time.Minute).Err())
	assert.Equal(t, http.StatusOK, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/auth/backup-email/remove/confirm", "", `{"email":"`+b2+`","code":"777888"}`).Code)

	// Authenticated DeleteBackupEmail for b1 (plus bad UUID and 404).
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodDelete, "/api/v1/mfa/backup-emails/bad-id", user.AccessToken, `{"password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)
	assert.Equal(t, http.StatusNotFound, doAuthedJSONReq(t, ts, http.MethodDelete, "/api/v1/mfa/backup-emails/"+uuid.NewString(), user.AccessToken, `{"password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)
	assert.Equal(t, http.StatusOK, doAuthedJSONReq(t, ts, http.MethodDelete, "/api/v1/mfa/backup-emails/"+addBody.ID, user.AccessToken, `{"password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)

	// Primary email change begin & confirm, once the removals above are old
	// enough for a device without history.
	_, err := ts.DB.Exec(`UPDATE account_factor_removals SET removed_at = NOW() - INTERVAL '73 hours' WHERE user_id = $1`, user.ID)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken, `{"new_email":"bad","password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)
	assert.Equal(t, http.StatusConflict, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken, `{"new_email":"`+other.Email+`","password":"`+testhelpers.TestAuthPlaintext+`"}`).Code)

	newPrimary := "newprimary-" + uuid.NewString()[:8] + "@example.test"
	beginW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken, `{"new_email":"`+newPrimary+`","password":"`+testhelpers.TestAuthPlaintext+`"}`)
	require.Equal(t, http.StatusOK, beginW.Code, beginW.Body.String())
	var beginBody struct {
		ChangeID string `json:"change_id"`
	}
	require.NoError(t, json.Unmarshal(beginW.Body.Bytes(), &beginBody))
	require.NotEmpty(t, beginBody.ChangeID)

	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken, `{"change_id":"bad","code":"123456"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken, `{"change_id":"`+beginBody.ChangeID+`","code":"12"}`).Code)
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken, `{"change_id":"`+uuid.NewString()+`","code":"123456"}`).Code)

	require.NoError(t, ts.Redis.Set(ctx, "primary_email_change:"+beginBody.ChangeID, fmt.Sprintf("%s:%s:%s", user.ID, newPrimary, sha256HexTest("246810")), 10*time.Minute).Err())
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken, `{"change_id":"`+beginBody.ChangeID+`","code":"999999"}`).Code)

	confirmW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken, `{"change_id":"`+beginBody.ChangeID+`","code":"246810"}`)
	require.Equal(t, http.StatusOK, confirmW.Code, confirmW.Body.String())

	var updatedEmail string
	require.NoError(t, ts.DB.QueryRow(`SELECT email FROM users WHERE id = $1`, user.ID).Scan(&updatedEmail))
	assert.Equal(t, newPrimary, updatedEmail)

	var resCount int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM user_email_reservations WHERE user_id = $1 AND reason = 'displaced_primary'`, user.ID).Scan(&resCount))
	assert.Equal(t, 1, resCount)
}

// Confirming an email change rotates credential_epoch, which kills the caller's
// own tokens. The response must carry a continuation pair that keeps the caller
// signed in, as ChangePassword does.
func TestChangePrimaryEmailConfirmReturnsContinuationPair(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailcontinue")
	otherSession := refreshTokenOf(t, passwordLogin(ts, user))

	changeID := uuid.NewString()
	newPrimary := "continue-" + uuid.NewString()[:8] + "@example.test"
	require.NoError(t, ts.Redis.Set(context.Background(), "primary_email_change:"+changeID,
		fmt.Sprintf("%s:%s:%s", user.ID, newPrimary, sha256HexTest("246810")), 10*time.Minute).Err())

	confirmW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken,
		`{"change_id":"`+changeID+`","code":"246810"}`)
	require.Equal(t, http.StatusOK, confirmW.Code, confirmW.Body.String())
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		SessionID    string `json:"session_id"`
	}
	require.NoError(t, json.Unmarshal(confirmW.Body.Bytes(), &body))

	oldW := doAuthedJSONReq(t, ts, http.MethodGet, "/api/v1/users/me", user.AccessToken, "")
	assert.Equal(t, http.StatusUnauthorized, oldW.Code, "the pre-change access token must stay dead")

	meW := doAuthedJSONReq(t, ts, http.MethodGet, "/api/v1/users/me", body.AccessToken, "")
	require.Equal(t, http.StatusOK, meW.Code, meW.Body.String())
	assert.Contains(t, meW.Body.String(), newPrimary)

	assert.NotEmpty(t, body.SessionID)
	assert.Equal(t, http.StatusOK, refreshWith(ts, body.RefreshToken).Code)
	assert.Equal(t, http.StatusUnauthorized, refreshWith(ts, otherSession).Code, "every pre-change session must stay ended")
}

// Turning MFA on does not end older sessions. A change that began before MFA
// was on, on a password alone, must not move the email or mint a session that
// never owes the new factor. A change that proved MFA at begin completes.
func TestChangePrimaryEmailConfirmRechecksMFA(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailmfarecheck")

	begin := func(newEmail, proof string) string {
		t.Helper()
		w := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
			`{"new_email":"`+newEmail+`","password":"`+testhelpers.TestAuthPlaintext+`"`+proof+`}`)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			ChangeID string `json:"change_id"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		// The emailed code is random. Swap its hash for a known one and keep
		// everything else that begin stored.
		key := "primary_email_change:" + body.ChangeID
		stored, err := ts.Redis.Get(context.Background(), key).Result()
		require.NoError(t, err)
		parts := strings.SplitN(stored, ":", 4)
		parts[2] = sha256HexTest("246810")
		require.NoError(t, ts.Redis.Set(context.Background(), key, strings.Join(parts, ":"), 10*time.Minute).Err())
		return body.ChangeID
	}
	confirm := func(changeID string) *httptest.ResponseRecorder {
		return doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken,
			`{"change_id":"`+changeID+`","code":"246810"}`)
	}
	account := func() (email, epoch string) {
		require.NoError(t, ts.DB.QueryRow(`SELECT email, COALESCE(credential_epoch, '') FROM users WHERE id = $1`, user.ID).Scan(&email, &epoch))
		return email, epoch
	}

	suffix := uuid.NewString()[:8] + "@example.test"
	early := begin("early-"+suffix, "")
	secret, _ := enrollTOTP(t, ts, user)
	emailBefore, epochBefore := account()

	w := confirm(early)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "access_token")
	emailAfter, epochAfter := account()
	assert.Equal(t, emailBefore, emailAfter)
	assert.Equal(t, epochBefore, epochAfter)

	code, err := totp.GenerateCode(secret, time.Now())
	require.NoError(t, err)
	w = confirm(begin("proved-"+suffix, `,"mfa_code":"`+code+`"`))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "access_token")
}

// A begin that proved one MFA enable must not confirm against a later one: the caller's own session owes the new factor, and so would the
// continuation (TestUpgradeProofDoesNotSurviveReEnable is the refresh half).
func TestChangePrimaryEmailProofDoesNotSurviveReEnable(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailproofreenable")
	owner := testhelpers.AuthHeaders(user.AccessToken)
	secret, _ := enrollTOTP(t, ts, user)

	w := ts.DoRequest(http.MethodPost, "/api/v1/users/me/email/begin", map[string]any{
		"new_email": "reenable-" + uuid.NewString()[:8] + "@example.test", "password": testPassword, "mfa_code": totpNow(t, secret),
	}, owner)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	changeID, _ := jsonBody(t, w)["change_id"].(string)
	key := "primary_email_change:" + changeID
	parts := strings.SplitN(ts.Redis.Get(t.Context(), key).Val(), ":", 4)
	require.Len(t, parts, 4)
	parts[2] = sha256HexTest("246810")
	require.NoError(t, ts.Redis.Set(t.Context(), key, strings.Join(parts, ":"), 10*time.Minute).Err())

	// The API refuses to remove the last factor, so write a later enable directly.
	_, err := ts.DB.Exec(`UPDATE users SET mfa_enabled_at = mfa_enabled_at + interval '1 second' WHERE id = $1`, user.ID)
	require.NoError(t, err)

	w = ts.DoRequest(http.MethodPost, "/api/v1/users/me/email/confirm", map[string]any{"change_id": changeID, "code": "246810"}, owner)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "access_token")
}
