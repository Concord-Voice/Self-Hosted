package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// Reveal shows the key only for a code of the app itself: a backup code is
// refused and stays unused, and a code opens it once.
func TestTOTPReveal_BackupCodeAndReplayRefused(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID, secret, codes := busyBackupUser(t, db, kr)
	reveal := func(code string, want int) {
		t.Helper()
		w := rrCall(h.TOTPReveal, fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, code), userID, "")
		require.Equal(t, want, w.Code, w.Body.String())
		if want != http.StatusOK {
			require.NotContains(t, w.Body.String(), secret)
		}
	}

	reveal(codes[0], http.StatusForbidden)
	require.Zero(t, rrUsedCodes(t, db, userID))
	code := iuTOTPCode(t, secret)
	reveal(code, http.StatusOK)
	reveal(code, http.StatusForbidden)
}

// An emailed code belongs to the login that asked for it.
func TestTOTPRotate_EmailCodeOfAnotherLoginRefused(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID := iuCreateUser(t, db, iuPassword)
	iuEnrollTOTP(t, db, kr, userID)
	_, err := db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
	require.NoError(t, err)
	rrStoreEmailCode(t, h, userID) // for sess-1

	body := fmt.Sprintf(`{"password":%q,"method":"email","challenge_id":"chal-1","mfa_code":%q}`, iuPassword, rrEmailCode)
	c, w := iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp", body, userID, "sess-2", "")
	h.TOTPRotateBegin(c)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Empty(t, rrPending(t, h, userID))

	w = rrBeginEmail(h, userID)
	require.Equal(t, http.StatusOK, w.Code, "the login that asked can still use it: %s", w.Body.String())
}

// Five wrong codes lock finish, so the right code no longer swaps the key.
func TestTOTPRotate_WrongCodesLockFinish(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	before := rrNonce(t, db, userID)
	w := rrBegin(h, userID, "totp", iuTOTPCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	begun := iuBody(t, w)

	for range failedAttemptLimit {
		w = rrFinish(h, userID, begun, "abcdef")
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	}
	w = rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun)))
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	require.Equal(t, before, rrNonce(t, db, userID))
}

// The owner is told by email when the key is shown and when the app is
// replaced. Neither message holds a key.
func TestTOTPRevealAndRotate_EmailTheOwner(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	smtp := startMockEmailSMTP(t)
	h.SetEmailService(smtp.service(t))
	events := &passkeyEventRecorder{}
	h.SetSecurityEvents(events)
	userID, secret, codes := busyBackupUser(t, db, kr)
	mail := func(n int32, subject string) {
		t.Helper()
		require.Eventually(t, func() bool { return smtp.deliveryCount() == n }, 5*time.Second, 10*time.Millisecond)
		smtp.mu.Lock()
		defer smtp.mu.Unlock()
		msg := smtp.msgs[len(smtp.msgs)-1]
		require.Contains(t, msg, subject)
		require.NotContains(t, msg, secret)
	}

	w := rrCall(h.TOTPReveal, fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	mail(1, "Your Concord authenticator key was viewed")

	w = rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	begun := iuBody(t, w)
	secret = rrSecret(t, begun)
	w = rrFinish(h, userID, begun, iuTOTPCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	mail(2, "Your Concord authenticator app was rotated")

	last := events.events[len(events.events)-1]
	require.Equal(t, securityevent.ReasonFactorRotated, last.ReasonCode)
	require.Equal(t, securityevent.SeverityMedium, last.Severity, "a backup code approved it")
	for proof, want := range map[string]securityevent.Severity{
		"email": securityevent.SeverityMedium, "phone": securityevent.SeverityMedium,
		"totp": securityevent.SeverityInformational, "webauthn": securityevent.SeverityInformational,
	} {
		require.Equal(t, want, totpRotateSeverity(proof), proof)
	}
}

// A Commit error does not prove a rollback, so finish bumps the permission
// generation whatever Commit returned.
func TestTOTPRotate_FinishCommitErrorStillBumps(t *testing.T) {
	db := iuNewTestDB(t)
	h, spy, _, kr := newInvalidationFixture(t, db, logger.New("test"))
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	w := rrBegin(h, userID, "totp", iuTOTPCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	begun := iuBody(t, w)
	before := rrNonce(t, db, userID)
	failCommitsOn(t, db, strings.Replace(i5FailCommitTOTP, "INSERT OR DELETE", "UPDATE", 1), i5FailCommitTOTPDrop)
	spy.reset()

	w = rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun)))
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	require.Equal(t, before, rrNonce(t, db, userID), "the forced failure rolled back")
	spy.requireOneBump(t, userID)
}

// rrOnceHook runs do before the first Redis command that charges a code.
type rrOnceHook struct {
	sfFaultHook
	do func()
}

func (h rrOnceHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if strings.Contains(fmt.Sprint(cmd.Args()...), mfaSettingsStepUpPrefix) && h.hits.Add(1) == 1 {
			h.do()
		}
		return next(ctx, cmd)
	}
}

// Backup codes are not regenerated with a code of an app that was replaced.
func TestRegenerateBackupCodes_SecretReplacedMeanwhile(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	hits := new(atomic.Int32)
	var userID string
	rdb := sfHooked(t, rrOnceHook{sfFaultHook{hits: hits}, func() {
		_, err := db.Exec(`UPDATE user_mfa_totp SET totp_secret_nonce = 'replaced' WHERE user_id = $1`, userID)
		require.NoError(t, err)
	}})
	h := iuHandler(db, rdb, kr)
	userID, secret, _ := busyBackupUser(t, db, kr)
	stored := func() (hashes string) {
		require.NoError(t, db.QueryRow(`SELECT backup_codes_hash::text FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&hashes))
		return hashes
	}
	before := stored()

	w := rrCall(h.RegenerateBackupCodes, fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	sfRequireFired(t, hits)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Equal(t, before, stored())
}

// A code goes out only after the password: without it nothing is sent and no
// code is stored.
func TestTOTPRotateSendCode_NeedsThePassword(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb := iuNewTestRedis(t)
	h := iuHandler(db, rdb, kr)
	smtp := startMockEmailSMTP(t)
	h.SetEmailService(smtp.service(t))
	userID := iuCreateUser(t, db, iuPassword)
	iuEnrollTOTP(t, db, kr, userID)
	_, err := db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
	require.NoError(t, err)

	missing := rrCall(h.TOTPRotateSendCode, `{"method":"email"}`, userID, "")
	require.Equal(t, http.StatusForbidden, missing.Code, missing.Body.String())
	require.Equal(t, true, iuBody(t, missing)["password_required"])
	wrong := rrCall(h.TOTPRotateSendCode, `{"method":"email","password":"wrong"}`, userID, "")
	require.Equal(t, http.StatusForbidden, wrong.Code, wrong.Body.String())
	require.Zero(t, smtp.deliveryCount())
	require.Zero(t, rdb.Exists(t.Context(), fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID)).Val())

	right := rrCall(h.TOTPRotateSendCode, fmt.Sprintf(`{"method":"email","password":%q}`, iuPassword), userID, "")
	require.Equal(t, http.StatusOK, right.Code, right.Body.String())
	require.EqualValues(t, 1, smtp.deliveryCount())
}

func TestWebAuthnDeleteCredential_EmailsTheOwner(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	smtp := startMockEmailSMTP(t)
	h.SetEmailService(smtp.service(t))
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	iuAddWebAuthnCredential(t, db, userID)
	iuSetFlags(t, db, userID, []string{"totp", "webauthn"})
	w := rrDeleteKey(t, h, db, userID, secret)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Eventually(t, func() bool { return smtp.deliveryCount() == 1 }, 5*time.Second, 10*time.Millisecond)
	smtp.mu.Lock()
	defer smtp.mu.Unlock()
	require.Contains(t, smtp.msgs[0], "A passkey or security key was removed")
}

// When only the reply of a commit is lost, the change is reported as any other:
// a success, an email and a security event.
func TestLostCommitReply_StillReported(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	hook, hooked := stmthook.Open(t)
	h := iuHandler(hooked, iuNewTestRedis(t), kr)
	smtp := startMockEmailSMTP(t)
	h.SetEmailService(smtp.service(t))
	events := &passkeyEventRecorder{}
	h.SetSecurityEvents(events)
	reported := func(n int32, w *httptest.ResponseRecorder, reason securityevent.ReasonCode) {
		t.Helper()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Eventually(t, func() bool { return smtp.deliveryCount() == n }, 5*time.Second, 10*time.Millisecond)
		require.Equal(t, reason, events.events[len(events.events)-1].ReasonCode)
	}

	userID := iuCreateUser(t, db, iuPassword)
	w := rrBegin(h, userID, "totp", iuTOTPCode(t, iuEnrollTOTP(t, db, kr, userID)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	begun := iuBody(t, w)
	hook.ArmCommit(true, stmthook.ErrInjected)
	reported(1, rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun))), securityevent.ReasonFactorRotated)

	userID = iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	iuAddWebAuthnCredential(t, db, userID)
	iuSetFlags(t, db, userID, []string{"totp", "webauthn"})
	hook.ArmCommit(true, stmthook.ErrInjected)
	reported(2, rrDeleteKey(t, h, db, userID, secret), securityevent.ReasonFactorDisabled)
}

// rrDeleteKey removes the user's only security key with a current app code.
func rrDeleteKey(t *testing.T, h *Handler, db *sql.DB, userID, secret string) *httptest.ResponseRecorder {
	t.Helper()
	var id string
	require.NoError(t, db.QueryRow(`SELECT id FROM user_mfa_webauthn WHERE user_id = $1`, userID).Scan(&id))

	c, w := iuGinContext(http.MethodDelete, "/api/v1/mfa/webauthn/credentials/"+id,
		fmt.Sprintf(`{"password":%q,"mfa_code":%q}`, iuPassword, iuTOTPCode(t, secret)), userID, "")
	c.Params = gin.Params{{Key: "id", Value: id}}
	h.WebAuthnDeleteCredential(c)
	return w
}
