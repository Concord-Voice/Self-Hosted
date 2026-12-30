package mfa

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func rrCall(handler gin.HandlerFunc, body, userID, tokenEpoch string) *httptest.ResponseRecorder {
	c, w := iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp", body, userID, "sess-1", tokenEpoch)
	handler(c)
	return w
}

func rrBegin(h *Handler, userID, method, code string) *httptest.ResponseRecorder {
	return rrCall(h.TOTPRotateBegin, fmt.Sprintf(`{"password":%q,"method":%q,"mfa_code":%q}`, iuPassword, method, code), userID, "")
}

func rrFinish(h *Handler, userID string, begun map[string]interface{}, code string) *httptest.ResponseRecorder {
	return rrCall(h.TOTPRotateFinish, fmt.Sprintf(`{"rotation_id":%q,"code":%q}`, begun["rotation_id"], code), userID, "")
}

func rrSecret(t *testing.T, body map[string]interface{}) string {
	t.Helper()
	secret, ok := body["secret"].(string)
	require.True(t, ok)
	require.NotEmpty(t, secret)
	return secret
}

func rrUsedCodes(t *testing.T, db *sql.DB, userID string) (used int) {
	t.Helper()
	var flags []bool
	require.NoError(t, db.QueryRow(`SELECT backup_codes_used FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(pq.Array(&flags)))
	for _, f := range flags {
		if f {
			used++
		}
	}
	return used
}

func rrNonce(t *testing.T, db *sql.DB, userID string) []byte {
	t.Helper()
	var nonce []byte
	require.NoError(t, db.QueryRow(`SELECT totp_secret_nonce FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&nonce))
	return nonce
}

// The lost phone: an account with an authenticator app and nothing else gets a
// new app with its password and one backup code, and that code is then spent.
func TestTOTPRotate_BackupCodeReplacesALostApp(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb, mr := iuLockoutRedis(t)
	h := iuHandler(db, rdb, kr)
	userID, _, codes := busyBackupUser(t, db, kr)

	w := rrBegin(h, userID, "", "")
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Equal(t, []interface{}{"totp", "backup_code"}, iuBody(t, w)["methods"])

	w = rrBegin(h, userID, "backup_code", "WRONGCOD")
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Equal(t, errMsgInvalidBackupCode, iuBody(t, w)["error"])
	require.Zero(t, rrUsedCodes(t, db, userID))

	w = rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.False(t, mr.Exists(h.stepUpBudget().Key(userID)), "a verified begin clears the charge")
	begun := iuBody(t, w)
	require.Equal(t, 1, rrUsedCodes(t, db, userID))

	w = rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusForbidden, w.Code, "a spent backup code opens nothing")

	secret := rrSecret(t, begun)
	w = rrFinish(h, userID, begun, iuTOTPCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, 1, rrUsedCodes(t, db, userID), "the unused backup codes survive the swap")

	w = rrBegin(h, userID, "totp", iuTOTPNextCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, "the new app is the live factor: %s", w.Body.String())
}

// While the account has a usable security key, that key is the only way in and
// a backup code is refused unspent.
func TestTOTPRotate_BackupCodeRefusedBesideASecurityKey(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID, _, codes := busyBackupUser(t, db, kr)
	iuAddWebAuthnCredential(t, db, userID)

	w := rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Equal(t, []interface{}{"webauthn"}, iuBody(t, w)["methods"])
	require.Zero(t, rrUsedCodes(t, db, userID))
}

func TestBusyBackupCheck_TOTPRotateRefundsTheCharge(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb, mr := iuLockoutRedis(t)
	h := iuHandler(db, rdb, kr)
	userID, _, codes := busyBackupUser(t, db, kr)
	var locked []string
	rdb.AddHook(tdLockWatchHook{db: db, userID: userID, mu: &sync.Mutex{}, locked: &locked})
	t.Cleanup(func() { assert.Empty(t, locked, "Redis commands issued under the users-row lock") })

	release := holdBackupHashSlots(t)
	for range stepup.BudgetLimit + 1 {
		requireBusy(t, rrBegin(h, userID, "backup_code", codes[0]))
		requireCharge(t, mr, h.stepUpBudget().Key(userID), "0")
	}
	release()
	w := rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// Setting up a second app is refused before the step-up, so the refusal costs
// no backup code.
func TestTOTPSetup_RefusedForAnEnabledAppSpendsNoBackupCode(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID, _, codes := busyBackupUser(t, db, kr)

	w := rrCall(h.TOTPSetup, fmt.Sprintf(`{"password":%q,"mfa_code":%q}`, iuPassword, codes[0]), userID, "")
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.Equal(t, errMsgTOTPAlreadyEnabled, iuBody(t, w)["error"])
	require.Zero(t, rrUsedCodes(t, db, userID))
}

// A session whose credential epoch was rotated is refused as signed out, not
// as a server fault.
func TestTOTPRotate_RotatedEpochIsSignedOut(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	w := rrBegin(h, userID, "totp", iuTOTPCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	begun := iuBody(t, w)
	before := rrNonce(t, db, userID)
	_, err := db.Exec(`UPDATE users SET credential_epoch = 'rotated' WHERE id = $1`, userID)
	require.NoError(t, err)

	require.Equal(t, http.StatusUnauthorized, rrCall(h.TOTPRotateSendCode, `{"method":"email"}`, userID, "").Code)
	require.Equal(t, http.StatusUnauthorized, rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun))).Code)
	require.Equal(t, before, rrNonce(t, db, userID))
}

// Every failed statement answers 500 and leaves the live secret alone. Each
// case names the statement it fails, and must see it fail.
func TestTOTPRotate_DatabaseFaultsFailClosed(t *testing.T) {
	const (
		begin  = "begin"
		finish = "finish"
		send   = "send"
	)
	for _, tc := range []struct {
		name, route, match string
		rowsOnly           bool
	}{
		{"begin: email flag", begin, "SELECT email_mfa_enabled FROM users", false},
		{"begin: TOTP row", begin, "FOR UPDATE OF t", false},
		{"begin: security keys", begin, "SELECT COUNT(*) FROM user_mfa_webauthn WHERE user_id = $1 AND maturity_contested_at", false},
		{"begin: secret", begin, "authenticator_name\n\t\t   FROM user_mfa_totp", false},
		{"finish: account lock", finish, "SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1 FOR NO KEY UPDATE", false},
		{"finish: security keys", finish, "SELECT COUNT(*) FROM user_mfa_webauthn WHERE user_id = $1 AND maturity_contested_at", false},
		{"finish: swap", finish, "SET totp_secret_enc    = $1", false},
		{"finish: swap count", finish, "SET totp_secret_enc    = $1", true},
		{"send: TOTP state", send, "SELECT (enabled AND confirmed) FROM user_mfa_totp", false},
		{"send: security keys", send, "SELECT COUNT(*) FROM user_mfa_webauthn WHERE user_id = $1 AND maturity_contested_at", false},
		{"send: email flag", send, "SELECT email_mfa_enabled FROM users", false},
		{"send: email target", send, "SELECT email_mfa_target_id::text, email FROM users", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faulty, hits := sfOpenFaultDB(t, tc.match, tc.rowsOnly)
			db, err := sql.Open("postgres", dbtest.DatabaseURL()) // sfOpenFaultDB holds the setup lock
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			kr := iuKeyring(t)
			rdb := iuNewTestRedis(t)
			healthy, h := iuHandler(db, rdb, kr), iuHandler(faulty, rdb, kr)
			h.SetEmailService(email.NewService(&config.Config{Environment: "development"}, logger.New("test")))
			userID := iuCreateUser(t, db, iuPassword)
			secret := iuEnrollTOTP(t, db, kr, userID)
			_, err = db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
			require.NoError(t, err)
			before := rrNonce(t, db, userID)

			var w *httptest.ResponseRecorder
			switch tc.route {
			case begin:
				w = rrBegin(h, userID, "totp", iuTOTPCode(t, secret))
			case finish:
				begun := rrBegin(healthy, userID, "totp", iuTOTPCode(t, secret))
				require.Equal(t, http.StatusOK, begun.Code, begun.Body.String())
				body := iuBody(t, begun)
				w = rrFinish(h, userID, body, iuTOTPCode(t, rrSecret(t, body)))
			case send:
				w = rrCall(h.TOTPRotateSendCode, `{"method":"email"}`, userID, "")
			}
			sfRequireFired(t, hits)
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			require.Equal(t, errMsgFailedRotateTOTP, iuBody(t, w)["error"])
			require.Equal(t, before, rrNonce(t, db, userID))
		})
	}
}

// A Redis fault is a fault, never "wrong code": a user told their right code
// is wrong would ask for another one that fails the same way.
func TestTOTPRotate_RedisFaultsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name, cmd, prefix, method string
		want                      int
	}{
		{"stored email code", "get", "mfa_totp_rotate_email_code:", "email", http.StatusServiceUnavailable},
		{"pending rotation write", "set", "mfa_totp_rotate:", "totp", http.StatusServiceUnavailable},
		{"pending rotation read", "get", "mfa_totp_rotate:", "finish", http.StatusInternalServerError},
		{"email code write", "set", "mfa_totp_rotate_email_code:", "send", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook, hits := sfFault(tc.cmd, tc.prefix)
			db := iuNewTestDB(t)
			kr := iuKeyring(t)
			h := iuHandler(db, sfHooked(t, hook), kr)
			h.SetEmailService(email.NewService(&config.Config{Environment: "development"}, logger.New("test")))
			userID := iuCreateUser(t, db, iuPassword)
			secret := iuEnrollTOTP(t, db, kr, userID)
			_, err := db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
			require.NoError(t, err)

			var w *httptest.ResponseRecorder
			switch tc.method {
			case "finish":
				w = rrFinish(h, userID, map[string]interface{}{"rotation_id": "any"}, "123456")
			case "send":
				w = rrCall(h.TOTPRotateSendCode, `{"method":"email"}`, userID, "")
			default:
				w = rrBegin(h, userID, tc.method, iuTOTPCode(t, secret))
			}
			sfRequireFired(t, hits)
			require.Equal(t, tc.want, w.Code, w.Body.String())
		})
	}
}

// The emailed code goes to the backup address the user chose while it is
// verified and mature, and to the account address otherwise.
func TestResolveEmailMFATarget(t *testing.T) {
	db := iuNewTestDB(t)
	h := iuHandler(db, iuNewTestRedis(t), iuKeyring(t))
	userID := iuCreateUser(t, db, iuPassword)
	primary := userID + "@iu-stepup.test"
	resolve := func() string {
		got, err := h.resolveEmailMFATargetForUser(t.Context(), userID)
		require.NoError(t, err)
		return got
	}
	require.Equal(t, primary, resolve())

	var id string
	require.NoError(t, db.QueryRow(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at, matures_at)
		VALUES ($1, 'backup@iu-stepup.test', 'backup@iu-stepup.test', 'backup@iu-stepup.test', NOW(), NOW() - INTERVAL '1 hour') RETURNING id`, userID).Scan(&id))
	_, err := db.Exec(`UPDATE users SET email_mfa_target_id = $2 WHERE id = $1`, userID, id)
	require.NoError(t, err)
	require.Equal(t, "backup@iu-stepup.test", resolve())

	_, err = db.Exec(`UPDATE user_backup_emails SET maturity_contested_at = NOW() WHERE id = $1`, id)
	require.NoError(t, err)
	require.Equal(t, primary, resolve())
}

func TestWebAuthnRegistrationTypeAndSelection(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		legacy     string
		allow      *bool
		credType   string
		passkey    bool
		attachment protocol.AuthenticatorAttachment
		residency  protocol.ResidentKeyRequirement
	}{
		{"platform", &yes, "passkey", true, "", protocol.ResidentKeyRequirementRequired},
		{"passkey", &no, "hardware", false, "", protocol.ResidentKeyRequirementDiscouraged},
		{"passkey", nil, "passkey", true, "", protocol.ResidentKeyRequirementRequired},
		{"platform", nil, "platform", false, protocol.Platform, protocol.ResidentKeyRequirementRequired},
		{"unknown", nil, "hardware", false, protocol.CrossPlatform, ""},
		{"", nil, "hardware", false, protocol.CrossPlatform, ""},
	} {
		credType, passkey := webAuthnRegistrationType(tc.legacy, tc.allow)
		assert.Equal(t, tc.credType, credType)
		assert.Equal(t, tc.passkey, passkey)
		selection := webAuthnRegistrationSelection(credType, tc.allow != nil)
		assert.Equal(t, tc.attachment, selection.AuthenticatorAttachment)
		assert.Equal(t, tc.residency, selection.ResidentKey)
	}
}
