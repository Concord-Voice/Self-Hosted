package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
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

	require.Equal(t, http.StatusUnauthorized, rrCall(h.TOTPRotateSendCode, fmt.Sprintf(`{"method":"email","password":%q}`, iuPassword), userID, "").Code)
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
	}{
		{"begin: email flag", begin, "SELECT email_mfa_enabled FROM users"},
		{"begin: TOTP row", begin, "FOR UPDATE OF t"},
		{"begin: account state", begin, "SELECT t.totp_secret_nonce, t.authenticator_name"},
		{"begin: secret", begin, "authenticator_name\n\t\t   FROM user_mfa_totp"},
		{"finish: account lock", finish, "SELECT COALESCE(credential_epoch, ''), email_phone_hardened FROM users WHERE id = $1 FOR NO KEY UPDATE"},
		{"finish: security keys", finish, "SELECT t.totp_secret_nonce, t.authenticator_name"},
		{"finish: swap", finish, "SET totp_secret_enc    = $1"},
		{"send: TOTP state", send, "SELECT t.totp_secret_nonce, t.authenticator_name"},
		{"send: email flag", send, "SELECT email_mfa_enabled FROM users"},
		{"send: email target", send, "SELECT email_mfa_target_id::text, email FROM users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			faulty, hits := sfOpenFaultDB(t, tc.match, false)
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
				w = rrCall(h.TOTPRotateSendCode, fmt.Sprintf(`{"method":"email","password":%q}`, iuPassword), userID, "")
			}
			sfRequireFired(t, hits)
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			require.Equal(t, errMsgFailedRotateTOTP, iuBody(t, w)["error"])
			require.Equal(t, before, rrNonce(t, db, userID))
		})
	}
}

// Rename and reveal answer each refusal with its own status, and a failed
// statement with 500. Neither ever changes the name or shows the secret.
func TestTOTPRenameAndReveal_RefusalsAndFaults(t *testing.T) {
	const rename, reveal = "rename", "reveal"
	goodReveal := func(code string) string { return fmt.Sprintf(`{"password":%q,"code":%q}`, iuPassword, code) }
	for _, tc := range []struct {
		name, route, match string // match: the statement to fail, "" for none
		body, epoch        string // body "" sends a valid request
		noApp              bool
		want               int
		wantErr            string
	}{
		{name: "rename: malformed body", route: rename, body: `{`, want: http.StatusBadRequest, wantErr: errMsgInvalidRequest},
		{name: "rename: blank name", route: rename, body: `{"authenticator_name":" "}`, want: http.StatusBadRequest},
		{name: "rename: stale login", route: rename, epoch: "stale", want: http.StatusUnauthorized, wantErr: stepup.ErrMsgSessionNoLongerValid},
		{name: "rename: no app", route: rename, noApp: true, want: http.StatusNotFound, wantErr: errMsgTOTPNotEnabled},
		{name: "rename: session read fails", route: rename, match: "credential_epoch", want: http.StatusInternalServerError, wantErr: errMsgFailedUpdateSettings},
		{name: "rename: write fails", route: rename, match: "SET authenticator_name = $1, updated_at", want: http.StatusInternalServerError, wantErr: errMsgFailedUpdateSettings},
		{name: "reveal: malformed body", route: reveal, body: `{`, want: http.StatusBadRequest, wantErr: errMsgInvalidRequest},
		{name: "reveal: no code", route: reveal, body: goodReveal(""), want: http.StatusForbidden},
		{name: "reveal: wrong code", route: reveal, body: goodReveal("abcdef"), want: http.StatusForbidden, wantErr: "Invalid TOTP code"},
		{name: "reveal: no app", route: reveal, noApp: true, want: http.StatusBadRequest, wantErr: errMsgTOTPNotEnabled},
		{name: "reveal: account read fails", route: reveal, match: "SELECT email, username FROM users", want: http.StatusInternalServerError, wantErr: errMsgFailedRevealTOTP},
		{name: "reveal: secret read fails", route: reveal, match: "FOR UPDATE", want: http.StatusInternalServerError, wantErr: errMsgFailedRevealTOTP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := iuNewTestDB(t)
			used := db
			var fired func()
			if tc.match != "" {
				_ = db.Close()
				faulty, hits := sfOpenFaultDB(t, tc.match, false)
				healthy, err := sql.Open("postgres", dbtest.DatabaseURL())
				require.NoError(t, err)
				t.Cleanup(func() { _ = healthy.Close() })
				db, used, fired = healthy, faulty, func() { sfRequireFired(t, hits) }
			}
			kr := iuKeyring(t)
			h := iuHandler(used, iuNewTestRedis(t), kr)
			userID := iuCreateUser(t, db, iuPassword)
			code, secret := "123456", ""
			if !tc.noApp {
				secret = iuEnrollTOTP(t, db, kr, userID)
				code = iuTOTPCode(t, secret)
			}
			body, handler := tc.body, h.TOTPRename
			if tc.route == reveal {
				handler = h.TOTPReveal
			}
			if body == "" && tc.route == reveal {
				body = goodReveal(code)
			} else if body == "" {
				body = `{"authenticator_name":"Renamed"}`
			}

			w := rrCall(handler, body, userID, tc.epoch)
			if fired != nil {
				fired()
			}
			require.Equal(t, tc.want, w.Code, w.Body.String())
			if tc.wantErr != "" {
				require.Equal(t, tc.wantErr, iuBody(t, w)["error"])
			}
			if secret != "" {
				require.NotContains(t, w.Body.String(), secret)
			}
			var renamed int
			require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM user_mfa_totp WHERE user_id = $1 AND authenticator_name = 'Renamed'`, userID).Scan(&renamed))
			require.Zero(t, renamed)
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
		{"pending rotation read", "get", "mfa_totp_rotate:", "finish", http.StatusServiceUnavailable},
		{"email code spend", "evalsha|eval", "mfa_totp_rotate_email_code:", "email", http.StatusServiceUnavailable},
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
				w = rrCall(h.TOTPRotateSendCode, fmt.Sprintf(`{"method":"email","password":%q}`, iuPassword), userID, "")
			case "email":
				rrStoreEmailCode(t, h, userID)
				w = rrBeginEmail(h, userID)
			default:
				w = rrBegin(h, userID, tc.method, iuTOTPCode(t, secret))
			}
			sfRequireFired(t, hits)
			require.Equal(t, tc.want, w.Code, w.Body.String())
			require.Empty(t, rrPending(t, h, userID), "a refused request leaves no pending rotation")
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

const rrEmailCode = "654321"

// rrStoreEmailCode stores an emailed code that this test knows.
func rrStoreEmailCode(t *testing.T, h *Handler, userID string) {
	t.Helper()
	_, err := h.storeTOTPRotateJSON(t.Context(), fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID),
		totpRotateChallenge{ChallengeID: "chal-1", CodeHash: sha256Hex(rrEmailCode), LoginFamily: "sess-1"}, time.Minute)
	require.NoError(t, err)
}

func rrBeginEmail(h *Handler, userID string) *httptest.ResponseRecorder {
	return rrCall(h.TOTPRotateBegin, fmt.Sprintf(`{"password":%q,"method":"email","challenge_id":"chal-1","mfa_code":%q}`, iuPassword, rrEmailCode), userID, "")
}

func rrPending(t *testing.T, h *Handler, userID string) []string {
	t.Helper()
	keys, err := h.redis.Keys(t.Context(), fmt.Sprintf(redisKeyTOTPRotate, userID, "*")).Result()
	require.NoError(t, err)
	return keys
}

// The pending rotation is stored before the backup code is spent, so a Redis
// failure costs the user nothing.
func TestTOTPRotate_BackupCodeSurvivesARedisFault(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	userID, _, codes := busyBackupUser(t, db, kr)
	hook, hits := sfFault("set", "mfa_totp_rotate:")

	w := rrBegin(iuHandler(db, sfHooked(t, hook), kr), userID, "backup_code", codes[0])

	sfRequireFired(t, hits)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	require.Zero(t, rrUsedCodes(t, db, userID))
	h := iuHandler(db, iuNewTestRedis(t), kr)
	require.Equal(t, http.StatusForbidden, rrBegin(h, userID, "backup_code", "WRONGCOD").Code)
	require.Empty(t, rrPending(t, h, userID), "a refused request leaves no pending rotation")
	w = rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// Hardened Mode asks for an emailed and a phoned code together, so one of them
// must not replace the authenticator app, and the client is not told it could.
func TestTOTPRotate_EmailCodeAloneRefusedInHardenedMode(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	h.SetEmailService(email.NewService(&config.Config{Environment: "development"}, logger.New("test")))
	userID, _, codes := busyBackupUser(t, db, kr)
	_, err := db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
	require.NoError(t, err)
	rrStoreEmailCode(t, h, userID)
	setHardened := func(on bool) {
		_, err := db.Exec(`UPDATE users SET email_phone_hardened = $2 WHERE id = $1`, userID, on)
		require.NoError(t, err)
	}
	setHardened(true)

	w := rrBeginEmail(h, userID)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Equal(t, errMsgTOTPRotatePaired, iuBody(t, w)["error"])
	require.Equal(t, []interface{}{"totp", "backup_code"}, iuBody(t, w)["methods"])
	w = rrCall(h.TOTPRotateSendCode, fmt.Sprintf(`{"method":"email","password":%q}`, iuPassword), userID, "")
	require.Equal(t, http.StatusConflict, w.Code)
	require.Equal(t, errMsgTOTPRotatePaired, iuBody(t, w)["error"])
	w = rrBegin(h, userID, "backup_code", codes[0])
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	setHardened(false)
	w = rrBeginEmail(h, userID)
	require.Equal(t, http.StatusOK, w.Code, "the same code works without Hardened Mode: %s", w.Body.String())

	begun := iuBody(t, w)
	setHardened(true)
	w = rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun)))
	require.Equal(t, http.StatusConflict, w.Code, "Hardened Mode turned on after begin: %s", w.Body.String())
	require.Equal(t, errMsgTOTPRotatePaired, iuBody(t, w)["error"])
	setHardened(false)
	setEmail := func(on bool) {
		_, err := db.Exec(`UPDATE users SET email_mfa_enabled = $2 WHERE id = $1`, userID, on)
		require.NoError(t, err)
	}
	setEmail(false)
	w = rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun)))
	require.Equal(t, http.StatusConflict, w.Code, "the approving method was turned off: %s", w.Body.String())
	require.Equal(t, errMsgTOTPRotateProofRemoved, iuBody(t, w)["error"])
	setEmail(true)
	w = rrFinish(h, userID, begun, iuTOTPCode(t, rrSecret(t, begun)))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// rrRaceHook deletes the emailed code just before the request spends it, as a
// second request with the same code would.
type rrRaceHook struct {
	sfFaultHook
	other *redis.Client
}

func (h rrRaceHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if args := cmd.Args(); cmd.Name() == "evalsha" && len(args) > 3 {
			if key, ok := args[3].(string); ok && strings.HasPrefix(key, "mfa_totp_rotate_email_code:") {
				h.hits.Add(1)
				if err := h.other.Del(ctx, key).Err(); err != nil {
					return err
				}
			}
		}
		return next(ctx, cmd)
	}
}

func TestTOTPRotate_EmailCodeOpensOneRotation(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb, _ := iuLockoutRedis(t)
	other := redis.NewClient(rdb.Options())
	t.Cleanup(func() { _ = other.Close() })
	hits := new(atomic.Int32)
	rdb.AddHook(rrRaceHook{sfFaultHook{hits: hits}, other})
	h := iuHandler(db, rdb, kr)
	userID := iuCreateUser(t, db, iuPassword)
	iuEnrollTOTP(t, db, kr, userID)
	_, err := db.Exec(`UPDATE users SET email_mfa_enabled = TRUE WHERE id = $1`, userID)
	require.NoError(t, err)
	rrStoreEmailCode(t, h, userID)

	w := rrBeginEmail(h, userID)

	sfRequireFired(t, hits)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Equal(t, errMsgInvalidEmailCode, iuBody(t, w)["error"])
	require.Empty(t, rrPending(t, h, userID))
}

// A rename between begin and finish wins over the name begin read, and a
// pending rotation belongs to the login that began it.
func TestTOTPRotate_FinishKeepsANewerNameAndTheLogin(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	h := iuHandler(db, iuNewTestRedis(t), kr)
	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)
	w := rrBegin(h, userID, "totp", iuTOTPCode(t, secret))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	begun := iuBody(t, w)
	_, err := db.Exec(`UPDATE user_mfa_totp SET authenticator_name = 'Renamed' WHERE user_id = $1`, userID)
	require.NoError(t, err)
	code := iuTOTPCode(t, rrSecret(t, begun))

	c, other := iuGinContextWithSession(http.MethodPost, "/api/v1/mfa/totp", fmt.Sprintf(`{"rotation_id":%q,"code":%q}`, begun["rotation_id"], code), userID, "sess-2", "")
	h.TOTPRotateFinish(c)
	require.Equal(t, http.StatusBadRequest, other.Code, other.Body.String())
	require.Equal(t, errMsgTOTPRotateExpired, iuBody(t, other)["error"])

	w = rrFinish(h, userID, begun, code)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "Renamed", iuBody(t, w)["authenticator_name"])
	var stored string
	require.NoError(t, db.QueryRow(`SELECT authenticator_name FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&stored))
	require.Equal(t, "Renamed", stored)
}
