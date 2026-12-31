package users_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	urlUsersMePasswordForgotSendCode = "/api/v1/users/me/password/forgot/send-code" //nolint:gosec // G101 false positive: URL path constant
	hardenedNewPassword              = "HardenedNewPass123!"                        //nolint:gosec // G101 false positive: test credential // pragma: allowlist secret
)

type recordingMailer struct {
	mu      sync.Mutex
	notices []struct{ to, kind, portalURL string }
	codes   []struct{ to, code string }
	sendErr error
}

func (m *recordingMailer) SendAccountChangeRecoveryNotice(to, changeKind, portalURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sendErr != nil {
		return m.sendErr
	}
	m.notices = append(m.notices, struct{ to, kind, portalURL string }{to, changeKind, portalURL})
	return nil
}

func (m *recordingMailer) SendVerificationCode(to, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sendErr != nil {
		return m.sendErr
	}
	m.codes = append(m.codes, struct{ to, code string }{to, code})
	return nil
}

func (m *recordingMailer) lastCode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.codes) == 0 {
		return ""
	}
	return m.codes[len(m.codes)-1].code
}

func (m *recordingMailer) noticeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.notices)
}

type recordingEventEmitter struct {
	mu     sync.Mutex
	events []securityevent.Event
}

func (e *recordingEventEmitter) Emit(_ context.Context, ev securityevent.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *recordingEventEmitter) hasReason(reason securityevent.ReasonCode) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.events {
		if ev.ReasonCode == reason {
			return true
		}
	}
	return false
}

// stubSecondaryMFA stands in for the MFA handler on both of its seams: the
// inline verifier and the phone checker.
type stubSecondaryMFA struct {
	recoveryMethods []string
	recoveryErr     error
	testhelpers.FakeMFAVerifier
	verifyFn  func(ctx context.Context, tx *sql.Tx, userID string, purpose stepup.Purpose, code string) (bool, string, error)
	phoneFn   func(ctx context.Context, userID, challengeID, credEpoch, code string) (bool, error)
	consumeFn func(ctx context.Context, tx *sql.Tx, userID, challengeID, credEpoch string) (bool, error)
	offerFn   func(ctx context.Context, userID string) (*auth.PhoneMFAOffer, error)
	noEmail   bool
}

func (s *stubSecondaryMFA) IsEnabled(context.Context, string) bool { return s.verifyFn != nil }

func (s *stubSecondaryMFA) VerifyCode(context.Context, string, stepup.Purpose, string) (bool, error) {
	return false, nil
}

func (s *stubSecondaryMFA) VerifyCodeWithMethodTx(ctx context.Context, tx *sql.Tx, userID string, purpose stepup.Purpose, code string) (bool, string, error) {
	if s.verifyFn != nil {
		return s.verifyFn(ctx, tx, userID, purpose, code)
	}
	return false, "", nil
}

func (s *stubSecondaryMFA) CheckPhoneSecondaryMFA(ctx context.Context, userID, challengeID, credEpoch, code string) (bool, error) {
	if s.phoneFn != nil {
		return s.phoneFn(ctx, userID, challengeID, credEpoch, code)
	}
	return false, nil
}

func (s *stubSecondaryMFA) ConsumePhoneSecondaryTx(ctx context.Context, tx *sql.Tx, userID, challengeID, credEpoch string) (bool, error) {
	if s.consumeFn != nil {
		return s.consumeFn(ctx, tx, userID, challengeID, credEpoch)
	}
	return false, nil
}

func (s *stubSecondaryMFA) PhoneSecondaryOffer(ctx context.Context, userID string) (*auth.PhoneMFAOffer, error) {
	if s.offerFn != nil {
		return s.offerFn(ctx, userID)
	}
	return nil, nil
}

func (s *stubSecondaryMFA) SecondaryFactorAvailability() accountrecovery.FactorAvailability {
	return accountrecovery.FactorAvailability{Email: !s.noEmail, Phone: true}
}

func (s *stubSecondaryMFA) RecoveryPolicyTx(context.Context, *sql.Tx, string) ([]string, error) {
	return s.recoveryMethods, s.recoveryErr
}

type stubTokenPairIssuer struct{}

func (stubTokenPairIssuer) IssueTokenPair(_ *gin.Context, _, _ string) (string, string, string, error) {
	return "cont-access-token", "cont-refresh-token", uuid.NewString(), nil
}

type hardenedFixture struct {
	ts       *testhelpers.TestServer
	handler  *users.Handler
	mailer   *recordingMailer
	events   *recordingEventEmitter
	observer *keyResetFailClosedObserver
	secMFA   *stubSecondaryMFA
	router   *gin.Engine
}

func newHardenedFixture(t *testing.T) *hardenedFixture {
	t.Helper()
	ts := setupTS(t)
	return hardenedFixtureOn(t, ts, ts.DB)
}

// hardenedFixtureOn gives the handler db, and everything around it ts.DB.
func hardenedFixtureOn(t *testing.T, ts *testhelpers.TestServer, db *sql.DB) *hardenedFixture {
	t.Helper()
	log := logger.NewWithWriter(io.Discard)
	mailer := &recordingMailer{}
	events := &recordingEventEmitter{}
	secMFA := &stubSecondaryMFA{}
	observer := &keyResetFailClosedObserver{}

	phSvc := presencehistory.NewService(db, presencehistory.DisclosureState{}, false)
	require.NoError(t, phSvc.BindDelivery(observer))

	acctRec := accountrecovery.NewService(mailer, "https://recovery.example.test", log)

	h := users.NewHandler(db, log, nil, secMFA, nil, testCredFence(t, ts.DB), stubTokenPairIssuer{})
	h.SetRedis(ts.Redis)
	h.SetPasswordVerifier(testhelpers.HashVerifier{DB: ts.DB})
	h.SetAccountRecovery(acctRec)
	h.SetSecondaryMFAChecker(secMFA)
	h.SetEmailService(mailer)
	h.SetSecurityEvents(events)
	h.SetPresenceHistory(phSvc)
	users.SetKeyResetSessionDisconnectorForTest(h, observer)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, credepoch.New(ts.DB, ts.Redis, log)))
	r.POST(urlUsersMePassword, h.ChangePassword)
	r.POST(urlUsersMePasswordForgotSendCode, h.SendForgotPasswordEmailCode)

	return &hardenedFixture{
		ts:       ts,
		handler:  h,
		mailer:   mailer,
		events:   events,
		observer: observer,
		secMFA:   secMFA,
		router:   r,
	}
}

func (f *hardenedFixture) doJSON(t *testing.T, method, path string, body interface{}, user testhelpers.TestUser) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(raw)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+user.AccessToken)
	f.router.ServeHTTP(w, req)
	return w
}

func ageLoginFamily(t *testing.T, db *sql.DB, familyID string) {
	t.Helper()
	var live bool
	err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM login_families WHERE family_id = $1 AND terminal_at IS NULL)`, familyID).Scan(&live)
	require.NoError(t, err)
	require.True(t, live)
}

func makeDeviceRisky(t *testing.T, db *sql.DB, userID string) {
	t.Helper()
	// Ensure user is past new-account grace so unseen device triggers secondary MFA.
	_, err := db.Exec(`UPDATE users SET created_at = NOW() - INTERVAL '48 hours' WHERE id = $1`, userID)
	require.NoError(t, err)
}

func seedMaturedBackupEmail(t *testing.T, db *sql.DB, userID, addr string) string {
	t.Helper()
	var id string
	err := db.QueryRow(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at, matures_at, enrolled_at)
		VALUES ($1, $2::text, lower($2::text), lower($2::text), NOW() - INTERVAL '96 hours', NOW() - INTERVAL '24 hours', NOW() - INTERVAL '96 hours')
		RETURNING id::text
	`, userID, addr).Scan(&id)
	require.NoError(t, err)
	return id
}

func seedRecoveryState(t *testing.T, db *sql.DB, userID, state string, postUntil *time.Time) {
	t.Helper()
	var startedAt *time.Time
	if state == string(accountrecovery.StateInRecovery) {
		now := time.Now().UTC()
		startedAt = &now
	}
	_, err := db.Exec(`
		INSERT INTO account_recovery_states (user_id, state, recovery_started_at, post_recovery_until)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id) DO UPDATE
		SET state = EXCLUDED.state,
		    recovery_started_at = EXCLUDED.recovery_started_at,
		    post_recovery_until = EXCLUDED.post_recovery_until
	`, userID, state, startedAt, postUntil)
	require.NoError(t, err)
}

// disablePassword leaves single sign-on as the user's only way to sign in, the
// one case in which a re-authentication proof replaces the password.
func disablePassword(t *testing.T, db *sql.DB, userIDs ...string) {
	t.Helper()
	for _, id := range userIDs {
		_, err := db.Exec(`UPDATE users SET password_login_disabled = TRUE WHERE id = $1`, id)
		require.NoError(t, err)
	}
}

func readCredentialEpoch(t *testing.T, db *sql.DB, userID string) string {
	t.Helper()
	var epoch string
	require.NoError(t, db.QueryRow(`SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&epoch))
	return epoch
}

func TestPasswordChangeHardenedIntegrationStandardHappyPath(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "stdhappy")
	familyID := securityFamily(t, f.ts, user)
	ageLoginFamily(t, f.ts.DB, familyID)

	_, wrapped, salt := testhelpers.E2EETestKeys()
	w := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}, user)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp map[string]interface{}
	testhelpers.ParseJSON(t, w, &resp)
	assert.Equal(t, "Password changed successfully", resp["message"])
	assert.NotEmpty(t, resp["access_token"])
	assert.NotEmpty(t, resp["refresh_token"])

	var state, trigger string
	var snapshotID sql.NullString
	require.NoError(t, f.ts.DB.QueryRow(`
		SELECT state, last_trigger_kind, active_snapshot_id::text
		FROM account_recovery_states WHERE user_id = $1
	`, user.ID).Scan(&state, &trigger, &snapshotID))
	assert.Equal(t, string(accountrecovery.StateRecoveryEligible), state)
	assert.Equal(t, string(accountrecovery.TriggerPasswordChange), trigger)
	assert.True(t, snapshotID.Valid)
	assert.True(t, f.events.hasReason(securityevent.ReasonRecoveryEligibleOpened))
	require.Eventually(t, func() bool { return f.mailer.noticeCount() >= 1 }, 5*time.Second, 10*time.Millisecond)
}

func TestPasswordChangeHardenedIntegrationRiskyDeviceSecondaryBackupEmail(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "riskybackup")
	makeDeviceRisky(t, f.ts.DB, user.ID)
	seedMaturedBackupEmail(t, f.ts.DB, user.ID, "backup-risky@example.test")

	_, wrapped, salt := testhelpers.E2EETestKeys()
	reqBody := map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}

	w1 := f.doJSON(t, http.MethodPost, urlUsersMePassword, reqBody, user)
	require.Equal(t, http.StatusForbidden, w1.Code, w1.Body.String())
	var challengeResp map[string]interface{}
	testhelpers.ParseJSON(t, w1, &challengeResp)
	assert.Equal(t, "secondary_mfa_required", challengeResp["code"])
	chID, ok := challengeResp["secondary_challenge_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, chID)
	assert.Contains(t, challengeResp["secondary_methods"], "backup_email")
	assert.True(t, f.events.hasReason(securityevent.ReasonRiskyDeviceSecondaryMFATriggered))

	// Seed a known OTP hash onto the created challenge so we can test wrong and valid codes.
	validCode := "135790"
	sum := sha256.Sum256([]byte(validCode))
	_, err := f.ts.DB.Exec(`UPDATE account_change_challenges SET code_hash = $1 WHERE id = $2`, sum[:], chID)
	require.NoError(t, err)

	// Wrong code rejected.
	reqBody["secondary_challenge_id"] = chID
	reqBody["secondary_mfa"] = map[string]interface{}{"method": "backup_email", "code": "000000"}
	wWrong := f.doJSON(t, http.MethodPost, urlUsersMePassword, reqBody, user)
	assert.Equal(t, http.StatusForbidden, wWrong.Code, wWrong.Body.String())
	assert.Equal(t, 1, challengeFailedAttempts(t, f.ts.DB, chID), "a refused code must stay counted")

	// Valid code succeeds.
	reqBody["secondary_mfa"] = map[string]interface{}{"method": "backup_email", "code": validCode}
	wOK := f.doJSON(t, http.MethodPost, urlUsersMePassword, reqBody, user)
	assert.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())

	// Reusing the consumed challenge is rejected.
	user2 := securityUser(t, f.ts, "riskybackup_unused")
	makeDeviceRisky(t, f.ts.DB, user2.ID)
	_, w2, s2 := testhelpers.E2EETestKeys()
	wExpired := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:       user2.Password,
		keyNewPassword:           hardenedNewPassword,
		keyWrappedPrivateKey:     w2,
		keyKeyDerivationSalt:     s2,
		"secondary_challenge_id": chID,
		"secondary_mfa":          map[string]interface{}{"method": "backup_email", "code": validCode},
	}, user2)
	assert.Equal(t, http.StatusForbidden, wExpired.Code, wExpired.Body.String())
}

func challengeFailedAttempts(t *testing.T, db *sql.DB, challengeID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT failed_attempts FROM account_change_challenges WHERE id = $1`, challengeID).Scan(&n))
	return n
}

func TestPasswordChangeHardenedIntegrationSecondaryCodeAttemptsAreBounded(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "attemptcap")
	makeDeviceRisky(t, f.ts.DB, user.ID)
	seedMaturedBackupEmail(t, f.ts.DB, user.ID, "backup-attemptcap@example.test")
	epoch := readCredentialEpoch(t, f.ts.DB, user.ID)

	_, wrapped, salt := testhelpers.E2EETestKeys()
	reqBody := map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}
	w := f.doJSON(t, http.MethodPost, urlUsersMePassword, reqBody, user)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var resp map[string]interface{}
	testhelpers.ParseJSON(t, w, &resp)
	chID, ok := resp["secondary_challenge_id"].(string)
	require.True(t, ok)
	sum := sha256.Sum256([]byte("135790"))
	_, err := f.ts.DB.Exec(`UPDATE account_change_challenges SET code_hash = $1 WHERE id = $2`, sum[:], chID)
	require.NoError(t, err)

	reqBody["secondary_challenge_id"] = chID
	reqBody["secondary_mfa"] = map[string]interface{}{"method": "backup_email", "code": "000000"}
	for i := 1; i <= accountrecovery.MaxChallengeFailedAttempts; i++ {
		w = f.doJSON(t, http.MethodPost, urlUsersMePassword, reqBody, user)
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		require.Equal(t, i, challengeFailedAttempts(t, f.ts.DB, chID))
	}

	// The right code no longer works once the attempts are spent.
	reqBody["secondary_mfa"] = map[string]interface{}{"method": "backup_email", "code": "135790"}
	w = f.doJSON(t, http.MethodPost, urlUsersMePassword, reqBody, user)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Equal(t, epoch, readCredentialEpoch(t, f.ts.DB, user.ID), "a refusal must not rotate the credential epoch")
}

func TestPasswordChangeHardenedIntegrationRiskyDeviceExhaustedFailsOpen(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "riskyexhausted")
	makeDeviceRisky(t, f.ts.DB, user.ID)
	// No secondary factors enrolled -> fails open.

	_, wrapped, salt := testhelpers.E2EETestKeys()
	w := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}, user)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, f.events.hasReason(securityevent.ReasonRiskyDeviceSecondaryMFAExhausted))
}

func TestPasswordChangeHardenedIntegrationRecoveryStateGates(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "recstate")
	familyID := securityFamily(t, f.ts, user)
	ageLoginFamily(t, f.ts.DB, familyID)

	// Active post_recovery cooldown -> 403 post_recovery_cooldown.
	future := time.Now().UTC().Add(24 * time.Hour)
	seedRecoveryState(t, f.ts.DB, user.ID, string(accountrecovery.StatePostRecovery), &future)
	_, wrapped, salt := testhelpers.E2EETestKeys()
	wCool := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}, user)
	require.Equal(t, http.StatusForbidden, wCool.Code, wCool.Body.String())
	var coolResp map[string]interface{}
	testhelpers.ParseJSON(t, wCool, &coolResp)
	assert.Equal(t, "post_recovery_cooldown", coolResp["code"])
	assert.NotEmpty(t, coolResp["cooldown_until"])

	// in_recovery -> 409 account_recovery_in_progress.
	seedRecoveryState(t, f.ts.DB, user.ID, string(accountrecovery.StateInRecovery), nil)
	wInRec := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}, user)
	require.Equal(t, http.StatusConflict, wInRec.Code, wInRec.Body.String())
	var inRecResp map[string]interface{}
	testhelpers.ParseJSON(t, wInRec, &inRecResp)
	assert.Equal(t, "account_recovery_in_progress", inRecResp["code"])

	// Expired post_recovery cooldown clears and proceeds -> 200.
	past := time.Now().UTC().Add(-1 * time.Hour)
	seedRecoveryState(t, f.ts.DB, user.ID, string(accountrecovery.StatePostRecovery), &past)
	wOK := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}, user)
	require.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())
}

func TestPasswordChangeHardenedIntegrationForgotSendCode(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "forgotsend")

	// Happy path.
	w1 := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
	require.Equal(t, http.StatusOK, w1.Code, w1.Body.String())
	var sendResp map[string]interface{}
	testhelpers.ParseJSON(t, w1, &sendResp)
	assert.NotEmpty(t, sendResp["challenge_id"])
	assert.NotEmpty(t, sendResp["masked_email"])
	assert.NotEmpty(t, sendResp["expires_at"])

	// Two more succeed (three in total), and the fourth is refused.
	for i := range 2 {
		w := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
		require.Equal(t, http.StatusOK, w.Code, "attempt %d: %s", i+2, w.Body.String())
	}
	wLimit := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
	assert.Equal(t, http.StatusTooManyRequests, wLimit.Code, wLimit.Body.String())

	// post_recovery cooldown blocks send-code.
	userCool := securityUser(t, f.ts, "forgotsendcool")
	future := time.Now().UTC().Add(12 * time.Hour)
	seedRecoveryState(t, f.ts.DB, userCool.ID, string(accountrecovery.StatePostRecovery), &future)
	wCool := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, userCool)
	assert.Equal(t, http.StatusForbidden, wCool.Code, wCool.Body.String())

	// in_recovery blocks send-code.
	userRec := securityUser(t, f.ts, "forgotsendrec")
	seedRecoveryState(t, f.ts.DB, userRec.ID, string(accountrecovery.StateInRecovery), nil)
	wRec := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, userRec)
	assert.Equal(t, http.StatusConflict, wRec.Code, wRec.Body.String())

	// SSO-only user without primary email returns 400.
	userNoEmail := securityUser(t, f.ts, "forgotsendnoemail")
	_, err := f.ts.DB.Exec(`UPDATE users SET email = NULL WHERE id = $1`, userNoEmail.ID)
	require.NoError(t, err)
	wNoEmail := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, userNoEmail)
	assert.Equal(t, http.StatusBadRequest, wNoEmail.Code, wNoEmail.Body.String())
}

func TestPasswordChangeHardenedIntegrationMode2EmailCode(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "mode2email")
	familyID := securityFamily(t, f.ts, user)
	ageLoginFamily(t, f.ts.DB, familyID)

	wSend := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
	require.Equal(t, http.StatusOK, wSend.Code, wSend.Body.String())
	var sendResp map[string]interface{}
	testhelpers.ParseJSON(t, wSend, &sendResp)
	chID, ok := sendResp["challenge_id"].(string)
	require.True(t, ok)
	code := f.mailer.lastCode()
	require.Len(t, code, 6)

	_, wrapped, salt := testhelpers.E2EETestKeys()

	// Wrong code rejected.
	wWrong := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"supplemental_mfa": map[string]interface{}{
			"method":       "email_code",
			"challenge_id": chID,
			"code":         "999999",
		},
	}, user)
	assert.Equal(t, http.StatusForbidden, wWrong.Code, wWrong.Body.String())
	assert.Equal(t, 1, challengeFailedAttempts(t, f.ts.DB, chID), "a refused code must stay counted")

	// Invalid challenge ID rejected.
	wBadCh := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"supplemental_mfa": map[string]interface{}{
			"method":       "email_code",
			"challenge_id": "not-a-uuid",
			"code":         code,
		},
	}, user)
	assert.Equal(t, http.StatusForbidden, wBadCh.Code, wBadCh.Body.String())

	// Valid code succeeds.
	wOK := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"supplemental_mfa": map[string]interface{}{
			"method":       "email_code",
			"challenge_id": chID,
			"code":         code,
		},
	}, user)
	require.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())

	var trigger string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT last_trigger_kind FROM account_recovery_states WHERE user_id = $1`, user.ID).Scan(&trigger))
	assert.Equal(t, string(accountrecovery.TriggerForgotPasswordChange), trigger)
}

func TestPasswordChangeHardenedIntegrationMode2TOTPAndSameFamilyRejection(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "mode2totp")
	familyID := securityFamily(t, f.ts, user)
	ageLoginFamily(t, f.ts.DB, familyID)

	_, err := f.ts.DB.Exec(`UPDATE users SET mfa_enabled = true, mfa_methods = $2 WHERE id = $1`, user.ID, pq.Array([]string{"webauthn", "totp"}))
	require.NoError(t, err)

	// Same factor family rejected (primary=totp, supplemental=totp).
	f.secMFA.verifyFn = func(_ context.Context, _ *sql.Tx, _ string, purpose stepup.Purpose, _ string) (bool, string, error) {
		if purpose == stepup.PurposePasswordChange {
			return true, "totp", nil
		}
		return true, "totp", nil
	}
	_, wrapped, salt := testhelpers.E2EETestKeys()
	wSame := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"mfa_code":           "111111",
		"supplemental_mfa": map[string]interface{}{
			"method": "totp",
			"code":   "222222",
		},
	}, user)
	assert.Equal(t, http.StatusForbidden, wSame.Code, wSame.Body.String())
	assert.Contains(t, wSame.Body.String(), "different factor family")

	// Distinct factor families succeed (primary=webauthn, supplemental=totp).
	f.secMFA.verifyFn = func(_ context.Context, _ *sql.Tx, _ string, purpose stepup.Purpose, _ string) (bool, string, error) {
		if purpose == stepup.PurposePasswordChange {
			return true, "webauthn", nil
		}
		return true, "totp", nil
	}
	wOK := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"mfa_code":           "webauthn-proof",
		"supplemental_mfa": map[string]interface{}{
			"method": "totp",
			"code":   "222222",
		},
	}, user)
	require.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())
}

func TestPasswordChangeHardenedIntegrationMode3E2EEReset(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "mode3reset")
	familyID := securityFamily(t, f.ts, user)
	ageLoginFamily(t, f.ts.DB, familyID)
	seedSyncDomainRow(t, f.ts, "user_preferences", user.ID, prefsOldCiphertext, 1)

	pubKey, wrapped, salt := testhelpers.E2EETestKeys()

	// Invalid reset payload rejected (400).
	wInvalid := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:          hardenedNewPassword,
		keyWrappedPrivateKey:    wrapped,
		keyKeyDerivationSalt:    salt,
		"forgot_password":       true,
		"e2ee_reset":            true,
		"acknowledge_data_loss": true,
		"public_key":            "!!!not-base64!!!",
		"supplemental_mfa": map[string]interface{}{
			"method":           "sso_reauth",
			"sso_reauth_token": "unused",
		},
	}, user)
	assert.Equal(t, http.StatusBadRequest, wInvalid.Code, wInvalid.Body.String())

	// Happy path with SSO reauth proof.
	disablePassword(t, f.ts.DB, user.ID)
	token, err := accountrecovery.MintSSOReauthProof(context.Background(), f.ts.DB, accountrecovery.MintSSOReauthInput{
		UserID:          user.ID,
		Provider:        "google",
		Purpose:         accountrecovery.SSOReauthPurposePasswordChange,
		CredentialEpoch: readCredentialEpoch(t, f.ts.DB, user.ID),
		LoginFamilyID:   familyID,
	})
	require.NoError(t, err)

	wOK := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:          hardenedNewPassword,
		keyWrappedPrivateKey:    wrapped,
		keyKeyDerivationSalt:    salt,
		"forgot_password":       true,
		"e2ee_reset":            true,
		"acknowledge_data_loss": true,
		"public_key":            pubKey,
		"supplemental_mfa": map[string]interface{}{
			"method":           "sso_reauth",
			"sso_reauth_token": token,
		},
	}, user)
	require.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())

	// Stale sync domain rows cleared.
	_, _, exists := readSyncDomainRow(t, f.ts, "user_preferences", user.ID)
	assert.False(t, exists)

	var trigger string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT last_trigger_kind FROM account_recovery_states WHERE user_id = $1`, user.ID).Scan(&trigger))
	assert.Equal(t, string(accountrecovery.TriggerForgotPasswordReset), trigger)

	// Authority-bound key returns 409 authority_key_bound.
	boundUser := securityUser(t, f.ts, "mode3bound")
	boundFam := securityFamily(t, f.ts, boundUser)
	ageLoginFamily(t, f.ts.DB, boundFam)
	kbBind(t, boundUser.ID, keystatus.Active)

	wBound := f.doJSON(t, http.MethodPost, urlUsersMePassword, map[string]interface{}{
		keyNewPassword:          hardenedNewPassword,
		keyWrappedPrivateKey:    wrapped,
		keyKeyDerivationSalt:    salt,
		"forgot_password":       true,
		"e2ee_reset":            true,
		"acknowledge_data_loss": true,
		"public_key":            pubKey,
		"supplemental_mfa": map[string]interface{}{
			"method":           "sso_reauth",
			"sso_reauth_token": "unused",
		},
	}, boundUser)
	require.Equal(t, http.StatusConflict, wBound.Code, wBound.Body.String())
	assert.Contains(t, wBound.Body.String(), "authority_key_bound")
}

func TestPasswordChangeHardenedIntegrationSSOReauthProofSingleUse(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "ssoreauth")
	familyID := securityFamily(t, f.ts, user)
	ageLoginFamily(t, f.ts.DB, familyID)

	token, err := accountrecovery.MintSSOReauthProof(context.Background(), f.ts.DB, accountrecovery.MintSSOReauthInput{
		UserID:          user.ID,
		Provider:        "apple",
		Purpose:         accountrecovery.SSOReauthPurposePasswordChange,
		CredentialEpoch: readCredentialEpoch(t, f.ts.DB, user.ID),
		LoginFamilyID:   familyID,
	})
	require.NoError(t, err)

	_, wrapped, salt := testhelpers.E2EETestKeys()
	req := map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"supplemental_mfa": map[string]interface{}{
			"method":           "sso_reauth",
			"sso_reauth_token": token,
		},
	}

	// An account that still signs in with a password has no use for the proof.
	wPassword := f.doJSON(t, http.MethodPost, urlUsersMePassword, req, user)
	require.Equal(t, http.StatusForbidden, wPassword.Code, wPassword.Body.String())
	assert.Contains(t, wPassword.Body.String(), "sso_reauth_not_allowed")
	disablePassword(t, f.ts.DB, user.ID)

	// First use succeeds.
	wOK := f.doJSON(t, http.MethodPost, urlUsersMePassword, req, user)
	require.Equal(t, http.StatusOK, wOK.Code, wOK.Body.String())

	// Replay fails with 403.
	user2 := securityUser(t, f.ts, "ssoreauth2")
	fam2 := securityFamily(t, f.ts, user2)
	ageLoginFamily(t, f.ts.DB, fam2)
	disablePassword(t, f.ts.DB, user2.ID)
	wReplay := f.doJSON(t, http.MethodPost, urlUsersMePassword, req, user2)
	assert.Equal(t, http.StatusForbidden, wReplay.Code, wReplay.Body.String())
}

// A split account keeps its credential rules on the forgot-password paths: an
// old app is refused before the code is spent, and the snapshot keeps the
// descriptor without which the old hash is of no use.
func TestPasswordChangeHardenedIntegrationForgotSplitAccount(t *testing.T) {
	for name, reset := range map[string]bool{"rewrap": false, "e2ee reset": true} {
		t.Run(name, func(t *testing.T) {
			f := newHardenedFixture(t)
			user := securityUser(t, f.ts, "forgotsplit")
			ageLoginFamily(t, f.ts.DB, securityFamily(t, f.ts, user))
			old := f.ts.NewSplitCredential(t, 1)
			f.ts.SplitAccount(t, user.ID, old)

			wSend := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
			require.Equal(t, http.StatusOK, wSend.Code, wSend.Body.String())
			var sent struct {
				ChallengeID string `json:"challenge_id"`
			}
			testhelpers.ParseJSON(t, wSend, &sent)

			pubKey, wrapped, salt := testhelpers.E2EETestKeys()
			body := map[string]interface{}{
				keyNewPassword:       hardenedNewPassword,
				keyWrappedPrivateKey: wrapped,
				keyKeyDerivationSalt: salt,
				"forgot_password":    true,
				"supplemental_mfa": map[string]interface{}{
					"method": "email_code", "challenge_id": sent.ChallengeID, "code": f.mailer.lastCode(),
				},
			}
			if reset {
				body["e2ee_reset"], body["acknowledge_data_loss"], body["public_key"] = true, true, pubKey
			}
			w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
			require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "client_update_required")
			assert.Equal(t, old.String(), f.ts.CredentialState(t, user.ID).Descriptor)

			next := f.ts.NewSplitCredential(t, 2)
			body[keyNewPassword] = next.Auth // pragma: allowlist secret
			body[keyKeyDerivationSalt] = base64.StdEncoding.EncodeToString(next.Salt[:])
			body["key_derivation_alg"] = splitcredential.Protocol
			body["credential_descriptor"] = next.String()
			body["account_key_generation"] = f.ts.CredentialState(t, user.ID).AccountKeyGeneration
			w = f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, next.String(), f.ts.CredentialState(t, user.ID).Descriptor)
			assert.True(t, f.ts.PasswordMatches(t, user.ID, next.Auth))

			var kept string
			require.NoError(t, f.ts.DB.QueryRow(
				`SELECT old_credential_descriptor FROM account_recovery_snapshots WHERE user_id = $1`, user.ID).Scan(&kept))
			assert.Equal(t, old.String(), kept)
		})
	}
}
