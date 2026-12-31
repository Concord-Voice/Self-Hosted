package mfa

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMinimalMFAHandler(rdb *redis.Client) *Handler {
	log := logger.New("error")
	return NewHandler(nil, rdb, log, nil, "test-secret", nil, "test")
}

func newTestGinCtx(method, path, body, userID string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	if userID != "" {
		c.Set("user_id", userID)
	}
	return c, w
}

func TestPrimaryEmailHardened_PhoneSecondaryMFAWiring(t *testing.T) {
	assert.Equal(t, PhoneOperationPurpose("secondary_mfa"), PhonePurposeSecondaryMFA)

	h := newMinimalMFAHandler(nil)
	assert.False(t, h.HasAccountRecovery())
	svc := accountrecovery.NewService(nil, "https://example.test/recovery", nil)
	h.SetAccountRecovery(svc)
	assert.True(t, h.HasAccountRecovery())

	h.SetInstanceType("self-hosted")
	assert.Equal(t, "self-hosted", h.instanceType)

	// Without phone ops, CheckPhoneSecondaryMFA fails closed and PhoneSecondaryOffer returns nil, nil.
	ok, err := h.CheckPhoneSecondaryMFA(context.Background(), uuid.NewString(), uuid.NewString(), "", "123456")
	assert.False(t, ok)
	assert.ErrorIs(t, err, ErrPhoneMFAUnavailable)

	offer, err := h.PhoneSecondaryOffer(context.Background(), uuid.NewString())
	assert.NoError(t, err)
	assert.Nil(t, offer)
}

func TestPrimaryEmailHardened_VerifyCodeWithMethodTxValidation(t *testing.T) {
	h := newMinimalMFAHandler(nil)

	ok, method, err := h.VerifyCodeWithMethodTx(context.Background(), nil, uuid.NewString(), stepup.PurposePrimaryEmailChange, "123456")
	assert.False(t, ok)
	assert.Empty(t, method)
	require.Error(t, err)

	ok, method, err = h.VerifyCodeWithMethodTx(context.Background(), nil, uuid.NewString(), stepup.Purpose("invalid"), "123456")
	assert.False(t, ok)
	assert.Empty(t, method)
	require.Error(t, err)
}

func TestPrimaryEmailHardened_HandleRecoveryStateErr(t *testing.T) {
	h := newMinimalMFAHandler(nil)

	t.Run("nil error returns false", func(t *testing.T) {
		c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
		assert.False(t, h.handleRecoveryStateErr(c, nil))
		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("post_recovery cooldown returns 403 with code and cooldown_until", func(t *testing.T) {
		until := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
		c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
		handled := h.handleRecoveryStateErr(c, &accountrecovery.PostRecoveryCooldownError{Until: until})
		assert.True(t, handled)
		assert.Equal(t, http.StatusForbidden, w.Code)

		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "post_recovery_cooldown", body["code"])
		assert.Equal(t, until.Format(time.RFC3339), body["cooldown_until"])
	})

	t.Run("in_recovery returns 409 with account_recovery_in_progress", func(t *testing.T) {
		c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
		handled := h.handleRecoveryStateErr(c, accountrecovery.ErrRecoveryInProgress)
		assert.True(t, handled)
		assert.Equal(t, http.StatusConflict, w.Code)

		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		assert.Equal(t, "account_recovery_in_progress", body["code"])
	})
}

func TestPrimaryEmailHardened_IssueBudgetFailClosedAndLimit(t *testing.T) {
	ctx := context.Background()

	// Nil Redis fails closed with 503.
	hNil := newMinimalMFAHandler(nil)
	_, ok, status, _ := hNil.chargeEmailChangeIssueBudget(ctx, "user@example.test")
	assert.False(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, status)

	// MiniRedis enforces max 5 / 15m per normalized target address.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	h := newMinimalMFAHandler(rdb)
	var lastKey string
	for i := 0; i < emailChangeIssueLimit; i++ {
		key, ok, status, _ := h.chargeEmailChangeIssueBudget(ctx, "target@example.test")
		assert.True(t, ok, "attempt %d should succeed", i+1)
		assert.Zero(t, status)
		lastKey = key
	}

	_, ok, status, _ = h.chargeEmailChangeIssueBudget(ctx, "target@example.test")
	assert.False(t, ok)
	assert.Equal(t, http.StatusTooManyRequests, status)

	// Refund brings count back down by 1.
	h.refundEmailChangeIssueBudget(ctx, lastKey)
	_, ok, status, _ = h.chargeEmailChangeIssueBudget(ctx, "target@example.test")
	assert.True(t, ok)
	assert.Zero(t, status)
}

// A user ID alone is not a verified session, so nothing can be bound to it.
func TestPrimaryEmailHardened_RoutesNeedAVerifiedSession(t *testing.T) {
	h := newMinimalMFAHandler(nil)
	h.SetAccountRecovery(accountrecovery.NewService(nil, "", nil))
	for name, handler := range map[string]gin.HandlerFunc{
		"send":  h.SendAccountChangeSecondaryMFA,
		"begin": h.ChangePrimaryEmailBegin,
	} {
		t.Run(name, func(t *testing.T) {
			c, w := newTestGinCtx(http.MethodPost, "/", `{}`, uuid.NewString())
			handler(c)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
		})
	}
}

func TestPrimaryEmailHardened_WriteChallengeSendErr(t *testing.T) {
	h := newMinimalMFAHandler(nil)

	cases := []struct {
		name string
		err  error
		want int
	}{
		{"send limit", accountrecovery.ErrChallengeSendLimit, http.StatusTooManyRequests},
		{"send cooldown", accountrecovery.ErrChallengeSendCooldown, http.StatusTooManyRequests},
		{"consumed", accountrecovery.ErrChallengeConsumed, http.StatusForbidden},
		{"exhausted", accountrecovery.ErrChallengeExhausted, http.StatusForbidden},
		{"expired", accountrecovery.ErrChallengeExpired, http.StatusForbidden},
		{"unknown", errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, w := newTestGinCtx(http.MethodPost, "/", "", uuid.NewString())
			h.writeChallengeSendErr(c, tc.err)
			assert.Equal(t, tc.want, w.Code)
		})
	}
}

func TestPrimaryEmailHardened_VerifyCodeWithMethodAndSecondaryOptionsDB(t *testing.T) {
	db := iuNewTestDB(t)
	kr := iuKeyring(t)
	rdb := iuNewTestRedis(t)
	h := sfWebAuthnHandler(t, db, rdb, kr)
	ctx := context.Background()

	userID := iuCreateUser(t, db, iuPassword)
	secret := iuEnrollTOTP(t, db, kr, userID)

	// Insert one mature, one immature, and one contested backup email.
	matureEmail := "m-" + uuid.NewString()[:8] + "@example.test"
	_, err := db.Exec(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at, matures_at)
		VALUES ($1, $2, $2, $2, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '1 hour')
	`, userID, matureEmail)
	require.NoError(t, err)

	immatureEmail := "i-" + uuid.NewString()[:8] + "@example.test"
	_, err = db.Exec(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at)
		VALUES ($1, $2, $2, $2, NOW())
	`, userID, immatureEmail)
	require.NoError(t, err)

	contestedEmail := "c-" + uuid.NewString()[:8] + "@example.test"
	_, err = db.Exec(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at, matures_at, maturity_contested_at)
		VALUES ($1, $2, $2, $2, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '1 hour', NOW())
	`, userID, contestedEmail)
	require.NoError(t, err)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	avail := h.SecondaryFactorAvailability()
	assert.False(t, avail.Email, "without an email service no address can be a factor")
	assert.False(t, avail.Phone)
	factors, err := accountrecovery.LoadSecondaryFactorsTx(ctx, tx, userID, accountrecovery.FactorAvailability{Email: true})
	require.NoError(t, err)
	assert.False(t, factors.Enrolled.TOTPConfirmed, "an authenticator added just now cannot answer a challenge")
	assert.Equal(t, []string{"totp"}, factors.Maturing)
	assert.True(t, factors.Enrolled.BackupEmail)
	require.Len(t, factors.BackupEmails, 1, "only mature uncontested verified backup emails are offered")

	// VerifyCodeWithMethodTx accepts a valid TOTP code and labels it "totp".
	code, err := totp.GenerateCode(secret, time.Now())
	require.NoError(t, err)
	verified, method, err := h.VerifyCodeWithMethodTx(ctx, tx, userID, stepup.PurposePrimaryEmailChange, code)
	require.NoError(t, err)
	assert.True(t, verified)
	assert.Equal(t, "totp", method)

	// Invalid code returns false with empty method.
	verified, method, err = h.VerifyCodeWithMethodTx(ctx, tx, userID, stepup.PurposePrimaryEmailChange, "000000")
	require.NoError(t, err)
	assert.False(t, verified)
	assert.Empty(t, method)
}

// secondaryMFAFixture is a user with an authenticator and the session its
// challenges are bound to.
type secondaryMFAFixture struct {
	h       *Handler
	userID  string
	secret  string
	session changeSession
}

func newSecondaryMFAFixture(t *testing.T) *secondaryMFAFixture {
	t.Helper()
	db, kr := iuNewTestDB(t), iuKeyring(t)
	userID := iuCreateUser(t, db, iuPassword)
	return &secondaryMFAFixture{
		h: sfWebAuthnHandler(t, db, iuNewTestRedis(t), kr), userID: userID, secret: iuEnrollTOTP(t, db, kr, userID),
		session: changeSession{familyID: uuid.NewString(), sessionID: uuid.NewString()},
	}
}

func (f *secondaryMFAFixture) matureTOTP(t *testing.T) {
	t.Helper()
	_, err := f.h.db.Exec(`UPDATE user_mfa_totp SET matures_at = NOW() - INTERVAL '1 hour' WHERE user_id = $1`, f.userID)
	require.NoError(t, err)
}

func (f *secondaryMFAFixture) challenge(t *testing.T, primary string, codeHash []byte, methods ...string) string {
	t.Helper()
	tx, err := f.h.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	ch, err := accountrecovery.CreateChallengeTx(context.Background(), tx, accountrecovery.CreateChallengeInput{
		UserID: f.userID, ActionKind: accountrecovery.ActionEmailChangeSecondary, LoginFamilyID: f.session.familyID,
		CredentialEpoch: f.session.epoch, TargetEmailNorm: "target@example.test", PrimaryMethod: primary,
		AllowedSecondaryMethods: methods, CodeHash: codeHash, PrimaryVerified: true,
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	return ch.ID
}

// verify answers one attempt in its own transaction: a refusal commits its
// count, and anything else is left to the caller.
func (f *secondaryMFAFixture) verify(t *testing.T, in primaryEmailChangeAuthInput) *stepup.Error {
	t.Helper()
	ctx := context.Background()
	tx, err := f.h.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, accountrecovery.MarkFactorsTx(ctx, tx))
	if e := f.h.verifyEmailChangeSecondaryMFATx(ctx, tx, in); e != nil {
		return e
	}
	require.NoError(t, tx.Commit())
	return nil
}

func (f *secondaryMFAFixture) input(challengeID, method, code string) primaryEmailChangeAuthInput {
	return primaryEmailChangeAuthInput{
		userID: f.userID, session: f.session, norm: "target@example.test",
		req: primaryEmailChangeReq{SecondaryChallengeID: challengeID, SecondaryMFA: &secondaryMFAInput{Method: method, Code: code}},
	}
}

func (f *secondaryMFAFixture) failedAttempts(t *testing.T, id string) (n int) {
	t.Helper()
	require.NoError(t, f.h.db.QueryRow(`SELECT failed_attempts FROM account_change_challenges WHERE id = $1`, id).Scan(&n))
	return n
}

func requireSecondaryStatus(t *testing.T, want int, e *stepup.Error) {
	t.Helper()
	require.NotNil(t, e)
	assert.Equal(t, want, e.Status, "%+v", e.Body)
}

func TestPrimaryEmailHardened_SecondaryTOTP(t *testing.T) {
	f := newSecondaryMFAFixture(t)
	id := f.challenge(t, "webauthn", nil, "totp")
	code, err := totp.GenerateCode(f.secret, time.Now())
	require.NoError(t, err)

	requireSecondaryStatus(t, http.StatusBadRequest, f.verify(t, f.input("not-a-uuid", "totp", code)))
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "webauthn", code)))

	// The challenge serves only the address, session and epoch it was issued for.
	for name, change := range map[string]func(*primaryEmailChangeAuthInput){
		"address": func(in *primaryEmailChangeAuthInput) { in.norm = "other@example.test" },
		"family":  func(in *primaryEmailChangeAuthInput) { in.session.familyID = uuid.NewString() },
		"epoch":   func(in *primaryEmailChangeAuthInput) { in.session.epoch = uuid.NewString() },
		"user":    func(in *primaryEmailChangeAuthInput) { in.userID = uuid.NewString() },
	} {
		t.Run("other "+name, func(t *testing.T) {
			in := f.input(id, "totp", code)
			change(&in)
			requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, in))
		})
	}
	assert.Zero(t, f.failedAttempts(t, id), "a request that is not the challenge's own must not spend its attempts")

	// A right code from an authenticator that has not matured is refused.
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "totp", code)))
	assert.Equal(t, 1, f.failedAttempts(t, id))

	f.matureTOTP(t)
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "totp", "000000")))
	assert.Equal(t, 2, f.failedAttempts(t, id), "a refused code must stay counted")
	require.Nil(t, f.verify(t, f.input(id, "totp", code)))
	next, err := totp.GenerateCode(f.secret, time.Now().Add(30*time.Second))
	require.NoError(t, err)
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "totp", next)))
}

// The label the caller sends does not count: a code from the factor that
// already served as the primary one is refused under any other name, and it is
// given back because nothing was changed with it.
func TestPrimaryEmailHardened_SecondaryRefusesThePrimaryFactor(t *testing.T) {
	f := newSecondaryMFAFixture(t)
	f.matureTOTP(t)
	code, err := totp.GenerateCode(f.secret, time.Now())
	require.NoError(t, err)
	id := f.challenge(t, "totp", nil, "webauthn")
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "webauthn", code)))
	assert.Equal(t, 1, f.failedAttempts(t, id))

	require.Nil(t, f.verify(t, f.input(f.challenge(t, "webauthn", nil, "totp"), "totp", code)))
}

func TestPrimaryEmailHardened_SecondaryBackupEmailCodeAttemptsAreBounded(t *testing.T) {
	f := newSecondaryMFAFixture(t)
	id := f.challenge(t, "password", hashCodeSHA256Bytes("654321"), "backup_email", "phone")
	requireSecondaryStatus(t, http.StatusBadRequest, f.verify(t, f.input(id, "backup_email", "12")))
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "phone", "654321")))
	for range accountrecovery.MaxChallengeFailedAttempts - 1 {
		requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "backup_email", "000000")))
	}
	assert.Equal(t, accountrecovery.MaxChallengeFailedAttempts, f.failedAttempts(t, id))
	requireSecondaryStatus(t, http.StatusForbidden, f.verify(t, f.input(id, "backup_email", "654321")))
}
