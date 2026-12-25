package mfa

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhoneFactorChangesContractEnrollmentEmailProofIsCallerBound(t *testing.T) {
	mini := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	h := &Handler{redis: rdb, log: logger.New("test")}
	ctx := context.Background()
	const userID, sessionID, epoch, enrollmentID = "proof-user", "proof-session", "proof-epoch", "proof-enrollment"

	t.Run("missing code and proof are refused", func(t *testing.T) {
		_, _, err := h.loadEnrollmentEmailProof(ctx, userID, sessionID, epoch, enrollmentID, "")
		require.ErrorIs(t, err, ErrPhoneMFAInvalid)
		_, _, err = h.loadEnrollmentEmailProof(ctx, userID, sessionID, epoch, enrollmentID, "123456")
		require.ErrorIs(t, err, ErrPhoneMFAInvalid)
	})

	proof := phoneEnrollmentEmailProof{Code: "123456", UserID: userID, SessionID: sessionID, CredentialEpoch: epoch, EmailFingerprint: "fingerprint"}
	encoded, err := json.Marshal(proof)
	require.NoError(t, err)
	require.NoError(t, rdb.Set(ctx, phoneEnrollmentEmailProofKey(userID, enrollmentID), encoded, time.Minute).Err())

	t.Run("matching owner session epoch and code load exactly stored proof", func(t *testing.T) {
		got, raw, err := h.loadEnrollmentEmailProof(ctx, userID, sessionID, epoch, enrollmentID, proof.Code)
		require.NoError(t, err)
		assert.Equal(t, proof, got)
		assert.Equal(t, string(encoded), raw)
	})

	t.Run("another session or code cannot consume the proof", func(t *testing.T) {
		for _, tc := range []struct{ session, code string }{{"other-session", proof.Code}, {sessionID, "654321"}} {
			_, _, err := h.loadEnrollmentEmailProof(ctx, userID, tc.session, epoch, enrollmentID, tc.code)
			require.ErrorIs(t, err, ErrPhoneMFAInvalid)
		}
	})
}

func TestPhoneFactorChangesContractOperationErrorsKeepPublicClassification(t *testing.T) {
	h := &Handler{log: logger.New("test")}
	for _, tc := range []struct {
		name string
		err  error
		want int
		body string
		wait string
	}{
		{"unavailable", ErrPhoneMFAUnavailable, http.StatusServiceUnavailable, "temporarily unavailable", ""},
		{"uncertain", ErrPhoneMFAUncertain, http.StatusServiceUnavailable, "temporarily unavailable", ""},
		{"conflict", ErrPhoneMFAConflict, http.StatusConflict, "already in progress", ""},
		{"cooldown", phoneRetryDelay(9), http.StatusTooManyRequests, "Please wait", "9"},
		{"invalid", ErrPhoneMFAInvalid, http.StatusForbidden, "could not be completed", ""},
		{"backend", errors.New("database unavailable"), http.StatusInternalServerError, "operation failed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, w := iuGinContext(http.MethodPost, "/mfa/phone", "", "user", "")
			require.True(t, h.writePhoneOperationError(c, tc.err))
			assert.Equal(t, tc.want, w.Code)
			assert.Contains(t, w.Body.String(), tc.body)
			assert.Equal(t, tc.wait, w.Header().Get("Retry-After"))
		})
	}
}

func TestPhoneErrorWritersReportProviderRefusals(t *testing.T) {
	h := &Handler{log: logger.New("test")}
	for name, write := range map[string]func(*gin.Context, error){
		"settings":  func(c *gin.Context, err error) { h.writePhoneOperationError(c, err) },
		"challenge": h.writePhoneChallengeStartError,
	} {
		for _, tc := range []struct {
			reason phoneverify.Reason
			status int
			wait   string
		}{
			{phoneverify.ReasonOptedOut, http.StatusUnprocessableEntity, ""},
			{phoneverify.ReasonRateLimited, http.StatusTooManyRequests, "30"},
		} {
			t.Run(name+" "+string(tc.reason), func(t *testing.T) {
				c, w := iuGinContext(http.MethodPost, "/mfa/phone", "", "user", "")
				write(c, &phoneverify.Rejection{Reason: tc.reason, Code: 1})
				assert.Equal(t, tc.status, w.Code)
				assert.JSONEq(t, `{"error":"The verification code could not be sent","code":"`+string(tc.reason)+`"}`, w.Body.String())
				assert.Equal(t, tc.wait, w.Header().Get("Retry-After"))
			})
		}
	}
}

func TestPhoneFactorChangesContractEmailProofRechecksHardenedStateInTransaction(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	phone := &PhoneOperations{phone: config.PhoneMFAConfig{DestinationHMACKey: strings.Repeat("k", 32)}}
	userID := testdb.CreateUser(t, db).String()
	h := &Handler{db: db, log: logger.New("test")}
	ctx := context.Background()

	t.Run("policy becoming hardened invalidates a proof that was not required", func(t *testing.T) {
		require.NoError(t, db.QueryRow(`UPDATE users SET recovery_hardened=TRUE,email='hardened@example.test' WHERE id=$1 RETURNING id`, userID).Scan(new(string)))
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		err = h.verifyEnrollmentEmailProofTx(ctx, tx, phone, userID, "", false, phoneEnrollmentEmailProof{})
		require.ErrorIs(t, err, ErrPhoneMFAInvalid)
	})

	t.Run("matching hardened email fingerprint remains valid", func(t *testing.T) {
		fingerprint, err := phone.RecoveryEmailFingerprint("hardened@example.test")
		require.NoError(t, err)
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		require.NoError(t, h.verifyEnrollmentEmailProofTx(ctx, tx, phone, userID, "", true, phoneEnrollmentEmailProof{EmailFingerprint: fingerprint}))
	})

	t.Run("changed email invalidates an old proof", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		err = h.verifyEnrollmentEmailProofTx(ctx, tx, phone, userID, "", true, phoneEnrollmentEmailProof{EmailFingerprint: "stale"})
		require.ErrorIs(t, err, ErrPhoneMFAInvalid)
	})
}
