package mfa_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func recoveryPolicyEngine(t *testing.T, ts *testhelpers.TestServer, provider phoneverify.Provider, allow func(mfa.PhonePolicyRequest) bool, seen *[]mfa.PhonePolicyRequest) *mfa.PhoneOperations {
	t.Helper()
	return policyReplica(t, ts, provider, mfa.PhonePolicy{
		Required: true,
		Allow: func(_ context.Context, _ *sql.Tx, request mfa.PhonePolicyRequest) (bool, error) {
			*seen = append(*seen, request)
			return allow(request), nil
		},
	})
}

// verifyRecoveryWithPolicy mounts the real MFA verifier with the policy-aware
// operations service. The fixture's default router deliberately uses its
// ordinary service, so this is the consumer boundary for #700's policy tests.
func verifyRecoveryWithPolicy(t *testing.T, ts *testhelpers.TestServer, operations *mfa.PhoneOperations, challenge string) (*httptest.ResponseRecorder, *mfa.Handler) {
	t.Helper()
	keyring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
	require.NoError(t, err)
	handler := mfa.NewHandler(ts.DB, ts.Redis, logger.NewWithWriter(io.Discard), keyring, testhelpers.TestJWTSecret, nil, "test")
	handler.SetPhoneOperations(operations)
	authHandler := auth.NewHandler(ts.DB, ts.Redis, logger.NewWithWriter(io.Discard), testhelpers.TestJWTSecret, nil)
	authHandler.SetMFAChecker(handler)
	handler.SetRecoveryCompleter(authHandler)
	router := gin.New()
	router.POST(phoneRecoveryMFAVerifyPath, handler.Verify)
	payload, err := json.Marshal(map[string]string{
		"mfa_challenge_token": challenge,
		"method":              "sms",
		"code":                phoneRecoveryTestCode,
	})
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, bytes.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response, handler
}

func TestPhoneRecoveryPolicyRevocationBlocksCachedAndFreshProofRecording(t *testing.T) {
	t.Run("revoked cached approval cannot record recovery proof", func(t *testing.T) {
		ts, provider, user, _, challenge := interruptedPhoneRecovery(t, "SET operation_id = $1::uuid, phone_proved_at", false)
		var seen []mfa.PhonePolicyRequest
		engine := recoveryPolicyEngine(t, ts, provider, func(mfa.PhonePolicyRequest) bool { return false }, &seen)
		_, beforeChecks := provider.callCounts()

		response, _ := verifyRecoveryWithPolicy(t, ts, engine, challenge)
		assert.NotEqual(t, http.StatusOK, response.Code, response.Body.String())
		assert.NotContains(t, response.Body.String(), "recovery_token")
		_, afterChecks := provider.callCounts()
		assert.Equal(t, beforeChecks, afterChecks, "a cached approval must not call the provider again")
		require.Len(t, seen, 1)
		assert.Equal(t, mfa.PhonePolicyUse, seen[0].Phase)
		assert.NotEmpty(t, seen[0].OperationID)

		claims, err := mfa.ValidateChallengeToken(challenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
		require.NoError(t, err)
		var state string
		var recorded bool
		require.NoError(t, ts.DB.QueryRow(`SELECT o.state, r.phone_proved_at IS NOT NULL
			FROM phone_mfa_operations o JOIN mfa_recovery_phone_proofs r ON r.recovery_jti=o.challenge_jti
			WHERE o.user_id=$1 AND o.challenge_jti=$2`, user.ID, claims.ID).Scan(&state, &recorded))
		assert.Equal(t, "approved", state)
		assert.False(t, recorded)
	})

	t.Run("revocation after provider approval cannot record recovery proof", func(t *testing.T) {
		ts, provider, user, _, challenge := phoneRecoveryFixture(t, nil)
		sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
			"mfa_challenge_token": challenge, "route": "text",
		}, nil)
		require.Equal(t, http.StatusAccepted, sent.Code)
		var seen []mfa.PhonePolicyRequest
		engine := recoveryPolicyEngine(t, ts, provider, func(request mfa.PhonePolicyRequest) bool {
			return request.Phase != mfa.PhonePolicyUse
		}, &seen)

		response, _ := verifyRecoveryWithPolicy(t, ts, engine, challenge)
		assert.NotEqual(t, http.StatusOK, response.Code, response.Body.String())
		assert.NotContains(t, response.Body.String(), "recovery_token")
		assert.Contains(t, policyPhases(seen), mfa.PhonePolicyCheck)
		assert.Contains(t, policyPhases(seen), mfa.PhonePolicyApprove)
		assert.Contains(t, policyPhases(seen), mfa.PhonePolicyUse)

		claims, err := mfa.ValidateChallengeToken(challenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
		require.NoError(t, err)
		var state string
		var recorded bool
		require.NoError(t, ts.DB.QueryRow(`SELECT o.state, r.phone_proved_at IS NOT NULL
			FROM phone_mfa_operations o JOIN mfa_recovery_phone_proofs r ON r.recovery_jti=o.challenge_jti
			WHERE o.user_id=$1 AND o.challenge_jti=$2`, user.ID, claims.ID).Scan(&state, &recorded))
		assert.Equal(t, "approved", state)
		assert.False(t, recorded, "post-check revocation must fence the recording transaction")
	})
}

func TestPhoneRecoveryPolicyDeniesIssuanceAfterRecording(t *testing.T) {
	ts, provider, user, _, challenge := phoneRecoveryFixture(t, nil)
	sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code)
	var seen []mfa.PhonePolicyRequest
	uses := 0
	engine := recoveryPolicyEngine(t, ts, provider, func(r mfa.PhonePolicyRequest) bool {
		if r.Phase == mfa.PhonePolicyUse {
			uses++
		}
		return uses < 2
	}, &seen)
	response, _ := verifyRecoveryWithPolicy(t, ts, engine, challenge)
	require.Equal(t, 2, uses)
	assert.NotEqual(t, http.StatusOK, response.Code)
	assert.NotContains(t, response.Body.String(), "recovery_token")
	var recorded, consumed bool
	require.NoError(t, ts.DB.QueryRow(`SELECT phone_proved_at IS NOT NULL,consumed_at IS NOT NULL
  FROM mfa_recovery_phone_proofs WHERE user_id=$1`, user.ID).Scan(&recorded, &consumed))
	assert.True(t, recorded)
	assert.False(t, consumed)
}

func TestPhoneRecoveryPolicyAllowsIssuanceButRechecksConsumedProofUse(t *testing.T) {
	ts, provider, _, _, challenge := phoneRecoveryFixture(t, nil)
	sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code)
	allowed := true
	var seen []mfa.PhonePolicyRequest
	engine := recoveryPolicyEngine(t, ts, provider, func(mfa.PhonePolicyRequest) bool { return allowed }, &seen)

	response, handler := verifyRecoveryWithPolicy(t, ts, engine, challenge)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, response, &body)
	token, ok := body["recovery_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, token)
	assert.Contains(t, policyPhases(seen), mfa.PhonePolicyCheck)
	assert.Contains(t, policyPhases(seen), mfa.PhonePolicyApprove)
	assert.Contains(t, policyPhases(seen), mfa.PhonePolicyUse)

	claims, err := handler.ValidateRecoveryToken(t.Context(), token)
	require.NoError(t, err)
	require.NotEmpty(t, claims.RecoveryProofID)
	tx, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, handler.ValidateRecoveryClaimsTx(t.Context(), tx, claims))
	require.NoError(t, tx.Commit())

	allowed = false
	tx, err = ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	err = handler.ValidateRecoveryClaimsTx(t.Context(), tx, claims)
	assert.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	require.NoError(t, tx.Rollback())
}

func policyPhases(requests []mfa.PhonePolicyRequest) []mfa.PhonePolicyPhase {
	phases := make([]mfa.PhonePolicyPhase, 0, len(requests))
	for _, request := range requests {
		phases = append(phases, request.Phase)
	}
	return phases
}
