package mfa_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPhoneRecoveryContractPreservesHistoricalEmailOnlyRecovery documents the
// compatibility boundary: hardening becomes a compound email-and-phone
// ceremony only for accounts with a verified phone factor. Existing accounts
// with no such factor keep their established email-only recovery route.
func TestPhoneRecoveryContractPreservesHistoricalEmailOnlyRecovery(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "phone616_historical_recovery")
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened = TRUE WHERE id = $1`, user.ID)
	require.NoError(t, err)
	seedPhoneRecoveryCode(t, ts, user.Email, phoneRecoveryTestCode, user.ID)

	response := ts.DoRequest(http.MethodPost, phoneRecoveryVerifyCodePath, map[string]string{
		"email": user.Email, "code": phoneRecoveryTestCode,
	}, nil)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, response, &body)
	assert.NotEmpty(t, body["recovery_token"])
	assert.NotContains(t, body, "mfa_challenge_token")

	var proofs int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM mfa_recovery_phone_proofs WHERE user_id = $1`, user.ID).Scan(&proofs))
	assert.Zero(t, proofs, "email-only compatibility must not create a phone proof")
}

// TestPhoneRecoveryContractRetainsCompletedAuthorityUntilJWTExpiry proves
// completion extends the consumed phone operation and compound proof from the
// five-minute challenge deadline to the exact signed 15-minute JWT deadline.
// Cleanup therefore leaves final authority intact after the original ceremony
// window, while the usual consumer guard remains usable until genuine expiry.
func TestPhoneRecoveryContractRetainsCompletedAuthorityUntilJWTExpiry(t *testing.T) {
	ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)
	token := completePhoneRecovery(t, ts, challenge)
	claims, err := mfa.ValidateChallengeToken(token, testhelpers.TestJWTSecret, mfa.PurposeRecovery)
	require.NoError(t, err)
	require.NotNil(t, claims.ExpiresAt)
	require.NotNil(t, claims.IssuedAt)

	var proofExpiry, operationExpiry time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT proof.expires_at, operation.expires_at
		FROM mfa_recovery_phone_proofs AS proof
		JOIN phone_mfa_operations AS operation ON operation.operation_id = proof.operation_id
		WHERE proof.user_id = $1`, user.ID).Scan(&proofExpiry, &operationExpiry))
	require.True(t, proofExpiry.Equal(claims.ExpiresAt.Time), "proof expiry must equal the signed JWT expiry")
	require.True(t, operationExpiry.Equal(claims.ExpiresAt.Time), "operation expiry must equal the signed JWT expiry")
	require.True(t, proofExpiry.After(claims.IssuedAt.Add(5*time.Minute)), "completed authority must outlive the original challenge deadline")

	// Advance both artifact creation times beyond the short challenge window.
	// Their separately asserted final-JWT deadlines must keep cleanup and the
	// recovery consumer available after that original window has elapsed.
	_, err = ts.DB.Exec(`UPDATE mfa_recovery_phone_proofs
		SET created_at = clock_timestamp() - interval '6 minutes'
		WHERE user_id = $1`, user.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE phone_mfa_operations
		SET created_at = clock_timestamp() - interval '6 minutes'
		WHERE operation_id IN (SELECT operation_id FROM mfa_recovery_phone_proofs WHERE user_id = $1)`, user.ID)
	require.NoError(t, err)

	cleanup, err := mfa.CleanupExpiredPhoneMFA(context.Background(), ts.DB, 10)
	require.NoError(t, err)
	assert.Zero(t, cleanup.Operations)
	assert.Zero(t, cleanup.RecoveryProofs)

	testhelpers.TrustSession(t, ts.DB, user.ID, user.AccessToken)
	response := ts.DoRequest(http.MethodPost, phoneRecoveryDevicePath, phoneRecoveryDeviceBody(t, user.ID, token), nil)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
}

// TestPhoneRecoveryContractRejectsInvalidatedCompletedProof verifies that each
// recovery consumer validates the durable proof at use time. A completed token
// is not standing authority after proof expiry, factor disablement, or a
// current-policy change.
func TestPhoneRecoveryContractRejectsInvalidatedCompletedProof(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, ts *testhelpers.TestServer, userID string)
	}{
		{
			name: "expired proof",
			mutate: func(t *testing.T, ts *testhelpers.TestServer, userID string) {
				t.Helper()
				_, err := ts.DB.Exec(`UPDATE mfa_recovery_phone_proofs
					SET created_at = clock_timestamp() - interval '2 minutes',
						expires_at = clock_timestamp() - interval '1 minute'
					WHERE user_id = $1`, userID)
				require.NoError(t, err)
			},
		},
		{
			name: "disabled factor",
			mutate: func(t *testing.T, ts *testhelpers.TestServer, userID string) {
				t.Helper()
				_, err := ts.DB.Exec(`UPDATE user_mfa_phone_factors
					SET enabled = FALSE, enabled_at = NULL, updated_at = clock_timestamp()
					WHERE user_id = $1`, userID)
				require.NoError(t, err)
			},
		},
		{
			name: "unknown current recovery policy",
			mutate: func(t *testing.T, ts *testhelpers.TestServer, userID string) {
				t.Helper()
				_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods = ARRAY['unknown']::text[] WHERE id = $1`, userID)
				require.NoError(t, err)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)
			token := completePhoneRecovery(t, ts, challenge)
			tc.mutate(t, ts, user.ID)
			testhelpers.TrustSession(t, ts.DB, user.ID, user.AccessToken)

			response := ts.DoRequest(http.MethodPost, phoneRecoveryDevicePath, phoneRecoveryDeviceBody(t, user.ID, token), nil)
			assert.NotEqual(t, http.StatusOK, response.Code, fmt.Sprintf("completed proof remained usable after %s: %s", tc.name, response.Body.String()))
		})
	}
}
