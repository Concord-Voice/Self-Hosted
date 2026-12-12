package mfa_test

import (
	"fmt"
	"net/http"
	"testing"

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
