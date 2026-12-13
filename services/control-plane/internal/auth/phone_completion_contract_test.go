package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The terminal phone-proof validator is a transaction-bound capability. These
// contracts exercise the exported completion entry points: only a proof that
// can still be read through that transaction may create durable authority.
func TestCompleteLoginWithProofContract(t *testing.T) {
	for _, tc := range []struct {
		name       string
		proof      LoginProofValidator
		wantStatus int
		wantMint   bool
	}{
		{
			name:       "valid proof mints through transaction",
			wantStatus: http.StatusOK,
			wantMint:   true,
			proof: func(ctx context.Context, tx *sql.Tx) error {
				var one int
				return tx.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
			},
		},
		{
			name:       "unavailable proof returns retryable response",
			wantStatus: http.StatusServiceUnavailable,
			proof:      func(context.Context, *sql.Tx) error { return ErrMFAProofUnavailable },
		},
		{
			name:       "invalid proof returns credential denial",
			wantStatus: http.StatusUnauthorized,
			proof:      func(context.Context, *sql.Tx) error { return ErrMFAProofInvalid },
		},
		{
			name:       "nil proof is rejected before mint",
			wantStatus: http.StatusUnauthorized,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newFamilyTestRig(t)
			c, response := familyTestContext()

			ok := rig.h.CompleteLoginWithProof(c, rig.user, true, "", securityevent.AuthPassword, tc.proof)
			assert.Equal(t, tc.wantMint, ok)
			require.Equal(t, tc.wantStatus, response.Code, response.Body.String())
			if tc.wantMint {
				familyResponse(t, response)
			} else {
				assert.Empty(t, response.Header().Values("Set-Cookie"))
				assertProofRecordCounts(t, rig.db, rig.user, 0)
			}
		})
	}
}

func TestCompleteSSOLinkWithProofContract(t *testing.T) {
	for _, tc := range []struct {
		name       string
		proof      LoginProofValidator
		wantStatus int
		wantMint   bool
	}{
		{
			name:       "valid proof writes linked identity and session",
			wantStatus: http.StatusOK,
			wantMint:   true,
			proof: func(ctx context.Context, tx *sql.Tx) error {
				var one int
				return tx.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
			},
		},
		{
			name:       "unavailable proof returns retryable response",
			wantStatus: http.StatusServiceUnavailable,
			proof:      func(context.Context, *sql.Tx) error { return ErrMFAProofUnavailable },
		},
		{
			name:       "invalid proof returns link denial",
			wantStatus: http.StatusUnauthorized,
			proof:      func(context.Context, *sql.Tx) error { return ErrMFAProofInvalid },
		},
		{
			name:       "nil proof is rejected before pending state is consumed",
			wantStatus: http.StatusUnauthorized,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newFamilyTestRig(t)
			require.NoError(t, stageProofBoundSSOLink(t, rig))
			c, response := familyTestContext()

			ok := rig.h.CompleteSSOLinkWithProof(c, rig.user, "proof-contract-jti", "", "totp", tc.proof)
			assert.Equal(t, tc.wantMint, ok)
			require.Equal(t, tc.wantStatus, response.Code, response.Body.String())
			if tc.wantMint {
				assert.NotEmpty(t, response.Header().Values("Set-Cookie"))
				assertProofRecordCounts(t, rig.db, rig.user, 1)
			} else {
				assert.Empty(t, response.Header().Values("Set-Cookie"))
				assertProofRecordCounts(t, rig.db, rig.user, 0)
			}
		})
	}
}

func stageProofBoundSSOLink(t *testing.T, rig familyTestRig) error {
	t.Helper()
	_, err := rig.db.Exec(`UPDATE users SET mfa_enabled = TRUE, mfa_methods = '{totp}' WHERE id = $1`, rig.user)
	if err != nil {
		return err
	}
	pending, err := json.Marshal(ssoLinkPending{
		UserID:          rig.user,
		CredentialEpoch: "",
		Identity: SSOIdentityLink{
			// The production schema constrains provider identifiers. Each subtest
			// has a freshly truncated database, so this stable fixture is unique.
			Provider:       "google",
			ProviderUserID: "subject",
			ProviderEmail:  "proof-contract@example.test",
		},
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	if err := rig.h.redis.Set(ctx, ssoLinkPendingKey("proof-contract-jti"), pending, time.Minute).Err(); err != nil {
		return err
	}
	return rig.h.redis.Set(ctx, "mfa_challenge_used:proof-contract-jti", "1", time.Minute).Err()
}

func assertProofRecordCounts(t *testing.T, db *sql.DB, userID string, want int) {
	t.Helper()
	var identities, families, sessions, refreshTokens int
	err := db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM user_sso_identities WHERE user_id = $1),
		(SELECT COUNT(*) FROM login_families WHERE user_id = $1),
		(SELECT COUNT(*) FROM login_family_sids WHERE user_id = $1),
		(SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1)`, userID).
		Scan(&identities, &families, &sessions, &refreshTokens)
	require.NoError(t, err)
	assert.Equal(t, want, identities, "identities")
	assert.Equal(t, want, families, "families")
	assert.Equal(t, want, sessions, "sessions")
	assert.Equal(t, want, refreshTokens, "refresh tokens")
}
