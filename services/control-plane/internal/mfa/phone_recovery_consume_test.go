package mfa

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPhoneRecoveryConsumeContractRechecksCurrentIdentityAfterProofRead
// exercises the post-proof current-state fence. The durable proof alone is
// insufficient: it must still describe the account email and factor exactly,
// and a rejection reaches no operation/proof consumption write.
func TestPhoneRecoveryConsumeContractRechecksCurrentIdentityAfterProofRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []scriptedAnswer
		want    error
	}{
		{
			name: "email changed",
			answers: []scriptedAnswer{
				consumeProofRow(),
				{match: "SELECT email FROM users", values: []driver.Value{"other@example.test"}},
			}, want: auth.ErrRecoveryProofInvalid,
		},
		{
			name: "current email read unavailable",
			answers: []scriptedAnswer{
				consumeProofRow(),
				{match: "SELECT email FROM users", err: errReadFailed},
			}, want: auth.ErrRecoveryPolicyUnavailable,
		},
		{
			name: "factor disabled or removed",
			answers: []scriptedAnswer{
				consumeProofRow(),
				{match: "SELECT email FROM users", values: []driver.Value{"user@example.test"}},
				{match: "FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled", noRows: true},
			}, want: auth.ErrRecoveryProofInvalid,
		},
		{
			name: "factor revision replaced",
			answers: []scriptedAnswer{
				consumeProofRow(),
				{match: "SELECT email FROM users", values: []driver.Value{"user@example.test"}},
				{match: "FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled", values: []driver.Value{"f1", "r2"}},
			}, want: auth.ErrRecoveryProofInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &mfaEventDB{}
			h, _ := scriptedHandler(t, state, "test", tc.answers...)
			p := phoneRecoveryStorageOps(h.db)
			tx, err := h.db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			_, _, err = p.validateRecoveryProofTx(context.Background(), tx, recoveryProofValidationRequest{
				userID:          "u",
				recoveryJTI:     "j",
				credentialEpoch: "e1",
			})
			require.NoError(t, tx.Rollback())
			require.ErrorIs(t, err, tc.want)
			writes := strings.Join(state.statements, "\n")
			assert.NotContains(t, writes, "SET state = 'consumed'")
			assert.NotContains(t, writes, "SET consumed_at = clock_timestamp()")
		})
	}
}

func consumeProofRow() scriptedAnswer {
	p := phoneRecoveryStorageOps(nil)
	fingerprint, err := p.RecoveryEmailFingerprint("user@example.test")
	if err != nil {
		panic(err)
	}
	return scriptedAnswer{match: "FROM mfa_recovery_phone_proofs", values: []driver.Value{
		"f1", "r1", "e1", fingerprint, "j", "o", []byte("{}"), []byte("{}"), true, true,
	}}
}
