package mfa

import (
	"context"
	"database/sql/driver"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A legacy completer cannot bind a recovery challenge to the stored proofs.
type refusingChallengeCompleter struct{ recoveryCompletionRecorder }

func (*refusingChallengeCompleter) CompleteRecoveryChallenge(c *gin.Context, _, _, _ string) bool {
	c.JSON(http.StatusForbidden, gin.H{"error": "recovery refused"})
	return false
}

func TestPhoneRecoveryCompletionResponse(t *testing.T) {
	for _, last := range []string{"phone", "totp"} {
		for _, tc := range []struct {
			name      string
			completer RecoveryCompleter
			status    int
			message   string
		}{
			{"missing", nil, http.StatusServiceUnavailable, errMsgMFAVerificationUnavailable},
			{"legacy", &recoveryCompletionRecorder{}, http.StatusServiceUnavailable, errMsgMFAVerificationUnavailable},
			{"refused", &refusingChallengeCompleter{}, http.StatusForbidden, "recovery refused"},
		} {
			t.Run(last+"/"+tc.name, func(t *testing.T) {
				db, h, ops, user := newPhoneLoginPolicyFixture(t)
				h.redis = iuNewTestRedis(t)
				h.SetRecoveryCompleter(tc.completer)
				proof, _ := seedApprovedPhoneProof(t, db, ops, user, PhonePurposeRecovery)
				claims := &ChallengeClaims{UserID: user, Purpose: PurposeRecoveryChallenge, CredentialEpoch: proof.CredentialEpoch}
				claims.ID = proof.ChallengeJTI

				inline := []string{}
				if last == "totp" {
					seedPendingTOTP(t, db, h.keyring, user)
					_, err := db.Exec(`UPDATE user_mfa_totp SET enabled=true, confirmed=true WHERE user_id=$1`, user)
					require.NoError(t, err)
					_, err = db.Exec(`UPDATE users SET recovery_only_methods=ARRAY['totp'] WHERE id=$1`, user)
					require.NoError(t, err)
					inline = append(inline, "totp")
				}
				var email string
				require.NoError(t, db.QueryRow(`SELECT email FROM users WHERE id=$1`, user).Scan(&email))
				require.NoError(t, ops.BeginRecoveryPhoneProof(t.Context(), user, claims.ID, email, proof.CredentialEpoch, time.Now().Add(10*time.Minute), inline))
				c, w := phoneCompletionContext(t)
				h.completeVerifiedRecoveryPhone(t.Context(), c, claims, proof, false)
				if last == "totp" {
					require.Equal(t, http.StatusOK, w.Code)
					require.Contains(t, w.Body.String(), "mfa_required")
					c, w = phoneCompletionContext(t)
					require.True(t, h.finishRecoveryInlineProof(t.Context(), c, claims, "totp", false))
				}
				require.Equal(t, tc.status, w.Code)
				require.JSONEq(t, `{"error":"`+tc.message+`"}`, w.Body.String())
				var unused bool
				require.NoError(t, db.QueryRow(`SELECT consumed_at IS NULL FROM mfa_recovery_phone_proofs WHERE recovery_jti=$1`, claims.ID).Scan(&unused))
				require.True(t, unused)
			})
		}
	}
}

func TestPhoneRecoveryProofTransactionsAreAtomic(t *testing.T) {
	base, _, ops, user := newPhoneLoginPolicyFixture(t)
	proof, digest := seedApprovedPhoneProof(t, base, ops, user, PhonePurposeRecovery)
	var email string
	require.NoError(t, base.QueryRow(`SELECT email FROM users WHERE id=$1`, user).Scan(&email))
	until := time.Now().Add(10 * time.Minute)
	begin := func(store *PhoneOperations) error {
		return store.BeginRecoveryPhoneProof(t.Context(), user, proof.ChallengeJTI, email, proof.CredentialEpoch, until, []string{})
	}

	for _, tt := range []struct {
		name, fragment string
		rejectCommit   bool
	}{
		{"read recovery email", "SELECT email, COALESCE(credential_epoch", false},
		{"lock enabled factor", "enabled FOR UPDATE", false},
		{"insert email proof", "INSERT INTO mfa_recovery_phone_proofs", false},
		{"commit email proof", "INSERT INTO mfa_recovery_phone_proofs", true},
	} {
		t.Run("begin/"+tt.name, func(t *testing.T) {
			hook, db := stmthook.Open(t)
			store := *ops
			store.db = db
			armPhoneStorageFault(hook, tt.fragment, tt.rejectCommit)
			err := begin(&store)
			require.ErrorIs(t, err, auth.ErrRecoveryPolicyUnavailable)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			requirePhoneStorageFault(t, hook)
			var created bool
			require.NoError(t, base.QueryRow(`SELECT EXISTS(SELECT 1 FROM mfa_recovery_phone_proofs WHERE recovery_jti=$1)`, proof.ChallengeJTI).Scan(&created))
			require.False(t, created)
		})
	}
	require.NoError(t, begin(ops))
	require.ErrorIs(t, begin(ops), auth.ErrRecoveryProofInvalid)

	tx, err := base.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, ops.RecordRecoveryPhoneProofTx(t.Context(), tx, proof))
	require.NoError(t, tx.Commit())

	issue := recoveryTokenIssueRequest{
		userID: user, recoveryJTI: proof.ChallengeJTI,
		credentialEpoch: proof.CredentialEpoch, verifiedFactor: "email",
	}
	for _, tt := range []struct{ name, fragment string }{
		{"consume approved operation", "SET state = 'consumed', consumed_at"},
		{"retrieve consumed destination", "SELECT destination_digest FROM phone_mfa_operations"},
		{"consume recovery proof", "SET consumed_at = clock_timestamp(), expires_at = $3, updated_at"},
		{"release destination", "UPDATE phone_mfa_destination_claims d"},
	} {
		t.Run("finish/"+tt.name, func(t *testing.T) {
			hook, db := stmthook.Open(t)
			hook.Arm([]string{tt.fragment}, nil, stmthook.ErrInjected)
			tx, err := db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			token, _, err := ops.issueRecoveryTokenWithProofTx(t.Context(), tx, issue, JWTSecret("test"))
			require.NoError(t, tx.Rollback())
			require.ErrorIs(t, err, auth.ErrRecoveryPolicyUnavailable)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			require.Empty(t, token)
			requirePhoneStorageFault(t, hook)
			var approved, fenced, available bool
			err = base.QueryRow(`SELECT o.state='approved', d.safe_reuse_after>clock_timestamp(), r.consumed_at IS NULL
    FROM phone_mfa_operations o JOIN phone_mfa_destination_claims d ON d.owner_operation_id=o.operation_id
    JOIN mfa_recovery_phone_proofs r ON r.operation_id=o.operation_id
    WHERE o.operation_id=$1 AND d.destination_digest=$2 AND r.recovery_jti=$3`, proof.OperationID, digest, proof.ChallengeJTI).Scan(&approved, &fenced, &available)
			require.NoError(t, err)
			require.True(t, approved)
			require.True(t, fenced)
			require.True(t, available)
		})
	}
	// Time may pass while taking the remaining locks. A validated record
	// that lapses before consumption must not receive the new JWT deadline.
	for _, tc := range []struct{ name, expire string }{
		{"operation", `UPDATE phone_mfa_operations SET created_at=clock_timestamp()-interval '6 minutes',
			expires_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1`},
		{"proof", `UPDATE mfa_recovery_phone_proofs SET created_at=clock_timestamp()-interval '6 minutes',
			expires_at=clock_timestamp()-interval '1 second' WHERE operation_id=$1`},
	} {
		t.Run("expired before commit/"+tc.name, func(t *testing.T) {
			tx, err := base.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			defer rollbackPhone(tx)
			_, id, err := ops.validateRecoveryProofTx(t.Context(), tx, recoveryProofValidationRequest{
				userID: user, recoveryJTI: proof.ChallengeJTI, credentialEpoch: proof.CredentialEpoch,
			})
			require.NoError(t, err)
			_, err = tx.ExecContext(t.Context(), tc.expire, id)
			require.NoError(t, err)
			err = ops.consumeValidatedRecoveryPhoneProofTx(t.Context(), tx, user, proof.ChallengeJTI, id, until)
			require.ErrorIs(t, err, auth.ErrRecoveryProofInvalid)
		})
	}
	tx, err = base.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	token, _, err := ops.issueRecoveryTokenWithProofTx(t.Context(), tx, issue, JWTSecret("test"))
	require.NoError(t, err)
	require.NotEmpty(t, token)
	require.NoError(t, tx.Commit())
}

// TestPhoneRecoveryCommitContractReadinessClassification keeps the readiness
// query non-mutating and distinguishes an absent/expired proof from an
// unavailable durable store.
func TestPhoneRecoveryCommitContractReadinessClassification(t *testing.T) {
	for _, tc := range []struct {
		name      string
		answer    scriptedAnswer
		wantReady bool
		want      error
	}{
		{"complete proof", scriptedAnswer{match: "email_proved_at IS NOT NULL", values: []driver.Value{"e1", []byte("{totp}"), []byte("{totp}"), true, true}}, true, nil},
		{"missing proof", scriptedAnswer{match: "email_proved_at IS NOT NULL", noRows: true}, false, auth.ErrRecoveryProofInvalid},
		{"store unavailable", scriptedAnswer{match: "email_proved_at IS NOT NULL", err: errReadFailed}, false, auth.ErrRecoveryPolicyUnavailable},
		{"stale epoch", scriptedAnswer{match: "email_proved_at IS NOT NULL", values: []driver.Value{"e1", []byte("{}"), []byte("{}"), true, true}}, false, auth.ErrRecoveryProofInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := scriptedHandler(t, &mfaEventDB{}, "test", tc.answer)
			tx, err := h.db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			ready, err := phoneRecoveryStorageOps(h.db).RecoveryProofReadyTx(context.Background(), tx, "u", "j", map[bool]string{true: "e1", false: "e2"}[tc.name != "stale epoch"])
			require.NoError(t, tx.Rollback())
			assert.Equal(t, tc.wantReady, ready)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestPhoneRecoveryCommitContractPhoneProofPreconditions establishes that a
// provider approval cannot be persisted unless it names the same durable
// factor incarnation and epoch as the email proof.
func TestPhoneRecoveryCommitContractPhoneProofPreconditions(t *testing.T) {
	valid := PhoneProof{UserID: "u", ChallengeJTI: "j", OperationID: "o", CredentialEpoch: "e1", FactorID: "f1", FactorRevision: "r1", Purpose: PhonePurposeRecovery}
	for _, tc := range []struct {
		name   string
		answer scriptedAnswer
		proof  PhoneProof
		want   error
	}{
		{"missing proof", scriptedAnswer{match: "SELECT factor_id::text, factor_revision::text, credential_epoch", noRows: true}, valid, auth.ErrRecoveryProofInvalid},
		{"proof store unavailable", scriptedAnswer{match: "SELECT factor_id::text, factor_revision::text, credential_epoch", err: errReadFailed}, valid, auth.ErrRecoveryPolicyUnavailable},
		{"factor changed", scriptedAnswer{match: "SELECT factor_id::text, factor_revision::text, credential_epoch", values: []driver.Value{"f2", "r1", "e1"}}, valid, auth.ErrRecoveryProofInvalid},
		{"epoch changed", scriptedAnswer{match: "SELECT factor_id::text, factor_revision::text, credential_epoch", values: []driver.Value{"f1", "r1", "e2"}}, valid, auth.ErrRecoveryProofInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &mfaEventDB{}
			h, _ := scriptedHandler(t, state, "test", scriptedAnswer{match: "FOR NO KEY UPDATE", values: []driver.Value{"u"}}, tc.answer)
			tx, err := h.db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			err = phoneRecoveryStorageOps(h.db).RecordRecoveryPhoneProofTx(context.Background(), tx, tc.proof)
			require.NoError(t, tx.Rollback())
			require.ErrorIs(t, err, tc.want)
			assert.NotContains(t, strings.Join(state.statements, "\n"), "SET operation_id", "a rejected approval must not mutate the proof")
		})
	}
}

// TestPhoneRecoveryCommitContractChallengeIssuanceFailsClosed verifies final
// issuance never falls back to email authority when the locked policy read or
// durable proof type cannot be trusted.
func TestPhoneRecoveryCommitContractChallengeIssuanceFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		queries []scriptedAnswer
		want    error
	}{
		{"policy unavailable", []scriptedAnswer{{match: "FOR NO KEY UPDATE", values: []driver.Value{"u"}}, {match: recoveryPolicyQuery, err: errReadFailed}}, auth.ErrRecoveryPolicyUnavailable},
		{"email proof changed epoch", []scriptedAnswer{{match: "FOR NO KEY UPDATE", values: []driver.Value{"u"}}, {match: recoveryPolicyQuery, values: []driver.Value{[]byte("{}"), false, []byte("{}"), false, false, "e1"}}, {match: "SELECT credential_epoch\n\t\tFROM mfa_recovery_phone_proofs", values: []driver.Value{"e2"}}}, auth.ErrRecoveryProofInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := scriptedHandler(t, &mfaEventDB{}, "test", tc.queries...)
			tx, err := h.db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			token, _, err := h.IssueRecoveryChallengeTokenTx(context.Background(), tx, "u", "j", "email")
			require.NoError(t, tx.Rollback())
			require.ErrorIs(t, err, tc.want)
			assert.Empty(t, token)
		})
	}
}
