package mfa

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func seedApprovedPhoneProof(t *testing.T, db *sql.DB, operations *PhoneOperations, userID string, purpose PhoneOperationPurpose) (PhoneProof, string) {
	t.Helper()
	factor := seedPolicyPhoneFactor(t, db, operations, userID, true)
	proof := PhoneProof{
		UserID:         userID,
		OperationID:    uuid.NewString(),
		ChallengeJTI:   uuid.NewString(),
		FactorID:       factor.ID,
		FactorRevision: factor.Revision,
		Purpose:        purpose,
	}
	require.NoError(t, db.QueryRow(`SELECT COALESCE(credential_epoch, '') FROM users WHERE id=$1`, userID).Scan(&proof.CredentialEpoch))
	_, err := db.Exec(`INSERT INTO phone_mfa_operations
		(operation_id, user_id, purpose, challenge_jti, factor_id, factor_revision, destination_digest,
		 provider_generation, credential_epoch, state, dispatch_state, expires_at, consent_version, terms_url, privacy_url)
		VALUES ($1,$2,$9,$3,$4,$5,$6,$7,$8,'approved','completed',clock_timestamp()+interval '10 minutes',$10,'https://terms.test','https://privacy.test')`,
		proof.OperationID, userID, proof.ChallengeJTI, factor.ID, factor.Revision, factor.DestinationDigest, operations.generationID, proof.CredentialEpoch, purpose, operations.phone.ConsentVersion)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO phone_mfa_challenges
		(operation_id, provider_generation, provider_verification_sid, route, provider_state, approved_at)
		VALUES ($1,$2,'VEfixture','text','approved',clock_timestamp())`, proof.OperationID, operations.generationID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO phone_mfa_destination_claims
		(service_namespace, destination_digest, owner_operation_id, owner_generation, safe_reuse_after)
		VALUES ($1,$2,$3,$4,clock_timestamp()+interval '1 hour')`, phoneServiceNamespace, factor.DestinationDigest, proof.OperationID, operations.generationID)
	require.NoError(t, err)
	return proof, factor.DestinationDigest
}

func TestPhoneLoginProofAndDestinationCommitTogether(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		rejectCommit    bool
	}{
		{name: "single use after success"},
		{name: "verify active deployment", statement: "FOR SHARE OF s, g"},
		{name: "lock approved factor", statement: "FOR UPDATE OF o, f, c"},
		{name: "consume operation", statement: "SET state = 'consumed', consumed_at"},
		{name: "release destination", statement: "UPDATE phone_mfa_destination_claims d"},
		{name: "reject commit", statement: "UPDATE phone_mfa_destination_claims d", rejectCommit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, _, operations, userID := newPhoneLoginPolicyFixture(t)
			proof, digest := seedApprovedPhoneProof(t, base, operations, userID, PhonePurposeLogin)
			hook, db := stmthook.Open(t)
			if tc.statement != "" {
				if tc.rejectCommit {
					hook.Arm([]string{tc.statement}, nil, nil)
					hook.ArmCommit(false, stmthook.ErrInjected)
				} else {
					hook.Arm([]string{tc.statement}, nil, stmthook.ErrInjected)
				}
			}
			tx, err := db.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			err = operations.ValidateProofTx(t.Context(), tx, proof)
			if err == nil {
				err = tx.Commit()
			} else {
				require.NoError(t, tx.Rollback())
			}
			wantConsumed := tc.statement == ""
			if wantConsumed {
				require.NoError(t, err)
				replay, err := db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				require.ErrorIs(t, operations.ValidateProofTx(t.Context(), replay, proof), ErrPhoneMFAInvalid)
				require.NoError(t, replay.Rollback())
			} else {
				require.ErrorIs(t, err, stmthook.ErrInjected)
				hits, hookErr := hook.Report()
				require.NoError(t, hookErr)
				require.Equal(t, 1, hits)
			}
			var consumed, reusable bool
			err = base.QueryRow(`SELECT o.state = 'consumed', d.safe_reuse_after <= clock_timestamp()
				FROM phone_mfa_operations o JOIN phone_mfa_destination_claims d ON d.owner_operation_id=o.operation_id
				WHERE o.operation_id=$1 AND d.destination_digest=$2`, proof.OperationID, digest).Scan(&consumed, &reusable)
			require.NoError(t, err)
			require.Equal(t, wantConsumed, consumed)
			require.Equal(t, wantConsumed, reusable)
		})
	}
}
