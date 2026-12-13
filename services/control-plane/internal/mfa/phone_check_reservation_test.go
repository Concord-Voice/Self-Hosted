package mfa_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhoneCheckReservationContractStorageFailuresDoNotCallProvider(t *testing.T) {
	for _, tc := range []struct{ name, fragment string }{
		{"operation read", "SELECT o.operation_id"},
		{"attempt reservation update", "UPDATE phone_mfa_operations SET check_attempts=check_attempts+1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &scriptedPhoneDelivery{}
			ts, base, request, ctx := newPhoneEngineFixture(t, provider)
			op, err := base.StartEnrollment(ctx, request)
			require.NoError(t, err)
			hook, wrappedDB := stmthook.Open(t)
			ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
			require.NoError(t, err)
			generation, err := mfa.InitializePhoneGeneration(ctx, wrappedDB, ts.Config.PhoneMFA)
			require.NoError(t, err)
			engine, err := mfa.NewPhoneOperations(wrappedDB, ring, ts.Config.PhoneMFA, provider, generation, ts.Redis)
			require.NoError(t, err)
			hook.Arm([]string{tc.fragment}, nil, stmthook.ErrInjected)
			_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "729104"})
			require.ErrorIs(t, err, stmthook.ErrInjected)
			assert.Zero(t, provider.checks)
			seen, hookErr := hook.Report()
			assert.Equal(t, 1, seen)
			require.NoError(t, hookErr)
			var state string
			var attempts int
			require.NoError(t, ts.DB.QueryRow(`SELECT state,check_attempts FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state, &attempts))
			assert.Equal(t, "pending", state)
			assert.Zero(t, attempts)
		})
	}
}

func TestPhoneCheckReservationContractDamagedOrStaleInputFailsBeforeProvider(t *testing.T) {
	provider := &scriptedPhoneDelivery{}
	ts, engine, request, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE phone_mfa_operations SET phone_ciphertext='damaged' WHERE operation_id=$1`, op.ID)
	require.NoError(t, err)
	_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "729104"})
	require.Error(t, err)
	assert.Zero(t, provider.checks)
	var state string
	require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state))
	assert.Equal(t, "pending", state)
}
