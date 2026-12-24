package mfa_test

import (
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhoneProviderPersistenceContractPostCheckFailuresLeaveNoApproval(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fragment string
		status   phoneverify.Status
		checkErr error
	}{
		{"approval state write", "UPDATE phone_mfa_operations SET state='approved'", phoneverify.StatusApproved, nil},
		{"provider challenge approval write", "UPDATE phone_mfa_challenges SET provider_state='approved'", phoneverify.StatusApproved, nil},
		{"pending completion write", "UPDATE phone_mfa_operations SET dispatch_state='completed'", phoneverify.StatusPending, nil},
		{"terminal expiry write", "UPDATE phone_mfa_operations SET state='expired'", phoneverify.StatusCanceled, nil},
		{"uncertain quarantine write", "UPDATE phone_mfa_operations SET state='send_unknown'", phoneverify.StatusPending, phoneverify.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &scriptedPhoneDelivery{checkStatus: tc.status, checkErr: tc.checkErr}
			ts, engine, request, ctx := newPhoneEngineFixture(t, provider)
			op, err := engine.StartEnrollment(ctx, request)
			require.NoError(t, err)

			hook, wrappedDB := stmthook.Open(t)
			ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
			require.NoError(t, err)
			generation, err := mfa.InitializePhoneGeneration(ctx, wrappedDB, ts.Config.PhoneMFA)
			require.NoError(t, err)
			hooked, err := mfa.NewPhoneOperations(wrappedDB, ring, ts.Config.PhoneMFA, provider, generation, ts.Redis)
			require.NoError(t, err)
			hook.Arm([]string{tc.fragment}, nil, stmthook.ErrInjected)

			_, err = hooked.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "729104"})
			require.ErrorIs(t, err, stmthook.ErrInjected)
			_, checks := provider.starts, provider.checks
			assert.Equal(t, 1, checks, "the provider was called once before persistence failed")
			seen, hookErr := hook.Report()
			assert.Equal(t, 1, seen)
			require.NoError(t, hookErr)
			var state string
			require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state))
			assert.Equal(t, "pending", state, "post-provider write failure must not mint local approval")
			assert.False(t, errors.Is(err, mfa.ErrPhoneMFAUncertain))
		})
	}
}
