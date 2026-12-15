package mfa_test

import (
	"context"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sendPersistenceProvider struct {
	mu     sync.Mutex
	starts int
	arm    func()
}

func (p *sendPersistenceProvider) Start(_ context.Context, r phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	p.starts++
	arm := p.arm
	p.arm = nil
	p.mu.Unlock()
	if arm != nil {
		arm()
	}
	return phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Channel: r.Channel, Status: phoneverify.StatusPending}, nil
}
func (*sendPersistenceProvider) Check(context.Context, phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{}, nil
}
func (p *sendPersistenceProvider) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.starts }

func TestPhoneSendPersistenceContractPostDeliveryWritesFailClosed(t *testing.T) {
	for _, fragment := range []string{
		"UPDATE phone_mfa_operations SET state='pending'",
		"RETURNING next_send_at, send_attempts",
		"INSERT INTO phone_mfa_challenges",
	} {
		t.Run(fragment, func(t *testing.T) {
			provider := &sendPersistenceProvider{}
			ts, _, request, ctx := newDispatchContractFixture(t, provider)
			hook, wrappedDB := stmthook.Open(t)
			ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
			require.NoError(t, err)
			generation, err := mfa.InitializePhoneGeneration(ctx, wrappedDB, ts.Config.PhoneMFA)
			require.NoError(t, err)
			engine, err := mfa.NewPhoneOperations(wrappedDB, ring, ts.Config.PhoneMFA, provider, generation, ts.Redis)
			require.NoError(t, err)
			provider.arm = func() { hook.Arm([]string{fragment}, nil, stmthook.ErrInjected) }
			_, err = engine.StartEnrollment(ctx, request)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			assert.Equal(t, 1, provider.count())
			seen, hookErr := hook.Report()
			assert.Equal(t, 1, seen)
			require.NoError(t, hookErr)
			var state string
			require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE user_id=$1`, request.UserID).Scan(&state))
			assert.Equal(t, "issuing", state, "post-delivery persistence failure cannot report a usable send")
		})
	}
}

func TestPhoneRetryPersistenceContractReservationFailuresDoNotSend(t *testing.T) {
	for _, tc := range []struct {
		name, fragment string
		route          config.PhoneMFARoute
		needsConsent   bool
	}{
		{"switched-route consent insert", "INSERT INTO phone_mfa_consent_events", config.PhoneMFARouteWhatsApp, true},
		{"destination fence refresh", "UPDATE phone_mfa_destination_claims SET", config.PhoneMFARouteText, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &scriptedPhoneDelivery{}
			ts, base, request, ctx := newPhoneEngineFixture(t, provider)
			op, err := base.StartEnrollment(ctx, request)
			require.NoError(t, err)
			readyPhoneResend(t, ts, op.ID)
			hook, wrappedDB := stmthook.Open(t)
			ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
			require.NoError(t, err)
			generation, err := mfa.InitializePhoneGeneration(ctx, wrappedDB, ts.Config.PhoneMFA)
			require.NoError(t, err)
			hooked, err := mfa.NewPhoneOperations(wrappedDB, ring, ts.Config.PhoneMFA, provider, generation, ts.Redis)
			require.NoError(t, err)
			hook.Arm([]string{tc.fragment}, nil, stmthook.ErrInjected)
			consent := []string(nil)
			if tc.needsConsent {
				consent = []string{request.ConsentVersion}
			}
			_, err = hooked.RetryEnrollment(ctx, request.UserID, request.SessionID, op.ID, tc.route, consent...)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			assert.Equal(t, 1, provider.starts, "reservation failure occurs before a second provider call")
			seen, hookErr := hook.Report()
			assert.Equal(t, 1, seen)
			require.NoError(t, hookErr)
			var state string
			var sends int
			require.NoError(t, ts.DB.QueryRow(`SELECT state,send_attempts FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state, &sends))
			assert.Equal(t, "pending", state)
			assert.Equal(t, 1, sends)
		})
	}
}
