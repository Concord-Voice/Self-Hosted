package mfa

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPhoneRecoveryStorageContractRejectsMalformedAuthority verifies that no
// partially specified proof can reach storage or be interpreted as recovery
// authority. These checks deliberately run before a transaction is opened.
func TestPhoneRecoveryStorageContractRejectsMalformedAuthority(t *testing.T) {
	p := &PhoneOperations{}
	ctx := context.Background()

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"missing phone operations", func() error {
			return p.BeginRecoveryPhoneProof(ctx, "u", "j", "e@example.test", "", time.Now().Add(time.Minute), nil)
		}},
		{"expired email proof", func() error {
			return p.BeginRecoveryPhoneProof(ctx, "u", "j", "e@example.test", "", time.Now().Add(-time.Minute), nil)
		}},
		{"unsupported inline method", func() error {
			return p.BeginRecoveryPhoneProof(ctx, "u", "j", "e@example.test", "", time.Now().Add(time.Minute), []string{"sms"})
		}},
		{"duplicate inline method", func() error {
			return p.BeginRecoveryPhoneProof(ctx, "u", "j", "e@example.test", "", time.Now().Add(time.Minute), []string{"totp", "totp"})
		}},
		{"missing transaction for inline proof", func() error { return p.RecordRecoveryInlineProofTx(ctx, nil, "u", "j", "", "totp") }},
		{"unsupported inline proof", func() error { return p.RecordRecoveryInlineProofTx(ctx, nil, "u", "j", "", "sms") }},
		{"missing transaction for readiness", func() error { _, err := p.RecoveryProofReadyTx(ctx, nil, "u", "j", ""); return err }},
		{"incomplete phone proof", func() error { return p.RecordRecoveryPhoneProofTx(ctx, nil, PhoneProof{}) }},
		{"wrong phone purpose", func() error {
			return p.RecordRecoveryPhoneProofTx(ctx, nil, PhoneProof{UserID: "u", ChallengeJTI: "j", OperationID: "o", FactorID: "f", FactorRevision: "r", Purpose: PhonePurposeLogin})
		}},
		{"missing transaction for proof consumption", func() error {
			_, _, err := p.validateRecoveryProofTx(ctx, nil, recoveryProofValidationRequest{userID: "u", recoveryJTI: "j"})
			return err
		}},
		{"missing transaction for consumed proof", func() error {
			return p.ValidateConsumedRecoveryPhoneProofTx(ctx, nil, "u", "j", "", PhoneRecoveryProof{}, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, tc.call(), auth.ErrRecoveryProofInvalid)
		})
	}
}

func TestPhoneRecoveryStorageContractBeginProofClassifiesDurableState(t *testing.T) {
	const factor = "00000000-0000-0000-0000-000000000001"
	const rev = "00000000-0000-0000-0000-000000000002"
	for _, tc := range []struct {
		name, email, epoch string
		answers            []scriptedAnswer
		want               error
	}{
		{"persists matching email proof", "user@example.test", "e1", []scriptedAnswer{{match: "FOR NO KEY UPDATE", values: []driver.Value{"u"}}, {match: "SELECT email, COALESCE(credential_epoch", values: []driver.Value{"user@example.test", "e1"}}, {match: "FROM user_mfa_phone_factors", values: []driver.Value{factor, rev}}}, nil},
		{"email changed after recovery code", "old@example.test", "e1", []scriptedAnswer{{match: "FOR NO KEY UPDATE", values: []driver.Value{"u"}}, {match: "SELECT email, COALESCE(credential_epoch", values: []driver.Value{"user@example.test", "e1"}}, {match: "FROM user_mfa_phone_factors", values: []driver.Value{factor, rev}}}, auth.ErrRecoveryProofInvalid},
		{"factor store unavailable", "user@example.test", "e1", []scriptedAnswer{{match: "FOR NO KEY UPDATE", values: []driver.Value{"u"}}, {match: "SELECT email, COALESCE(credential_epoch", values: []driver.Value{"user@example.test", "e1"}}, {match: "FROM user_mfa_phone_factors", err: errReadFailed}}, auth.ErrRecoveryPolicyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &mfaEventDB{}
			h, _ := scriptedHandler(t, state, "test", tc.answers...)
			err := phoneRecoveryStorageOps(h.db).BeginRecoveryPhoneProof(context.Background(), "u", "j", tc.email, tc.epoch, time.Now().Add(time.Minute), []string{"totp"})
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.NotContains(t, strings.Join(state.statements, "\n"), "INSERT INTO mfa_recovery_phone_proofs")
				return
			}
			require.NoError(t, err)
			assert.Contains(t, strings.Join(state.statements, "\n"), "INSERT INTO mfa_recovery_phone_proofs")
		})
	}
}

func TestPhoneRecoveryStorageContractInlineProofState(t *testing.T) {
	for _, tc := range []struct {
		name, epoch, method string
		values              []driver.Value
		want                error
	}{
		{"records required proof", "e1", "totp", []driver.Value{"e1", []byte("{totp}"), []byte("{}")}, nil},
		{"rejects stale epoch", "e2", "totp", []driver.Value{"e1", []byte("{totp}"), []byte("{}")}, auth.ErrRecoveryProofInvalid},
		{"rejects unrequired method", "e1", "webauthn", []driver.Value{"e1", []byte("{totp}"), []byte("{}")}, auth.ErrRecoveryProofInvalid},
		{"rejects missing proof", "e1", "totp", nil, auth.ErrRecoveryProofInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &mfaEventDB{}
			answer := scriptedAnswer{match: "SELECT credential_epoch, required_inline_methods", values: tc.values}
			if tc.values == nil {
				answer.noRows = true
			}
			h, _ := scriptedHandler(t, state, "test", answer)
			tx, err := h.db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			err = phoneRecoveryStorageOps(h.db).RecordRecoveryInlineProofTx(context.Background(), tx, "u", "j", tc.epoch, tc.method)
			require.NoError(t, tx.Rollback())
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, strings.Join(state.statements, "\n"), "SET proved_inline_methods")
		})
	}
}

func phoneRecoveryStorageOps(db *sql.DB) *PhoneOperations {
	return &PhoneOperations{db: db, phone: config.PhoneMFAConfig{DestinationHMACKey: strings.Repeat("k", 32)}}
}

func TestPhoneRecoveryStorageContractInlineMethodAndFingerprintPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want bool
	}{
		{"no inline factor", nil, true},
		{"totp", []string{"totp"}, true},
		{"webauthn", []string{"webauthn"}, true},
		{"alternative group", []string{"totp", "webauthn"}, true},
		{"duplicate", []string{"totp", "totp"}, false},
		{"sms is not inline", []string{"sms"}, false},
		{"empty method", []string{""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.want, validRecoveryInlineMethods(tc.in)) })
	}

	p := &PhoneOperations{phone: config.PhoneMFAConfig{DestinationHMACKey: strings.Repeat("k", 32)}}
	fingerprint, err := p.RecoveryEmailFingerprint("  USER@example.test ")
	require.NoError(t, err)
	assert.NotEmpty(t, fingerprint)
	canonical, err := p.RecoveryEmailFingerprint("user@example.test")
	require.NoError(t, err)
	assert.Equal(t, canonical, fingerprint, "email comparisons are canonicalized")
	_, err = p.RecoveryEmailFingerprint("")
	assert.ErrorIs(t, err, auth.ErrRecoveryProofInvalid)
	_, err = (&PhoneOperations{}).RecoveryEmailFingerprint("user@example.test")
	assert.ErrorIs(t, err, auth.ErrRecoveryPolicyUnavailable)
}

func TestPhoneRecoveryStorageContractRejectsCanceledTransaction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &PhoneOperations{db: &sql.DB{}}
	err := p.BeginRecoveryPhoneProof(ctx, "u", "j", "user@example.test", "", time.Now().Add(time.Minute), nil)
	assert.ErrorIs(t, err, auth.ErrRecoveryPolicyUnavailable)
}
