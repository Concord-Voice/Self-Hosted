package mfa

import (
	"context"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// The receipt, the live setup and the safety fence each end alone.
func TestOverduePhoneMFA_EachRecordHasItsOwnClock(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	user := testdb.CreateUser(t, db).String()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err)
	}
	requireOverdue := func(want int64, minutes float64) {
		t.Helper()
		count, oldest, err := OverduePhoneMFA(t.Context(), db)
		require.NoError(t, err)
		require.Equal(t, want, count)
		require.InDelta(t, minutes, oldest.Minutes(), 1)
	}
	generation, factor, held := uuid.NewString(), uuid.NewString(), uuid.NewString()
	digest := strings.Repeat("a", 64)
	exec(`INSERT INTO phone_mfa_provider_generations (generation_id, service_namespace, provider_service_sid)
		VALUES ($1, $2, 'VAfixture')`, generation, phoneServiceNamespace)
	exec(`INSERT INTO user_mfa_phone_factors (factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version,
			destination_digest, enabled, consent_version, consented_at, selected_route, enabled_at)
		VALUES ($1, $2, '\x01', $3, 1, $4, TRUE, 'v1', now(), 'text', now())`, factor, user, make([]byte, phoneNonceSize), digest)
	// An uncertain sign-in: it expired, but its claim still protects the number.
	exec(`INSERT INTO phone_mfa_operations (operation_id, user_id, purpose, factor_id, factor_revision, destination_digest,
			provider_generation, state, dispatch_state, created_at, expires_at)
		VALUES ($1, $2, 'login', $3, $4, $5, $6, 'pending', 'completed', now() - interval '2 hours', now() - interval '1 hour')`,
		held, user, factor, uuid.NewString(), digest, generation)
	exec(`INSERT INTO phone_mfa_destination_claims (service_namespace, destination_digest, owner_operation_id, owner_generation, claimed_at, safe_reuse_after)
		VALUES ($1, $2, $3, $4, now() - interval '2 hours', now() + interval '1 hour')`, phoneServiceNamespace, digest, held, generation)
	exec(`INSERT INTO phone_mfa_consent_events (destination_digest, action, route, consent_version, terms_url, privacy_url, captured_at, retained_until)
		VALUES ($1, 'withdraw', 'text', 'v1', 'https://terms.test', 'https://privacy.test', now() - interval '2 days', now() - interval '30 minutes')`, digest)
	requireOverdue(1, 30)

	result, err := CleanupExpiredPhoneMFA(t.Context(), db, 10)
	require.NoError(t, err)
	require.Equal(t, PhoneMFACleanupResult{ConsentReceipts: 1}, result, "the receipt ends alone")
	requireOverdue(0, 0)

	// A claim protects only what the cleanup keeps. Anything else is late now.
	exec(`UPDATE phone_mfa_operations SET state = 'expired'`)
	requireOverdue(1, 60)
	exec(`UPDATE phone_mfa_operations SET state = 'pending'`)

	exec(`UPDATE phone_mfa_destination_claims SET safe_reuse_after = now() - interval '10 minutes'`)
	requireOverdue(2, 10)
	result, err = CleanupExpiredPhoneMFA(t.Context(), db, 10)
	require.NoError(t, err)
	require.Equal(t, PhoneMFACleanupResult{Operations: 1, DestinationFences: 1}, result)
	requireOverdue(0, 0)

	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = OverduePhoneMFA(stopped, db)
	require.ErrorIs(t, err, context.Canceled)
}
