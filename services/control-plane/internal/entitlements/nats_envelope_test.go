package entitlements_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTierChangeEnvelope_SignVerifyRoundTrip(t *testing.T) {
	key := entitlements.DeriveTierChangeHMACKey("test-jwt-secret")
	require.NotEmpty(t, key)

	uid := uuid.New()
	now := time.Now().UTC()
	raw, err := entitlements.SignTierChangeEnvelope(key, uid, 42, true, now)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(raw), entitlements.TierChangeEnvelopeMaxBytes)
	assert.NotContains(t, string(raw), "premium")
	assert.NotContains(t, string(raw), "free")

	parsed, err := entitlements.VerifyTierChangeEnvelope(key, raw)
	require.NoError(t, err)
	assert.Equal(t, uid, parsed.UserID)
	assert.Equal(t, int64(42), parsed.ChangeVersion)
	assert.True(t, parsed.IsDowngrade)
}

func TestTierChangeEnvelope_RejectsInvalidInputs(t *testing.T) {
	key := entitlements.DeriveTierChangeHMACKey("test-jwt-secret")
	otherKey := entitlements.DeriveTierChangeHMACKey("other-jwt-secret")
	uid := uuid.New()
	now := time.Now().UTC()

	valid, err := entitlements.SignTierChangeEnvelope(key, uid, 7, false, now)
	require.NoError(t, err)

	t.Run("oversized payload rejected before JSON decode", func(t *testing.T) {
		big := make([]byte, entitlements.TierChangeEnvelopeMaxBytes+1)
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(key, big)
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeTooLarge)
	})

	t.Run("wrong key rejected", func(t *testing.T) {
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(otherKey, valid)
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeInvalid)
	})

	t.Run("tampered isDowngrade rejected", func(t *testing.T) {
		tampered := strings.Replace(string(valid), `"isDowngrade":false`, `"isDowngrade":true`, 1)
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(key, []byte(tampered))
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeInvalid)
	})

	t.Run("unknown JSON field rejected", func(t *testing.T) {
		extra := strings.Replace(string(valid), `"version":1`, `"version":1,"tier":"premium"`, 1)
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(key, []byte(extra))
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeInvalid)
	})

	t.Run("stale timestamp rejected", func(t *testing.T) {
		stale, signErr := entitlements.SignTierChangeEnvelope(key, uid, 7, false, now.Add(-2*time.Minute))
		require.NoError(t, signErr)
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(key, stale)
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeInvalid)
	})

	t.Run("non-positive changeVersion rejected at sign and verify", func(t *testing.T) {
		_, signErr := entitlements.SignTierChangeEnvelope(key, uid, 0, false, now)
		assert.Error(t, signErr)
	})

	t.Run("uppercase UUID rejected", func(t *testing.T) {
		upper := strings.Replace(string(valid), uid.String(), strings.ToUpper(uid.String()), 1)
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(key, []byte(upper))
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeInvalid)
	})

	t.Run("trailing JSON token rejected", func(t *testing.T) {
		_, verifyErr := entitlements.VerifyTierChangeEnvelope(key, append(append([]byte{}, valid...), []byte("{}")...))
		assert.ErrorIs(t, verifyErr, entitlements.ErrTierChangeEnvelopeInvalid)
	})
}
