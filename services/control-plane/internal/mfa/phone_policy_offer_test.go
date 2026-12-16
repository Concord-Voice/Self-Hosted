package mfa

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhonePolicyOfferFailsClosedWithoutAdapterWhileKeepingExistingFactorVisible(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	factor := seedPolicyPhoneFactor(t, db, operations, userID, true)
	operations.policy = PhonePolicy{Required: true}

	status, err := operations.PhoneStatus(t.Context(), userID)
	require.NoError(t, err)
	assert.True(t, status.Enabled)
	assert.False(t, status.EnrollmentAllowed)
	assert.Equal(t, factor.Routes, status.Routes)
	assert.Equal(t, "+*******0191", status.MaskedPhone)

	offer, err := handler.PhoneChallengeOffer(t.Context(), userID, "policy-no-adapter", false)
	require.NoError(t, err)
	assert.Nil(t, offer)
}

func TestPhonePolicyOfferFailsClosedWhenAdapterFails(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	seedPolicyPhoneFactor(t, db, operations, userID, true)
	operations.policy = PhonePolicy{Required: true, Allow: func(context.Context, *sql.Tx, PhonePolicyRequest) (bool, error) {
		return false, errors.New("policy unavailable")
	}}

	status, err := operations.PhoneStatus(t.Context(), userID)
	require.NoError(t, err)
	assert.True(t, status.Enabled)
	assert.False(t, status.EnrollmentAllowed)
	offer, err := handler.PhoneChallengeOffer(t.Context(), userID, "policy-adapter-failure", false)
	require.NoError(t, err)
	assert.Nil(t, offer)
}

func TestPhonePolicyOfferBindsAccountDestinationRouteAndPurpose(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	factor := seedPolicyPhoneFactor(t, db, operations, userID, true)
	var got []PhonePolicyRequest
	operations.policy = PhonePolicy{Required: true, Allow: func(_ context.Context, _ *sql.Tx, request PhonePolicyRequest) (bool, error) {
		got = append(got, request)
		return request.UserID == userID && request.DestinationDigest == factor.DestinationDigest && request.Route == config.PhoneMFARouteText && request.Purpose == PhonePurposeLogin && request.Phase == PhonePolicyOffer, nil
	}}

	offer, err := handler.PhoneChallengeOffer(t.Context(), userID, "policy-bound", false)
	require.NoError(t, err)
	require.NotNil(t, offer)
	assert.Equal(t, []string{"text"}, offer.Routes)
	require.Len(t, got, 1)
	assert.Equal(t, userID, got[0].UserID)
	assert.Equal(t, factor.DestinationDigest, got[0].DestinationDigest)
	assert.Equal(t, config.PhoneMFARouteText, got[0].Route)
	assert.Equal(t, PhonePurposeLogin, got[0].Purpose)
	assert.Equal(t, PhonePolicyOffer, got[0].Phase)
}

func TestPhonePolicyOfferIsRecheckedAfterPolicyLoss(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	seedPolicyPhoneFactor(t, db, operations, userID, true)
	available := true
	operations.policy = PhonePolicy{Required: true, Allow: func(context.Context, *sql.Tx, PhonePolicyRequest) (bool, error) { return available, nil }}

	first, err := handler.PhoneChallengeOffer(t.Context(), userID, "policy-current", false)
	require.NoError(t, err)
	require.NotNil(t, first)
	available = false
	second, err := handler.PhoneChallengeOffer(t.Context(), userID, "policy-current", false)
	require.NoError(t, err)
	assert.Nil(t, second)
}
