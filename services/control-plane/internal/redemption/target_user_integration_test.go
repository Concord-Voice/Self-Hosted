package redemption_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/redemption"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTargetUserCode_NoOracleRejectionAndOwnerSuccess(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "target_owner")
	other := ts.CreateTestUser(t, "target_other")
	ownerID := uuid.MustParse(owner.ID)
	otherID := uuid.MustParse(other.ID)

	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())
	codes, err := issuer.Issue(ctx, redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		GrantParams:  map[string]any{"months": 1},
		Count:        1,
		Prefix:       "V1",
		SingleUse:    true,
		TargetUserID: uuid.NullUUID{UUID: ownerID, Valid: true},
		BatchID:      "test-target-user",
		Context:      redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	require.Len(t, codes, 1)

	engine := redemption.NewEngine(ts.DB, redemption.NewCatalog(), nil)

	// Wrong user must see generic ErrCodeNotValid and leave redemption_count = 0.
	_, err = engine.Redeem(ctx, otherID, codes[0].Plaintext)
	assert.ErrorIs(t, err, redemption.ErrCodeNotValid)

	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT redemption_count FROM redemption_codes WHERE id = $1`, codes[0].ID).Scan(&count))
	assert.Equal(t, 0, count)

	// Rightful owner succeeds.
	outcome, err := engine.Redeem(ctx, ownerID, codes[0].Plaintext)
	require.NoError(t, err)
	assert.NotEmpty(t, outcome.Description)
}

func TestTargetUserCode_ValidationRejectsMultiCodeOrMultiUse(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())
	uid := uuid.NullUUID{UUID: uuid.New(), Valid: true}

	_, err := issuer.Issue(context.Background(), redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		Count:        2,
		SingleUse:    true,
		TargetUserID: uid,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_user_id")

	maxTwo := 2
	_, err = issuer.Issue(context.Background(), redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		Count:        1,
		SingleUse:    false,
		MaxRedeems:   &maxTwo,
		TargetUserID: uid,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_user_id")
}

func TestIssueTx_RollsBackWithCallerTx(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	user := ts.CreateTestUser(t, "tx_rollback_user")
	issuer := redemption.NewIssuer(ts.DB, redemption.NewCatalog(), redemption.NewDBAuditSink())

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	codes, err := issuer.IssueTx(ctx, tx, redemption.IssueSpec{
		GrantKind:    redemption.GrantPremiumSubscription,
		Count:        1,
		SingleUse:    true,
		TargetUserID: uuid.NullUUID{UUID: uuid.MustParse(user.ID), Valid: true},
		BatchID:      "tx-rollback-batch",
		Context:      redemption.IssuerContextCLI,
	})
	require.NoError(t, err)
	require.Len(t, codes, 1)
	require.NoError(t, tx.Rollback())

	var exists bool
	require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM redemption_codes WHERE id = $1)`, codes[0].ID).Scan(&exists))
	assert.False(t, exists)
}
