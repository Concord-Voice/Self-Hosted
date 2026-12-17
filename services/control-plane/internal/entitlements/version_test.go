package entitlements_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBumpUserEntitlementVersion_TxAndDBMonotonic(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	uid := uuid.MustParse(insertUser(t, ts))
	ctx := context.Background()

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	v1, err := entitlements.BumpUserEntitlementVersionTx(ctx, tx, uid)
	require.NoError(t, err)
	assert.Equal(t, int64(1), v1)
	v2, err := entitlements.BumpUserEntitlementVersionTx(ctx, tx, uid)
	require.NoError(t, err)
	assert.Equal(t, int64(2), v2)
	require.NoError(t, tx.Commit())

	v3, err := entitlements.BumpUserEntitlementVersionDB(ctx, ts.DB, uid)
	require.NoError(t, err)
	assert.Equal(t, int64(3), v3)
}

func TestBumpUserEntitlementVersion_NilGuards(t *testing.T) {
	_, err := entitlements.BumpUserEntitlementVersionTx(context.Background(), nil, uuid.New())
	assert.Error(t, err)
	_, err = entitlements.BumpUserEntitlementVersionDB(context.Background(), nil, uuid.New())
	assert.Error(t, err)
}
