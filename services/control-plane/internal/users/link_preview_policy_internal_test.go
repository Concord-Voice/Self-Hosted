package users

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestLinkPreviewPolicyWriterRequiresMatchingIdentityBeforeBarrier(t *testing.T) {
	ctx := context.Background()
	actor := loginfamily.AccessIdentity{UserID: uuid.New(), SID: uuid.New(), CredentialEpoch: "11111111111111111111111111111111"}
	verified := loginfamily.WithAccessIdentity(ctx, actor)

	// A nil transaction makes the barrier unavailable. An identity mismatch
	// must still be rejected before attempting to acquire it.
	require.ErrorIs(t, guardLinkPreviewPolicyWriter(ctx, nil, actor.UserID, actor.CredentialEpoch), credepoch.ErrEpochMismatch)
	require.ErrorIs(t, guardLinkPreviewPolicyWriter(verified, nil, uuid.New(), actor.CredentialEpoch), credepoch.ErrEpochMismatch)
	require.ErrorIs(t, guardLinkPreviewPolicyWriter(verified, nil, actor.UserID, ""), credepoch.ErrEpochMismatch)

	err := guardLinkPreviewPolicyWriter(verified, nil, actor.UserID, actor.CredentialEpoch)
	var failure *linkPreviewPolicyOperationError
	require.ErrorAs(t, err, &failure)
	require.Equal(t, "writer_barrier", failure.operation)
	require.NotErrorIs(t, err, credepoch.ErrEpochMismatch)
}
