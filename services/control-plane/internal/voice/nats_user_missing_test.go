package voice

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestLockVoiceParticipantUsersTx_MissingUserIsTypedNoOp(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)

	missingID := uuid.New()
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, tx.Rollback())
	})

	err = lockVoiceParticipantUsersTx(
		context.Background(), tx, []uuid.UUID{missingID}, dmblock.LockShare,
	)
	require.Error(t, err)
	require.ErrorIs(t, err, errVoiceParticipantUserMissing)
	require.ErrorIs(t, err, presence.ErrActivityUserMissing)

	var typed *voiceParticipantUsersMissingError
	require.ErrorAs(t, err, &typed)
	require.Equal(t, []uuid.UUID{missingID}, typed.Missing())
	missing := typed.Missing()
	missing[0] = uuid.Nil
	require.Equal(t, []uuid.UUID{missingID}, typed.Missing())
	require.NotContains(t, err.Error(), missingID.String())
}
