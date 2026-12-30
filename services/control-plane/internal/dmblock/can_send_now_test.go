package dmblock

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanSendNow_NilDBDenied(t *testing.T) {
	err := CanSendNow(context.Background(), nil, uuid.NewString(), uuid.NewString())
	assert.ErrorIs(t, err, ErrUnavailable)
}

func TestCanSendNow_ParticipantAndBlockStates(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userA, userB, outsider := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, u := range []string{userA, userB, outsider} {
		_, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'hash')`,
			u, "dmt_"+u[:8], "dmt_"+u[:8]+"@example.com")
		require.NoError(t, err)
	}
	convID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, created_by) VALUES ($1, $2)`, convID, userA)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`, convID, userA, userB)
	require.NoError(t, err)

	assert.NoError(t, CanSendNow(ctx, db, convID, userA))
	assert.ErrorIs(t, CanSendNow(ctx, db, convID, outsider), ErrUnavailable)

	// Pending reconciliation denies both participants.
	aLow, bHigh := userA, userB
	if aLow > bHigh {
		aLow, bHigh = bHigh, aLow
	}
	_, err = db.Exec(`INSERT INTO dm_block_reconciliations (user_a_id, user_b_id, operation_id, remove_a, remove_b) VALUES ($1, $2, $3, true, true)`, aLow, bHigh, uuid.NewString())
	require.NoError(t, err)
	assert.ErrorIs(t, CanSendNow(ctx, db, convID, userA), ErrUnavailable)
}
