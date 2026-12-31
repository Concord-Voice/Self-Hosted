package erasurehistory

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/erasureproof"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func attachTestJournal(t *testing.T, s *Service) {
	t.Helper()
	s.Journal = erasureproof.Journal(t, s.DB)
}

func TestCoveredMutationRequiresAdmittedStreamAndBlocksAmbiguousTail(t *testing.T) {
	f := newOperationFixture(t)
	attachTestJournal(t, f.service)
	r := prepare(t, f)
	called := 0
	work := func(_ *sql.Tx) error { called++; return nil }
	require.ErrorIs(t, f.service.coveredMutation(f.ctx, r.OperationID, "content", work), ErrUnavailable)
	require.Zero(t, called)
	confirmReady(t, f, r)
	require.NoError(t, f.service.coveredMutation(f.ctx, r.OperationID, "content", work))
	require.Equal(t, 1, called)
	verified, err := f.service.Journal.Verify(f.ctx, 0)
	require.NoError(t, err)
	require.Len(t, verified, 2)
	require.Equal(t, "admission", verified[0].Kind)
	// The second transaction rolls back. Even a definite local rollback
	// cannot substitute for the designated independent abort witness.
	require.ErrorIs(t, f.service.coveredMutation(f.ctx, r.OperationID, "content", func(*sql.Tx) error { return ErrConflict }), ErrConflict)
	require.ErrorIs(t, f.service.coveredMutation(f.ctx, r.OperationID, "content", work), ErrUnavailable)
	require.Equal(t, 1, called)
	var count int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM erasure_history_mutations WHERE operation_id=$1`, r.OperationID).Scan(&count))
	require.Equal(t, 2, count)
}

func TestCoveredMutationUnavailable(t *testing.T) {
	require.ErrorIs(t, (&Service{}).coveredMutation(context.Background(), uuid.New(), "content", nil), ErrUnavailable)
}
