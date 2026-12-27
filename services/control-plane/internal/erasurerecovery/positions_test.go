package erasurerecovery

import (
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"os"
	"testing"
)

func TestFilePositionsRestartAndBinding(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "positions-")
	require.NoError(t, err)
	b := recoveryBinding()
	positions := &FilePositions{Directory: dir}
	p := Position{Revision: 1, EventID: uuid.New()}
	require.NoError(t, positions.Advance(t.Context(), b, p))
	reopened := &FilePositions{Directory: dir}
	got, found, err := reopened.Load(t.Context(), b)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, p, got)
	require.NoError(t, reopened.Advance(t.Context(), b, p))
	require.ErrorIs(t, reopened.Advance(t.Context(), b, Position{Revision: 1, EventID: uuid.New()}), ErrCoverage)
	require.ErrorIs(t, reopened.Advance(t.Context(), b, Position{Revision: 3, EventID: uuid.New()}), ErrCoverage)
	b.WriterGeneration = uuid.New()
	_, _, err = reopened.Load(t.Context(), b)
	require.ErrorIs(t, err, ErrCoverage)
}
