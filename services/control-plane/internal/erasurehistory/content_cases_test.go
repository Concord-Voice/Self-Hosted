package erasurehistory

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestContentWorkerRejectsMissingWorkerDependencies(t *testing.T) {
	var service *Service
	_, err := service.ClaimContent(context.Background(), uuid.New())
	require.ErrorIs(t, err, ErrUnavailable)

	service = &Service{}
	_, err = service.ClaimContent(context.Background(), uuid.Nil)
	require.ErrorIs(t, err, ErrInvalid)
	_, err = service.ClaimContent(context.Background(), uuid.New())
	require.ErrorIs(t, err, ErrUnavailable)

	done, err := service.AdvanceContent(context.Background(), Lease{})
	require.False(t, done)
	require.ErrorIs(t, err, ErrUnavailable)
	require.False(t, errors.Is(err, ErrConflict))
}
