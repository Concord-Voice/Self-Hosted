package dmblock

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/stretchr/testify/require"
)

// A bound below the cap would answer dm_unavailable to every action in a full group.
func TestSubjectBoundHoldsAFullGroup(t *testing.T) {
	require.GreaterOrEqual(t, maxDMSubjects, dmlimits.MaxGroupParticipants)
}
