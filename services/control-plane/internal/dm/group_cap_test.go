package dm

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/stretchr/testify/require"
)

// A bound below the cap would make a full group in a call undeletable.
func TestVoiceCandidateBoundHoldsAFullGroup(t *testing.T) {
	require.GreaterOrEqual(t, maxGroupVoiceCandidates, dmlimits.MaxGroupParticipants)
}
