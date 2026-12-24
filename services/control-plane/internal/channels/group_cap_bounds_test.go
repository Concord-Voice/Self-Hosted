package channels

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/stretchr/testify/require"
)

// A full group rotates with one wrap per participant, about 770 bytes each.
func TestKeyBoundsHoldAFullGroup(t *testing.T) {
	require.GreaterOrEqual(t, maxDMWrappedKeys, dmlimits.MaxGroupParticipants)
	require.GreaterOrEqual(t, maxDMWrappedKeysRequestBytes, dmlimits.MaxGroupParticipants*770)
}
