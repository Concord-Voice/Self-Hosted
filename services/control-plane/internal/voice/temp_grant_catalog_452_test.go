package voice

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/stretchr/testify/require"
)

// The temporary move grant is written onto a voice channel, so every bit it
// allows must sit inside the voice override catalog C_voice (#452, Phase 4
// migration review M4). A bit outside it, such as View Text Channels (bit 10),
// would be refused by Stage B for any other writer and is inert on voice.
func TestTempGrantAllowFitsVoiceCatalog(t *testing.T) {
	require.Zero(t, tempGrantAllow&^rbac.VoiceChannelOverridablePermissions)
}
