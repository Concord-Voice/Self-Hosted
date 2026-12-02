package voice

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/stretchr/testify/require"
)

// A temporary move grant confers View, Join and Speak and nothing else: no
// voice moderation bit and no any-rank sub-permission (Security#71, D-P19).
// Widening tempGrantAllow must fail here, not pass review.
func TestTempGrantAllow_CarriesNoModerationBits(t *testing.T) {
	moderation := rbac.PermMuteMembers | rbac.PermDeafenMembers | rbac.PermMoveMembers | rbac.AnyRankPermissions
	require.Zero(t, tempGrantAllow&moderation)
	require.Equal(t, rbac.Permission(197120), tempGrantAllow)
}
