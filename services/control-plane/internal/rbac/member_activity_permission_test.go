package rbac_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/stretchr/testify/assert"
)

// Regression coverage for the server-only activity projection. Its grant must
// remain explicit, survive the Administrator expansion, and never become a
// channel override or a default moderation permission.
func TestViewMemberActivityPermissionContract(t *testing.T) {
	t.Run("bit and public name are pinned", func(t *testing.T) {
		assert.Equal(t, rbac.Permission(1<<38), rbac.PermViewMemberActivity)
		assert.Equal(t, "view_member_activity", rbac.PermissionNames[rbac.PermViewMemberActivity])
		assert.True(t, rbac.ConcretePermissions.Has(rbac.PermViewMemberActivity))
		assert.True(t, rbac.ServerOnlyPermissions.Has(rbac.PermViewMemberActivity))
	})

	t.Run("not implicitly granted to defaults", func(t *testing.T) {
		assert.False(t, rbac.BasePermissions.Has(rbac.PermViewMemberActivity))
		assert.False(t, rbac.ModeratorPermissions.Has(rbac.PermViewMemberActivity))
		assert.False(t, rbac.AdminPermissions.Has(rbac.PermViewMemberActivity))
		assert.True(t, rbac.OwnerPermissions.Has(rbac.PermViewMemberActivity))
	})

	t.Run("not a channel override", func(t *testing.T) {
		assert.False(t, rbac.TextChannelOverridablePermissions.Has(rbac.PermViewMemberActivity))
		assert.False(t, rbac.VoiceChannelOverridablePermissions.Has(rbac.PermViewMemberActivity))
		assert.False(t, rbac.ChannelOverridablePermissions.Has(rbac.PermViewMemberActivity))
	})

	t.Run("administrator keeps activity visibility under MFA masking", func(t *testing.T) {
		masked := (rbac.MFAMask{Enforcing: true, Enrolled: false}).Apply(rbac.PermAdministrator)
		assert.True(t, masked.Has(rbac.PermViewMemberActivity))
		assert.False(t, rbac.DangerousPermissions.Has(rbac.PermViewMemberActivity))
	})
}
