package rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoleCategoryAllowVerdict(t *testing.T) {
	t.Run("administrator bypasses", func(t *testing.T) {
		assert.NoError(t, roleCategoryAllowVerdict(PermBan|PermManageRoles, PermManageChannels, PermAdministrator, true))
	})
	t.Run("subset passes", func(t *testing.T) {
		assert.NoError(t, roleCategoryAllowVerdict(PermSendMessages, 0, PermSendMessages|PermManageChannels, false))
	})
	t.Run("allow outside actor refuses", func(t *testing.T) {
		err := roleCategoryAllowVerdict(PermManageChannels, 0, PermSendMessages, false)
		require.ErrorIs(t, err, errEscalationDenied)
	})
	t.Run("inactive any-rank checked when includeInactive", func(t *testing.T) {
		err := roleCategoryAllowVerdict(0, PermManageChannels, PermSendMessages, true)
		require.ErrorIs(t, err, errEscalationDenied)
		assert.NoError(t, roleCategoryAllowVerdict(0, PermManageChannels, PermSendMessages, false))
	})
	t.Run("legacy administrator bit stripped before comparison", func(t *testing.T) {
		assert.NoError(t, roleCategoryAllowVerdict(PermAdministrator, 0, PermSendMessages, false))
	})
}

func TestRoleDenyLiftVerdict(t *testing.T) {
	chRows := []roleDenyOverrideRow{
		{ChannelID: "ch-1", Deny: PermSendMessages},
	}
	catRows := []roleDenyOverrideRow{
		{CategoryID: "cat-1", Deny: PermManageChannels},
	}
	t.Run("administrator bypasses all", func(t *testing.T) {
		assert.NoError(t, roleDenyLiftVerdict(append(chRows, catRows...), PermAdministrator, nil))
	})
	t.Run("channel deny actor lacks in channel refuses", func(t *testing.T) {
		err := roleDenyLiftVerdict(chRows, PermSendMessages, map[string]Permission{"ch-1": PermViewTextChannels})
		require.ErrorIs(t, err, errEscalationDenied)
	})
	t.Run("channel missing from map fails closed", func(t *testing.T) {
		err := roleDenyLiftVerdict(chRows, PermSendMessages, map[string]Permission{})
		require.ErrorIs(t, err, errEscalationDenied)
	})
	t.Run("channel deny actor holds in channel passes", func(t *testing.T) {
		assert.NoError(t, roleDenyLiftVerdict(chRows, 0, map[string]Permission{"ch-1": PermSendMessages | PermViewTextChannels}))
	})
	t.Run("channel admin bit in map passes", func(t *testing.T) {
		assert.NoError(t, roleDenyLiftVerdict(chRows, 0, map[string]Permission{"ch-1": PermAdministrator}))
	})
	t.Run("category deny checked at server scope", func(t *testing.T) {
		require.ErrorIs(t, roleDenyLiftVerdict(catRows, PermSendMessages, nil), errEscalationDenied)
		assert.NoError(t, roleDenyLiftVerdict(catRows, PermManageChannels, nil))
	})
	t.Run("liftedDenyBits ORs all rows", func(t *testing.T) {
		assert.Equal(t, PermSendMessages|PermManageChannels, liftedDenyBits(append(chRows, catRows...)))
	})
}
