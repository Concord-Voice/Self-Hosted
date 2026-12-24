package rbac

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
)

// vset is the voice channel's catalog set, the set most cases mask to.
const vset = VoiceChannelOverridablePermissions

func TestEffectiveUserValues_OwnerIgnoresOverrides(t *testing.T) {
	without, with, ignored := effectiveUserValues(true, PermSpeak, channelOverrides{userDeny: PermMuteMembers}, vset)
	assert.True(t, ignored)
	assert.Equal(t, OwnerPermissions&vset, without)
	assert.Equal(t, OwnerPermissions&vset, with)
}

func TestEffectiveUserValues_RawAdministratorIgnoresOverrides(t *testing.T) {
	without, with, ignored := effectiveUserValues(false, PermAdministrator|PermSpeak, channelOverrides{userDeny: PermSpeak}, vset)
	assert.True(t, ignored)
	assert.Equal(t, vset, without)
	assert.Equal(t, vset, with)
}

func TestEffectiveUserValues_Layers(t *testing.T) {
	o := channelOverrides{
		roleAllow: PermSpeak,
		roleDeny:  PermMuteMembers,
		userAllow: PermDeafenMembers,
		userDeny:  PermJoinVoice,
	}
	without, with, ignored := effectiveUserValues(false, PermViewVoiceChannels|PermJoinVoice|PermMuteMembers, o, vset)
	assert.False(t, ignored)
	assert.Equal(t, PermViewVoiceChannels|PermJoinVoice|PermSpeak, without, "the role layers only")
	assert.Equal(t, PermViewVoiceChannels|PermSpeak|PermDeafenMembers, with, "the user layer last, so its deny is final")
}

func TestEffectiveRoleValues_OwnBaselineMaskedToSet(t *testing.T) {
	without, with, ignored := effectiveRoleValues(PermViewVoiceChannels|PermJoinVoice|PermKick, PermSpeak, PermJoinVoice, vset)
	assert.False(t, ignored)
	assert.Equal(t, PermViewVoiceChannels|PermJoinVoice, without, "Kick is outside the voice set")
	assert.Equal(t, PermViewVoiceChannels|PermSpeak, with)
}

func TestEffectiveRoleValues_AdministratorRoleIgnoresOverrides(t *testing.T) {
	without, with, ignored := effectiveRoleValues(PermAdministrator, 0, PermSpeak, vset)
	assert.True(t, ignored)
	assert.Equal(t, vset, without)
	assert.Equal(t, vset, with)
}

// TestEffectiveValues_ClientDraftFormula_Property pins what the client relies
// on: the edited row is the last layer applied, so with_override is
// always (without_override | allow) &^ expandAnyRankDeny(deny), and neither value leaves the set.
// allow here is the live column the resolver reads; the wire's merged allow
// is covered by TestEffectiveOverrides_ClientFormulaHoldsForEveryStoredRow.
func TestEffectiveValues_ClientDraftFormula_Property(t *testing.T) {
	//nolint:gosec // G404: a fixed seed makes the property test reproducible; this is not security randomness.
	r := rand.New(rand.NewPCG(71, 3))
	sets := []Permission{TextChannelOverridablePermissions, VoiceChannelOverridablePermissions, ChannelOverridablePermissions}
	// Int64 is non-negative; clearing bit 62 keeps both bypasses off.
	nonAdmin := func() Permission {
		return Permission(r.Int64()) &^ PermAdministrator
	}
	for i := range 10000 {
		set := sets[i%len(sets)]
		o := channelOverrides{
			roleAllow: Permission(r.Int64()) & set,
			roleDeny:  Permission(r.Int64()) & set,
			userAllow: Permission(r.Int64()) & set,
			userDeny:  Permission(r.Int64()) & set,
		}
		raw := nonAdmin()

		without, with, ignored := effectiveUserValues(false, raw, o, set)
		if ignored || without&^set != 0 || with&^set != 0 || (without|o.userAllow)&^expandAnyRankDeny(o.userDeny) != with {
			t.Fatalf("user case %d: raw=%d o=%+v set=%d -> without=%d with=%d ignored=%v",
				i, raw, o, set, without, with, ignored)
		}

		rolePerms := nonAdmin()
		rowAllow, rowDeny := Permission(r.Int64())&set, Permission(r.Int64())&set
		without, with, ignored = effectiveRoleValues(rolePerms, rowAllow, rowDeny, set)
		if ignored || without&^set != 0 || with&^set != 0 || (without|rowAllow)&^expandAnyRankDeny(rowDeny) != with {
			t.Fatalf("role case %d: role=%d allow=%d deny=%d set=%d -> without=%d with=%d ignored=%v",
				i, rolePerms, rowAllow, rowDeny, set, without, with, ignored)
		}
	}
}
