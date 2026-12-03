package rbac

// Security#71 Task 1.2: the pure helpers of the any-rank sub-permissions. The
// split keeps a set flag whose base permission is off in its own column; the
// merge is what every response carries, and it is the flag state.

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnyRankParent_MapsExactly(t *testing.T) {
	require.Len(t, anyRankParent, 3)
	assert.Equal(t, Permission(1<<18), anyRankParent[Permission(1<<33)])
	assert.Equal(t, Permission(1<<19), anyRankParent[Permission(1<<34)])
	assert.Equal(t, Permission(1<<20), anyRankParent[Permission(1<<35)])
}

func TestSplitAnyRank_Matrix(t *testing.T) {
	s := int64(AnyRankPermissions)
	cases := []struct{ in, live, inactive int64 }{
		{1 << 33, 0, 1 << 33},
		{1<<18 | 1<<33, 1<<18 | 1<<33, 0},
		{1<<20 | 1<<35 | 1<<33, 1<<20 | 1<<35, 1 << 33},
		{s, 0, s},
		{int64(ConcretePermissions), int64(ConcretePermissions), 0},
		{int64(PermAdministrator) | 1<<34, int64(PermAdministrator), 1 << 34},
		{0, 0, 0},
	}
	for _, tc := range cases {
		live, inactive := splitAnyRank(tc.in)
		assert.Equal(t, tc.live, live, "live half of %d", tc.in)
		assert.Equal(t, tc.inactive, inactive, "inactive half of %d", tc.in)
	}
}

// The split is lossless and puts a sub-bit in exactly one column: the live
// column when its base permission is on, the inactive column when it is off.
// The two halves then meet both database CHECKs.
func TestSplitMergeAnyRank_RoundTripProperty(t *testing.T) {
	s := int64(AnyRankPermissions)
	//nolint:gosec // G404: a fixed seed makes the property test reproducible; this is not security randomness.
	r := rand.New(rand.NewPCG(71, 25))
	for i := 0; i < 10000; i++ {
		p := r.Int64() // non-negative: 63 random bits
		live, inactive := splitAnyRank(p)
		require.Equal(t, p, mergeAnyRank(live, inactive), "round trip of %d", p)
		require.Zero(t, inactive&^s, "inactive holds only sub-bits for %d", p)
		require.Zero(t, (inactive>>33)&(live>>18)&7, "an inactive sub-bit beside its live parent for %d", p)
		require.Zero(t, (live>>33)&^(live>>18)&7, "a live sub-bit without its parent for %d", p)
	}
}

func TestAnyRankChangeVerdict_Matrix(t *testing.T) {
	nonAdmin := PermManageRoles | PermMoveMembers
	for _, actor := range []struct {
		name    string
		isOwner bool
		perms   Permission
	}{
		{"non-admin", false, nonAdmin},
		{"owner", true, nonAdmin},
		{"administrator", false, PermAdministrator},
	} {
		assert.Zero(t, anyRankChangeVerdict(0, actor.isOwner, actor.perms), "no change: %s", actor.name)
	}
	assert.Equal(t, Permission(1<<35), anyRankChangeVerdict(1<<35, false, nonAdmin))
	assert.Zero(t, anyRankChangeVerdict(1<<35, true, nonAdmin), "the owner")
	assert.Zero(t, anyRankChangeVerdict(1<<35, false, PermAdministrator|PermManageRoles), "an Administrator")
}

func TestAnyRankChanged_MergedValues(t *testing.T) {
	assert.Zero(t, anyRankChanged(1<<20|1<<35, 1<<35), "turning the base permission on keeps the flag")
	assert.Equal(t, Permission(1<<35), anyRankChanged(1<<20, 1<<20|1<<35), "clearing the flag")
}

func TestSubPermissionsInDeny_Matrix(t *testing.T) {
	assert.Equal(t, Permission(1<<33), subPermissionsInDeny(1<<33))
	assert.Zero(t, subPermissionsInDeny(1<<18))
	assert.Equal(t, AnyRankPermissions, subPermissionsInDeny(int64(AnyRankPermissions)|1<<18))
}
