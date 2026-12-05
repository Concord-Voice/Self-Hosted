package rbac

// Security#71 Task 1.2: the pure helpers of the any-rank sub-permissions. The
// split keeps a set flag whose base permission is off in its own column; the
// merge is what every response carries, and it is the flag state.

import (
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each pair is named: 33 on 18, 34 on 19, 35 on 20. A sub-bit beside the
// wrong parent goes inactive.
func TestSplitAnyRank_Matrix(t *testing.T) {
	s := int64(AnyRankPermissions)
	cases := []struct{ in, live, inactive int64 }{
		{1 << 33, 0, 1 << 33},
		{1<<18 | 1<<33, 1<<18 | 1<<33, 0},
		{1<<19 | 1<<34, 1<<19 | 1<<34, 0},
		{1<<18 | 1<<34, 1 << 18, 1 << 34},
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

// Security#71 Task 1.3 (D-P32, LD): the gate compares merged values, so it
// fires when a flag is set, whatever its base state, and never when a base
// permission is turned on or off or a flag is cleared.
func TestGrantsDangerous_MergedAnyRank(t *testing.T) {
	assert.True(t, grantsDangerous(0, 1<<35), "setting 35 with Move off")
	assert.True(t, grantsDangerous(1<<20, 1<<20|1<<35), "setting 35 with Move on")
	assert.False(t, grantsDangerous(mergeAnyRank(0, 1<<35), 1<<20|1<<35), "turning Move on")
	assert.False(t, grantsDangerous(1<<20|1<<35, 1<<35), "turning Move off")
	assert.False(t, grantsDangerous(1<<20|1<<35, 1<<20), "clearing 35")
	assert.False(t, grantsDangerous(mergeAnyRank(0, 1<<33), 1<<33), "re-sending a flag whose base is off")
}

// The override gate's prior reads are the merged allow, under the lock the
// upsert takes anyway; the copy arm reads no inactive column (LF, D-P32).
// Kills: a prior read on the live column only; the lock dropped.
func TestOverrideGateQueries_MergedPriorUnderLock(t *testing.T) {
	for name, q := range map[string]string{
		"channel":  channelOverridePriorAllowQuery,
		"category": categoryOverridePriorAllowQuery,
	} {
		assert.Contains(t, q, "SELECT allow | inactive_any_rank FROM", name)
		assert.True(t, strings.HasSuffix(strings.TrimSpace(q), "FOR NO KEY UPDATE"), name)
	}
	assert.NotContains(t, categoryCopyFiresQuery, "inactive_any_rank")
}

// #452 R4's final bits and R5's gain leave S out (D-P28). R4 masks S after
// the supersession OR (review findings F4, B2), so a supersession carrying S
// leaves S to the verdict while every other bit stays in R4.
// Kills: the mask on R1's changed only; R5 counting S.
func TestDelegatedOverrideDecision_R4AndR5ExcludeAnyRank(t *testing.T) {
	user := overrideTarget{targetType: "user", actorOutranks: true}
	held := Permission(459264) // tempGrantAllow | 1<<18
	grant := overrideBits{allow: 197120}
	carrying := overrideBits{allow: 197120 | 1<<18 | 1<<33}
	assert.NoError(t, delegatedOverrideDecision(held, 0, 0, grant, &carrying, true, user),
		"a supersession carrying S leaves S to the verdict")
	unheld := overrideBits{allow: 197120 | 1<<18 | 1<<19}
	assert.ErrorIs(t, delegatedOverrideDecision(held, 0, 0, grant, &unheld, true, user), errDelegationR4ChangedBitNotHeld,
		"a bit outside S stays in R4 after the supersession OR")
	flagOnly := overrideBits{allow: 1 << 33}
	assert.NoError(t, delegatedOverrideDecision(0, 0, 0, overrideBits{}, &flagOnly, false, user), "a change of S alone")

	everyone := overrideTarget{targetType: "role", isDefault: true}
	before := Permission(1<<18 | 1<<30)
	inactive := overrideBits{allow: 1 << 33}
	on := overrideBits{allow: 1<<18 | 1<<33}
	assert.NoError(t, delegatedOverrideDecision(before, before, before|1<<33, inactive, &on, false, everyone),
		"the set flag taking effect for the actor is no gain")
	gain := overrideBits{allow: 1<<19 | 1<<33}
	assert.ErrorIs(t, delegatedOverrideDecision(before|1<<19, before, before|1<<19|1<<33, inactive, &gain, false, everyone),
		errDelegationR5SelfGain, "gaining a base permission")
}

// A deny that carries a sub-bit is refused with the 400 and the refused bits.
// A deny of a base permission alone passes and writes nothing.
func TestRejectOverrideSubPermissionDeny_Matrix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name    string
		deny    int64
		invalid string
	}{
		{"one sub-bit", 1 << 33, "8589934592"},
		{"a base permission only", 1 << 18, ""},
		{"every sub-bit and a base permission", int64(AnyRankPermissions) | 1<<18, "60129542144"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ok := rejectOverrideSubPermissionDeny(c, UpsertOverrideRequest{Deny: tc.deny})
			if tc.invalid == "" {
				assert.True(t, ok)
				assert.Zero(t, w.Body.Len(), "no body is written")
				return
			}
			assert.False(t, ok)
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, `{"error":"\"Any rank\" permissions cannot be denied","sub_permission_deny":true,"invalid_bits":"`+
				tc.invalid+`"}`, w.Body.String())
		})
	}
}
