package voice

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHasAllPerms(t *testing.T) {
	viewJoin := rbac.PermViewVoiceChannels | rbac.PermJoinVoice
	cases := []struct {
		name     string
		have     rbac.Permission
		required rbac.Permission
		want     bool
	}{
		{"all bits present", viewJoin, viewJoin, true},
		{"one of two bits is not enough", rbac.PermViewVoiceChannels, viewJoin, false},
		{"administrator satisfies everything", rbac.PermAdministrator, viewJoin | rbac.PermSpeak, true},
		{"zero holds nothing", 0, rbac.PermViewVoiceChannels, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hasAllPerms(tc.have, tc.required))
		})
	}
}

func TestResolveActorVoiceChannel_ChannelNotInServerBeforeNotMember(t *testing.T) {
	t.Run("wrapped channel-not-in-server means absent", func(t *testing.T) {
		present, err := classifyVoiceChannelResolveErr(fmt.Errorf("x: %w", rbac.ErrChannelNotInServer))
		require.NoError(t, err)
		assert.False(t, present)
	})
	t.Run("not-member maps to the actor sentinel", func(t *testing.T) {
		_, err := classifyVoiceChannelResolveErr(rbac.ErrNotMember)
		require.Error(t, err)
		assert.True(t, errors.Is(err, errVoiceModActorNotMember))
	})
	t.Run("both sentinels wrapped: channel-not-in-server wins", func(t *testing.T) {
		present, err := classifyVoiceChannelResolveErr(
			fmt.Errorf("%w: %w", rbac.ErrNotMember, rbac.ErrChannelNotInServer))
		require.NoError(t, err)
		assert.False(t, present)
	})
	t.Run("unrelated error propagates and is not a sentinel", func(t *testing.T) {
		boom := errors.New("db down")
		_, err := classifyVoiceChannelResolveErr(boom)
		require.Error(t, err)
		assert.True(t, errors.Is(err, boom))
		assert.False(t, errors.Is(err, errVoiceModActorNotMember))
		assert.False(t, errors.Is(err, errVoiceModPermission))
	})
}

func TestVoiceNeed(t *testing.T) {
	const (
		parent = rbac.PermMuteMembers
		sub    = rbac.PermMuteMembersAnyRank
	)
	t.Run("at or above needs the parent alone", func(t *testing.T) {
		got, err := voiceNeed(rbac.RankAtOrAbove, parent, sub)
		require.NoError(t, err)
		assert.Equal(t, rbac.Permission(262144), got)
	})
	t.Run("below needs the parent and the any-rank bit", func(t *testing.T) {
		got, err := voiceNeed(rbac.RankBelow, parent, sub)
		require.NoError(t, err)
		assert.Equal(t, rbac.Permission(8590196736), got)
	})
	t.Run("self is the hierarchy sentinel", func(t *testing.T) {
		_, err := voiceNeed(rbac.RankSelf, parent, sub)
		assert.ErrorIs(t, err, errVoiceModHierarchy)
	})
	t.Run("the zero rank is an error but not the hierarchy sentinel", func(t *testing.T) {
		_, err := voiceNeed(rbac.VoiceRank(0), parent, sub)
		require.Error(t, err)
		assert.NotErrorIs(t, err, errVoiceModHierarchy)
	})
}

func TestVoiceChannelHasAll(t *testing.T) {
	const pair = rbac.Permission(8590196736) // bits 18 and 33
	cases := []struct {
		name  string
		p     rbac.Permission
		need  rbac.Permission
		admin bool
		want  bool
	}{
		{"a channel value carrying bit 62 never satisfies a pair it lacks", 262144 | rbac.PermAdministrator, pair, false, false},
		{"bit 62 alone never satisfies the parent", rbac.PermAdministrator, 262144, false, false},
		{"every needed bit present", pair, pair, false, true},
		{"one of two bits is not enough", 262144, pair, false, false},
		{"an actor holding raw bit 62 passes with nothing else", rbac.PermAdministrator, pair, true, true},
		{"zero holds nothing", 0, pair, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, voiceChannelHasAll(tc.p, tc.need, tc.admin))
		})
	}
}

// TestVoiceNeedsAreNotDangerous pins the premise that lets actorAdmin, decided
// from raw role bits, skip the MFA mask: the mask withholds only dangerous bits
// from an unenrolled Administrator, and no voice need is one.
func TestVoiceNeedsAreNotDangerous(t *testing.T) {
	needs := rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak |
		rbac.PermMuteMembers | rbac.PermDeafenMembers | rbac.PermMoveMembers |
		rbac.AnyRankPermissions | tempGrantAllow
	assert.Zero(t, needs&rbac.DangerousPermissions)
}

// TestHasAllPermsCallerCensus pins every caller of hasAllPerms, which reads bit
// 62 as every permission. A channel-scope actor check must use
// voiceChannelHasAll (D-P9), so a new caller fails here until it is reviewed.
// Every reference is counted, a call or a function value such as
// "check := hasAllPerms", per top-level function; a function literal counts
// toward the function that encloses it. The declaration's own name is not a
// reference.
func TestHasAllPermsCallerCensus(t *testing.T) {
	want := map[string]int{
		// The pool preflight only refuses and applies its own override bit-62 rule.
		"poolHasVoiceModPerms": 2,
		// Tests the target's VIEW|JOIN to decide whether a temporary grant is needed.
		"decideServerMoveTx": 1,
		// Tests the target's VIEW|JOIN to decide whether a temporary grant is needed.
		"prepareModeratedMove": 1,
		// Self-moves keep the existing join semantics in both preflight and
		// the transaction. Moving someone else uses the moderation check.
		"preflightMoveDestination":   1,
		"authorizeMoveDestinationTx": 1,
		// scopeServer's pool step: the parent, then the rank's need, on the
		// actor's cached server-scope permissions (L10, D-P9).
		"voiceModPoolServer": 2,
		// scopeServer's transaction step: the parent, then the rank's need, on
		// ResolveServerPermissionsTx's server-scope value (L10, D-P9).
		"revalidateVoiceModServerTx": 2,
	}
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	fset := token.NewFileSet()
	got := map[string]int{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			owner := "package scope"
			var declName *ast.Ident
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
				declName = fn.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "hasAllPerms" && id != declName {
					got[owner]++
				}
				return true
			})
		}
	}
	assert.Equal(t, want, got)
}
