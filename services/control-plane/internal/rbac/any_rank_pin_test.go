package rbac

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Pins for the voice any-rank sub-permissions (Security#71, spec §6). Every
// expected value is a hand-derived literal from the spec's bit table, never a
// value computed from the sets under test, so a wrong constant cannot agree
// with its own expectation.

func TestAnyRankPermissions_PinLiterals(t *testing.T) {
	assert.Equal(t, Permission(8589934592), PermMuteMembersAnyRank, "bit 33")
	assert.Equal(t, Permission(17179869184), PermDeafenMembersAnyRank, "bit 34")
	assert.Equal(t, Permission(34359738368), PermMoveMembersAnyRank, "bit 35")
	assert.Equal(t, Permission(0xE00000000), AnyRankPermissions, "S is bits 33-35")

	assert.Equal(t, "mute_members_any_rank", PermissionNames[PermMuteMembersAnyRank])
	assert.Equal(t, "deafen_members_any_rank", PermissionNames[PermDeafenMembersAnyRank])
	assert.Equal(t, "move_members_any_rank", PermissionNames[PermMoveMembersAnyRank])
}

// S joins C_voice (so C), ConcretePermissions and OwnerPermissions, and never
// C_text, DangerousPermissions or a preset (D-P1, D-P22). Because S is
// concrete and not dangerous, an unenrolled Administrator on an enforcing
// server keeps it through the expansion, and using it is never masked (I5).
func TestAnyRankPermissions_PinCatalogRules(t *testing.T) {
	s := AnyRankPermissions

	assert.Zero(t, s&^VoiceChannelOverridablePermissions, "S is inside C_voice")
	assert.Zero(t, s&TextChannelOverridablePermissions, "S is outside C_text")
	assert.Zero(t, s&DangerousPermissions, "S is never masked at use")
	assert.Zero(t, s&^ConcretePermissions, "S is concrete")
	assert.Equal(t, s, OwnerPermissions&s, "the owner holds S")
	assert.Zero(t, ModeratorPermissions&s, "no preset carries S: Moderator")
	assert.Zero(t, AdminPermissions&s, "no preset carries S: Admin")
	assert.Zero(t, BasePermissions&s, "no preset carries S: Base")

	assert.Equal(t, Permission(0xE5D7FFA08), VoiceChannelOverridablePermissions, "C_voice")
	assert.Equal(t, Permission(0xE5D7FFE08), ChannelOverridablePermissions, "C")
	assert.Equal(t, Permission(0x4D40FC08), TextChannelOverridablePermissions, "C_text is unchanged")
	assert.Equal(t, Permission(0xE103F0200),
		VoiceChannelOverridablePermissions&^TextChannelOverridablePermissions, "voice-only bits 9, 16-21, 28, 33-35")
	assert.Equal(t, Permission(0x4200419B), DangerousPermissions, "DangerousPermissions is unchanged")

	assert.Equal(t, s, MFAMask{Enforcing: true}.Apply(PermAdministrator)&s,
		"an unenrolled Administrator keeps S through the expansion (I5)")
}

// Setting a sub-bit is a dangerous grant: it asks for a step-up on enforcing
// servers (D-P2). The gate fires only for a bit newly conferred, so re-saving
// a value that already holds the bit does not prompt.
func TestDangerousGrantPermissions_PinsAnyRank(t *testing.T) {
	assert.Equal(t, Permission(0x4000000E02000010), dangerousGrantPermissions, "bits 4, 25, 33-35, 62")
	assert.Equal(t, AnyRankPermissions, dangerousGrantPermissions&AnyRankPermissions)

	for _, bit := range []Permission{PermMuteMembersAnyRank, PermDeafenMembersAnyRank, PermMoveMembersAnyRank} {
		assert.True(t, grantsDangerous(0, int64(bit)), "newly conferring %#x is gated", int64(bit))
		assert.False(t, grantsDangerous(int64(bit), int64(bit)), "re-saving %#x is not gated", int64(bit))
	}
}

// The Apply doc comment names the undefined bits that pass through the mask.
// It must list exactly the bits in 0-61 that no Perm* names, so it never calls
// a named bit undefined (spec §6) and never omits an unnamed one.
func TestAnyRankPermissions_ApplyCommentNamesNoNamedBit(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "types.go", nil, parser.ParseComments)
	require.NoError(t, err)

	var doc string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Apply" || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Doc == nil {
			continue
		}
		if recv, ok := fn.Recv.List[0].Type.(*ast.Ident); ok && recv.Name == "MFAMask" {
			doc = strings.Join(strings.Fields(fn.Doc.Text()), " ")
		}
	}
	require.NotEmpty(t, doc, "MFAMask.Apply carries a doc comment")

	m := regexp.MustCompile(`Undefined bits (.+?) pass through`).FindStringSubmatch(doc)
	require.Len(t, m, 2, "the Apply comment names its undefined bits: %q", doc)
	assert.Equal(t, "31–32 and 36–61", m[1])

	undefined := map[int]bool{}
	for _, part := range strings.Split(m[1], " and ") {
		lo, hi, ok := strings.Cut(part, "–")
		require.True(t, ok, "range %q", part)
		from, err := strconv.Atoi(lo)
		require.NoError(t, err)
		to, err := strconv.Atoi(hi)
		require.NoError(t, err)
		require.LessOrEqual(t, from, to, "range %q", part)
		for i := from; i <= to; i++ {
			undefined[i] = true
		}
	}
	for i := 0; i <= 61; i++ {
		_, named := PermissionNames[Permission(1)<<i]
		assert.True(t, named != undefined[i], "bit %d: named %v, listed as undefined %v", i, named, undefined[i])
	}
}
