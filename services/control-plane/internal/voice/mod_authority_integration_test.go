package voice_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type authorityFixture struct {
	ts       *testhelpers.TestServer
	resolver *rbac.Resolver
	serverID string
	owner    testhelpers.TestUser
	mover    testhelpers.TestUser
	plain    testhelpers.TestUser
}

func newAuthorityFixture(t *testing.T, tag string) authorityFixture {
	t.Helper()
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, tag+"_owner")
	mover := ts.CreateTestUser(t, tag+"_mover")
	plain := ts.CreateTestUser(t, tag+"_plain")
	serverID := ts.CreateTestServer(t, owner.ID, "Authority "+tag)
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, plain.ID, roleMember)
	role := ts.CreateTestRole(t, serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, mover.ID, role)
	return authorityFixture{
		ts:       ts,
		resolver: rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test")),
		serverID: serverID, owner: owner, mover: mover, plain: plain,
	}
}

func (f authorityFixture) tx(t *testing.T) *sql.Tx {
	t.Helper()
	tx, err := f.ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func (f authorityFixture) deny(t *testing.T, channelID, userID string, perm rbac.Permission) {
	t.Helper()
	f.ts.CreateChannelOverride(t, channelID, "user", userID, 0, int64(perm))
}

// requireLegacyBit62 is the liveness check of a legacy-row case: the actor's
// raw value on channelID carries bit 62 before the mask, so a refusal comes
// from dropping the bit and not from a row that never applied.
func (f authorityFixture) requireLegacyBit62(t *testing.T, actorID, channelID string) {
	t.Helper()
	raw, err := f.resolver.RawChannelPermissions(context.Background(), f.ts.DB, f.serverID, actorID, channelID)
	require.NoError(t, err)
	require.NotZero(t, raw&rbac.PermAdministrator, "liveness: the legacy row puts bit 62 on the channel value")
}

func TestFindVoiceChannelsTx_SortedAllRows(t *testing.T) {
	f := newAuthorityFixture(t, "fvc")
	a := f.ts.CreateVoiceChannel(t, f.serverID, "fvc-a")
	b := f.ts.CreateVoiceChannel(t, f.serverID, "fvc-b")
	joinVoice(t, f.ts, a, f.plain.ID)
	joinVoice(t, f.ts, b, f.plain.ID)

	got, err := voice.FindVoiceChannelsTxForTest(context.Background(), f.tx(t), f.serverID, f.plain.ID)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Less(t, got[0], got[1], "ascending by channel id")
	assert.ElementsMatch(t, []string{a, b}, got)

	none, err := voice.FindVoiceChannelsTxForTest(context.Background(), f.tx(t), f.serverID, f.mover.ID)
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestAuthorizeMoveDestinationTx(t *testing.T) {
	f := newAuthorityFixture(t, "amd")
	ctx := context.Background()
	call := func(t *testing.T, dest, actor string, self bool) error {
		need := rbac.PermMoveMembers
		if self {
			need = 0
		}
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, actor, dest, self, need)
		return err
	}

	// Positive control: plain visible destination for a Move holder. It runs in
	// a subtest so its transaction rolls back before the rank seeding below:
	// CreateLegacyChannelOverride's ALTER TABLE waits on any open transaction
	// that has read channel_permission_overrides.
	okDest := f.ts.CreateVoiceChannel(t, f.serverID, "amd-ok")
	t.Run("control: a Move holder reaches a plain visible destination", func(t *testing.T) {
		require.NoError(t, call(t, okDest, f.mover.ID, false))
	})

	otherServer := f.ts.CreateTestServer(t, f.owner.ID, "Authority amd other")
	noView := f.ts.CreateVoiceChannel(t, f.serverID, "amd-noview")
	f.deny(t, noView, f.mover.ID, rbac.PermViewVoiceChannels)
	noJoin := f.ts.CreateVoiceChannel(t, f.serverID, "amd-nojoin")
	f.deny(t, noJoin, f.mover.ID, rbac.PermJoinVoice)
	noMove := f.ts.CreateVoiceChannel(t, f.serverID, "amd-nomove")
	f.deny(t, noMove, f.mover.ID, rbac.PermMoveMembers)

	cases := map[string]string{
		"missing channel":      uuid.New().String(),
		"text channel":         f.ts.CreateTestChannel(t, f.serverID, "amd-text"),
		"other server channel": f.ts.CreateVoiceChannel(t, otherServer, "amd-foreign"),
		"no VIEW":              noView,
		"no JOIN":              noJoin,
		"channel DENY Move":    noMove,
	}
	for name, dest := range cases {
		t.Run(name, func(t *testing.T) {
			err := call(t, dest, f.mover.ID, false)
			require.Error(t, err)
			assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
		})
	}

	t.Run("owner is not narrowed by a channel DENY Move", func(t *testing.T) {
		f.deny(t, noMove, f.owner.ID, rbac.PermMoveMembers)
		require.NoError(t, call(t, noMove, f.owner.ID, false))
	})
	t.Run("self move needs only VIEW and JOIN", func(t *testing.T) {
		require.NoError(t, call(t, okDest, f.plain.ID, true))
	})
	t.Run("non-self without Move is refused", func(t *testing.T) {
		err := call(t, okDest, f.plain.ID, false)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})

	// Rank split (D-P9, A15): Move is the parent, Move plus any-rank the need.
	pair := rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank
	actors := seedRankActors(t, f, "amd", rbac.PermMoveMembers, pair)
	rankDest := f.ts.CreateVoiceChannel(t, f.serverID, "amd-rank")
	f.ts.CreateLegacyChannelOverride(t, rankDest, "user", actors.legacy.ID, int64(rbac.PermAdministrator), 0)
	rankCall := func(t *testing.T, actor testhelpers.TestUser, need rbac.Permission) error {
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, actor.ID, rankDest, false, need)
		return err
	}
	t.Run("rank: Move without the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		require.NoError(t, rankCall(t, actors.parentOnly, rbac.PermMoveMembers), "control: parent is enough for need = parent")
		assert.ErrorIs(t, rankCall(t, actors.parentOnly, pair), voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("rank: without Move is a permission refusal", func(t *testing.T) {
		assert.ErrorIs(t, rankCall(t, actors.none, pair), voice.ErrVoiceModPermissionForTest)
	})
	t.Run("rank: Move plus any-rank passes", func(t *testing.T) {
		assert.NoError(t, rankCall(t, actors.both, pair))
	})
	t.Run("rank: a legacy channel bit 62 never stands in for the any-rank bit", func(t *testing.T) {
		f.requireLegacyBit62(t, actors.legacy.ID, rankDest)
		assert.ErrorIs(t, rankCall(t, actors.legacy, pair), voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("rank: an Administrator role on a server without MFA enforcement passes", func(t *testing.T) {
		assert.NoError(t, rankCall(t, actors.adminOnly, pair))
	})
	t.Run("rank: a self-move needs only VIEW and JOIN", func(t *testing.T) {
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, actors.none.ID, rankDest, true, 0)
		assert.NoError(t, err)
	})
	t.Run("a self-move needs JOIN as well as VIEW", func(t *testing.T) {
		noJoin := f.ts.CreateVoiceChannel(t, f.serverID, "amd-no-join")
		f.deny(t, noJoin, f.plain.ID, rbac.PermJoinVoice)
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.plain.ID, okDest, true, 0)
		require.NoError(t, err, "control: the same actor self-moves where JOIN is not denied")
		_, _, err = voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.plain.ID, noJoin, true, 0)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("a moderated move without Move Members or a self-move with a need is the zero-permission guard", func(t *testing.T) {
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, okDest, false, 0)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
		_, _, err = voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, okDest, true, rbac.PermMoveMembers)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
	})
}

func TestAuthorizeMoveSourcesTx(t *testing.T) {
	f := newAuthorityFixture(t, "ams")
	ctx := context.Background()
	hidden := f.ts.CreateVoiceChannel(t, f.serverID, "ams-hidden")
	f.deny(t, hidden, f.mover.ID, rbac.PermViewVoiceChannels)
	visible := f.ts.CreateVoiceChannel(t, f.serverID, "ams-visible")

	t.Run("hidden source is dropped, visible with Move kept", func(t *testing.T) {
		got, err := voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, rbac.PermMoveMembers, []string{hidden, visible})
		require.NoError(t, err)
		assert.Equal(t, []string{visible}, got)
	})
	t.Run("visible source without Move is refused", func(t *testing.T) {
		noMove := f.ts.CreateVoiceChannel(t, f.serverID, "ams-nomove")
		f.deny(t, noMove, f.mover.ID, rbac.PermMoveMembers)
		_, err := voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, rbac.PermMoveMembers, []string{visible, noMove})
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})

	pair := rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank
	actors := seedRankActors(t, f, "ams", rbac.PermMoveMembers, pair)
	rankSrc := f.ts.CreateVoiceChannel(t, f.serverID, "ams-rank")
	f.ts.CreateLegacyChannelOverride(t, rankSrc, "user", actors.legacy.ID, int64(rbac.PermAdministrator), 0)
	rankCall := func(t *testing.T, actor testhelpers.TestUser) ([]string, error) {
		return voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, actor.ID, pair, []string{rankSrc})
	}
	t.Run("rank: Move without the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		_, err := rankCall(t, actors.parentOnly)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("rank: without Move is a permission refusal", func(t *testing.T) {
		_, err := rankCall(t, actors.none)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("rank: Move plus any-rank keeps the source", func(t *testing.T) {
		got, err := rankCall(t, actors.both)
		require.NoError(t, err)
		assert.Equal(t, []string{rankSrc}, got)
	})
	t.Run("rank: a legacy channel bit 62 never stands in for the any-rank bit", func(t *testing.T) {
		f.requireLegacyBit62(t, actors.legacy.ID, rankSrc)
		_, err := rankCall(t, actors.legacy)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("rank: an Administrator role on a server without MFA enforcement keeps the source", func(t *testing.T) {
		got, err := rankCall(t, actors.adminOnly)
		require.NoError(t, err)
		assert.Equal(t, []string{rankSrc}, got)
	})
	t.Run("a need without Move Members is the zero-permission guard", func(t *testing.T) {
		for _, need := range []rbac.Permission{0, rbac.PermMoveMembersAnyRank} {
			_, err := voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, need, []string{visible})
			assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest, "need %d", need)
		}
	})
}

// On a server that enforces MFA, the mask expands a raw bit 62 of an actor who
// is not enrolled into every non-dangerous concrete bit: VIEW, JOIN, every voice
// bit and the any-rank bits. Every channel-scope voice resolve drops a channel
// override's bit 62 before the mask (D-P9), so a legacy row allowing only bit 62
// confers none of them, on the session filter and the self-move destination as
// on the Move, Disconnect and Revoke paths. For an enrolled member the mask
// leaves the legacy bit 62 in place, and it is dropped the same way.
//
// The Administrator-role cells are regression guards only: on this enforcing
// server the mask expands the raw bit 62 anyway, so they prove a real
// Administrator is not refused, not that actorAdmin decided it. The
// non-enforcing cells and the Administrator move tests in move_test.go prove
// the actorAdmin path.
func TestVoiceChannelOverrideBit62_MFAEnforcing(t *testing.T) {
	f := newAuthorityFixture(t, "mfa62")
	ctx := context.Background()
	testhelpers.SetServerMFAEnforcement(t, f.ts.DB, f.serverID, true)
	pos := 60
	member := func(name string, perms rbac.Permission) testhelpers.TestUser {
		u := f.ts.CreateTestUser(t, "mfa62_"+name)
		f.ts.AddMemberToServer(t, f.serverID, u.ID, roleMember)
		if perms != 0 {
			pos++
			role := f.ts.CreateTestRole(t, f.serverID, "mfa62-"+name, pos, int64(perms))
			f.ts.AssignRoleToUser(t, f.serverID, u.ID, role)
		}
		return u
	}
	muter := member("muter", rbac.PermViewVoiceChannels|rbac.PermMuteMembers)
	viewer := member("viewer", 0)
	selfMover := member("selfmover", 0)
	mover := member("rankmover", rbac.PermMoveMembers)
	var everyone string
	require.NoError(t, f.ts.DB.QueryRowContext(ctx,
		`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&everyone))

	// Every row is planted before a subtest opens a transaction:
	// CreateLegacyChannelOverride's ALTER TABLE waits on an open one.
	legacy := func(channelID string, u testhelpers.TestUser) {
		f.ts.CreateLegacyChannelOverride(t, channelID, "user", u.ID, int64(rbac.PermAdministrator), 0)
	}
	muteCh := f.ts.CreateVoiceChannel(t, f.serverID, "mfa62-mute")
	legacy(muteCh, muter)
	legacy(muteCh, viewer)
	// @all is denied VIEW and JOIN on selfDest, so only the legacy row could
	// give them to selfMover there.
	selfDest := f.ts.CreateVoiceChannel(t, f.serverID, "mfa62-self")
	f.ts.CreateChannelOverride(t, selfDest, "role", everyone, 0, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice))
	legacy(selfDest, selfMover)
	moveCh := f.ts.CreateVoiceChannel(t, f.serverID, "mfa62-move")
	legacy(moveCh, mover)
	// An unenrolled member whose only role holds exactly bit 62: a real
	// Administrator, decided from the raw role permissions.
	admin := member("admin", rbac.PermAdministrator)
	adminCh := f.ts.CreateVoiceChannel(t, f.serverID, "mfa62-admin")
	// Enrolled members, so the mask neither expands nor strips: one holds VIEW
	// and Move by role, the other gets nothing but the legacy row.
	enrolledParent := member("enrolledparent", rbac.PermViewVoiceChannels|rbac.PermMoveMembers)
	enrolledNone := member("enrollednone", 0)
	enrolledCh := f.ts.CreateVoiceChannel(t, f.serverID, "mfa62-enrolled")
	for _, u := range []testhelpers.TestUser{enrolledParent, enrolledNone} {
		testhelpers.EnrollInlineTOTP(t, f.ts.DB, u.ID)
		legacy(enrolledCh, u)
	}

	mutePair := rbac.PermMuteMembers | rbac.PermMuteMembersAnyRank
	movePair := rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank
	specs := func(channelID string) []voicecommand.CommandSpec {
		return []voicecommand.CommandSpec{{ChannelID: &channelID}}
	}

	t.Run("liveness: the masked value carries the any-rank bits", func(t *testing.T) {
		perms, err := f.resolver.ResolveChannelPermissionsTx(ctx, f.tx(t), f.serverID, muter.ID, muteCh)
		require.NoError(t, err)
		require.Equal(t, mutePair, perms&mutePair, "the MFA mask expanded the legacy bit 62")
	})
	t.Run("session filter: the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		_, err := voice.FilterAuthorizedSessionSpecsTxForTest(ctx, f.tx(t), f.resolver, f.serverID, muter.ID,
			rbac.PermMuteMembers, mutePair, specs(muteCh))
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("session filter: the parent is a permission refusal", func(t *testing.T) {
		_, err := voice.FilterAuthorizedSessionSpecsTxForTest(ctx, f.tx(t), f.resolver, f.serverID, viewer.ID,
			rbac.PermMuteMembers, rbac.PermMuteMembers, specs(muteCh))
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("self-move keeps join access while moderated move still needs Move Members", func(t *testing.T) {
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, selfMover.ID, selfDest, true, 0)
		require.NoError(t, err)
		_, _, err = voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, selfMover.ID, selfDest, false, rbac.PermMoveMembers)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("revoke channel check: the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		err := voice.RequireActorVoiceChannelPermTxForTest(ctx, f.tx(t), f.resolver, f.serverID, mover.ID, moveCh,
			rbac.PermMoveMembers, movePair)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("moderated destination: the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, mover.ID, moveCh, false, movePair)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("move sources: the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		_, err := voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, mover.ID, movePair, []string{moveCh})
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})

	t.Run("unenrolled Administrator role (regression): the session filter keeps the spec", func(t *testing.T) {
		got, err := voice.FilterAuthorizedSessionSpecsTxForTest(ctx, f.tx(t), f.resolver, f.serverID, admin.ID,
			rbac.PermMuteMembers, mutePair, specs(adminCh))
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})
	t.Run("unenrolled Administrator role (regression): the moderated destination passes", func(t *testing.T) {
		_, actorAdmin, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, admin.ID, adminCh, false, movePair)
		require.NoError(t, err)
		assert.True(t, actorAdmin, "the raw role bit 62 is a real Administrator")
	})
	t.Run("unenrolled Administrator role (regression): the revoke channel check passes", func(t *testing.T) {
		assert.NoError(t, voice.RequireActorVoiceChannelPermTxForTest(ctx, f.tx(t), f.resolver, f.serverID, admin.ID, adminCh,
			rbac.PermMoveMembers, movePair))
	})

	t.Run("liveness: an enrolled member's masked value keeps the legacy bit 62 unexpanded", func(t *testing.T) {
		perms, err := f.resolver.ResolveChannelPermissionsTx(ctx, f.tx(t), f.serverID, enrolledParent.ID, enrolledCh)
		require.NoError(t, err)
		require.NotZero(t, perms&rbac.PermAdministrator, "the legacy row reaches the masked value")
		require.Zero(t, perms&rbac.PermMoveMembersAnyRank, "the mask did not expand bit 62: the member is enrolled")
	})
	t.Run("liveness: the legacy-only enrolled member's masked value is bit 62 without the any-rank bit", func(t *testing.T) {
		perms, err := f.resolver.ResolveChannelPermissionsTx(ctx, f.tx(t), f.serverID, enrolledNone.ID, enrolledCh)
		require.NoError(t, err)
		require.NotZero(t, perms&rbac.PermAdministrator, "the legacy row reaches the masked value")
		require.Zero(t, perms&rbac.PermMoveMembersAnyRank, "the mask did not expand bit 62: the member is enrolled")
	})
	t.Run("enrolled: the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		err := voice.RequireActorVoiceChannelPermTxForTest(ctx, f.tx(t), f.resolver, f.serverID, enrolledParent.ID, enrolledCh,
			rbac.PermMoveMembers, movePair)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("enrolled: a parent from the legacy row alone is a permission refusal", func(t *testing.T) {
		err := voice.RequireActorVoiceChannelPermTxForTest(ctx, f.tx(t), f.resolver, f.serverID, enrolledNone.ID, enrolledCh,
			rbac.PermMoveMembers, movePair)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
}

func TestFilterAuthorizedSessionSpecsTx(t *testing.T) {
	f := newAuthorityFixture(t, "fas")
	ctx := context.Background()
	muteRole := f.ts.CreateTestRole(t, f.serverID, "Muter", 6, int64(rbac.PermMuteMembers))
	f.ts.AssignRoleToUser(t, f.serverID, f.mover.ID, muteRole)
	hidden := f.ts.CreateVoiceChannel(t, f.serverID, "fas-hidden")
	f.deny(t, hidden, f.mover.ID, rbac.PermViewVoiceChannels)
	allowed := f.ts.CreateVoiceChannel(t, f.serverID, "fas-allowed")
	denied := f.ts.CreateVoiceChannel(t, f.serverID, "fas-denied")
	f.deny(t, denied, f.mover.ID, rbac.PermMuteMembers)
	spec := func(ch string) voicecommand.CommandSpec { return voicecommand.CommandSpec{ChannelID: &ch} }
	run := func(t *testing.T, specs ...voicecommand.CommandSpec) ([]voicecommand.CommandSpec, error) {
		return voice.FilterAuthorizedSessionSpecsTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, rbac.PermMuteMembers, rbac.PermMuteMembers, specs)
	}

	t.Run("hidden spec dropped, allowed kept", func(t *testing.T) {
		got, err := run(t, spec(hidden), spec(allowed))
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, allowed, *got[0].ChannelID)
	})
	t.Run("visible channel lacking the permission is refused", func(t *testing.T) {
		_, err := run(t, spec(denied), spec(allowed))
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("empty channel id is an internal error, not a permission refusal", func(t *testing.T) {
		empty := ""
		for _, s := range []voicecommand.CommandSpec{{ChannelID: &empty}, {}} {
			_, err := run(t, s)
			require.Error(t, err)
			assert.NotErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
		}
	})

	pair := rbac.PermMuteMembers | rbac.PermMuteMembersAnyRank
	actors := seedRankActors(t, f, "fas", rbac.PermMuteMembers, pair)
	rankCh := f.ts.CreateVoiceChannel(t, f.serverID, "fas-rank")
	f.ts.CreateLegacyChannelOverride(t, rankCh, "user", actors.legacy.ID, int64(rbac.PermAdministrator), 0)
	rankRun := func(t *testing.T, actor testhelpers.TestUser, parent, need rbac.Permission) ([]voicecommand.CommandSpec, error) {
		return voice.FilterAuthorizedSessionSpecsTxForTest(ctx, f.tx(t), f.resolver, f.serverID, actor.ID, parent, need,
			[]voicecommand.CommandSpec{spec(rankCh)})
	}
	t.Run("rank: parent held without the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		_, err := rankRun(t, actors.parentOnly, rbac.PermMuteMembers, pair)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
		got, err := rankRun(t, actors.parentOnly, rbac.PermMuteMembers, rbac.PermMuteMembers)
		require.NoError(t, err, "control: need = parent keeps the spec")
		assert.Len(t, got, 1)
	})
	t.Run("rank: parent missing is a permission refusal", func(t *testing.T) {
		_, err := rankRun(t, actors.none, rbac.PermMuteMembers, pair)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("rank: parent and any-rank keeps the spec", func(t *testing.T) {
		got, err := rankRun(t, actors.both, rbac.PermMuteMembers, pair)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, rankCh, *got[0].ChannelID)
	})
	t.Run("rank: a legacy channel bit 62 never stands in for the any-rank bit", func(t *testing.T) {
		f.requireLegacyBit62(t, actors.legacy.ID, rankCh)
		_, err := rankRun(t, actors.legacy, rbac.PermMuteMembers, pair)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("rank: an Administrator role on a server without MFA enforcement keeps the spec", func(t *testing.T) {
		testhelpers.SetServerMFAEnforcement(t, f.ts.DB, f.serverID, false)
		got, err := rankRun(t, actors.adminOnly, rbac.PermMuteMembers, pair)
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})
	t.Run("rank: a zero parent or zero need is the zero-permission guard", func(t *testing.T) {
		_, err := rankRun(t, actors.both, 0, pair)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
		_, err = rankRun(t, actors.both, rbac.PermMuteMembers, 0)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
	})
}

func TestRequireActorVoiceChannelPermTx(t *testing.T) {
	f := newAuthorityFixture(t, "rav")
	ctx := context.Background()
	ok := f.ts.CreateVoiceChannel(t, f.serverID, "rav-ok")
	hidden := f.ts.CreateVoiceChannel(t, f.serverID, "rav-hidden")
	f.deny(t, hidden, f.mover.ID, rbac.PermViewVoiceChannels)
	noPerm := f.ts.CreateVoiceChannel(t, f.serverID, "rav-noperm")
	f.deny(t, noPerm, f.mover.ID, rbac.PermMoveMembers)

	call := func(ch string) error {
		return voice.RequireActorVoiceChannelPermTxForTest(ctx, f.tx(t), f.resolver, f.serverID, f.mover.ID, ch, rbac.PermMoveMembers, rbac.PermMoveMembers)
	}
	require.NoError(t, call(ok))
	for name, ch := range map[string]string{"absent": uuid.New().String(), "not VIEW": hidden, "lacks perm": noPerm} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorIs(t, call(ch), voice.ErrVoiceModPermissionForTest)
		})
	}
}

func TestRequireActorVoiceChannelPermTx_Rank(t *testing.T) {
	f := newAuthorityFixture(t, "rvr")
	ctx := context.Background()
	pair := rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank
	actors := seedRankActors(t, f, "rvr", rbac.PermMoveMembers, pair)
	ch := f.ts.CreateVoiceChannel(t, f.serverID, "rvr-ch")
	f.ts.CreateLegacyChannelOverride(t, ch, "user", actors.legacy.ID, int64(rbac.PermAdministrator), 0)
	call := func(t *testing.T, actor testhelpers.TestUser, channel string, parent, need rbac.Permission) error {
		return voice.RequireActorVoiceChannelPermTxForTest(ctx, f.tx(t), f.resolver, f.serverID, actor.ID, channel, parent, need)
	}
	t.Run("parent held without the any-rank bit is a hierarchy refusal", func(t *testing.T) {
		require.NoError(t, call(t, actors.parentOnly, ch, rbac.PermMoveMembers, rbac.PermMoveMembers), "control")
		assert.ErrorIs(t, call(t, actors.parentOnly, ch, rbac.PermMoveMembers, pair), voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("parent missing is a permission refusal", func(t *testing.T) {
		assert.ErrorIs(t, call(t, actors.none, ch, rbac.PermMoveMembers, pair), voice.ErrVoiceModPermissionForTest)
	})
	t.Run("absent channel is a permission refusal", func(t *testing.T) {
		assert.ErrorIs(t, call(t, actors.both, uuid.New().String(), rbac.PermMoveMembers, pair), voice.ErrVoiceModPermissionForTest)
	})
	t.Run("parent and any-rank passes", func(t *testing.T) {
		assert.NoError(t, call(t, actors.both, ch, rbac.PermMoveMembers, pair))
	})
	t.Run("a legacy channel bit 62 never stands in for the any-rank bit", func(t *testing.T) {
		f.requireLegacyBit62(t, actors.legacy.ID, ch)
		assert.ErrorIs(t, call(t, actors.legacy, ch, rbac.PermMoveMembers, pair), voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("an Administrator role on a server without MFA enforcement passes", func(t *testing.T) {
		assert.NoError(t, call(t, actors.adminOnly, ch, rbac.PermMoveMembers, pair))
	})
	t.Run("a zero parent or zero need is the zero-permission guard", func(t *testing.T) {
		assert.ErrorIs(t, call(t, actors.both, ch, 0, pair), voice.ErrVoiceModZeroPermissionForTest)
		assert.ErrorIs(t, call(t, actors.both, ch, rbac.PermMoveMembers, 0), voice.ErrVoiceModZeroPermissionForTest)
	})
}

// Review Focus 1: alternate UUID spellings of the actor in :userId must be
// recognised as a self action (compared canonically).
func TestVoiceModPreamble_AlternateSpellingSelfMove(t *testing.T) {
	f := newAuthorityFixture(t, "alt")
	gin.SetMode(gin.TestMode)
	h := voice.NewHandler(voice.HandlerDeps{DB: f.ts.DB, Log: logger.New("test"), Resolver: f.resolver, Redis: f.ts.Redis})

	type result struct {
		self bool
		ok   bool
	}
	run := func(actorID, targetSpelling string) (result, int) {
		var res result
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("user_id", actorID); c.Next() })
		r.POST("/servers/:id/voice/:userId/probe", func(c *gin.Context) {
			res.self, _, res.ok = voice.AuthorizeVoiceModWithForTest(h, c, rbac.PermMoveMembers, rbac.PermMoveMembersAnyRank, voice.ScopeMoveForTest, true)
			if res.ok {
				c.Status(http.StatusOK)
			}
		})
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/servers/"+f.serverID+"/voice/"+url.PathEscape(targetSpelling)+"/probe", nil)
		r.ServeHTTP(w, req)
		return res, w.Code
	}

	spellings := map[string]string{
		"canonical": f.plain.ID,
		"uppercase": strings.ToUpper(f.plain.ID),
		"braces":    "{" + f.plain.ID + "}",
		"raw hex":   strings.ReplaceAll(f.plain.ID, "-", ""),
	}
	for name, spelling := range spellings {
		t.Run(name, func(t *testing.T) {
			res, code := run(f.plain.ID, spelling)
			assert.Equal(t, http.StatusOK, code, "a plain member acting on themselves needs no Move bit")
			assert.True(t, res.ok)
			assert.True(t, res.self)
		})
	}

	t.Run("positive control: another target without Move is refused", func(t *testing.T) {
		res, code := run(f.plain.ID, strings.ToUpper(f.mover.ID))
		assert.Equal(t, http.StatusForbidden, code)
		assert.False(t, res.ok)
	})
}

// rankActors are members whose server-scope role decides each rank-split case.
// Every one is a plain member (so VIEW and JOIN come from @all) plus:
//   - parentOnly: a role holding the parent bit alone
//   - both: a role holding the parent and the any-rank bit
//   - legacy: the parent role; the test adds a legacy bit-62 channel allow
//   - adminOnly: a role holding PermAdministrator and nothing else
//   - none: no extra role
type rankActors struct {
	parentOnly, both, legacy, adminOnly, none testhelpers.TestUser
}

var rankRolePosition = 20

func seedRankActors(t *testing.T, f authorityFixture, tag string, parent, pair rbac.Permission) rankActors {
	t.Helper()
	mk := func(name string, perms rbac.Permission) testhelpers.TestUser {
		u := f.ts.CreateTestUser(t, tag+"_rk_"+name)
		f.ts.AddMemberToServer(t, f.serverID, u.ID, roleMember)
		if perms != 0 {
			rankRolePosition++
			role := f.ts.CreateTestRole(t, f.serverID, tag+"-rk-"+name, rankRolePosition, int64(perms))
			f.ts.AssignRoleToUser(t, f.serverID, u.ID, role)
		}
		return u
	}
	return rankActors{
		parentOnly: mk("parent", parent),
		both:       mk("both", pair),
		legacy:     mk("legacy", parent),
		adminOnly:  mk("admin", rbac.PermAdministrator),
		none:       mk("none", 0),
	}
}

func TestMayHoldVoicePermSomewhere(t *testing.T) {
	f := newAuthorityFixture(t, "mhv")
	ctx := context.Background()
	pair := rbac.PermMuteMembers | rbac.PermMuteMembersAnyRank
	parent := rbac.PermMuteMembers
	pos := 40
	// member adds a plain member with an optional role of exactly perms.
	member := func(t *testing.T, name string, perms rbac.Permission) (testhelpers.TestUser, string) {
		t.Helper()
		u := f.ts.CreateTestUser(t, "mhv_"+name)
		f.ts.AddMemberToServer(t, f.serverID, u.ID, roleMember)
		role := ""
		if perms != 0 {
			pos++
			role = f.ts.CreateTestRole(t, f.serverID, "mhv-"+name, pos, int64(perms))
			f.ts.AssignRoleToUser(t, f.serverID, u.ID, role)
		}
		return u, role
	}
	may := func(t *testing.T, db *sql.DB, actorID string, bits rbac.Permission) bool {
		t.Helper()
		got, err := voice.MayHoldVoicePermSomewhereForTest(ctx, db, f.serverID, actorID, bits)
		require.NoError(t, err)
		return got
	}

	t.Run("a role holding the parent satisfies the parent but not the pair", func(t *testing.T) {
		u, _ := member(t, "role-parent", parent)
		assert.True(t, may(t, f.ts.DB, u.ID, parent))
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("a role holding the pair satisfies the pair", func(t *testing.T) {
		u, _ := member(t, "role-pair", pair)
		assert.True(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("a member with no role bit and no override holds nothing", func(t *testing.T) {
		u, _ := member(t, "nothing", 0)
		assert.False(t, may(t, f.ts.DB, u.ID, parent))
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("a voice channel user override allowing the pair counts, a text channel one does not", func(t *testing.T) {
		u, _ := member(t, "ovr-user", 0)
		textCh := f.ts.CreateTestChannel(t, f.serverID, "mhv-text")
		f.ts.CreateChannelOverride(t, textCh, "user", u.ID, int64(pair), 0)
		require.False(t, may(t, f.ts.DB, u.ID, pair), "a text channel override holds nothing")
		voiceCh := f.ts.CreateVoiceChannel(t, f.serverID, "mhv-voice-user")
		f.ts.CreateChannelOverride(t, voiceCh, "user", u.ID, int64(pair), 0)
		assert.True(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("an override allowing only the parent does not satisfy the pair", func(t *testing.T) {
		u, _ := member(t, "ovr-half", 0)
		ch := f.ts.CreateVoiceChannel(t, f.serverID, "mhv-voice-half")
		f.ts.CreateChannelOverride(t, ch, "user", u.ID, int64(parent), 0)
		assert.True(t, may(t, f.ts.DB, u.ID, parent))
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("a voice channel override on the actor's own role counts", func(t *testing.T) {
		u, role := member(t, "ovr-role", rbac.PermViewVoiceChannels)
		ch := f.ts.CreateVoiceChannel(t, f.serverID, "mhv-voice-role")
		f.ts.CreateChannelOverride(t, ch, "role", role, int64(pair), 0)
		assert.True(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("an @all override allowing the parent counts for the parent", func(t *testing.T) {
		u, _ := member(t, "ovr-all", 0)
		var everyone string
		require.NoError(t, f.ts.DB.QueryRowContext(ctx,
			`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&everyone))
		ch := f.ts.CreateVoiceChannel(t, f.serverID, "mhv-voice-all")
		require.False(t, may(t, f.ts.DB, u.ID, parent), "control: no allow yet")
		f.ts.CreateChannelOverride(t, ch, "role", everyone, int64(parent), 0)
		// The @all allow reaches every member, so it would hand the parent to
		// each member the later subtests create. Remove it when this one ends.
		t.Cleanup(func() {
			_, err := f.ts.DB.ExecContext(ctx, `DELETE FROM channel_permission_overrides WHERE channel_id = $1`, ch)
			assert.NoError(t, err)
		})
		assert.True(t, may(t, f.ts.DB, u.ID, parent))
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("the owner holds every bit", func(t *testing.T) {
		assert.True(t, may(t, f.ts.DB, f.owner.ID, pair))
	})
	t.Run("raw bit 62 on a role holds every bit", func(t *testing.T) {
		u, _ := member(t, "admin", rbac.PermAdministrator)
		assert.True(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("a legacy channel allow of bit 62 holds nothing", func(t *testing.T) {
		u, _ := member(t, "legacy62", 0)
		ch := f.ts.CreateVoiceChannel(t, f.serverID, "mhv-voice-legacy")
		f.ts.CreateLegacyChannelOverride(t, ch, "user", u.ID, int64(rbac.PermAdministrator), 0)
		assert.False(t, may(t, f.ts.DB, u.ID, parent))
	})
	t.Run("a foreign server's role planted past the foreign key grants nothing", func(t *testing.T) {
		u, _ := member(t, "foreign", 0)
		otherServer := f.ts.CreateTestServer(t, f.owner.ID, "Authority mhv foreign")
		foreignRole := f.ts.CreateTestRole(t, otherServer, "mhv-foreign", 900, int64(pair))
		tx, err := testhelpers.AdminDB(t).BeginTx(ctx, nil)
		require.NoError(t, err)
		_, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = 'replica'`)
		if err == nil {
			_, err = tx.ExecContext(ctx,
				`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
				f.serverID, u.ID, foreignRole)
		}
		if err != nil {
			_ = tx.Rollback()
			require.NoError(t, err, "planting past the FK needs a superuser test role")
		}
		require.NoError(t, tx.Commit())
		var unqualified int64
		require.NoError(t, f.ts.DB.QueryRowContext(ctx, `
			SELECT COALESCE(BIT_OR(r.permissions), 0)
			FROM member_roles mr JOIN roles r ON r.id = mr.role_id
			WHERE mr.server_id = $1 AND mr.user_id = $2`, f.serverID, u.ID).Scan(&unqualified))
		require.Equal(t, int64(pair), unqualified&int64(pair), "liveness: the planted row must carry the pair")
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
		assert.False(t, may(t, f.ts.DB, u.ID, parent))
	})
	t.Run("an override on another server's voice channel grants nothing", func(t *testing.T) {
		u, _ := member(t, "foreign-ovr", 0)
		otherServer := f.ts.CreateTestServer(t, f.owner.ID, "Authority mhv foreign ovr")
		ch := f.ts.CreateVoiceChannel(t, otherServer, "mhv-foreign-voice")
		f.ts.CreateChannelOverride(t, ch, "user", u.ID, int64(pair), 0)
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
	})
	t.Run("zero bits is the zero-permission guard, even for the owner", func(t *testing.T) {
		got, err := voice.MayHoldVoicePermSomewhereForTest(ctx, f.ts.DB, f.serverID, f.owner.ID, 0)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
		assert.False(t, got)
	})
	t.Run("an override on a foreign role planted past the foreign key grants nothing", func(t *testing.T) {
		u, _ := member(t, "foreign-ovr-role", 0)
		otherServer := f.ts.CreateTestServer(t, f.owner.ID, "Authority mhv foreign ovr role")
		foreignRole := f.ts.CreateTestRole(t, otherServer, "mhv-foreign-ovr-role", 901, 0)
		ch := f.ts.CreateVoiceChannel(t, f.serverID, "mhv-voice-foreign-role")
		f.ts.CreateChannelOverride(t, ch, "role", foreignRole, int64(pair), 0)
		tx, err := testhelpers.AdminDB(t).BeginTx(ctx, nil)
		require.NoError(t, err)
		_, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = 'replica'`)
		if err == nil {
			_, err = tx.ExecContext(ctx,
				`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
				f.serverID, u.ID, foreignRole)
		}
		if err != nil {
			_ = tx.Rollback()
			require.NoError(t, err, "planting past the FK needs a superuser test role")
		}
		require.NoError(t, tx.Commit())
		t.Cleanup(func() {
			_, err := f.ts.DB.ExecContext(ctx,
				`DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3`, f.serverID, u.ID, foreignRole)
			assert.NoError(t, err)
			_, err = f.ts.DB.ExecContext(ctx, `DELETE FROM channel_permission_overrides WHERE channel_id = $1`, ch)
			assert.NoError(t, err)
		})
		var unqualified bool
		require.NoError(t, f.ts.DB.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM channel_permission_overrides o
				INNER JOIN member_roles mr ON o.target_type = 'role' AND o.target_id = mr.role_id
				WHERE o.channel_id = $1 AND mr.server_id = $2 AND mr.user_id = $3)`,
			ch, f.serverID, u.ID).Scan(&unqualified))
		require.True(t, unqualified, "liveness: the planted row must reach the override")
		assert.False(t, may(t, f.ts.DB, u.ID, pair))
		assert.False(t, may(t, f.ts.DB, u.ID, parent))
	})
	t.Run("a database failure is an error, not an answer", func(t *testing.T) {
		u, _ := member(t, "dberr", parent)
		closed, err := sql.Open("postgres", "postgres://invalid.invalid:1/none?sslmode=disable&connect_timeout=1")
		require.NoError(t, err)
		require.NoError(t, closed.Close())
		got, err := voice.MayHoldVoicePermSomewhereForTest(ctx, closed, f.serverID, u.ID, parent)
		require.Error(t, err)
		assert.False(t, got)
	})
	t.Run("it reads no voice_participants rows", func(t *testing.T) {
		hook, hookedDB := stmthook.Open(t)
		hook.Arm([]string{"voice_participants"}, nil, nil)
		u, _ := member(t, "stmt", pair)
		require.True(t, may(t, hookedDB, u.ID, pair), "control: the query ran and answered")
		require.True(t, may(t, hookedDB, f.owner.ID, pair))
		require.False(t, may(t, hookedDB, f.plain.ID, pair))
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		assert.Zero(t, seen, "no statement may touch voice_participants")
	})
}
