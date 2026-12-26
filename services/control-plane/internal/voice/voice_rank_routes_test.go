package voice_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// voice any-rank Task 2.3: the voice-local rank rule (D-P8, D-P9) on the session
// mute and deafen and on Disconnect. Without its any-rank bit an actor reaches
// a target of equal or lower rank; with it, every target. A parent permission
// held without the any-rank bit refuses with the hierarchy body, a missing
// parent with the insufficient-permissions body (A15).

const (
	hierarchyBody  = `{"error":"Cannot moderate a member with equal or higher role position"}`
	notInVoiceBody = `{"error":"Target user is not in a voice channel"}`

	// rankSessionBootID is the node boot every rank fixture session claims;
	// each session gets its own generation and socket.
	rankSessionBootID = "71230000-0000-4000-8000-000000000071"

	kindUserModeration = "user_moderation"
	kindDisconnect     = "disconnect"
)

// rankFixture is one server with members at fixed rank positions: the owner,
// admin (position 50, Administrator), actor (position 5, the test's
// permissions), peer (position 5, no voice bits), senior (position 10, no
// voice bits) and lower (@all only). peer, senior, lower, owner and admin are
// in voice channel chX, each with one registered session.
type rankFixture struct {
	ts        *testhelpers.TestServer
	serverID  string
	chX       string
	actorRole string
	owner     testhelpers.TestUser
	admin     testhelpers.TestUser
	actor     testhelpers.TestUser
	peer      testhelpers.TestUser
	senior    testhelpers.TestUser
	lower     testhelpers.TestUser
}

func newRankFixture(t *testing.T, tag string, actorPerms rbac.Permission) rankFixture {
	t.Helper()
	return buildRankFixture(t, setupTS(t), tag, actorPerms)
}

func buildRankFixture(t *testing.T, ts *testhelpers.TestServer, tag string, actorPerms rbac.Permission) rankFixture {
	t.Helper()
	f := rankFixture{ts: ts}
	f.owner = ts.CreateTestUser(t, tag+"_owner")
	f.admin = ts.CreateTestUser(t, tag+"_admin")
	f.actor = ts.CreateTestUser(t, tag+"_actor")
	f.peer = ts.CreateTestUser(t, tag+"_peer")
	f.senior = ts.CreateTestUser(t, tag+"_senior")
	f.lower = ts.CreateTestUser(t, tag+"_lower")
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "Rank "+tag)
	for _, u := range []testhelpers.TestUser{f.admin, f.actor, f.peer, f.senior, f.lower} {
		ts.AddMemberToServer(t, f.serverID, u.ID, roleMember)
	}
	ts.AssignRoleToUser(t, f.serverID, f.admin.ID, ts.CreateTestRole(t, f.serverID, "Admin", 50, int64(rbac.PermAdministrator)))
	f.actorRole = ts.CreateTestRole(t, f.serverID, "Actor", 5, int64(actorPerms))
	ts.AssignRoleToUser(t, f.serverID, f.actor.ID, f.actorRole)
	ts.AssignRoleToUser(t, f.serverID, f.peer.ID, ts.CreateTestRole(t, f.serverID, "Peer", 5, 0))
	ts.AssignRoleToUser(t, f.serverID, f.senior.ID, ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
	f.chX = ts.CreateVoiceChannel(t, f.serverID, tag+"-x")
	for _, u := range []testhelpers.TestUser{f.peer, f.senior, f.lower, f.owner, f.admin} {
		f.join(t, f.chX, u.ID)
	}
	return f
}

// join puts userID in channelID with one registered session, so a session
// action on them captures exactly that session.
func (f rankFixture) join(t *testing.T, channelID, userID string) {
	t.Helper()
	joinVoice(t, f.ts, channelID, userID)
	f.session(t, channelID, userID)
}

// pending gives userID an unexpired pending admission to channelID and no
// participant row.
func (f rankFixture) pending(t *testing.T, channelID, userID string) {
	t.Helper()
	_, err := f.ts.DB.Exec(`
		INSERT INTO voice_pending_admissions (channel_id, user_id, admission_id, socket_id, expires_at)
		VALUES ($1, $2, $3, $4, clock_timestamp() + INTERVAL '30 seconds')
	`, channelID, userID, uuid.New().String(), "rank-pending-"+uuid.New().String())
	require.NoError(t, err)
	t.Cleanup(func() {
		_, cleanupErr := f.ts.DB.Exec(`DELETE FROM voice_pending_admissions WHERE channel_id = $1 AND user_id = $2`, channelID, userID)
		assert.NoError(t, cleanupErr)
	})
}

// session registers one enforcement session for userID in channelID. Alone it
// leaves the user with no participant row.
func (f rankFixture) session(t *testing.T, channelID, userID string) {
	t.Helper()
	generation := uuid.New().String()
	_, err := f.ts.DB.Exec(`
		INSERT INTO voice_enforcement_sessions
			(session_generation, node_boot_id, room_id, room_kind, user_id, credential_epoch, socket_id)
		VALUES ($1, $2, $3, 'channel', $4, '', $5)
	`, generation, rankSessionBootID, channelID, userID, "rank-"+generation)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, cleanupErr := f.ts.DB.Exec(`DELETE FROM voice_enforcement_sessions WHERE session_generation = $1`, generation)
		assert.NoError(t, cleanupErr)
	})
}

func (f rankFixture) do(t *testing.T, actor testhelpers.TestUser, method, suffix, targetID string, body any) (int, string) {
	t.Helper()
	rec := f.ts.DoRequest(method, voiceEnforcePath(f.serverID, targetID, suffix), body, testhelpers.AuthHeaders(actor.AccessToken))
	return rec.Code, rec.Body.String()
}

// allocatedCommands is the outbox's last allocated sequence. Only an
// accepted decision allocates, and no dispatcher ever lowers it.
func allocatedCommands(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var allocated int64
	require.NoError(t, db.QueryRow(`SELECT last_allocated_sequence FROM voice_command_sequence WHERE id = TRUE`).Scan(&allocated))
	return allocated
}

func outboxCommandsFor(t *testing.T, db *sql.DB, userID, channelID, kind, action string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(*) FROM voice_command_outbox
		WHERE user_id = $1 AND channel_id = $2 AND kind = $3 AND action = $4
	`, userID, channelID, kind, action).Scan(&n))
	return n
}

// expectQueued requires a 202 and a new command for target's session in
// channelID.
func (f rankFixture) expectQueued(t *testing.T, actor testhelpers.TestUser, suffix, targetID, channelID, kind, action string) {
	t.Helper()
	before := allocatedCommands(t, f.ts.DB)
	code, body := f.do(t, actor, http.MethodPost, suffix, targetID, nil)
	require.Equal(t, http.StatusAccepted, code, body)
	assert.Greater(t, allocatedCommands(t, f.ts.DB), before, "an accepted action allocates a command")
	assert.Positive(t, outboxCommandsFor(t, f.ts.DB, targetID, channelID, kind, action), "the command targets the session in the channel")
}

// expectRefused requires the exact status and body and that the refusal
// allocated no command and wrote no outbox row for the target.
func (f rankFixture) expectRefused(t *testing.T, actor testhelpers.TestUser, method, suffix, targetID string, status int, want string) {
	t.Helper()
	before := allocatedCommands(t, f.ts.DB)
	var rows int
	require.NoError(t, f.ts.DB.QueryRow(`SELECT COUNT(*) FROM voice_command_outbox WHERE user_id = $1`, targetID).Scan(&rows))
	code, body := f.do(t, actor, method, suffix, targetID, nil)
	require.Equal(t, status, code, body)
	assert.JSONEq(t, want, body)
	assert.Equal(t, before, allocatedCommands(t, f.ts.DB), "a refusal allocates no command")
	var after int
	require.NoError(t, f.ts.DB.QueryRow(`SELECT COUNT(*) FROM voice_command_outbox WHERE user_id = $1`, targetID).Scan(&after))
	assert.Equal(t, rows, after, "a refusal writes no outbox row for the target")
}

// Attack: a moderator without "Mute any rank" is refused a peer at their own
// position today (strict hierarchy); L2 says equal reach.
func TestUserMute_EqualRank_Queued(t *testing.T) {
	f := newRankFixture(t, "rk_eq", rbac.PermMuteMembers)
	f.expectQueued(t, f.actor, pathUserMute, f.peer.ID, f.chX, kindUserModeration, "mute")
}

// Attack: a moderator without the any-rank bit mutes a higher member or the
// owner.
func TestUserMute_HigherAndOwner_HierarchyWithoutAnyRank(t *testing.T) {
	f := newRankFixture(t, "rk_hi", rbac.PermMuteMembers)
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, f.senior.ID, http.StatusForbidden, hierarchyBody)
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, f.owner.ID, http.StatusForbidden, hierarchyBody)
}

// Attack (inverse): a holder of Mute and "Mute any rank" is refused a higher
// member or the owner.
func TestUserMute_HigherAndOwner_QueuedWithAnyRank(t *testing.T) {
	f := newRankFixture(t, "rk_any", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	f.expectQueued(t, f.actor, pathUserMute, f.senior.ID, f.chX, kindUserModeration, "mute")
	f.expectQueued(t, f.actor, pathUserMute, f.owner.ID, f.chX, kindUserModeration, "mute")
}

func TestUserDeafen_RankRule(t *testing.T) {
	t.Run("deafen reaches an equal member", func(t *testing.T) {
		f := newRankFixture(t, "rk_df_eq", rbac.PermDeafenMembers)
		f.expectQueued(t, f.actor, pathUserDeafen, f.peer.ID, f.chX, kindUserModeration, "deafen")
	})
	t.Run("deafen without any rank is refused a higher member and the owner", func(t *testing.T) {
		f := newRankFixture(t, "rk_df_hi", rbac.PermDeafenMembers)
		f.expectRefused(t, f.actor, http.MethodPost, pathUserDeafen, f.senior.ID, http.StatusForbidden, hierarchyBody)
		f.expectRefused(t, f.actor, http.MethodPost, pathUserDeafen, f.owner.ID, http.StatusForbidden, hierarchyBody)
	})
	t.Run("deafen with any rank reaches a higher member and the owner", func(t *testing.T) {
		f := newRankFixture(t, "rk_df_any", rbac.PermDeafenMembers|rbac.PermDeafenMembersAnyRank)
		f.expectQueued(t, f.actor, pathUserDeafen, f.senior.ID, f.chX, kindUserModeration, "deafen")
		f.expectQueued(t, f.actor, pathUserDeafen, f.owner.ID, f.chX, kindUserModeration, "deafen")
	})
}

// L10: Mute granted only by a channel override enables the session mute in
// that channel, never the persistent server mute, and never a session in a
// visible channel without it. A target only in a channel the actor cannot see
// reads as not in voice.
func TestUserMute_ChannelGrantedMuteOnly(t *testing.T) {
	f := newRankFixture(t, "rk_l10", 0)
	f.ts.CreateChannelOverride(t, f.chX, "role", f.actorRole, int64(rbac.PermMuteMembers), 0)

	f.expectQueued(t, f.actor, pathUserMute, f.lower.ID, f.chX, kindUserModeration, "mute")
	f.expectRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody)

	chY := f.ts.CreateVoiceChannel(t, f.serverID, "rk_l10-y")
	other := f.ts.CreateTestUser(t, "rk_l10_other")
	f.ts.AddMemberToServer(t, f.serverID, other.ID, roleMember)
	f.join(t, chY, other.ID)
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, other.ID, http.StatusForbidden, insufficientBody)

	f.ts.CreateChannelOverride(t, chY, "user", f.actor.ID, 0, int64(rbac.PermViewVoiceChannels))
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, other.ID, http.StatusBadRequest, notInVoiceBody)
}

// I4: an any-rank bit whose parent a channel denies confers nothing, on a
// lower target and on a higher one alike.
func TestUserMute_SubBitWithoutParentConfersNothing(t *testing.T) {
	f := newRankFixture(t, "rk_i4", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, f.lower.ID, http.StatusForbidden, insufficientBody)
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, f.senior.ID, http.StatusForbidden, insufficientBody)
}

// I4 in the transaction: a second voice channel where the actor holds both
// bits admits the request on the pool, so the refusal must come from the
// transaction's per-channel check on chX, where the parent is denied. The hook
// counts the transaction's visibility lock, which the pool never takes.
func TestUserMute_SubBitWithoutParent_RefusedInTransaction(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := buildRankFixture(t, ts, "rk_i4tx", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	ts.CreateVoiceChannel(t, f.serverID, "rk_i4tx-z")
	ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))

	for _, target := range []testhelpers.TestUser{f.lower, f.senior} {
		hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
		f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, target.ID, http.StatusForbidden, insufficientBody)
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		assert.Equal(t, 1, seen, "the pool admitted %s and the transaction refused", target.Username)
	}
}

// L10 for deafen and Disconnect: a channel override alone grants the session
// deafen and the disconnect of a lower member in that channel.
func TestChannelGranted_DeafenAndDisconnect(t *testing.T) {
	t.Run("deafen granted only on chX", func(t *testing.T) {
		f := newRankFixture(t, "rk_l10df", 0)
		f.ts.CreateChannelOverride(t, f.chX, "role", f.actorRole, int64(rbac.PermDeafenMembers), 0)
		f.expectQueued(t, f.actor, pathUserDeafen, f.lower.ID, f.chX, kindUserModeration, "deafen")
		f.expectRefused(t, f.actor, http.MethodPost, pathDeafen, f.lower.ID, http.StatusForbidden, insufficientBody)
	})
	t.Run("move granted only on chX", func(t *testing.T) {
		f := newRankFixture(t, "rk_l10dc", 0)
		f.ts.CreateChannelOverride(t, f.chX, "role", f.actorRole, int64(rbac.PermMoveMembers), 0)
		f.expectQueued(t, f.actor, pathDisconnect, f.lower.ID, f.chX, kindDisconnect, "disconnect")
	})
}

// Race: the actor loses "Mute any rank" after the pool admitted them and before
// the transaction decides. The transaction recomputes the rank's need on its
// own snapshot, so the refusal comes from it: the hook fires at the visibility
// lock, the transaction's first statement, which the pool never runs.
func TestUserMute_LosesAnyRankBeforeTx_Refused(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := buildRankFixture(t, ts, "rk_race", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)

	hook.Arm([]string{"pg_advisory_xact_lock"}, func() error {
		_, err := ts.DB.Exec(`UPDATE roles SET permissions = $1 WHERE id = $2`, int64(rbac.PermMuteMembers), f.actorRole)
		return err
	}, nil)
	f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, f.senior.ID, http.StatusForbidden, hierarchyBody)
	seen, betweenErr := hook.Report()
	require.NoError(t, betweenErr)
	assert.Equal(t, 1, seen, "the pool admitted the request and the transaction took the visibility lock")
}

// D-P14, I5: on a server that enforces MFA, the any-rank bits are outside the
// use-time mask, so an unenrolled holder still acts; an unenrolled
// Administrator reaches the owner.
func TestAnyRank_UnenrolledOnEnforcingServer_StillActs(t *testing.T) {
	f := newRankFixture(t, "rk_mfa", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	testhelpers.SetServerMFAEnforcement(t, f.ts.DB, f.serverID, true)
	f.expectQueued(t, f.actor, pathUserMute, f.senior.ID, f.chX, kindUserModeration, "mute")
	f.expectQueued(t, f.admin, pathUserMute, f.owner.ID, f.chX, kindUserModeration, "mute")
}

// L14: Disconnect follows Move's any-rank bit, and refuses a non-owner acting
// on themselves.
func TestDisconnect_RankRule(t *testing.T) {
	t.Run("move reaches an equal member, not a higher one or the actor", func(t *testing.T) {
		f := newRankFixture(t, "rk_dc", rbac.PermMoveMembers)
		f.join(t, f.chX, f.actor.ID)
		f.expectQueued(t, f.actor, pathDisconnect, f.peer.ID, f.chX, kindDisconnect, "disconnect")
		f.expectRefused(t, f.actor, http.MethodPost, pathDisconnect, f.senior.ID, http.StatusForbidden, hierarchyBody)
		f.expectRefused(t, f.actor, http.MethodPost, pathDisconnect, f.actor.ID, http.StatusForbidden, hierarchyBody)
	})
	t.Run("move any rank reaches a higher member and the owner", func(t *testing.T) {
		f := newRankFixture(t, "rk_dc_any", rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
		f.expectQueued(t, f.actor, pathDisconnect, f.senior.ID, f.chX, kindDisconnect, "disconnect")
		f.expectQueued(t, f.actor, pathDisconnect, f.owner.ID, f.chX, kindDisconnect, "disconnect")
	})
	t.Run("the owner disconnects themselves", func(t *testing.T) {
		f := newRankFixture(t, "rk_dc_own", 0)
		f.expectQueued(t, f.owner, pathDisconnect, f.owner.ID, f.chX, kindDisconnect, "disconnect")
	})
}

// I2: an actor who can hold Move Members on no channel is refused on the pool,
// before the transaction's visibility lock; a positive control shows the lock
// does hold an authorized call.
func TestDisconnect_NoMoveAnywhere_InsufficientBeforeBeginTx(t *testing.T) {
	f := newRankFixture(t, "rk_dc_lock", 0)
	ctx := context.Background()
	tx, err := f.ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, tx, f.serverID))

	type result struct {
		code int
		body string
	}
	call := func(actor testhelpers.TestUser) <-chan result {
		ch := make(chan result, 1)
		go func() {
			rec := f.ts.DoRequest(http.MethodPost, voiceEnforcePath(f.serverID, f.lower.ID, pathDisconnect), nil,
				testhelpers.AuthHeaders(actor.AccessToken))
			ch <- result{rec.Code, rec.Body.String()}
		}()
		return ch
	}

	select {
	case r := <-call(f.actor):
		assert.Equal(t, http.StatusForbidden, r.code, r.body)
		assert.JSONEq(t, insufficientBody, r.body)
	case <-time.After(2 * time.Second):
		t.Fatal("a refused disconnect waited on the visibility lock")
	}

	authorized := call(f.owner)
	select {
	case r := <-authorized:
		t.Fatalf("control: an authorized disconnect completed while the lock was held: %d %s", r.code, r.body)
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, tx.Rollback())
	select {
	case r := <-authorized:
		assert.Equal(t, http.StatusAccepted, r.code, r.body)
	case <-time.After(10 * time.Second):
		t.Fatal("control: the authorized disconnect never completed after the lock was released")
	}
}

func rankResolver(f rankFixture) *rbac.Resolver {
	return rbac.NewResolver(f.ts.DB, rbac.NewPermissionCache(f.ts.Redis), logger.New("test"))
}

// The transaction's rank step: it ranks the target on the transaction's own
// snapshot, sets the need the channel decisions use, and records an owner
// target only for a target the actor does not reach. Server scope ranks the
// target the same way and also requires the need at server scope
// (revalidateVoiceModServerTx).
func TestRevalidateVoiceModAuthorityTx_RankNeedAndOwner(t *testing.T) {
	f := newRankFixture(t, "rk_reval", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	outsider := f.ts.CreateTestUser(t, "rk_reval_outsider")
	ctx := context.Background()
	r := rankResolver(f)
	run := func(t *testing.T, actorID, targetID string, parent, sub rbac.Permission, scope int) (voice.VoiceModRevalidationForTest, error) {
		t.Helper()
		tx, err := f.ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { assert.NoError(t, tx.Rollback()) }()
		return voice.RevalidateVoiceModAuthorityTxForTest(ctx, tx, r, f.serverID, actorID, targetID, parent, sub, scope)
	}
	mute, muteAny := rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank
	move, moveAny := rbac.PermMoveMembers, rbac.PermMoveMembersAnyRank
	session, disconnect := voice.ScopeSessionForTest, voice.ScopeDisconnectForTest

	cases := []struct {
		name          string
		actor, target string
		parent, sub   rbac.Permission
		scope         int
		want          voice.VoiceModRevalidationForTest
	}{
		{"equal target needs the parent", f.actor.ID, f.peer.ID, mute, muteAny, session,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankAtOrAbove, Need: mute}},
		{"higher target needs the pair", f.actor.ID, f.senior.ID, mute, muteAny, session,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankBelow, Need: mute | muteAny}},
		{"owner target needs the pair and is the owner", f.actor.ID, f.owner.ID, mute, muteAny, session,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankBelow, Need: mute | muteAny, TargetIsOwner: true}},
		{"an Administrator does not reach the owner", f.admin.ID, f.owner.ID, move, moveAny, disconnect,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankBelow, Need: move | moveAny, TargetIsOwner: true}},
		{"the owner reaches themselves", f.owner.ID, f.owner.ID, move, moveAny, disconnect,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankAtOrAbove, Need: move}},
		{"an uppercase owner target is the owner", f.actor.ID, strings.ToUpper(f.owner.ID), mute, muteAny, session,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankBelow, Need: mute | muteAny, TargetIsOwner: true}},
		{"move ranks a higher target", f.actor.ID, f.senior.ID, move, moveAny, voice.ScopeMoveForTest,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankBelow, Need: move | moveAny}},
		{"revoke ranks an equal target", f.actor.ID, f.peer.ID, move, moveAny, voice.ScopeRevokeForTest,
			voice.VoiceModRevalidationForTest{Rank: rbac.RankAtOrAbove, Need: move}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := run(t, tc.actor, tc.target, tc.parent, tc.sub, tc.scope)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("a non-owner acting on themselves is the hierarchy refusal", func(t *testing.T) {
		_, err := run(t, f.actor.ID, f.actor.ID, move, moveAny, disconnect)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
	})
	t.Run("a non-member is refused before the rank", func(t *testing.T) {
		_, err := run(t, outsider.ID, f.peer.ID, mute, muteAny, session)
		assert.ErrorIs(t, err, voice.ErrVoiceModActorNotMemberForTest)
	})
	t.Run("a ranked scope without its any-rank bit is the zero-permission guard", func(t *testing.T) {
		_, err := run(t, f.actor.ID, f.senior.ID, mute, 0, session)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
		_, err = run(t, f.actor.ID, f.senior.ID, 0, muteAny, session)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
	})
	t.Run("an unknown scope is an error, never a pass", func(t *testing.T) {
		for _, scope := range []int{0, 99} {
			_, err := run(t, f.owner.ID, f.peer.ID, move, moveAny, scope)
			require.Error(t, err, "scope %d", scope)
			assert.NotErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
			assert.NotErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
		}
	})
	t.Run("server scope ranks the target and requires the need at server scope", func(t *testing.T) {
		server := voice.ScopeServerForTest
		got, err := run(t, f.actor.ID, f.peer.ID, mute, muteAny, server)
		require.NoError(t, err, "an equal target is reached (D-P16)")
		assert.Equal(t, voice.VoiceModRevalidationForTest{Rank: rbac.RankAtOrAbove, Need: mute}, got)
		got, err = run(t, f.actor.ID, f.owner.ID, mute, muteAny, server)
		require.NoError(t, err, "the any-rank bit reaches the owner")
		assert.Equal(t, voice.VoiceModRevalidationForTest{Rank: rbac.RankBelow, Need: mute | muteAny, TargetIsOwner: true}, got)

		_, err = run(t, f.actor.ID, f.actor.ID, mute, muteAny, server)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest, "a non-owner acting on themselves")
		_, err = run(t, f.peer.ID, f.lower.ID, mute, muteAny, server)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest, "no parent at server scope")
		_, err = run(t, f.actor.ID, f.senior.ID, mute, moveAny, server)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest, "the parent without the rank's need at server scope")
		_, err = run(t, f.actor.ID, f.peer.ID, mute, 0, server)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
	})
}

func TestTargetIsServerOwnerTx(t *testing.T) {
	f := newRankFixture(t, "rk_owner", 0)
	ctx := context.Background()
	check := func(t *testing.T, serverID, targetID string) (bool, error) {
		t.Helper()
		tx, err := f.ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { assert.NoError(t, tx.Rollback()) }()
		return voice.TargetIsServerOwnerTxForTest(ctx, tx, serverID, targetID)
	}
	for name, spelling := range map[string]string{
		"canonical": f.owner.ID,
		"uppercase": strings.ToUpper(f.owner.ID),
		"braces":    "{" + f.owner.ID + "}",
	} {
		t.Run("owner, "+name, func(t *testing.T) {
			got, err := check(t, f.serverID, spelling)
			require.NoError(t, err)
			assert.True(t, got)
		})
	}
	t.Run("an Administrator is not the owner", func(t *testing.T) {
		got, err := check(t, f.serverID, f.admin.ID)
		require.NoError(t, err)
		assert.False(t, got)
	})
	t.Run("a missing server is an error", func(t *testing.T) {
		got, err := check(t, uuid.New().String(), f.owner.ID)
		require.Error(t, err)
		assert.False(t, got)
	})
	t.Run("an invalid target is an error", func(t *testing.T) {
		got, err := check(t, f.serverID, "not-a-uuid")
		require.Error(t, err)
		assert.False(t, got)
	})
}

// The ranked preamble's guards: a missing parent or any-rank bit, or an
// unknown scope, is a 500 before any permission read, and a failed rank read
// skips the rank step (I2) instead of refusing or granting.
func TestVoiceModPreamble_RankedScopeGuards(t *testing.T) {
	f := newRankFixture(t, "rk_pre", rbac.PermMuteMembers)
	gin.SetMode(gin.TestMode)
	healthy := voice.NewHandler(voice.HandlerDeps{DB: f.ts.DB, Log: logger.New("test"), Resolver: rankResolver(f), Redis: f.ts.Redis})
	broken := voice.NewHandler(voice.HandlerDeps{
		DB: f.ts.DB, Log: logger.New("test"), Resolver: testhelpers.BrokenResolver(t, f.ts.Redis), Redis: f.ts.Redis,
	})
	probe := func(h *voice.Handler, actorID, targetID string, parent, sub rbac.Permission, scope int) (int, string) {
		r := gin.New()
		r.Use(func(c *gin.Context) { c.Set("user_id", actorID); c.Next() })
		r.POST("/servers/:id/voice/:userId/probe", func(c *gin.Context) {
			if _, _, ok := voice.AuthorizeVoiceModWithForTest(h, c, parent, sub, scope, false); ok {
				c.Status(http.StatusOK)
			}
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/servers/"+f.serverID+"/voice/"+targetID+"/probe", nil))
		return w.Code, w.Body.String()
	}
	const failedBody = `{"error":"Failed to check permissions"}`
	mute, muteAny := rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank

	code, body := probe(healthy, f.actor.ID, f.peer.ID, mute, muteAny, voice.ScopeSessionForTest)
	require.Equal(t, http.StatusOK, code, "control: an equal target passes: %s", body)

	for name, tc := range map[string]struct {
		parent, sub rbac.Permission
		scope       int
	}{
		"session without its any-rank bit": {mute, 0, voice.ScopeSessionForTest},
		"server without its any-rank bit":  {mute, 0, voice.ScopeServerForTest},
		"server without its parent":        {0, muteAny, voice.ScopeServerForTest},
		"disconnect without its parent":    {0, rbac.PermMoveMembersAnyRank, voice.ScopeDisconnectForTest},
		"zero scope":                       {mute, muteAny, 0},
		"unknown scope":                    {mute, muteAny, 99},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := probe(healthy, f.actor.ID, f.peer.ID, tc.parent, tc.sub, tc.scope)
			assert.Equal(t, http.StatusInternalServerError, code)
			assert.JSONEq(t, failedBody, body)
		})
	}

	t.Run("a non-owner disconnecting themselves is the pool's hierarchy refusal", func(t *testing.T) {
		code, body := probe(healthy, f.actor.ID, f.actor.ID, rbac.PermMoveMembers, rbac.PermMoveMembersAnyRank, voice.ScopeDisconnectForTest)
		assert.Equal(t, http.StatusForbidden, code)
		assert.JSONEq(t, hierarchyBody, body, "self is refused before the Move step, which this actor would fail")
		code, body = probe(healthy, f.owner.ID, f.owner.ID, rbac.PermMoveMembers, rbac.PermMoveMembersAnyRank, voice.ScopeDisconnectForTest)
		assert.Equal(t, http.StatusOK, code, "control: the owner reaches themselves: %s", body)
	})
	t.Run("a failed rank read skips the rank step", func(t *testing.T) {
		code, body := probe(healthy, f.actor.ID, f.senior.ID, mute, muteAny, voice.ScopeSessionForTest)
		require.Equal(t, http.StatusForbidden, code, "control: a healthy read refuses the higher target")
		require.JSONEq(t, hierarchyBody, body)
		code, body = probe(broken, f.actor.ID, f.senior.ID, mute, muteAny, voice.ScopeSessionForTest)
		assert.Equal(t, http.StatusOK, code, "the unknown rank needs only the parent on the pool: %s", body)
		code, body = probe(broken, f.peer.ID, f.lower.ID, mute, muteAny, voice.ScopeSessionForTest)
		assert.Equal(t, http.StatusForbidden, code)
		assert.JSONEq(t, insufficientBody, body, "the parent step still runs")
	})
}

// voice any-rank Task 2.4: the persistent server mute and deafen and their undo
// (scopeServer, L10, L11, L13). The actor needs the parent at server scope,
// then the rank rule on that same server-scope value, then the rank's need on
// every visible voice channel the target is in (D-P11). A channel the actor
// cannot see does not block (D-P12).

// member adds a new member to the fixture's server with @all only.
func (f rankFixture) member(t *testing.T, name string) testhelpers.TestUser {
	t.Helper()
	u := f.ts.CreateTestUser(t, name)
	f.ts.AddMemberToServer(t, f.serverID, u.ID, roleMember)
	return u
}

// hiddenChannel creates a voice channel on which the actor is denied View
// Voice Channels and the extra bits in deny.
func (f rankFixture) hiddenChannel(t *testing.T, name string, deny rbac.Permission) string {
	t.Helper()
	ch := f.ts.CreateVoiceChannel(t, f.serverID, name)
	f.ts.CreateChannelOverride(t, ch, "user", f.actor.ID, 0, int64(rbac.PermViewVoiceChannels|deny))
	return ch
}

// serverFlags reads the target's persisted server_muted and server_deafened.
func (f rankFixture) serverFlags(t *testing.T, userID string) (muted, deafened bool) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2`,
		f.serverID, userID).Scan(&muted, &deafened))
	return muted, deafened
}

// expectServerOK requires a 200 from a server mute or deafen route and the
// persisted flags it leaves on the target.
func (f rankFixture) expectServerOK(
	t *testing.T, actor testhelpers.TestUser, method, suffix, targetID string, wantMuted, wantDeafened bool,
) {
	t.Helper()
	code, body := f.do(t, actor, method, suffix, targetID, nil)
	require.Equal(t, http.StatusOK, code, body)
	muted, deafened := f.serverFlags(t, targetID)
	assert.Equal(t, wantMuted, muted, "server_muted after %s %s", method, suffix)
	assert.Equal(t, wantDeafened, deafened, "server_deafened after %s %s", method, suffix)
}

// expectServerRefused is expectRefused plus the persisted flags the refusal
// must leave on the target.
func (f rankFixture) expectServerRefused(
	t *testing.T, actor testhelpers.TestUser, method, suffix, targetID string, status int, want string,
	wantMuted, wantDeafened bool,
) {
	t.Helper()
	f.expectRefused(t, actor, method, suffix, targetID, status, want)
	muted, deafened := f.serverFlags(t, targetID)
	assert.Equal(t, wantMuted, muted, "server_muted after a refused %s %s", method, suffix)
	assert.Equal(t, wantDeafened, deafened, "server_deafened after a refused %s %s", method, suffix)
}

// L11, L13: a channel deny of Mute on a visible channel the target is in
// refuses the server unmute; the target stays muted.
func TestServerUnmute_ChannelDenyMute_Blocks(t *testing.T) {
	f := newRankFixture(t, "rk_sum_deny", rbac.PermMuteMembers)
	f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.peer.ID, true, false)

	f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
	f.expectServerRefused(t, f.actor, http.MethodDelete, pathMute, f.peer.ID, http.StatusForbidden, insufficientBody, true, false)
	f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
}

// L11, L13: a channel deny of Deafen on a visible channel the target is in
// refuses the server deafen and undeafen.
func TestServerDeafen_ChannelDenyDeafen_Blocks(t *testing.T) {
	f := newRankFixture(t, "rk_sdf_deny", rbac.PermDeafenMembers)
	f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.peer.ID, true, true)

	f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermDeafenMembers))
	f.expectServerRefused(t, f.actor, http.MethodPost, pathDeafen, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
	f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.peer.ID, http.StatusForbidden, insufficientBody, true, true)
}

// D-P12 on all four routes: a deny on a channel the actor cannot see does not
// block, so a 403 cannot reveal that the target is in it.
func TestServerModeration_HiddenChannelDeny_Applies(t *testing.T) {
	f := newRankFixture(t, "rk_sm_hidden", rbac.PermMuteMembers|rbac.PermDeafenMembers)
	chH := f.hiddenChannel(t, "rk_sm_hidden-h", rbac.PermMuteMembers|rbac.PermDeafenMembers)
	routes := []struct {
		name, user, method, suffix string
		muted, deafened            bool
	}{
		{"POST mute", "rk_smh_pm", http.MethodPost, pathMute, true, false},
		{"DELETE mute", "rk_smh_dm", http.MethodDelete, pathMute, false, false},
		{"POST deafen", "rk_smh_pd", http.MethodPost, pathDeafen, true, true},
		{"DELETE deafen", "rk_smh_dd", http.MethodDelete, pathDeafen, false, false},
	}
	for _, r := range routes {
		t.Run(r.name, func(t *testing.T) {
			target := f.member(t, r.user)
			f.join(t, chH, target.ID)
			if r.method == http.MethodDelete {
				// The owner applies the flag the actor then lifts.
				code, body := f.do(t, f.owner, http.MethodPost, r.suffix, target.ID, nil)
				require.Equal(t, http.StatusOK, code, body)
			}
			f.expectServerOK(t, f.actor, r.method, r.suffix, target.ID, r.muted, r.deafened)
		})
	}
}

// A target in no voice channel is decided at server scope alone: a deny on a
// channel the target is not in does not block, and the server-scope parent
// is still required.
func TestServerMute_TargetNotInVoice_ServerScopeDecides(t *testing.T) {
	f := newRankFixture(t, "rk_sm_idle", rbac.PermMuteMembers)
	idle := f.member(t, "rk_sm_idle_target")
	f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))

	f.expectServerRefused(t, f.peer, http.MethodPost, pathMute, idle.ID, http.StatusForbidden, insufficientBody, false, false)
	f.expectServerOK(t, f.actor, http.MethodPost, pathMute, idle.ID, true, false)
}

// D-P9: an actor whose raw role permissions carry Administrator passes every
// channel, as the resolver's Administrator bypass lets them today.
func TestServerMute_AdminWithChannelDeny_Applies(t *testing.T) {
	f := newRankFixture(t, "rk_sm_admin", 0)
	f.ts.CreateChannelOverride(t, f.chX, "user", f.admin.ID, 0, int64(rbac.PermMuteMembers))

	f.expectServerOK(t, f.admin, http.MethodPost, pathMute, f.lower.ID, true, false)
}

// D-P9, D-P16, A15: without the any-rank bit the server mute and deafen reach
// an equal member and refuse a higher member, the owner and the actor
// themselves with the hierarchy body; with it they reach every other member.
func TestServerMute_RankRule(t *testing.T) {
	t.Run("mute without any rank", func(t *testing.T) {
		f := newRankFixture(t, "rk_sm_rank", rbac.PermMuteMembers)
		f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.peer.ID, true, false)
		for _, target := range []testhelpers.TestUser{f.senior, f.owner, f.actor} {
			f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, target.ID, http.StatusForbidden, hierarchyBody, false, false)
		}
	})
	t.Run("mute with any rank", func(t *testing.T) {
		f := newRankFixture(t, "rk_sm_any", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
		f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.senior.ID, true, false)
		f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.owner.ID, true, false)
		f.expectServerOK(t, f.actor, http.MethodDelete, pathMute, f.owner.ID, false, false)
	})
	t.Run("deafen without any rank", func(t *testing.T) {
		// Mute too: the undeafen lifts the mute the deafen applied
		// (TestServerUndeafen_MutedTargetNeedsMuteRule).
		f := newRankFixture(t, "rk_sd_rank", rbac.PermMuteMembers|rbac.PermDeafenMembers)
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.peer.ID, true, true)
		f.expectServerOK(t, f.actor, http.MethodDelete, pathDeafen, f.peer.ID, false, false)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathDeafen, f.senior.ID, http.StatusForbidden, hierarchyBody, false, false)
	})
	t.Run("deafen with any rank", func(t *testing.T) {
		f := newRankFixture(t, "rk_sd_any", rbac.PermDeafenMembers|rbac.PermDeafenMembersAnyRank)
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.senior.ID, true, true)
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.owner.ID, true, true)
	})
}

// L13 with D-P16: the undo routes follow the rank rule too. The parent alone
// cannot lift a server mute or deafen on a senior member or the owner; the
// parent with the route's own any-rank bit can.
func TestServerUnmuteUndeafen_RankRule(t *testing.T) {
	cases := []struct {
		name, tag, suffix string
		parent, anyRank   rbac.Permission
		// extra is what strong also needs: the undeafen lifts the owner's
		// mute too, so it needs the Mute rule at the target's rank.
		extra           rbac.Permission
		muted, deafened bool // what the owner's POST leaves
	}{
		{"unmute", "rk_su_rank", pathMute, rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank, 0, true, false},
		{"undeafen", "rk_sud_rank", pathDeafen, rbac.PermDeafenMembers, rbac.PermDeafenMembersAnyRank,
			rbac.PermMuteMembers | rbac.PermMuteMembersAnyRank, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRankFixture(t, tc.tag, tc.parent)
			strong := f.member(t, tc.tag+"_strong")
			f.ts.AssignRoleToUser(t, f.serverID, strong.ID, f.ts.CreateTestRole(t, f.serverID, "Strong", 5, int64(tc.parent|tc.anyRank|tc.extra)))
			for _, target := range []testhelpers.TestUser{f.senior, f.owner} {
				f.expectServerOK(t, f.owner, http.MethodPost, tc.suffix, target.ID, tc.muted, tc.deafened)
				f.expectServerRefused(t, f.actor, http.MethodDelete, tc.suffix, target.ID, http.StatusForbidden, hierarchyBody, tc.muted, tc.deafened)
				f.expectServerOK(t, strong, http.MethodDelete, tc.suffix, target.ID, false, false)
			}
		})
	}
}

// An undeafen also clears server_muted, so on a server-muted target it needs
// the Mute rule as well as the Deafen rule: Mute at server scope at the
// target's rank, and no visible channel deny of it. Otherwise a Mute deny or a
// missing Mute any-rank bit is lifted through DELETE /deafen. A refusal
// changes neither flag; an unmuted target needs the Deafen rule alone.
func TestServerUndeafen_MutedTargetNeedsMuteRule(t *testing.T) {
	t.Run("visible channel denies Mute", func(t *testing.T) {
		f := newRankFixture(t, "rk_sud_mdeny", rbac.PermMuteMembers|rbac.PermDeafenMembers)
		f.expectServerOK(t, f.owner, http.MethodPost, pathMute, f.lower.ID, true, false)
		f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
		f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.lower.ID, http.StatusForbidden, insufficientBody, true, false)
		// A deafen the actor may apply does not make the owner's mute theirs to lift.
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.lower.ID, true, true)
		f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.lower.ID, http.StatusForbidden, insufficientBody, true, true)
	})
	t.Run("Deafen any rank without Mute any rank", func(t *testing.T) {
		f := newRankFixture(t, "rk_sud_many", rbac.PermMuteMembers|rbac.PermDeafenMembers|rbac.PermDeafenMembersAnyRank)
		f.expectServerOK(t, f.admin, http.MethodPost, pathMute, f.senior.ID, true, false)
		f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.senior.ID, http.StatusForbidden, hierarchyBody, true, false)
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.senior.ID, true, true)
		f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.senior.ID, http.StatusForbidden, hierarchyBody, true, true)
	})
	t.Run("Deafen without Mute", func(t *testing.T) {
		f := newRankFixture(t, "rk_sud_donly", rbac.PermDeafenMembers)
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, f.peer.ID, true, true)
		f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.peer.ID, http.StatusForbidden, insufficientBody, true, true)
	})
	t.Run("target not in voice, Deafen without Mute", func(t *testing.T) {
		// Server scope alone decides: no channel step can refuse it.
		f := newRankFixture(t, "rk_sud_idle", rbac.PermDeafenMembers)
		idle := f.member(t, "rk_sud_idle_target")
		f.expectServerOK(t, f.actor, http.MethodPost, pathDeafen, idle.ID, true, true)
		f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, idle.ID, http.StatusForbidden, insufficientBody, true, true)
	})
	t.Run("unmuted target needs the Deafen rule alone", func(t *testing.T) {
		f := newRankFixture(t, "rk_sud_unmuted", rbac.PermDeafenMembers)
		f.expectServerOK(t, f.actor, http.MethodDelete, pathDeafen, f.peer.ID, false, false)
	})
}

// D-P8 steps 1 and 2: the owner and an Administrator rank at or above every
// target, themselves included, and an Administrator reaches the owner.
func TestServerModeration_OwnerAndAdministratorReach(t *testing.T) {
	f := newRankFixture(t, "rk_sm_oa", 0)
	f.expectServerOK(t, f.admin, http.MethodPost, pathMute, f.admin.ID, true, false)
	f.expectServerOK(t, f.admin, http.MethodDelete, pathMute, f.admin.ID, false, false)
	f.expectServerOK(t, f.owner, http.MethodPost, pathDeafen, f.senior.ID, true, true)
	f.expectServerOK(t, f.owner, http.MethodPost, pathDeafen, f.owner.ID, true, true)
	f.expectServerOK(t, f.owner, http.MethodDelete, pathDeafen, f.owner.ID, false, false)
	f.expectServerOK(t, f.admin, http.MethodPost, pathDeafen, f.owner.ID, true, true)
	f.expectServerOK(t, f.admin, http.MethodDelete, pathDeafen, f.owner.ID, false, false)
}

// L10: the any-rank bit counts at server scope only. A channel allow of Mute
// and Mute any rank, where the target is, gives no reach over a senior.
func TestServerMute_ChannelAllowAnyRankDoesNotReach(t *testing.T) {
	f := newRankFixture(t, "rk_sm_allow_any", rbac.PermMuteMembers)
	f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, int64(rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank), 0)
	f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.senior.ID, http.StatusForbidden, hierarchyBody, false, false)
}

// D-P8 step 3: a server-muted moderator who is neither the owner nor an
// Administrator cannot lift their own mute or deafen.
func TestServerUnmute_NonAdminSelf_Hierarchy(t *testing.T) {
	f := newRankFixture(t, "rk_sum_self", rbac.PermMuteMembers|rbac.PermDeafenMembers)
	f.expectServerOK(t, f.owner, http.MethodPost, pathMute, f.actor.ID, true, false)
	f.expectServerRefused(t, f.actor, http.MethodDelete, pathMute, f.actor.ID, http.StatusForbidden, hierarchyBody, true, false)

	f.expectServerOK(t, f.owner, http.MethodPost, pathDeafen, f.actor.ID, true, true)
	f.expectServerRefused(t, f.actor, http.MethodDelete, pathDeafen, f.actor.ID, http.StatusForbidden, hierarchyBody, true, true)
}

// D-P14: an Administrator reaches the owner, and the owner can always undo it
// on themselves (VoiceRank step 1).
func TestServerUnmute_OwnerSelfAfterAdminMute(t *testing.T) {
	f := newRankFixture(t, "rk_sum_owner", 0)
	f.expectServerOK(t, f.admin, http.MethodPost, pathMute, f.owner.ID, true, false)
	f.expectServerOK(t, f.owner, http.MethodDelete, pathMute, f.owner.ID, false, false)
}

// L11 with D-P12: a target in a visible channel with a deny and in a hidden
// channel is refused; without the visible deny the hidden one does not block.
func TestServerMute_TwoChannels_VisibleDenyRefuses(t *testing.T) {
	t.Run("visible deny refuses", func(t *testing.T) {
		f := newRankFixture(t, "rk_sm_two", rbac.PermMuteMembers)
		chH := f.hiddenChannel(t, "rk_sm_two-h", rbac.PermMuteMembers)
		f.join(t, chH, f.lower.ID)
		f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
	})
	t.Run("control: no visible deny applies", func(t *testing.T) {
		f := newRankFixture(t, "rk_sm_two_ctl", rbac.PermMuteMembers)
		chH := f.hiddenChannel(t, "rk_sm_two_ctl-h", rbac.PermMuteMembers)
		f.join(t, chH, f.lower.ID)
		f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.lower.ID, true, false)
	})
}

// The pool refuses scopeServer on cached server-scope values, before the
// transaction's visibility lock (its first statement): no parent is the
// insufficient body; the actor on themselves and a member out of reach
// without the any-rank bit are the hierarchy body (L13, D-P8).
func TestServerMute_PoolRefusalsTakeNoLock(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := buildRankFixture(t, ts, "rk_sm_pool", rbac.PermMuteMembers)
	cases := []struct {
		name          string
		actor, target testhelpers.TestUser
		want          string
	}{
		{"no parent", f.peer, f.lower, insufficientBody},
		{"self", f.actor, f.actor, hierarchyBody},
		{"out of reach", f.actor, f.senior, hierarchyBody},
	}
	for _, tc := range cases {
		hook.Arm([]string{"pg_advisory_xact_lock"}, nil, nil)
		f.expectServerRefused(t, tc.actor, http.MethodPost, pathMute, tc.target.ID, http.StatusForbidden, tc.want, false, false)
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		assert.Zero(t, seen, "%s: the pool refuses before the transaction", tc.name)
	}
}

// Race: the actor loses Mute any rank after the pool admitted them and before
// the transaction decides. The target is out of reach and in no voice
// channel, so only the transaction's server-scope need check can refuse.
func TestServerMute_LosesAnyRankBeforeTx_Refused(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := buildRankFixture(t, ts, "rk_sm_race", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	idle := f.member(t, "rk_sm_race_idle")
	ts.AssignRoleToUser(t, f.serverID, idle.ID, ts.CreateTestRole(t, f.serverID, "Idle senior", 10, 0))

	hook.Arm([]string{"pg_advisory_xact_lock"}, func() error {
		_, err := ts.DB.Exec(`UPDATE roles SET permissions = $1 WHERE id = $2`, int64(rbac.PermMuteMembers), f.actorRole)
		return err
	}, nil)
	f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, idle.ID, http.StatusForbidden, hierarchyBody, false, false)
	seen, betweenErr := hook.Report()
	require.NoError(t, betweenErr)
	assert.Equal(t, 1, seen, "the pool admitted the request and the transaction refused")
}

// refuseVisibleChannelDenyTx on its own: it returns the visible channels the
// target is in and skips a hidden one (D-P12), splits a visible refusal by the
// rank rule (A15), lets a raw Administrator pass, answers a target in no voice
// channel with nothing, and guards a zero parent or need.
func TestServerMute_RefuseVisibleChannelDenyTx(t *testing.T) {
	f := newRankFixture(t, "rk_rvcd", rbac.PermMuteMembers)
	chH := f.hiddenChannel(t, "rk_rvcd-h", 0)
	f.join(t, chH, f.lower.ID)
	idle := f.member(t, "rk_rvcd_idle")
	h := voice.NewHandler(voice.HandlerDeps{DB: f.ts.DB, Log: logger.New("test"), Resolver: rankResolver(f), Redis: f.ts.Redis})
	ctx := context.Background()
	run := func(t *testing.T, actorID, targetID string, parent, need rbac.Permission) ([]string, error) {
		t.Helper()
		tx, err := f.ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { assert.NoError(t, tx.Rollback()) }()
		return voice.RefuseVisibleChannelDenyTxForTest(ctx, h, tx, f.serverID, actorID, targetID, parent, need)
	}
	mute, muteAny := rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank

	t.Run("only the visible channel is returned", func(t *testing.T) {
		visible, err := run(t, f.actor.ID, f.lower.ID, mute, mute)
		require.NoError(t, err)
		assert.Equal(t, []string{f.chX}, visible)
	})
	t.Run("a raw Administrator sees both channels", func(t *testing.T) {
		visible, err := run(t, f.admin.ID, f.lower.ID, mute, mute|muteAny)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{f.chX, chH}, visible)
	})
	t.Run("the parent without the need is the hierarchy refusal", func(t *testing.T) {
		visible, err := run(t, f.actor.ID, f.lower.ID, mute, mute|muteAny)
		assert.ErrorIs(t, err, voice.ErrVoiceModHierarchyForTest)
		assert.Nil(t, visible)
	})
	t.Run("no parent on a visible channel is the permission refusal", func(t *testing.T) {
		visible, err := run(t, f.peer.ID, f.lower.ID, mute, mute)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
		assert.Nil(t, visible)
	})
	t.Run("a target in no voice channel is nil, nil", func(t *testing.T) {
		visible, err := run(t, f.peer.ID, idle.ID, mute, mute)
		require.NoError(t, err)
		assert.Nil(t, visible)
	})
	t.Run("a zero parent or need is the zero-permission guard", func(t *testing.T) {
		_, err := run(t, f.actor.ID, f.lower.ID, 0, mute)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
		_, err = run(t, f.actor.ID, f.lower.ID, mute, 0)
		assert.ErrorIs(t, err, voice.ErrVoiceModZeroPermissionForTest)
		assert.Equal(t, "voice_mod_zero_permission", voice.VoiceModFailureClassForTest(err, "call_site"))
	})
}

// D-P9: the channel step's View check passes a raw Administrator on the role
// bit alone. The bypass value is the raw role permissions, so with no role
// holding View Voice Channels the Administrator still sees every channel the
// target is in.
func TestServerMute_RefuseVisibleChannelDenyTx_AdministratorWithoutView(t *testing.T) {
	f := newRankFixture(t, "rk_rvcd_noview", rbac.PermMuteMembers)
	chH := f.hiddenChannel(t, "rk_rvcd_noview-h", 0)
	f.join(t, chH, f.lower.ID)
	_, err := f.ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$1::bigint WHERE server_id = $2`,
		int64(rbac.PermViewVoiceChannels), f.serverID)
	require.NoError(t, err)
	h := voice.NewHandler(voice.HandlerDeps{DB: f.ts.DB, Log: logger.New("test"), Resolver: rankResolver(f), Redis: f.ts.Redis})
	ctx := context.Background()
	tx, err := f.ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { assert.NoError(t, tx.Rollback()) }()

	base, err := rbac.RawRolePermissions(ctx, tx, f.serverID, f.admin.ID)
	require.NoError(t, err)
	require.NotZero(t, base&rbac.PermAdministrator, "the admin is a raw Administrator")
	require.Zero(t, base&rbac.PermViewVoiceChannels, "no role of the admin holds View Voice Channels")

	visible, err := voice.RefuseVisibleChannelDenyTxForTest(ctx, h, tx, f.serverID, f.admin.ID, f.lower.ID,
		rbac.PermMuteMembers, rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{f.chX, chH}, visible)
}

// A failed read logs its own class, a zero-permission guard from any helper
// logs voice_mod_zero_permission, and any other error the call site's class.
func TestVoiceModFailureClass(t *testing.T) {
	zero := fmt.Errorf("helper: %w", voice.ErrVoiceModZeroPermissionForTest)
	assert.Equal(t, "voice_mod_zero_permission", voice.VoiceModFailureClassForTest(zero, "call_site"))
	assert.Equal(t, "x", voice.VoiceModFailureClassForTest(voice.NewVoiceModReadErrorForTest("x", zero), "call_site"))
	assert.Equal(t, "call_site", voice.VoiceModFailureClassForTest(errors.New("other"), "call_site"))
}

// L11 over the channels the effect reaches: a visible channel deny refuses the
// server mute of a target joining that channel (a pending admission) or
// holding a voice session there with no participant row. Each control, placed
// the same way without the deny, is muted.
func TestServerMute_ChannelDenyReachesSessionAndPendingTargets(t *testing.T) {
	cases := []struct {
		name, tag string
		place     func(f rankFixture, t *testing.T, channelID, userID string)
	}{
		{"pending admission", "rk_sm_occ_p", rankFixture.pending},
		{"voice session", "rk_sm_occ_s", rankFixture.session},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRankFixture(t, tc.tag, rbac.PermMuteMembers)
			control := f.member(t, tc.tag+"_ctl")
			tc.place(f, t, f.chX, control.ID)
			f.expectServerOK(t, f.actor, http.MethodPost, pathMute, control.ID, true, false)

			target := f.member(t, tc.tag+"_target")
			tc.place(f, t, f.chX, target.ID)
			f.ts.CreateChannelOverride(t, f.chX, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
			f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, target.ID, http.StatusForbidden, insufficientBody, false, false)
		})
	}
}

// L11: a target in two visible voice channels is refused when either one
// denies Mute, whichever comes first in channel order.
func TestServerMute_TwoVisibleChannels_EitherDenyRefuses(t *testing.T) {
	setup := func(t *testing.T, tag string) (f rankFixture, earlier, later string) {
		t.Helper()
		f = newRankFixture(t, tag, rbac.PermMuteMembers)
		chY := f.ts.CreateVoiceChannel(t, f.serverID, tag+"-y")
		f.join(t, chY, f.lower.ID)
		earlier, later = f.chX, chY
		if later < earlier {
			earlier, later = later, earlier
		}
		return f, earlier, later
	}
	t.Run("deny on the later channel", func(t *testing.T) {
		f, _, later := setup(t, "rk_sm_2v_late")
		f.ts.CreateChannelOverride(t, later, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
	})
	t.Run("deny on the earlier channel", func(t *testing.T) {
		f, earlier, _ := setup(t, "rk_sm_2v_early")
		f.ts.CreateChannelOverride(t, earlier, "user", f.actor.ID, 0, int64(rbac.PermMuteMembers))
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
	})
	t.Run("control: no deny applies", func(t *testing.T) {
		f, _, _ := setup(t, "rk_sm_2v_ctl")
		f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.lower.ID, true, false)
	})
}

// memberExistsQuery is the membership read the preamble and the resolver
// both send.
const memberExistsQuery = `SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`

// Faults on the reads a server mute makes. The actor removed between the
// preamble and the permission read is refused; a failed permission read is
// a 500; a failed pool rank read leaves the transaction to refuse; a failed
// channel read is a 500 that writes nothing.
func TestServerMute_PoolAndChannelReadFaults(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	twoReads := []string{memberExistsQuery, memberExistsQuery}

	t.Run("actor removed before the permission read", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smf_gone", rbac.PermMuteMembers)
		hook.ArmArg(twoReads, f.actor.ID, func() error {
			_, err := ts.DB.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, f.serverID, f.actor.ID)
			return err
		}, nil)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		assert.Equal(t, 2, seen)
	})
	t.Run("permission read fails", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smf_perm", rbac.PermMuteMembers)
		hook.ArmArg(twoReads, f.actor.ID, nil, stmthook.ErrInjected)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusInternalServerError,
			`{"error":"Failed to check permissions"}`, false, false)
		seen, _ := hook.Report()
		assert.Equal(t, 2, seen)
	})
	t.Run("pool rank read fails, the transaction refuses", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smf_rank", rbac.PermMuteMembers)
		hook.Arm([]string{"WITH actor_max AS"}, nil, stmthook.ErrInjected)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.senior.ID, http.StatusForbidden, hierarchyBody, false, false)
		seen, _ := hook.Report()
		assert.Equal(t, 1, seen)
	})
	t.Run("channel read fails", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smf_chan", rbac.PermMuteMembers)
		hook.Arm([]string{"AS voice_channels"}, nil, stmthook.ErrInjected)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusInternalServerError,
			`{"error":"Failed to mute member"}`, false, false)
		seen, _ := hook.Report()
		assert.Equal(t, 1, seen)
	})
}

// The transaction decides with what committed after the pool admitted the
// request: a parent lost, or a channel deny added, at the visibility lock is
// refused. In ServerUnmute the channel step runs before the FOR UPDATE read.
func TestServerMute_TransactionDecidesRaces(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	lock := []string{"pg_advisory_xact_lock"}

	t.Run("parent lost", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smr_parent", rbac.PermMuteMembers)
		idle := f.member(t, "rk_smr_parent_idle")
		hook.Arm(lock, func() error {
			_, err := ts.DB.Exec(`UPDATE roles SET permissions = 0 WHERE id = $1`, f.actorRole)
			return err
		}, nil)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, idle.ID, http.StatusForbidden, insufficientBody, false, false)
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		assert.Equal(t, 1, seen)
	})
	t.Run("channel deny added", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smr_deny", rbac.PermMuteMembers)
		hook.Arm(lock, func() error {
			_, err := ts.DB.Exec(`
				INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
				VALUES ($1, $2, 'user', $3, 0, $4)
			`, uuid.New().String(), f.chX, f.actor.ID, int64(rbac.PermMuteMembers))
			return err
		}, nil)
		f.expectServerRefused(t, f.actor, http.MethodPost, pathMute, f.lower.ID, http.StatusForbidden, insufficientBody, false, false)
		seen, betweenErr := hook.Report()
		require.NoError(t, betweenErr)
		assert.Equal(t, 1, seen)
	})
	t.Run("unmute checks channels before the row lock", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rk_smr_order", rbac.PermMuteMembers)
		f.expectServerOK(t, f.actor, http.MethodPost, pathMute, f.lower.ID, true, false)
		hook.Arm([]string{
			"AS voice_channels",
			"SELECT server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2 FOR UPDATE",
		}, nil, nil)
		f.expectServerOK(t, f.actor, http.MethodDelete, pathMute, f.lower.ID, false, false)
		seen, _ := hook.Report()
		assert.Equal(t, 2, seen)
	})
}

// D-P9: a legacy channel override that allows bit 62 never satisfies a voice
// check. The actor holds Mute and Move from a role and Administrator from
// legacy user rows on chX and chZ. chY, which no target occupies, allows the
// actor Mute, Move and both any-rank bits, so the pool's over-approximation
// admits each request and the transaction decides on chX and chZ. Control: a
// real Administrator session-mutes the same higher member.
func TestVoiceAuthz_LegacyChannelBit62NeverSatisfies(t *testing.T) {
	f := newRankFixture(t, "rk_bit62", 1310720) // Mute | Move
	chZ := f.ts.CreateVoiceChannel(t, f.serverID, "rk_bit62-z")
	chY := f.ts.CreateVoiceChannel(t, f.serverID, "rk_bit62-y")
	for _, ch := range []string{f.chX, chZ} {
		f.ts.CreateLegacyChannelOverride(t, ch, "user", f.actor.ID, int64(rbac.PermAdministrator), 0)
	}
	f.ts.CreateChannelOverride(t, chY, "user", f.actor.ID, 42950983680, 0) // Mute, Mute any rank, Move, Move any rank

	for _, target := range []testhelpers.TestUser{f.senior, f.owner} {
		t.Run(target.Username, func(t *testing.T) {
			f.expectRefused(t, f.actor, http.MethodPost, pathUserMute, target.ID, http.StatusForbidden, hierarchyBody)
			f.expectRefused(t, f.actor, http.MethodPost, pathDisconnect, target.ID, http.StatusForbidden, hierarchyBody)

			before := allocatedCommands(t, f.ts.DB)
			code, body := f.do(t, f.actor, http.MethodPost, pathMove, target.ID, map[string]interface{}{"target_channel_id": chZ})
			require.Equal(t, http.StatusForbidden, code, body)
			assert.JSONEq(t, hierarchyBody, body)
			assert.Equal(t, before, allocatedCommands(t, f.ts.DB), "a refused move writes no outbox row")
			assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, target.ID), "a refused move is not audited")
			assert.False(t, moveTempOverrideExists(t, f.ts, chZ, target.ID), "a refused move writes no grant")
		})
	}
	f.expectQueued(t, f.admin, pathUserMute, f.senior.ID, f.chX, kindUserModeration, "mute")
}

// voice any-rank Task 2.6: the any-rank audit row (L16, D-P21, I12). An action
// that succeeds on a target the actor ranks below writes exactly one
// voice_moderation_any_rank row after commit. An action on a target the actor
// reaches writes none, even when the actor holds the any-rank bit.

const auditActionAnyRank = "voice_moderation_any_rank"

// anyRankRoute is one route the any-rank row covers: the action value the row
// records, the route's parent and any-rank bit, the any-rank bit as the
// decimal string the row stores, and the route's success status.
type anyRankRoute struct {
	action, method, suffix string
	parent, sub            rbac.Permission
	permission             string
	status                 int
}

func anyRankRoutes() []anyRankRoute {
	mute, muteAny := rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank
	deafen, deafenAny := rbac.PermDeafenMembers, rbac.PermDeafenMembersAnyRank
	move, moveAny := rbac.PermMoveMembers, rbac.PermMoveMembersAnyRank
	return []anyRankRoute{
		{"server_mute", http.MethodPost, pathMute, mute, muteAny, "8589934592", http.StatusOK},
		{"server_unmute", http.MethodDelete, pathMute, mute, muteAny, "8589934592", http.StatusOK},
		{"server_deafen", http.MethodPost, pathDeafen, deafen, deafenAny, "17179869184", http.StatusOK},
		{"server_undeafen", http.MethodDelete, pathDeafen, deafen, deafenAny, "17179869184", http.StatusOK},
		{"user_mute", http.MethodPost, pathUserMute, mute, muteAny, "8589934592", http.StatusAccepted},
		{"user_deafen", http.MethodPost, pathUserDeafen, deafen, deafenAny, "17179869184", http.StatusAccepted},
		{"disconnect", http.MethodPost, pathDisconnect, move, moveAny, "34359738368", http.StatusAccepted},
		{"temp_access_revoked", http.MethodDelete, pathTempAccess, move, moveAny, "34359738368", http.StatusOK},
	}
}

// call runs the route as actor on targetID and requires its success status.
// The target starts with no server mute or deafen, so an undeafen needs only
// the Deafen rule. A revoke names chX. It returns the response body.
func (r anyRankRoute) call(t *testing.T, f rankFixture, actor testhelpers.TestUser, targetID string) string {
	t.Helper()
	_, err := f.ts.DB.Exec(`UPDATE server_members SET server_muted = false, server_deafened = false
		WHERE server_id = $1 AND user_id = $2`, f.serverID, targetID)
	require.NoError(t, err)
	var body any
	if r.suffix == pathTempAccess {
		body = map[string]interface{}{"channel_id": f.chX}
	}
	code, resp := f.do(t, actor, r.method, r.suffix, targetID, body)
	require.Equal(t, r.status, code, resp)
	return resp
}

// anyRankAuditRow is one stored voice_moderation_any_rank row. channelIDs is
// metadata->'channel_ids' as JSON text.
type anyRankAuditRow struct {
	id, actorID, targetType           string
	action, permission, targetIsOwner string
	channelIDs                        string
}

// anyRankAuditRows lists targetID's voice_moderation_any_rank rows on the
// fixture's server.
func (f rankFixture) anyRankAuditRows(t *testing.T, targetID string) []anyRankAuditRow {
	t.Helper()
	rows, err := f.ts.DB.Query(`
		SELECT id, actor_id, target_type, metadata->>'action', metadata->>'permission',
		       metadata->>'target_is_owner', metadata->'channel_ids'
		FROM audit_log
		WHERE server_id = $1 AND target_id = $2 AND action = $3
		ORDER BY created_at, id
	`, f.serverID, targetID, auditActionAnyRank)
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	var out []anyRankAuditRow
	for rows.Next() {
		var row anyRankAuditRow
		var action, permission, owner, channels sql.NullString
		require.NoError(t, rows.Scan(&row.id, &row.actorID, &row.targetType, &action, &permission, &owner, &channels))
		row.action, row.permission, row.targetIsOwner, row.channelIDs = action.String, permission.String, owner.String, channels.String
		out = append(out, row)
	}
	require.NoError(t, rows.Err())
	return out
}

// I12, D-P21: each 2xx on a target the actor ranks below writes exactly one
// row with the route's action, the any-rank bit as a decimal string, the
// visible channel the target is in, and whether the target owns the server.
// The revoke writes it with and without a grant to remove.
func TestAnyRankAudit_BelowWritesOneRow(t *testing.T) {
	ts := setupTS(t)
	for i, r := range anyRankRoutes() {
		t.Run(r.action, func(t *testing.T) {
			f := buildRankFixture(t, ts, fmt.Sprintf("arb%d", i), r.parent|r.sub)
			for _, target := range []struct {
				user    testhelpers.TestUser
				isOwner string
			}{{f.senior, "false"}, {f.owner, "true"}} {
				if r.suffix == pathTempAccess && target.isOwner == "false" {
					seedTempGrant(t, f.ts, f.serverID, f.chX, target.user.ID)
				}
				body := r.call(t, f, f.actor, target.user.ID)
				if r.suffix == pathTempAccess {
					assert.JSONEq(t, fmt.Sprintf(`{"revoked":%t}`, target.isOwner == "false"), body)
				}
				rows := f.anyRankAuditRows(t, target.user.ID)
				require.Len(t, rows, 1, "one row for the action on %s", target.user.Username)
				got := rows[0]
				assert.Equal(t, f.actor.ID, got.actorID)
				assert.Equal(t, "member", got.targetType)
				assert.Equal(t, r.action, got.action)
				assert.Equal(t, r.permission, got.permission)
				assert.JSONEq(t, `["`+f.chX+`"]`, got.channelIDs)
				assert.Equal(t, target.isOwner, got.targetIsOwner)
			}
		})
	}
}

// Review Focus 6, D-P12: channel_ids never names a channel the actor cannot
// see. The target is in visible chX and in chH, which is hidden from the
// actor.
func TestAnyRankAudit_HiddenChannelNeverListed(t *testing.T) {
	ts := setupTS(t)
	for i, r := range anyRankRoutes() {
		t.Run(r.action, func(t *testing.T) {
			f := buildRankFixture(t, ts, fmt.Sprintf("arh%d", i), r.parent|r.sub)
			chH := f.hiddenChannel(t, fmt.Sprintf("arh%d-h", i), 0)
			f.join(t, chH, f.senior.ID)
			r.call(t, f, f.actor, f.senior.ID)
			rows := f.anyRankAuditRows(t, f.senior.ID)
			require.Len(t, rows, 1)
			assert.JSONEq(t, `["`+f.chX+`"]`, rows[0].channelIDs, "the hidden channel is never listed")
		})
	}
}

// I12: an action on a peer the actor reaches succeeds and writes no row,
// although the actor holds the any-rank bit.
func TestAnyRankAudit_AtOrAboveWritesNone(t *testing.T) {
	ts := setupTS(t)
	for i, r := range anyRankRoutes() {
		t.Run(r.action, func(t *testing.T) {
			f := buildRankFixture(t, ts, fmt.Sprintf("arn%d", i), r.parent|r.sub)
			r.call(t, f, f.actor, f.peer.ID)
			assert.Empty(t, f.anyRankAuditRows(t, f.peer.ID))
		})
	}
}

// anyRankEvents records the security events an audit writer emits, like the
// recorder in internal/rbac's TestAuditMirrorOnlyAfterAuthoritativeWrite.
type anyRankEvents struct {
	mu     sync.Mutex
	events []securityevent.Event
}

func (e *anyRankEvents) Emit(_ context.Context, event securityevent.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, event)
}

func (e *anyRankEvents) snapshot() []securityevent.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]securityevent.Event(nil), e.events...)
}

// D-P21: the committed row raises one committed-audit security event that
// names it. A mute of a peer writes no row and raises no event.
func TestAnyRankAudit_EmitsSecurityEvent(t *testing.T) {
	f := newRankFixture(t, "ara_event", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	events := &anyRankEvents{}
	audit := rbac.NewAuditWriter(f.ts.DB, logger.New("test"))
	audit.SetSecurityEvents(events)
	h := voice.NewHandler(voice.HandlerDeps{
		DB: f.ts.DB, Log: logger.New("test"), Hub: f.ts.Hub, Cfg: &config.Config{},
		Resolver: rankResolver(f), Redis: f.ts.Redis, Audit: audit,
	})
	mute := func(targetID string) {
		t.Helper()
		w := serveMuteAs(t, f, h, targetID)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}

	mute(f.peer.ID)
	assert.Empty(t, f.anyRankAuditRows(t, f.peer.ID))
	peerEvents := events.snapshot()
	require.Len(t, peerEvents, 1, "a mute of a peer raises only the atomic member_server_muted audit event")

	mute(f.senior.ID)
	rows := f.anyRankAuditRows(t, f.senior.ID)
	require.Len(t, rows, 1)
	var matched []securityevent.Event
	for _, ev := range events.snapshot() {
		if ev.EvidenceRef == rows[0].id {
			matched = append(matched, ev)
		}
	}
	require.Len(t, matched, 1, "the committed any-rank row raises one event referencing it")
	assert.Equal(t, securityevent.EventAudit, matched[0].EventType)
	assert.Equal(t, securityevent.OutcomeSuccess, matched[0].Outcome)
	assert.Equal(t, securityevent.SeverityHigh, matched[0].Severity)
	assert.Equal(t, securityevent.ReasonAuditCommitted, matched[0].ReasonCode)
}

// serveMuteAs serves h.ServerMute as f.actor on targetID.
func serveMuteAs(t *testing.T, f rankFixture, h *voice.Handler, targetID string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", f.actor.ID)
		c.Request = c.Request.WithContext(f.ts.ActorContext(c.Request.Context(), t, f.actor.ID))
		c.Next()
	})
	router.POST("/servers/:id/voice/:userId/mute", h.ServerMute)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/servers/"+f.serverID+"/voice/"+targetID+"/mute", nil))
	return w
}

// D-P21: both audit writers run on a context detached from the request and
// bounded by their own timeout. A request context cancelled after the commit
// still writes the row.
func TestVoiceAudit_CancelledRequestContextStillWritesRow(t *testing.T) {
	f := newRankFixture(t, "ara_cancel", 0)
	h := voice.NewHandler(voice.HandlerDeps{
		DB: f.ts.DB, Log: logger.New("test"), Hub: f.ts.Hub, Cfg: &config.Config{},
		Resolver: rankResolver(f), Redis: f.ts.Redis, Audit: rbac.NewAuditWriter(f.ts.DB, logger.New("test")),
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("any-rank row", func(t *testing.T) {
		h.AuditVoiceAnyRankForTest(ctx, f.serverID, f.actor.ID, f.senior.ID, "server_mute", []string{f.chX}, rbac.PermMuteMembersAnyRank)
		rows := f.anyRankAuditRows(t, f.senior.ID)
		require.Len(t, rows, 1, "a cancelled request context still writes the row")
		assert.Equal(t, "server_mute", rows[0].action)
	})
	t.Run("move row fails closed on cancelled context", func(t *testing.T) {
		h.AuditVoiceMoveForTest(ctx, f.serverID, f.actor.ID, f.lower.ID, f.chX, f.chX)
		assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.lower.ID), "an in-tx move audit must not write on a cancelled context")
	})
}

// D-P21: a server undeafen of a server-muted target also lifts the mute, so a
// Below target needs both any-rank bits. The row records both, ORed into one
// decimal string. An unmuted target needs only Deafen any rank.
func TestAnyRankAudit_UndeafenOfMutedTargetRecordsBothBits(t *testing.T) {
	ts := setupTS(t)
	perms := rbac.PermDeafenMembers | rbac.PermDeafenMembersAnyRank | rbac.PermMuteMembers | rbac.PermMuteMembersAnyRank
	for i, tc := range []struct {
		name  string
		muted bool
		want  string
	}{
		{"muted target", true, "25769803776"},
		{"unmuted target", false, "17179869184"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := buildRankFixture(t, ts, fmt.Sprintf("aru%d", i), perms)
			_, err := ts.DB.Exec(`UPDATE server_members SET server_muted = $3, server_deafened = true
				WHERE server_id = $1 AND user_id = $2`, f.serverID, f.senior.ID, tc.muted)
			require.NoError(t, err)
			f.expectServerOK(t, f.actor, http.MethodDelete, pathDeafen, f.senior.ID, false, false)
			rows := f.anyRankAuditRows(t, f.senior.ID)
			require.Len(t, rows, 1)
			assert.Equal(t, "server_undeafen", rows[0].action)
			assert.Equal(t, tc.want, rows[0].permission)
		})
	}
}

// D-P21: channel_ids on Disconnect and a session route lists each channel once,
// in channel id order. The target has two sessions in chX and one in chY.
func TestAnyRankAudit_SessionRoutesListEachChannelOnceInOrder(t *testing.T) {
	ts := setupTS(t)
	for i, r := range anyRankRoutes() {
		if r.action != "disconnect" && r.action != "user_mute" {
			continue
		}
		t.Run(r.action, func(t *testing.T) {
			f := buildRankFixture(t, ts, fmt.Sprintf("ard%d", i), r.parent|r.sub)
			chY := ts.CreateVoiceChannel(t, f.serverID, fmt.Sprintf("ard%d-y", i))
			f.session(t, f.chX, f.senior.ID)
			f.join(t, chY, f.senior.ID)
			r.call(t, f, f.actor, f.senior.ID)
			want := []string{f.chX, chY}
			slices.Sort(want)
			rows := f.anyRankAuditRows(t, f.senior.ID)
			require.Len(t, rows, 1)
			assert.JSONEq(t, `["`+want[0]+`","`+want[1]+`"]`, rows[0].channelIDs)
		})
	}
}

// D-P21: a server route stores channel_ids in channel id order, each once,
// whatever order serverEnforcementChannelsTx finds them in. That query lists
// participant channels before pending admissions. The target is a participant
// in the higher-id channel and has a pending admission in the lower-id one, so
// the query lists the higher id first. The writer sorts and dedupes a copy and
// leaves the caller's slice unchanged.
func TestAnyRankAudit_ServerRouteListsChannelsInIdOrder(t *testing.T) {
	ts := setupTS(t)
	serverMute := anyRankRoutes()[0]
	require.Equal(t, "server_mute", serverMute.action)
	t.Run("server mute of a target found out of id order", func(t *testing.T) {
		f := buildRankFixture(t, ts, "aro", serverMute.parent|serverMute.sub)
		chY := ts.CreateVoiceChannel(t, f.serverID, "aro-y")
		lo, hi := min(f.chX, chY), max(f.chX, chY)
		target := f.member(t, "aro_target")
		ts.AssignRoleToUser(t, f.serverID, target.ID, ts.CreateTestRole(t, f.serverID, "Order senior", 10, 0))
		f.join(t, hi, target.ID)
		f.pending(t, lo, target.ID)
		serverMute.call(t, f, f.actor, target.ID)
		rows := f.anyRankAuditRows(t, target.ID)
		require.Len(t, rows, 1)
		assert.JSONEq(t, `["`+lo+`","`+hi+`"]`, rows[0].channelIDs)
	})
	t.Run("the writer stores a sorted, deduplicated copy", func(t *testing.T) {
		f := buildRankFixture(t, ts, "arw", 0)
		chY := ts.CreateVoiceChannel(t, f.serverID, "arw-y")
		lo, hi := min(f.chX, chY), max(f.chX, chY)
		h := voice.NewHandler(voice.HandlerDeps{
			DB: f.ts.DB, Log: logger.New("test"), Hub: f.ts.Hub, Cfg: &config.Config{},
			Resolver: rankResolver(f), Redis: f.ts.Redis, Audit: rbac.NewAuditWriter(f.ts.DB, logger.New("test")),
		})
		in := []string{hi, lo, hi}
		h.AuditVoiceAnyRankForTest(context.Background(), f.serverID, f.actor.ID, f.senior.ID, "server_mute", in, rbac.PermMuteMembersAnyRank)
		assert.Equal(t, []string{hi, lo, hi}, in, "the caller's slice is unchanged")
		rows := f.anyRankAuditRows(t, f.senior.ID)
		require.Len(t, rows, 1)
		assert.JSONEq(t, `["`+lo+`","`+hi+`"]`, rows[0].channelIDs)
	})
}

// D-P21: a server route on a Below target in no voice channel records an
// empty channel_ids array, not null.
func TestAnyRankAudit_TargetNotInVoiceRecordsEmptyChannels(t *testing.T) {
	ts := setupTS(t)
	for i, r := range anyRankRoutes() {
		if !strings.HasPrefix(r.action, "server_") {
			continue
		}
		t.Run(r.action, func(t *testing.T) {
			f := buildRankFixture(t, ts, fmt.Sprintf("are%d", i), r.parent|r.sub)
			idle := f.member(t, fmt.Sprintf("are%d_idle", i))
			ts.AssignRoleToUser(t, f.serverID, idle.ID, ts.CreateTestRole(t, f.serverID, "Idle senior", 10, 0))
			r.call(t, f, f.actor, idle.ID)
			rows := f.anyRankAuditRows(t, idle.ID)
			require.Len(t, rows, 1)
			assert.JSONEq(t, `[]`, rows[0].channelIDs)
		})
	}
}

// I12: a refused or failed action on a Below target writes no row. The actor
// holds the parent without the any-rank bit, on the pool or from the lock on,
// or the transaction fails on an injected statement fault.
func TestAnyRankAudit_RefusedOrFailedWritesNone(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	routes := anyRankRoutes()
	serverMute, userMute := routes[0], routes[4]
	require.Equal(t, "server_mute", serverMute.action)
	require.Equal(t, "user_mute", userMute.action)

	t.Run("parent without the any-rank bit", func(t *testing.T) {
		for i, r := range routes {
			t.Run(r.action, func(t *testing.T) {
				f := buildRankFixture(t, ts, fmt.Sprintf("arr%d", i), r.parent)
				var body any
				if r.suffix == pathTempAccess {
					body = map[string]interface{}{"channel_id": f.chX}
				}
				code, resp := f.do(t, f.actor, r.method, r.suffix, f.senior.ID, body)
				require.Equal(t, http.StatusForbidden, code, resp)
				assert.JSONEq(t, hierarchyBody, resp)
				assert.Empty(t, f.anyRankAuditRows(t, f.senior.ID))
			})
		}
	})
	t.Run("any-rank bit lost at the lock", func(t *testing.T) {
		for i, r := range []anyRankRoute{serverMute, userMute} {
			t.Run(r.action, func(t *testing.T) {
				f := buildRankFixture(t, ts, fmt.Sprintf("arl%d", i), r.parent|r.sub)
				hook.Arm([]string{"pg_advisory_xact_lock"}, func() error {
					_, err := ts.DB.Exec(`UPDATE roles SET permissions = $1 WHERE id = $2`, int64(r.parent), f.actorRole)
					return err
				}, nil)
				code, resp := f.do(t, f.actor, r.method, r.suffix, f.senior.ID, nil)
				require.Equal(t, http.StatusForbidden, code, resp)
				assert.JSONEq(t, hierarchyBody, resp)
				seen, betweenErr := hook.Report()
				require.NoError(t, betweenErr)
				assert.Equal(t, 1, seen, "the pool admitted the request and the transaction refused")
				assert.Empty(t, f.anyRankAuditRows(t, f.senior.ID))
			})
		}
	})
	t.Run("statement fault", func(t *testing.T) {
		for i, tc := range []struct {
			r        anyRankRoute
			fragment string
			failBody string
		}{
			{serverMute, "UPDATE server_members SET server_muted = true", `{"error":"Failed to mute member"}`},
			{userMute, "INSERT INTO voice_command_outbox", `{"error":"Failed to mute user"}`},
		} {
			t.Run(tc.r.action, func(t *testing.T) {
				f := buildRankFixture(t, ts, fmt.Sprintf("arf%d", i), tc.r.parent|tc.r.sub)
				hook.Arm([]string{tc.fragment}, nil, stmthook.ErrInjected)
				code, resp := f.do(t, f.actor, tc.r.method, tc.r.suffix, f.senior.ID, nil)
				require.Equal(t, http.StatusInternalServerError, code, resp)
				assert.JSONEq(t, tc.failBody, resp)
				seen, _ := hook.Report()
				assert.Equal(t, 1, seen, "the fault hit the action's own write")
				assert.Empty(t, f.anyRankAuditRows(t, f.senior.ID))
			})
		}
	})
}

// D-P21: a failed audit write never changes the response. The mute commits,
// the 200 body is unchanged, no row exists, and the handler logs
// voice_any_rank_audit_write.
func TestAnyRankAudit_WriteFailureKeepsResponse(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := buildRankFixture(t, ts, "ara_wfail", rbac.PermMuteMembers|rbac.PermMuteMembersAnyRank)
	logs := &testhelpers.SyncBuffer{}
	h := voice.NewHandler(voice.HandlerDeps{
		DB: ts.DB, Log: logger.NewWithWriter(logs), Hub: ts.Hub, Cfg: &config.Config{},
		Resolver: rankResolver(f), Redis: ts.Redis, Audit: rbac.NewAuditWriter(hookedDB, logger.New("test")),
	})
	hook.Arm([]string{"INSERT INTO audit_log"}, nil, stmthook.ErrInjected)
	w := serveMuteAs(t, f, h, f.senior.ID)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"message":"Server mute policy saved; enforcement queued","enforcement_status":"queued"}`, w.Body.String())
	seen, _ := hook.Report()
	assert.Equal(t, 1, seen, "the audit write was attempted and failed")
	muted, _ := f.serverFlags(t, f.senior.ID)
	assert.True(t, muted, "the action committed")
	assert.Empty(t, f.anyRankAuditRows(t, f.senior.ID))
	assert.Contains(t, logs.String(), "failure_class=voice_any_rank_audit_write")
}
