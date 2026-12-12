package voice_test

import (
	"context"
	"github.com/google/uuid"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const pathMove = "/move"

// joinVoice inserts a voice_participants row so the target counts as in-voice.
func joinVoice(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) {
	t.Helper()
	_, err := ts.DB.Exec(`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`, channelID, userID)
	require.NoError(t, err)
}

// hideVoiceChannel denies VIEW_VOICE for the @all role so a plain member cannot see
// (and thus cannot join) the channel — the precondition for a temp grant.
func hideVoiceChannel(t *testing.T, ts *testhelpers.TestServer, serverID, channelID string) {
	t.Helper()
	var allRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&allRoleID))
	ts.CreateChannelOverride(t, channelID, "role", allRoleID, 0, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice))
}

// denyViewVoiceForAll denies ONLY VIEW_VOICE for the @all role, leaving JoinVoice
// intact from base perms. This is the CV-CAN-006 dual-bit scenario: the target
// inherits JoinVoice but cannot SEE the channel, so AuthorizeJoin (which now
// requires both bits) would reject the moved client unless the move pregrant
// notices the missing ViewVoice bit and issues a temp grant.
func denyViewVoiceForAll(t *testing.T, ts *testhelpers.TestServer, serverID, channelID string) {
	t.Helper()
	var allRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&allRoleID))
	ts.CreateChannelOverride(t, channelID, "role", allRoleID, 0, int64(rbac.PermViewVoiceChannels))
}

func moveTempOverrideExists(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) bool {
	t.Helper()
	var exists bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM channel_permission_overrides
		   WHERE channel_id=$1 AND target_type='user' AND target_id=$2 AND is_temporary=true)`,
		channelID, userID,
	).Scan(&exists))
	return exists
}

func auditMoveCount(t *testing.T, ts *testhelpers.TestServer, serverID, targetID string) int {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM audit_log WHERE server_id=$1 AND target_id=$2 AND action='voice_member_moved'`,
		serverID, targetID,
	).Scan(&n))
	return n
}

// TestServerMove_SelfMove: a user relocating themselves needs no permission, no
// hierarchy, and gets no temp grant.
func TestServerMove_SelfMove(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_self_owner")
	mover := ts.CreateTestUser(t, "mv_self_mover")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Self")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	from := ts.CreateVoiceChannel(t, serverID, "voice-self-from")
	to := ts.CreateVoiceChannel(t, serverID, "voice-self-to")
	joinVoice(t, ts, from, mover.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, mover.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.False(t, moveTempOverrideExists(t, ts, to, mover.ID), "self-move must not insert a temp grant")
	assert.Equal(t, 0, auditMoveCount(t, ts, serverID, mover.ID), "a self-move is never audited")
}

// TestServerMove_WithPermission_HiddenChannel_GrantsTemp: a MOVE_MEMBERS holder
// moving a lower-ranked member into a hidden channel → 200 + temp grant inserted.
func TestServerMove_WithPermission_HiddenChannel_GrantsTemp(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_grant_owner")
	mover := ts.CreateTestUser(t, "mv_grant_mover")
	target := ts.CreateTestUser(t, "mv_grant_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Grant")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	// Mover (pos 5) has MOVE_MEMBERS; target stays base member (pos 0).
	moverRole := ts.CreateTestRole(t, serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, mover.ID, moverRole)

	from := ts.CreateVoiceChannel(t, serverID, "voice-grant-from")
	to := ts.CreateVoiceChannel(t, serverID, "voice-grant-to")
	hideVoiceChannel(t, ts, serverID, to) // target cannot see/join `to`
	// A USER override beats the @all role deny; a role allow cannot.
	ts.CreateChannelOverride(t, to, "user", mover.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
	joinVoice(t, ts, from, target.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, moveTempOverrideExists(t, ts, to, target.ID), "temp grant inserted when target lacked access")
	assert.Equal(t, 1, auditMoveCount(t, ts, serverID, target.ID), "a move that writes a temporary grant is audited")
	assert.Equal(t, "true", moveAuditMeta(t, ts, serverID, target.ID, "temporary_grant"))
	assert.Equal(t, "false", moveAuditMeta(t, ts, serverID, target.ID, "hierarchy_crossed"))
}

// TestServerMove_JoinInheritedViewDenied_GrantsTemp: the CV-CAN-006 dual-bit
// regression. A MOVE_MEMBERS holder moves a member who inherits JoinVoice but is
// denied ViewVoice on the destination. Because AuthorizeJoin now requires BOTH
// bits, the pregrant check must also use the ViewVoice+JoinVoice predicate — so a
// temp grant IS inserted even though JoinVoice alone is present. (Checking
// JoinVoice alone would skip the grant and AuthorizeJoin would then reject the
// moved client.)
func TestServerMove_JoinInheritedViewDenied_GrantsTemp(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_viewdenied_owner")
	mover := ts.CreateTestUser(t, "mv_viewdenied_mover")
	target := ts.CreateTestUser(t, "mv_viewdenied_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move ViewDenied")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	// Mover (pos 5) has MOVE_MEMBERS; target stays base member (inherits JoinVoice).
	moverRole := ts.CreateTestRole(t, serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, mover.ID, moverRole)

	from := ts.CreateVoiceChannel(t, serverID, "voice-viewdenied-from")
	to := ts.CreateVoiceChannel(t, serverID, "voice-viewdenied-to")
	denyViewVoiceForAll(t, ts, serverID, to) // target keeps JoinVoice, loses ViewVoice
	// A USER override beats the @all role deny; a role allow cannot.
	ts.CreateChannelOverride(t, to, "user", mover.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
	joinVoice(t, ts, from, target.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, moveTempOverrideExists(t, ts, to, target.ID),
		"temp grant must be inserted when target inherits JoinVoice but is denied ViewVoice")
	assert.Equal(t, 1, auditMoveCount(t, ts, serverID, target.ID), "a move that writes a temporary grant is audited")
}

func TestServerMove_StalePermissionCacheStillGrantsAccess(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_stale_cache_owner")
	mover := ts.CreateTestUser(t, "mv_stale_cache_mover")
	target := ts.CreateTestUser(t, "mv_stale_cache_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Stale Cache")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	moverRole := ts.CreateTestRole(t, serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, mover.ID, moverRole)
	from := ts.CreateVoiceChannel(t, serverID, "voice-stale-cache-from")
	to := ts.CreateVoiceChannel(t, serverID, "voice-stale-cache-to")
	hideVoiceChannel(t, ts, serverID, to)
	// A USER override beats the @all role deny; a role allow cannot.
	ts.CreateChannelOverride(t, to, "user", mover.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
	joinVoice(t, ts, from, target.ID)

	// The transactional move preflight sees the durable deny; the stale cache
	// must not make the later grant decision skip the required temporary access.
	cache := rbac.NewPermissionCache(ts.Redis)
	tags := testhelpers.SeedPermissionGenerations(t, ts.Redis, serverID, target.ID)
	require.NoError(t, cache.Set(context.Background(), serverID, target.ID, to,
		rbac.PermViewVoiceChannels|rbac.PermJoinVoice, tags))

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.True(t, moveTempOverrideExists(t, ts, to, target.ID),
		"a stale cached allow must not suppress the preflight-required temporary grant")
}

// TestServerMove_PermanentViewDeny_RejectsBeforeSignal: the grant-integrity edge
// of the CV-CAN-006 dual-bit gate. The target has a PERMANENT (non-temporary)
// user override denying ViewVoice while still inheriting JoinVoice from base
// perms. The dual-bit predicate makes canJoin false, but
// grantTemporaryChannelAccess must NOT mask a permanent override (§6.3), so it
// no-ops. The move must therefore REJECT (409) instead of signaling a success the
// media-plane AuthorizeJoin would refuse, and no temp grant is inserted.
func TestServerMove_PermanentViewDeny_RejectsBeforeSignal(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_permdeny_owner")
	mover := ts.CreateTestUser(t, "mv_permdeny_mover")
	target := ts.CreateTestUser(t, "mv_permdeny_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move PermDeny")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	moverRole := ts.CreateTestRole(t, serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, mover.ID, moverRole)

	from := ts.CreateVoiceChannel(t, serverID, "voice-permdeny-from")
	to := ts.CreateVoiceChannel(t, serverID, "voice-permdeny-to")
	// PERMANENT (is_temporary defaults to FALSE) user override denying ONLY
	// ViewVoice; JoinVoice stays inherited from base perms.
	ts.CreateChannelOverride(t, to, "user", target.ID, 0, int64(rbac.PermViewVoiceChannels))
	joinVoice(t, ts, from, target.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
	assert.Equal(t, http.StatusConflict, w.Code,
		"a permanent ViewVoice deny must reject the move, not signal a false success")
	assert.False(t, moveTempOverrideExists(t, ts, to, target.ID),
		"grant must not insert a temp override on top of a permanent one")
}

// TestServerMove_HigherTargetNeedsAnyRank: Move is rank-checked (ADR-0023
// Decision 5). A Move holder is refused a higher member with the hierarchy
// body; with "Move any rank" the move succeeds and is audited as crossing.
func TestServerMove_HigherTargetNeedsAnyRank(t *testing.T) {
	f := newMoveFixture(t, "mv_hier", true)
	f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, int64(rbac.PermMoveMembers)))

	code, body := f.move(t, f.mover, f.target.ID, f.to)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, hierarchyBody, body)
	assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.target.ID), "a refused move is not audited")

	f.setMoverPerms(t, 34360786944) // Move | Move any rank
	code, body = f.move(t, f.mover, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 1, auditMoveCount(t, f.ts, f.serverID, f.target.ID), "hierarchy-crossing move must be audited")
	assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "hierarchy_crossed"))
}

// I2: a Move holder moving a higher member is refused on the pool, before the
// transaction's visibility lock; a positive control shows the lock does hold
// an authorized move.
func TestServerMove_HigherTarget_RefusedBeforeBeginTx(t *testing.T) {
	f := newMoveFixture(t, "mv_hier_lock", true)
	f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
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
			code, body := f.move(t, actor, f.target.ID, f.to)
			ch <- result{code, body}
		}()
		return ch
	}

	select {
	case r := <-call(f.mover):
		assert.Equal(t, http.StatusForbidden, r.code, r.body)
		assert.JSONEq(t, hierarchyBody, r.body)
	case <-time.After(2 * time.Second):
		t.Fatal("a refused move waited on the visibility lock")
	}

	authorized := call(f.owner)
	select {
	case r := <-authorized:
		t.Fatalf("control: an authorized move completed while the lock was held: %d %s", r.code, r.body)
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, tx.Rollback())
	select {
	case r := <-authorized:
		assert.Equal(t, http.StatusOK, r.code, r.body)
	case <-time.After(10 * time.Second):
		t.Fatal("control: the authorized move never completed after the lock was released")
	}
}

// The destination grants Move and "Move any rank", so the pool admits a move
// of a higher member; the source, where the mover holds Move only, refuses it
// in the transaction with the hierarchy body. Nothing is signalled. Control:
// with "Move any rank" on the role the same move is signalled.
func TestServerMove_SourceWithoutAnyRank_RefusesBelowMove(t *testing.T) {
	f := newMoveFixture(t, "mv_src_rank", false)
	f.ts.CreateChannelOverride(t, f.to, "role", f.moverRole, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak|
		rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank), 0)
	f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
	conn := connectVoiceWireClient(t, f.ts, f.target)
	before := allocatedCommands(t, f.ts.DB)

	code, body := f.move(t, f.mover, f.target.ID, f.to)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, hierarchyBody, body)
	assert.Equal(t, before, allocatedCommands(t, f.ts.DB), "a refused move writes no outbox row")
	assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.target.ID))
	requireNoVoiceWireType(t, conn, "voice_move")

	// The negative window ends on a read timeout, which leaves conn unusable;
	// the control reads on a second connection once the first has gone.
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool {
		return f.ts.Hub.GetUserClientCount(uuid.MustParse(f.target.ID)) == 0
	}, 5*time.Second, 10*time.Millisecond)
	f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
	control := connectVoiceWireClient(t, f.ts, f.target)
	code, body = f.move(t, f.mover, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	env := waitForVoiceWireType(t, control, "voice_move")
	assert.Equal(t, f.from, env.Data["from_channel_id"])
}

// D-P7, L15: after the backfill gives every Move role "Move any rank", a Move
// holder moves the owner.
func TestServerMove_AfterBackfill_MoveRoleMovesOwner(t *testing.T) {
	f := newMoveFixture(t, "mv_backfill", true)
	joinVoice(t, f.ts, f.from, f.owner.ID)
	code, body := f.move(t, f.mover, f.owner.ID, f.to)
	require.Equal(t, http.StatusForbidden, code, "precondition: Move alone does not reach the owner: %s", body)

	_, err := f.ts.DB.Exec(`UPDATE roles SET permissions = permissions | 34359738368
		WHERE permissions & 1048576 <> 0 AND server_id = $1`, f.serverID)
	require.NoError(t, err)
	require.NoError(t, redistest.Reset(context.Background(), f.ts.Redis))
	code, body = f.move(t, f.mover, f.owner.ID, f.to)
	assert.Equal(t, http.StatusOK, code, body)
}

// D-P16: a Move holder reaches a member at their own position without "Move
// any rank".
func TestServerMove_EqualRank_NoAnyRankNeeded(t *testing.T) {
	f := newMoveFixture(t, "mv_equal", true)
	peer := f.ts.CreateTestUser(t, "mv_equal_peer")
	f.ts.AddMemberToServer(t, f.serverID, peer.ID, roleMember)
	f.ts.AssignRoleToUser(t, f.serverID, peer.ID, f.ts.CreateTestRole(t, f.serverID, "Peer", 5, 0))
	joinVoice(t, f.ts, f.from, peer.ID)
	code, body := f.move(t, f.mover, peer.ID, f.to)
	assert.Equal(t, http.StatusOK, code, body)
}

// TestServerMove_NoPermission: a base member without MOVE_MEMBERS → 403.
func TestServerMove_NoPermission(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_np_owner")
	mover := ts.CreateTestUser(t, "mv_np_mover")
	target := ts.CreateTestUser(t, "mv_np_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move NoPerm")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	from := ts.CreateVoiceChannel(t, serverID, "voice-np-from")
	to := ts.CreateVoiceChannel(t, serverID, "voice-np-to")
	joinVoice(t, ts, from, target.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code)
}

// TestServerMove_CrossServerTarget: target_channel_id in another server → 400.
func TestServerMove_CrossServerTarget(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_cross_owner")
	target := ts.CreateTestUser(t, "mv_cross_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Cross A")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	from := ts.CreateVoiceChannel(t, serverID, "voice-cross-from")
	joinVoice(t, ts, from, target.ID)

	// A voice channel in a DIFFERENT server.
	otherServer := ts.CreateTestServer(t, owner.ID, "Move Cross B")
	foreignChannel := ts.CreateVoiceChannel(t, otherServer, "voice-cross-foreign")

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": foreignChannel}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "Insufficient permissions")
}

// TestServerMove_NonVoiceTarget: target is a text channel → 400.
func TestServerMove_NonVoiceTarget(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_text_owner")
	target := ts.CreateTestUser(t, "mv_text_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Text")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	from := ts.CreateVoiceChannel(t, serverID, "voice-text-from")
	textChannel := ts.CreateTestChannel(t, serverID, "text-target")
	joinVoice(t, ts, from, target.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": textChannel}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), "Insufficient permissions")
}

// TestServerMove_TargetNotInVoice: target is not in any voice channel → 409.
func TestServerMove_TargetNotInVoice(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_niv_owner")
	target := ts.CreateTestUser(t, "mv_niv_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move NotInVoice")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	to := ts.CreateVoiceChannel(t, serverID, "voice-niv-to")

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusConflict, w.Code)
}

// TestServerMove_AlreadyInTarget: from == to → 400.
func TestServerMove_AlreadyInTarget(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_same_owner")
	target := ts.CreateTestUser(t, "mv_same_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Same")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	to := ts.CreateVoiceChannel(t, serverID, "voice-same")
	joinVoice(t, ts, to, target.ID)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// TestServerMove_MissingBody: no target_channel_id → 400.
func TestServerMove_MissingBody(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_mb_owner")
	target := ts.CreateTestUser(t, "mv_mb_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move MissingBody")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// TestServerMove_InvalidServerID: a non-UUID :id path param → 400 before any
// permission/DB work (parseMoveRequest guard).
func TestServerMove_InvalidServerID(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_badsrv_owner")
	target := ts.CreateTestUser(t, "mv_badsrv_target")

	w := ts.DoRequest("POST", voiceEnforcePath("not-a-uuid", target.ID, pathMove),
		map[string]interface{}{"target_channel_id": target.ID}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// TestServerMove_InvalidUserID: a non-UUID :userId path param → 400 before any
// permission/DB work (parseMoveRequest guard).
func TestServerMove_InvalidUserID(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_baduser_owner")
	serverID := ts.CreateTestServer(t, owner.ID, "Move BadUser")

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, "not-a-uuid", pathMove),
		map[string]interface{}{"target_channel_id": serverID}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// TestServerMove_Unauthenticated: no token → 401.
func TestServerMove_Unauthenticated(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mv_unauth_owner")
	target := ts.CreateTestUser(t, "mv_unauth_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Unauth")
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	to := ts.CreateVoiceChannel(t, serverID, "voice-unauth-move")

	w := ts.DoRequest("POST", voiceEnforcePath(serverID, target.ID, pathMove),
		map[string]interface{}{"target_channel_id": to}, nil)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func moveAuditMeta(t *testing.T, ts *testhelpers.TestServer, serverID, targetID, key string) string {
	t.Helper()
	var v string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT metadata->>$3 FROM audit_log
		   WHERE server_id=$1 AND target_id=$2 AND action='voice_member_moved'`,
		serverID, targetID, key,
	).Scan(&v))
	return v
}

const insufficientBody = `{"error":"Insufficient permissions"}`

// moveFixture: owner, a mover holding MOVE_MEMBERS (pos 5), a base-member target
// in `from`, and a visible destination `to`. The mover gets VIEW|CONNECT|SPEAK on
// `to` via a role override unless noDestAccess is set.
type moveFixture struct {
	ts        *testhelpers.TestServer
	owner     testhelpers.TestUser
	mover     testhelpers.TestUser
	target    testhelpers.TestUser
	serverID  string
	moverRole string
	from, to  string
}

func newMoveFixture(t *testing.T, tag string, destAccess bool) moveFixture {
	t.Helper()
	ts := setupTS(t)
	f := moveFixture{ts: ts}
	f.owner = ts.CreateTestUser(t, tag+"_owner")
	f.mover = ts.CreateTestUser(t, tag+"_mover")
	f.target = ts.CreateTestUser(t, tag+"_target")
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "Move "+tag)
	ts.AddMemberToServer(t, f.serverID, f.mover.ID, roleMember)
	ts.AddMemberToServer(t, f.serverID, f.target.ID, roleMember)
	f.moverRole = ts.CreateTestRole(t, f.serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, f.serverID, f.mover.ID, f.moverRole)
	f.from = ts.CreateVoiceChannel(t, f.serverID, tag+"-from")
	f.to = ts.CreateVoiceChannel(t, f.serverID, tag+"-to")
	if destAccess {
		ts.CreateChannelOverride(t, f.to, "role", f.moverRole, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
	}
	joinVoice(t, ts, f.from, f.target.ID)
	return f
}

func (f moveFixture) move(t *testing.T, actor testhelpers.TestUser, targetID, dest string) (int, string) {
	t.Helper()
	w := f.ts.DoRequest("POST", voiceEnforcePath(f.serverID, targetID, pathMove),
		map[string]interface{}{"target_channel_id": dest}, testhelpers.AuthHeaders(actor.AccessToken))
	return w.Code, strings.TrimSpace(w.Body.String())
}

// setMoverPerms sets the mover's role permissions and drops every cached
// permission.
func (f moveFixture) setMoverPerms(t *testing.T, perms rbac.Permission) {
	t.Helper()
	_, err := f.ts.DB.Exec(`UPDATE roles SET permissions = $1 WHERE id = $2`, int64(perms), f.moverRole)
	require.NoError(t, err)
	require.NoError(t, redistest.Reset(context.Background(), f.ts.Redis))
}

func (f moveFixture) requireRefusedNoGrant(t *testing.T, code int, body string) {
	t.Helper()
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, insufficientBody, body)
	assert.False(t, moveTempOverrideExists(t, f.ts, f.to, f.target.ID), "refused move must not write a grant")
	assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.target.ID))
}

// Positive control for the refusal tests below.
func TestServerMove_FixtureControl_Succeeds(t *testing.T) {
	f := newMoveFixture(t, "mvc_ctl", true)
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	assert.Equal(t, http.StatusOK, code, body)
}

func TestServerMove_MoverLacksDestinationView_403NoGrant(t *testing.T) {
	f := newMoveFixture(t, "mvc_noview", true)
	f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, 0, int64(rbac.PermViewVoiceChannels))
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	f.requireRefusedNoGrant(t, code, body)
}

func TestServerMove_MoverLacksDestinationJoin_403NoGrant(t *testing.T) {
	f := newMoveFixture(t, "mvc_nojoin", true)
	f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, 0, int64(rbac.PermJoinVoice))
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	f.requireRefusedNoGrant(t, code, body)
}

func TestServerMove_DestinationDenyMove_403NoGrant(t *testing.T) {
	f := newMoveFixture(t, "mvc_destdeny", true)
	f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, 0, int64(rbac.PermMoveMembers))
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	f.requireRefusedNoGrant(t, code, body)
}

func TestServerMove_SourceDenyMove_403NoGrant(t *testing.T) {
	f := newMoveFixture(t, "mvc_srcdeny", true)
	f.ts.CreateChannelOverride(t, f.from, "user", f.mover.ID, int64(rbac.PermViewVoiceChannels), int64(rbac.PermMoveMembers))
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	f.requireRefusedNoGrant(t, code, body)
}

func TestServerMove_GrantNeededMoverLacksSpeak_403NoGrant(t *testing.T) {
	f := newMoveFixture(t, "mvc_nospeak", true)
	hideVoiceChannel(t, f.ts, f.serverID, f.to) // target needs a temporary grant
	// One user override (unique per channel/target): VIEW|JOIN allowed so the
	// refusal happens at SPEAK, not at VIEW.
	f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice), int64(rbac.PermSpeak))
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	f.requireRefusedNoGrant(t, code, body)

	// Control: lifting only the SPEAK deny flips the result, proving the refusal
	// above was at SPEAK and not at VIEW/JOIN.
	_, err := f.ts.DB.Exec(`UPDATE channel_permission_overrides SET deny = 0
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, f.to, f.mover.ID)
	require.NoError(t, err)
	require.NoError(t, redistest.Reset(context.Background(), f.ts.Redis))
	code, body = f.move(t, f.mover, f.target.ID, f.to)
	assert.Equal(t, http.StatusOK, code, body)
}

func TestServerMove_MissingDestination_SameAsNoAccess(t *testing.T) {
	f := newMoveFixture(t, "mvc_missing", false)
	hideVoiceChannel(t, f.ts, f.serverID, f.to) // mover has no access to `to`
	_, noAccess := f.move(t, f.mover, f.target.ID, f.to)
	code, missing := f.move(t, f.mover, f.target.ID, uuid.NewString())
	assert.Equal(t, http.StatusForbidden, code)
	assert.JSONEq(t, insufficientBody, noAccess)
	assert.Equal(t, noAccess, missing, "a missing destination must not be distinguishable from a hidden one")
}

func TestServerMove_TargetInHiddenChannel_409LikeNotInVoice(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "mvc_hidden_owner")
	mover := ts.CreateTestUser(t, "mvc_hidden_mover")
	target := ts.CreateTestUser(t, "mvc_hidden_target")
	serverID := ts.CreateTestServer(t, owner.ID, "Move Hidden Source")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, target.ID, roleMember)
	role := ts.CreateTestRole(t, serverID, "Organizer", 5, int64(rbac.PermMoveMembers))
	ts.AssignRoleToUser(t, serverID, mover.ID, role)
	hidden := ts.CreateVoiceChannel(t, serverID, "mvc-hidden-src")
	to := ts.CreateVoiceChannel(t, serverID, "mvc-hidden-to")
	idle := ts.CreateTestUser(t, "mvc_hidden_idle")
	ts.AddMemberToServer(t, serverID, idle.ID, roleMember)
	ts.CreateChannelOverride(t, to, "role", role, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
	ts.CreateChannelOverride(t, hidden, "user", mover.ID, 0, int64(rbac.PermViewVoiceChannels))
	joinVoice(t, ts, hidden, target.ID)

	post := func(targetID string) (int, string) {
		w := ts.DoRequest("POST", voiceEnforcePath(serverID, targetID, pathMove),
			map[string]interface{}{"target_channel_id": to}, testhelpers.AuthHeaders(mover.AccessToken))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	codeNIV, bodyNIV := post(idle.ID)
	require.Equal(t, http.StatusConflict, codeNIV)
	code, body := post(target.ID)
	assert.Equal(t, http.StatusConflict, code, body)
	assert.Equal(t, bodyNIV, body, "a target in a hidden channel must look like a target not in voice")
}

func TestServerMove_TargetInTwoChannels_UsesVisible(t *testing.T) {
	f := newMoveFixture(t, "mvc_two", true)
	// `from` is the visible one; add a hidden second row.
	hidden := f.ts.CreateVoiceChannel(t, f.serverID, "mvc-two-hidden")
	f.ts.CreateChannelOverride(t, hidden, "user", f.mover.ID, 0, int64(rbac.PermViewVoiceChannels))
	joinVoice(t, f.ts, hidden, f.target.ID)
	conn := connectVoiceWireClient(t, f.ts, f.target)

	code, body := f.move(t, f.mover, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	env := waitForVoiceWireType(t, conn, "voice_move")
	assert.Equal(t, f.from, env.Data["from_channel_id"])
}

func TestServerMove_SelfMove_NonMember403(t *testing.T) {
	f := newMoveFixture(t, "mvc_selfnm", true)
	outsider := f.ts.CreateTestUser(t, "mvc_selfnm_outsider")
	code, body := f.move(t, outsider, outsider.ID, f.to)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.Contains(t, body, "Not a member of this server")
}

func TestServerMove_SelfMove_NoDestinationAccess403(t *testing.T) {
	f := newMoveFixture(t, "mvc_selfnd", false)
	joinVoice(t, f.ts, f.from, f.mover.ID)
	hideVoiceChannel(t, f.ts, f.serverID, f.to)
	code, body := f.move(t, f.mover, f.mover.ID, f.to)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, insufficientBody, body)
	assert.False(t, moveTempOverrideExists(t, f.ts, f.to, f.mover.ID), "self-move must not grant itself access")
}

func TestServerMove_HierarchyCrossNoGrant_Audited(t *testing.T) {
	f := newMoveFixture(t, "mvc_cross", true)
	f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
	senior := f.ts.CreateTestRole(t, f.serverID, "Senior", 10, int64(rbac.PermMoveMembers))
	f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, senior)
	code, body := f.move(t, f.mover, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, 1, auditMoveCount(t, f.ts, f.serverID, f.target.ID))
	assert.Equal(t, "false", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "temporary_grant"))
	assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "hierarchy_crossed"))
}

// TestServerMove_BelowMoveHiddenDestination_WritesGrant: a mover ranked BELOW the
// target, holding "Move any rank", moves it into a destination the target cannot
// see. No any-rank verdict applies to the grant, so the move succeeds and the
// temporary grant row is written (D-P27).
func TestServerMove_BelowMoveHiddenDestination_WritesGrant(t *testing.T) {
	f := newMoveFixture(t, "mvc_below_grant", true)
	f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
	senior := f.ts.CreateTestRole(t, f.serverID, "Senior", 10, int64(rbac.PermMoveMembers))
	f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, senior)
	hideVoiceChannel(t, f.ts, f.serverID, f.to)
	// A USER override beats the @all role deny; the fixture's role allow cannot.
	f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
	require.False(t, moveTempOverrideExists(t, f.ts, f.to, f.target.ID), "precondition: no grant yet")

	code, body := f.move(t, f.mover, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	assert.True(t, moveTempOverrideExists(t, f.ts, f.to, f.target.ID), "a Below move into a hidden destination must write the temporary grant")
	require.Equal(t, 1, auditMoveCount(t, f.ts, f.serverID, f.target.ID), "the move writes one voice_member_moved row")
	assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "temporary_grant"))
	assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "hierarchy_crossed"))
	assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "any_rank_used"), "the grant path of a Below move records any_rank_used")
}

// D-P21, I12: a move keeps its one voice_member_moved row and records
// any_rank_used. It is true when the mover ranks below the target, so the move
// needed "Move any rank". It is false for a target the mover reaches, even on
// a move that crosses hierarchy and writes a temporary grant. A move never
// writes a voice_moderation_any_rank row.
func TestServerMove_BelowMove_RecordsAnyRankUsed(t *testing.T) {
	anyRankRows := func(t *testing.T, f moveFixture) int {
		t.Helper()
		var n int
		require.NoError(t, f.ts.DB.QueryRow(`SELECT COUNT(*) FROM audit_log
			WHERE server_id = $1 AND target_id = $2 AND action = 'voice_moderation_any_rank'`,
			f.serverID, f.target.ID).Scan(&n))
		return n
	}
	t.Run("a below move records true", func(t *testing.T) {
		f := newMoveFixture(t, "mv_aru_below", true)
		f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
		f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
		code, body := f.move(t, f.mover, f.target.ID, f.to)
		require.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, 1, auditMoveCount(t, f.ts, f.serverID, f.target.ID))
		assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "any_rank_used"))
		assert.Equal(t, 0, anyRankRows(t, f))
	})
	t.Run("an equal-rank crossed grant move records false", func(t *testing.T) {
		f := newMoveFixture(t, "mv_aru_peer", true)
		f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
		f.ts.AssignRoleToUser(t, f.serverID, f.target.ID, f.ts.CreateTestRole(t, f.serverID, "Peer", 5, 0))
		hideVoiceChannel(t, f.ts, f.serverID, f.to)
		// A USER override beats the @all role deny. The fixture's role allow cannot.
		f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak), 0)
		code, body := f.move(t, f.mover, f.target.ID, f.to)
		require.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, 1, auditMoveCount(t, f.ts, f.serverID, f.target.ID))
		assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "hierarchy_crossed"))
		assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "temporary_grant"))
		assert.Equal(t, "false", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "any_rank_used"))
		assert.Equal(t, 0, anyRankRows(t, f))
	})
}

func TestServerMove_OwnerWithChannelDeny_Succeeds(t *testing.T) {
	f := newMoveFixture(t, "mvc_ownerdeny", false)
	f.ts.CreateChannelOverride(t, f.to, "user", f.owner.ID, 0,
		int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermMoveMembers))
	code, body := f.move(t, f.owner, f.target.ID, f.to)
	assert.Equal(t, http.StatusOK, code, body)
}

func TestServerMove_StaleCachePermissive_RefusedInTx(t *testing.T) {
	f := newMoveFixture(t, "mvc_stale", true)
	perms := rbac.BasePermissions | rbac.PermMoveMembers | rbac.PermSpeak
	cache := rbac.NewPermissionCache(f.ts.Redis)
	tags := testhelpers.SeedPermissionGenerations(t, f.ts.Redis, f.serverID, f.mover.ID)
	// Warm permissive entries at server scope and on the destination, then revoke
	// the durable access with direct SQL (no cache invalidation).
	require.NoError(t, cache.Set(context.Background(), f.serverID, f.mover.ID, "", perms, tags))
	require.NoError(t, cache.Set(context.Background(), f.serverID, f.mover.ID, f.to, perms, tags))
	f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, 0, int64(rbac.PermViewVoiceChannels))

	code, body := f.move(t, f.mover, f.target.ID, f.to)
	f.requireRefusedNoGrant(t, code, body)
}

// newAdministratorMoveFixture is newMoveFixture plus a member whose only role
// holds exactly PermAdministrator. @all holds none of tempGrantAllow at server
// scope and is hidden on `to`, so the target needs a temporary grant there. The
// resolver's Administrator bypass returns the raw base, so the admin's value on
// `to` carries bit 62 and no voice bit: only actorAdmin lets the admin confer
// the grant.
func newAdministratorMoveFixture(t *testing.T, tag string) (moveFixture, testhelpers.TestUser) {
	t.Helper()
	f := newMoveFixture(t, tag, false)
	admin := f.ts.CreateTestUser(t, tag+"_admin")
	f.ts.AddMemberToServer(t, f.serverID, admin.ID, roleMember)
	adminRole := f.ts.CreateTestRole(t, f.serverID, "Administrator", 6, int64(rbac.PermAdministrator))
	f.ts.AssignRoleToUser(t, f.serverID, admin.ID, adminRole)
	_, err := f.ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default`,
		f.serverID, int64(voice.TempGrantAllow))
	require.NoError(t, err)
	hideVoiceChannel(t, f.ts, f.serverID, f.to)

	resolver := rbac.NewResolver(f.ts.DB, rbac.NewPermissionCache(f.ts.Redis), logger.New("test"))
	_, _, destPerms, err := resolver.ChannelPermissionsWithCandidate(context.Background(), f.ts.DB, f.serverID, admin.ID, f.to, nil)
	require.NoError(t, err)
	require.NotZero(t, destPerms&rbac.PermAdministrator, "liveness: the admin's destination value carries bit 62")
	require.Zero(t, destPerms&voice.TempGrantAllow, "liveness: without bit 62 the admin holds none of tempGrantAllow on the destination")
	require.False(t, moveTempOverrideExists(t, f.ts, f.to, f.target.ID), "precondition: no grant yet")
	return f, admin
}

// An Administrator whose raw value on the destination holds no voice bit
// confers the temporary grant: decideServerMoveTx and the grant's
// revalidateVoiceMoveAuthorityTx both test tempGrantAllow with actorAdmin.
func TestServerMove_AdministratorRoleMover_HiddenDestination_WritesGrant(t *testing.T) {
	f, admin := newAdministratorMoveFixture(t, "mvc_admin_grant")
	code, body := f.move(t, admin, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	assert.True(t, moveTempOverrideExists(t, f.ts, f.to, f.target.ID), "an Administrator's move into a hidden destination must write the temporary grant")
	assert.Equal(t, "true", moveAuditMeta(t, f.ts, f.serverID, f.target.ID, "temporary_grant"))
}

// A regression cell, not proof of the actorAdmin path: the owner resolves to
// OwnerPermissions, which hold tempGrantAllow, and actorAdmin is false here.
// The Administrator-role test above is the one that needs actorAdmin.
func TestServerMove_OwnerMover_HiddenDestination_WritesGrant(t *testing.T) {
	f, _ := newAdministratorMoveFixture(t, "mvc_owner_grant")
	code, body := f.move(t, f.owner, f.target.ID, f.to)
	require.Equal(t, http.StatusOK, code, body)
	assert.True(t, moveTempOverrideExists(t, f.ts, f.to, f.target.ID), "the owner's move into a hidden destination must write the temporary grant")
}

func TestServerMove_RevalidateAuthority_AdministratorRole(t *testing.T) {
	f, admin := newAdministratorMoveFixture(t, "mvc_admin_reval")
	ctx := context.Background()
	tx, err := f.ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	resolver := rbac.NewResolver(f.ts.DB, rbac.NewPermissionCache(f.ts.Redis), logger.New("test"))
	assert.NoError(t, voice.RevalidateVoiceMoveAuthorityTxForTest(ctx, tx, resolver, f.serverID, admin.ID, f.target.ID, f.from, f.to))
}
