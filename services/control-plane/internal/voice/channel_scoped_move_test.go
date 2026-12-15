//go:build integration

package voice_test

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// Channel-scoped Move, Disconnect and Revoke Temporary Access (#452 D-M6).
//
// The actor in these tests is a "delegate": a member with no server-scope Move
// Members. Move is granted (or withheld) per channel by an override, so each
// test shows the same actor accepted on a channel with the allow and refused
// on one without it.

// delegateFixture: an owner, a delegate with no Move at server scope, and a
// base-member target. The delegate holds a zero-permission role at position 5
// so the hierarchy step (Disconnect, Revoke) ranks the delegate over the
// target and the only thing under test is channel scope.
type delegateFixture struct {
	ts       *testhelpers.TestServer
	owner    testhelpers.TestUser
	delegate testhelpers.TestUser
	target   testhelpers.TestUser
	serverID string
	// delegateRole is the delegate's zero-permission role, the target of
	// role-typed overrides.
	delegateRole string
}

func newDelegateFixture(t *testing.T, tag string) delegateFixture {
	t.Helper()
	ts := setupTS(t)
	f := delegateFixture{ts: ts}
	f.owner = ts.CreateTestUser(t, tag+"_owner")
	f.delegate = ts.CreateTestUser(t, tag+"_delegate")
	f.target = ts.CreateTestUser(t, tag+"_target")
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "Delegate "+tag)
	ts.AddMemberToServer(t, f.serverID, f.delegate.ID, roleMember)
	ts.AddMemberToServer(t, f.serverID, f.target.ID, roleMember)
	f.delegateRole = ts.CreateTestRole(t, f.serverID, "Delegate", 5, 0)
	ts.AssignRoleToUser(t, f.serverID, f.delegate.ID, f.delegateRole)
	return f
}

// allowMove gives the delegate a channel-override allow of Move Members.
func (f delegateFixture) allowMove(t *testing.T, channelID string) {
	t.Helper()
	f.ts.CreateChannelOverride(t, channelID, "user", f.delegate.ID, int64(rbac.PermMoveMembers), 0)
}

// allowMoveViaRole gives the delegate's role a channel-override allow of Move.
func (f delegateFixture) allowMoveViaRole(t *testing.T, channelID string) {
	t.Helper()
	f.ts.CreateChannelOverride(t, channelID, "role", f.delegateRole, int64(rbac.PermMoveMembers), 0)
}

// legacyAdminAllow seeds the pre-migration shape: an override allowing bit 62
// (Administrator) to the delegate. It must never stand in for Move Members.
func (f delegateFixture) legacyAdminAllow(t *testing.T, channelID string) {
	t.Helper()
	f.ts.CreateLegacyChannelOverride(t, channelID, "user", f.delegate.ID, int64(rbac.PermAdministrator), 0)
}

func (f delegateFixture) voiceChannel(t *testing.T, name string) string {
	t.Helper()
	return f.ts.CreateVoiceChannel(t, f.serverID, name)
}

func (f delegateFixture) move(t *testing.T, actor testhelpers.TestUser, targetID, dest string) (int, string) {
	t.Helper()
	w := f.ts.DoRequest(http.MethodPost, voiceEnforcePath(f.serverID, targetID, pathMove),
		map[string]interface{}{"target_channel_id": dest}, testhelpers.AuthHeaders(actor.AccessToken))
	return w.Code, strings.TrimSpace(w.Body.String())
}

func (f delegateFixture) disconnect(t *testing.T, actor testhelpers.TestUser, targetID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.ts.DoRequest(http.MethodPost, voiceEnforcePath(f.serverID, targetID, pathDisconnect),
		nil, testhelpers.AuthHeaders(actor.AccessToken))
}

func (f delegateFixture) revoke(t *testing.T, actor testhelpers.TestUser, targetID, channelID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.ts.DoRequest(http.MethodDelete, voiceEnforcePath(f.serverID, targetID, pathTempAccess),
		map[string]interface{}{"channel_id": channelID}, testhelpers.AuthHeaders(actor.AccessToken))
}

// requireMoveRefused asserts the byte-identical permission 403 and that the
// refused move left no grant and no audit row for the target on dest.
func (f delegateFixture) requireMoveRefused(t *testing.T, code int, body, dest string) {
	t.Helper()
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, insufficientBody, body)
	assert.False(t, moveTempOverrideExists(t, f.ts, dest, f.target.ID), "a refused move must not write a grant")
	assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.target.ID))
}

// moveChecked posts a Move and checks its stored and observable effect. The
// server never rewrites voice_participants for a Move: it signals the target,
// whose client rejoins at the destination. So an accepted move is observed as
// the voice_move frame the target receives, and a refused move as the absence
// of that frame with the target's participant row still at its source.
func (f delegateFixture) moveChecked(t *testing.T, actor, target testhelpers.TestUser, from, dest string) (int, string) {
	t.Helper()
	return observeMove(t, f.ts, target, from, dest, func() (int, string) {
		return f.move(t, actor, target.ID, dest)
	})
}

// moveWatchers holds one live socket per (server fixture, user): the wire
// helper admits exactly one client per user, and a test may observe several
// moves for the same target.
var moveWatchers sync.Map

func moveWatcherKey(ts *testhelpers.TestServer, user testhelpers.TestUser) string {
	return fmt.Sprintf("%p/%s", ts, user.ID)
}

func moveWatcher(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) *gorillaWS.Conn {
	t.Helper()
	key := moveWatcherKey(ts, user)
	if v, ok := moveWatchers.Load(key); ok {
		if conn, isConn := v.(*gorillaWS.Conn); isConn {
			return conn
		}
	}
	conn := connectVoiceWireClient(t, ts, user)
	moveWatchers.Store(key, conn)
	t.Cleanup(func() { moveWatchers.Delete(key) })
	return conn
}

func observeMove(t *testing.T, ts *testhelpers.TestServer, target testhelpers.TestUser, from, dest string, do func() (int, string)) (int, string) {
	t.Helper()
	conn := moveWatcher(t, ts, target)
	code, body := do()
	if code == http.StatusOK {
		env := waitForVoiceWireType(t, conn, "voice_move")
		assert.Equal(t, from, env.Data["from_channel_id"])
		assert.Equal(t, dest, env.Data["to_channel_id"])
	} else {
		requireNoVoiceWireType(t, conn, "voice_move")
		// The timeout that ends the negative window leaves the socket
		// unreadable, so drop it. A user observed after a refusal needs a new
		// identity (the wire helper admits one client per user).
		moveWatchers.Delete(moveWatcherKey(ts, target))
		_ = conn.Close()
		requireParticipantAt(t, ts, from, target.ID)
	}
	assert.False(t, moveTempOverrideExists(t, ts, dest, target.ID), "a move into a joinable channel writes no temporary grant")
	return code, body
}

// requireParticipantAt asserts the user still has a participant row in channelID.
func requireParticipantAt(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM voice_participants WHERE channel_id = $1 AND user_id = $2`, channelID, userID).Scan(&n))
	assert.Equal(t, 1, n, "the session must still be at its source channel")
}

// clearVoiceState removes the user's participant rows and enforcement sessions.
func clearVoiceState(t *testing.T, ts *testhelpers.TestServer, userID string) {
	t.Helper()
	_, err := ts.DB.Exec(`DELETE FROM voice_participants WHERE user_id = $1`, userID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`DELETE FROM voice_enforcement_sessions WHERE user_id = $1`, userID)
	require.NoError(t, err)
}

// requireDisconnectQueued asserts an accepted Disconnect queued exactly the
// disconnect command for the target's session in channelID.
func requireDisconnectQueued(t *testing.T, w *httptest.ResponseRecorder, ts *testhelpers.TestServer, targetID, channelID string) {
	t.Helper()
	requireOutboxQueued(t, w, http.StatusAccepted)
	command := readServerOutboxCommand(t, ts.DB, targetID)
	assert.Equal(t, "disconnect", command.Kind)
	assert.Equal(t, "disconnect", command.Action)
	assert.Contains(t, fmt.Sprint(command.ChannelID), channelID)
	assertServerOutboxTarget(t, command)
}

// requireDisconnectRefused asserts the permission 403, that nothing was
// queued, and that each session is still at its source.
func requireDisconnectRefused(t *testing.T, w *httptest.ResponseRecorder, ts *testhelpers.TestServer, targetID string, sources ...string) {
	t.Helper()
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, insufficientBody, w.Body.String())
	requireNoServerOutboxCommands(t, ts.DB)
	for _, ch := range sources {
		requireParticipantAt(t, ts, ch, targetID)
	}
}

// ---- Move ------------------------------------------------------------------

// A channel-override allow of Move, with no server-scope Move, lets the actor
// move a member between channels carrying the allow, whether the allow is
// aimed at the user or at one of their roles. The same actor is refused where
// the allow is missing.
func TestMove_ChannelAllowWithoutServerMove(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow func(f delegateFixture, t *testing.T, channelID string)
	}{
		{"user override", delegateFixture.allowMove},
		{"role override", delegateFixture.allowMoveViaRole},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDelegateFixture(t, "mvcs_"+strings.ReplaceAll(tc.name, " ", "_"))
			from := f.voiceChannel(t, "mvcs-from")
			to := f.voiceChannel(t, "mvcs-to")
			bare := f.voiceChannel(t, "mvcs-bare")
			tc.allow(f, t, from)
			tc.allow(f, t, to)

			// Without the allow on the destination: refused, pool passes
			// because the actor can hold Move on other channels.
			joinVoice(t, f.ts, from, f.target.ID)
			code, body := f.moveChecked(t, f.delegate, f.target, from, bare)
			f.requireMoveRefused(t, code, body, bare)

			// Allow on the source and the destination: accepted.
			// A refusal leaves the watcher unusable, so the accepted move is
			// observed on a second target.
			second := f.ts.CreateTestUser(t, "mvcs_second_"+strings.ReplaceAll(tc.name, " ", "_"))
			f.ts.AddMemberToServer(t, f.serverID, second.ID, roleMember)
			joinVoice(t, f.ts, from, second.ID)
			code, body = f.moveChecked(t, f.delegate, second, from, to)
			assert.Equal(t, http.StatusOK, code, body)
		})
	}

	t.Run("source without the allow is refused", func(t *testing.T) {
		f := newDelegateFixture(t, "mvcs_src")
		allowed := f.voiceChannel(t, "mvcs-src-allowed")
		bareFrom := f.voiceChannel(t, "mvcs-src-bare")
		f.allowMove(t, allowed)
		joinVoice(t, f.ts, bareFrom, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, bareFrom, allowed)
		f.requireMoveRefused(t, code, body, allowed)
	})

	t.Run("member with no Move anywhere is refused", func(t *testing.T) {
		f := newDelegateFixture(t, "mvcs_none")
		from := f.voiceChannel(t, "mvcs-none-from")
		to := f.voiceChannel(t, "mvcs-none-to")
		joinVoice(t, f.ts, from, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, from, to)
		f.requireMoveRefused(t, code, body, to)
	})
}

// @all is a role row (roles.is_default) that every member holds through
// member_roles, and the resolver applies its channel overrides through that
// row. mayHoldVoicePermSomewhereQuery's role arm reads the same rows, so a
// member whose only Move is an @all channel allow passes the pool check and
// moves on that channel.
// Kills: mayHoldVoicePermSomewhereQuery missing the @all role's channel overrides
// (the pool answers 403 before the transaction).
func TestMove_EveryoneChannelAllowPassesPoolCheck(t *testing.T) {
	f := newDelegateFixture(t, "mvall")
	from := f.voiceChannel(t, "mvall-from")
	to := f.voiceChannel(t, "mvall-to")
	var everyone string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.serverID).Scan(&everyone))
	f.ts.CreateChannelOverride(t, from, "role", everyone, int64(rbac.PermMoveMembers), 0)
	f.ts.CreateChannelOverride(t, to, "role", everyone, int64(rbac.PermMoveMembers), 0)

	joinVoice(t, f.ts, from, f.target.ID)
	code, body := f.moveChecked(t, f.delegate, f.target, from, to)
	assert.Equal(t, http.StatusOK, code, body)
}

func TestMove_ChannelDenyBlocks(t *testing.T) {
	t.Run("server-scope Move narrowed by a destination deny", func(t *testing.T) {
		f := newMoveFixture(t, "mvdb_srv", true)
		f.ts.CreateChannelOverride(t, f.to, "user", f.mover.ID, 0, int64(rbac.PermMoveMembers))
		code, body := observeMove(t, f.ts, f.target, f.from, f.to, func() (int, string) {
			return f.move(t, f.mover, f.target.ID, f.to)
		})
		f.requireRefusedNoGrant(t, code, body)
	})

	t.Run("control: server-scope Move without a deny moves", func(t *testing.T) {
		f := newMoveFixture(t, "mvdb_srvctl", true)
		code, body := observeMove(t, f.ts, f.target, f.from, f.to, func() (int, string) {
			return f.move(t, f.mover, f.target.ID, f.to)
		})
		assert.Equal(t, http.StatusOK, code, body)
	})

	t.Run("channel allow and deny on the destination: deny wins", func(t *testing.T) {
		f := newDelegateFixture(t, "mvdb_alw")
		from := f.voiceChannel(t, "mvdb-from")
		to := f.voiceChannel(t, "mvdb-to")
		f.allowMove(t, from)
		f.allowMoveViaRole(t, to)
		f.ts.CreateChannelOverride(t, to, "user", f.delegate.ID, 0, int64(rbac.PermMoveMembers))
		joinVoice(t, f.ts, from, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, from, to)
		f.requireMoveRefused(t, code, body, to)
	})

	t.Run("source deny", func(t *testing.T) {
		f := newDelegateFixture(t, "mvdb_src")
		from := f.voiceChannel(t, "mvdb-src-from")
		to := f.voiceChannel(t, "mvdb-src-to")
		f.allowMove(t, to)
		f.allowMoveViaRole(t, from)
		f.ts.CreateChannelOverride(t, from, "user", f.delegate.ID, 0, int64(rbac.PermMoveMembers))
		joinVoice(t, f.ts, from, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, from, to)
		f.requireMoveRefused(t, code, body, to)
	})

	t.Run("control: no deny moves", func(t *testing.T) {
		f := newDelegateFixture(t, "mvdb_ctl")
		from := f.voiceChannel(t, "mvdb-ctl-from")
		to := f.voiceChannel(t, "mvdb-ctl-to")
		f.allowMove(t, from)
		f.allowMove(t, to)
		joinVoice(t, f.ts, from, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, from, to)
		assert.Equal(t, http.StatusOK, code, body)
	})
}

// A self-move needs no Move Members: neither a missing allow nor a channel
// deny of Move on the destination stops a member relocating themselves, and
// the same member is refused when moving someone else there. (The plain-member
// case is TestServerMove_SelfMove.)
func TestMove_SelfMoveUnchanged(t *testing.T) {
	f := newDelegateFixture(t, "mvsm")
	from := f.voiceChannel(t, "mvsm-from")
	to := f.voiceChannel(t, "mvsm-to")
	f.ts.CreateChannelOverride(t, to, "user", f.delegate.ID, 0, int64(rbac.PermMoveMembers))
	joinVoice(t, f.ts, from, f.delegate.ID)
	joinVoice(t, f.ts, from, f.target.ID)

	code, body := f.moveChecked(t, f.delegate, f.delegate, from, to)
	assert.Equal(t, http.StatusOK, code, body)
	assert.False(t, moveTempOverrideExists(t, f.ts, to, f.delegate.ID), "self-move must not insert a temp grant")
	assert.Equal(t, 0, auditMoveCount(t, f.ts, f.serverID, f.delegate.ID), "a self-move is never audited")

	code, body = f.moveChecked(t, f.delegate, f.target, from, to)
	f.requireMoveRefused(t, code, body, to)
}

// A legacy channel-override allow of bit 62 never stands in for Move Members.
// The actor holds a real Move allow on one channel, so the pool check passes
// by design and the transaction refuses at the channel that carries only the
// legacy bit.
func TestMove_LegacyAdminBitNeverStandsInForMove(t *testing.T) {
	build := func(t *testing.T, tag string) (f delegateFixture, okFrom, okTo, legacy string) {
		f = newDelegateFixture(t, tag)
		okFrom = f.voiceChannel(t, tag+"-okfrom")
		okTo = f.voiceChannel(t, tag+"-okto")
		legacy = f.voiceChannel(t, tag+"-legacy")
		f.allowMove(t, okFrom)
		f.allowMove(t, okTo)
		f.legacyAdminAllow(t, legacy)
		return f, okFrom, okTo, legacy
	}

	t.Run("control: real Move allows move", func(t *testing.T) {
		f, okFrom, okTo, _ := build(t, "mvlg_ctl")
		joinVoice(t, f.ts, okFrom, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, okFrom, okTo)
		assert.Equal(t, http.StatusOK, code, body)
	})
	t.Run("destination", func(t *testing.T) {
		f, okFrom, _, legacy := build(t, "mvlg_dst")
		joinVoice(t, f.ts, okFrom, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, okFrom, legacy)
		f.requireMoveRefused(t, code, body, legacy)
	})
	t.Run("source", func(t *testing.T) {
		f, _, okTo, legacy := build(t, "mvlg_src")
		joinVoice(t, f.ts, legacy, f.target.ID)
		code, body := f.moveChecked(t, f.delegate, f.target, legacy, okTo)
		f.requireMoveRefused(t, code, body, okTo)
	})
}

func TestChannelScopedMove_AdministratorRoleKeepsBypass(t *testing.T) {
	f := newDelegateFixture(t, "cs_admin")
	admin := f.ts.CreateTestUser(t, "cs_admin_admin")
	f.ts.AddMemberToServer(t, f.serverID, admin.ID, roleMember)
	f.ts.AssignRoleToUser(t, f.serverID, admin.ID,
		f.ts.CreateTestRole(t, f.serverID, "Admin", 20, int64(rbac.PermAdministrator)))

	for _, actor := range []struct {
		name string
		user testhelpers.TestUser
	}{{"administrator-role", admin}, {"owner", f.owner}} {
		t.Run(actor.name, func(t *testing.T) {
			clearVoiceState(t, f.ts, f.target.ID)
			from := f.voiceChannel(t, "cs-"+actor.name+"-from")
			to := f.voiceChannel(t, "cs-"+actor.name+"-to")
			joinVoice(t, f.ts, from, f.target.ID)

			code, body := f.moveChecked(t, actor.user, f.target, from, to)
			assert.Equal(t, http.StatusOK, code, "move: "+body)

			// Each actor's Disconnect must queue its own command, so no earlier
			// subtest's command can satisfy this one.
			_, err := dbtest.ExecReplica(dbtest.AdminDB(t), `DELETE FROM voice_command_outbox`)
			require.NoError(t, err)
			seedOutboxVoiceSession(t, f.ts, from, f.target.ID)
			w := f.disconnect(t, actor.user, f.target.ID)
			requireDisconnectQueued(t, w, f.ts, f.target.ID, from)

			grantCh := f.voiceChannel(t, "cs-"+actor.name+"-grant")
			seedTempGrant(t, f.ts, f.serverID, grantCh, f.target.ID)
			w = f.revoke(t, actor.user, f.target.ID, grantCh)
			assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.False(t, tempOverrideExists(t, f.ts.DB, grantCh, f.target.ID))
		})
	}
}

// An Administrator reaches the owner on Move and on the temp-access revoke
// (ADR-0023 Decision 5, D-P14). The owner ranks above every Administrator, so
// the need is Move Members with "Move any rank". The Administrator role holds
// only bit 62, so the pool's need check, the destination preflight and the
// transaction all pass on the raw role base. Kills: a role's bit 62 no longer
// read as holding "Move any rank" on the pool or in the transaction.
func TestChannelScopedMove_AdministratorReachesOwner(t *testing.T) {
	f := newDelegateFixture(t, "cs_adminowner")
	admin := f.ts.CreateTestUser(t, "cs_adminowner_admin")
	f.ts.AddMemberToServer(t, f.serverID, admin.ID, roleMember)
	f.ts.AssignRoleToUser(t, f.serverID, admin.ID,
		f.ts.CreateTestRole(t, f.serverID, "Admin", 20, int64(rbac.PermAdministrator)))
	from := f.voiceChannel(t, "cs-adminowner-from")
	to := f.voiceChannel(t, "cs-adminowner-to")
	joinVoice(t, f.ts, from, f.owner.ID)

	code, body := f.moveChecked(t, admin, f.owner, from, to)
	assert.Equal(t, http.StatusOK, code, "move: "+body)

	grantCh := f.voiceChannel(t, "cs-adminowner-grant")
	seedTempGrant(t, f.ts, f.serverID, grantCh, f.owner.ID)
	w := f.revoke(t, admin, f.owner.ID, grantCh)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"revoked":true}`, w.Body.String())
	assert.False(t, tempOverrideExists(t, f.ts.DB, grantCh, f.owner.ID), "the owner's grant is revoked")
}

// Mute and Deafen keep the server-scope check: a channel Move allow does not
// grant them.
func TestMute_ChannelMoveAllowDoesNotGrantMute(t *testing.T) {
	f := newDelegateFixture(t, "cs_mute")
	ch := f.voiceChannel(t, "cs-mute-ch")
	f.allowMove(t, ch)
	joinVoice(t, f.ts, ch, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, ch, f.target.ID)

	for _, tc := range []struct{ name, method, suffix string }{
		{"mute", http.MethodPost, pathMute},
		{"deafen", http.MethodPost, pathDeafen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := f.ts.DoRequest(tc.method, voiceEnforcePath(f.serverID, f.target.ID, tc.suffix),
				nil, testhelpers.AuthHeaders(f.delegate.AccessToken))
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.JSONEq(t, insufficientBody, w.Body.String())
		})
	}
	requireNoServerOutboxCommands(t, f.ts.DB)
}

// ---- Disconnect ------------------------------------------------------------

func TestDisconnect_ChannelScopedMove(t *testing.T) {
	f := newDelegateFixture(t, "dccs")
	allowed := f.voiceChannel(t, "dccs-allowed")
	bare := f.voiceChannel(t, "dccs-bare")
	f.allowMove(t, allowed)

	// A visible channel without Move refuses, and queues nothing.
	joinVoice(t, f.ts, bare, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, bare, f.target.ID)
	w := f.disconnect(t, f.delegate, f.target.ID)
	requireDisconnectRefused(t, w, f.ts, f.target.ID, bare)

	clearVoiceState(t, f.ts, f.target.ID)
	joinVoice(t, f.ts, allowed, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, allowed, f.target.ID)
	w = f.disconnect(t, f.delegate, f.target.ID)
	requireDisconnectQueued(t, w, f.ts, f.target.ID, allowed)
}

func TestDisconnect_ChannelScopedMove_RoleOverride(t *testing.T) {
	f := newDelegateFixture(t, "dccs_role")
	allowed := f.voiceChannel(t, "dccs-role-allowed")
	f.allowMoveViaRole(t, allowed)
	joinVoice(t, f.ts, allowed, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, allowed, f.target.ID)
	w := f.disconnect(t, f.delegate, f.target.ID)
	requireDisconnectQueued(t, w, f.ts, f.target.ID, allowed)
}

// One session in a channel where the actor holds Move and another in a visible
// channel where it does not: the whole call is refused and both sessions stay.
func TestDisconnect_MixedSessionsRefusedWhole(t *testing.T) {
	f := newDelegateFixture(t, "dcmix")
	allowed := f.voiceChannel(t, "dcmix-allowed")
	bare := f.voiceChannel(t, "dcmix-bare")
	f.allowMove(t, allowed)
	joinVoice(t, f.ts, allowed, f.target.ID)
	joinVoice(t, f.ts, bare, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, allowed, f.target.ID)
	_, err := f.ts.DB.Exec(`
		INSERT INTO voice_enforcement_sessions
			(session_generation, node_boot_id, room_id, room_kind, user_id, credential_epoch, socket_id)
		VALUES ($1, $2, $3, 'channel', $4, '', $5)
	`, uuid.NewString(), outboxNodeBootID, bare, f.target.ID, outboxSocketID+"-second")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = f.ts.DB.Exec(`DELETE FROM voice_enforcement_sessions WHERE user_id = $1`, f.target.ID)
	})

	w := f.disconnect(t, f.delegate, f.target.ID)
	requireDisconnectRefused(t, w, f.ts, f.target.ID, allowed, bare)
	var sessions int
	require.NoError(t, f.ts.DB.QueryRow(
		`SELECT COUNT(*) FROM voice_enforcement_sessions WHERE user_id = $1`, f.target.ID).Scan(&sessions))
	assert.Equal(t, 2, sessions, "both sessions are unchanged")
}

// A session in a channel the actor cannot see is dropped by the session
// filter, so it reads as "not in voice" (409), byte for byte the same as a
// target with no session at all, and queues nothing.
func TestDisconnect_InvisibleChannelReads409(t *testing.T) {
	f := newDelegateFixture(t, "dcinv")
	hidden := f.voiceChannel(t, "dcinv-hidden")
	f.ts.CreateChannelOverride(t, hidden, "user", f.delegate.ID, int64(rbac.PermMoveMembers), int64(rbac.PermViewVoiceChannels))
	// One override row carries both halves: the delegate holds Move on the
	// channel but cannot see it.
	idle := f.ts.CreateTestUser(t, "dcinv_idle")
	f.ts.AddMemberToServer(t, f.serverID, idle.ID, roleMember)

	joinVoice(t, f.ts, hidden, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, hidden, f.target.ID)

	notInVoice := f.disconnect(t, f.delegate, idle.ID)
	require.Equal(t, http.StatusConflict, notInVoice.Code, notInVoice.Body.String())
	w := f.disconnect(t, f.delegate, f.target.ID)
	assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Equal(t, notInVoice.Body.String(), w.Body.String(),
		"a session in an invisible channel must look like a target not in voice")
	requireNoServerOutboxCommands(t, f.ts.DB)
}

// A legacy bit-62 allow does not let the Disconnect session filter pass.
func TestDisconnect_LegacyAdminBitRefused(t *testing.T) {
	f := newDelegateFixture(t, "dclg")
	allowed := f.voiceChannel(t, "dclg-real")
	legacy := f.voiceChannel(t, "dclg-legacy")
	f.allowMove(t, allowed)
	f.legacyAdminAllow(t, legacy)
	joinVoice(t, f.ts, legacy, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, legacy, f.target.ID)

	w := f.disconnect(t, f.delegate, f.target.ID)
	requireDisconnectRefused(t, w, f.ts, f.target.ID, legacy)
}

// ---- Revoke Temporary Access -----------------------------------------------

func TestRevokeTempAccess_ChannelScopedMove(t *testing.T) {
	f := newDelegateFixture(t, "tarcs")
	allowed := f.voiceChannel(t, "tarcs-allowed")
	bare := f.voiceChannel(t, "tarcs-bare")
	f.allowMove(t, allowed)
	seedTempGrant(t, f.ts, f.serverID, allowed, f.target.ID)
	seedTempGrant(t, f.ts, f.serverID, bare, f.target.ID)

	w := f.revoke(t, f.delegate, f.target.ID, bare)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, insufficientBody, w.Body.String())
	assert.True(t, tempOverrideExists(t, f.ts.DB, bare, f.target.ID), "a refused revoke must leave the grant")
	assert.Equal(t, 0, keyRevocationCount(t, f.ts.DB, bare), "a refused revoke must not rotate the key")

	w = f.revoke(t, f.delegate, f.target.ID, allowed)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.False(t, tempOverrideExists(t, f.ts.DB, allowed, f.target.ID))
	assert.Equal(t, 1, keyRevocationCount(t, f.ts.DB, allowed))
}

// An actor who holds Move on the channel but cannot see it is refused by the
// pool preflight with the existing 403 body, before any transaction begins.
func TestRevokeTempAccess_MoveWithoutViewRefused(t *testing.T) {
	f := newDelegateFixture(t, "tarnv")
	ch := f.voiceChannel(t, "tarnv-ch")
	f.ts.CreateChannelOverride(t, ch, "user", f.delegate.ID, int64(rbac.PermMoveMembers), int64(rbac.PermViewVoiceChannels))
	seedTempGrant(t, f.ts, f.serverID, ch, f.target.ID)
	router, counter, _ := countingHandler(t, f.ts)

	code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID,
		moderationCall{"revoke", http.MethodDelete, "/temp-access", map[string]string{"channel_id": ch}})
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.Equal(t, insufficientBody, body)
	assert.Zero(t, counter.n.Load(), "the preflight refuses before BeginTx")
	assert.True(t, tempOverrideExists(t, f.ts.DB, ch, f.target.ID), "a refused revoke must leave the grant")
	assert.Equal(t, 0, keyRevocationCount(t, f.ts.DB, ch))
}

func TestRevokeTempAccess_LegacyAdminBitRefused(t *testing.T) {
	f := newDelegateFixture(t, "tarlg")
	allowed := f.voiceChannel(t, "tarlg-real")
	legacy := f.voiceChannel(t, "tarlg-legacy")
	f.allowMove(t, allowed)
	f.legacyAdminAllow(t, legacy)
	seedTempGrant(t, f.ts, f.serverID, legacy, f.target.ID)

	w := f.revoke(t, f.delegate, f.target.ID, legacy)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.True(t, tempOverrideExists(t, f.ts.DB, legacy, f.target.ID), "a refused revoke must leave the grant")
	assert.Equal(t, 0, keyRevocationCount(t, f.ts.DB, legacy))
}

// ---- Export shims ----------------------------------------------------------

// The transaction shims use the stricter resolver: a legacy bit-62 allow is
// refused at each point, a real Move allow is accepted, and the owner keeps
// the bypass.
func TestChannelScopedShims_LegacyAdminBitRefused(t *testing.T) {
	f := newAuthorityFixture(t, "csshim")
	ctx := context.Background()
	other := f.ts.CreateTestUser(t, "csshim_other")
	f.ts.AddMemberToServer(t, f.serverID, other.ID, roleMember)

	good := f.ts.CreateVoiceChannel(t, f.serverID, "csshim-good")
	legacy := f.ts.CreateVoiceChannel(t, f.serverID, "csshim-legacy")
	f.ts.CreateChannelOverride(t, good, "user", other.ID, int64(rbac.PermMoveMembers), 0)
	f.ts.CreateLegacyChannelOverride(t, legacy, "user", other.ID, int64(rbac.PermAdministrator), 0)

	t.Run("destination", func(t *testing.T) {
		_, _, err := voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, other.ID, good, false, rbac.PermMoveMembers)
		require.NoError(t, err, "control")
		_, _, err = voice.AuthorizeMoveDestinationTxForTest(ctx, f.tx(t), f.resolver, f.serverID, other.ID, legacy, false, rbac.PermMoveMembers)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("sources", func(t *testing.T) {
		got, err := voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, other.ID, rbac.PermMoveMembers, []string{good})
		require.NoError(t, err, "control")
		assert.Equal(t, []string{good}, got)
		_, err = voice.AuthorizeMoveSourcesTxForTest(ctx, f.tx(t), f.resolver, f.serverID, other.ID, rbac.PermMoveMembers, []string{legacy})
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("required channel permission", func(t *testing.T) {
		require.NoError(t, voice.RequireActorVoiceChannelPermTxForTest(
			ctx, f.tx(t), f.resolver, f.serverID, other.ID, good, rbac.PermMoveMembers, rbac.PermMoveMembers), "control")
		err := voice.RequireActorVoiceChannelPermTxForTest(
			ctx, f.tx(t), f.resolver, f.serverID, other.ID, legacy, rbac.PermMoveMembers, rbac.PermMoveMembers)
		assert.ErrorIs(t, err, voice.ErrVoiceModPermissionForTest)
	})
	t.Run("owner keeps the bypass", func(t *testing.T) {
		require.NoError(t, voice.RequireActorVoiceChannelPermTxForTest(
			ctx, f.tx(t), f.resolver, f.serverID, f.owner.ID, legacy, rbac.PermMoveMembers, rbac.PermMoveMembers))
	})
}

// ---- Refusal before BeginTx --------------------------------------------------

// beginCounter counts transactions opened on a database/sql pool, the probe for
// "refused before BeginTx".
type beginCounter struct{ n atomic.Int64 }

type countingConnector struct {
	inner   driver.Connector
	counter *beginCounter
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, counter: c.counter}, nil
}

func (c countingConnector) Driver() driver.Driver { return c.inner.Driver() }

type countingConn struct {
	driver.Conn
	counter *beginCounter
}

func (c *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.counter.n.Add(1)
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin() //nolint:staticcheck // fallback for drivers without ConnBeginTx
}

func (c *countingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Prepare(query)
}

func (c *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *countingConn) CheckNamedValue(v *driver.NamedValue) error {
	if n, ok := c.Conn.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

func (c *countingConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *countingConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

// countingHandler builds a voice handler whose pool counts BeginTx calls and
// returns a router with the three Move Members routes.
func countingHandler(t *testing.T, ts *testhelpers.TestServer) (*gin.Engine, *beginCounter, *sql.DB) {
	t.Helper()
	inner, err := pq.NewConnector(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	counter := &beginCounter{}
	db := sql.OpenDB(countingConnector{inner: inner, counter: counter})
	t.Cleanup(func() { _ = db.Close() })

	log := logger.New("test")
	h := voice.NewHandler(voice.HandlerDeps{
		DB:       db,
		Log:      log,
		Cfg:      &config.Config{},
		Resolver: rbac.NewResolver(db, rbac.NewPermissionCache(ts.Redis), log),
		Redis:    ts.Redis,
	})
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		actorID := c.GetHeader("X-Test-Actor")
		c.Set("user_id", actorID)
		c.Request = c.Request.WithContext(dbtest.ActorContext(c.Request.Context(), t, ts.DB, actorID))
		c.Next()
	})
	router.POST("/servers/:id/voice/:userId/move", h.ServerMove)
	router.POST("/servers/:id/voice/:userId/disconnect", h.ServerDisconnect)
	router.DELETE("/servers/:id/voice/:userId/temp-access", h.RevokeTempAccess)
	return router, counter, db
}

type moderationCall struct {
	name, method, suffix string
	body                 any
}

func doModeration(t *testing.T, router *gin.Engine, actorID, serverID, targetID string, call moderationCall) (int, string) {
	t.Helper()
	reader := bytes.NewReader(nil)
	switch b := call.body.(type) {
	case nil:
	case string:
		// A string body is sent as raw bytes, so a malformed document stays malformed.
		reader = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		require.NoError(t, err)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(call.method, "/servers/"+serverID+"/voice/"+targetID+call.suffix, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Actor", actorID)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestBeginCounter_CountsTransactions(t *testing.T) {
	ts := setupTS(t)
	_, counter, db := countingHandler(t, ts)
	require.Zero(t, counter.n.Load())

	var one int
	require.NoError(t, db.QueryRow(`SELECT 1`).Scan(&one))
	assert.Zero(t, counter.n.Load(), "a plain read opens no transaction")
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	assert.EqualValues(t, 1, counter.n.Load(), "the probe sees a transaction")
}

func requireRefusedBeforeBeginTx(t *testing.T, tag string, calls func(f delegateFixture, from, to string) []moderationCall) {
	t.Helper()
	f := newDelegateFixture(t, tag)
	other := f.ts.CreateTestUser(t, tag+"_plain")
	f.ts.AddMemberToServer(t, f.serverID, other.ID, roleMember)
	from := f.voiceChannel(t, tag+"-from")
	to := f.voiceChannel(t, tag+"-to")
	joinVoice(t, f.ts, from, f.target.ID)
	seedOutboxVoiceSession(t, f.ts, from, f.target.ID)
	senior := f.ts.CreateTestUser(t, tag+"_senior")
	f.ts.AddMemberToServer(t, f.serverID, senior.ID, roleMember)
	f.ts.AssignRoleToUser(t, f.serverID, senior.ID, f.ts.CreateTestRole(t, f.serverID, "Senior", 10, 0))
	outsider := f.ts.CreateTestUser(t, tag+"_outsider")
	router, counter, _ := countingHandler(t, f.ts)

	// The delegate has no Move on any channel of this server: the pool refuses.
	for _, call := range calls(f, from, to) {
		t.Run(call.name, func(t *testing.T) {
			code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID, call)
			assert.Equal(t, http.StatusForbidden, code, body)
			assert.JSONEq(t, insufficientBody, body)
		})
	}

	// Pool order: membership, then the permission step, then hierarchy. A
	// member with no Move below a more senior target gets the permission 403,
	// not a hierarchy answer; a non-member gets the membership 403.
	for _, call := range calls(f, from, to) {
		t.Run("no Move below senior target/"+call.name, func(t *testing.T) {
			code, body := doModeration(t, router, other.ID, f.serverID, senior.ID, call)
			assert.Equal(t, http.StatusForbidden, code, body)
			assert.Equal(t, insufficientBody, body)
		})
		t.Run("non-member/"+call.name, func(t *testing.T) {
			code, body := doModeration(t, router, outsider.ID, f.serverID, f.target.ID, call)
			assert.Equal(t, http.StatusForbidden, code, body)
			assert.Equal(t, notMemberBody, body)
		})
	}
	assert.Zero(t, counter.n.Load(), "the refusal must come before BeginTx")
	requireNoServerOutboxCommands(t, f.ts.DB)

	// Control: once the delegate can hold Move somewhere the same router reaches
	// a transaction, so the zero above is not an artifact of the probe.
	f.allowMove(t, to)
	for _, call := range calls(f, from, to) {
		_, _ = doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID, call)
	}
	assert.Positive(t, counter.n.Load(), "an actor who can hold Move reaches the transaction")
}

// Both bodies are byte-identical whatever else is wrong with the request, so
// the calls here include a malformed one.
func moveCalls(to string) []moderationCall {
	return []moderationCall{
		{"valid body", http.MethodPost, "/move", map[string]string{"target_channel_id": to}},
		{"malformed body", http.MethodPost, "/move", "{not json"},
		{"missing destination", http.MethodPost, "/move", map[string]string{"target_channel_id": "00000000-0000-4000-8000-000000000000"}},
	}
}

func TestMove_NoMoveAnywhereRefusedBeforeBeginTx(t *testing.T) {
	requireRefusedBeforeBeginTx(t, "mvbt", func(_ delegateFixture, _, to string) []moderationCall {
		return moveCalls(to)
	})
}

func TestDisconnect_NoMoveAnywhereRefusedBeforeBeginTx(t *testing.T) {
	requireRefusedBeforeBeginTx(t, "dcbt", func(_ delegateFixture, _, _ string) []moderationCall {
		return []moderationCall{{"disconnect", http.MethodPost, "/disconnect", nil}}
	})
}

func TestRevokeTempAccess_NoMoveAnywhereRefusedBeforeBeginTx(t *testing.T) {
	// The channel named is the one the control allows Move on, so the control
	// passes the pool preflight and reaches the transaction.
	requireRefusedBeforeBeginTx(t, "tarbt", func(_ delegateFixture, _, to string) []moderationCall {
		return []moderationCall{
			{"valid body", http.MethodDelete, "/temp-access", map[string]string{"channel_id": to}},
			{"malformed body", http.MethodDelete, "/temp-access", "{not json"},
		}
	})
}

// Every role join in the pool check is server-qualified: a role of ANOTHER
// server that holds Move, tied to the actor by a member_roles row planted past
// the foreign key, does not let the actor past the pool check.
func TestMove_CrossServerMoveRoleFailsPoolCheck(t *testing.T) {
	f := newDelegateFixture(t, "mvxs")
	ownerB := f.ts.CreateTestUser(t, "mvxs_ownerB")
	serverB := f.ts.CreateTestServer(t, ownerB.ID, "Move cross-server B")
	foreignRole := f.ts.CreateTestRole(t, serverB, "ForeignMove", 50, int64(rbac.PermMoveMembers))

	ctx := context.Background()
	tx, err := testhelpers.AdminDB(t).BeginTx(ctx, nil) // replica mode needs the owner
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = 'replica'`)
	if err == nil {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
			f.serverID, f.delegate.ID, foreignRole)
	}
	if err != nil {
		_ = tx.Rollback()
		require.NoError(t, err, "planting past the FK needs a superuser test role; skipping would hide this test")
	}
	require.NoError(t, tx.Commit())

	// Liveness: without the server predicate the planted row would carry Move.
	var unqualified int64
	require.NoError(t, f.ts.DB.QueryRow(`
		SELECT COALESCE(BIT_OR(r.permissions), 0)
		FROM member_roles mr JOIN roles r ON r.id = mr.role_id
		WHERE mr.server_id = $1 AND mr.user_id = $2`, f.serverID, f.delegate.ID).Scan(&unqualified))
	require.NotZero(t, unqualified&int64(rbac.PermMoveMembers), "the planted row must be live")

	from := f.voiceChannel(t, "mvxs-from")
	to := f.voiceChannel(t, "mvxs-to")
	joinVoice(t, f.ts, from, f.target.ID)
	router, counter, _ := countingHandler(t, f.ts)
	code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID,
		moderationCall{"move", http.MethodPost, "/move", map[string]string{"target_channel_id": to}})
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, insufficientBody, body)
	assert.Zero(t, counter.n.Load(), "the foreign role must not pass the pool check")
}

// A destination that is not a voice channel of this server is refused by the
// pool preflight with the existing 403 body, before any transaction begins.
// The actor holds Move on a voice channel, so the Move preamble passes, and
// VIEW, JOIN and Move on the text channel itself, so only the type check can
// refuse before BeginTx.
func TestServerMove_TextChannelDestinationRefusedBeforeBeginTx(t *testing.T) {
	f := newDelegateFixture(t, "mvtxt")
	f.allowMove(t, f.voiceChannel(t, "mvtxt-voice"))
	text := f.ts.CreateTestChannel(t, f.serverID, "mvtxt-text")
	f.ts.CreateChannelOverride(t, text, "user", f.delegate.ID,
		int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermMoveMembers), 0)
	router, counter, _ := countingHandler(t, f.ts)

	code, body := doModeration(t, router, f.delegate.ID, f.serverID, f.target.ID,
		moderationCall{"move", http.MethodPost, "/move", map[string]string{"target_channel_id": text}})
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.Equal(t, insufficientBody, body)
	assert.Zero(t, counter.n.Load(), "the preflight refuses before BeginTx")
	assert.False(t, moveTempOverrideExists(t, f.ts, text, f.target.ID), "a refused move must not write a grant")
}
