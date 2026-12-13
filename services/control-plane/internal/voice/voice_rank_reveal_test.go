package voice_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// voice any-rank Task 2.7: authorize before reveal (I2, L12) on every rank-aware
// voice route. The tests walk preambleRoutes, which lists all nine:
//
//	mute         POST   /servers/:id/voice/:userId/mute         scopeServer
//	unmute       DELETE /servers/:id/voice/:userId/mute         scopeServer
//	deafen       POST   /servers/:id/voice/:userId/deafen       scopeServer
//	undeafen     DELETE /servers/:id/voice/:userId/deafen       scopeServer
//	user-mute    POST   /servers/:id/voice/:userId/user-mute    scopeSession
//	user-deafen  POST   /servers/:id/voice/:userId/user-deafen  scopeSession
//	disconnect   POST   /servers/:id/voice/:userId/disconnect   scopeDisconnect
//	move         POST   /servers/:id/voice/:userId/move         scopeMove
//	temp-access  DELETE /servers/:id/voice/:userId/temp-access  scopeRevoke
//
// A hidden channel never blocks or reveals, so a target the actor can only
// find there reads exactly like a member in no voice channel. No refusal
// before the transaction reads voice state or the target's temporary grant.
// No statement it sends names temporary_reason. The actor's own grant counts only as an override
// row. Each refusal body is byte for byte one of the bodies these routes
// already answer with. A self-move skips the rank rule and stays out of these
// tests, as it does elsewhere.

const (
	selfTargetBody = `{"error":"Cannot target yourself"}`

	// transactionLock is the first statement of every route's transaction:
	// the server visibility lock.
	transactionLock = "pg_advisory_xact_lock"
)

// revealBits returns the parent permission and the any-rank bit that route r
// ranks with.
func revealBits(t *testing.T, r preambleRoute) (parent, sub rbac.Permission) {
	t.Helper()
	switch r.suffix {
	case pathMute, pathUserMute:
		return rbac.PermMuteMembers, rbac.PermMuteMembersAnyRank
	case pathDeafen, pathUserDeafen:
		return rbac.PermDeafenMembers, rbac.PermDeafenMembersAnyRank
	case pathDisconnect, pathMove, pathTempAccess:
		return rbac.PermMoveMembers, rbac.PermMoveMembersAnyRank
	}
	t.Fatalf("route %s has no rank bits", r.name)
	return 0, 0
}

// revealCall runs route r as actor on targetID and returns the status and the
// trimmed body. channelID is the move destination or the channel a revoke
// names. The other routes take no body.
func revealCall(t *testing.T, f rankFixture, r preambleRoute, actor testhelpers.TestUser, targetID, channelID string) (int, string) {
	t.Helper()
	var body any
	switch {
	case r.isMove:
		body = map[string]string{"target_channel_id": channelID}
	case r.suffix == pathTempAccess:
		body = map[string]string{"channel_id": channelID}
	}
	code, resp := f.do(t, actor, r.method, r.suffix, targetID, body)
	return code, strings.TrimSpace(resp)
}

// absentAnswer is what route r gives a member in no voice channel when the
// actor holds the route's parent and any-rank bit. An empty body means the
// route succeeds and the test compares bytes only. The revoke names a channel
// the actor cannot see, so it refuses.
func absentAnswer(t *testing.T, r preambleRoute) (int, string) {
	t.Helper()
	switch r.suffix {
	case pathMute, pathDeafen:
		return http.StatusOK, ""
	case pathUserMute, pathUserDeafen:
		return http.StatusBadRequest, notInVoiceBody
	case pathDisconnect, pathMove:
		return http.StatusConflict, notInVoiceBody
	case pathTempAccess:
		return http.StatusForbidden, insufficientBody
	}
	t.Fatalf("route %s has no absent answer", r.name)
	return 0, ""
}

// rankedMember adds a member at position 5, the actor's position, with a role
// that carries perms. It returns the member and the role's ID.
func (f rankFixture) rankedMember(t *testing.T, name string, perms rbac.Permission) (testhelpers.TestUser, string) {
	t.Helper()
	u := f.member(t, name)
	role := f.ts.CreateTestRole(t, f.serverID, name, 5, int64(perms))
	f.ts.AssignRoleToUser(t, f.serverID, u.ID, role)
	return u, role
}

// setServerFlags stores server_muted and server_deafened on member userID.
func (f rankFixture) setServerFlags(t *testing.T, userID string, muted, deafened bool) {
	t.Helper()
	res, err := f.ts.DB.Exec(`UPDATE server_members SET server_muted = $3, server_deafened = $4
		WHERE server_id = $1 AND user_id = $2`, f.serverID, userID, muted, deafened)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n, "the target is a member")
}

// setRolePermsAt returns a write that stores perms on role. A race row runs
// it at the transaction's first statement, after the pool and every preflight
// admitted the request.
func setRolePermsAt(ts *testhelpers.TestServer, role string, perms rbac.Permission) func() error {
	return func() error {
		res, err := ts.DB.Exec(`UPDATE roles SET permissions = $1 WHERE id = $2`, int64(perms), role)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("role update affected %d rows (err %v), want 1", n, err)
		}
		return nil
	}
}

// I2, L12, D-P12: the actor holds the route's parent and any-rank bit. One
// member is only in chH, which the actor cannot see. There they hold a
// participant row, an enforcement session and a pending admission, and for
// the revoke a temporary grant. A second member is in no voice channel. Both
// get the same status and the same trimmed body bytes. The second shape also
// denies the parent on chH. A route that skipped the visibility filter would
// then refuse the hidden target with a 403.
func TestVoiceRankRoutes_HiddenTargetReadsAsAbsent(t *testing.T) {
	ts := setupTS(t)
	for i, r := range preambleRoutes {
		t.Run(r.name, func(t *testing.T) {
			parent, sub := revealBits(t, r)
			f := buildRankFixture(t, ts, fmt.Sprintf("rvh%d", i), parent|sub)
			dest := ts.CreateVoiceChannel(t, f.serverID, fmt.Sprintf("rvh%d-d", i))
			wantStatus, wantBody := absentAnswer(t, r)
			shapes := []struct {
				name string
				deny rbac.Permission
			}{
				{"view denied", 0},
				{"view and parent denied", parent},
			}
			for j, s := range shapes {
				t.Run(s.name, func(t *testing.T) {
					chH := f.hiddenChannel(t, fmt.Sprintf("rvh%d-h%d", i, j), s.deny)
					hidden := f.member(t, fmt.Sprintf("rvh%d_%d_hidden", i, j))
					absent := f.member(t, fmt.Sprintf("rvh%d_%d_absent", i, j))
					f.join(t, chH, hidden.ID)
					f.pending(t, chH, hidden.ID)
					named := dest
					if r.suffix == pathTempAccess {
						seedTempGrant(t, ts, f.serverID, chH, hidden.ID)
						named = chH
					}

					hiddenCode, hiddenBody := revealCall(t, f, r, f.actor, hidden.ID, named)
					absentCode, absentBody := revealCall(t, f, r, f.actor, absent.ID, named)

					require.Equal(t, wantStatus, absentCode, absentBody)
					if wantBody != "" {
						assert.Equal(t, wantBody, absentBody, "the absent member gets the body bytes the route answers with")
					}
					assert.Equal(t, absentCode, hiddenCode, "a hidden target gets the absent member's status: %s", hiddenBody)
					assert.Equal(t, absentBody, hiddenBody, "a hidden target gets the absent member's body bytes")
				})
			}
		})
	}
}

// I2: no refusal before the transaction reads voice state.
// That covers the membership step, the self checks, the pool steps and the
// Move and Revoke preflights. A router pool armed with one fragment sees no
// statement that holds it. Three fragments name the voice-state tables. The
// fourth, temporary_reason, names the temporary-grant read. The actor and
// both targets are in chX with a participant row, an enforcement session, a
// pending admission and a temporary grant, so a read would find them. The
// cases and the layer that refuses each:
//   - an outsider gets the membership step's body on every route.
//   - no parent anywhere gets the pool's insufficient body.
//   - the parent without its any-rank bit, on a senior target, gets the
//     pool's hierarchy body.
//   - a self target gets the route's own 400 on user-mute and user-deafen,
//     before the preamble. It gets the pool's hierarchy body on the server
//     routes, disconnect and temp-access. Move has no self row.
//   - a move into, or a revoke naming, a channel that denies the actor Move
//     gets the preflight's insufficient body.
//   - a move into, or a revoke naming, a text channel gets the preflight's
//     insufficient body.
//   - an actor with Move Members on its role and Move any rank only through
//     a user override on chG passes the pool on a senior target. A move into
//     chX, or a revoke naming chX, gets the preflight's hierarchy body,
//     because chX gives that actor no Move any rank.
//
// Two controls prove the fragments match real reads on this pool. An admitted
// server mute reads each voice-state table, and an admitted revoke reads the
// temporary grant.
func TestVoiceRankRoutes_PoolRefusalsReadNoVoiceState(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	voiceTables := []string{"voice_participants", "voice_enforcement_sessions", "voice_pending_admissions"}
	const tempGrantRead = "temporary_reason"
	fragments := append(append([]string{}, voiceTables...), tempGrantRead)

	// named is the move destination or the channel a revoke names.
	type refusal struct {
		name          string
		actor, target testhelpers.TestUser
		named         string
		status        int
		want          string
	}
	// Each fragment gets its own fixture. Every route allows ten requests per
	// user per minute. On the revoke the actor sends four requests per
	// fragment, so one actor across all four fragments would pass that.
	for i, r := range preambleRoutes {
		t.Run(r.name, func(t *testing.T) {
			parent, sub := revealBits(t, r)
			for k, fragment := range fragments {
				tag := fmt.Sprintf("rvp%d_%d", i, k)
				f := buildRankFixture(t, ts, tag, parent)
				f.join(t, f.chX, f.actor.ID)
				for _, u := range []testhelpers.TestUser{f.actor, f.lower, f.senior} {
					f.pending(t, f.chX, u.ID)
					seedTempGrant(t, ts, f.serverID, f.chX, u.ID)
				}
				outsider := ts.CreateTestUser(t, tag+"_outsider")
				cases := []refusal{
					{"outsider", outsider, f.lower, f.chX, http.StatusForbidden, notMemberBody},
					{"no parent", f.peer, f.lower, f.chX, http.StatusForbidden, insufficientBody},
					{"parent without any-rank", f.actor, f.senior, f.chX, http.StatusForbidden, hierarchyBody},
				}
				switch {
				case r.suffix == pathUserMute || r.suffix == pathUserDeafen:
					cases = append(cases, refusal{"self", f.actor, f.actor, f.chX, http.StatusBadRequest, selfTargetBody})
				case !r.isMove:
					cases = append(cases, refusal{"self", f.actor, f.actor, f.chX, http.StatusForbidden, hierarchyBody})
				}
				if r.isMove || r.suffix == pathTempAccess {
					noMove := ts.CreateVoiceChannel(t, f.serverID, tag+"-nomove")
					ts.CreateChannelOverride(t, noMove, "user", f.actor.ID, 0, int64(rbac.PermMoveMembers))
					text := ts.CreateTestChannel(t, f.serverID, tag+"-text")
					// scoped holds Move Members on its role and Move any rank
					// only on chG. The pool admits it on the senior target. The
					// preflight then refuses chX, where it lacks Move any rank.
					scoped, _ := f.rankedMember(t, tag+"_scoped", parent)
					chG := ts.CreateVoiceChannel(t, f.serverID, tag+"-g")
					ts.CreateChannelOverride(t, chG, "user", scoped.ID, int64(parent|sub), 0)
					cases = append(cases,
						refusal{"channel denies Move", f.actor, f.lower, noMove, http.StatusForbidden, insufficientBody},
						refusal{"names a text channel", f.actor, f.lower, text, http.StatusForbidden, insufficientBody},
						refusal{"named channel lacks any-rank", scoped, f.senior, f.chX, http.StatusForbidden, hierarchyBody})
				}

				for _, tc := range cases {
					t.Run(fragment+"/"+tc.name, func(t *testing.T) {
						before := allocatedCommands(t, ts.DB)
						hook.Arm([]string{fragment}, nil, nil)
						code, body := revealCall(t, f, r, tc.actor, tc.target.ID, tc.named)
						seen, betweenErr := hook.Report()
						hook.Arm(nil, nil, nil)
						require.NoError(t, betweenErr)

						require.Equal(t, tc.status, code, body)
						assert.Equal(t, tc.want, body, "the refusal body is byte-identical to the constant")
						assert.Zero(t, seen, "the refusal sends no statement that holds %s", fragment)
						assert.Equal(t, before, allocatedCommands(t, ts.DB), "a refusal allocates no command")
						assert.Empty(t, f.anyRankAuditRows(t, tc.target.ID), "a refusal writes no any-rank row")
					})
				}
			}
		})
	}

	t.Run("control admitted server mute reads every voice-state table", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rvpc", rbac.PermMuteMembers)
		f.pending(t, f.chX, f.lower.ID)
		for _, table := range voiceTables {
			hook.Arm([]string{table}, nil, nil)
			code, body := f.do(t, f.actor, http.MethodPost, pathMute, f.lower.ID, nil)
			seen, betweenErr := hook.Report()
			hook.Arm(nil, nil, nil)
			require.NoError(t, betweenErr)
			require.Equal(t, http.StatusOK, code, body)
			assert.Equal(t, 1, seen, "an admitted server mute reads %s", table)
		}
	})

	t.Run("control admitted revoke reads the temporary grant", func(t *testing.T) {
		f := buildRankFixture(t, ts, "rvpt", rbac.PermMoveMembers)
		seedTempGrant(t, ts, f.serverID, f.chX, f.lower.ID)
		hook.Arm([]string{tempGrantRead}, nil, nil)
		code, body := f.do(t, f.actor, http.MethodDelete, pathTempAccess, f.lower.ID, map[string]string{"channel_id": f.chX})
		seen, betweenErr := hook.Report()
		hook.Arm(nil, nil, nil)
		require.NoError(t, betweenErr)
		require.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, `{"revoked":true}`, strings.TrimSpace(body))
		assert.Equal(t, 1, seen, "an admitted revoke reads %s", tempGrantRead)
	})
}

// I2: every refusal on every route answers with one of the bodies the routes
// already give, byte for byte, so a new key or a new spelling fails. A route
// that answers a case with success has no row for it. Each row names the
// layer that refuses it:
//   - not a member: the membership step, on every route.
//   - no parent: the pool, on every route.
//   - parent without any-rank, on a senior target: the pool, on every route.
//   - visible channel denies parent (chX denies the parent): the transaction,
//     on every route but temp-access. The revoke names chX, so the revoke
//     preflight refuses it there. On undeafen the actor also holds Mute
//     Members and Mute any rank, so the undeafen's Mute check passes it.
//   - visible channel lacks any-rank (the parent alone on chX, both bits on
//     chG): the pool on the server routes, which read server scope only. The
//     revoke preflight on temp-access. The transaction on the session routes,
//     disconnect and move.
//   - self: the route's own 400 on user-mute and user-deafen, before the
//     preamble. The pool on the server routes, disconnect and temp-access.
//     Move has no row.
//   - not in voice: the transaction, on the session routes, disconnect and
//     move.
//   - any-rank lost at the lock (the server routes and temp-access) and
//     parent lost at the lock (temp-access): the actor's role loses the bit at
//     the transaction's first statement, after the pool and every preflight
//     admitted the request. The transaction refuses. The static rows reach no
//     in-transaction refusal of these kinds on these routes.
//
// No refusal changes state. It allocates no command and writes no any-rank
// row. It leaves the server flags and the temporary grant as they were. The
// unmute target starts server-muted and the undeafen target starts with both
// flags, so a refusal that cleared one would show.
func TestVoiceRankRoutes_RefusalBodiesUnchanged(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	known := []string{notMemberBody, insufficientBody, hierarchyBody, notInVoiceBody, selfTargetBody}
	session := func(r preambleRoute) bool { return r.suffix == pathUserMute || r.suffix == pathUserDeafen }
	server := func(r preambleRoute) bool { return r.suffix == pathMute || r.suffix == pathDeafen }

	for i, r := range preambleRoutes {
		t.Run(r.name, func(t *testing.T) {
			parent, sub := revealBits(t, r)
			tag := fmt.Sprintf("rvb%d", i)
			f := buildRankFixture(t, ts, tag, parent)
			outsider := ts.CreateTestUser(t, tag+"_outsider")
			undeafen := r.suffix == pathDeafen && r.method == http.MethodDelete
			full, _ := f.rankedMember(t, tag+"_full", parent|sub)
			// The undeafen target starts server-muted, so guardUndeafenMuteTx
			// checks Mute too. On undeafen the denied actor also holds Mute
			// Members and Mute any rank. Only the Deafen deny on chX can then
			// refuse its row.
			deniedPerms := parent | sub
			if undeafen {
				deniedPerms |= rbac.PermMuteMembers | rbac.PermMuteMembersAnyRank
			}
			denied, _ := f.rankedMember(t, tag+"_denied", deniedPerms)
			ts.CreateChannelOverride(t, f.chX, "user", denied.ID, 0, int64(parent))
			elsewhere, _ := f.rankedMember(t, tag+"_else", parent)
			chG := ts.CreateVoiceChannel(t, f.serverID, tag+"-g")
			ts.CreateChannelOverride(t, chG, "user", elsewhere.ID, int64(parent|sub), 0)
			absent := f.member(t, tag+"_absent")
			dest := ts.CreateVoiceChannel(t, f.serverID, tag+"-d")

			// The unmute target starts server-muted. The undeafen target starts
			// server-muted and server-deafened. The other server routes start
			// with neither flag.
			seedMuted := server(r) && r.method == http.MethodDelete
			seedDeafened := undeafen
			// The revoke targets hold a temporary grant on chX for a refusal
			// to leave in place.
			revoke := r.suffix == pathTempAccess
			if revoke {
				seedTempGrant(t, ts, f.serverID, f.chX, f.lower.ID)
				seedTempGrant(t, ts, f.serverID, f.chX, f.senior.ID)
			}

			// named is the move destination or the revoked channel. The
			// elsewhere actor moves into chG, the one channel where it holds
			// both bits. race, when set, runs at the transaction's first
			// statement.
			type refusal struct {
				name          string
				actor, target testhelpers.TestUser
				named         string
				status        int
				want          string
				race          func() error
			}
			named := f.chX
			if r.isMove {
				named = dest
			}
			elseNamed := named
			if r.isMove {
				elseNamed = chG
			}
			cases := []refusal{
				{"not a member", outsider, f.lower, named, http.StatusForbidden, notMemberBody, nil},
				{"no parent", f.peer, f.lower, named, http.StatusForbidden, insufficientBody, nil},
				{"parent without any-rank", f.actor, f.senior, named, http.StatusForbidden, hierarchyBody, nil},
				{"visible channel denies parent", denied, f.lower, named, http.StatusForbidden, insufficientBody, nil},
				{"visible channel lacks any-rank", elsewhere, f.senior, elseNamed, http.StatusForbidden, hierarchyBody, nil},
			}
			switch {
			case session(r):
				cases = append(cases,
					refusal{"self", full, full, named, http.StatusBadRequest, selfTargetBody, nil},
					refusal{"not in voice", full, absent, named, http.StatusBadRequest, notInVoiceBody, nil})
			case r.suffix == pathDisconnect:
				cases = append(cases,
					refusal{"self", full, full, named, http.StatusForbidden, hierarchyBody, nil},
					refusal{"not in voice", full, absent, named, http.StatusConflict, notInVoiceBody, nil})
			case r.isMove:
				cases = append(cases,
					refusal{"not in voice", full, absent, named, http.StatusConflict, notInVoiceBody, nil})
			default:
				// The server routes and the revoke refuse a self target in the
				// pool and succeed on a member in no voice channel.
				cases = append(cases,
					refusal{"self", full, full, named, http.StatusForbidden, hierarchyBody, nil})
			}
			switch {
			case server(r):
				racer, role := f.rankedMember(t, tag+"_race", parent|sub)
				cases = append(cases,
					refusal{"any-rank lost at the lock", racer, f.senior, named, http.StatusForbidden, hierarchyBody, setRolePermsAt(ts, role, parent)})
			case revoke:
				loser, loserRole := f.rankedMember(t, tag+"_loser", parent)
				racer, role := f.rankedMember(t, tag+"_race", parent|sub)
				cases = append(cases,
					refusal{"parent lost at the lock", loser, f.lower, named, http.StatusForbidden, insufficientBody, setRolePermsAt(ts, loserRole, 0)},
					refusal{"any-rank lost at the lock", racer, f.senior, named, http.StatusForbidden, hierarchyBody, setRolePermsAt(ts, role, parent)})
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					require.Contains(t, known, tc.want, "the case expects a known body")
					if server(r) {
						f.setServerFlags(t, tc.target.ID, seedMuted, seedDeafened)
					}
					hadGrant := revoke && tempOverrideExists(t, ts.DB, f.chX, tc.target.ID)
					before := allocatedCommands(t, ts.DB)
					if tc.race != nil {
						hook.Arm([]string{transactionLock}, tc.race, nil)
					}
					code, body := revealCall(t, f, r, tc.actor, tc.target.ID, tc.named)
					if tc.race != nil {
						seen, betweenErr := hook.Report()
						hook.Arm(nil, nil, nil)
						require.NoError(t, betweenErr, "the role write at the lock failed")
						require.Equal(t, 1, seen, "the role changed at the transaction's first statement: %d %s", code, body)
					}

					require.Equal(t, tc.status, code, body)
					assert.Equal(t, tc.want, body, "the refusal body is byte-identical to the constant")
					assert.Equal(t, before, allocatedCommands(t, ts.DB), "a refusal allocates no command")
					assert.Empty(t, f.anyRankAuditRows(t, tc.target.ID), "a refusal writes no any-rank row")
					if server(r) {
						muted, deafened := f.serverFlags(t, tc.target.ID)
						assert.Equal(t, seedMuted, muted, "a refusal leaves server_muted as it was")
						assert.Equal(t, seedDeafened, deafened, "a refusal leaves server_deafened as it was")
					}
					if revoke {
						assert.Equal(t, hadGrant, tempOverrideExists(t, ts.DB, f.chX, tc.target.ID),
							"a refusal leaves the temporary grant as it was")
					}
				})
			}
		})
	}
}
