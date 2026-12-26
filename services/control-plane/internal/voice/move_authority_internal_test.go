package voice

import (
	"context"
	"database/sql"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type midGrantFixture struct {
	h                  *Handler
	db                 *sql.DB
	serverID, from, to uuid.UUID
	moverID, targetID  uuid.UUID
	moverRoleID        uuid.UUID
}

// newMidGrantFixture builds a move whose destination is hidden from the target
// (so a temporary grant is required) and which the mover may perform until the
// test mutates state in beforeTemporaryGrantForTest.
func newMidGrantFixture(t *testing.T) midGrantFixture {
	t.Helper()
	db, redisClient, ownerID, memberID, serverID, fromChannelID, toChannelID := commitFailureVoiceEffectFixture(t)
	moverID := memberID
	// The owner has every permission and never needs a grant; use a base member.
	targetID := dbtest.CreateUser(t, db)
	_, err := db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, serverID, targetID)
	require.NoError(t, err)
	_ = ownerID
	insertCommitFailureVoiceParticipant(t, db, fromChannelID, targetID)
	var everyoneRoleID, moverRoleID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID).Scan(&everyoneRoleID))
	_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, targetID, everyoneRoleID)
	require.NoError(t, err)

	moverRoleID = uuid.New()
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		VALUES ($1, $2, 'Organizer', 5, $3, FALSE, FALSE)`, moverRoleID, serverID, int64(rbac.PermMoveMembers))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, moverID, moverRoleID)
	require.NoError(t, err)
	// Hide the destination from @all (the target); give the mover VIEW|CONNECT|SPEAK.
	_, err = db.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'role', $3, 0, $4)`, uuid.New(), toChannelID, everyoneRoleID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, 0)`, uuid.New(), toChannelID, moverID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice|rbac.PermSpeak))
	require.NoError(t, err)

	var effects atomic.Int32
	h := newCommitFailureVoiceEffectHandler(t, db, redisClient, &effects)
	h.audit = rbac.NewAuditWriter(db, logger.New("test"))
	return midGrantFixture{
		h: h, db: db,
		serverID: serverID, from: fromChannelID, to: toChannelID, moverID: moverID, targetID: targetID,
		moverRoleID: moverRoleID,
	}
}

// belowAnyRank makes the move a RankBelow move the mover may still make: the
// target gets a role above the mover's with no permissions, and the mover's
// role holds Move Members and "Move any rank".
func (f midGrantFixture) belowAnyRank(t *testing.T) {
	t.Helper()
	f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
	seniorID := uuid.New()
	_, err := f.db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		VALUES ($1, $2, 'Senior', 10, 0, FALSE, FALSE)`, seniorID, f.serverID)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, f.serverID, f.targetID, seniorID)
	require.NoError(t, err)
}

func (f midGrantFixture) setMoverPerms(t *testing.T, perms rbac.Permission) {
	t.Helper()
	_, err := f.db.Exec(`UPDATE roles SET permissions = $1 WHERE id = $2`, int64(perms), f.moverRoleID)
	require.NoError(t, err)
}

// grantRow reads the target's temporary override on the destination.
func (f midGrantFixture) grantRow(t *testing.T) (allow, deny, inactive int64, temporary bool) {
	t.Helper()
	require.NoError(t, f.db.QueryRow(`SELECT allow, deny, inactive_any_rank, is_temporary FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`,
		f.to, f.targetID).Scan(&allow, &deny, &inactive, &temporary))
	return allow, deny, inactive, temporary
}

func (f midGrantFixture) move(t *testing.T) (int, string) {
	t.Helper()
	// Use the plain (non commit-failing) path: the handler hook is what we exercise.
	f.h.commitVoiceEffectTxForTest = nil
	w := invokeCommitFailureVoiceEffect(t, f.h, f.moverID.String(), http.MethodPost,
		"/servers/"+f.serverID.String()+"/voice/"+f.targetID.String()+"/move",
		map[string]string{"target_channel_id": f.to.String()})
	return w.Code, w.Body.String()
}

func (f midGrantFixture) grantExists(t *testing.T) bool {
	t.Helper()
	var exists bool
	require.NoError(t, f.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2 AND is_temporary)`,
		f.to, f.targetID).Scan(&exists))
	return exists
}

func TestServerMove_MidGrantControl_Succeeds(t *testing.T) {
	f := newMidGrantFixture(t)
	code, body := f.move(t)
	require.Equal(t, http.StatusOK, code, body)
	assert.True(t, f.grantExists(t), "positive control: the unmodified move writes the temporary grant")
}

func TestServerMove_AuditFailureRollsBackTempGrant(t *testing.T) {
	f := newMidGrantFixture(t)
	adminDB := dbtest.AdminDB(t)
	_, err := adminDB.Exec(`
		CREATE OR REPLACE FUNCTION concord_test_fail_move_audit() RETURNS TRIGGER AS $$
		BEGIN
			IF NEW.action = 'voice_member_moved' THEN
				RAISE EXCEPTION 'forced voice_member_moved audit failure';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
		DROP TRIGGER IF EXISTS concord_test_fail_move_audit_trg ON audit_log;
		CREATE TRIGGER concord_test_fail_move_audit_trg
		BEFORE INSERT ON audit_log
		FOR EACH ROW EXECUTE FUNCTION concord_test_fail_move_audit();
	`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = adminDB.Exec(`DROP TRIGGER IF EXISTS concord_test_fail_move_audit_trg ON audit_log; DROP FUNCTION IF EXISTS concord_test_fail_move_audit();`)
	})

	code, body := f.move(t)
	require.Equal(t, http.StatusInternalServerError, code, body)
	assert.False(t, f.grantExists(t), "failed move audit must roll back the temporary grant")
}

func TestServerMove_PermissionRevokedBeforeGrant_403NoGrant(t *testing.T) {
	f := newMidGrantFixture(t)
	f.h.beforeTemporaryGrantForTest = func() {
		_, err := f.db.Exec(`UPDATE channel_permission_overrides SET allow = 0, deny = $3
			WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`,
			f.to, f.moverID, int64(rbac.PermViewVoiceChannels))
		require.NoError(t, err)
	}
	code, body := f.move(t)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, `{"error":"Insufficient permissions"}`, body)
	assert.False(t, f.grantExists(t))
}

func TestServerMove_DestinationDeletedBeforeGrant(t *testing.T) {
	f := newMidGrantFixture(t)
	f.h.beforeTemporaryGrantForTest = func() {
		_, err := f.db.Exec(`DELETE FROM channels WHERE id = $1`, f.to)
		require.NoError(t, err)
	}
	code, body := f.move(t)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, `{"error":"Insufficient permissions"}`, body, "must be the permission body, not 500 or the member body")
	assert.False(t, f.grantExists(t))
}

// denySpeakForMover rewrites the mover's destination override to VIEW|JOIN
// allowed and SPEAK denied: enough to see and join, not enough to grant.
func (f midGrantFixture) denySpeakForMover(t *testing.T) {
	t.Helper()
	_, err := f.db.Exec(`UPDATE channel_permission_overrides SET allow = $3, deny = $4
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`,
		f.to, f.moverID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice), int64(rbac.PermSpeak))
	require.NoError(t, err)
}

// The grant transaction re-decides authority; losing only SPEAK between the
// decision transaction and the grant must refuse with no grant written.
func TestServerMove_SpeakRevokedBeforeGrant_403NoGrant(t *testing.T) {
	f := newMidGrantFixture(t)
	f.h.beforeTemporaryGrantForTest = func() { f.denySpeakForMover(t) }
	code, body := f.move(t)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, `{"error":"Insufficient permissions"}`, body)
	assert.False(t, f.grantExists(t))
}

// A mover that lacks SPEAK up front is refused in the decision transaction,
// before the grant transaction is ever reached.
func TestServerMove_LacksSpeak_RefusedBeforeGrantTx(t *testing.T) {
	f := newMidGrantFixture(t)
	f.denySpeakForMover(t)
	var reached atomic.Bool
	f.h.beforeTemporaryGrantForTest = func() { reached.Store(true) }
	code, body := f.move(t)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, `{"error":"Insufficient permissions"}`, body)
	assert.False(t, reached.Load(), "the refusal must happen before the grant transaction")
	assert.False(t, f.grantExists(t))
}

// L15: the grant transaction ranks the target again. A mover who loses "Move
// any rank" between the decision transaction and the grant is refused a
// higher target with the hierarchy body, and no grant is written.
func TestModeratedMove_GrantClosureRechecksRank(t *testing.T) {
	f := newMidGrantFixture(t)
	f.belowAnyRank(t)
	f.h.beforeTemporaryGrantForTest = func() { f.setMoverPerms(t, rbac.PermMoveMembers) }
	code, body := f.move(t)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.JSONEq(t, `{"error":"`+errMsgHierarchyViolation+`"}`, body)
	assert.False(t, f.grantExists(t))
}

// D-P19, I7: the grant writer stores exactly tempGrantAllow, both when a
// RankBelow move first writes the row and when it refreshes a temporary row
// that carries an inactive any-rank flag. The target then holds no moderation
// bit on the destination.
func TestModeratedMove_TempGrantStoresExactlyTempGrantAllow(t *testing.T) {
	f := newMidGrantFixture(t)
	f.belowAnyRank(t)
	requireExact := func(t *testing.T) {
		t.Helper()
		allow, deny, inactive, temporary := f.grantRow(t)
		assert.Equal(t, int64(197120), allow)
		assert.Equal(t, int64(tempGrantAllow), allow)
		assert.Zero(t, deny)
		assert.Zero(t, inactive)
		assert.True(t, temporary)
	}
	code, body := f.move(t)
	require.Equal(t, http.StatusOK, code, body)
	requireExact(t)

	_, err := f.db.Exec(`UPDATE channel_permission_overrides SET inactive_any_rank = 8589934592
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2 AND is_temporary`, f.to, f.targetID)
	require.NoError(t, err)
	ctx := context.Background()
	granted, err := f.h.tempGrant.grantTemporaryChannelAccessWithCredential(ctx, f.serverID.String(), f.to.String(), f.targetID.String(),
		temporaryGrantAuthorization{
			actorID:   f.moverID.String(),
			authority: func(context.Context, *sql.Tx) error { return nil },
		})
	require.NoError(t, err)
	require.True(t, granted, "the refresh rewrites the temporary row")
	requireExact(t)

	perms, err := f.h.resolver.ResolveEffectivePermissionsUncached(ctx, f.serverID.String(), f.targetID.String(), f.to.String())
	require.NoError(t, err)
	moderation := rbac.PermMuteMembers | rbac.PermDeafenMembers | rbac.PermMoveMembers |
		rbac.PermMuteMembersAnyRank | rbac.PermDeafenMembersAnyRank | rbac.PermMoveMembersAnyRank
	assert.Zero(t, perms&moderation, "a temporary grant confers no moderation bit")
}

// allowMoverAnyRank adds Move Members and "Move any rank" to the mover's user
// override on channelID, creating the override when there is none.
func (f midGrantFixture) allowMoverAnyRank(t *testing.T, channelID uuid.UUID) {
	t.Helper()
	bits := int64(rbac.PermMoveMembers | rbac.PermMoveMembersAnyRank)
	res, err := f.db.Exec(`UPDATE channel_permission_overrides SET allow = allow | $3
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, channelID, f.moverID, bits)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	if n > 0 {
		return
	}
	_, err = f.db.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, 0)`, uuid.New(), channelID, f.moverID, bits)
	require.NoError(t, err)
}

// L15: the grant transaction requires the need on the destination and on the
// source, each on its own channel. Between the decision transaction and the
// grant the mover's role drops to Move Members, and "Move any rank" stays only
// as an override on the listed channels. Losing it on either channel is the
// hierarchy 403 with no grant written; the control keeps it on both.
func TestModeratedMove_GrantClosureRequiresNeedOnEachChannel(t *testing.T) {
	cases := []struct {
		name    string
		keep    func(f midGrantFixture) []uuid.UUID
		refused bool
	}{
		{"control: kept on both channels", func(f midGrantFixture) []uuid.UUID { return []uuid.UUID{f.from, f.to} }, false},
		{"lost on the destination", func(f midGrantFixture) []uuid.UUID { return []uuid.UUID{f.from} }, true},
		{"lost on the source", func(f midGrantFixture) []uuid.UUID { return []uuid.UUID{f.to} }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMidGrantFixture(t)
			f.belowAnyRank(t)
			f.h.beforeTemporaryGrantForTest = func() {
				f.setMoverPerms(t, rbac.PermMoveMembers)
				for _, ch := range tc.keep(f) {
					f.allowMoverAnyRank(t, ch)
				}
			}
			code, body := f.move(t)
			if !tc.refused {
				require.Equal(t, http.StatusOK, code, body)
				assert.True(t, f.grantExists(t))
				return
			}
			assert.Equal(t, http.StatusForbidden, code, body)
			assert.JSONEq(t, `{"error":"`+errMsgHierarchyViolation+`"}`, body)
			assert.False(t, f.grantExists(t))
		})
	}
}

// D-P21, I12: on the grant path the grant transaction commits the move, so it
// decides any_rank_used and hierarchy_crossed. The target's rank changes after
// the decision transaction commits and before the grant transaction ranks it
// again. The move writes exactly one voice_member_moved row.
func TestServerMove_GrantTransactionRankDecidesAnyRankUsed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		decisionBelow bool
		want          string
	}{
		{"target promoted after the decision records both true", false, "true"},
		{"target demoted after the decision records both false", true, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMidGrantFixture(t)
			f.setMoverPerms(t, rbac.PermMoveMembers|rbac.PermMoveMembersAnyRank)
			f.h.audit = rbac.NewAuditWriter(f.db, logger.New("test"))
			if tc.decisionBelow {
				f.belowAnyRank(t)
				f.h.beforeTemporaryGrantForTest = func() {
					_, err := f.db.Exec(`DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2
						AND role_id IN (SELECT id FROM roles WHERE server_id = $1 AND name = 'Senior')`, f.serverID, f.targetID)
					require.NoError(t, err)
				}
			} else {
				f.h.beforeTemporaryGrantForTest = func() { f.belowAnyRank(t) }
			}
			code, body := f.move(t)
			require.Equal(t, http.StatusOK, code, body)
			require.True(t, f.grantExists(t), "the move took the grant path")
			require.Equal(t, 1, f.moveAuditCount(t), "the move writes one voice_member_moved row")
			assert.Equal(t, "true", f.moveAuditMeta(t, "temporary_grant"))
			assert.Equal(t, tc.want, f.moveAuditMeta(t, "any_rank_used"))
			assert.Equal(t, tc.want, f.moveAuditMeta(t, "hierarchy_crossed"))
		})
	}
}

// moveAuditCount counts the target's voice_member_moved rows.
func (f midGrantFixture) moveAuditCount(t *testing.T) int {
	t.Helper()
	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE server_id = $1 AND target_id = $2 AND action = 'voice_member_moved'`,
		f.serverID, f.targetID).Scan(&n))
	return n
}

// moveAuditMeta reads key from the target's voice_member_moved row. The caller
// first asserts that exactly one such row exists.
func (f midGrantFixture) moveAuditMeta(t *testing.T, key string) string {
	t.Helper()
	var v string
	require.NoError(t, f.db.QueryRow(`SELECT metadata->>$3 FROM audit_log
		WHERE server_id = $1 AND target_id = $2 AND action = 'voice_member_moved'`,
		f.serverID, f.targetID, key).Scan(&v))
	return v
}
