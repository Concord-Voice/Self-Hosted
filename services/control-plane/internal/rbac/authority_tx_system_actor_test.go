package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// systemActorFixture seeds a server whose member holds a durable channel key,
// so a permission write that removes the member's VIEW yields a revocation
// candidate.
type systemActorFixture struct {
	db        *sql.DB
	h         *Handler
	serverID  string
	channelID string
	member    string
	actor     string
}

func newSystemActorFixture(t *testing.T) systemActorFixture {
	t.Helper()
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)

	owner := dbtest.CreateUser(t, db)
	actor := dbtest.CreateUser(t, db)
	member := dbtest.CreateUser(t, db)
	serverID, channelID, roleID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'system-actor', $2)`, serverID, owner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, serverID, member)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed) VALUES ($1, $2, '@all', 0, $3, TRUE, TRUE)`, roleID, serverID, int64(BasePermissions))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, member, roleID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'keys', 'text')`, channelID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`, channelID, member)
	require.NoError(t, err)

	return systemActorFixture{
		db:        db,
		h:         &Handler{db: db, resolver: NewResolver(db, nil, nil)},
		serverID:  serverID,
		channelID: channelID,
		member:    member.String(),
		actor:     actor.String(),
	}
}

func (f systemActorFixture) begin(t *testing.T) *sql.Tx {
	t.Helper()
	tx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// denyView is the permission write: a user override that removes VIEW.
func (f systemActorFixture) denyView(tx *sql.Tx) func() error {
	return func() error {
		_, err := tx.ExecContext(context.Background(), `
			INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, 'user', $3, 0, $4)`,
			uuid.NewString(), f.channelID, f.member, int64(PermViewTextChannels))
		return err
	}
}

type revocationRow struct {
	count     int
	reason    string
	revokedBy sql.NullString
}

func (f systemActorFixture) revocation(t *testing.T, tx *sql.Tx) revocationRow {
	t.Helper()
	var row revocationRow
	require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, f.channelID).Scan(&row.count))
	if row.count > 0 {
		require.NoError(t, tx.QueryRow(
			`SELECT reason, revoked_by FROM key_revocations WHERE channel_id = $1`, f.channelID,
		).Scan(&row.reason, &row.revokedBy))
	}
	return row
}

func (f systemActorFixture) keyCount(t *testing.T, tx *sql.Tx) int {
	t.Helper()
	var n int
	require.NoError(t, tx.QueryRow(
		`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, f.channelID, f.member,
	).Scan(&n))
	return n
}

func TestFencePostStateLossAsSystem_NullRevokedByReasonPermissionRevocation(t *testing.T) {
	f := newSystemActorFixture(t)
	tx := f.begin(t)

	rotations, denied, err := f.h.FencePostStateLossAsSystemTx(
		context.Background(), tx, f.serverID, []string{f.channelID}, f.denyView(tx))
	require.NoError(t, err)
	require.Len(t, rotations, 1)
	assert.Equal(t, []string{f.member}, denied[f.channelID], "the member who lost VIEW is denied")

	row := f.revocation(t, tx)
	require.Equal(t, 1, row.count, "one revocation row for the channel")
	assert.Equal(t, "permission_revocation", row.reason)
	assert.False(t, row.revokedBy.Valid, "a system revocation has no human actor: revoked_by IS NULL")
	assert.Zero(t, f.keyCount(t, tx), "the denied member's durable key is purged")
}

func TestFencePostStateLossTx_UserActorWritesRevokedByThatUser(t *testing.T) {
	f := newSystemActorFixture(t)
	tx := f.begin(t)

	_, denied, err := f.h.FencePostStateLossTx(
		context.Background(), tx, f.serverID, f.actor, []string{f.channelID}, f.denyView(tx))
	require.NoError(t, err)
	assert.Equal(t, []string{f.member}, denied[f.channelID])

	row := f.revocation(t, tx)
	require.Equal(t, 1, row.count)
	assert.Equal(t, "permission_revocation", row.reason)
	require.True(t, row.revokedBy.Valid, "CONTROL: the user path attributes the revocation")
	assert.Equal(t, f.actor, row.revokedBy.String)
	assert.Zero(t, f.keyCount(t, tx))
}

func TestCanonicalPermissionIDsStillRejectsEmptyUser(t *testing.T) {
	f := newSystemActorFixture(t)
	ctx := context.Background()

	t.Run("FencePostStateLossTx refuses an empty actor", func(t *testing.T) {
		tx := f.begin(t)
		_, _, err := f.h.FencePostStateLossTx(ctx, tx, f.serverID, "", []string{f.channelID}, f.denyView(tx))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid user ID", "the refusal comes from canonicalPermissionIDs")
		assert.Zero(t, f.revocation(t, tx).count, "an empty user actor records no revocation")
		assert.Equal(t, 1, f.keyCount(t, tx), "and purges no key")
	})

	t.Run("RevokeDeniedChannelKeyCandidatesTx refuses an empty actor", func(t *testing.T) {
		tx := f.begin(t)
		_, _, err := f.h.RevokeDeniedChannelKeyCandidatesTx(ctx, tx, f.serverID, "", []string{f.channelID},
			ChannelKeyCandidates{f.channelID: {f.member}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid user ID", "the refusal comes from canonicalPermissionIDs")
		assert.Zero(t, f.revocation(t, tx).count)
	})

	// No override is written here, so the member keeps VIEW: the call rotates
	// the channel epoch once (the fence rotates every affected channel) and
	// purges nothing.
	t.Run("CONTROL: a valid user actor succeeds", func(t *testing.T) {
		tx := f.begin(t)
		rotations, denied, err := f.h.RevokeDeniedChannelKeyCandidatesTx(ctx, tx, f.serverID, f.actor, []string{f.channelID},
			ChannelKeyCandidates{f.channelID: {f.member}})
		require.NoError(t, err)
		assert.Len(t, rotations, 1, "one rotation for the one channel")
		assert.Empty(t, denied[f.channelID], "the member keeps VIEW, so nobody is denied")
		assert.Equal(t, 1, f.revocation(t, tx).count, "exactly one revocation row: the unconditional epoch fence")
		assert.Equal(t, 1, f.keyCount(t, tx), "the member keeps VIEW, so the key is retained")
	})
}

func TestFencePostStateLossAsSystem_RejectsMalformedServerIDLikeUserPath(t *testing.T) {
	f := newSystemActorFixture(t)
	ctx := context.Background()

	for _, bad := range []string{"", "not-a-uuid", "{bad"} {
		t.Run("server "+bad, func(t *testing.T) {
			sysTx := f.begin(t)
			_, _, sysErr := f.h.FencePostStateLossAsSystemTx(ctx, sysTx, bad, []string{f.channelID}, f.denyView(sysTx))
			require.Error(t, sysErr)
			assert.Contains(t, sysErr.Error(), "invalid server ID")
			assert.Zero(t, f.revocation(t, sysTx).count)
			// Release the system tx's override row before the user tx writes
			// the same (channel, target) key, or the second insert blocks.
			require.NoError(t, sysTx.Rollback())

			userTx := f.begin(t)
			_, _, userErr := f.h.FencePostStateLossTx(ctx, userTx, bad, f.actor, []string{f.channelID}, f.denyView(userTx))
			require.Error(t, userErr)
			assert.Equal(t, userErr.Error(), sysErr.Error(), "both paths refuse with the same error")
			assert.Zero(t, f.revocation(t, userTx).count)
		})
	}

	// CONTROL: the same calls with the fixture's valid server ID succeed on
	// both paths, so the refusals above come from the server ID alone.
	t.Run("CONTROL: a valid server ID succeeds on both paths", func(t *testing.T) {
		sysTx := f.begin(t)
		_, _, sysErr := f.h.FencePostStateLossAsSystemTx(ctx, sysTx, f.serverID, []string{f.channelID}, f.denyView(sysTx))
		require.NoError(t, sysErr)
		assert.Equal(t, 1, f.revocation(t, sysTx).count)
		require.NoError(t, sysTx.Rollback())

		userTx := f.begin(t)
		_, _, userErr := f.h.FencePostStateLossTx(ctx, userTx, f.serverID, f.actor, []string{f.channelID}, f.denyView(userTx))
		require.NoError(t, userErr)
		assert.Equal(t, 1, f.revocation(t, userTx).count)
	})
}

// TestClassifyAdministratorOverrideCleanupErr pins the cleanup runner's
// outcome order (Phase 4 M3). It sits beside the system-actor fence tests
// because the fence's resolver is where an ErrNotMember inside the write comes
// from. That error, including a wrapped ErrChannelNotInServer, is a write
// failure with a failure_class; only an ErrNotMember before the write, from
// the vanished server's row lock, is nothing to clean.
func TestClassifyAdministratorOverrideCleanupErr(t *testing.T) {
	ambiguous := fmt.Errorf("%w: acknowledgement lost", errAmbiguousAuthorityCommit)
	inWrite := fmt.Errorf("fence post-state loss: %w", ErrChannelNotInServer)
	other := errors.New("database unavailable")
	for _, tc := range []struct {
		name                  string
		err                   error
		writeStarted, stopped bool
		outcome               cleanupOutcome
		failureClass          string
	}{
		{"committed", nil, true, false, cleanupOutcomeCleaned, ""},
		{"ambiguous commit", ambiguous, true, false, cleanupOutcomeAmbiguous, failureClassAdminOverrideCleanupCommitAmbiguous},
		{"ambiguous commit wins over a stop", ambiguous, true, true, cleanupOutcomeAmbiguous, failureClassAdminOverrideCleanupCommitAmbiguous},
		{"stop before the write", other, false, true, cleanupOutcomeStopped, ""},
		{"stop wins over nothing to clean", errNothingToClean, true, true, cleanupOutcomeStopped, ""},
		{"nothing to clean", errNothingToClean, true, false, cleanupOutcomeNothingToClean, ""},
		{"ErrNotMember before the write is the vanished server", ErrNotMember, false, false, cleanupOutcomeNothingToClean, ""},
		{"ErrNotMember inside the write is a write failure", ErrNotMember, true, false, cleanupOutcomeFailed, failureClassAdminOverrideCleanupWrite},
		{"wrapped ErrChannelNotInServer inside the write is a write failure", inWrite, true, false, cleanupOutcomeFailed, failureClassAdminOverrideCleanupWrite},
		{"other failure before the write is a capture failure", other, false, false, cleanupOutcomeFailed, failureClassAdminOverrideCleanupCapture},
		{"other failure inside the write", other, true, false, cleanupOutcomeFailed, failureClassAdminOverrideCleanupWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcome, failureClass := classifyAdministratorOverrideCleanupErr(tc.err, tc.writeStarted, tc.stopped)
			assert.Equal(t, tc.outcome, outcome)
			assert.Equal(t, tc.failureClass, failureClass)
		})
	}
}
