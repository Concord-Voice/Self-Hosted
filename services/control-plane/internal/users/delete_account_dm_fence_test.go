package users_test

import (
	"database/sql"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
)

// erasureAccountState reads whether userID's account is disabled for erasure
// and whether its erasure job row exists.
func erasureAccountState(t *testing.T, db *sql.DB, userID string) (disabledForErasure, jobQueued bool) {
	t.Helper()
	require.NoError(t, db.QueryRow(`
		SELECT COALESCE((SELECT disabled AND disabled_reason = 'account_erasure' FROM users WHERE id = $1), FALSE),
			EXISTS(SELECT 1 FROM account_erasure_jobs WHERE user_id = $1)`, userID).Scan(&disabledForErasure, &jobQueued))
	return disabledForErasure, jobQueued
}

type erasureDMFence struct {
	revoked, successor int
	reason             string
	revokedBy          sql.NullString
}

func erasureDMFences(t *testing.T, db *sql.DB, convID string) []erasureDMFence {
	t.Helper()
	rows, err := db.Query(`SELECT revoked_epoch, successor_epoch, reason, revoked_by::text
		FROM dm_key_revocations WHERE conversation_id = $1 ORDER BY revoked_epoch`, convID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []erasureDMFence
	for rows.Next() {
		var f erasureDMFence
		require.NoError(t, rows.Scan(&f.revoked, &f.successor, &f.reason, &f.revokedBy))
		out = append(out, f)
	}
	require.NoError(t, rows.Err())
	return out
}

func requireErasureFence(t *testing.T, db *sql.DB, convID string) {
	t.Helper()
	fences := erasureDMFences(t, db, convID)
	require.Len(t, fences, 1)
	assert.Equal(t, erasureDMFence{revoked: 1, successor: 2, reason: "account_erased"}, fences[0])
}

func participantCount(t *testing.T, db *sql.DB, convID, userID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`,
		convID, userID).Scan(&n))
	return n
}

// TestEraseFencesParticipatedGroupDM: erasing a member (not the creator) of a
// group writes one fence (1 -> 2, account_erased, no actor) and removes the
// participant; the remaining members stay.
func TestEraseFencesParticipatedGroupDM(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "erase-dmf-o")
	member := ts.CreateTestUser(t, "erase-dmf-m")
	erased := ts.CreateTestUser(t, "erase-dmf-u")
	convID := ts.CreateGroupDMConversation(t, owner.ID, member.ID, erased.ID)
	for _, u := range []testhelpers.TestUser{owner, member, erased} {
		ts.SeedDMKey(t, convID, u.ID, 1)
	}
	service := erasureService(ts)

	ctx, request := erasureRequest(t, ts, service, erased, erased.Password, "")
	require.NoError(t, service.DeleteAccount(ctx, request))

	requireErasureFence(t, ts.DB, convID)
	assert.Zero(t, participantCount(t, ts.DB, convID, erased.ID))
	assert.Equal(t, 1, participantCount(t, ts.DB, convID, member.ID))
	// The send refusal at a fenced epoch is the DM route's, covered by the
	// dm package; this package's test server does not mount DM routes.
}

// TestEraseFencesGroupWithDepartedCreator: a group whose creator was erased has
// no created_by. Its members can still erase their accounts.
func TestEraseFencesGroupWithDepartedCreator(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "erase-dmd-o")
	member := ts.CreateTestUser(t, "erase-dmd-m")
	erased := ts.CreateTestUser(t, "erase-dmd-u")
	convID := ts.CreateGroupDMConversation(t, owner.ID, member.ID, erased.ID)
	for _, u := range []testhelpers.TestUser{owner, member, erased} {
		ts.SeedDMKey(t, convID, u.ID, 1)
	}
	_, err := ts.DB.Exec(`UPDATE dm_conversations SET created_by = NULL, creator_departed = TRUE WHERE id = $1`, convID)
	require.NoError(t, err)
	service := erasureService(ts)

	ctx, request := erasureRequest(t, ts, service, erased, erased.Password, "")
	require.NoError(t, service.DeleteAccount(ctx, request))

	requireErasureFence(t, ts.DB, convID)
	assert.Zero(t, participantCount(t, ts.DB, convID, erased.ID))
}

// TestEraseFencesPeerCreatedOneToOne: the peer created the 1:1, so it
// survives the erasure with one fence.
func TestEraseFencesPeerCreatedOneToOne(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	peer := ts.CreateTestUser(t, "erase-dmf-peer")
	erased := ts.CreateTestUser(t, "erase-dmf-one")
	convID := ts.CreateDMConversation(t, peer.ID, erased.ID)
	ts.SeedDMKey(t, convID, peer.ID, 1)
	ts.SeedDMKey(t, convID, erased.ID, 1)
	service := erasureService(ts)

	ctx, request := erasureRequest(t, ts, service, erased, erased.Password, "")
	require.NoError(t, service.DeleteAccount(ctx, request))

	requireErasureFence(t, ts.DB, convID)
}

// TestEraseLeavesCreatedConversationsToTheCascade: a group the erased account
// created is deleted, with no ledger row (positive control).
func TestEraseLeavesCreatedConversationsToTheCascade(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	erased := ts.CreateTestUser(t, "erase-dmf-creator")
	member := ts.CreateTestUser(t, "erase-dmf-cm")
	convID := ts.CreateGroupDMConversation(t, erased.ID, member.ID)
	ts.SeedDMKey(t, convID, erased.ID, 1)
	ts.SeedDMKey(t, convID, member.ID, 1)
	service := erasureService(ts)

	ctx, request := erasureRequest(t, ts, service, erased, erased.Password, "")
	require.NoError(t, service.DeleteAccount(ctx, request))

	var n int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_conversations WHERE id = $1`, convID).Scan(&n))
	assert.Zero(t, n)
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_key_revocations WHERE conversation_id = $1`, convID).Scan(&n))
	assert.Zero(t, n)
}

// TestEraseWithStepUpFailureWritesNoFence: a wrong password refuses the
// request transaction before any fence: the account stays enabled and no job
// is queued.
func TestEraseWithStepUpFailureWritesNoFence(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "erase-dmf-so")
	erased := ts.CreateTestUser(t, "erase-dmf-su")
	convID := ts.CreateGroupDMConversation(t, owner.ID, erased.ID)
	ts.SeedDMKey(t, convID, owner.ID, 1)
	ts.SeedDMKey(t, convID, erased.ID, 1)
	service := erasureService(ts)

	ctx, request := erasureRequest(t, ts, service, erased, "not-the-password", "")
	err := service.DeleteAccount(ctx, request)
	var stepUpErr *stepup.Error
	require.ErrorAs(t, err, &stepUpErr, "the wrong password is refused by the step-up check")
	assert.Equal(t, http.StatusForbidden, stepUpErr.Status)
	assert.NotErrorIs(t, err, users.ErrErasureQueued)

	assert.Empty(t, erasureDMFences(t, ts.DB, convID))
	assert.Equal(t, 1, participantCount(t, ts.DB, convID, erased.ID))
	requireUserExists(t, ts, erased.ID, true)
	disabled, queued := erasureAccountState(t, ts.DB, erased.ID)
	assert.False(t, disabled, "the refused request does not disable the account")
	assert.False(t, queued, "the refused request queues no job")
}

// TestEraseRollbackDiscardsFences: a failure after the DM fence step of the
// final transaction (the erasure audit insert) rolls the fence back with that
// transaction. The request answers queued: the account stays disabled and the
// job row survives for the worker.
func TestEraseRollbackDiscardsFences(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "erase-dmf-ro")
	erased := ts.CreateTestUser(t, "erase-dmf-ru")
	convID := ts.CreateGroupDMConversation(t, owner.ID, erased.ID)
	ts.SeedDMKey(t, convID, owner.ID, 1)
	ts.SeedDMKey(t, convID, erased.ID, 1)
	service := erasureService(ts)
	_, err := testhelpers.AdminDB(t).Exec(`
		CREATE OR REPLACE FUNCTION test_refuse_account_deletion_audit() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'test: refuse erasure audit'; END $$ LANGUAGE plpgsql;
		CREATE TRIGGER test_refuse_account_deletion_audit BEFORE INSERT ON account_deletions
		FOR EACH ROW EXECUTE FUNCTION test_refuse_account_deletion_audit();`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := testhelpers.AdminDB(t).Exec(`DROP TRIGGER IF EXISTS test_refuse_account_deletion_audit ON account_deletions;
			DROP FUNCTION IF EXISTS test_refuse_account_deletion_audit();`)
		require.NoError(t, err)
	})

	ctx, request := erasureRequest(t, ts, service, erased, erased.Password, "")
	err = service.DeleteAccount(ctx, request)
	require.ErrorIs(t, err, users.ErrErasureQueued)
	assert.ErrorContains(t, err, "test: refuse erasure audit", "the final transaction is what failed")

	assert.Empty(t, erasureDMFences(t, ts.DB, convID))
	assert.Equal(t, 1, participantCount(t, ts.DB, convID, erased.ID))
	requireUserExists(t, ts, erased.ID, true)
	disabled, queued := erasureAccountState(t, ts.DB, erased.ID)
	assert.True(t, disabled, "the committed request keeps the account disabled")
	assert.True(t, queued, "the job row survives for the worker")
}
