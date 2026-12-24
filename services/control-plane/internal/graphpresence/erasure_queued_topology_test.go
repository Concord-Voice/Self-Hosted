package graphpresence_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/graphpresence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// queueTopologyErasure marks the sender as the erasure request does: the
// account is disabled and its job row exists until the final delete.
func queueTopologyErasure(t *testing.T, db *sql.DB, senderID uuid.UUID) {
	t.Helper()
	_, err := db.Exec(`
		UPDATE users SET disabled = TRUE, disabled_reason = 'account_erasure', disabled_at = NOW()
		WHERE id = $1`, senderID)
	require.NoError(t, err, "disable the account")
	_, err = db.Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, senderID)
	require.NoError(t, err, "queue the erasure job")
}

// seedServerTierCustomText shows a Custom Status to server co-members, so a
// member add is what widens the audience.
func seedServerTierCustomText(t *testing.T, db *sql.DB, userID uuid.UUID) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO user_presence_settings (user_id, master_enabled, custom_text_tier, custom_text)
		VALUES ($1, TRUE, 2, 'in a meeting')
		ON CONFLICT (user_id) DO UPDATE
		SET master_enabled = TRUE, custom_text_tier = 2, custom_text = 'in a meeting'
	`, userID)
	require.NoError(t, err, "seed server-tier custom text")
}

// addMemberThroughTheBridge drives the member-add family the way
// internal/members' AddMember does: capture, insert the row, complete.
func addMemberThroughTheBridge(
	ctx context.Context, t *testing.T, r *graphpresence.Reconciler, serverID, userID uuid.UUID,
) error {
	t.Helper()
	subject := presencecapture.Subject{
		Family:    presencecapture.FamilyMemberAdd,
		Principal: userID,
	}
	return r.WithGatedTx(ctx, subject, func(tx *sql.Tx) error {
		plan, captureErr := r.CaptureInTx(ctx, tx, subject)
		if captureErr != nil {
			return captureErr
		}
		if _, execErr := tx.ExecContext(ctx,
			`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`,
			serverID, userID,
		); execErr != nil {
			return execErr
		}
		return r.Complete(ctx, tx, plan)
	})
}

// memberAddDeliveries adds sender to a server viewer already belongs to and
// returns what the rail delivered.
func memberAddDeliveries(t *testing.T, queueErasure bool) (uuid.UUID, *recordingDeliverer) {
	t.Helper()
	env := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	deliverer := &recordingDeliverer{}
	r, _ := railedReconciler(t, env, deliverer)

	viewer := testhelpers.CreateUser(t, env.DB)
	serverID := testhelpers.CreateServer(t, env.DB, viewer)
	testhelpers.AddServerMember(t, env.DB, serverID, viewer)
	sender := testhelpers.CreateUser(t, env.DB)
	seedServerTierCustomText(t, env.DB, sender)
	if queueErasure {
		queueTopologyErasure(t, env.DB, sender)
	}

	require.NoError(t, addMemberThroughTheBridge(ctx, t, r, serverID, sender))
	return viewer, deliverer
}

// friendAcceptDeliveries accepts a pending request between sender and a new
// friend and returns what the rail delivered. Claiming a friend code uses the
// same family, so this covers that path too.
func friendAcceptDeliveries(t *testing.T, queueErasure bool) (uuid.UUID, *recordingDeliverer) {
	t.Helper()
	env := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	deliverer := &recordingDeliverer{}
	r, _ := railedReconciler(t, env, deliverer)

	sender := testhelpers.CreateUser(t, env.DB)
	seedCustomTextSettings(t, env.DB, sender, true)
	joiner := createPendingRequester(t, env.DB, sender)
	if queueErasure {
		queueTopologyErasure(t, env.DB, sender)
	}

	require.NoError(t, acceptFriendThroughTheBridge(ctx, t, r, sender, joiner))
	return joiner, deliverer
}

// Positive controls: without a job row the same writes do deliver, so the
// fenced tests below cannot pass by delivering nothing for another reason.
func TestMemberAddDeliversCustomStatusToTheNewCoMember(t *testing.T) {
	viewer, deliverer := memberAddDeliveries(t, false)
	assert.True(t, anyPlanUpdates(deliverer.recorded(), viewer),
		"a member add must widen the Custom Status audience to the server")
}

func TestFriendAcceptDeliversCustomStatusToTheNewFriend(t *testing.T) {
	joiner, deliverer := friendAcceptDeliveries(t, false)
	assert.True(t, anyPlanUpdates(deliverer.recorded(), joiner),
		"an accepted request must widen the Custom Status audience to the friend")
}

// A queued erasure stored its Custom Status audience at enqueue and clears only
// that set. A viewer the topology rail adds afterwards would keep the text.
func TestMemberAddDeliversNoCustomStatusForAQueuedErasure(t *testing.T) {
	viewer, deliverer := memberAddDeliveries(t, true)
	assert.False(t, anyPlanUpdates(deliverer.recorded(), viewer),
		"an account queued for erasure must not reach a new co-member")
}

func TestFriendAcceptDeliversNoCustomStatusForAQueuedErasure(t *testing.T) {
	joiner, deliverer := friendAcceptDeliveries(t, true)
	assert.False(t, anyPlanUpdates(deliverer.recorded(), joiner),
		"an account queued for erasure must not reach a new friend")
}

// erasureFinalStepDeliveries runs the erasure's last capture the way
// internal/users' final step does: a member-remove capture carrying the job's
// stored viewers as PriorAudience, while the job row still exists. It returns a
// current co-member, a stored viewer no longer in the graph, and what the rail
// delivered.
func erasureFinalStepDeliveries(
	t *testing.T, queueErasure bool,
) (uuid.UUID, uuid.UUID, *recordingDeliverer) {
	t.Helper()
	env := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	deliverer := &recordingDeliverer{}
	r, _ := railedReconciler(t, env, deliverer)

	coMember := testhelpers.CreateUser(t, env.DB)
	serverID := testhelpers.CreateServer(t, env.DB, coMember)
	testhelpers.AddServerMember(t, env.DB, serverID, coMember)
	storedViewer := testhelpers.CreateUser(t, env.DB)
	sender := testhelpers.CreateUser(t, env.DB)
	testhelpers.AddServerMember(t, env.DB, serverID, sender)
	seedServerTierCustomText(t, env.DB, sender)
	if queueErasure {
		queueTopologyErasure(t, env.DB, sender)
	}

	subject := presencecapture.Subject{
		Family:        presencecapture.FamilyMemberRemove,
		FailPosture:   presencecapture.FailClosedBlockWrite,
		Principal:     sender,
		PriorAudience: []uuid.UUID{storedViewer},
	}
	require.NoError(t, r.WithGatedTx(ctx, subject, func(tx *sql.Tx) error {
		plan, captureErr := r.CaptureInTx(ctx, tx, subject)
		if captureErr != nil {
			return captureErr
		}
		if _, execErr := tx.ExecContext(ctx,
			`DELETE FROM server_members WHERE user_id = $1`, sender,
		); execErr != nil {
			return execErr
		}
		return r.Complete(ctx, tx, plan)
	}))
	return coMember, storedViewer, deliverer
}

// anyPlanClears reports whether any recorded plan named recipientID as a CLEAR
// recipient.
func anyPlanClears(d *recordingDeliverer, recipientID uuid.UUID) bool {
	for _, plan := range d.recorded() {
		if plan.ClearRecipients[recipientID] {
			return true
		}
	}
	return false
}

// The erasure's own final step runs while the job row still exists. The fence
// must not cost it the clears it owes: every current co-member and every viewer
// the job stored still gets one.
func TestErasureFinalStepClearsEveryCoMemberAndStoredViewer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		queued bool
	}{
		{name: "no job", queued: false},
		{name: "job queued", queued: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coMember, storedViewer, deliverer := erasureFinalStepDeliveries(t, tc.queued)
			assert.True(t, anyPlanClears(deliverer, coMember),
				"the final step must clear a current co-member")
			assert.True(t, anyPlanClears(deliverer, storedViewer),
				"the final step must clear every stored viewer")
		})
	}
}

// A removal for an account queued for erasure still owes its clear.
func TestFriendRemoveClearsCustomStatusForAQueuedErasure(t *testing.T) {
	env := testhelpers.SetupTestServer(t)
	ctx := context.Background()
	deliverer := &recordingDeliverer{}
	r, _ := railedReconciler(t, env, deliverer)

	sender := testhelpers.CreateUser(t, env.DB)
	seedCustomTextSettings(t, env.DB, sender, true)
	friend := addFriend(t, env.DB, sender)
	queueTopologyErasure(t, env.DB, sender)

	require.NoError(t, removeFriendThroughTheBridge(ctx, t, r, sender, friend))
	assert.True(t, anyPlanClears(deliverer, friend),
		"removing a friend must clear the Custom Status they could see")
	assert.False(t, anyPlanUpdates(deliverer.recorded(), friend),
		"a removal must not deliver the Custom Status")
}
