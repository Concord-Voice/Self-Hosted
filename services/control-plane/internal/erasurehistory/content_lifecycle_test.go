package erasurehistory

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasuremedia"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// durableState digests every table a content or terminal step may write, so a
// failed step can be shown to have left nothing behind.
func durableState(t *testing.T, db *sql.DB) string {
	t.Helper()
	var digest string
	require.NoError(t, db.QueryRow(`SELECT md5(string_agg(r, '|' ORDER BY r)) FROM (
 SELECT 'user'||x::text r FROM users x
 UNION ALL SELECT 'message'||x::text FROM messages x
 UNION ALL SELECT 'dm_message'||x::text FROM dm_messages x
 UNION ALL SELECT 'dm'||x::text FROM dm_conversations x
 UNION ALL SELECT 'file'||x::text FROM media_files x
 UNION ALL SELECT 'link'||x::text FROM message_attachments x
 UNION ALL SELECT 'operation'||x::text FROM erasure_history_operations x
 UNION ALL SELECT 'job'||x::text FROM erasure_history_jobs x
 UNION ALL SELECT 'outbox'||x::text FROM erasure_history_outbox x
 UNION ALL SELECT 'progress'||x::text FROM erasure_history_content_progress x
 UNION ALL SELECT 'mutation'||x::text FROM erasure_history_mutations x
 UNION ALL SELECT 'limit'||x::text FROM erasure_history_item_audience_limits x
 UNION ALL SELECT 'viewer'||x::text FROM erasure_history_item_audience_viewers x
 UNION ALL SELECT 'reclaim'||x::text FROM erasure_media_reclaim_states x
 UNION ALL SELECT 'obligation'||x::text FROM erasure_media_reclaim_obligations x) rows`).Scan(&digest))
	return digest
}

func rowCount(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

// proveStorage gives the fixture file the storage identity a real upload
// records, and registers the generation the reclaim stage must address.
func proveStorage(t *testing.T, f channelAudienceFixture) {
	t.Helper()
	var key string
	require.NoError(t, f.db.QueryRow(`UPDATE media_files SET storage_backend='r2-test' WHERE id=$1 RETURNING storage_key`, f.file).Scan(&key))
	tx, err := f.db.Begin()
	require.NoError(t, err)
	require.NoError(t, erasuremedia.RegisterGeneration(f.ctx, tx, erasuremedia.GenerationRegistration{
		FileID: f.file, ArtifactKind: "original", StorageBackend: "r2-test", StorageNamespace: "bucket",
		StorageKey: key, ImmutableGeneration: "version-1", Finalized: true,
	}))
	require.NoError(t, tx.Commit())
}

// departContext stands in for the account adapter's revocations, which the
// users package tests against the real implementation.
func departContext(ctx context.Context, tx *sql.Tx, op, subject uuid.UUID, c Context) error {
	var err error
	switch {
	case c.Kind == "server":
		_, err = tx.ExecContext(ctx, `DELETE FROM server_members WHERE server_id=$1 AND user_id=$2`, c.ID, subject)
	case c.Kind == "dm" && c.Effect == effectRetire:
		_, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key) VALUES($1,'private_retirement',$2)`, op, c.ID.String())
	}
	return err
}

func reachContentStage(t *testing.T, f operationFixture) {
	t.Helper()
	lease, err := f.service.Claim(f.ctx, uuid.New())
	require.NoError(t, err)
	for range 10 {
		done, err := f.service.Advance(f.ctx, lease, departContext)
		require.NoError(t, err)
		if done {
			return
		}
	}
	t.Fatal("context stage never handed off")
}

func removeSubject(ctx context.Context, tx *sql.Tx, subject uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id=$1`, subject)
	return err
}

func noBarrier(context.Context, *sql.Tx, uuid.UUID) error { return nil }

// Every statement of the content, terminal and compaction stages is failed in
// turn. Each failure must surface and roll back whole, and the same lease must
// then be able to finish the work.
func TestContentStagesSurviveAFaultAtEveryStatement(t *testing.T) {
	for _, action := range []Action{KeepEligible, PurgeAuthored} {
		t.Run(string(action), func(t *testing.T) {
			f := newChannelAudienceFixture(t)
			proveStorage(t, f)
			review := prepareForAction(t, f.operationFixture, action)
			confirmReady(t, f.operationFixture, review)
			reachContentStage(t, f.operationFixture)

			hook, faulty := stmthook.Open(t)
			f.service.DB = faulty
			state := func() string { return durableState(t, f.db) }

			var lease Lease
			swept := stmthook.SweepFaults(t, hook, state, func() (err error) {
				lease, err = f.service.ClaimContent(f.ctx, uuid.New())
				return err
			})
			assert.Equal(t, 1, swept)
			done := false
			for step := 0; !done && step < 10; step++ {
				swept = stmthook.SweepFaults(t, hook, state, func() (err error) {
					done, err = f.service.AdvanceContent(f.ctx, lease)
					return err
				})
				assert.Greater(t, swept, 8, "a content step sent too few statements to be the one under test")
			}
			require.True(t, done)

			swept = stmthook.SweepFaults(t, hook, state, func() error {
				return f.service.FinalizeActive(f.ctx, review.OperationID, noBarrier, removeSubject)
			})
			assert.Greater(t, swept, 8)
			require.NoError(t, f.service.FinalizeActive(f.ctx, review.OperationID, noBarrier, removeSubject), "a completed operation must stay completed")
			swept = stmthook.SweepFaults(t, hook, state, func() error {
				return f.service.PreserveLimits(f.ctx, review.OperationID)
			})
			assert.Greater(t, swept, 8)

			require.Zero(t, rowCount(t, f.db, `SELECT count(*) FROM users WHERE id=$1`, f.actor.UserID))
			if action == KeepEligible {
				require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM messages WHERE id=$1 AND user_id IS NULL AND author_deleted AND content='fixture'`, f.message))
				require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM media_files WHERE id=$1 AND uploader_id IS NULL AND uploader_deleted`, f.file))
				require.Zero(t, rowCount(t, f.db, `SELECT count(*) FROM erasure_media_reclaim_obligations`))
				require.True(t, canReadChannelItem(t, f, "channel", f.message, f.owner))
				require.False(t, canReadChannelItem(t, f, "channel", f.message, f.later))
				return
			}
			require.Zero(t, rowCount(t, f.db, `SELECT count(*) FROM messages WHERE id=$1`, f.message))
			require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM erasure_media_reclaim_obligations WHERE operation_id=$1 AND state='pending'`, review.OperationID))
			require.Equal(t, 2, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_item_audience_limits WHERE deny_all`))
		})
	}
}

// A Commit whose answer is lost proves nothing. The step must report failure,
// and no later step may run until the independent witness settles the slot.
func TestCoveredEventLostCommitReplyBlocksUntilWitnessed(t *testing.T) {
	for _, committed := range []bool{true, false} {
		name := map[bool]string{true: "committed", false: "refused"}[committed]
		t.Run(name, func(t *testing.T) {
			f := newOperationFixture(t)
			confirmReady(t, f, prepare(t, f))
			hook, faulty := stmthook.Open(t)
			f.service.DB = faulty
			var op uuid.UUID
			require.NoError(t, f.db.QueryRow(`SELECT operation_id FROM erasure_history_operations`).Scan(&op))
			hook.ArmCommit(committed, errors.New("connection lost"))
			work := func(*sql.Tx) error { return nil }
			require.ErrorIs(t, f.service.coveredMutation(f.ctx, op, "context", work), ErrUnavailable)
			err := f.service.coveredMutation(f.ctx, op, "context", work)
			if committed {
				require.NoError(t, err, "the witness can prove the committed slot")
				return
			}
			require.ErrorIs(t, err, ErrUnavailable, "an unproved slot must keep blocking")
		})
	}
}

func TestPrivateRetirementRemovesOnlyTheReviewedDM(t *testing.T) {
	f := newOperationFixture(t)
	preview, decision := selfDMPreview(t, f)
	review, err := f.service.Prepare(f.ctx, f.actor, PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{decision},
	})
	require.NoError(t, err)
	note := uuid.New()
	confirmReady(t, f, review)
	reachContentStage(t, f)
	lease, err := f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err)

	// A post that was never reviewed must stop the retirement, not vanish with it.
	peer := testdb.CreateUser(t, f.db)
	_, err = f.db.Exec(`INSERT INTO dm_messages(id,conversation_id,user_id,content,key_version) VALUES($1,$2,$3,'unreviewed',1)`, note, decision.ContextID, peer)
	require.NoError(t, err)
	before := durableState(t, f.db)
	_, err = f.service.AdvanceContent(f.ctx, lease)
	require.ErrorIs(t, err, ErrConflict)
	require.Equal(t, before, durableState(t, f.db))
	_, err = f.db.Exec(`DELETE FROM dm_messages WHERE id=$1`, note)
	require.NoError(t, err)

	hook, faulty := stmthook.Open(t)
	f.service.DB = faulty
	swept := stmthook.SweepFaults(t, hook, func() string { return durableState(t, f.db) }, func() error {
		_, err := f.service.AdvanceContent(f.ctx, lease)
		return err
	})
	assert.Greater(t, swept, 8)
	require.Zero(t, rowCount(t, f.db, `SELECT count(*) FROM dm_conversations WHERE id=$1`, decision.ContextID))
	require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_content_progress WHERE kind='private_retirement' AND item_id=$1`, decision.ContextID))
}

// Drifted or undetachable content is refused, whatever the chosen action.
func TestApplyContentRefusesDriftedItems(t *testing.T) {
	f := newChannelAudienceFixture(t)
	var room uuid.UUID
	require.NoError(t, f.db.QueryRow(`SELECT channel_id FROM messages WHERE id=$1`, f.message).Scan(&room))
	authored := contentWork{kind: "channel", itemID: f.message, contextID: room, authored: true}
	apply := func(action Action, subject uuid.UUID, w contentWork, change string) error {
		tx, err := f.db.Begin()
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		if change != "" {
			_, err = tx.Exec(change, f.message)
			require.NoError(t, err)
		}
		if w.kind == "file" {
			return applyFileContent(f.ctx, tx, uuid.New(), uuid.New(), subject, w)
		}
		return applyMessageContent(f.ctx, tx, uuid.New(), uuid.New(), subject, action, w)
	}
	moved, peer, gone := authored, authored, authored
	moved.contextID = uuid.New()
	peer.authored = false
	gone.itemID = uuid.New()

	require.ErrorIs(t, apply(KeepEligible, f.actor.UserID, moved, ""), ErrConflict, "moved to another room")
	require.ErrorIs(t, apply(KeepEligible, f.actor.UserID, peer, ""), ErrConflict, "authorship differs from the review")
	require.NoError(t, apply(KeepEligible, f.actor.UserID, gone, ""), "an item already gone needs no work")
	require.NoError(t, apply(PurgeAuthored, f.owner, peer, ""), "a peer's post is never touched")
	require.ErrorIs(t, apply(Action("other"), f.actor.UserID, authored, ""), ErrConflict)
	require.ErrorIs(t, apply(KeepEligible, f.actor.UserID, authored, `UPDATE messages SET e2ee_format='message-v1',request_fingerprint=decode(repeat('00',32),'hex') WHERE id=$1`), ErrConflict, "a format bound to its author cannot be detached")

	file := contentWork{kind: "file", itemID: f.file, contextID: room, authored: true}
	unowned, misplaced := file, file
	unowned.authored = false
	misplaced.contextID = uuid.New()
	require.ErrorIs(t, apply(KeepEligible, f.actor.UserID, unowned, ""), ErrConflict)
	require.ErrorIs(t, apply(KeepEligible, f.actor.UserID, misplaced, ""), ErrConflict)
}

func TestContentWorkerRefusesUnreadyOperations(t *testing.T) {
	f := newOperationFixture(t)
	_, err := f.service.ClaimContent(f.ctx, uuid.Nil)
	require.ErrorIs(t, err, ErrInvalid)
	_, err = f.service.ClaimContent(f.ctx, uuid.New())
	require.ErrorIs(t, err, ErrConflict, "nothing has been handed off")
	_, err = (&Service{}).ClaimContent(f.ctx, uuid.New())
	require.ErrorIs(t, err, ErrUnavailable)

	require.ErrorIs(t, f.service.FinalizeActive(f.ctx, uuid.New(), nil, removeSubject), ErrUnavailable)
	require.ErrorIs(t, f.service.FinalizeActive(f.ctx, uuid.New(), noBarrier, removeSubject), ErrConflict)

	review := prepare(t, f)
	confirmReady(t, f, review)
	require.ErrorIs(t, f.service.FinalizeActive(f.ctx, review.OperationID, noBarrier, removeSubject), ErrConflict, "content is not complete")
	require.ErrorIs(t, f.service.PreserveLimits(f.ctx, review.OperationID), ErrConflict, "the account is still active")
	require.ErrorIs(t, f.service.coveredMutation(f.ctx, uuid.Nil, "context", func(*sql.Tx) error { return nil }), ErrInvalid)

	reachContentStage(t, f)
	lease, err := f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err)
	stale := lease
	stale.Token++
	_, err = f.service.AdvanceContent(f.ctx, stale)
	require.ErrorIs(t, err, ErrConflict, "a replaced lease must not act")

	// An account hold restricts the operation and releases the lease.
	_, err = f.db.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at)
 VALUES($1,'account',$2,'test','fixture',now()+interval '1 day')`, review.OperationID, f.actor.UserID)
	require.NoError(t, err)
	done, err := f.service.AdvanceContent(f.ctx, lease)
	require.NoError(t, err)
	require.False(t, done)
	require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_operations WHERE state='restricted'`))
	_, err = f.service.ClaimContent(f.ctx, uuid.New())
	require.ErrorIs(t, err, ErrConflict, "a held operation is not offered")
	_, err = f.db.Exec(`UPDATE erasure_history_holds SET released_at=now()`)
	require.NoError(t, err)
	lease, err = f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err)

	// The account must still be disabled for erasure when content runs.
	_, err = f.db.Exec(`UPDATE users SET disabled_reason='admin' WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	_, err = f.service.AdvanceContent(f.ctx, lease)
	require.ErrorIs(t, err, ErrConflict)
	_, err = f.db.Exec(`UPDATE users SET disabled_reason='account_erasure' WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)

	for !done {
		done, err = f.service.AdvanceContent(f.ctx, lease)
		require.NoError(t, err)
	}
	// Removal that leaves the subject behind rolls the terminal state back.
	require.ErrorIs(t, f.service.FinalizeActive(f.ctx, review.OperationID, noBarrier, noBarrier), ErrConflict)
	refused := errors.New("barrier refused")
	require.ErrorIs(t, f.service.FinalizeActive(f.ctx, review.OperationID, func(context.Context, *sql.Tx, uuid.UUID) error { return refused }, removeSubject), refused)
	require.ErrorIs(t, f.service.FinalizeActive(f.ctx, review.OperationID, noBarrier, func(context.Context, *sql.Tx, uuid.UUID) error { return refused }), refused)
	require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_operations WHERE NOT active_done AND subject_id IS NOT NULL`))
}
