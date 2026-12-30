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

// A step that never reached COMMIT cannot commit later. Neither a cancelled
// caller nor a transaction that never began may leave its slot blocking.
func TestCoveredEventWithoutCommitDoesNotBlock(t *testing.T) {
	f := newOperationFixture(t)
	review := prepare(t, f)
	confirmReady(t, f, review)
	ctx, cancel := context.WithCancel(f.ctx)
	err := f.service.coveredMutation(ctx, review.OperationID, "context", func(*sql.Tx) error { cancel(); return ctx.Err() })
	require.Error(t, err)
	work := func(*sql.Tx) error { return nil }
	require.NoError(t, f.service.coveredMutation(f.ctx, review.OperationID, "context", work))

	event, err := f.service.Journal.Reserve(f.ctx, review.OperationID, "context", string(KeepEligible), latestRevision(t, f.db))
	require.NoError(t, err)
	f.service.Journal.Rollback(f.ctx, nil, event, false)
	require.NoError(t, f.service.coveredMutation(f.ctx, review.OperationID, "context", work))
}

func latestRevision(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	return int64(rowCount(t, db, `SELECT max(revision) FROM erasure_history_mutations`))
}

func TestPrivateRetirementRemovesOnlyTheReviewedDM(t *testing.T) {
	f := newOperationFixture(t)
	_, decision := selfDMPreview(t, f)
	// One attached file in use, and one that the owner deleted earlier.
	post, file, deleted := uuid.New(), uuid.New(), uuid.New()
	_, err := f.db.Exec(`INSERT INTO dm_messages(id,conversation_id,user_id,content,key_version) VALUES($1,$2,$3,'own note',1)`, post, decision.ContextID, f.actor.UserID)
	require.NoError(t, err)
	for _, id := range []uuid.UUID{file, deleted} {
		_, err = f.db.Exec(`INSERT INTO media_files(id,uploader_id,file_type,media_tier,mime_type,file_size,storage_key,key_version,conversation_id)
 VALUES($1,$2,'file',2,'application/octet-stream',1,$3,1,$4)`, id, f.actor.UserID, id.String(), decision.ContextID)
		require.NoError(t, err)
	}
	_, err = f.db.Exec(`INSERT INTO dm_message_attachments(message_id,file_id) VALUES($1,$2)`, post, file)
	require.NoError(t, err)
	_, err = f.db.Exec(`UPDATE media_files SET deleted_at=now(),blob_reaped_at=now() WHERE id=$1`, deleted)
	require.NoError(t, err)
	proveStorage(t, channelAudienceFixture{operationFixture: f, file: file})
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	require.Len(t, preview.ContextEffects, 1)
	decision.Revision = preview.ContextEffects[0].Revision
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

	for range 2 {
		done, err := f.service.AdvanceContent(f.ctx, lease)
		require.NoError(t, err)
		require.False(t, done)
	}
	require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM erasure_media_reclaim_states WHERE file_id=$1`, file))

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

// A reader who leaves while the limits are copied must not keep a viewer row:
// that row alone would let them read the history again after rejoining.
func TestDepartureDuringPreserveLimitsLeavesNoViewer(t *testing.T) {
	f := newChannelAudienceFixture(t)
	proveStorage(t, f)
	review := prepareForAction(t, f.operationFixture, KeepEligible)
	confirmReady(t, f.operationFixture, review)
	reachContentStage(t, f.operationFixture)
	lease, err := f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err)
	for done := false; !done; {
		done, err = f.service.AdvanceContent(f.ctx, lease)
		require.NoError(t, err)
	}
	require.NoError(t, f.service.FinalizeActive(f.ctx, review.OperationID, noBarrier, removeSubject))
	require.True(t, canReadChannelItem(t, f, "channel", f.message, f.owner))

	// A share lock on the operation stops the copy just after its table locks.
	probe := testdb.AdminDB(t)
	barrier, err := f.db.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = barrier.Rollback() }()
	var xid int64
	require.NoError(t, barrier.QueryRow(`SELECT txid_current() FROM erasure_history_operations WHERE operation_id=$1 FOR SHARE`, review.OperationID).Scan(&xid))
	copied, left := make(chan error, 1), make(chan error, 1)
	go func() { copied <- f.service.PreserveLimits(f.ctx, review.OperationID) }()
	testdb.WaitForRowLockWaiter(t, probe, xid)
	go func() {
		_, err := f.db.Exec(`DELETE FROM server_members WHERE user_id=$1`, f.owner)
		left <- err
	}()
	testdb.WaitForRelationLockWaiter(t, probe, "erasure_history_reader_grants", "RowExclusiveLock")
	require.NoError(t, barrier.Commit())
	require.NoError(t, <-copied)
	require.NoError(t, <-left)
	require.NotZero(t, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_item_audience_limits`))
	require.Zero(t, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_item_audience_viewers WHERE viewer_id=$1`, f.owner))
}

// A hold recorded under another operation can commit after this one chose its
// work. The content must survive it.
func TestLateHoldFromAnotherOperationStopsContent(t *testing.T) {
	t.Run("message", func(t *testing.T) {
		f := newChannelAudienceFixture(t)
		lateHold(t, f, PurgeAuthored, "channel", f.message)
		require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM messages WHERE id=$1 AND user_id=$2`, f.message, f.actor.UserID))
	})
	// The kept message still links the file, so nothing is reclaimed. The held
	// file must keep its uploader all the same.
	t.Run("linked file", func(t *testing.T) {
		f := newChannelAudienceFixture(t)
		lateHold(t, f, KeepEligible, "file", f.file)
		require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM media_files WHERE id=$1 AND uploader_id=$2`, f.file, f.actor.UserID))
	})
}

// otherOperation adds an unrelated operation that can own a hold.
func otherOperation(t *testing.T, f channelAudienceFixture, review Review) uuid.UUID {
	t.Helper()
	other := uuid.New()
	_, err := f.db.Exec(`INSERT INTO erasure_history_operations(operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,capability_version,disclosure_version,manifest,receipt_digest,state,created_at,expires_at,receipt_expires_at)
 SELECT $1,$2,gen_random_uuid(),binding,gen_random_uuid(),action,review_revision,scope_revision,capability_version,disclosure_version,'{}'::jsonb,sha256('other'),'ready',created_at,now()+interval '1 hour',receipt_expires_at
 FROM erasure_history_operations WHERE operation_id=$3`, other, f.owner, review.OperationID)
	require.NoError(t, err)
	return other
}

// lateHold places a hold while the content step for the same item waits on it.
func lateHold(t *testing.T, f channelAudienceFixture, action Action, kind string, item uuid.UUID) {
	t.Helper()
	proveStorage(t, f)
	review := prepareForAction(t, f.operationFixture, action)
	confirmReady(t, f.operationFixture, review)
	reachContentStage(t, f.operationFixture)
	lease, err := f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err)
	if kind == "file" {
		_, err = f.service.AdvanceContent(f.ctx, lease)
		require.NoError(t, err)
	}
	other := otherOperation(t, f, review)

	holdTx, err := f.db.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = holdTx.Rollback() }()
	_, err = holdTx.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at)
 VALUES($1,$2,$3,'test','fixture',now()+interval '1 day')`, other, kind, item)
	require.NoError(t, err)
	var xid int64
	require.NoError(t, holdTx.QueryRow(`SELECT txid_current()`).Scan(&xid))
	advanced := make(chan error, 1)
	go func() {
		_, err := f.service.AdvanceContent(f.ctx, lease)
		advanced <- err
	}()
	testdb.WaitForRowLockWaiter(t, testdb.AdminDB(t), xid)
	require.NoError(t, holdTx.Commit())
	require.ErrorIs(t, <-advanced, erasuremedia.ErrHeld)
}

// Holds of several operations can cover one item. A restricted job is offered
// again only when some item is free, and then even if its own hold remains.
func TestRestrictedContentFollowsEveryHoldOnItsItems(t *testing.T) {
	f := newChannelAudienceFixture(t)
	proveStorage(t, f)
	review := prepareForAction(t, f.operationFixture, KeepEligible)
	confirmReady(t, f.operationFixture, review)
	reachContentStage(t, f.operationFixture)
	other := otherOperation(t, f, review)
	hold := func(op uuid.UUID, kind string, item uuid.UUID) {
		_, err := f.db.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at)
 VALUES($1,$2,$3,'test','fixture',now()+interval '1 day')`, op, kind, item)
		require.NoError(t, err)
	}
	release := func(op uuid.UUID, kind string) {
		_, err := f.db.Exec(`UPDATE erasure_history_holds SET released_at=now() WHERE operation_id=$1 AND kind=$2`, op, kind)
		require.NoError(t, err)
	}
	hold(review.OperationID, "file", f.file)
	hold(other, "file", f.file)
	hold(other, "channel", f.message)
	lease, err := f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err)
	done, err := f.service.AdvanceContent(f.ctx, lease)
	require.NoError(t, err)
	require.False(t, done)

	release(review.OperationID, "file")
	_, err = f.service.ClaimContent(f.ctx, uuid.New())
	require.ErrorIs(t, err, ErrConflict, "the other operation still holds everything")
	hold(review.OperationID, "channel", f.message)
	release(other, "file")
	lease, err = f.service.ClaimContent(f.ctx, uuid.New())
	require.NoError(t, err, "the file is free, whatever still covers the message")
	_, err = f.service.AdvanceContent(f.ctx, lease)
	require.NoError(t, err)
	require.Equal(t, 1, rowCount(t, f.db, `SELECT count(*) FROM erasure_history_content_progress WHERE kind='file' AND item_id=$1`, f.file))
}

// Nothing may restore a right that the runtime role does not need on evidence.
func TestRuntimeRoleCannotRewriteErasureEvidence(t *testing.T) {
	f := newOperationFixture(t)
	for table, denied := range map[string][]string{
		"erasure_history_mutations":             {"UPDATE", "DELETE"},
		"erasure_history_content_progress":      {"UPDATE", "DELETE"},
		"erasure_history_holds":                 {"DELETE"},
		"erasure_history_item_audience_limits":  {"DELETE"},
		"erasure_history_item_audience_viewers": {"UPDATE"},
		"erasure_media_generation_registry":     {"DELETE"},
		"erasure_media_reclaim_states":          {"DELETE"},
		"erasure_media_reclaim_obligations":     {"DELETE"},
	} {
		for _, right := range append(denied, "TRUNCATE") {
			require.Zero(t, rowCount(t, f.db, `SELECT count(*) FROM pg_roles WHERE rolname IN (
 SELECT p||left(encode(sha256(convert_to(current_database(),'UTF8')),'hex'),32) FROM unnest(ARRAY['concord_rt_','concord_app_']) p)
 AND has_table_privilege(oid,$1,$2)`, table, right), "%s on %s", right, table)
		}
	}
}
