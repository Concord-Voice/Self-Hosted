package erasuremedia_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasuremedia"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/erasureproof"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type reclaimFixture struct {
	journal     *erasurejournal.Journal
	event       erasurejournal.Event
	db          *sql.DB
	operationID uuid.UUID
	fileID      uuid.UUID
	channelMsg  uuid.UUID
	dmMsg       uuid.UUID
}

func newReclaimFixture(t *testing.T, registered, channelLink, dmLink bool) reclaimFixture {
	t.Helper()
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	author, peer := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	_, err := db.Exec(`INSERT INTO erasure_history_tracking(id) VALUES(true) ON CONFLICT DO NOTHING`)
	require.NoError(t, err)

	operation := uuid.New()
	_, err = db.Exec(`INSERT INTO erasure_history_operations(operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,capability_version,disclosure_version,manifest,receipt_digest,state,created_at,expires_at,receipt_expires_at)
        VALUES($1,$2,$3,$4,$5,'purge_authored','test-review','test-scope','2','test-disclosure','{}'::jsonb,$6,'ready',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`,
		operation, author, uuid.New(), make([]byte, 32), uuid.New(), make([]byte, 32))
	require.NoError(t, err)

	server, channel := uuid.New(), uuid.New()
	_, err = db.Exec(`INSERT INTO servers(id,name,owner_id) VALUES($1,'reclaim fixture',$2)`, server, author)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels(id,server_id,name,type) VALUES($1,$2,'erasure','text')`, channel, server)
	require.NoError(t, err)
	fileID := uuid.New()
	_, err = db.Exec(`INSERT INTO media_files(id,uploader_id,file_type,media_tier,key_version,channel_id,mime_type,file_size,storage_key,storage_backend)
        VALUES($1,$2,'file',2,1,$3,'application/octet-stream',1,$4,'r2-test')`, fileID, author, channel, "attachments/"+fileID.String())
	require.NoError(t, err)

	channelMsg := uuid.New()
	_, err = db.Exec(`INSERT INTO messages(id,channel_id,user_id,content,key_version) VALUES($1,$2,$3,'author message',1)`, channelMsg, channel, author)
	require.NoError(t, err)
	if channelLink {
		_, err = db.Exec(`INSERT INTO message_attachments(message_id,file_id) VALUES($1,$2)`, channelMsg, fileID)
		require.NoError(t, err)
	}
	conversation, dmMsg := uuid.New(), uuid.New()
	_, err = db.Exec(`INSERT INTO dm_conversations(id,is_group,created_by) VALUES($1,false,$2)`, conversation, peer)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_messages(id,conversation_id,user_id,content,key_version) VALUES($1,$2,$3,'peer message',1)`, dmMsg, conversation, peer)
	require.NoError(t, err)
	if dmLink {
		_, err = db.Exec(`INSERT INTO dm_message_attachments(message_id,file_id) VALUES($1,$2)`, dmMsg, fileID)
		require.NoError(t, err)
	}
	if registered {
		tx, err := db.BeginTx(context.Background(), nil)
		require.NoError(t, err)
		require.NoError(t, erasuremedia.RegisterGeneration(context.Background(), tx, erasuremedia.GenerationRegistration{
			FileID: fileID, ArtifactKind: "original", StorageBackend: "r2-test", StorageNamespace: "bucket-a",
			StorageKey: "attachments/" + fileID.String(), ImmutableGeneration: "provider-version-1", Finalized: true,
		}))
		require.NoError(t, tx.Commit())
	}
	j := erasureproof.FencedJournal(t, db)
	admission, err := j.Reserve(t.Context(), operation, "admission", "purge_authored", 0)
	require.NoError(t, err)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE erasure_history_operations SET state='erasure_in_progress',admitted_at=now() WHERE operation_id=$1`, operation)
	require.NoError(t, err)
	require.NoError(t, admission.Record(t.Context(), tx))
	require.NoError(t, tx.Commit())
	event, err := j.Reserve(t.Context(), operation, "content", "purge_authored", admission.Revision)
	require.NoError(t, err)
	return reclaimFixture{journal: j, event: event, db: db, operationID: operation, fileID: fileID, channelMsg: channelMsg, dmMsg: dmMsg}
}

func TestStageLastLink_RetainsBothLinkFamilies(t *testing.T) {
	for _, tc := range []struct {
		name        string
		channelLink bool
		dmLink      bool
	}{{"channel", true, false}, {"dm", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReclaimFixture(t, true, tc.channelLink, tc.dmLink)
			tx, err := f.db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			require.NoError(t, f.stage(t, tx))
			require.NoError(t, tx.Commit())
			var states, obligations int
			require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_media_reclaim_states WHERE file_id=$1`, f.fileID).Scan(&states))
			require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_media_reclaim_obligations WHERE operation_id=$1`, f.operationID).Scan(&obligations))
			assert.Zero(t, states)
			assert.Zero(t, obligations)
		})
	}
}

func TestStageLastLink_StagesExactGenerationAndRejectsLateLink(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	tx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, f.stage(t, tx))
	require.NoError(t, tx.Commit())

	var generation, backend, key string
	require.NoError(t, f.db.QueryRow(`SELECT g.immutable_generation,g.storage_backend,g.storage_key FROM erasure_media_reclaim_obligations o JOIN erasure_media_generation_registry g ON g.generation_id=o.generation_id WHERE o.operation_id=$1`, f.operationID).Scan(&generation, &backend, &key))
	assert.Equal(t, "provider-version-1", generation)
	assert.Equal(t, "r2-test", backend)
	assert.Equal(t, "attachments/"+f.fileID.String(), key)
	_, err = f.db.Exec(`INSERT INTO message_attachments(message_id,file_id) VALUES($1,$2)`, f.channelMsg, f.fileID)
	require.ErrorContains(t, err, "unavailable for new links")
	_, err = f.db.Exec(`INSERT INTO dm_message_attachments(message_id,file_id) VALUES($1,$2)`, f.dmMsg, f.fileID)
	require.ErrorContains(t, err, "unavailable for new links")
	var linked bool
	require.NoError(t, f.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM message_attachments WHERE file_id=$1
           UNION ALL SELECT 1 FROM dm_message_attachments WHERE file_id=$1)`, f.fileID).Scan(&linked))
	require.False(t, linked)
}

func TestStageLastLink_UnprovedInventoryLeavesNoFence(t *testing.T) {
	f := newReclaimFixture(t, false, false, false)
	tx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	err = f.stage(t, tx)
	require.ErrorIs(t, err, erasuremedia.ErrUnprovedInventory)
	require.NoError(t, tx.Rollback())
	var states int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_media_reclaim_states WHERE file_id=$1`, f.fileID).Scan(&states))
	assert.Zero(t, states)
}

func TestStageLastLink_HoldReturnsTypedRestriction(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	_, err := f.db.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at) VALUES($1,'file',$2,'legal', 'custodian',clock_timestamp()+interval '1 day')`, f.operationID, f.fileID)
	require.NoError(t, err)
	tx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	err = f.stage(t, tx)
	require.ErrorIs(t, err, erasuremedia.ErrHeld)
	require.NoError(t, tx.Rollback())
}

func TestWorkerLeaseTokenFencesStaleAcknowledgement(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	tx, err := f.db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, f.stage(t, tx))
	require.NoError(t, tx.Commit())
	worker := erasuremedia.NewWorker(f.db, f.journal)
	first, err := worker.Claim(context.Background(), uuid.New(), 1)
	require.NoError(t, err)
	require.Len(t, first, 1)
	_, err = f.db.Exec(`UPDATE erasure_media_reclaim_obligations SET lease_until=clock_timestamp()-interval '1 second' WHERE obligation_id=$1`, first[0].ObligationID)
	require.NoError(t, err)
	second, err := worker.Claim(context.Background(), uuid.New(), 1)
	require.NoError(t, err)
	require.Len(t, second, 1)
	assert.Greater(t, second[0].Token, first[0].Token)
	store := &fixtureStore{}
	store.onDelete = func() {
		// The first invocation already committed an attempt marker. A
		// repeated dispatch must neither repeat I/O nor taint the stream.
		duplicate := &fixtureStore{}
		require.ErrorIs(t, worker.ProcessLease(t.Context(), second[0], duplicate), erasuremedia.ErrConflictingReclaim)
		require.Empty(t, duplicate.requests)
	}
	require.ErrorIs(t, erasuremedia.NewWorker(f.db, nil).ProcessLease(t.Context(), second[0], store), erasurejournal.ErrCoverage)
	require.ErrorIs(t, worker.ProcessLease(t.Context(), first[0], store), erasuremedia.ErrConflictingReclaim)
	altered := second[0]
	altered.Generation.ImmutableGeneration = "replacement"
	require.ErrorIs(t, worker.ProcessLease(t.Context(), altered, store), erasuremedia.ErrConflictingReclaim)
	require.Empty(t, store.requests)
	require.NoError(t, worker.ProcessLease(t.Context(), second[0], store))
	b, err := worker.Backlog(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 1, b.Retry)
	require.EqualValues(t, 1, b.UnprovedAbsence)
	require.NotNil(t, b.Oldest)
	_, err = f.db.Exec(`UPDATE erasure_media_reclaim_obligations SET next_attempt_at=now() WHERE obligation_id=$1`, first[0].ObligationID)
	require.NoError(t, err)
	restarted := erasuremedia.NewWorker(f.db, f.journal)
	retry, err := restarted.Claim(t.Context(), uuid.New(), 1)
	require.NoError(t, err)
	require.Len(t, retry, 1)
	store.onDelete = nil
	store.absent = true
	require.NoError(t, restarted.ProcessLease(t.Context(), retry[0], store))
	b, err = restarted.Backlog(t.Context())
	require.NoError(t, err)
	require.Equal(t, erasuremedia.Backlog{}, b)
	require.Equal(t, []string{"provider-version-1", "provider-version-1"}, store.requests)
	events, err := f.journal.Verify(t.Context(), f.event.Revision)
	require.NoError(t, err)
	require.Len(t, events, 4)
	for i, want := range []string{"deleting", "retry", "deleting", "absent"} {
		event := events[i]
		require.Equal(t, "disposal", event.Kind)
		require.Equal(t, want, event.Transition)
		require.Equal(t, first[0].ObligationID, event.ObligationID)
		require.Equal(t, []int64{second[0].Token, retry[0].Token}[i/2], event.LeaseToken)
		require.Equal(t, event.Revision-1, event.Previous)
	}

}

type fixtureStore struct {
	onDelete func()
	requests []string
	absent   bool
}

func (s *fixtureStore) DeleteGeneration(_ context.Context, g erasuremedia.Generation) error {
	if s.onDelete != nil {
		s.onDelete()
	}
	s.requests = append(s.requests, g.ImmutableGeneration)
	return nil
}
func (s *fixtureStore) AbortMultipart(context.Context, erasuremedia.Generation) error {
	return erasuremedia.ErrUnprovedInventory
}
func (s *fixtureStore) GenerationAbsent(_ context.Context, g erasuremedia.Generation) (bool, error) {
	return s.absent && g.ImmutableGeneration == "provider-version-1", nil
}

func (f reclaimFixture) stage(t *testing.T, tx *sql.Tx) error {
	t.Helper()
	require.NoError(t, f.event.Record(t.Context(), tx))
	return erasuremedia.StageLastLink(t.Context(), tx, f.operationID, f.event.ID, f.fileID)
}

// The attachment and the file may be sibling writes with no RETURNING
// dependency. Legacy writers must keep working while the feature is disabled.
func TestAttachmentLinkSeesFileInSameStatement(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := t.Context()
	owner := testdb.CreateUser(t, db)
	server, channel, conversation := uuid.New(), uuid.New(), uuid.New()
	_, err := db.ExecContext(ctx, `INSERT INTO servers(id,name,owner_id) VALUES($1,'legacy fixture',$2)`, server, owner)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO channels(id,server_id,name,type) VALUES($1,$2,'legacy','text')`, channel, server)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO dm_conversations(id,is_group,created_by) VALUES($1,false,$2)`, conversation, owner)
	require.NoError(t, err)
	message, dm := uuid.New(), uuid.New()
	_, err = db.ExecContext(ctx, `INSERT INTO messages(id,channel_id,user_id,content,key_version) VALUES($1,$2,$3,'fixture',1)`, message, channel, owner)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO dm_messages(id,conversation_id,user_id,content,key_version) VALUES($1,$2,$3,'fixture',1)`, dm, conversation, owner)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `WITH files AS (
      INSERT INTO media_files(id,uploader_id,file_type,media_tier,key_version,channel_id,mime_type,file_size,storage_key)
      VALUES($1,$2,'file',2,1,$3,'application/octet-stream',1,'test/channel') RETURNING id)
      INSERT INTO message_attachments(message_id,file_id) VALUES($4,$1)`, uuid.New(), owner, channel, message)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `WITH files AS (
      INSERT INTO media_files(id,uploader_id,file_type,media_tier,key_version,conversation_id,mime_type,file_size,storage_key)
      VALUES($1,$2,'file',2,1,$3,'application/octet-stream',1,'test/dm') RETURNING id)
      INSERT INTO dm_message_attachments(message_id,file_id) VALUES($4,$1)`, uuid.New(), owner, conversation, dm)
	require.NoError(t, err)
	var links int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM message_attachments WHERE message_id=$1)
       + (SELECT count(*) FROM dm_message_attachments WHERE message_id=$2)`, message, dm).Scan(&links))
	require.Equal(t, 2, links)
}

// Force both commit orders at the file row. A concurrent link must either
// keep the object live or be rolled back before it can become visible.
func TestStageLastLink_ConcurrentLink(t *testing.T) {
	for _, tc := range []struct {
		name      string
		linkFirst bool
	}{
		{"channel link commits before staging", true},
		{"staging commits before DM link", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReclaimFixture(t, true, false, false)
			ctx := t.Context()
			probe := testdb.AdminDB(t)
			stageTx, err := f.db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = stageTx.Rollback() }()
			require.NoError(t, f.event.Record(ctx, stageTx))
			linkTx, err := f.db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = linkTx.Rollback() }()

			stage := func() error {
				return erasuremedia.StageLastLink(ctx, stageTx, f.operationID, f.event.ID, f.fileID)
			}
			link := func() error {
				if tc.linkFirst {
					_, err := linkTx.ExecContext(ctx, `INSERT INTO message_attachments(message_id,file_id) VALUES($1,$2)`, f.channelMsg, f.fileID)
					return err
				}
				_, err := linkTx.ExecContext(ctx, `INSERT INTO dm_message_attachments(message_id,file_id) VALUES($1,$2)`, f.dmMsg, f.fileID)
				return err
			}
			first, second, barrier := stage, link, stageTx
			if tc.linkFirst {
				first, second, barrier = link, stage, linkTx
			}
			require.NoError(t, first())
			var xid int64
			require.NoError(t, barrier.QueryRowContext(ctx, `SELECT txid_current()`).Scan(&xid))
			done := make(chan error, 1)
			go func() { done <- second() }()
			testdb.WaitForRowLockWaiter(t, probe, xid)
			require.NoError(t, barrier.Commit())
			if tc.linkFirst {
				require.NoError(t, <-done)
				require.NoError(t, stageTx.Commit())
			} else {
				require.ErrorContains(t, <-done, "unavailable for new links")
				require.NoError(t, linkTx.Rollback())
			}
			var linked, staged bool
			require.NoError(t, f.db.QueryRowContext(ctx, `SELECT
				EXISTS(SELECT 1 FROM message_attachments WHERE file_id=$1
					UNION ALL SELECT 1 FROM dm_message_attachments WHERE file_id=$1),
				EXISTS(SELECT 1 FROM erasure_media_reclaim_obligations WHERE operation_id=$2)`,
				f.fileID, f.operationID).Scan(&linked, &staged))
			require.Equal(t, tc.linkFirst, linked)
			require.Equal(t, !tc.linkFirst, staged)
		})
	}
}

// Deleting the parent removes the file row, not the duty to remove the object.
// It also must not trap a hold: the custodian can still release one.
func TestReclaimOutlivesTheFileRow(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	f.stageAndCommit(t)
	kept := uuid.New()
	_, err := f.db.Exec(`INSERT INTO media_files(id,uploader_id,file_type,media_tier,key_version,channel_id,mime_type,file_size,storage_key,storage_backend)
 SELECT $1,$3,file_type,media_tier,key_version,channel_id,mime_type,file_size,'attachments/kept',storage_backend FROM media_files WHERE id=$2`, kept, f.fileID, testdb.CreateUser(t, f.db))
	require.NoError(t, err)
	hold := func(kind string, target uuid.UUID) error {
		_, err := f.db.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at)
 VALUES($1,$2,$3,'legal','custodian',now()+interval '1 day')`, f.operationID, kind, target)
		return err
	}
	require.NoError(t, hold("file", kept))
	require.NoError(t, hold("channel", f.channelMsg))
	require.ErrorContains(t, hold("file", f.fileID), "after media reclaim staging")

	_, err = f.db.Exec(`DELETE FROM channels WHERE id=(SELECT channel_id FROM messages WHERE id=$1)`, f.channelMsg)
	require.NoError(t, err)
	for _, kind := range []string{"channel", "dm", "file", "derivative", "account"} {
		require.ErrorContains(t, hold(kind, uuid.New()), "hold target is unavailable", kind)
	}
	_, err = f.db.Exec(`UPDATE erasure_history_holds SET released_at=now()`)
	require.NoError(t, err)

	worker := erasuremedia.NewWorker(f.db, f.journal)
	leases, err := worker.Claim(t.Context(), uuid.New(), 1)
	require.NoError(t, err)
	require.Len(t, leases, 1)
	store := &fixtureStore{absent: true}
	require.NoError(t, worker.ProcessLease(t.Context(), leases[0], store))
	require.Len(t, store.requests, 1)
	b, err := worker.Backlog(t.Context())
	require.NoError(t, err)
	require.Equal(t, erasuremedia.Backlog{}, b)
}

// A channel or conversation can go before the content worker reaches its file.
// The registered object must still get its obligation, once and only when free.
func TestStageAfterTheFileRowIsGone(t *testing.T) {
	remove := func(t *testing.T, f reclaimFixture) {
		_, err := f.db.Exec(`DELETE FROM channels WHERE id=(SELECT channel_id FROM messages WHERE id=$1)`, f.channelMsg)
		require.NoError(t, err)
	}
	obligations := func(t *testing.T, f reclaimFixture) (n int) {
		require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_media_reclaim_obligations WHERE operation_id=$1 AND state='pending'`, f.operationID).Scan(&n))
		return n
	}
	t.Run("registered", func(t *testing.T) {
		f := newReclaimFixture(t, true, false, false)
		remove(t, f)
		require.NoError(t, inTx(t, f.db, true, func(tx *sql.Tx) error {
			if err := f.stage(t, tx); err != nil {
				return err
			}
			return erasuremedia.StageLastLink(t.Context(), tx, f.operationID, f.event.ID, f.fileID)
		}))
		require.Equal(t, 1, obligations(t, f))
	})
	t.Run("held", func(t *testing.T) {
		f := newReclaimFixture(t, true, false, false)
		_, err := f.db.Exec(`INSERT INTO erasure_history_holds(operation_id,kind,item_id,basis,custodian,review_at) VALUES($1,'file',$2,'legal','custodian',now()+interval '1 day')`, f.operationID, f.fileID)
		require.NoError(t, err)
		remove(t, f)
		require.ErrorIs(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.stage(t, tx) }), erasuremedia.ErrHeld)
		require.Zero(t, obligations(t, f))
	})
	t.Run("never registered", func(t *testing.T) {
		f := newReclaimFixture(t, false, false, false)
		remove(t, f)
		require.ErrorIs(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.stage(t, tx) }), erasuremedia.ErrFileNotFound)
	})
}

func TestStagedGenerationCannotMoveOrChangeKind(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	f.stageAndCommit(t)
	other := uuid.New()
	_, err := f.db.Exec(`INSERT INTO media_files(id,uploader_id,file_type,media_tier,key_version,channel_id,mime_type,file_size,storage_key)
 SELECT $1,$3,file_type,media_tier,key_version,channel_id,mime_type,file_size,'attachments/other' FROM media_files WHERE id=$2`, other, f.fileID, testdb.CreateUser(t, f.db))
	require.NoError(t, err)
	_, err = f.db.Exec(`UPDATE erasure_media_generation_registry SET file_id=$1`, other)
	require.ErrorContains(t, err, "unavailable for registration")
	_, err = f.db.Exec(`UPDATE erasure_media_generation_registry SET artifact_kind='derivative',derivative_type='thumbnail'`)
	require.ErrorContains(t, err, "unavailable for registration")
}
