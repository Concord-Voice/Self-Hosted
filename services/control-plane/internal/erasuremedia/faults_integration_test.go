package erasuremedia_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasuremedia"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f reclaimFixture) register(ctx context.Context, tx *sql.Tx, change func(*erasuremedia.GenerationRegistration)) error {
	r := erasuremedia.GenerationRegistration{
		FileID: f.fileID, ArtifactKind: "original", StorageBackend: "r2-test", StorageNamespace: "bucket-a",
		StorageKey: "attachments/" + f.fileID.String(), ImmutableGeneration: "provider-version-1", Finalized: true,
	}
	if change != nil {
		change(&r)
	}
	return erasuremedia.RegisterGeneration(ctx, tx, r)
}

func inTx(t *testing.T, db *sql.DB, commit bool, work func(*sql.Tx) error) error {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	if err = work(tx); err != nil || !commit {
		return err
	}
	return tx.Commit()
}

func (f reclaimFixture) stageAndCommit(t *testing.T) {
	t.Helper()
	require.NoError(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.stage(t, tx) }))
}

func (f reclaimFixture) reclaimState(t *testing.T) string {
	t.Helper()
	var digest string
	require.NoError(t, f.db.QueryRow(`SELECT md5(COALESCE(string_agg(r, '|' ORDER BY r),'')) FROM (
 SELECT 'generation'||x::text r FROM erasure_media_generation_registry x
 UNION ALL SELECT 'state'||x::text FROM erasure_media_reclaim_states x
 UNION ALL SELECT 'obligation'||x::text FROM erasure_media_reclaim_obligations x
 UNION ALL SELECT 'mutation'||x::text FROM erasure_history_mutations x) rows`).Scan(&digest))
	return digest
}

func TestRegisterGenerationRefusesUnprovedIdentity(t *testing.T) {
	empty := ""
	f := newReclaimFixture(t, false, false, false)
	for name, change := range map[string]func(*erasuremedia.GenerationRegistration){
		"no file":           func(r *erasuremedia.GenerationRegistration) { r.FileID = uuid.Nil },
		"no backend":        func(r *erasuremedia.GenerationRegistration) { r.StorageBackend = "" },
		"no namespace":      func(r *erasuremedia.GenerationRegistration) { r.StorageNamespace = "" },
		"no key":            func(r *erasuremedia.GenerationRegistration) { r.StorageKey = "" },
		"no version":        func(r *erasuremedia.GenerationRegistration) { r.ImmutableGeneration = "" },
		"unknown kind":      func(r *erasuremedia.GenerationRegistration) { r.ArtifactKind = "copy" },
		"untyped thumbnail": func(r *erasuremedia.GenerationRegistration) { r.ArtifactKind, r.DerivativeType = "derivative", &empty },
		"upload without id": func(r *erasuremedia.GenerationRegistration) { r.ArtifactKind, r.UploadID = "multipart_part", nil },
	} {
		t.Run(name, func(t *testing.T) {
			err := inTx(t, f.db, true, func(tx *sql.Tx) error { return f.register(t.Context(), tx, change) })
			require.ErrorIs(t, err, erasuremedia.ErrUnprovedInventory)
		})
	}
	require.Error(t, f.register(t.Context(), nil, nil))
	require.NoError(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.register(t.Context(), tx, nil) }))
	require.ErrorIs(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.register(t.Context(), tx, nil) }), erasuremedia.ErrConflictingReclaim)
}

// An object is staged only when every registered generation is accounted for.
func TestStageLastLinkRefusesIncompleteInventory(t *testing.T) {
	upload, thumb := "upload-1", "thumbnail"
	for name, change := range map[string]func(*erasuremedia.GenerationRegistration){
		"unfinished original": func(r *erasuremedia.GenerationRegistration) { r.Finalized = false },
		"unfinished thumbnail": func(r *erasuremedia.GenerationRegistration) {
			r.ArtifactKind, r.DerivativeType, r.Finalized = "derivative", &thumb, false
		},
		"original stored elsewhere": func(r *erasuremedia.GenerationRegistration) { r.StorageBackend = "other" },
		"upload without original": func(r *erasuremedia.GenerationRegistration) {
			r.ArtifactKind, r.UploadID, r.Finalized = "multipart_part", &upload, false
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReclaimFixture(t, false, false, false)
			require.NoError(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.register(t.Context(), tx, change) }))
			before := f.reclaimState(t)
			require.ErrorIs(t, inTx(t, f.db, true, func(tx *sql.Tx) error { return f.stage(t, tx) }), erasuremedia.ErrUnprovedInventory)
			require.Equal(t, before, f.reclaimState(t))
		})
	}
	t.Run("missing or unplaced file", func(t *testing.T) {
		f := newReclaimFixture(t, true, false, false)
		stage := func(op, event, file uuid.UUID) error {
			return inTx(t, f.db, false, func(tx *sql.Tx) error {
				return erasuremedia.StageLastLink(t.Context(), tx, op, event, file)
			})
		}
		require.Error(t, erasuremedia.StageLastLink(t.Context(), nil, f.operationID, f.event.ID, f.fileID))
		require.ErrorIs(t, stage(uuid.Nil, f.event.ID, f.fileID), erasuremedia.ErrUnprovedInventory)
		require.ErrorIs(t, stage(f.operationID, f.event.ID, uuid.New()), erasuremedia.ErrFileNotFound)
		unplaced := uuid.New()
		_, err := f.db.Exec(`INSERT INTO media_files(id,uploader_id,file_type,media_tier,key_version,channel_id,mime_type,file_size,storage_key)
 SELECT $1,$2,file_type,media_tier,key_version,channel_id,mime_type,file_size,'attachments/unplaced' FROM media_files WHERE id=$3`,
			unplaced, testdb.CreateUser(t, f.db), f.fileID)
		require.NoError(t, err)
		require.ErrorIs(t, stage(f.operationID, f.event.ID, unplaced), erasuremedia.ErrUnprovedInventory)
	})
}

func TestStageAndClaimSurviveAFaultAtEveryStatement(t *testing.T) {
	f := newReclaimFixture(t, false, false, false)
	hook, faulty := stmthook.Open(t)
	state := func() string { return f.reclaimState(t) }
	swept := stmthook.SweepFaults(t, hook, state, func() error {
		return inTx(t, faulty, true, func(tx *sql.Tx) error { return f.register(t.Context(), tx, nil) })
	})
	assert.Equal(t, 1, swept)
	swept = stmthook.SweepFaults(t, hook, state, func() error {
		return inTx(t, faulty, true, func(tx *sql.Tx) error {
			if err := f.event.Record(t.Context(), tx); err != nil {
				return err
			}
			return erasuremedia.StageLastLink(t.Context(), tx, f.operationID, f.event.ID, f.fileID)
		})
	})
	assert.Equal(t, 10, swept)
	restage := func(op uuid.UUID) error {
		return inTx(t, f.db, false, func(tx *sql.Tx) error {
			return erasuremedia.StageLastLink(t.Context(), tx, op, f.event.ID, f.fileID)
		})
	}
	require.NoError(t, restage(f.operationID), "the same operation may repeat its staging")
	require.ErrorIs(t, restage(uuid.New()), erasuremedia.ErrConflictingReclaim)

	worker := erasuremedia.NewWorker(faulty, f.journal)
	claim := func() error {
		_, err := worker.Claim(t.Context(), uuid.New(), 1)
		return err
	}
	before := state()
	hook.ArmCommit(false, errors.New("connection lost"))
	require.Error(t, claim())
	require.Equal(t, before, state())
	assert.Equal(t, 1, stmthook.SweepFaults(t, hook, state, claim))
}

func TestWorkerRefusesMissingDependencies(t *testing.T) {
	var none *erasuremedia.Worker
	_, err := none.Claim(t.Context(), uuid.New(), 1)
	require.Error(t, err)
	_, err = none.RecheckLease(t.Context(), erasuremedia.Lease{})
	require.Error(t, err)
	_, err = none.Backlog(t.Context())
	require.Error(t, err)
	require.ErrorIs(t, none.ProcessLease(t.Context(), erasuremedia.Lease{}, &fixtureStore{}), erasurejournal.ErrCoverage)

	f := newReclaimFixture(t, true, false, false)
	f.stageAndCommit(t)
	worker := erasuremedia.NewWorker(f.db, f.journal)
	_, err = worker.Claim(t.Context(), uuid.Nil, 1)
	require.Error(t, err)
	leases, err := worker.Claim(t.Context(), uuid.New(), 1)
	require.NoError(t, err)
	require.Len(t, leases, 1)
	_, err = worker.RecheckLease(t.Context(), leases[0])
	require.ErrorIs(t, err, erasuremedia.ErrConflictingReclaim, "a lease with no journaled intent authorizes nothing")
	unknown := leases[0]
	unknown.OperationID = uuid.New()
	require.ErrorIs(t, worker.ProcessLease(t.Context(), unknown, &fixtureStore{}), erasurejournal.ErrCoverage)
}

// scriptedStore answers each provider call from fixed results.
type scriptedStore struct {
	fail             error
	absent           bool
	deleted, aborted int
}

func (s *scriptedStore) DeleteGeneration(context.Context, erasuremedia.Generation) error {
	s.deleted++
	return s.fail
}
func (s *scriptedStore) AbortMultipart(context.Context, erasuremedia.Generation) error {
	s.aborted++
	return s.fail
}
func (s *scriptedStore) GenerationAbsent(context.Context, erasuremedia.Generation) (bool, error) {
	return s.absent, nil
}

// Each statement of a disposal is failed in turn, with a fresh lease after
// every failure. No failure may record the object as gone, and no failure may
// leave the obligation unable to finish.
func TestProcessLeaseSurvivesAFaultAtEveryStatement(t *testing.T) {
	for _, tc := range []struct {
		name, final string
		store       scriptedStore
	}{
		{"object removed", "deleted", scriptedStore{absent: true}},
		{"provider refuses", "retry", scriptedStore{fail: errors.New("provider unavailable")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReclaimFixture(t, true, false, false)
			f.stageAndCommit(t)
			hook, faulty := stmthook.Open(t)
			worker := erasuremedia.NewWorker(faulty, f.journal)
			obligation := func() (state string) {
				require.NoError(t, f.db.QueryRow(`SELECT state FROM erasure_media_reclaim_obligations`).Scan(&state))
				return state
			}
			for n := 1; ; n++ {
				require.Less(t, n, 60, "the disposal never finished")
				_, err := f.db.Exec(`UPDATE erasure_media_reclaim_obligations SET next_attempt_at=now(),
 lease_until=CASE WHEN lease_until IS NULL THEN NULL ELSE clock_timestamp()-interval '1 second' END`)
				require.NoError(t, err)
				leases, err := worker.Claim(t.Context(), uuid.New(), 1)
				require.NoError(t, err)
				require.Len(t, leases, 1)
				hook.ArmNth(n)
				err = worker.ProcessLease(t.Context(), leases[0], &tc.store)
				hook.ArmNth(0)
				if err == nil {
					assert.Greater(t, n, 15, "the sweep missed statements")
					break
				}
				require.ErrorIs(t, errors.Join(err, stmthook.ErrInjected), stmthook.ErrInjected)
				require.NotEqual(t, tc.final, obligation(), "statement %d failed but its outcome was recorded", n)
			}
			require.Equal(t, tc.final, obligation())
			b, err := worker.Backlog(t.Context())
			require.NoError(t, err)
			if tc.final == "retry" {
				require.EqualValues(t, 1, b.ProviderFailures)
			} else {
				require.Equal(t, erasuremedia.Backlog{}, b)
			}
		})
	}
}

// A lost commit reply cannot authorize provider work.
func TestProcessLeaseLostCommitReplySendsNothing(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	f.stageAndCommit(t)
	hook, faulty := stmthook.Open(t)
	worker := erasuremedia.NewWorker(faulty, f.journal)
	leases, err := worker.Claim(t.Context(), uuid.New(), 1)
	require.NoError(t, err)
	store := &scriptedStore{absent: true}
	hook.ArmCommit(true, errors.New("connection lost"))
	require.Error(t, worker.ProcessLease(t.Context(), leases[0], store))
	require.Zero(t, store.deleted)
	hook.ArmCommit(false, errors.New("connection lost"))
	_, err = worker.RecheckLease(t.Context(), leases[0])
	require.Error(t, err)
	safe, err := worker.RecheckLease(t.Context(), leases[0])
	require.NoError(t, err)
	require.True(t, safe)
}

// Every registered generation is reclaimed by its own kind of request, and a
// file that regains a reference is left alone.
func TestProcessLeaseHandlesDerivativesUploadsAndRegainedReferences(t *testing.T) {
	f := newReclaimFixture(t, true, false, false)
	upload, thumb := "upload-1", "thumbnail"
	require.NoError(t, inTx(t, f.db, true, func(tx *sql.Tx) error {
		return errors.Join(
			f.register(t.Context(), tx, func(r *erasuremedia.GenerationRegistration) {
				r.ArtifactKind, r.DerivativeType, r.StorageKey, r.ImmutableGeneration = "derivative", &thumb, "thumb", "thumb-1"
			}),
			f.register(t.Context(), tx, func(r *erasuremedia.GenerationRegistration) {
				r.ArtifactKind, r.UploadID, r.StorageKey, r.ImmutableGeneration, r.Finalized = "multipart_part", &upload, "part", "part-1", false
			}))
	}))
	f.stageAndCommit(t)
	hook, faulty := stmthook.Open(t)
	worker := erasuremedia.NewWorker(faulty, f.journal)
	leases, err := worker.Claim(t.Context(), uuid.New(), 5)
	require.NoError(t, err)
	require.Len(t, leases, 3)

	store := &scriptedStore{absent: true}
	hook.ArmRowValue(`UNION ALL SELECT 1 FROM dm_message_attachments`, 0, true)
	require.NoError(t, worker.ProcessLease(t.Context(), leases[0], store))
	require.Zero(t, store.deleted+store.aborted, "a referenced object must not reach the provider")
	b, err := worker.Backlog(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 1, b.Restricted)

	_, err = f.db.Exec(`UPDATE erasure_media_reclaim_obligations SET next_attempt_at=now() WHERE state='retry'`)
	require.NoError(t, err)
	again, err := worker.Claim(t.Context(), uuid.New(), 5)
	require.NoError(t, err)
	require.Len(t, again, 1)
	for _, lease := range append(again, leases[1:]...) {
		require.NoError(t, worker.ProcessLease(t.Context(), lease, store))
	}
	require.Equal(t, 2, store.deleted)
	require.Equal(t, 1, store.aborted)
	b, err = worker.Backlog(t.Context())
	require.NoError(t, err)
	require.Equal(t, erasuremedia.Backlog{}, b)
}
