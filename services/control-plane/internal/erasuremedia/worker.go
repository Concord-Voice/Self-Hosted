package erasuremedia

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/google/uuid"
)

const (
	defaultLeaseDuration = 30 * time.Second
	retryDelay           = time.Minute
)

var errReferenceOrHold = errors.New("erasure media generation regained a reference or hold")

// Generation identifies an immutable provider object or multipart upload.
type Generation struct {
	GenerationID        uuid.UUID
	FileID              uuid.UUID
	ArtifactKind        string
	StorageBackend      string
	StorageNamespace    string
	StorageKey          string
	ImmutableGeneration string
	UploadID            *string
}

// Lease binds an obligation to one worker attempt and immutable generation.
type Lease struct {
	ObligationID uuid.UUID
	OperationID  uuid.UUID
	Owner        uuid.UUID
	Token        int64
	Until        time.Time
	Generation   Generation
}

// GenerationStore must verify the requested version independently of delete success.
type GenerationStore interface {
	DeleteGeneration(context.Context, Generation) error
	AbortMultipart(context.Context, Generation) error
	GenerationAbsent(context.Context, Generation) (bool, error)
}

// Worker discovers durable obligations after wakeup loss. Journal reservations
// and provider calls deliberately happen outside SQL transactions.
type Worker struct {
	journal       *erasurejournal.Journal
	db            *sql.DB
	leaseDuration time.Duration
	retryDelay    time.Duration
}

// NewWorker binds a journal to a database without starting a scheduler.
func NewWorker(db *sql.DB, journal *erasurejournal.Journal) *Worker {
	return &Worker{db: db, journal: journal, leaseDuration: defaultLeaseDuration, retryDelay: retryDelay}
}

// Claim leases due or expired obligations without authorizing provider work.
func (w *Worker) Claim(ctx context.Context, owner uuid.UUID, limit int) (leases []Lease, returnErr error) {
	if w == nil || w.db == nil {
		return nil, errors.New("claim erasure media obligations: database is unavailable")
	}
	if owner == uuid.Nil || limit < 1 {
		return nil, errors.New("claim erasure media obligations: invalid claim")
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin erasure media claim: %w", err)
	}
	defer func() {
		if returnErr == nil {
			return
		}
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("rollback erasure media claim: %w", rollbackErr))
		}
	}()
	rows, err := tx.QueryContext(ctx, `WITH due AS (
        SELECT obligation_id FROM erasure_media_reclaim_obligations
        WHERE (state IN ('pending', 'retry') AND next_attempt_at <= statement_timestamp())
           OR (state IN ('leased','deleting') AND lease_until <= statement_timestamp())
        ORDER BY next_attempt_at, obligation_id LIMIT $1 FOR UPDATE SKIP LOCKED
    ), claimed AS (
        UPDATE erasure_media_reclaim_obligations o
        SET state='leased', lease_owner=$2, lease_token=o.lease_token+1,
            lease_until=clock_timestamp()+make_interval(secs => $3), attempts=o.attempts+1
        FROM due WHERE o.obligation_id=due.obligation_id
        RETURNING o.obligation_id,o.operation_id,o.lease_token,o.lease_until,o.generation_id
    )
    SELECT c.obligation_id,c.operation_id,c.lease_token,c.lease_until,
        g.generation_id,g.file_id,g.artifact_kind,g.storage_backend,g.storage_namespace,
        g.storage_key,g.immutable_generation,g.upload_id
    FROM claimed c JOIN erasure_media_generation_registry g ON g.generation_id=c.generation_id
    ORDER BY c.obligation_id`, limit, owner, int(w.leaseDuration.Seconds()))
	if err != nil {
		return nil, fmt.Errorf("claim erasure media obligations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var lease Lease
		var uploadID sql.NullString
		if err := rows.Scan(&lease.ObligationID, &lease.OperationID, &lease.Token, &lease.Until,
			&lease.Generation.GenerationID, &lease.Generation.FileID, &lease.Generation.ArtifactKind,
			&lease.Generation.StorageBackend, &lease.Generation.StorageNamespace,
			&lease.Generation.StorageKey, &lease.Generation.ImmutableGeneration, &uploadID); err != nil {
			return nil, fmt.Errorf("scan erasure media claim: %w", err)
		}
		lease.Owner = owner
		if uploadID.Valid {
			value := uploadID.String
			lease.Generation.UploadID = &value
		}
		leases = append(leases, lease)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read erasure media claim: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close erasure media claim: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit erasure media claim: %w", err)
	}
	return leases, nil
}

// RecheckLease holds the object fence only for database checks. It never
// performs a provider or independent-journal call while locks are held.
func (w *Worker) RecheckLease(ctx context.Context, lease Lease) (safe bool, returnErr error) {
	if w == nil || w.db == nil {
		return false, errors.New("recheck erasure media lease: database is unavailable")
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin erasure media recheck: %w", err)
	}
	defer func() {
		if returnErr == nil {
			return
		}
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("rollback erasure media recheck: %w", rollbackErr))
		}
	}()
	if err := w.lockExactLease(ctx, tx, lease, "deleting"); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if commitErr := tx.Commit(); commitErr != nil {
				return false, fmt.Errorf("commit stale erasure media recheck: %w", commitErr)
			}
			return false, ErrConflictingReclaim
		}
		return false, fmt.Errorf("lock exact erasure media lease: %w", err)
	}
	var linked, held bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
        SELECT 1 FROM message_attachments WHERE file_id=$1
        UNION ALL SELECT 1 FROM dm_message_attachments WHERE file_id=$1
    )`, lease.Generation.FileID).Scan(&linked); err != nil {
		return false, fmt.Errorf("recheck erasure media references: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
        SELECT 1 FROM erasure_history_holds h WHERE h.released_at IS NULL
        AND ((h.kind='file' AND h.item_id=$1) OR (h.kind='derivative' AND h.item_id=$2))
    )`, lease.Generation.FileID, lease.Generation.GenerationID).Scan(&held); err != nil {
		return false, fmt.Errorf("recheck erasure media holds: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit erasure media recheck: %w", err)
	}
	if linked || held {
		return false, errReferenceOrHold
	}
	return true, nil
}

// ProcessLease journals a single disposal attempt and its observed result.
func (w *Worker) ProcessLease(ctx context.Context, lease Lease, store GenerationStore) error {
	if w == nil || w.db == nil || w.journal == nil || store == nil {
		return erasurejournal.ErrCoverage
	}
	staging, err := w.verifyStaging(ctx, lease)
	if err != nil {
		return err
	}
	// This reservation is the durable intent for a particular immutable
	// obligation + lease token, before an irreversible provider request.
	if err := w.journalTransition(ctx, lease, staging, "deleting", ""); err != nil {
		return err
	}
	safe, err := w.RecheckLease(ctx, lease)
	if err != nil {
		if errors.Is(err, errReferenceOrHold) {
			return w.transitionRetry(ctx, lease, staging, "reference_or_hold")
		}
		return err
	}
	if !safe {
		return ErrConflictingReclaim
	}
	if lease.Generation.ArtifactKind == "multipart_part" {
		err = store.AbortMultipart(ctx, lease.Generation)
	} else {
		err = store.DeleteGeneration(ctx, lease.Generation)
	}
	if err != nil {
		return w.transitionRetry(ctx, lease, staging, "provider")
	}
	absent, err := store.GenerationAbsent(ctx, lease.Generation)
	if err != nil || !absent {
		return w.transitionRetry(ctx, lease, staging, "absence_unproved")
	}
	return w.journalTransition(ctx, lease, staging, "absent", "")
}

func (w *Worker) transitionRetry(ctx context.Context, lease Lease, staging erasurejournal.Event, failureClass string) error {
	return w.journalTransition(ctx, lease, staging, "retry", failureClass)
}

// journalTransition reserves before taking a SQL lock, records its intent and
// the matching fenced state transition in one SQL transaction, then verifies
// the independent committed outcome after that transaction commits.
func (w *Worker) journalTransition(ctx context.Context, lease Lease, staging erasurejournal.Event, transition, failureClass string) error {
	expectedState := "deleting"
	if transition == "deleting" {
		expectedState = "leased"
	}
	if err := w.leaseCurrent(ctx, lease, expectedState); err != nil {
		return err
	}
	previous, err := w.latestRevision(ctx, lease.OperationID, staging)
	if err != nil {
		return err
	}
	event, err := w.journal.ReserveDisposal(ctx, lease.OperationID, staging.Action, previous,
		lease.ObligationID, lease.Token, transition)
	if err != nil {
		return fmt.Errorf("reserve erasure media %s intent: %w", transition, err)
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin erasure media %s transition: %w", transition, err)
	}
	defer w.journal.Rollback(ctx, tx, event)
	if err := w.lockExactLease(ctx, tx, lease, expectedState); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflictingReclaim
		}
		return fmt.Errorf("lock erasure media %s transition: %w", transition, err)
	}
	switch transition {
	case "deleting":
		// A duplicate invocation of this same lease cannot start another
		// provider attempt. A lost reply needs a new, higher lease token.
		result, err := tx.ExecContext(ctx, `UPDATE erasure_media_reclaim_obligations
            SET state='deleting' WHERE obligation_id=$1 AND lease_owner=$2 AND lease_token=$3
              AND state='leased' AND lease_until>clock_timestamp()`, lease.ObligationID, lease.Owner, lease.Token)
		if err != nil {
			return fmt.Errorf("begin erasure media attempt: %w", err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrConflictingReclaim
		}
	case "retry":
		result, err := tx.ExecContext(ctx, `UPDATE erasure_media_reclaim_obligations
            SET state='retry',lease_owner=NULL,lease_until=NULL,
                next_attempt_at=clock_timestamp()+make_interval(secs => $4),last_failure_class=$5
            WHERE obligation_id=$1 AND lease_owner=$2 AND lease_token=$3 AND state='deleting'`,
			lease.ObligationID, lease.Owner, lease.Token, int(w.retryDelay.Seconds()), failureClass)
		if err != nil {
			return fmt.Errorf("schedule erasure media retry: %w", err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrConflictingReclaim
		}
	case "absent":
		result, err := tx.ExecContext(ctx, `UPDATE erasure_media_reclaim_obligations
            SET state='deleted',completed_at=clock_timestamp(),lease_owner=NULL,lease_until=NULL,last_failure_class=NULL
            WHERE obligation_id=$1 AND lease_owner=$2 AND lease_token=$3 AND state='deleting'
              AND lease_until>clock_timestamp()`, lease.ObligationID, lease.Owner, lease.Token)
		if err != nil {
			return fmt.Errorf("acknowledge erasure media absence: %w", err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrConflictingReclaim
		}
	default:
		return erasurejournal.ErrCoverage
	}
	if err := event.Record(ctx, tx); err != nil {
		return fmt.Errorf("record erasure media %s transition: %w", transition, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit erasure media %s transition: %w", transition, err)
	}
	if err := w.journal.Committed(ctx, event); err != nil {
		return fmt.Errorf("verify erasure media %s transition: %w", transition, err)
	}
	return nil
}

func (w *Worker) latestRevision(ctx context.Context, operation uuid.UUID, staging erasurejournal.Event) (int64, error) {
	var revision int64
	err := w.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0)
        FROM erasure_history_mutations WHERE operation_id=$1 AND deployment_id=$2 AND generation=$3`,
		operation, staging.Deployment, staging.Generation).Scan(&revision)
	if err != nil || revision < staging.Revision {
		return 0, erasurejournal.ErrCoverage
	}
	return revision, nil
}

func (w *Worker) lockExactLease(ctx context.Context, tx *sql.Tx, lease Lease, state string) error {
	var fileID uuid.UUID
	err := tx.QueryRowContext(ctx, `SELECT g.file_id
        FROM erasure_media_reclaim_obligations o
        JOIN erasure_media_generation_registry g ON g.generation_id=o.generation_id
        JOIN erasure_media_reclaim_states r ON r.file_id=g.file_id AND r.operation_id=o.operation_id
        WHERE o.obligation_id=$1 AND o.lease_owner=$2 AND o.lease_token=$3 AND o.state=$13
          AND o.lease_until>clock_timestamp() AND o.operation_id=$4 AND g.generation_id=$5
          AND g.file_id=$6 AND g.artifact_kind=$7 AND g.storage_backend=$8 AND g.storage_namespace=$9
          AND g.storage_key=$10 AND g.immutable_generation=$11 AND g.upload_id IS NOT DISTINCT FROM $12::text
          AND g.completion_revoked_at IS NOT NULL
        FOR UPDATE OF o,g,r`, lease.ObligationID, lease.Owner, lease.Token, lease.OperationID,
		lease.Generation.GenerationID, lease.Generation.FileID, lease.Generation.ArtifactKind,
		lease.Generation.StorageBackend, lease.Generation.StorageNamespace, lease.Generation.StorageKey,
		lease.Generation.ImmutableGeneration, lease.Generation.UploadID, state).Scan(&fileID)
	if err != nil {
		return err
	}
	var locked uuid.UUID
	return tx.QueryRowContext(ctx, `SELECT id FROM media_files WHERE id=$1 FOR UPDATE`, fileID).Scan(&locked)
}

func (w *Worker) verifyStaging(ctx context.Context, lease Lease) (erasurejournal.Event, error) {
	if w == nil || w.db == nil || w.journal == nil {
		return erasurejournal.Event{}, erasurejournal.ErrCoverage
	}
	var event erasurejournal.Event
	err := w.db.QueryRowContext(ctx, `SELECT m.event_id,m.operation_id,m.deployment_id,m.generation,m.revision,m.kind,o.action,
        (SELECT MAX(prior.revision) FROM erasure_history_mutations prior WHERE prior.operation_id=m.operation_id
          AND prior.deployment_id=m.deployment_id AND prior.generation=m.generation AND prior.revision<m.revision)
        FROM erasure_media_reclaim_states r JOIN erasure_history_mutations m USING(operation_id,event_id)
        JOIN erasure_history_operations o USING(operation_id)
        WHERE r.file_id=$1 AND r.operation_id=$2 AND m.kind='content' AND o.admitted_at IS NOT NULL`,
		lease.Generation.FileID, lease.OperationID).Scan(&event.ID, &event.OperationID, &event.Deployment,
		&event.Generation, &event.Revision, &event.Kind, &event.Action, &event.Previous)
	if err != nil {
		return erasurejournal.Event{}, erasurejournal.ErrCoverage
	}
	if err := w.journal.Committed(ctx, event); err != nil {
		return erasurejournal.Event{}, err
	}
	return event, nil
}

// Backlog contains aggregate counts and the age of pending cleanup work.
type Backlog struct {
	Pending, Retry, InFlight                      int64
	Oldest                                        *time.Time
	ProviderFailures, UnprovedAbsence, Restricted int64
}

// Backlog reports pending work without including provider keys or account IDs.
func (w *Worker) Backlog(ctx context.Context) (Backlog, error) {
	var b Backlog
	if w == nil || w.db == nil {
		return b, ErrUnprovedInventory
	}
	err := w.db.QueryRowContext(ctx, `SELECT
        COUNT(*) FILTER(WHERE state='pending'),COUNT(*) FILTER(WHERE state='retry'),COUNT(*) FILTER(WHERE state IN ('leased','deleting')),MIN(created_at),
        COUNT(*) FILTER(WHERE last_failure_class='provider'),COUNT(*) FILTER(WHERE last_failure_class='absence_unproved'),COUNT(*) FILTER(WHERE last_failure_class='reference_or_hold')
        FROM erasure_media_reclaim_obligations WHERE state IN ('pending','retry','leased','deleting')`).
		Scan(&b.Pending, &b.Retry, &b.InFlight, &b.Oldest, &b.ProviderFailures, &b.UnprovedAbsence, &b.Restricted)
	return b, err
}

// leaseCurrent is intentionally a non-locking preflight. It prevents obvious
// stale/replaced leases from reserving a journal event; the locked transition
// check remains authoritative after the independent reservation.
func (w *Worker) leaseCurrent(ctx context.Context, lease Lease, state string) error {
	var current bool
	err := w.db.QueryRowContext(ctx, `SELECT EXISTS(
        SELECT 1 FROM erasure_media_reclaim_obligations o
        JOIN erasure_media_generation_registry g ON g.generation_id=o.generation_id
        JOIN erasure_media_reclaim_states r ON r.file_id=g.file_id AND r.operation_id=o.operation_id
        WHERE o.obligation_id=$1 AND o.lease_owner=$2 AND o.lease_token=$3 AND o.state=$13
          AND o.lease_until>clock_timestamp() AND o.operation_id=$4 AND g.generation_id=$5
          AND g.file_id=$6 AND g.artifact_kind=$7 AND g.storage_backend=$8 AND g.storage_namespace=$9
          AND g.storage_key=$10 AND g.immutable_generation=$11 AND g.upload_id IS NOT DISTINCT FROM $12::text
          AND g.completion_revoked_at IS NOT NULL
    )`, lease.ObligationID, lease.Owner, lease.Token, lease.OperationID,
		lease.Generation.GenerationID, lease.Generation.FileID, lease.Generation.ArtifactKind,
		lease.Generation.StorageBackend, lease.Generation.StorageNamespace, lease.Generation.StorageKey,
		lease.Generation.ImmutableGeneration, lease.Generation.UploadID, state).Scan(&current)
	if err != nil {
		return fmt.Errorf("check erasure media lease before journaling: %w", err)
	}
	if !current {
		return ErrConflictingReclaim
	}
	return nil
}
