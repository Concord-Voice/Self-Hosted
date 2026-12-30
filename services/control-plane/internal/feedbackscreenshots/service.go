// Package feedbackscreenshots tracks the durable lifecycle of feedback screenshot objects.
package feedbackscreenshots

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
)

const (
	// HostedRetention is how long the hosted service keeps a submitted
	// screenshot, counted from its upload, once the feedback repository holds a
	// copy.
	HostedRetention = 72 * time.Hour
	// SelfHostedLimit is how long a self-hosted instance serves and keeps a
	// submitted screenshot, counted from its submission.
	SelfHostedLimit = 45 * 24 * time.Hour
	// uncopiedRetention bounds a screenshot that never got a copy.
	uncopiedRetention = 180 * 24 * time.Hour
	// copyChecksTimeout leaves most of a pass to deletion and offload.
	copyChecksTimeout = 10 * time.Second
	// removeTimeout bounds one object deletion and removalsTimeout those of a
	// pass, so an object store that hangs cannot use up the pass.
	removeTimeout   = 5 * time.Second
	removalsTimeout = 10 * time.Second
)

const (
	reservationTTL  = 72 * time.Hour
	failedRetry     = time.Hour
	putTimeout      = 5 * time.Second
	maxSweepBatch   = 100
	maxOffloadBatch = 5
	maxPutAttempts  = 3
	maxPending      = 8
	maxPendingSize  = int64(40 << 20)
	maxUserObjects  = 128
	maxUserSize     = int64(128 << 20)
	maxGlobalObjs   = 10000
	maxGlobalSize   = int64(10 << 30)
	maxStagedSize   = int64(512 << 20)
	advisoryLockID  = int64(0x4653424c494645) // FSB(LIFE)
	storagePrefix   = "feedback-screenshots/"
	publicPrefix    = "/api/v1/media/feedback-screenshots/"
)

// Submission time. Queries that apply SubmittedLimit write out one COALESCE
// expression for it, so that each query is one literal, and
// TestSubmissionTimeIsWrittenTheSameEverywhere keeps the copies equal. Pinning sets retained_at to reservationTTL after the
// first unresolved submission, and later pins, retries and restarts leave it
// alone. Rows that migration 000177 backfilled have no submission time, so they
// count from the upload, which can only end access earlier.

var (
	// ErrQuota means the screenshot count or stored-byte allowance is exhausted.
	ErrQuota = errors.New("feedback screenshot quota exceeded")
	// ErrInvalid means the screenshot identity or lifecycle does not permit the operation.
	ErrInvalid = errors.New("invalid feedback screenshot")

	// errUntried means that the pass ran out of time before it tried
	// this object. It is not a failure.
	errUntried = errors.New("feedback screenshot not tried in this pass")
)

// ObjectPutter retains only published screenshots in the object store.
type ObjectPutter interface {
	PutObject(context.Context, string, io.Reader, int64, string) error
}

// ResolvePutter selects the backend recorded when the screenshot was staged.
type ResolvePutter func(backend *string) (ObjectPutter, error)

// DiskChecker applies the shared-disk watermark before legacy-store offload.
type DiskChecker interface{ Check() error }

// Service owns screenshot lifecycle records and quota enforcement.
type Service struct {
	db *sql.DB
	// Retention is how long after upload Sweep deletes a submitted screenshot.
	// Zero turns this rule off; see SubmittedLimit.
	Retention time.Duration
	// Copied gates that deletion: a screenshot without a copy stays, up to
	// uncopiedRetention. Nil means that nothing has a copy.
	Copied CopyChecker
	// SubmittedLimit ends access to a submitted screenshot this long after its
	// submission, and makes Sweep remove its object and then its record. Zero
	// means no such limit.
	SubmittedLimit time.Duration
	// Remove deletes an object from the backend recorded for it. Sweep needs it
	// only with a SubmittedLimit.
	Remove func(ctx context.Context, backend *string, key string) error

	lastPass time.Time // The last sweep without a new failure in this process.
}

// New creates a lifecycle service backed by PostgreSQL.
func New(db *sql.DB) *Service { return &Service{db: db} }

func rollbackScreenshotTx(tx *sql.Tx, label string, retErr *error) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		*retErr = errors.Join(*retErr, fmt.Errorf("rollback %s: %w", label, err))
	}
}

type screenshotQuotaUsage struct {
	pendingCount, userCount, globalCount          int
	pendingSize, userSize, globalSize, stagedSize int64
}

func (q screenshotQuotaUsage) exceeded(size int64) bool {
	return q.pendingCount+1 > maxPending || q.pendingSize+size > maxPendingSize ||
		q.userCount+1 > maxUserObjects || q.userSize+size > maxUserSize ||
		q.globalCount+1 > maxGlobalObjs || q.globalSize+size > maxGlobalSize ||
		q.stagedSize+size > maxStagedSize
}

func stageIdentity(userID, key, contentType string, data []byte) (uuid.UUID, uuid.UUID, error) {
	uid, err := uuid.Parse(userID)
	size := int64(len(data))
	if err != nil || uid.String() != userID || size <= 0 || size > maxPendingSize ||
		(contentType != "image/jpeg" && contentType != "image/png") {
		return uuid.Nil, uuid.Nil, ErrInvalid
	}
	objectID, err := parseStorageKey(key)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return uid, objectID, nil
}

// Stage atomically charges quota, stores pending bytes and creates Tier 1 metadata.
// No object-store write starts before a report is positively published.
func (s *Service) Stage(ctx context.Context, userID, key string, data []byte, contentType, backendID string) (fileID string, retErr error) {
	uid, objectID, err := stageIdentity(userID, key, contentType, data)
	size := int64(len(data))
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin screenshot staging: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot staging", &retErr)
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, advisoryLockID); err != nil {
		return "", fmt.Errorf("lock screenshot quota: %w", err)
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 FOR UPDATE)`, uid).Scan(&exists); err != nil {
		return "", fmt.Errorf("lock screenshot owner: %w", err)
	}
	if !exists {
		return "", ErrInvalid
	}
	var usage screenshotQuotaUsage
	err = tx.QueryRowContext(ctx, `SELECT
        count(*) FILTER (WHERE user_id=$1 AND (state='pending' OR (state='pinned' AND NOT published AND NOT retained))),
        COALESCE(sum(size_bytes) FILTER (WHERE user_id=$1 AND (state='pending' OR (state='pinned' AND NOT published AND NOT retained))),0),
        count(*) FILTER (WHERE user_id=$1),
        COALESCE(sum(size_bytes) FILTER (WHERE user_id=$1),0),
        count(*), COALESCE(sum(size_bytes),0),
        COALESCE(sum(size_bytes) FILTER (WHERE staged_data IS NOT NULL),0)
        FROM feedback_screenshot_uploads WHERE state<>'deleted'`, uid).
		Scan(&usage.pendingCount, &usage.pendingSize, &usage.userCount, &usage.userSize,
			&usage.globalCount, &usage.globalSize, &usage.stagedSize)
	if err != nil {
		return "", fmt.Errorf("read screenshot quota: %w", err)
	}
	if usage.exceeded(size) {
		return "", ErrQuota
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO feedback_screenshot_uploads
        (object_key,user_id,size_bytes,state,put_completed,staged_data,content_type,expires_at,storage_backend)
        VALUES ($1,$2,$3,'pending',FALSE,$4,$5,NOW()+$6::interval,NULLIF($7,''))`,
		objectID, uid, size, data, contentType, reservationTTL.String(), backendID)
	if err != nil {
		return "", fmt.Errorf("insert staged screenshot: %w", err)
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO media_files
        (uploader_id,file_type,media_tier,mime_type,file_size,storage_key,storage_backend)
        VALUES ($1,'photo',1,$2,$3,$4,NULLIF($5,'')) RETURNING id::text`, uid, contentType, size, key, backendID).Scan(&fileID)
	if err != nil {
		return "", fmt.Errorf("insert screenshot metadata: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return "", fmt.Errorf("commit staged screenshot: %w", err)
	}
	return fileID, nil
}

// Pin atomically preserves submitted screenshots. The random receipt binds a
// publication outcome to this specific attempt even if account erasure clears
// the nullable owner before the external provider responds.
func (s *Service) Pin(ctx context.Context, userID string, paths []string) (receipt string, retErr error) {
	uid, err := uuid.Parse(userID)
	if err != nil || uid.String() != userID {
		return "", ErrInvalid
	}
	ids, err := parsePinPaths(paths)
	if err != nil {
		return "", err
	}
	token := uuid.New()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin screenshot pin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot pin", &retErr)
	for _, id := range ids {
		if err = pinScreenshot(ctx, tx, uid, id, token); err != nil {
			return "", err
		}
	}
	if err = tx.Commit(); err != nil {
		// COMMIT may have reached PostgreSQL even when its acknowledgement did
		// not reach us. Return the receipt so the caller can release a pin that
		// was never sent to the issue provider.
		return token.String(), fmt.Errorf("commit screenshot pin: %w", err)
	}
	return token.String(), nil
}

func parsePinPaths(paths []string) ([]uuid.UUID, error) {
	if len(paths) == 0 {
		return nil, ErrInvalid
	}
	ids := make([]uuid.UUID, 0, len(paths))
	seen := make(map[uuid.UUID]struct{}, len(paths))
	for _, path := range paths {
		id, err := parsePublicPath(path)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return ids, nil
}

func pinScreenshot(ctx context.Context, tx *sql.Tx, userID, id, token uuid.UUID) error {
	var owner sql.NullString
	var state string
	var active bool
	var completed bool
	var published bool
	var retained bool
	err := tx.QueryRowContext(ctx, `SELECT user_id,state,(expires_at>NOW()),(staged_data IS NOT NULL OR put_completed),published,retained FROM feedback_screenshot_uploads WHERE object_key=$1 FOR UPDATE`, id).Scan(&owner, &state, &active, &completed, &published, &retained)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalid
	}
	if err != nil {
		return fmt.Errorf("lock screenshot for pin: %w", err)
	}
	if !owner.Valid || owner.String != userID.String() || !completed || (state != "pending" && state != "pinned") || (state == "pending" && !active) {
		return ErrInvalid
	}
	key := storageKey(id)
	var mediaExists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM media_files WHERE storage_key=$1 AND uploader_id=$2 AND media_tier=1 AND deleted_at IS NULL)`, key, userID).Scan(&mediaExists); err != nil {
		return fmt.Errorf("verify screenshot ownership: %w", err)
	}
	if !mediaExists {
		return ErrInvalid
	}
	if !published && !retained {
		if _, err = tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
			SET state='pinned',pin_attempts=pin_attempts+1,pin_tokens=array_append(pin_tokens,$2::uuid),
			retained_at=CASE WHEN state='pending' THEN NOW()+$3::interval ELSE retained_at END,
			updated_at=NOW()
			WHERE object_key=$1`, id, token, reservationTTL.String()); err != nil {
			return fmt.Errorf("pin screenshot: %w", err)
		}
	}
	return nil
}

// ConfirmPublished makes a successful report's pins permanent. A failed
// confirmation leaves its pin attempts charged, preserving the already-filed
// issue's screenshots until the outcome can be reconciled.
func (s *Service) ConfirmPublished(ctx context.Context, receipt string, paths []string) error {
	return s.finishPin(ctx, receipt, paths, true)
}

// ReleaseRejected releases only this submission's pins after an explicit
// provider rejection, or when the issue request was never sent. Concurrent submissions keep their own attempts, and a
// screenshot already confirmed in another report remains pinned.
func (s *Service) ReleaseRejected(ctx context.Context, receipt string, paths []string) error {
	return s.finishPin(ctx, receipt, paths, false)
}

func (s *Service) finishPin(ctx context.Context, receipt string, paths []string, published bool) (retErr error) {
	token, err := uuid.Parse(receipt)
	if err != nil || token.String() != receipt {
		return ErrInvalid
	}
	ids, err := parsePinPaths(paths)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin screenshot pin outcome: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot pin outcome", &retErr)
	for _, id := range ids {
		if err = finishOnePin(ctx, tx, token, id, published); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit screenshot pin outcome: %w", err)
	}
	return nil
}

func finishOnePin(ctx context.Context, tx *sql.Tx, token, id uuid.UUID, published bool) error {
	var state string
	var attempts int64
	var alreadyPublished bool
	var retained bool
	var authorized bool
	err := tx.QueryRowContext(ctx, `SELECT state,pin_attempts,published,retained,$2::uuid=ANY(pin_tokens)
		FROM feedback_screenshot_uploads WHERE object_key=$1 FOR UPDATE`, id, token).
		Scan(&state, &attempts, &alreadyPublished, &retained, &authorized)
	if err != nil {
		return fmt.Errorf("lock screenshot pin outcome: %w", err)
	}
	if state != "pinned" {
		return ErrInvalid
	}
	if alreadyPublished {
		return nil
	}
	if retained {
		if published {
			_, err = tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads SET published=TRUE,updated_at=NOW() WHERE object_key=$1`, id)
			return err
		}
		return nil
	}
	if attempts == 0 || !authorized {
		return ErrInvalid
	}
	if published {
		_, err = tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
			SET published=TRUE,pin_attempts=0,pin_tokens='{}',updated_at=NOW() WHERE object_key=$1`, id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
			SET pin_attempts=pin_attempts-1,pin_tokens=array_remove(pin_tokens,$2::uuid),
			state=CASE WHEN pin_attempts=1 THEN 'pending' ELSE 'pinned' END,
			retained_at=CASE WHEN pin_attempts=1 THEN NULL ELSE retained_at END,
			updated_at=NOW() WHERE object_key=$1`, id, token)
	}
	if err != nil {
		return fmt.Errorf("record screenshot pin outcome: %w", err)
	}
	return nil
}

// Read returns staged bytes for pending or not-yet-offloaded pinned images.
// The caller must admit a live media row before serving a remote image.
func (s *Service) Read(ctx context.Context, key string) (data []byte, contentType string, remote, allowed bool, err error) {
	id, err := parseStorageKey(key)
	if err != nil {
		return nil, "", false, false, err
	}
	var state string
	var owner sql.NullString
	var active, putCompleted, ended bool
	var mime sql.NullString
	const readSQL = `SELECT state,user_id,expires_at>NOW(),put_completed,staged_data,content_type,
            $2::float8>0 AND (fs.user_id IS NULL OR COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))<=NOW()-make_interval(secs=>$2::float8))
        FROM feedback_screenshot_uploads fs WHERE object_key=$1`
	err = s.db.QueryRowContext(ctx, readSQL, id, s.SubmittedLimit.Seconds()).
		Scan(&state, &owner, &active, &putCompleted, &data, &mime, &ended)
	if errors.Is(err, sql.ErrNoRows) {
		served := s.SubmittedLimit <= 0 // Without a record, no deadline can be checked.
		return nil, "", served, served, nil
	}
	if err != nil {
		return nil, "", false, false, fmt.Errorf("read screenshot lifecycle: %w", err)
	}
	allowed = (state == "pinned" && !ended) || (state == "pending" && owner.Valid && active)
	if !allowed {
		return nil, "", false, false, nil
	}
	if data != nil {
		return data, mime.String, false, true, nil
	}
	if putCompleted {
		return nil, "", true, true, nil
	}
	return nil, "", false, false, fmt.Errorf("screenshot %s has no readable bytes", id)
}

// Sweep claims a bounded batch of abandoned uploads and, when Retention is set,
// submitted images past it. It then removes each image's staged bytes and
// metadata atomically. Without that metadata an offloaded object is an orphan,
// which media.OrphanReaper deletes from its bucket on its next daily pass.
//
// Age counts from the older of the ledger and media_files timestamps, because
// rows that migration 000177 backfilled carry the migration time. reclaimOne
// repeats the same age test under its row lock.
//
// A submitted image without a copy in the feedback repository stays, up to
// uncopiedRetention, and is checked again when its retry lease ends. Until then
// Sweep leaves it alone while its bytes are staged: Offload shares the lease,
// and hourly checks would keep the bytes in PostgreSQL.
//
// Rows that need no copy are claimed first, then those waiting longest, so a
// backlog without copies cannot hold up the rest.
//
// With a SubmittedLimit, submitted images past it are claimed without a copy
// check. Their object, and that of a withdrawn image, is deleted before the
// row: a row whose object could not be deleted stays, unreadable, as the record
// of the unfinished work. The deleted row itself goes after another limit.
//
// Failed rows keep a retry lease so one bad deletion cannot block every later
// abandoned upload.
func (s *Service) Sweep(ctx context.Context) (deletedCount int, retErr error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin screenshot sweep claim: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot sweep claim", &retErr)
	const claimSQL = `WITH expired AS (
        SELECT object_key FROM feedback_screenshot_uploads fs
        WHERE ((state='pending' AND (expires_at<=NOW() OR user_id IS NULL))
            OR (state='pinned' AND (user_id IS NULL OR ($2::float8>0 AND LEAST(fs.created_at,
                (SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key=$4||fs.object_key::text)
                )<=NOW()-make_interval(secs=>CASE WHEN staged_data IS NULL THEN $2::float8 ELSE $5::float8 END))
                OR ($6::float8>0 AND COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))<=NOW()-make_interval(secs=>$6::float8)))))
          AND (retry_at IS NULL OR retry_at<=NOW())
        ORDER BY (state='pinned' AND user_id IS NOT NULL),retry_at NULLS FIRST,expires_at,object_key FOR UPDATE SKIP LOCKED LIMIT $1
    ) UPDATE feedback_screenshot_uploads fs
      SET retry_at=NOW()+$3::interval,updated_at=NOW()
      FROM expired WHERE fs.object_key=expired.object_key RETURNING fs.object_key`
	rows, err := tx.QueryContext(ctx, claimSQL,
		maxSweepBatch, s.Retention.Seconds(), failedRetry.String(), storagePrefix, uncopiedRetention.Seconds(), s.SubmittedLimit.Seconds())
	if err != nil {
		return 0, fmt.Errorf("claim expired screenshots: %w", err)
	}
	ids, err := readScreenshotIDs(rows, maxSweepBatch, "expired screenshots")
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit screenshot sweep claims: %w", err)
	}
	var failures []error
	checkCopy := s.Copied
	var untried []uuid.UUID
	checkCtx, cancel := context.WithTimeout(ctx, copyChecksTimeout)
	defer cancel()
	removeCtx, cancelRemovals := context.WithTimeout(ctx, removalsTimeout)
	defer cancelRemovals()
	for _, id := range ids {
		reclaimed, err := s.sweepOne(ctx, checkCtx, removeCtx, id, &checkCopy)
		if errors.Is(err, errUntried) {
			untried = append(untried, id)
		} else if err != nil {
			failures = append(failures, err)
		}
		if reclaimed {
			deletedCount++
		}
	}
	for _, id := range untried { // Rows this pass never got to go first in the next one.
		if _, releaseErr := s.db.ExecContext(ctx, `UPDATE feedback_screenshot_uploads SET retry_at=NULL WHERE object_key=$1 AND state='pinned'`, id); releaseErr != nil {
			failures = append(failures, fmt.Errorf("release untried screenshot: %w", releaseErr))
			break
		}
	}
	if s.SubmittedLimit > 0 { // Read refuses an image without a row, so the marker is not needed.
		if _, purgeErr := s.db.ExecContext(ctx, `DELETE FROM feedback_screenshot_uploads
			WHERE state='deleted' AND updated_at<=NOW()-make_interval(secs=>$1::float8)`, s.SubmittedLimit.Seconds()); purgeErr != nil {
			failures = append(failures, fmt.Errorf("purge deleted screenshot records: %w", purgeErr))
		}
	}
	return deletedCount, errors.Join(failures...)
}

// sweepOne reclaims one claimed image, or returns errUntried if the pass has no
// time left for it. A failed copy check clears *checkCopy, which ends the checks
// for this pass.
func (s *Service) sweepOne(ctx, checkCtx, removeCtx context.Context, id uuid.UUID, checkCopy *CopyChecker) (bool, error) {
	if err := s.removeObject(ctx, removeCtx, id); err != nil {
		return false, redacted{err, id}
	}
	needsCopy, err := s.needsCopy(ctx, id)
	if err != nil {
		return false, err
	}
	var checkErr error
	if needsCopy {
		if *checkCopy == nil {
			if s.Copied != nil {
				return false, errUntried
			}
			return false, nil
		}
		var copied bool
		if copied, checkErr = (*checkCopy)(checkCtx, id); checkErr != nil {
			*checkCopy = nil
		}
		if !copied {
			return false, checkErr
		}
	}
	err = s.reclaimOne(ctx, id, needsCopy)
	return err == nil, errors.Join(checkErr, err)
}

// removeObject deletes the stored object of a claimed image whose access has
// ended. It runs outside reclaimOne's transaction, so account erasure never
// waits for the object store: an image past its limit or without an owner stays
// that way, and Offload takes neither. An upload with an uncertain
// outcome counts as stored. removals bounds only the deletion, so a hung store
// cannot fail an image that has no object. media.OrphanReaper stays the backstop.
func (s *Service) removeObject(ctx, removals context.Context, id uuid.UUID) error {
	if s.SubmittedLimit <= 0 {
		return nil
	}
	var backend *string
	// A row from before migration 000184 has no backend, so use the one that
	// reads use, or the deletion could report success in another store.
	const removableSQL = `SELECT COALESCE(fs.storage_backend,(SELECT mf.storage_backend FROM media_files mf
			WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text LIMIT 1))
		FROM feedback_screenshot_uploads fs
		WHERE object_key=$1 AND state='pinned' AND (put_completed OR put_attempts>0)
		  AND (user_id IS NULL OR COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))<=NOW()-make_interval(secs=>$2::float8))`
	err := s.db.QueryRowContext(ctx, removableSQL,
		id, s.SubmittedLimit.Seconds()).Scan(&backend)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read expired screenshot object: %w", err)
	}
	if s.Remove == nil {
		return fmt.Errorf("remove expired screenshot object: %w", ErrInvalid)
	}
	if removals.Err() != nil {
		return errUntried
	}
	removeCtx, cancel := context.WithTimeout(removals, removeTimeout)
	defer cancel()
	if err = s.Remove(removeCtx, backend, storageKey(id)); err != nil {
		return fmt.Errorf("remove expired screenshot object: %w", err)
	}
	return nil
}

// Withdraw ends access to userID's screenshot at once and hands it to the next
// Sweep, ahead of any retry lease. expires_at records the time of withdrawal.
// The ledger row is locked before the metadata, in the order Sweep and Offload
// use. ErrInvalid means that userID has no such screenshot.
func (s *Service) Withdraw(ctx context.Context, userID, objectID string) (retErr error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return ErrInvalid
	}
	id, err := parsePublicPath(publicPrefix + objectID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin screenshot withdrawal: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot withdrawal", &retErr)
	result, err := tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
		SET user_id=NULL,retry_at=NULL,expires_at=NOW(),updated_at=NOW()
		WHERE object_key=$1 AND user_id=$2 AND state<>'deleted'`, id, uid)
	if err != nil {
		return fmt.Errorf("withdraw screenshot: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check screenshot withdrawal: %w", err)
	}
	if n != 1 {
		return ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM media_files WHERE storage_key=$1 AND media_tier=1`, storageKey(id)); err != nil {
		return fmt.Errorf("delete withdrawn screenshot metadata: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit screenshot withdrawal: %w", err)
	}
	return nil
}

// needsCopy reports whether a claimed row is a live user's submitted screenshot
// that is still inside uncopiedRetention. With a SubmittedLimit it is always false.
func (s *Service) needsCopy(ctx context.Context, id uuid.UUID) (needsCopy bool, err error) {
	if s.SubmittedLimit > 0 {
		return false, nil
	}
	err = s.db.QueryRowContext(ctx, `SELECT state='pinned' AND user_id IS NOT NULL
            AND LEAST(fs.created_at,
                (SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key=$3||fs.object_key::text)
                )>NOW()-make_interval(secs=>$2::float8)
        FROM feedback_screenshot_uploads fs WHERE object_key=$1`, id, uncopiedRetention.Seconds(), storagePrefix).Scan(&needsCopy)
	if err != nil {
		return false, fmt.Errorf("read screenshot copy requirement: %w", err)
	}
	return needsCopy, nil
}

// reclaimOne deletes one claimed row. copied says that the feedback repository
// has it; without that, a live user's submitted screenshot must be past
// uncopiedRetention, or past SubmittedLimit when one is set, even when the row
// was still pending at the claim.
func (s *Service) reclaimOne(ctx context.Context, id uuid.UUID, copied bool) (retErr error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin expired screenshot cleanup: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "expired screenshot cleanup", &retErr)
	var state string
	var owner sql.NullString
	var pastRetention bool
	retention := s.Retention
	if retention > 0 && !copied {
		retention = uncopiedRetention
	}
	const lockSQL = `SELECT state,user_id,
            ($2::float8>0 AND LEAST(fs.created_at,
                (SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key=$3||fs.object_key::text)
                )<=NOW()-make_interval(secs=>$2::float8))
            OR ($4::float8>0 AND COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))<=NOW()-make_interval(secs=>$4::float8))
		FROM feedback_screenshot_uploads fs WHERE object_key=$1 FOR UPDATE`
	if err = tx.QueryRowContext(ctx, lockSQL, id, retention.Seconds(), storagePrefix, s.SubmittedLimit.Seconds()).Scan(&state, &owner, &pastRetention); err != nil {
		return fmt.Errorf("lock expired screenshot cleanup: %w", err)
	}
	if state != "pending" && (state != "pinned" || (owner.Valid && !pastRetention)) {
		return ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM media_files WHERE storage_key=$1 AND media_tier=1`, storageKey(id)); err != nil {
		return fmt.Errorf("delete expired screenshot metadata: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
        SET state='deleted',user_id=NULL,staged_data=NULL,content_type=NULL,
            published=FALSE,retained=FALSE,pin_attempts=0,pin_tokens='{}',
            retained_at=NULL,retry_at=NULL,updated_at=NOW()
		WHERE object_key=$1 AND state<>'deleted'`, id)
	if err != nil {
		return fmt.Errorf("reclaim expired screenshot bytes: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check expired screenshot cleanup: %w", err)
	}
	if n != 1 {
		return ErrInvalid
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit expired screenshot cleanup: %w", err)
	}
	return nil
}

// Offload writes only permanent screenshots to their immutable key. Unresolved
// pinned submissions become permanently retained after 72 hours, allowing
// offload without falsely recording a confirmed publication.
// A failed or uncertain PUT leaves the PostgreSQL bytes readable and charged;
// attempts are durably capped because versioned stores can retain overwritten
// objects even when each retry uses identical bytes and an immutable key.
func (s *Service) Offload(ctx context.Context, resolve ResolvePutter, checker DiskChecker) (completed int, retErr error) {
	if resolve == nil || checker == nil {
		return 0, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin screenshot offload: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot offload claims", &retErr)
	if _, err = tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
		SET retained=TRUE,pin_attempts=0,pin_tokens='{}',updated_at=NOW()
		WHERE object_key IN (
			SELECT object_key FROM feedback_screenshot_uploads
			WHERE state='pinned' AND NOT published AND NOT retained AND retained_at<=NOW()
			ORDER BY retained_at,object_key FOR UPDATE SKIP LOCKED LIMIT $1
		)`, maxSweepBatch); err != nil {
		return 0, fmt.Errorf("retain unresolved screenshot submissions: %w", err)
	}
	const offloadSQL = `SELECT object_key FROM feedback_screenshot_uploads fs
		WHERE state='pinned' AND (published OR retained) AND staged_data IS NOT NULL
		  AND user_id IS NOT NULL
		  AND put_attempts<$2 AND (retry_at IS NULL OR retry_at<=NOW())
		  AND ($3::float8<=0 OR COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))>NOW()-make_interval(secs=>$3::float8))
		ORDER BY retry_at NULLS FIRST,object_key FOR UPDATE SKIP LOCKED LIMIT $1`
	rows, err := tx.QueryContext(ctx, offloadSQL, maxOffloadBatch, maxPutAttempts, s.SubmittedLimit.Seconds())
	if err != nil {
		return 0, fmt.Errorf("select screenshot offload: %w", err)
	}
	ids, err := readScreenshotIDs(rows, maxOffloadBatch, "screenshot offload")
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, err = tx.ExecContext(ctx, `UPDATE feedback_screenshot_uploads
            SET retry_at=NOW()+$2::interval,updated_at=NOW() WHERE object_key=$1`, id, failedRetry.String()); err != nil {
			return 0, fmt.Errorf("claim screenshot offload: %w", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit screenshot offload claims: %w", err)
	}
	var failures []error
	for _, id := range ids {
		written, offloadErr := s.offloadOne(ctx, id, resolve, checker)
		if offloadErr != nil {
			failures = append(failures, offloadErr)
		} else if written {
			completed++
		}
	}
	return completed, errors.Join(failures...)
}

func (s *Service) offloadOne(ctx context.Context, id uuid.UUID, resolve ResolvePutter, checker DiskChecker) (bool, error) {
	var data []byte
	var mime string
	var backend sql.NullString
	var owner sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT staged_data,content_type,storage_backend,user_id FROM feedback_screenshot_uploads
		WHERE object_key=$1 AND state='pinned' AND (published OR retained) AND staged_data IS NOT NULL`, id).Scan(&data, &mime, &backend, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("load staged screenshot: %w", err)
	}
	if !owner.Valid {
		return false, nil
	}
	var backendID *string
	if backend.Valid {
		backendID = &backend.String
	}
	putter, resolveErr := resolve(backendID)
	if resolveErr != nil || putter == nil {
		return false, fmt.Errorf("resolve screenshot offload backend: %w", errors.Join(resolveErr, ErrInvalid))
	}
	if backendID == nil {
		if err = checker.Check(); err != nil {
			return false, fmt.Errorf("check screenshot offload disk: %w", err)
		}
	}
	var chargedAttempts int
	claimErr := s.db.QueryRowContext(ctx, `UPDATE feedback_screenshot_uploads
		SET put_attempts=put_attempts+1,updated_at=NOW()
		WHERE object_key=$1 AND state='pinned' AND (published OR retained)
		  AND staged_data IS NOT NULL AND put_attempts<$2
		RETURNING put_attempts`, id, maxPutAttempts).Scan(&chargedAttempts)
	if claimErr != nil {
		return false, fmt.Errorf("charge screenshot offload attempt: %w", claimErr)
	}
	written, attempted, putErr := s.putWhileOwned(ctx, id, owner.String, data, mime, putter)
	if attempted {
		return written, putErr
	}
	// No object write occurred. Undo only this durable charge, even if erasure
	// has since tombstoned the ledger row.
	refundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	refund, refundErr := s.db.ExecContext(refundCtx, `UPDATE feedback_screenshot_uploads
		SET put_attempts=put_attempts-1,updated_at=NOW()
		WHERE object_key=$1 AND put_attempts=$2 AND NOT put_completed`, id, chargedAttempts)
	if refundErr != nil {
		return false, errors.Join(putErr, fmt.Errorf("refund unused screenshot offload attempt: %w", refundErr))
	}
	n, refundErr := refund.RowsAffected()
	if refundErr != nil || n != 1 {
		return false, errors.Join(putErr, fmt.Errorf("refund unused screenshot offload affected %d rows: %w", n, refundErr))
	}
	return false, putErr
}

// Keep the owner, ledger and media rows locked through the remote write. Erasure takes
// the owner lock first, so it either captures this object or prevents the PUT.
func (s *Service) putWhileOwned(ctx context.Context, id uuid.UUID, owner string, data []byte, mime string, putter ObjectPutter) (written bool, attempted bool, retErr error) {
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	confirmCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	// A transaction deadline must not release the owner lock during a slow PUT.
	limit := time.AfterFunc(putTimeout+5*time.Second, cancel)
	defer limit.Stop()
	tx, err := s.db.BeginTx(confirmCtx, nil)
	if err != nil {
		return false, false, fmt.Errorf("begin screenshot offload confirmation: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // The next defer reports rollback errors.
	defer rollbackScreenshotTx(tx, "screenshot offload confirmation", &retErr)
	var liveID string
	if err := tx.QueryRowContext(confirmCtx, `SELECT id FROM users WHERE id=$1 FOR SHARE`, owner).Scan(&liveID); errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	} else if err != nil {
		return false, false, fmt.Errorf("lock screenshot owner: %w", err)
	}
	const putSQL = `SELECT object_key FROM feedback_screenshot_uploads fs
		WHERE object_key=$1 AND user_id=$2 AND state='pinned' AND (published OR retained)
		  AND staged_data IS NOT NULL
		  AND ($3::float8<=0 OR COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))>NOW()-make_interval(secs=>$3::float8)) FOR UPDATE`
	if err := tx.QueryRowContext(confirmCtx, putSQL, id, owner, s.SubmittedLimit.Seconds()).Scan(&liveID); errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	} else if err != nil {
		return false, false, fmt.Errorf("lock staged screenshot: %w", err)
	}
	if err := tx.QueryRowContext(confirmCtx, `SELECT id FROM media_files
		WHERE storage_key=$1 AND uploader_id=$2 AND media_tier=1 AND deleted_at IS NULL FOR SHARE`, storageKey(id), owner).Scan(&liveID); errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	} else if err != nil {
		return false, false, fmt.Errorf("lock screenshot metadata: %w", err)
	}
	if !limit.Stop() {
		return false, false, fmt.Errorf("lock screenshot offload: %w", context.DeadlineExceeded)
	}
	putCtx, putCancel := context.WithTimeout(ctx, putTimeout)
	putErr := putter.PutObject(putCtx, storageKey(id), bytes.NewReader(data), int64(len(data)), mime)
	putCancel()
	if putErr != nil {
		return false, true, fmt.Errorf("offload screenshot: %w", redacted{putErr, id})
	}
	limit.Reset(putTimeout + 5*time.Second)
	result, err := tx.ExecContext(confirmCtx, `UPDATE feedback_screenshot_uploads
		SET put_completed=TRUE,staged_data=NULL,content_type=NULL,retry_at=NULL,updated_at=NOW()
		WHERE object_key=$1 AND user_id=$2 AND state='pinned' AND (published OR retained) AND staged_data IS NOT NULL`, id, owner)
	if err != nil {
		return false, true, fmt.Errorf("confirm screenshot offload: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return false, true, fmt.Errorf("confirm screenshot offload affected %d rows: %w", n, err)
	}
	if err := tx.Commit(); err != nil {
		return false, true, fmt.Errorf("commit screenshot offload confirmation: %w", err)
	}
	return true, true, nil
}

func readScreenshotIDs(rows *sql.Rows, capacity int, label string) (ids []uuid.UUID, retErr error) {
	defer func() {
		if err := rows.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close %s: %w", label, err))
		}
	}()
	ids = make([]uuid.UUID, 0, capacity)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan %s: %w", label, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s: %w", label, err)
	}
	return ids, nil
}

func parseStorageKey(key string) (uuid.UUID, error) {
	return parseUUIDWithPrefix(key, storagePrefix)
}
func parsePublicPath(path string) (uuid.UUID, error) {
	return parseUUIDWithPrefix(path, publicPrefix)
}

func parseUUIDWithPrefix(value, prefix string) (uuid.UUID, error) {
	if !strings.HasPrefix(value, prefix) {
		return uuid.Nil, ErrInvalid
	}
	id, err := uuid.Parse(strings.TrimPrefix(value, prefix))
	if err != nil || prefix+id.String() != value {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}
func storageKey(id uuid.UUID) string { return storagePrefix + id.String() }

// Start reclaims abandoned bytes and offloads permanent images at startup and
// each minute. The caller cancels ctx and waits with the returned function.
func (s *Service) Start(ctx context.Context, resolve ResolvePutter, checker DiskChecker, log *logger.Logger) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		var lastCappedReport time.Time
		if log != nil { // The first pass removes the backlog that this counts.
			s.reportEndedAccess(ctx, log)
		}
		for {
			s.runPass(ctx, resolve, checker, log)
			if log != nil && time.Since(lastCappedReport) >= time.Hour && ctx.Err() == nil {
				lastCappedReport = time.Now()
				s.reportCappedOffloads(ctx, log)
				s.reportUncopied(ctx, log)
				s.reportEndedAccess(ctx, log)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() { <-done }
}

func (s *Service) runPass(ctx context.Context, resolve ResolvePutter, checker DiskChecker, log *logger.Logger) {
	passCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	count, sweepErr := s.Sweep(passCtx)
	if sweepErr == nil {
		s.lastPass = time.Now().UTC()
	}
	offloaded := 0
	var offloadErr error
	if resolve != nil && checker != nil && passCtx.Err() == nil {
		offloaded, offloadErr = s.Offload(passCtx, resolve, checker)
	}
	if sweepErr != nil && ctx.Err() == nil && log != nil {
		log.Error("feedback screenshot cleanup failed", "operation", "feedback_screenshot_cleanup", "error", sweepErr)
	}
	if offloadErr != nil && ctx.Err() == nil && log != nil {
		log.Error("feedback screenshot offload failed", "operation", "feedback_screenshot_offload", "error", offloadErr)
	}
	if log != nil && (count > 0 || offloaded > 0) {
		log.Info("feedback screenshot lifecycle pass", "reaped", count, "offloaded", offloaded)
	}
}

func (s *Service) reportCappedOffloads(ctx context.Context, log *logger.Logger) {
	statusCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var capped int
	err := s.db.QueryRowContext(statusCtx, `SELECT COUNT(*) FROM feedback_screenshot_uploads
		WHERE state='pinned' AND staged_data IS NOT NULL AND put_attempts >= $1`, maxPutAttempts).Scan(&capped)
	if err != nil {
		log.Error("feedback screenshot capped-offload check failed", "error", err)
	} else if capped > 0 {
		log.Warn("feedback screenshot offload needs operator reconciliation", "capped_count", capped)
	}
}

// reportUncopied warns about screenshots kept past Retention, because the
// feedback repository has no copy or the check fails. The extra day leaves room for the retry lease.
func (s *Service) reportUncopied(ctx context.Context, log *logger.Logger) {
	if s.Retention <= 0 {
		return
	}
	statusCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var uncopied int
	err := s.db.QueryRowContext(statusCtx, `SELECT COUNT(*) FROM feedback_screenshot_uploads fs
		WHERE state='pinned' AND user_id IS NOT NULL
		  AND LEAST(fs.created_at,
		      (SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key=$2||fs.object_key::text)
		      )<=NOW()-make_interval(secs=>$1::float8)`, (s.Retention + 24*time.Hour).Seconds(), storagePrefix).Scan(&uncopied)
	if err != nil {
		log.Error("feedback screenshot copy report failed", "error", err)
	} else if uncopied > 0 {
		log.Warn("feedback screenshots are kept because no copy in the feedback repository is confirmed", "uncopied_count", uncopied)
	}
}

// reportEndedAccess counts screenshots that are no longer readable but not yet
// removed. removal_failed ones hold a retry lease, from a failed removal or a
// failed offload, and legacy_dates counts submitted rows whose deadline comes
// from the upload time.
func (s *Service) reportEndedAccess(ctx context.Context, log *logger.Logger) {
	if s.SubmittedLimit <= 0 {
		return
	}
	statusCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var overdue, failed, legacy int
	var oldest float64
	const statusSQL = `WITH live AS (
			SELECT state,retry_at,retained_at,CASE WHEN state='pending' OR user_id IS NULL THEN expires_at
				ELSE COALESCE(fs.retained_at-INTERVAL '72 hours',LEAST(fs.created_at,(SELECT min(mf.created_at) FROM media_files mf WHERE mf.storage_key='feedback-screenshots/'||fs.object_key::text)))+make_interval(secs=>$1::float8) END AS ended_at
			FROM feedback_screenshot_uploads fs WHERE state<>'deleted')
		SELECT COUNT(*) FILTER (WHERE ended_at<=NOW()),
			COUNT(*) FILTER (WHERE ended_at<=NOW() AND retry_at IS NOT NULL),
			COUNT(*) FILTER (WHERE state='pinned' AND retained_at IS NULL),
			COALESCE(EXTRACT(EPOCH FROM NOW()-MIN(ended_at) FILTER (WHERE ended_at<=NOW())),0)
		FROM live`
	err := s.db.QueryRowContext(statusCtx, statusSQL, s.SubmittedLimit.Seconds()).Scan(&overdue, &failed, &legacy, &oldest)
	if err != nil {
		log.Error("feedback screenshot removal report failed", "error", err)
		return
	}
	lastPass := "none since start"
	if !s.lastPass.IsZero() {
		lastPass = s.lastPass.Format(time.RFC3339)
	}
	report := log.Info
	if failed > 0 || oldest > (2*failedRetry).Seconds() {
		report = log.Warn
	}
	report("feedback screenshot removal status", "overdue_count", overdue, "removal_failed_count", failed,
		"oldest_overdue_hours", int(oldest/3600), "legacy_dates_count", legacy, "last_pass_without_new_failure", lastPass)
}
