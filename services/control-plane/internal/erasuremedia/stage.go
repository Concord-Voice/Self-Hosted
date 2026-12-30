// Package erasuremedia stages exact, registered media generations for durable
// erasure reclaim. It has no default backend: missing inventory is an error.
package erasuremedia

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

var (
	// ErrFileNotFound indicates the attachment no longer has an inventory source.
	ErrFileNotFound = errors.New("erasure media file not found")
	// ErrUnprovedInventory indicates missing or inconsistent generation metadata.
	ErrUnprovedInventory = errors.New("erasure media inventory is not proved")
	// ErrHeld keeps an object under an active retention hold out of the provider queue.
	ErrHeld = errors.New("erasure media reclaim is held")
	// ErrConflictingReclaim signals a different operation or an expired lease.
	ErrConflictingReclaim = errors.New("erasure media file is staged by another operation")
)

// GenerationRegistration is the provider-verified physical identity injected
// by upload/finalization inventory. StageLastLink never invents this metadata
// from a media_files row or a configured default backend.
type GenerationRegistration struct {
	FileID              uuid.UUID
	ArtifactKind        string
	DerivativeType      *string
	StorageBackend      string
	StorageNamespace    string
	StorageKey          string
	ImmutableGeneration string
	UploadID            *string
	Finalized           bool
}

// RegisterGeneration persists one provider-verified original, derivative, or
// incomplete multipart identity in the caller-owned transaction. Producers
// must register every potentially materialized generation before it can be
// reclaimed; production paths that do not do so are deliberately refused.
func RegisterGeneration(ctx context.Context, tx *sql.Tx, registration GenerationRegistration) error {
	if tx == nil {
		return errors.New("register erasure media generation: transaction is required")
	}
	if registration.FileID == uuid.Nil || registration.StorageBackend == "" ||
		registration.StorageNamespace == "" || registration.StorageKey == "" ||
		registration.ImmutableGeneration == "" {
		return fmt.Errorf("register erasure media generation: %w", ErrUnprovedInventory)
	}
	if registration.ArtifactKind != "original" && registration.ArtifactKind != "derivative" && registration.ArtifactKind != "multipart_part" {
		return fmt.Errorf("register erasure media generation: %w", ErrUnprovedInventory)
	}
	if registration.ArtifactKind == "derivative" && (registration.DerivativeType == nil || *registration.DerivativeType == "") {
		return fmt.Errorf("register erasure media generation: %w", ErrUnprovedInventory)
	}
	if registration.ArtifactKind == "multipart_part" && (registration.UploadID == nil || *registration.UploadID == "") {
		return fmt.Errorf("register erasure media generation: %w", ErrUnprovedInventory)
	}

	// clock_timestamp is assigned in SQL only for a proven finalization. A
	// multipart part remains explicitly unfinished and must be cancelled by a
	// durable obligation; nil does not mean it can be ignored.
	query := `INSERT INTO erasure_media_generation_registry (
        file_id, artifact_kind, derivative_type, storage_backend, storage_namespace,
        storage_key, immutable_generation, upload_id, finalized_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
        CASE WHEN $9 THEN clock_timestamp() ELSE NULL END)
    ON CONFLICT (file_id, immutable_generation) DO NOTHING`
	result, err := tx.ExecContext(ctx, query,
		registration.FileID, registration.ArtifactKind, registration.DerivativeType,
		registration.StorageBackend, registration.StorageNamespace, registration.StorageKey,
		registration.ImmutableGeneration, registration.UploadID, registration.Finalized,
	)
	if err != nil {
		return fmt.Errorf("register erasure media generation: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read registered erasure media generation result: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("register erasure media generation: %w", ErrConflictingReclaim)
	}
	return nil
}

// StageLastLink checks both attachment link families and all active file and
// derivative holds under the file row fence. A surviving link is a successful
// retention result: the caller may still remove its authored message. An active
// hold returns ErrHeld, also when a link survives: the caller would still detach
// the file. It rolls back, and its next pass skips the held item and records the
// restriction. A missing registration, unknown placement or mutable original is
// an error that must also roll back the detach. If the file row went with its
// channel or conversation, its registered generations are still staged, and
// ErrFileNotFound means that nothing was registered.
func StageLastLink(ctx context.Context, tx *sql.Tx, operationID, eventID, fileID uuid.UUID) error {
	if tx == nil {
		return errors.New("stage erasure media last link: transaction is required")
	}
	if operationID == uuid.Nil || eventID == uuid.Nil || fileID == uuid.Nil {
		return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
	}

	var backend sql.NullString
	var storageKey string
	err := tx.QueryRowContext(ctx, `SELECT storage_backend, storage_key
        FROM media_files WHERE id = $1 FOR UPDATE`, fileID).Scan(&backend, &storageKey)
	gone := errors.Is(err, sql.ErrNoRows)
	if err != nil && !gone {
		return fmt.Errorf("lock erasure media file: %w", err)
	}
	if !gone && (backend.String == "" || storageKey == "") {
		return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
	}

	var stagedBy uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT operation_id FROM erasure_media_reclaim_states
        WHERE file_id = $1 FOR UPDATE`, fileID).Scan(&stagedBy)
	switch {
	case err == nil:
		if stagedBy == operationID {
			return nil
		}
		return ErrConflictingReclaim
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("lock erasure media reclaim state: %w", err)
	}

	if err := refuseHeld(ctx, tx, fileID); err != nil {
		return err
	}
	linked, err := attachmentLinked(ctx, tx, fileID)
	if err != nil || linked {
		return err
	}
	if err := lockGenerations(ctx, tx, fileID, backend.String, storageKey, gone); err != nil {
		return err
	}
	return installReclaim(ctx, tx, operationID, eventID, fileID)
}

// attachmentLinked reports whether either conversation family still links the file.
func attachmentLinked(ctx context.Context, tx *sql.Tx, fileID uuid.UUID) (bool, error) {
	var linked bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
        SELECT 1 FROM message_attachments WHERE file_id = $1
        UNION ALL SELECT 1 FROM dm_message_attachments WHERE file_id = $1
    )`, fileID).Scan(&linked); err != nil {
		return false, fmt.Errorf("check erasure media references: %w", err)
	}
	return linked, nil
}

type registeredGeneration struct {
	kind      string
	backend   string
	namespace string
	key       string
	immutable string
	uploadID  sql.NullString
	finalized sql.NullTime
}

// proved reports whether the inventory row identifies one exact object of a
// known kind. Only a multipart part may be unfinished, and it needs its upload.
func (g registeredGeneration) proved() bool {
	if g.backend == "" || g.namespace == "" || g.key == "" || g.immutable == "" {
		return false
	}
	switch g.kind {
	case "original", "derivative":
		return g.finalized.Valid
	case "multipart_part":
		return g.uploadID.Valid && g.uploadID.String != ""
	default:
		return false
	}
}

// isOriginal matches the file's own object. Without its row any original counts.
func (g registeredGeneration) isOriginal(backend, storageKey string, gone bool) bool {
	return g.kind == "original" && (gone || g.backend == backend && g.key == storageKey)
}

// lockGenerations locks the file's whole inventory and refuses it unless every
// row is proved and one of them is the original that media_files names. If that
// row is gone, any proved original will do.
func lockGenerations(ctx context.Context, tx *sql.Tx, fileID uuid.UUID, backend, storageKey string, gone bool) error {
	rows, err := tx.QueryContext(ctx, `SELECT artifact_kind, storage_backend,
        storage_namespace, storage_key, immutable_generation, upload_id, finalized_at
        FROM erasure_media_generation_registry
        WHERE file_id = $1
        ORDER BY generation_id
        FOR UPDATE`, fileID)
	if err != nil {
		return fmt.Errorf("lock erasure media generation inventory: %w", err)
	}
	defer func() { _ = rows.Close() }()

	found, originalProved := false, false
	for rows.Next() {
		var g registeredGeneration
		if err := rows.Scan(&g.kind, &g.backend, &g.namespace, &g.key, &g.immutable,
			&g.uploadID, &g.finalized); err != nil {
			return fmt.Errorf("scan erasure media generation inventory: %w", err)
		}
		found = true
		if !g.proved() {
			return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
		}
		originalProved = originalProved || g.isOriginal(backend, storageKey, gone)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read erasure media generation inventory: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close erasure media generation inventory: %w", err)
	}
	if gone && !found {
		return ErrFileNotFound
	}
	if !originalProved {
		return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
	}
	return nil
}

// refuseHeld returns ErrHeld while a hold covers the file or a derivative.
func refuseHeld(ctx context.Context, tx *sql.Tx, fileID uuid.UUID) error {
	var held bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
        SELECT 1 FROM erasure_history_holds h
        WHERE h.released_at IS NULL
          AND ((h.kind = 'file' AND h.item_id = $1)
            OR (h.kind = 'derivative' AND h.item_id IN (
                SELECT generation_id FROM erasure_media_generation_registry WHERE file_id = $1
            )))
    )`, fileID).Scan(&held); err != nil {
		return fmt.Errorf("check erasure media holds: %w", err)
	}
	if held {
		return ErrHeld
	}
	return nil
}

// installReclaim fences the file and queues one obligation per generation.
func installReclaim(ctx context.Context, tx *sql.Tx, operationID, eventID, fileID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_media_reclaim_states(file_id, operation_id,event_id)
        VALUES ($1, $2,$3)`, fileID, operationID, eventID); err != nil {
		return fmt.Errorf("install erasure media reclaim fence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE erasure_media_generation_registry
        SET completion_revoked_at = clock_timestamp()
        WHERE file_id = $1`, fileID); err != nil {
		return fmt.Errorf("revoke erasure media completion authority: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_media_reclaim_obligations(operation_id, generation_id)
        SELECT $1, generation_id FROM erasure_media_generation_registry WHERE file_id = $2`, operationID, fileID); err != nil {
		return fmt.Errorf("enqueue exact erasure media generations: %w", err)
	}
	return nil
}
