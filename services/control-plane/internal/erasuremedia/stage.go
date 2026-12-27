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

// StageLastLink checks both attachment link families and all globally-active
// file/derivative holds under the file row fence. A surviving peer link is a successful retention result: the caller may still
// remove its authored message. An active hold returns ErrHeld so the content
// worker records the restriction rather than losing the outstanding action. Missing registration, unknown placement, or a mutable original is
// an error and must roll back the caller's detach transaction.
func StageLastLink(ctx context.Context, tx *sql.Tx, operationID, eventID, fileID uuid.UUID) error {
	if tx == nil {
		return errors.New("stage erasure media last link: transaction is required")
	}
	if operationID == uuid.Nil || eventID == uuid.Nil || fileID == uuid.Nil {
		return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
	}

	var backend sql.NullString
	var storageKey string
	if err := tx.QueryRowContext(ctx, `SELECT storage_backend, storage_key
        FROM media_files WHERE id = $1 FOR UPDATE`, fileID).Scan(&backend, &storageKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFileNotFound
		}
		return fmt.Errorf("lock erasure media file: %w", err)
	}
	if !backend.Valid || backend.String == "" || storageKey == "" {
		return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
	}

	var stagedBy uuid.UUID
	err := tx.QueryRowContext(ctx, `SELECT operation_id FROM erasure_media_reclaim_states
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

	var channelLinked, dmLinked bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
        SELECT 1 FROM message_attachments WHERE file_id = $1
    )`, fileID).Scan(&channelLinked); err != nil {
		return fmt.Errorf("check channel attachment references: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
        SELECT 1 FROM dm_message_attachments WHERE file_id = $1
    )`, fileID).Scan(&dmLinked); err != nil {
		return fmt.Errorf("check dm attachment references: %w", err)
	}
	if channelLinked || dmLinked {
		return nil
	}

	rows, err := tx.QueryContext(ctx, `SELECT generation_id, artifact_kind, storage_backend,
        storage_namespace, storage_key, immutable_generation, upload_id, finalized_at
        FROM erasure_media_generation_registry
        WHERE file_id = $1
        ORDER BY generation_id
        FOR UPDATE`, fileID)
	if err != nil {
		return fmt.Errorf("lock erasure media generation inventory: %w", err)
	}
	defer func() { _ = rows.Close() }()

	type registeredGeneration struct {
		id        uuid.UUID
		kind      string
		backend   string
		namespace string
		key       string
		immutable string
		uploadID  sql.NullString
		finalized sql.NullTime
	}
	generations := make([]registeredGeneration, 0, 1)
	originalProved := false
	for rows.Next() {
		var generation registeredGeneration
		if err := rows.Scan(&generation.id, &generation.kind, &generation.backend,
			&generation.namespace, &generation.key, &generation.immutable,
			&generation.uploadID, &generation.finalized); err != nil {
			return fmt.Errorf("scan erasure media generation inventory: %w", err)
		}
		if generation.backend == "" || generation.namespace == "" || generation.key == "" || generation.immutable == "" {
			return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
		}
		switch generation.kind {
		case "original":
			if generation.finalized.Valid && generation.backend == backend.String && generation.key == storageKey {
				originalProved = true
			}
			if !generation.finalized.Valid {
				return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
			}
		case "derivative":
			if !generation.finalized.Valid {
				return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
			}
		case "multipart_part":
			if !generation.uploadID.Valid || generation.uploadID.String == "" {
				return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
			}
		default:
			return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
		}
		generations = append(generations, generation)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read erasure media generation inventory: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close erasure media generation inventory: %w", err)
	}
	if !originalProved || len(generations) == 0 {
		return fmt.Errorf("stage erasure media last link: %w", ErrUnprovedInventory)
	}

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

	if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_media_reclaim_states(file_id, operation_id,event_id)
        VALUES ($1, $2,$3)`, fileID, operationID, eventID); err != nil {
		return fmt.Errorf("install erasure media reclaim fence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE erasure_media_generation_registry
        SET completion_revoked_at = clock_timestamp()
        WHERE file_id = $1`, fileID); err != nil {
		return fmt.Errorf("revoke erasure media completion authority: %w", err)
	}
	for _, generation := range generations {
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_media_reclaim_obligations(
            operation_id, generation_id, state, next_attempt_at
        ) VALUES ($1, $2, 'pending', clock_timestamp())`, operationID, generation.id); err != nil {
			return fmt.Errorf("enqueue exact erasure media generation: %w", err)
		}
	}
	return nil
}
