package erasurehistory

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasuremedia"
	"github.com/google/uuid"
)

// The parent FK removes only its attachment links and reactions. Channel
// replies lose the target via ON DELETE SET NULL. Independent posts and
// quotes remain untouched. The entire transaction rolls back if a last
// reference cannot be reconciled to a known storage generation.
func applyMessageContent(ctx context.Context, tx *sql.Tx, op, eventID, subject uuid.UUID, action Action, w contentWork) error {
	lock := `SELECT user_id,channel_id,e2ee_format IS NULL FROM messages WHERE id=$1 FOR UPDATE`
	detach := `UPDATE messages SET user_id=NULL, author_deleted=TRUE,
 pinned_by=CASE WHEN pinned_by=$2 THEN NULL ELSE pinned_by END WHERE id=$1 AND user_id=$2`
	links := `SELECT file_id FROM message_attachments WHERE message_id=$1 ORDER BY file_id FOR UPDATE`
	purge := `DELETE FROM messages WHERE id = $1 AND user_id=$2`
	if w.kind == "dm" {
		lock = `SELECT user_id,conversation_id,e2ee_format IS NULL FROM dm_messages WHERE id=$1 FOR UPDATE`
		detach = `UPDATE dm_messages SET user_id=NULL, author_deleted=TRUE,
 pinned_by=CASE WHEN pinned_by=$2 THEN NULL ELSE pinned_by END WHERE id=$1 AND user_id=$2`
		links = `SELECT file_id FROM dm_message_attachments WHERE message_id=$1 ORDER BY file_id FOR UPDATE`
		purge = `DELETE FROM dm_messages WHERE id = $1 AND user_id=$2`
	}
	var author uuid.NullUUID
	var room uuid.UUID
	var detachable bool
	err := tx.QueryRowContext(ctx, lock, w.itemID).Scan(&author, &room, &detachable)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	if room != w.contextID || w.authored != (author.Valid && author.UUID == subject) {
		return ErrConflict
	}
	if !w.authored {
		return nil
	}
	// A hold can commit after the work was chosen, but not after this row lock.
	var held bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM erasure_history_holds
 WHERE kind=$1 AND item_id=$2 AND released_at IS NULL)`, w.kind, w.itemID).Scan(&held); err != nil {
		return ErrUnavailable
	}
	if held {
		return erasuremedia.ErrHeld
	}
	if action == KeepEligible {
		if !detachable {
			return ErrConflict
		}
		return changeOne(ctx, tx, detach, w.itemID, subject)
	}
	if action != PurgeAuthored {
		return ErrConflict
	}
	files, err := messageFiles(ctx, tx, links, w.itemID)
	if err != nil {
		return err
	}
	if err = changeOne(ctx, tx, purge, w.itemID, subject); err != nil {
		return err
	}
	for _, file := range files {
		if err = erasuremedia.StageLastLink(ctx, tx, op, eventID, file); err != nil {
			return err
		}
	}
	return nil
}

func messageFiles(ctx context.Context, tx *sql.Tx, query string, id uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, query, id)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = rows.Close() }()
	var files []uuid.UUID
	for rows.Next() {
		var file uuid.UUID
		if err = rows.Scan(&file); err != nil {
			return nil, ErrUnavailable
		}
		files = append(files, file)
	}
	return files, rows.Err()
}

func applyFileContent(ctx context.Context, tx *sql.Tx, op, eventID, subject uuid.UUID, w contentWork) error {
	if !w.authored {
		return ErrConflict
	}
	// Deleting its channel or conversation can remove the file row first. Then
	// only the registered generations are left to reclaim.
	var file uuid.UUID
	err := tx.QueryRowContext(ctx, `SELECT id FROM media_files WHERE id=$1 FOR UPDATE`, w.itemID).Scan(&file)
	if errors.Is(err, sql.ErrNoRows) {
		if err = erasuremedia.StageLastLink(ctx, tx, op, eventID, w.itemID); errors.Is(err, erasuremedia.ErrFileNotFound) {
			return nil
		}
		return err
	}
	if err != nil {
		return ErrUnavailable
	}
	// Surviving attachments must stay in their original context and retain
	// the exact ciphertext. Formats authenticated against an identity stay blocked.
	if err = changeOne(ctx, tx, `UPDATE media_files SET uploader_id=NULL,uploader_deleted=TRUE
 WHERE id=$1 AND uploader_id=$2 AND media_tier=2 AND COALESCE(channel_id,conversation_id)=$3
 AND e2ee_format IS NULL AND key_version IS NOT NULL`, w.itemID, subject, w.contextID); err != nil {
		return err
	}
	return erasuremedia.StageLastLink(ctx, tx, op, eventID, w.itemID)
}

// Retire only the expressly reviewed personal DM. A new participant or an
// unprocessed post must never disappear via the context FK. A file row may go
// once its object is staged here or its earlier deletion was confirmed.
func applyPrivateRetirement(ctx context.Context, tx *sql.Tx, op, subject uuid.UUID, w contentWork) error {
	var locked uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT id FROM dm_conversations
 WHERE id=$1 AND created_by=$2 AND is_personal AND NOT is_group FOR UPDATE`, w.contextID, subject).Scan(&locked); err != nil {
		return ErrConflict
	}
	return changeOne(ctx, tx, `DELETE FROM dm_conversations WHERE id = $1
 AND created_by=$2 AND is_personal AND NOT is_group
 AND EXISTS(SELECT FROM erasure_history_outbox WHERE operation_id=$3 AND event='private_retirement' AND event_key=$1::uuid::text)
 AND EXISTS(SELECT FROM dm_participants WHERE conversation_id=$1 AND user_id=$2)
 AND NOT EXISTS(SELECT FROM dm_participants WHERE conversation_id=$1 AND user_id<>$2)
 AND NOT EXISTS(SELECT FROM dm_messages WHERE conversation_id=$1)
 AND NOT EXISTS(SELECT FROM media_files f WHERE f.conversation_id=$1
  AND (f.deleted_at IS NULL OR f.blob_reaped_at IS NULL)
  AND NOT EXISTS(SELECT FROM erasure_media_reclaim_states r WHERE r.file_id=f.id AND r.operation_id=$3))`, w.contextID, subject, op)
}
