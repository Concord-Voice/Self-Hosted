package messages

import (
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/lib/pq"
)

// loadAttachmentsForMessages batch-loads attachment summaries for a set of messages.
// Returns a map from message ID to its attachment summaries. Avoids N+1 queries.
func loadAttachmentsForMessages(db *sql.DB, messageIDs []string, viewerID string) (map[string][]models.AttachmentSummary, error) {
	if len(messageIDs) == 0 {
		return nil, nil
	}

	rows, err := db.Query(`
		SELECT ma.message_id, mf.id, mf.file_type, mf.mime_type, mf.file_size,
		       COALESCE(mf.uploader_id::text,''), erasure_history_departed('file', mf.id), mf.key_version, mf.channel_id, mf.conversation_id, mf.e2ee_format
		FROM message_attachments ma
		INNER JOIN media_files mf ON ma.file_id = mf.id
		WHERE ma.message_id = ANY($1::uuid[])
		  AND mf.deleted_at IS NULL
		  AND erasure_history_can_read('file', mf.id, $2::uuid)
		ORDER BY ma.message_id, ma.position
	`, pq.Array(messageIDs), viewerID)
	if err != nil {
		return nil, err
	}
	return ScanAttachmentSummaries(rows)
}

// LoadDMAttachmentsForMessagesForViewer is the reader-safe DM attachment loader.
// It preserves the existing DM helper for non-reader callers while requiring the
// item-level historical grant whenever a DM response is being constructed.
func LoadDMAttachmentsForMessagesForViewer(db *sql.DB, messageIDs []string, viewerID string) (map[string][]models.AttachmentSummary, error) {
	if len(messageIDs) == 0 {
		return nil, nil
	}

	rows, err := db.Query(`
		SELECT ma.message_id, mf.id, mf.file_type, mf.mime_type, mf.file_size,
		       COALESCE(mf.uploader_id::text,''), erasure_history_departed('file', mf.id), mf.key_version, mf.channel_id, mf.conversation_id, mf.e2ee_format
		FROM dm_message_attachments ma
		INNER JOIN media_files mf ON ma.file_id = mf.id
		WHERE ma.message_id = ANY($1::uuid[])
		  AND mf.deleted_at IS NULL
		  AND erasure_history_can_read('file', mf.id, $2::uuid)
		ORDER BY ma.message_id, ma.position
	`, pq.Array(messageIDs), viewerID)
	if err != nil {
		return nil, err
	}
	return ScanAttachmentSummaries(rows)
}

// LoadDMAttachmentsForMessages batch-loads attachment summaries for a set of DM
// messages. Returns a map from message ID to its attachment summaries. Avoids
// N+1 queries. Reader responses must use LoadDMAttachmentsForMessagesForViewer
// so item-level historical grants restrict linked files. This compatibility
// helper preserves legacy rows but denies every scoped file without a viewer.
func LoadDMAttachmentsForMessages(db *sql.DB, messageIDs []string) (map[string][]models.AttachmentSummary, error) {
	return LoadDMAttachmentsForMessagesForViewer(db, messageIDs, "00000000-0000-0000-0000-000000000000")
}

// ScanAttachmentSummaries consumes rows of
// (message_id, file ID/type/MIME/size, candidate uploader/key/scope, e2ee_format)
// and groups the
// summaries by message ID, closing rows before returning. Shared by the
// channel-message and DM loaders above, whose queries differ only by
// attachment table (message_attachments vs dm_message_attachments) — each
// keeps its SQL as a literal so no query text is ever built dynamically.
func ScanAttachmentSummaries(rows *sql.Rows) (map[string][]models.AttachmentSummary, error) {
	defer func() { _ = rows.Close() }()

	result := make(map[string][]models.AttachmentSummary)
	for rows.Next() {
		var msgID string
		var a models.AttachmentSummary
		if err := rows.Scan(
			&msgID, &a.ID, &a.FileType, &a.MimeType, &a.FileSize,
			&a.UploaderID, &a.UploaderDeleted, &a.KeyVersion, &a.ChannelID, &a.ConversationID, &a.E2EEFormat,
		); err != nil {
			return nil, err
		}
		if a.UploaderDeleted && a.E2EEFormat == nil {
			a.UploaderID = ""
		}
		result[msgID] = append(result[msgID], a)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return result, nil
}
