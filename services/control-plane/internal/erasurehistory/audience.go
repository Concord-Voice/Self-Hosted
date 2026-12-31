package erasurehistory

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
)

// This first implementation rejects oversized candidates. No prefix of a
// history is ever admitted as a complete snapshot. All staging happens in
// the repeatable-read prepare transaction, before the users lock.
const maxItems = 4096
const maxGrants = 32768

// Check the actual stored representation. Authenticated identity inputs for
// message-v1 / attachment-v4 need a separately approved retention path.
// Never downgrade them to an anonymous legacy row or manufacture an ID.
func checkFormats(ctx context.Context, tx *sql.Tx, user uuid.UUID) error {
	var opaque bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM messages WHERE user_id=$1 AND e2ee_format IS NOT NULL)
 OR EXISTS(SELECT FROM dm_messages WHERE user_id=$1 AND e2ee_format IS NOT NULL)
 OR EXISTS(SELECT FROM media_files WHERE uploader_id=$1 AND media_tier=2 AND deleted_at IS NULL
  AND (e2ee_format IS NOT NULL OR key_version IS NULL))`, user).Scan(&opaque)
	if err != nil || opaque {
		return ErrUnavailable
	}
	return nil
}

const channelItems = `INSERT INTO erasure_history_items(operation_id,kind,item_id,context_id,server_id,epoch,authored)
 SELECT $1,'channel',m.id,m.channel_id,c.server_id,m.key_version,m.user_id IS NOT DISTINCT FROM $3
 FROM messages m JOIN channels c ON c.id=m.channel_id
 WHERE m.channel_id=$2 AND (m.user_id=$3 OR EXISTS (
  SELECT FROM message_attachments a JOIN media_files f ON f.id=a.file_id WHERE a.message_id=m.id AND f.uploader_id=$3))
 LIMIT $4`
const dmItems = `INSERT INTO erasure_history_items(operation_id,kind,item_id,context_id,epoch,authored)
 SELECT $1,'dm',m.id,m.conversation_id,m.key_version,m.user_id IS NOT DISTINCT FROM $3
 FROM dm_messages m WHERE m.conversation_id=$2 AND (m.user_id=$3 OR EXISTS (
  SELECT FROM dm_message_attachments a JOIN media_files f ON f.id=a.file_id WHERE a.message_id=m.id AND f.uploader_id=$3))
 LIMIT $4`

const channelAudience = `INSERT INTO erasure_history_reader_grants(operation_id,kind,item_id,viewer_id)
 SELECT i.operation_id,i.kind,i.item_id,k.user_id
 FROM erasure_history_items i JOIN messages m ON m.id=i.item_id
 JOIN channel_keys k ON k.channel_id=i.context_id AND k.key_version=i.epoch
 JOIN users u ON u.id=k.user_id AND NOT u.disabled
 WHERE i.operation_id=$1 AND i.kind='channel' AND i.context_id=$2 AND k.user_id<>$3
 AND k.user_id=ANY($4::uuid[]) AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())
 AND NOT EXISTS (SELECT FROM server_bans b WHERE b.server_id=i.server_id AND b.user_id=k.user_id)
 AND erasure_history_can_read('channel',m.id,k.user_id)
 LIMIT $5`

const dmAudience = `INSERT INTO erasure_history_reader_grants(operation_id,kind,item_id,viewer_id)
 SELECT i.operation_id,i.kind,i.item_id,k.user_id
 FROM erasure_history_items i JOIN dm_messages m ON m.id=i.item_id
 JOIN dm_channel_keys k ON k.conversation_id=i.context_id AND k.key_version=i.epoch
 JOIN dm_participants dp ON dp.conversation_id=i.context_id AND dp.user_id=k.user_id
 JOIN users u ON u.id=dp.user_id AND NOT u.disabled
 WHERE i.operation_id=$1 AND i.kind='dm' AND i.context_id=$2 AND k.user_id<>$3
 AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())
 AND NOT EXISTS (SELECT FROM dm_message_hidden_ranges hr WHERE hr.conversation_id=i.context_id AND hr.user_id=k.user_id
  AND m.created_at>=hr.hidden_from AND m.created_at<hr.hidden_to AND m.pinned_at IS NULL
  AND (hr.includes_own OR m.user_id IS DISTINCT FROM k.user_id))
 AND erasure_history_can_read('dm',m.id,k.user_id)
 LIMIT $4`

// Use file-level restrictions only on a departing uploader. An independent
// surviving link still needs a matching visible parent and original file key.
const fileItems = `INSERT INTO erasure_history_items(operation_id,kind,item_id,context_id,server_id,epoch,authored)
 SELECT $1,'file',mf.id,COALESCE(mf.channel_id,mf.conversation_id),c.server_id,mf.key_version,TRUE
 FROM media_files mf LEFT JOIN channels c ON c.id=mf.channel_id
 WHERE mf.uploader_id=$2 AND mf.media_tier=2 AND mf.deleted_at IS NULL LIMIT $3`

const fileAudience = `WITH links AS (
 SELECT 'dm' AS kind,message_id,file_id FROM dm_message_attachments
 UNION ALL SELECT 'channel',message_id,file_id FROM message_attachments
 )
 INSERT INTO erasure_history_reader_grants(operation_id,kind,item_id,viewer_id)
 SELECT DISTINCT f.operation_id,'file',f.item_id,g.viewer_id
 FROM erasure_history_items f JOIN links l ON l.file_id=f.item_id
 JOIN erasure_history_items m ON m.operation_id=f.operation_id AND m.kind=l.kind AND m.item_id=l.message_id AND m.context_id=f.context_id
 JOIN erasure_history_reader_grants g ON (g.operation_id,g.kind,g.item_id)=(m.operation_id,m.kind,m.item_id)
 JOIN erasure_history_operations o ON o.operation_id=f.operation_id
 WHERE f.operation_id=$1 AND f.kind='file' AND (NOT m.authored OR o.action='keep_eligible')
 AND ((m.kind='dm' AND EXISTS (SELECT FROM dm_channel_keys WHERE conversation_id=f.context_id AND user_id=g.viewer_id AND key_version=f.epoch))
 OR (m.kind='channel' AND EXISTS (SELECT FROM channel_keys WHERE channel_id=f.context_id AND user_id=g.viewer_id AND key_version=f.epoch)))
 AND erasure_history_can_read('file',f.item_id,g.viewer_id)
 LIMIT $2`

func stageAudience(ctx context.Context, tx *sql.Tx, id, user uuid.UUID, snap Snapshot) error {
	items, grants := int64(maxItems), int64(maxGrants)
	stage := func(budget *int64, query string, args ...any) error {
		res, err := tx.ExecContext(ctx, query, append(args, *budget+1)...)
		if err != nil {
			return dbError(err)
		}
		n, err := res.RowsAffected()
		if err != nil || n > *budget {
			return ErrUnavailable
		}
		*budget -= n
		return nil
	}
	for _, c := range snap.Contexts {
		switch c.Kind {
		case "dm":
			if err := stage(&items, dmItems, id, c.ID, user); err != nil {
				return err
			}
			if err := stage(&grants, dmAudience, id, c.ID, user); err != nil {
				return err
			}
		case "channel":
			readers, err := channelperm.HistoryReaders(ctx, tx, c.ServerID.String(), c.ID.String())
			if err != nil {
				return ErrUnavailable
			}
			if err = stage(&items, channelItems, id, c.ID, user); err != nil {
				return err
			}
			if err = stage(&grants, channelAudience, id, c.ID, user, pq.Array(readers)); err != nil {
				return err
			}
		}
	}
	if err := stage(&items, fileItems, id, user); err != nil {
		return err
	}
	return stage(&grants, fileAudience, id)
}
