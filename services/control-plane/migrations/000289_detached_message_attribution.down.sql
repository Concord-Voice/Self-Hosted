SET LOCAL lock_timeout = '3s';
LOCK TABLE messages, dm_messages, media_files IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM messages WHERE user_id IS NULL OR author_deleted)
       OR EXISTS (SELECT FROM dm_messages WHERE user_id IS NULL OR author_deleted)
       OR EXISTS (SELECT FROM media_files WHERE uploader_id IS NULL OR uploader_deleted) THEN
        RAISE EXCEPTION 'detached authors require compatible readers';
    END IF;
END $$;

DROP TRIGGER erasure_history_guard_detached_message_author ON messages;
DROP TRIGGER erasure_history_guard_detached_dm_author ON dm_messages;
DROP FUNCTION erasure_history_guard_detached_message_author();
CREATE OR REPLACE FUNCTION erasure_history_departed(TEXT, UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT AS $$
    SELECT EXISTS (
        SELECT FROM erasure_history_items i JOIN erasure_history_operations o USING(operation_id)
        WHERE i.kind=$1 AND i.item_id=$2 AND i.authored AND o.admitted_at IS NOT NULL
    )
$$;
ALTER TABLE messages
    ALTER COLUMN user_id SET NOT NULL,
    DROP CONSTRAINT messages_detached_author_ck,
    DROP COLUMN author_deleted;
ALTER TABLE dm_messages
    ALTER COLUMN user_id SET NOT NULL,
    DROP CONSTRAINT dm_messages_detached_author_ck,
    DROP COLUMN author_deleted;
COMMENT ON COLUMN messages.user_id IS NULL;
COMMENT ON COLUMN dm_messages.user_id IS NULL;
DROP TRIGGER erasure_history_guard_detached_uploader ON media_files;
DROP FUNCTION erasure_history_guard_detached_uploader();
DROP TRIGGER erasure_history_change_update ON media_files;
DROP TRIGGER erasure_history_change ON media_files;
CREATE TRIGGER erasure_history_change AFTER INSERT OR UPDATE OR DELETE ON media_files
    FOR EACH ROW EXECUTE FUNCTION erasure_history_change('uploader_id','channel_id','conversation_id');
ALTER TABLE media_files
    ALTER COLUMN uploader_id SET NOT NULL,
    DROP CONSTRAINT media_files_detached_uploader_ck,
    DROP COLUMN uploader_deleted;
