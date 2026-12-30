SET LOCAL lock_timeout = '3s';
LOCK TABLE erasure_history_item_audience_viewers, erasure_history_item_audience_limits IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM erasure_history_item_audience_limits)
        OR EXISTS (SELECT 1 FROM erasure_history_item_audience_viewers) THEN
        RAISE EXCEPTION 'cannot roll back 000291 while item audience restrictions are protected';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION erasure_history_disconnect_viewer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM erasure_history_reader_grants WHERE viewer_id=OLD.user_id) THEN
        RETURN NULL;
    END IF;
    IF TG_TABLE_NAME='server_members' THEN
        DELETE FROM erasure_history_reader_grants g USING erasure_history_items i
        WHERE (i.operation_id,i.kind,i.item_id)=(g.operation_id,g.kind,g.item_id)
            AND g.viewer_id=OLD.user_id AND i.server_id=OLD.server_id;
    ELSIF TG_TABLE_NAME='dm_participants' THEN
        DELETE FROM erasure_history_reader_grants g USING erasure_history_items i
        WHERE (i.operation_id,i.kind,i.item_id)=(g.operation_id,g.kind,g.item_id)
            AND g.viewer_id=OLD.user_id AND i.context_id=OLD.conversation_id AND i.server_id IS NULL;
    ELSIF TG_TABLE_NAME='channel_keys' THEN
        DELETE FROM erasure_history_reader_grants g USING erasure_history_items i
        WHERE (i.operation_id,i.kind,i.item_id)=(g.operation_id,g.kind,g.item_id)
            AND g.viewer_id=OLD.user_id AND i.context_id=OLD.channel_id AND i.epoch=OLD.key_version;
    ELSE
        DELETE FROM erasure_history_reader_grants g USING erasure_history_items i
        WHERE (i.operation_id,i.kind,i.item_id)=(g.operation_id,g.kind,g.item_id)
            AND g.viewer_id=OLD.user_id AND i.context_id=OLD.conversation_id AND i.epoch=OLD.key_version;
    END IF;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT AS $$
    SELECT NOT EXISTS (
        SELECT FROM erasure_history_items i
        JOIN erasure_history_operations o USING(operation_id)
        WHERE i.kind=$1 AND i.item_id=$2 AND o.admitted_at IS NOT NULL
          AND ((i.authored AND i.kind<>'file' AND o.action='purge_authored')
            OR (i.kind='channel' AND NOT EXISTS (
                SELECT FROM messages m WHERE m.id=i.item_id AND m.channel_id=i.context_id
                  AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())))
            OR (i.kind='dm' AND NOT EXISTS (
                SELECT FROM dm_messages m WHERE m.id=i.item_id AND m.conversation_id=i.context_id
                  AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())))
            OR NOT EXISTS (SELECT FROM erasure_history_reader_grants g
                WHERE (g.operation_id,g.kind,g.item_id)=(i.operation_id,i.kind,i.item_id) AND g.viewer_id=$3))
    )
$$;
DROP FUNCTION erasure_history_reader_eligible(TEXT,UUID,UUID);

DROP TABLE IF EXISTS erasure_history_item_audience_viewers;
DROP TABLE IF EXISTS erasure_history_item_audience_limits;
