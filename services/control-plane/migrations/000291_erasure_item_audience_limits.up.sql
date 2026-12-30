SET LOCAL lock_timeout = '3s';
CREATE TABLE erasure_history_item_audience_limits (
    audience_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind TEXT NOT NULL CHECK (kind IN ('channel', 'dm', 'file', 'derivative')),
    item_id UUID NOT NULL, context_id UUID NOT NULL, server_id UUID, epoch BIGINT,
    deny_all BOOLEAN NOT NULL DEFAULT FALSE, expires_at TIMESTAMPTZ, compacted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE (kind, item_id),
    CHECK (expires_at IS NULL OR expires_at > created_at),
    CHECK (compacted_at IS NULL OR compacted_at >= created_at)
);
CREATE TABLE erasure_history_item_audience_viewers (
    audience_id UUID NOT NULL REFERENCES erasure_history_item_audience_limits(audience_id) ON DELETE CASCADE,
    viewer_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (audience_id, viewer_id)
);
CREATE INDEX erasure_history_item_audience_context_idx ON erasure_history_item_audience_limits(context_id, kind, item_id);
CREATE INDEX erasure_history_item_audience_viewer_idx ON erasure_history_item_audience_viewers(viewer_id, audience_id);
COMMENT ON TABLE erasure_history_item_audience_limits IS 'Author-independent item-scoped historical read restrictions retained after operation evidence compaction.';
COMMENT ON COLUMN erasure_history_item_audience_limits.deny_all IS 'Explicit empty audience; denial does not depend on child rows.';
COMMENT ON COLUMN erasure_history_item_audience_limits.compacted_at IS 'Time restriction was detached from operation grants after coverage was verified.';
COMMENT ON TABLE erasure_history_item_audience_viewers IS 'Only viewers in this set may pass the independent item audience restriction.';

-- Existing triggers must revoke both representations in the same transaction.
CREATE OR REPLACE FUNCTION erasure_history_disconnect_viewer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM erasure_history_item_audience_viewers WHERE viewer_id=OLD.user_id) THEN
        IF TG_TABLE_NAME='server_members' THEN
            DELETE FROM erasure_history_item_audience_viewers g USING erasure_history_item_audience_limits i
            WHERE i.audience_id=g.audience_id
                AND g.viewer_id=OLD.user_id AND i.server_id=OLD.server_id;
        ELSIF TG_TABLE_NAME='dm_participants' THEN
            DELETE FROM erasure_history_item_audience_viewers g USING erasure_history_item_audience_limits i
            WHERE i.audience_id=g.audience_id
                AND g.viewer_id=OLD.user_id AND i.context_id=OLD.conversation_id AND i.server_id IS NULL;
        ELSIF TG_TABLE_NAME='channel_keys' THEN
            DELETE FROM erasure_history_item_audience_viewers g USING erasure_history_item_audience_limits i
            WHERE i.audience_id=g.audience_id
                AND g.viewer_id=OLD.user_id AND i.context_id=OLD.channel_id AND i.epoch=OLD.key_version;
        ELSE
            DELETE FROM erasure_history_item_audience_viewers g USING erasure_history_item_audience_limits i
            WHERE i.audience_id=g.audience_id
                AND g.viewer_id=OLD.user_id AND i.context_id=OLD.conversation_id AND i.epoch=OLD.key_version;
        END IF;
    END IF;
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

-- During compaction a reader must pass both sets of restrictions.
CREATE FUNCTION erasure_history_reader_eligible(TEXT,UUID,UUID) RETURNS BOOLEAN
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
    ) AND NOT EXISTS (
        SELECT FROM erasure_history_item_audience_limits i
        WHERE i.kind=$1 AND i.item_id=$2 AND (
            i.deny_all OR i.expires_at <= statement_timestamp()
            OR NOT EXISTS (SELECT FROM erasure_history_item_audience_viewers v
                           WHERE v.audience_id=i.audience_id AND v.viewer_id=$3)
            OR (i.kind='channel' AND NOT EXISTS (
                SELECT FROM messages m WHERE m.id=i.item_id AND m.channel_id=i.context_id
                  AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())))
            OR (i.kind='dm' AND NOT EXISTS (
                SELECT FROM dm_messages m WHERE m.id=i.item_id AND m.conversation_id=i.context_id
                  AND (m.expires_at IS NULL OR m.expires_at>statement_timestamp())))
        )
    )
$$;

-- Keep the reader function identity stable as holds are installed or removed.
CREATE OR REPLACE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT AS $$
    SELECT erasure_history_reader_eligible($1,$2,$3)
$$;
