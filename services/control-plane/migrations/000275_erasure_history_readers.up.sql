SET LOCAL lock_timeout = '3s';

-- Item presence is independent of grant count. An item with no eligible
-- viewer must remain invisible. An absent viewer row is never an allow.
CREATE TABLE erasure_history_items (
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN ('channel','dm','file')),
    item_id UUID NOT NULL,
    context_id UUID NOT NULL,
    server_id UUID,
    epoch INTEGER,
    authored BOOLEAN NOT NULL,
    PRIMARY KEY (operation_id,kind,item_id)
);
CREATE INDEX erasure_history_item_lookup ON erasure_history_items(kind,item_id);
CREATE INDEX erasure_history_item_context ON erasure_history_items(context_id);
CREATE INDEX erasure_history_item_server ON erasure_history_items(server_id) WHERE server_id IS NOT NULL;

CREATE TABLE erasure_history_reader_grants (
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    kind TEXT NOT NULL,
    item_id UUID NOT NULL,
    viewer_id UUID NOT NULL,
    PRIMARY KEY (operation_id, kind, item_id, viewer_id),
    CONSTRAINT erasure_history_reader_item_fk
        FOREIGN KEY (operation_id, kind, item_id)
        REFERENCES erasure_history_items(operation_id, kind, item_id) ON DELETE CASCADE
);
COMMENT ON TABLE erasure_history_reader_grants IS 'Explicit historical reader grants for an erasure operation.';
CREATE INDEX erasure_history_grant_viewer ON erasure_history_reader_grants(viewer_id);

-- Remove historical eligibility on departure, including when a membership
-- or a wrapped key is later recreated with the same primary key.
CREATE FUNCTION erasure_history_disconnect_viewer() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER erasure_history_disconnect AFTER DELETE OR UPDATE OF user_id,server_id,joined_at ON server_members
    FOR EACH ROW EXECUTE FUNCTION erasure_history_disconnect_viewer();
CREATE TRIGGER erasure_history_disconnect AFTER DELETE OR UPDATE OF user_id,conversation_id,joined_at ON dm_participants
    FOR EACH ROW EXECUTE FUNCTION erasure_history_disconnect_viewer();
CREATE TRIGGER erasure_history_disconnect AFTER DELETE OR UPDATE OF user_id,channel_id,key_version ON channel_keys
    FOR EACH ROW EXECUTE FUNCTION erasure_history_disconnect_viewer();
CREATE TRIGGER erasure_history_disconnect AFTER DELETE OR UPDATE OF user_id,conversation_id,key_version ON dm_channel_keys
    FOR EACH ROW EXECUTE FUNCTION erasure_history_disconnect_viewer();

-- This predicate can only narrow the ordinary reader. Existing membership,
-- live permission, hide, enclosing-reference and expiry checks still apply.
CREATE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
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

CREATE FUNCTION erasure_history_departed(TEXT,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT AS $$
    SELECT EXISTS (
        SELECT FROM erasure_history_items i JOIN erasure_history_operations o USING(operation_id)
        WHERE i.kind=$1 AND i.item_id=$2 AND i.authored AND o.admitted_at IS NOT NULL
    )
$$;

CREATE FUNCTION erasure_history_discard_candidate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM erasure_history_items WHERE operation_id=OLD.operation_id;
    DELETE FROM erasure_history_contexts WHERE operation_id=OLD.operation_id;
    RETURN NULL;
END $$;
CREATE TRIGGER erasure_history_discard AFTER UPDATE OF state ON erasure_history_operations
    FOR EACH ROW WHEN (NEW.state IN ('expired','cancelled'))
    EXECUTE FUNCTION erasure_history_discard_candidate();
