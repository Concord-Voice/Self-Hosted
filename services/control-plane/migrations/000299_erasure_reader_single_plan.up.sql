-- 000299: check the readers in one query. PostgreSQL plans a nested SQL function
-- again on every call, so the nested form (since 000292, last defined in 000293)
-- made each message check many times slower, also with no erasure record. The
-- rules are those of erasure_history_reader_eligible (000292) and the hold check
-- of 000293. CREATE OR REPLACE keeps the owner and the grants.
SET LOCAL lock_timeout = '3s';
CREATE OR REPLACE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog, public, pg_temp AS $$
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
            i.deny_all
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
      AND NOT EXISTS (SELECT FROM erasure_history_holds
                      WHERE kind=$1 AND item_id=$2 AND released_at IS NULL)
$$;
