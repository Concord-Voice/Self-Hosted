SET LOCAL lock_timeout = '3s';
LOCK TABLE erasure_history_content_progress, erasure_history_holds IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM erasure_history_holds) OR EXISTS (SELECT 1 FROM erasure_history_content_progress) THEN
        RAISE EXCEPTION 'cannot roll back 000291 while erasure holds or progress exist';
    END IF;
END $$;
CREATE OR REPLACE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT erasure_history_reader_eligible($1,$2,$3)
$$;
DROP TABLE IF EXISTS erasure_history_content_progress;
DROP INDEX IF EXISTS erasure_history_holds_operation_idx;
DROP INDEX IF EXISTS erasure_history_holds_active_item_idx;
DROP TABLE IF EXISTS erasure_history_holds;
