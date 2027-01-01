-- 000299 down: restore the nested form of 000293.
SET LOCAL lock_timeout = '3s';
CREATE OR REPLACE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT erasure_history_reader_eligible($1,$2,$3)
       AND NOT EXISTS (SELECT FROM erasure_history_holds
                       WHERE kind=$1 AND item_id=$2 AND released_at IS NULL)
$$;
