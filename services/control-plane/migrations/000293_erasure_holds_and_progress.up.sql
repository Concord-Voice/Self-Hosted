SET LOCAL lock_timeout = '3s';
CREATE TABLE erasure_history_holds (
    hold_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN ('channel', 'dm', 'file', 'account', 'derivative')),
    item_id UUID NOT NULL, basis TEXT NOT NULL CHECK (btrim(basis) <> ''), custodian TEXT NOT NULL CHECK (btrim(custodian) <> ''),
    review_at TIMESTAMPTZ NOT NULL, released_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX erasure_history_holds_active_item_idx ON erasure_history_holds(kind, item_id, review_at) WHERE released_at IS NULL;
CREATE INDEX erasure_history_holds_operation_idx ON erasure_history_holds(operation_id, released_at);
CREATE TABLE erasure_history_content_progress (
    operation_id UUID NOT NULL REFERENCES erasure_history_operations(operation_id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN ('channel', 'dm', 'file', 'private_retirement', 'account')),
    item_id UUID NOT NULL, completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (operation_id, kind, item_id)
);
COMMENT ON TABLE erasure_history_holds IS 'Independent scoped exceptions that defer a specific erasure obligation until review and release.';
COMMENT ON TABLE erasure_history_content_progress IS 'Idempotent per-item completion receipts for bounded content work.';

-- Keep current and historical holds out of ordinary reads. Release of one
-- exception cannot restore access if another exception is still active.
CREATE OR REPLACE FUNCTION erasure_history_can_read(TEXT,UUID,UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT erasure_history_reader_eligible($1,$2,$3)
       AND NOT EXISTS (SELECT FROM erasure_history_holds
                       WHERE kind=$1 AND item_id=$2 AND released_at IS NULL)
$$;

-- 000229 grants the runtime role all four rights by default. Holds are released,
-- never deleted, and progress is final.
DO $$
DECLARE
    rt text := 'concord_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
BEGIN
    EXECUTE format('REVOKE DELETE ON TABLE erasure_history_holds FROM %I', rt);
    EXECUTE format('REVOKE UPDATE, DELETE ON TABLE erasure_history_content_progress FROM %I', rt);
END $$;
