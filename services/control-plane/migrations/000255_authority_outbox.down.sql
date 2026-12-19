-- 000255_authority_outbox.down.sql
-- Drops the authority outbox, its index and its trigger. Rollback refuses while any request
-- is still pending: a pending row is a signed request the authority may not
-- have received, and dropping it would lose the only copy of its bytes. Let
-- the worker resolve every row, then run the down again. Resolved rows
-- (committed, refused, rejected, conflict) are history and are dropped.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_pending      BOOLEAN;
BEGIN
    IF to_regclass(format('%I.authority_outbox', migration_schema)) IS NULL THEN
        RETURN;
    END IF;

    -- Lock before the emptiness test so a concurrent insert cannot commit
    -- between the check and the DROP.
    BEGIN
        EXECUTE format(
            'LOCK TABLE %I.authority_outbox IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    EXCEPTION
        WHEN undefined_table THEN
            RETURN;
    END;

    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.authority_outbox WHERE state = %L)',
        migration_schema, 'pending')
        INTO has_pending;
    IF has_pending THEN
        RAISE EXCEPTION
            'cannot drop authority_outbox while signed requests to the account authority are pending'
            USING ERRCODE = 'restrict_violation';
    END IF;

    -- The trigger, the index and the grants go with the table.
    EXECUTE format('DROP TRIGGER IF EXISTS trg_authority_outbox_resolved_is_final ON %I.authority_outbox',
                   migration_schema);
    EXECUTE format('DROP INDEX IF EXISTS %I.idx_authority_outbox_pending_next_attempt', migration_schema);
    EXECUTE format('DROP TABLE IF EXISTS %I.authority_outbox', migration_schema);
END
$$;

-- The trigger function goes after the table, named through the same schema.
-- A refusal above aborts the whole file first, so the function is dropped
-- only together with the table.
DO $$
BEGIN
    EXECUTE format('DROP FUNCTION IF EXISTS %I.authority_outbox_resolved_is_final()', current_schema());
END
$$;
