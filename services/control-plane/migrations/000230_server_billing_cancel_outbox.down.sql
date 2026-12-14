-- 000230_server_billing_cancel_outbox.down.sql
-- Guarded down for 000230 (matches 000182_billing_erasure_outbox.down.sql).
-- Refuses while any pending cancellation obligation exists.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_pending      BOOLEAN;
BEGIN
    IF to_regclass(format('%I.server_billing_cancel_outbox', migration_schema)) IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        EXECUTE format(
            'LOCK TABLE %I.server_billing_cancel_outbox IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    EXCEPTION
        WHEN undefined_table THEN
            RETURN;
    END;

    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.server_billing_cancel_outbox)',
        migration_schema)
        INTO has_pending;
    IF has_pending THEN
        RAISE EXCEPTION
            'cannot drop server_billing_cancel_outbox while server subscription cancellation obligations are pending'
            USING ERRCODE = 'restrict_violation';
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %I.server_billing_cancel_outbox', migration_schema);
END
$$;
