-- 000214_billing_grace_settlements.down.sql
-- Guarded down for 000214 (000182 shape, schema-aware).
--
-- A decided row records what was done at Stripe (an invoice voided, a credit
-- note issued, a subscription cancelled), or a decision still to be carried
-- out. Refuses while any row has decision exit, void_post_grace or
-- prorate_annual, or any decided row is not completed. Undecided rows and
-- completed 'none' rows are dropped: a re-up re-runs the backfill and new
-- events re-enqueue. The ACCESS EXCLUSIVE lock is taken BEFORE the check, so a
-- decision that commits while this file waits for the lock is seen.
--
-- Recovery after a refused down: golang-migrate records the TARGET version as
-- dirty before it runs this file, while the file's implicit transaction rolled
-- back and the schema is still at 214. Confirm the table exists, then
-- `force 214` and boot. Never force the previous version. See
-- .claude/rules/domains/migrations.md.
DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_decided BOOLEAN;
BEGIN
    IF to_regclass(format('%I.billing_grace_settlements', migration_schema)) IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        EXECUTE format(
            'LOCK TABLE %I.billing_grace_settlements IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    EXCEPTION
        WHEN undefined_table THEN
            RETURN;
    END;

    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.billing_grace_settlements
                         WHERE decision IN (''exit'', ''void_post_grace'', ''prorate_annual'')
                            OR (decision IS NOT NULL AND completed_at IS NULL))',
        migration_schema)
        INTO has_decided;
    IF has_decided THEN
        RAISE EXCEPTION
            'cannot drop billing_grace_settlements while recorded settlement decisions exist'
            USING ERRCODE = 'restrict_violation';
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %I.billing_grace_settlements', migration_schema);
END
$$;
