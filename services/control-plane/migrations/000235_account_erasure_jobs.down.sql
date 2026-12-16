-- 000235_account_erasure_jobs.down.sql
-- Drops the account erasure job tables. Rollback refuses while any erasure is
-- pending: a job in flight holds a disabled account and the channels still to
-- fence, and dropping it would leave that account disabled and half erased.
-- Let the erasure worker finish every job, then run the down again.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_jobs         BOOLEAN;
BEGIN
    IF to_regclass(format('%I.account_erasure_jobs', migration_schema)) IS NULL
       AND to_regclass(format('%I.account_erasure_fence_progress', migration_schema)) IS NULL THEN
        RETURN;
    END IF;

    -- DROP TABLE takes ACCESS EXCLUSIVE on users and channels to remove the
    -- foreign-key triggers, so take them first, in the canonical users ->
    -- channels -> erasure job order.
    IF to_regclass(format('%I.users', migration_schema)) IS NOT NULL THEN
        EXECUTE format(
            'LOCK TABLE %I.users IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    END IF;
    IF to_regclass(format('%I.channels', migration_schema)) IS NOT NULL THEN
        EXECUTE format(
            'LOCK TABLE %I.channels IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    END IF;

    -- Lock the job tables before the emptiness test, so no job can be
    -- enqueued between the test and the drop.
    BEGIN
        EXECUTE format(
            'LOCK TABLE %I.account_erasure_jobs, %I.account_erasure_fence_progress IN ACCESS EXCLUSIVE MODE',
            migration_schema, migration_schema);
    EXCEPTION
        WHEN undefined_table THEN
            RETURN;
    END;

    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.account_erasure_jobs)',
        migration_schema)
        INTO has_jobs;
    IF has_jobs THEN
        RAISE EXCEPTION
            'cannot drop account_erasure_jobs while an account erasure is pending'
            USING ERRCODE = 'restrict_violation',
                  HINT = 'Let the erasure worker finish every pending job, then run the down again.';
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %I.account_erasure_fence_progress', migration_schema);
    EXECUTE format('DROP TABLE IF EXISTS %I.account_erasure_jobs', migration_schema);
END
$$;
