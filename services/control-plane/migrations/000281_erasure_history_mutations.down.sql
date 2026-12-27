SET LOCAL lock_timeout = '3s';
LOCK TABLE erasure_history_mutations IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM erasure_history_mutations) THEN
        RAISE EXCEPTION 'cannot roll back 000281 while mutation evidence exists';
    END IF;
END $$;
DROP INDEX IF EXISTS erasure_history_mutations_operation_revision_idx;
DROP TABLE IF EXISTS erasure_history_mutations;
