SET LOCAL lock_timeout = '3s';
-- Keep the evidence check and all destructive DDL in the same transaction.
LOCK TABLE dm_conversations,
    erasure_history_operations,
    erasure_history_jobs,
    erasure_history_contexts,
    erasure_history_outbox,
    erasure_history_reader_grants IN ACCESS EXCLUSIVE MODE;

-- A rollback cannot restore the legacy NOT NULL creator contract after a
-- departed creator has been recorded. Refuse rather than discard state.
DO $$
BEGIN
    IF EXISTS (SELECT FROM erasure_history_operations) THEN
        RAISE EXCEPTION 'cannot roll back 000271 while erasure operations exist';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM dm_conversations
        WHERE created_by IS NULL
           OR creator_departed
           OR history_read_only
    ) THEN
        RAISE EXCEPTION
            'cannot roll back 000271: dm_conversations contains departed or read-only state';
    END IF;
END
$$;

ALTER TABLE dm_conversations
    DROP CONSTRAINT IF EXISTS dm_conversations_creator_departure_state_ck;

ALTER TABLE dm_conversations
    DROP COLUMN IF EXISTS history_read_only,
    DROP COLUMN IF EXISTS creator_departed,
    ALTER COLUMN created_by SET NOT NULL;

DROP TABLE IF EXISTS erasure_history_reader_grants;
DROP TABLE IF EXISTS erasure_history_outbox;
DROP TABLE IF EXISTS erasure_history_contexts;
DROP TABLE IF EXISTS erasure_history_jobs;
DROP TRIGGER IF EXISTS erasure_history_operations_immutable_trg ON erasure_history_operations;
DROP FUNCTION IF EXISTS erasure_history_guard_operation_mutation();
DROP INDEX IF EXISTS erasure_history_operations_subject_nonce_uidx;
DROP INDEX IF EXISTS erasure_history_operations_active_subject_uidx;
DROP TABLE IF EXISTS erasure_history_operations;
