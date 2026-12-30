SET LOCAL lock_timeout = '3s';
-- Keep the evidence check and all destructive DDL in the same transaction.
LOCK TABLE dm_conversations,
    erasure_history_operations,
    erasure_history_revisions,
    erasure_history_tracking IN ACCESS EXCLUSIVE MODE;

-- Refuse downgrade while any operation or writer revision needs protection.
DO $$
BEGIN
    IF EXISTS (SELECT FROM erasure_history_operations)
        OR EXISTS (SELECT FROM erasure_history_tracking)
        OR EXISTS (SELECT FROM erasure_history_revisions)
        OR EXISTS (SELECT FROM dm_conversations WHERE creator_departed OR history_read_only) THEN
        RAISE EXCEPTION 'erasure history requires compatible writers and readers';
    END IF;
END $$;

-- Restore 273's validation state without scanning existing conversations.
-- The table stays locked throughout, and new writes still satisfy the check.
ALTER TABLE dm_conversations
    DROP CONSTRAINT dm_conversations_creator_departure_state_ck;
ALTER TABLE dm_conversations
    ADD CONSTRAINT dm_conversations_creator_departure_state_ck
        CHECK ((created_by IS NULL) = creator_departed) NOT VALID;

DROP TRIGGER erasure_history_guard_subject ON users;
DROP FUNCTION erasure_history_guard_subject();
DROP TRIGGER erasure_history_exclusion ON account_erasure_jobs;
DROP TRIGGER erasure_history_exclusion ON erasure_history_operations;
DROP FUNCTION erasure_history_exclude_other_queue();
DO $$
DECLARE
    relation_name REGCLASS;
BEGIN
    FOR relation_name IN SELECT tgrelid::regclass FROM pg_trigger
        WHERE tgname = 'erasure_history_change' AND tgfoid = 'erasure_history_change()'::regprocedure
        ORDER BY tgrelid
    LOOP
        EXECUTE format('DROP TRIGGER erasure_history_change ON %s',relation_name);
    END LOOP;
END $$;
DROP FUNCTION erasure_history_change();
DROP TABLE erasure_history_revisions;
DROP TABLE erasure_history_tracking;
