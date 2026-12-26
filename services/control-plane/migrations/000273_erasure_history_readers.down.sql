SET LOCAL lock_timeout = '3s';
-- Keep the evidence check and all destructive DDL in the same transaction.
LOCK TABLE dm_conversations,
    erasure_history_operations,
    erasure_history_revisions,
    erasure_history_tracking,
    erasure_history_reader_grants,
    erasure_history_items IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM erasure_history_operations) OR EXISTS (SELECT FROM erasure_history_tracking)
        OR EXISTS (SELECT FROM erasure_history_revisions)
        OR EXISTS (SELECT FROM dm_conversations WHERE creator_departed OR history_read_only) THEN
        RAISE EXCEPTION 'erasure history needs compatible readers';
    END IF;
END $$;
DROP TRIGGER erasure_history_discard ON erasure_history_operations;
DROP FUNCTION erasure_history_discard_candidate();
DROP FUNCTION erasure_history_departed(TEXT,UUID);
DROP FUNCTION erasure_history_can_read(TEXT,UUID,UUID);
DROP TRIGGER erasure_history_disconnect ON dm_channel_keys;
DROP TRIGGER erasure_history_disconnect ON channel_keys;
DROP TRIGGER erasure_history_disconnect ON dm_participants;
DROP TRIGGER erasure_history_disconnect ON server_members;
DROP FUNCTION erasure_history_disconnect_viewer();
DROP INDEX erasure_history_grant_viewer;
ALTER TABLE erasure_history_reader_grants DROP CONSTRAINT erasure_history_reader_item_fk;
DROP TABLE erasure_history_items;
