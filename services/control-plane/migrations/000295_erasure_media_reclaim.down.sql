SET LOCAL lock_timeout = '3s';
LOCK TABLE erasure_media_reclaim_obligations, erasure_media_reclaim_states, erasure_media_generation_registry IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM erasure_media_reclaim_obligations)
       OR EXISTS (SELECT FROM erasure_media_reclaim_states)
       OR EXISTS (SELECT FROM erasure_media_generation_registry) THEN
        RAISE EXCEPTION 'media generation evidence requires compatible workers';
    END IF;
END $$;
DROP TRIGGER erasure_media_reclaim_deny_channel_link ON message_attachments;
DROP TRIGGER erasure_media_reclaim_deny_dm_link ON dm_message_attachments;
DROP TRIGGER erasure_media_reclaim_guard_generation_write ON erasure_media_generation_registry;
DROP TRIGGER erasure_media_reclaim_guard_file_identity_write ON media_files;
DROP TRIGGER erasure_media_reclaim_hold_fence_write ON erasure_history_holds;
DROP FUNCTION erasure_media_reclaim_deny_link();
DROP FUNCTION erasure_media_reclaim_guard_generation();
DROP FUNCTION erasure_media_reclaim_guard_file_identity();
DROP FUNCTION erasure_media_reclaim_hold_fence();
DROP TABLE IF EXISTS erasure_media_reclaim_obligations;
DROP TABLE IF EXISTS erasure_media_reclaim_states;
DROP TABLE IF EXISTS erasure_media_generation_registry;
