SET LOCAL lock_timeout = '3s';
-- squawk-ignore ban-drop-not-null
ALTER TABLE messages ALTER COLUMN user_id DROP NOT NULL,
    ADD COLUMN author_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT messages_detached_author_ck CHECK ((user_id IS NULL) = author_deleted) NOT VALID;
-- squawk-ignore ban-drop-not-null
ALTER TABLE dm_messages ALTER COLUMN user_id DROP NOT NULL,
    ADD COLUMN author_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT dm_messages_detached_author_ck CHECK ((user_id IS NULL) = author_deleted) NOT VALID;
COMMENT ON COLUMN messages.user_id IS 'Author identity; NULL only for a verified detached authored message.';
COMMENT ON COLUMN messages.author_deleted IS 'Explicit detached-author marker; true only when user_id is NULL.';
COMMENT ON COLUMN dm_messages.user_id IS 'Author identity; NULL only for a verified detached DM message.';
COMMENT ON COLUMN dm_messages.author_deleted IS 'Explicit detached-author marker; true only when user_id is NULL.';
-- squawk-ignore ban-drop-not-null
ALTER TABLE media_files ALTER COLUMN uploader_id DROP NOT NULL,
    ADD COLUMN uploader_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT media_files_detached_uploader_ck CHECK ((uploader_id IS NULL) = uploader_deleted) NOT VALID;

-- Only a reviewed, admitted item may lose attribution. There is no
-- transition out of the detached state. The guards here and in 000293 keep the
-- default firing mode on purpose: a replica-role data load copies rows that
-- these rules already accepted, and a detached row could not be inserted again.
CREATE FUNCTION erasure_history_guard_detached_message_author() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.user_id IS NOT NULL THEN
        IF TG_OP='UPDATE' AND NEW.user_id IS DISTINCT FROM OLD.user_id THEN
            RAISE EXCEPTION 'author attribution cannot be reassigned';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='INSERT' THEN
        RAISE EXCEPTION 'a new message must have an author';
    END IF;
    IF OLD.user_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM erasure_history_items i JOIN erasure_history_operations o USING(operation_id)
        WHERE i.kind=TG_ARGV[0] AND i.item_id=OLD.id AND i.authored
          AND o.subject_id=OLD.user_id AND o.state='erasure_in_progress' AND o.action='keep_eligible'
    ) THEN
        RAISE EXCEPTION 'detaching requires an admitted keep decision';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_history_guard_detached_message_author BEFORE INSERT OR UPDATE OF user_id,author_deleted
    ON messages FOR EACH ROW EXECUTE FUNCTION erasure_history_guard_detached_message_author('channel');
CREATE TRIGGER erasure_history_guard_detached_dm_author BEFORE INSERT OR UPDATE OF user_id,author_deleted
    ON dm_messages FOR EACH ROW EXECUTE FUNCTION erasure_history_guard_detached_message_author('dm');

CREATE FUNCTION erasure_history_guard_detached_uploader() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.uploader_id IS NOT NULL THEN
        IF TG_OP='UPDATE' AND OLD.uploader_id IS NULL THEN
            RAISE EXCEPTION 'a detached uploader cannot be restored';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP='INSERT' OR NEW.media_tier<>2 THEN
        RAISE EXCEPTION 'only existing encrypted attachments may lose attribution';
    END IF;
    IF OLD.uploader_id IS NOT NULL AND NOT EXISTS (
        SELECT FROM erasure_history_items i JOIN erasure_history_operations o USING(operation_id)
        WHERE i.kind='file' AND i.item_id=OLD.id AND i.authored
          AND o.subject_id=OLD.uploader_id AND o.state='erasure_in_progress'
    ) THEN
        RAISE EXCEPTION 'detaching requires an admitted file item';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER erasure_history_guard_detached_uploader BEFORE INSERT OR UPDATE OF uploader_id,uploader_deleted
    ON media_files FOR EACH ROW EXECUTE FUNCTION erasure_history_guard_detached_uploader();

-- The storage sweep must record a confirmed object deletion after the uploader
-- lost access, or the account could never be removed. Its two bookkeeping
-- columns are no history input; every other change still counts.
DROP TRIGGER erasure_history_change ON media_files;
CREATE TRIGGER erasure_history_change AFTER INSERT OR DELETE ON media_files
    FOR EACH ROW EXECUTE FUNCTION erasure_history_change('uploader_id','channel_id','conversation_id');
CREATE TRIGGER erasure_history_change_update AFTER UPDATE ON media_files FOR EACH ROW
    WHEN (to_jsonb(OLD) - '{blob_reaped_at,reap_attempts}'::text[] IS DISTINCT FROM to_jsonb(NEW) - '{blob_reaped_at,reap_attempts}'::text[])
    EXECUTE FUNCTION erasure_history_change('uploader_id','channel_id','conversation_id');

CREATE OR REPLACE FUNCTION erasure_history_departed(TEXT, UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM erasure_history_items i JOIN erasure_history_operations o USING (operation_id)
        WHERE i.kind = $1 AND i.item_id = $2 AND i.authored AND o.admitted_at IS NOT NULL
    ) OR ($1 = 'channel' AND EXISTS (SELECT 1 FROM messages WHERE id = $2 AND author_deleted))
      OR ($1 = 'dm' AND EXISTS (SELECT 1 FROM dm_messages WHERE id = $2 AND author_deleted))
      OR ($1 = 'file' AND EXISTS (SELECT 1 FROM media_files WHERE id = $2 AND uploader_deleted))
$$;
