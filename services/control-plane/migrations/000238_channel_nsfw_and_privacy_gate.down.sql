SET LOCAL lock_timeout = '3s';

LOCK TABLE privacy_settings, channels IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'privacy_settings' AND column_name = 'nsfw_access_enabled'
    ) THEN
        IF EXISTS (SELECT 1 FROM privacy_settings WHERE nsfw_access_enabled = TRUE) THEN
            RAISE EXCEPTION 'cannot roll back 000237_channel_nsfw_and_privacy_gate: privacy_settings.nsfw_access_enabled contains enabled rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'channels' AND column_name = 'is_nsfw'
    ) THEN
        IF EXISTS (SELECT 1 FROM channels WHERE is_nsfw = TRUE) THEN
            RAISE EXCEPTION 'cannot roll back 000237_channel_nsfw_and_privacy_gate: channels.is_nsfw contains enabled rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
END $$;

ALTER TABLE channels DROP COLUMN IF EXISTS is_nsfw;
ALTER TABLE privacy_settings DROP COLUMN IF EXISTS nsfw_access_enabled;
