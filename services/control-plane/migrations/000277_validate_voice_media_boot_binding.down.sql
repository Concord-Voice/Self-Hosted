-- Restore the original write-time enforcement without scanning the table.
SET LOCAL lock_timeout = '5s';

ALTER TABLE voice_participants
    DROP CONSTRAINT voice_participants_media_boot_id_not_nil,
    ADD CONSTRAINT voice_participants_media_boot_id_not_nil
        CHECK (media_boot_id IS NULL OR media_boot_id <> '00000000-0000-0000-0000-000000000000') NOT VALID;
