-- Bind live server-voice rows to the media-plane boot that wrote them.
-- NULL preserves rows written before this migration and remains compatible
-- with the lifecycle removal rule.
SET LOCAL lock_timeout = '5s';

ALTER TABLE voice_participants ADD COLUMN media_boot_id UUID;

-- Enforce new writes immediately. Validate existing rows under a lighter lock in 000277.
ALTER TABLE voice_participants ADD CONSTRAINT voice_participants_media_boot_id_not_nil
    CHECK (media_boot_id IS NULL OR media_boot_id <> '00000000-0000-0000-0000-000000000000') NOT VALID;

-- Media boots and recording replicas are opaque process IDs, with no parent
-- table. Only channel deletion should remove the terminal record.
CREATE TABLE server_voice_room_terminals (
    channel_id UUID PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    media_boot_id UUID NOT NULL,
    recorded_by UUID NOT NULL,
    removed_count INTEGER NOT NULL CHECK (removed_count > 0),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

COMMENT ON COLUMN voice_participants.media_boot_id IS
    'Media-plane boot that last wrote this row; NULL for rows written before 000276.';
COMMENT ON TABLE server_voice_room_terminals IS
    'Last voice.room_empty that removed rows per channel, with the replica that removed them.';
