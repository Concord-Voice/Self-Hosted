-- A separate transaction releases 000271's exclusive lock before the scan.
SET LOCAL lock_timeout = '5s';

ALTER TABLE voice_participants
    VALIDATE CONSTRAINT voice_participants_media_boot_id_not_nil;
