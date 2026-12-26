SET LOCAL lock_timeout = '5s';

-- Stop new writers and drain or archive the rollout state before downgrading.
LOCK TABLE voice_participants, server_voice_room_terminals IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM voice_participants WHERE media_boot_id IS NOT NULL)
       OR EXISTS (SELECT 1 FROM server_voice_room_terminals) THEN
        RAISE EXCEPTION 'voice boot or terminal state remains, refusing downgrade'
            USING ERRCODE = '55000';
    END IF;
END $$;

ALTER TABLE voice_participants
    DROP CONSTRAINT voice_participants_media_boot_id_not_nil,
    DROP COLUMN media_boot_id;

DROP TABLE IF EXISTS server_voice_room_terminals;
