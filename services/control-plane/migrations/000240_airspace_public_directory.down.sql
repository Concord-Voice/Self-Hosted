SET LOCAL lock_timeout = '3s';

LOCK TABLE server_directory_listings, server_invites, servers IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = current_schema() AND table_name = 'server_directory_listings'
    ) THEN
        IF EXISTS (
            SELECT 1 FROM server_directory_listings
            WHERE is_listed = TRUE OR delisted_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'cannot roll back 000240_airspace_public_directory: server_directory_listings contains active or delisted rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'server_invites' AND column_name = 'is_directory_invite'
    ) THEN
        IF EXISTS (
            SELECT 1 FROM server_invites
            WHERE is_directory_invite = TRUE OR created_by IS NULL
        ) THEN
            RAISE EXCEPTION 'cannot roll back 000240_airspace_public_directory: server_invites contains directory or system-owned invites'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = 'servers' AND column_name = 'description'
    ) THEN
        IF EXISTS (SELECT 1 FROM servers WHERE description IS NOT NULL) THEN
            RAISE EXCEPTION 'cannot roll back 000240_airspace_public_directory: servers.description contains non-null rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;
END $$;

DROP TABLE IF EXISTS server_directory_listings;

ALTER TABLE server_invites
    DROP CONSTRAINT IF EXISTS chk_server_invites_creator_or_directory;

ALTER TABLE server_invites
    DROP COLUMN IF EXISTS is_directory_invite;

ALTER TABLE server_invites
    ALTER COLUMN created_by SET NOT NULL;

ALTER TABLE servers
    DROP COLUMN IF EXISTS description;
