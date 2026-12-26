-- 000267_guard_collection_storage_shapes.up.sql
-- Add checks only when historical data is compatible; see operator preflight.
-- SHARE permits concurrent reads while serializing writers for the scan/add.
SET LOCAL lock_timeout = '3s';
LOCK TABLE server_bans, channel_groups IN SHARE MODE;

DO $$
BEGIN
    -- Never adopt or later remove a pre-existing constraint with our name.
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE (conrelid = 'server_bans'::regclass
               AND conname = 'server_bans_reason_length_check')
           OR (conrelid = 'channel_groups'::regclass
               AND conname = 'channel_groups_position_range_check')
    ) THEN
        RAISE EXCEPTION 'collection storage check name already exists; refusing 000267';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM server_bans
        WHERE reason IS NOT NULL AND char_length(reason) > 512
    ) THEN
        ALTER TABLE server_bans
            ADD CONSTRAINT server_bans_reason_length_check
            CHECK (reason IS NULL OR char_length(reason) <= 512) NOT VALID;
        COMMENT ON CONSTRAINT server_bans_reason_length_check ON server_bans
            IS 'Concord collection storage check (000267)';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM channel_groups
        WHERE position < 0 OR position >= 500
    ) THEN
        ALTER TABLE channel_groups
            ADD CONSTRAINT channel_groups_position_range_check
            CHECK (position >= 0 AND position < 500) NOT VALID;
        COMMENT ON CONSTRAINT channel_groups_position_range_check ON channel_groups
            IS 'Concord collection storage check (000267)';
    END IF;
END
$$;
