-- 000268_validate_collection_storage_shapes.up.sql
-- Validate only present, clean checks; dirty historical data remains untouched.
SET LOCAL lock_timeout = '3s';
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'server_bans'::regclass
          AND conname = 'server_bans_reason_length_check'
          AND NOT convalidated
          AND obj_description(oid, 'pg_constraint') =
              'Concord collection storage check (000267)'
    ) AND NOT EXISTS (
        SELECT 1 FROM server_bans
        WHERE reason IS NOT NULL AND char_length(reason) > 512
    ) THEN
        ALTER TABLE server_bans VALIDATE CONSTRAINT server_bans_reason_length_check;
        COMMENT ON CONSTRAINT server_bans_reason_length_check ON server_bans
            IS 'Concord collection storage check (000268 validated)';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'channel_groups'::regclass
          AND conname = 'channel_groups_position_range_check'
          AND NOT convalidated
          AND obj_description(oid, 'pg_constraint') =
              'Concord collection storage check (000267)'
    ) AND NOT EXISTS (
        SELECT 1 FROM channel_groups
        WHERE position < 0 OR position >= 500
    ) THEN
        ALTER TABLE channel_groups VALIDATE CONSTRAINT channel_groups_position_range_check;
        COMMENT ON CONSTRAINT channel_groups_position_range_check ON channel_groups
            IS 'Concord collection storage check (000268 validated)';
    END IF;
END
$$;
