-- 000272_validate_collection_storage_shapes.down.sql
-- Demote only checks that 000272 actually validated; preserve unrelated
-- constraints and all table rows.
SET LOCAL lock_timeout = '3s';
LOCK TABLE server_bans, channel_groups IN SHARE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'server_bans'::regclass
          AND conname = 'server_bans_reason_length_check'
    ) THEN
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conrelid = 'server_bans'::regclass
              AND conname = 'server_bans_reason_length_check'
              AND convalidated
              AND obj_description(oid, 'pg_constraint') =
                  'Concord collection storage check (000272 validated)'
        ) THEN
            RAISE EXCEPTION 'server_bans_reason_length_check was not validated by 000272';
        END IF;
        ALTER TABLE server_bans DROP CONSTRAINT server_bans_reason_length_check;
        ALTER TABLE server_bans
            ADD CONSTRAINT server_bans_reason_length_check
            CHECK (reason IS NULL OR char_length(reason) <= 512) NOT VALID;
        COMMENT ON CONSTRAINT server_bans_reason_length_check ON server_bans
            IS 'Concord collection storage check (000271)';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'channel_groups'::regclass
          AND conname = 'channel_groups_position_range_check'
    ) THEN
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conrelid = 'channel_groups'::regclass
              AND conname = 'channel_groups_position_range_check'
              AND convalidated
              AND obj_description(oid, 'pg_constraint') =
                  'Concord collection storage check (000272 validated)'
        ) THEN
            RAISE EXCEPTION 'channel_groups_position_range_check was not validated by 000272';
        END IF;
        ALTER TABLE channel_groups DROP CONSTRAINT channel_groups_position_range_check;
        ALTER TABLE channel_groups
            ADD CONSTRAINT channel_groups_position_range_check
            CHECK (position >= 0 AND position < 500) NOT VALID;
        COMMENT ON CONSTRAINT channel_groups_position_range_check ON channel_groups
            IS 'Concord collection storage check (000271)';
    END IF;
END
$$;
