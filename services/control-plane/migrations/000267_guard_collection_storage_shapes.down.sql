-- 000267_guard_collection_storage_shapes.down.sql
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
              AND NOT convalidated
              AND obj_description(oid, 'pg_constraint') =
                  'Concord collection storage check (000267)'
        ) THEN
            RAISE EXCEPTION 'server_bans_reason_length_check is not owned by 000267';
        END IF;
        ALTER TABLE server_bans DROP CONSTRAINT server_bans_reason_length_check;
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
              AND NOT convalidated
              AND obj_description(oid, 'pg_constraint') =
                  'Concord collection storage check (000267)'
        ) THEN
            RAISE EXCEPTION 'channel_groups_position_range_check is not owned by 000267';
        END IF;
        ALTER TABLE channel_groups DROP CONSTRAINT channel_groups_position_range_check;
    END IF;
END
$$;
