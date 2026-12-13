-- 000217_server_tags.down.sql
-- Guarded down migration for 000217_server_tags.
--
-- Acquires ACCESS EXCLUSIVE locks in canonical users -> servers order BEFORE
-- checking for populated tag/badge data so no concurrent write can slip in
-- between the check and the DROP. Refuses rollback if any user wears a badge
-- or any server has a configured tag. The guard block resolves the active
-- schema dynamically via current_schema() and checks information_schema.columns
-- so partial-rollback retries remain safe.
--
-- Recovery after a refused or timed-out down: golang-migrate records the target
-- version (216) as dirty while this file's implicit transaction rolled back and
-- the schema remains at 217. Confirm the columns still exist, then force 217
-- (never force 216 past this guard while tag or badge data exists).

SET LOCAL lock_timeout = '3s';

LOCK TABLE users, servers IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    col_name         TEXT;
    has_data         BOOLEAN;
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns c
         WHERE c.table_schema = migration_schema
           AND c.table_name = 'users'
           AND c.column_name = 'badge_server_id'
    ) THEN
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.users WHERE badge_server_id IS NOT NULL)',
            migration_schema)
            INTO has_data;
        IF has_data THEN
            RAISE EXCEPTION
                'cannot roll back 000217_server_tags: users.badge_server_id contains non-null data'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    FOREACH col_name IN ARRAY ARRAY['tag_text', 'tag_icon', 'tag_color'] LOOP
        IF EXISTS (
            SELECT 1 FROM information_schema.columns c
             WHERE c.table_schema = migration_schema
               AND c.table_name = 'servers'
               AND c.column_name = col_name
        ) THEN
            EXECUTE format(
                'SELECT EXISTS (SELECT 1 FROM %I.servers WHERE %I IS NOT NULL)',
                migration_schema, col_name)
                INTO has_data;
            IF has_data THEN
                RAISE EXCEPTION
                    'cannot roll back 000217_server_tags: servers tag columns contain non-null data'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;
    END LOOP;
END $$;

ALTER TABLE users DROP COLUMN IF EXISTS badge_server_id;

ALTER TABLE servers DROP CONSTRAINT IF EXISTS servers_tag_tuple_consistency;
ALTER TABLE servers
    DROP COLUMN IF EXISTS tag_color,
    DROP COLUMN IF EXISTS tag_icon,
    DROP COLUMN IF EXISTS tag_text;
