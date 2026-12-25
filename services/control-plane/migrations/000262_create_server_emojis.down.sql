SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_emojis       BOOLEAN := FALSE;
    has_reactions    BOOLEAN := FALSE;
    has_dm_reactions BOOLEAN := FALSE;
BEGIN
    IF to_regclass(format('%I.server_emojis', migration_schema)) IS NOT NULL THEN
        EXECUTE format('LOCK TABLE %I.server_emojis IN ACCESS EXCLUSIVE MODE', migration_schema);
    END IF;

    IF to_regclass(format('%I.message_reactions', migration_schema)) IS NOT NULL THEN
        EXECUTE format('LOCK TABLE %I.message_reactions IN ACCESS EXCLUSIVE MODE', migration_schema);
    END IF;

    IF to_regclass(format('%I.dm_message_reactions', migration_schema)) IS NOT NULL THEN
        EXECUTE format('LOCK TABLE %I.dm_message_reactions IN ACCESS EXCLUSIVE MODE', migration_schema);
    END IF;

    IF to_regclass(format('%I.server_emojis', migration_schema)) IS NOT NULL THEN
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.server_emojis)', migration_schema)
            INTO has_emojis;
    END IF;

    IF to_regclass(format('%I.message_reactions', migration_schema)) IS NOT NULL THEN
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.message_reactions WHERE char_length(emoji) > 32 OR emoji LIKE %L)',
            migration_schema, 'custom:%')
            INTO has_reactions;
    END IF;

    IF to_regclass(format('%I.dm_message_reactions', migration_schema)) IS NOT NULL THEN
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.dm_message_reactions WHERE char_length(emoji) > 32 OR emoji LIKE %L)',
            migration_schema, 'custom:%')
            INTO has_dm_reactions;
    END IF;

    IF has_emojis OR has_reactions OR has_dm_reactions THEN
        RAISE EXCEPTION
            'cannot roll back 000262_create_server_emojis while server_emojis rows or custom/wide reactions remain'
            USING ERRCODE = 'restrict_violation';
    END IF;
END
$$;

ALTER TABLE message_reactions ALTER COLUMN emoji TYPE VARCHAR(32);
ALTER TABLE dm_message_reactions ALTER COLUMN emoji TYPE VARCHAR(32);

DROP TABLE IF EXISTS server_emojis;
