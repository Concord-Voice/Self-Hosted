-- Never discard an encrypted connection vault during rollback. Serialize the check with writers.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_vaults       BOOLEAN;
BEGIN
    IF to_regclass(format('%I.connection_vaults', migration_schema)) IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        EXECUTE format(
            'LOCK TABLE %I.connection_vaults IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    EXCEPTION
        WHEN undefined_table THEN
            RETURN;
    END;

    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.connection_vaults)',
        migration_schema)
        INTO has_vaults;
    IF has_vaults THEN
        RAISE EXCEPTION
            'cannot drop connection_vaults while encrypted connection vault records remain'
            USING ERRCODE = 'restrict_violation';
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %I.connection_vaults', migration_schema);
END
$$;
