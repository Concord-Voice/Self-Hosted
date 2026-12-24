-- Never discard an encrypted policy during rollback. Serialize the check with writers.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_policies      BOOLEAN;
BEGIN
    IF to_regclass(format('%I.link_preview_policies', migration_schema)) IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        EXECUTE format(
            'LOCK TABLE %I.link_preview_policies IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    EXCEPTION
        WHEN undefined_table THEN
            RETURN;
    END;

    EXECUTE format(
        'SELECT EXISTS (SELECT 1 FROM %I.link_preview_policies)',
        migration_schema)
        INTO has_policies;
    IF has_policies THEN
        RAISE EXCEPTION
            'cannot drop link_preview_policies while encrypted policy records remain'
            USING ERRCODE = 'restrict_violation';
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %I.link_preview_policies', migration_schema);
END
$$;
