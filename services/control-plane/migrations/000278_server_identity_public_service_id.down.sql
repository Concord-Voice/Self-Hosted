-- 000278_server_identity_public_service_id.down.sql
-- Drops server_identity.public_service_id only when no server identity row
-- holds a value. Dropping a populated public_service_id would mint a new UUID
-- on a later up migration and break clients that pinned the previous identity.
--
-- Stop the control plane first: the down takes ACCESS EXCLUSIVE on server_identity.
--
-- Recovery after a refused down: golang-migrate stamps the target version
-- (277) dirty before it runs this file, and the file rolls back whole, so the
-- schema is still at 278. Confirm that server_identity.public_service_id exists,
-- then force 278, never 277.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_column       BOOLEAN := FALSE;
    has_identity     BOOLEAN := FALSE;
BEGIN
    IF to_regclass(format('%I.server_identity', migration_schema)) IS NOT NULL THEN
        EXECUTE format('LOCK TABLE %I.server_identity IN ACCESS EXCLUSIVE MODE', migration_schema);

        SELECT EXISTS (
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = migration_schema
              AND table_name = 'server_identity'
              AND column_name = 'public_service_id'
        )
        INTO has_column;

        IF has_column THEN
            EXECUTE format(
                'SELECT EXISTS (SELECT 1 FROM %I.server_identity WHERE public_service_id IS NOT NULL)',
                migration_schema
            )
            INTO has_identity;

            IF has_identity THEN
                RAISE EXCEPTION
                    'cannot drop server_identity.public_service_id while a server identity row exists; dropping it would mint a new public service ID on reapply and break pinned clients'
                    USING ERRCODE = 'restrict_violation';
            END IF;

            EXECUTE format('ALTER TABLE %I.server_identity DROP COLUMN IF EXISTS public_service_id', migration_schema);
        END IF;
    END IF;
END
$$;
