-- 000231_server_subscriptions.down.sql
-- Guarded down migration for 000231_server_subscriptions.
--
-- Refuses rollback if any server_subscriptions row exists or if any server
-- enables allow_role_subscription_management.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_data         BOOLEAN;
BEGIN
    -- Preserve canonical users -> servers -> server_subscriptions lock order
    -- because DROP TABLE server_subscriptions acquires ACCESS EXCLUSIVE on users
    -- via the payer_user_id foreign key.
    IF to_regclass(format('%I.users', migration_schema)) IS NOT NULL THEN
        EXECUTE format(
            'LOCK TABLE %I.users IN ACCESS EXCLUSIVE MODE',
            migration_schema);
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.columns c
         WHERE c.table_schema = migration_schema
           AND c.table_name = 'servers'
           AND c.column_name = 'allow_role_subscription_management'
    ) THEN
        EXECUTE format(
            'LOCK TABLE %I.servers IN ACCESS EXCLUSIVE MODE',
            migration_schema);
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.servers WHERE allow_role_subscription_management = TRUE)',
            migration_schema)
            INTO has_data;
        IF has_data THEN
            RAISE EXCEPTION
                'cannot roll back 000231_server_subscriptions: servers.allow_role_subscription_management is enabled'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    IF to_regclass(format('%I.server_subscriptions', migration_schema)) IS NOT NULL THEN
        EXECUTE format(
            'LOCK TABLE %I.server_subscriptions IN ACCESS EXCLUSIVE MODE',
            migration_schema);
        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.server_subscriptions)',
            migration_schema)
            INTO has_data;
        IF has_data THEN
            RAISE EXCEPTION
                'cannot roll back 000231_server_subscriptions: server_subscriptions contains rows'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    EXECUTE format(
        'ALTER TABLE %I.servers DROP COLUMN IF EXISTS allow_role_subscription_management',
        migration_schema);
    EXECUTE format(
        'DROP TABLE IF EXISTS %I.server_subscriptions',
        migration_schema);
END
$$;
