-- 000260_account_key_bindings.down.sql
-- Drops the public_keys fence trigger, its function and account_key_bindings.
-- Rollback refuses while any binding is pending, active or blocked: such a key
-- is, or may be, enrolled with the account authority, and dropping the fence
-- would let the local key diverge from the enrolled one.
--
-- Stop the control plane first: the down takes ACCESS EXCLUSIVE on users and public_keys.
--
-- The down loses every registration marker, so those accounts are no longer
-- eligible to enroll after a later up.
--
-- Recovery after a refused down: golang-migrate stamps the target version
-- (259) dirty before it runs this file, and the file rolls back whole, so the
-- schema is still at 260. Confirm that account_key_bindings exists, then
-- force 260, never 259.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    migration_schema TEXT := current_schema();
    has_bound        BOOLEAN;
BEGIN
    -- users, then public_keys, as the up takes them, and only then the
    -- bindings: DROP TRIGGER needs public_keys, and DROP TABLE removes the
    -- foreign key's trigger on users.
    EXECUTE format('LOCK TABLE %I.users, %I.public_keys IN ACCESS EXCLUSIVE MODE',
                   migration_schema, migration_schema);

    IF to_regclass(format('%I.account_key_bindings', migration_schema)) IS NOT NULL THEN
        -- Lock before the check so a binding cannot commit between the check
        -- and the DROP.
        EXECUTE format(
            'LOCK TABLE %I.account_key_bindings IN ACCESS EXCLUSIVE MODE',
            migration_schema);

        EXECUTE format(
            'SELECT EXISTS (SELECT 1 FROM %I.account_key_bindings WHERE status IN (%L, %L, %L))',
            migration_schema, 'pending', 'active', 'blocked')
            INTO has_bound;
        IF has_bound THEN
            RAISE EXCEPTION
                'cannot drop account_key_bindings while a key binding is pending, active or blocked'
                USING ERRCODE = 'restrict_violation';
        END IF;

        EXECUTE format('DROP TRIGGER IF EXISTS account_key_binding_transition ON %I.account_key_bindings',
                       migration_schema);
    END IF;

    EXECUTE format('DROP TRIGGER IF EXISTS account_key_binding_fence ON %I.public_keys', migration_schema);
    EXECUTE format('DROP FUNCTION IF EXISTS %I.account_key_binding_fence()', migration_schema);
    EXECUTE format('DROP FUNCTION IF EXISTS %I.account_key_binding_transition()', migration_schema);
    EXECUTE format('DROP TABLE IF EXISTS %I.account_key_bindings', migration_schema);
END
$$;
