-- 000235_reapply_server_subscription_guards.up.sql
-- 000231 gained two statements after its first version merged: the CHECK
-- server_subscriptions_code_no_stripe_ids_check and the roles.permissions
-- strip. golang-migrate records only a version number, so a database that
-- applied the first 000231 never ran either one. This migration runs both
-- again. Where the edited 000231 already ran, it changes nothing.

SET LOCAL lock_timeout = '3s';

-- A code row carries no Stripe ids, so it can never take a slot in
-- idx_server_subscriptions_stripe_sub_id that a real Stripe row needs. Lock
-- before counting, so no row can arrive between the count and the CHECK. A
-- code row that already holds a Stripe id fails the migration: repair it by
-- hand, then rerun.
LOCK TABLE server_subscriptions IN ACCESS EXCLUSIVE MODE;
DO $$
DECLARE
    offending BIGINT;
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'server_subscriptions'::regclass
           AND conname = 'server_subscriptions_code_no_stripe_ids_check'
    ) THEN
        RETURN;
    END IF;
    SELECT count(*) INTO offending
      FROM server_subscriptions
     WHERE source = 'code'
       AND (stripe_subscription_id IS NOT NULL OR stripe_customer_id IS NOT NULL);
    IF offending <> 0 THEN
        RAISE EXCEPTION
            '000235: % code server_subscriptions row(s) carry a Stripe id', offending
            USING ERRCODE = 'check_violation';
    END IF;
    ALTER TABLE server_subscriptions
        ADD CONSTRAINT server_subscriptions_code_no_stripe_ids_check
        CHECK (
            source <> 'code'
            OR (stripe_subscription_id IS NULL AND stripe_customer_id IS NULL)
        ) NOT VALID;
    ALTER TABLE server_subscriptions
        VALIDATE CONSTRAINT server_subscriptions_code_no_stripe_ids_check;
END $$;

-- Keep only rbac.DefinedPermissions (4611686149423890431: bits 0-30, 33-36
-- and 62) and clear bits 31-32 and 37-61. Bit 36 (manage_subscription) is
-- kept: it is live once 000231 ran, and this strip cannot tell a real grant
-- from a stray bit. The mask is pinned by
-- TestMigration000235_StripMaskIsDefinedPermissions.
LOCK TABLE roles IN SHARE ROW EXCLUSIVE MODE;
DO $$
DECLARE
    stripped BIGINT;
BEGIN
    UPDATE roles
       SET permissions = permissions & 4611686149423890431::bigint
     WHERE permissions & ~4611686149423890431::bigint <> 0;
    GET DIAGNOSTICS stripped = ROW_COUNT;
    RAISE NOTICE '000235 strip: % role(s) held undefined permission bits', stripped;
END $$;
