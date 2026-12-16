-- 000235_reapply_server_subscription_guards.down.sql
-- Drops the code-row CHECK. Where the edited 000231 created it, 000231's own
-- down drops the whole table next anyway.
--
-- The roles.permissions strip is irreversible: the cleared bits had no
-- meaning and were not recorded, so nothing restores them.

SET LOCAL lock_timeout = '3s';

ALTER TABLE server_subscriptions
    DROP CONSTRAINT IF EXISTS server_subscriptions_code_no_stripe_ids_check;
