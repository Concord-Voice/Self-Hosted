SET LOCAL lock_timeout = '3s';

ALTER TABLE server_subscriptions
    VALIDATE CONSTRAINT server_subscriptions_afterburner_pool_id_fkey;

ALTER TABLE server_subscriptions
    VALIDATE CONSTRAINT server_subscriptions_afterburner_pool_check;
