SET LOCAL lock_timeout = '3s';

ALTER TABLE server_subscriptions VALIDATE CONSTRAINT server_subscriptions_source_check;
ALTER TABLE server_subscriptions VALIDATE CONSTRAINT server_subscriptions_bundle_slot_check;
ALTER TABLE server_subscriptions VALIDATE CONSTRAINT server_subscriptions_bundle_slot_id_fkey;
