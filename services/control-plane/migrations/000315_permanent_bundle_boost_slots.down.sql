SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF to_regclass('public.server_subscriptions') IS NOT NULL THEN
        LOCK TABLE server_subscriptions IN ACCESS EXCLUSIVE MODE;
        IF EXISTS (
            SELECT 1 FROM server_subscriptions
            WHERE source = 'bundle_slot' AND current_period_end IS NULL
        ) THEN
            RAISE EXCEPTION 'Refusing to restore non-null bundle_slot period end: permanent bundle_slot rows remain';
        END IF;
    END IF;
END;
$$;

ALTER TABLE server_subscriptions
    DROP CONSTRAINT IF EXISTS server_subscriptions_bundle_slot_check;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_bundle_slot_check
        CHECK (
            ((source = 'bundle_slot') = (bundle_slot_id IS NOT NULL))
            AND (
                source <> 'bundle_slot'
                OR (stripe_subscription_id IS NULL AND current_period_end IS NOT NULL)
            )
        );
