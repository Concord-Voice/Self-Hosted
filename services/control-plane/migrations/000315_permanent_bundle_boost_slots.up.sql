SET LOCAL lock_timeout = '3s';

-- Replaced in the next statement within the same transaction by the widened check
-- allowing NULL current_period_end for permanent code-sourced bundle boost slots.
ALTER TABLE server_subscriptions
-- squawk-ignore ban-drop-constraint
    DROP CONSTRAINT IF EXISTS server_subscriptions_bundle_slot_check;

ALTER TABLE server_subscriptions
    ADD CONSTRAINT server_subscriptions_bundle_slot_check
        CHECK (
            ((source = 'bundle_slot') = (bundle_slot_id IS NOT NULL))
            AND (
                source <> 'bundle_slot'
                OR stripe_subscription_id IS NULL
            )
        ) NOT VALID;
