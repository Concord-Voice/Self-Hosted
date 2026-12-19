CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_server_subscriptions_live_bundle_slot
    ON server_subscriptions (bundle_slot_id)
    WHERE bundle_slot_id IS NOT NULL AND status IN ('active', 'trialing', 'past_due');
