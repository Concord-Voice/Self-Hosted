CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_server_subscriptions_live_afterburner_pool
    ON server_subscriptions (afterburner_pool_id)
    WHERE afterburner_pool_id IS NOT NULL AND status IN ('active', 'trialing', 'past_due');
